package bpfdp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/getlantern/geneva/strategy"
	"golang.org/x/sys/unix"

	"github.com/cilium/ebpf"

	"github.com/getlantern/geneva-server/internal/bpfc"
	"github.com/getlantern/geneva-server/internal/netdev"
)

// The rig is two network namespaces joined by a veth pair: the server side
// (v0, 10.77.0.1) runs the datapath for port 443, the client side (v1,
// 10.77.0.2) dials it and captures what arrives.
type rig struct {
	t            *testing.T
	server, peer string
	bpffs        string
}

func newRig(t *testing.T) *rig {
	t.Helper()
	if os.Getenv("GENEVA_BPF_INTEGRATION") != "1" {
		t.Skip("set GENEVA_BPF_INTEGRATION=1 and run as root")
	}
	r := &rig{
		t:      t,
		server: fmt.Sprintf("gnv-s-%d", os.Getpid()),
		peer:   fmt.Sprintf("gnv-c-%d", os.Getpid()),
		bpffs:  filepath.Join("/sys/fs/bpf", fmt.Sprintf("gnv-test-%d", os.Getpid())),
	}
	for _, ns := range []string{r.server, r.peer} {
		r.ip("netns", "add", ns)
		t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", ns).Run() })
	}
	t.Cleanup(func() { _ = os.RemoveAll(r.bpffs) })
	r.ip("-n", r.server, "link", "add", "v0", "type", "veth", "peer", "name", "v1", "netns", r.peer)
	r.ip("-n", r.server, "addr", "add", "10.77.0.1/24", "dev", "v0")
	r.ip("-n", r.peer, "addr", "add", "10.77.0.2/24", "dev", "v1")
	for _, x := range [][2]string{{r.server, "v0"}, {r.peer, "v1"}} {
		r.ip("-n", x[0], "link", "set", x[1], "up")
		r.ip("-n", x[0], "link", "set", "lo", "up")
	}
	return r
}

func (r *rig) ip(args ...string) {
	r.t.Helper()
	if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
		r.t.Fatalf("ip %s: %v\n%s", strings.Join(args, " "), err, out)
	}
}

// in runs fn on a thread in a namespace. Sockets fn creates stay there.
func (r *rig) in(ns string, fn func()) {
	r.t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		// Never unlocked: the thread exits with the goroutine.
		runtime.LockOSThread()
		f, err := os.Open(filepath.Join("/run/netns", ns))
		if err != nil {
			r.t.Errorf("open netns: %v", err)
			return
		}
		defer func() { _ = f.Close() }()
		if err := unix.Setns(int(f.Fd()), unix.CLONE_NEWNET); err != nil {
			r.t.Errorf("setns: %v", err)
			return
		}
		fn()
	}()
	<-done
}

func (r *rig) open(cfg Config) *Datapath {
	r.t.Helper()
	cfg.Iface, cfg.Port, cfg.BPFFS = "v0", 443, r.bpffs
	var d *Datapath
	var err error
	r.in(r.server, func() {
		if d, err = Open(cfg); err == nil {
			err = d.Attach()
		}
	})
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() { _ = d.Close(true) })
	return d
}

// serve accepts connections on the server side and echoes what they send.
func (r *rig) serve() net.Listener {
	r.t.Helper()
	var ln net.Listener
	var err error
	r.in(r.server, func() { ln, err = net.Listen("tcp4", "10.77.0.1:443") })
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
		}
	}()
	return ln
}

// dial connects from the client side, binding a fixed source port.
func (r *rig) dial(port int, timeout time.Duration) (net.Conn, error) {
	var c net.Conn
	var err error
	r.in(r.peer, func() {
		d := net.Dialer{Timeout: timeout, LocalAddr: &net.TCPAddr{IP: net.IPv4(10, 77, 0, 2), Port: port}}
		c, err = d.Dial("tcp4", "10.77.0.1:443")
	})
	return c, err
}

func echo(t *testing.T, c net.Conn, msg string) {
	t.Helper()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != msg {
		t.Fatalf("echo %q, want %q", buf, msg)
	}
}

// sniffer is an AF_PACKET socket on the client's v1.
type sniffer struct{ fd int }

func (r *rig) sniff() *sniffer {
	r.t.Helper()
	var s *sniffer
	r.in(r.peer, func() {
		proto := int(htons(unix.ETH_P_IP))
		fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM, proto)
		if err != nil {
			r.t.Errorf("packet socket: %v", err)
			return
		}
		ifc, err := net.InterfaceByName("v1")
		if err != nil {
			r.t.Errorf("v1: %v", err)
			return
		}
		if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: uint16(proto), Ifindex: ifc.Index}); err != nil {
			r.t.Errorf("bind: %v", err)
			return
		}
		tv := unix.NsecToTimeval(int64(50 * time.Millisecond))
		_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
		s = &sniffer{fd: fd}
	})
	if s == nil {
		r.t.FailNow()
	}
	r.t.Cleanup(func() { _ = unix.Close(s.fd) })
	return s
}

// received returns the TCP segments from the server port seen since the
// last call.
func (s *sniffer) received() [][]byte {
	var out [][]byte
	buf := make([]byte, 65536)
	for {
		n, from, err := unix.Recvfrom(s.fd, buf, 0)
		if err != nil {
			return out
		}
		if ll, ok := from.(*unix.SockaddrLinklayer); !ok || ll.Pkttype == unix.PACKET_OUTGOING {
			continue
		}
		p := buf[:n]
		if n < 40 || p[9] != 6 {
			continue
		}
		ihl := int(p[0]&0xf) * 4
		if binary.BigEndian.Uint16(p[ihl:]) == 443 {
			out = append(out, append([]byte(nil), p...))
		}
	}
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

func tcpField(p []byte, off int) uint16 {
	return binary.BigEndian.Uint16(p[int(p[0]&0xf)*4+off:])
}

func flags(p []byte) byte { return p[int(p[0]&0xf)*4+13] }

func load(t *testing.T, d *Datapath, id uint32, dna string) {
	t.Helper()
	s, err := strategy.ParseStrategy(dna)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Load(id, s); err != nil {
		t.Fatal(err)
	}
}

func TestDatapathPinsConnections(t *testing.T) {
	r := newRig(t)
	d := r.open(Config{})
	r.serve()
	sn := r.sniff()
	load(t, d, 1, `[TCP:flags:SA]-tamper{TCP:window:replace:1234}-| \/`)
	load(t, d, 2, `[TCP:flags:SA]-tamper{TCP:window:replace:999}-| [TCP:flags:PA]-duplicate-| \/`)

	// Before activation nothing is touched.
	c0, err := r.dial(40000, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	echo(t, c0, "before")
	for _, p := range sn.received() {
		if flags(p) == 0x12 && tcpField(p, 14) == 1234 {
			t.Fatal("SYN-ACK tampered before activation")
		}
	}

	if err := d.SetActive(1); err != nil {
		t.Fatal(err)
	}
	c1, err := r.dial(40001, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	synAck := func(want uint16) {
		t.Helper()
		for _, p := range sn.received() {
			if flags(p) == 0x12 {
				if w := tcpField(p, 14); w != want {
					t.Fatalf("SYN-ACK window %d, want %d", w, want)
				}
				return
			}
		}
		t.Fatal("no SYN-ACK captured")
	}
	synAck(1234)
	echo(t, c1, "pinned")

	// A new active generation leaves the open connection on generation 1:
	// its data is not duplicated.
	if err := d.SetActive(2); err != nil {
		t.Fatal(err)
	}
	sn.received()
	echo(t, c1, "still one")
	data := 0
	for _, p := range sn.received() {
		if flags(p)&0x08 != 0 {
			data++
		}
	}
	if data != 1 {
		t.Fatalf("connection on generation 1 sent %d data segments, want 1", data)
	}
	c2, err := r.dial(40002, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	synAck(999)
	echo(t, c2, "doubled")
	data = 0
	for _, p := range sn.received() {
		if flags(p)&0x08 != 0 {
			data++
		}
	}
	if data != 2 {
		t.Fatalf("connection on generation 2 sent %d data segments, want 2", data)
	}

	counts, err := d.FlowCounts(0)
	if err != nil {
		t.Fatal(err)
	}
	if counts[1] != 1 || counts[2] != 1 || len(counts) != 2 {
		t.Fatalf("flow counts %v", counts)
	}
	// Closing ends the flow for drain purposes.
	_ = c1.Close()
	deadline := time.Now().Add(3 * time.Second)
	for {
		counts, err = d.FlowCounts(0)
		if err != nil {
			t.Fatal(err)
		}
		if counts[1] == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("generation 1 still counts %d flows after close", counts[1])
		}
		time.Sleep(50 * time.Millisecond)
	}
	// Generation 1 can go; its slot is empty and its flows forgotten.
	if err := d.Remove(1); err != nil {
		t.Fatal(err)
	}
	if err := d.Remove(2); err == nil {
		t.Fatal("removed the active generation")
	}
	tot, err := d.Total()
	if err != nil {
		t.Fatal(err)
	}
	if tot.Tampered < 2 || tot.Expanded < 1 || tot.CloneOK < 1 {
		t.Fatalf("totals %+v", tot)
	}
	dc, err := d.DispatchCounts()
	if err != nil {
		t.Fatal(err)
	}
	if dc.Assigned != 2 || dc.Untracked == 0 {
		t.Fatalf("dispatch counts %+v", dc)
	}
	cc, err := d.CensorCounts()
	if err != nil {
		t.Fatal(err)
	}
	if cc[bpfc.CensorSYN] != 3 || cc[bpfc.CensorData] < 4 {
		t.Fatalf("censor counts %v", cc)
	}
	_ = c0.Close()
	_ = c2.Close()
}

func TestDatapathInboundDrop(t *testing.T) {
	r := newRig(t)
	d := r.open(Config{})
	r.serve()
	load(t, d, 1, `\/ [TCP:flags:S]-drop-|`)
	if err := d.SetActive(1); err != nil {
		t.Fatal(err)
	}
	if c, err := r.dial(40010, 500*time.Millisecond); err == nil {
		_ = c.Close()
		t.Fatal("connected through a strategy that drops inbound SYNs")
	}
	if err := d.SetActive(0); err != nil {
		t.Fatal(err)
	}
	c, err := r.dial(40011, time.Second)
	if err != nil {
		t.Fatalf("dial with nothing active: %v", err)
	}
	_ = c.Close()
}

func TestDatapathSleep(t *testing.T) {
	r := newRig(t)
	d := r.open(Config{})
	r.serve()
	var honours, mine bool
	var err error
	r.in(r.server, func() { honours, mine, err = FQState("v0") })
	if err != nil || honours || mine {
		t.Fatalf("default qdisc: honours %v ours %v, %v", honours, mine, err)
	}
	var installed bool
	r.in(r.server, func() { installed, err = InstallFQ("v0") })
	if err != nil || !installed {
		t.Fatalf("install: %v, %v", installed, err)
	}
	r.in(r.server, func() { honours, mine, err = FQState("v0") })
	if err != nil || !honours || !mine {
		t.Fatalf("installed fq: honours %v ours %v, %v", honours, mine, err)
	}
	// Found in place, as when it appears between a caller's look and
	// InstallFQ's own: still ours.
	r.in(r.server, func() { installed, err = InstallFQ("v0") })
	if err != nil || !installed {
		t.Fatalf("install over our fq: %v, %v", installed, err)
	}
	load(t, d, 1, `[TCP:flags:SA]-sleep{0.4}-| \/`)
	if !d.Delays(1) {
		t.Fatal("generation does not report a delay")
	}
	if err := d.SetActive(1); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	c, err := r.dial(40020, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took < 350*time.Millisecond {
		t.Fatalf("handshake took %v through a 400ms sleep", took)
	}
	_ = c.Close()
	r.in(r.server, func() { err = RestoreFQ("v0") })
	if err != nil {
		t.Fatal(err)
	}
	r.in(r.server, func() { honours, mine, err = FQState("v0") })
	if err != nil || honours || mine {
		t.Fatalf("after restore: honours %v ours %v, %v", honours, mine, err)
	}
	// An fq someone else installed is neither replaced nor removed.
	if out, err := exec.Command("tc", "-n", r.server, "qdisc", "replace", "dev", "v0", "root", "handle", "1:", "fq").CombinedOutput(); err != nil {
		t.Fatalf("tc: %v\n%s", err, out)
	}
	r.in(r.server, func() { installed, err = InstallFQ("v0") })
	if err != nil || installed {
		t.Fatalf("install over another fq: installed %v, %v", installed, err)
	}
	r.in(r.server, func() { err = RestoreFQ("v0") })
	if err != nil {
		t.Fatal(err)
	}
	r.in(r.server, func() { honours, mine, err = FQState("v0") })
	if err != nil || !honours || mine {
		t.Fatalf("another fq: honours %v ours %v, %v", honours, mine, err)
	}
}

// TestDatapathFlowTableResize pins that a start whose pinned table differs
// from its own (size, key or entry size, map type, flags) replaces it.
func TestDatapathFlowTableResize(t *testing.T) {
	r := newRig(t)
	d := r.open(Config{FlowTableSize: 1024})
	if err := d.Close(false); err != nil {
		t.Fatal(err)
	}
	d = r.open(Config{FlowTableSize: 2048})
	info, err := d.flows.Info()
	if err != nil {
		t.Fatal(err)
	}
	if info.MaxEntries != 2048 {
		t.Fatalf("flow table has %d entries, want 2048", info.MaxEntries)
	}
	pinned, err := ebpf.LoadPinnedMap(filepath.Join(r.bpffs, string(bpfc.FlowMap)), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pinned.Close() }()
	if pi, err := pinned.Info(); err != nil || pi.MaxEntries != 2048 {
		t.Fatalf("pinned table: %+v, %v", pi, err)
	}
	if _, err := os.Stat(filepath.Join(r.bpffs, string(bpfc.FlowMap)+"_new")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("temporary pin left behind: %v", err)
	}
	if err := d.Close(false); err != nil {
		t.Fatal(err)
	}

	// A replacement that cannot be created, or pinned in place, leaves the
	// old table pinned.
	failedResize := func(step string) {
		t.Helper()
		var openErr error
		r.in(r.server, func() { _, openErr = Open(Config{Iface: "v0", Port: 443, BPFFS: r.bpffs, FlowTableSize: 4096}) })
		if openErr == nil {
			t.Fatalf("%s: open succeeded without a flow table", step)
		}
		kept, err := ebpf.LoadPinnedMap(filepath.Join(r.bpffs, string(bpfc.FlowMap)), nil)
		if err != nil {
			t.Fatalf("%s: old table unpinned by a failed resize: %v", step, err)
		}
		defer func() { _ = kept.Close() }()
		if ki, err := kept.Info(); err != nil || ki.MaxEntries != 2048 {
			t.Fatalf("%s: pinned table after a failed resize: %+v, %v", step, ki, err)
		}
	}
	defer func() { newMap, renamePin = ebpf.NewMap, os.Rename }()
	newMap = func(*ebpf.MapSpec) (*ebpf.Map, error) { return nil, errors.New("cannot allocate memory") }
	failedResize("create")
	newMap = ebpf.NewMap
	renamePin = func(string, string) error { return errors.New("killed") }
	failedResize("rename")
	if _, err := os.Stat(filepath.Join(r.bpffs, string(bpfc.FlowMap)+"_new")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed rename left the replacement pinned: %v", err)
	}

	// A replacement pinned by a process killed before the rename is
	// removed by the next start, which keeps the compatible table.
	orphan, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Hash, KeySize: 4, ValueSize: 4, MaxEntries: 1})
	if err != nil {
		t.Fatal(err)
	}
	if err := orphan.Pin(filepath.Join(r.bpffs, string(bpfc.FlowMap)+"_new")); err != nil {
		t.Fatal(err)
	}
	_ = orphan.Close()
	d = r.open(Config{FlowTableSize: 2048})
	if _, err := os.Stat(filepath.Join(r.bpffs, string(bpfc.FlowMap)+"_new")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("orphaned replacement still pinned: %v", err)
	}
	if err := d.Close(false); err != nil {
		t.Fatal(err)
	}

	// A table of the same capacity with another key or entry size, as an
	// older build pinned, is replaced too.
	renamePin = os.Rename
	want := bpfc.FlowSpec(2048)
	for name, mutate := range map[string]func(*ebpf.MapSpec){
		"key size":   func(s *ebpf.MapSpec) { s.KeySize += 4 },
		"entry size": func(s *ebpf.MapSpec) { s.ValueSize += 8 },
		"map type":   func(s *ebpf.MapSpec) { s.Type = ebpf.Hash },
		"flags":      func(s *ebpf.MapSpec) { s.Flags |= unix.BPF_F_NO_COMMON_LRU },
	} {
		old := want.Copy()
		old.Pinning = ebpf.PinNone
		mutate(old)
		path := filepath.Join(r.bpffs, string(bpfc.FlowMap))
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		m, err := ebpf.NewMap(old)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := m.Pin(path); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		_ = m.Close()
		d = r.open(Config{FlowTableSize: 2048})
		info, err := d.flows.Info()
		if err != nil {
			t.Fatal(err)
		}
		pinned, err := ebpf.LoadPinnedMap(path, nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		pi, err := pinned.Info()
		_ = pinned.Close()
		if err != nil {
			t.Fatal(err)
		}
		id, _ := info.ID()
		pid, _ := pi.ID()
		if pi.Type != want.Type || pi.Flags != want.Flags || pi.KeySize != want.KeySize || pi.ValueSize != want.ValueSize || pid != id {
			t.Fatalf("%s: pinned table %+v (id %d), want %+v as the datapath's (id %d)", name, pi, pid, want, id)
		}
		if err := d.Close(false); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDatapathFlowsSurviveReopen(t *testing.T) {
	r := newRig(t)
	d := r.open(Config{})
	r.serve()
	load(t, d, 1, `[TCP:flags:PA]-duplicate-| \/`)
	if err := d.SetActive(1); err != nil {
		t.Fatal(err)
	}
	c, err := r.dial(40030, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if err := d.Close(false); err != nil {
		t.Fatal(err)
	}
	// While nothing is attached the connection still works, unprocessed.
	echo(t, c, "detached")

	d2 := r.open(Config{})
	load(t, d2, 1, `[TCP:flags:PA]-duplicate-| \/`)
	counts, err := d2.FlowCounts(0)
	if err != nil {
		t.Fatal(err)
	}
	if counts[1] != 1 {
		t.Fatalf("pinned flows after reopen: %v", counts)
	}
	// Unload keeps the pinned flow for a later load of the generation.
	if err := d2.Unload(1); err != nil {
		t.Fatal(err)
	}
	if counts, err := d2.Retained(); err != nil || counts[1] != 1 {
		t.Fatalf("retained after unload: %v, %v", counts, err)
	}
	load(t, d2, 1, `[TCP:flags:PA]-duplicate-| \/`)
	// A reset flow no longer counts as live but is still retained.
	setFlowFlags(t, d2, bpfc.FlowRST)
	if counts, err := d2.FlowCounts(0); err != nil || counts[1] != 0 {
		t.Fatalf("reset flow counted live: %v, %v", counts, err)
	}
	if counts, err := d2.Retained(); err != nil || counts[1] != 1 {
		t.Fatalf("reset flow not retained: %v, %v", counts, err)
	}
	setFlowFlags(t, d2, 0)
	sn := r.sniff()
	echo(t, c, "reattached")
	data := 0
	for _, p := range sn.received() {
		if flags(p)&0x08 != 0 {
			data++
		}
	}
	if data != 2 {
		t.Fatalf("reattached connection sent %d data segments, want 2", data)
	}
	if _, err := d2.Sweep(); err != nil {
		t.Fatal(err)
	}
	if counts, _ := d2.FlowCounts(0); counts[1] != 1 {
		t.Fatalf("sweep removed a live flow: %v", counts)
	}
	if err := d2.Close(true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(r.bpffs, string(bpfc.FlowMap))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("flow table still pinned: %v", err)
	}
}

// TestDatapathExclusive pins that a second datapath on the same bpffs
// directory is refused while the first is open, and allowed after it closes.
func TestDatapathExclusive(t *testing.T) {
	r := newRig(t)
	d := r.open(Config{})
	second := func() error {
		var err error
		r.in(r.server, func() {
			var d2 *Datapath
			if d2, err = Open(Config{Iface: "v0", Port: 443, BPFFS: r.bpffs}); err == nil {
				_ = d2.Close(false)
			}
		})
		return err
	}
	if err := second(); !errors.Is(err, ErrInUse) {
		t.Fatalf("second open: %v, want ErrInUse", err)
	}
	// Detaching keeps the lock: shutdown still restores host settings.
	if err := d.Detach(); err != nil {
		t.Fatal(err)
	}
	if d.Attached() {
		t.Fatal("attached after Detach")
	}
	if err := second(); !errors.Is(err, ErrInUse) {
		t.Fatalf("open after Detach: %v, want ErrInUse", err)
	}
	if err := d.Close(false); err != nil {
		t.Fatal(err)
	}
	r.open(Config{})
}

// TestDatapathBulkFullSegments pins that with gso_max_segs at 1, as the
// controller sets it, a bulk transfer reaches the generation as wire-sized
// segments: every one is processed and none is an oversized GSO skb. veth
// carries the client's TSO skbs across unsegmented, where a NIC would put
// segments on the wire, so the client side is lowered too.
func TestDatapathBulkFullSegments(t *testing.T) {
	r := newRig(t)
	var err error
	r.in(r.server, func() { err = netdev.SetGSOMaxSegs("v0", 1) })
	if err == nil {
		r.in(r.peer, func() { err = netdev.SetGSOMaxSegs("v1", 1) })
	}
	if err != nil {
		t.Fatal(err)
	}
	d := r.open(Config{})
	r.serve()
	// Every outbound packet is tampered: a flags trigger would miss the
	// segments that happen to carry PSH.
	load(t, d, 1, `[IP:version:4]-tamper{IP:ttl:replace:63}-| \/`)
	if err := d.SetActive(1); err != nil {
		t.Fatal(err)
	}
	c, err := r.dial(40040, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	payload := bytes.Repeat([]byte("geneva-bulk!"), 512<<10/12)
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	werr := make(chan error, 1)
	go func() { _, err := c.Write(payload); werr <- err }()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatal(err)
	}
	if err := <-werr; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("echoed payload differs")
	}
	cnt, _, err := d.Counters(1)
	if err != nil {
		t.Fatal(err)
	}
	if cnt.Errors != 0 {
		t.Fatalf("%d packets failed open; counters %+v", cnt.Errors, cnt)
	}
	if min := uint64(len(payload) / 1448); cnt.Tampered < min {
		t.Fatalf("tampered %d segments, want at least %d", cnt.Tampered, min)
	}
}

// setFlowFlags sets the flags of every flow table entry.
func setFlowFlags(t *testing.T, d *Datapath, v uint32) {
	t.Helper()
	key := make([]byte, bpfc.FlowKeySize)
	val := make([]byte, bpfc.FlowValueSize)
	var keys [][]byte
	it := d.flows.Iterate()
	for it.Next(&key, &val) {
		keys = append(keys, append([]byte(nil), key...))
	}
	if err := it.Err(); err != nil {
		t.Fatal(err)
	}
	for _, k := range keys {
		if err := d.flows.Lookup(k, val); err != nil {
			t.Fatal(err)
		}
		binary.NativeEndian.PutUint32(val[bpfc.FlowFlags:], v)
		if err := d.flows.Put(k, val); err != nil {
			t.Fatal(err)
		}
	}
}
