package bpfc

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/getlantern/geneva"
	"github.com/getlantern/geneva/strategy"
	"golang.org/x/sys/unix"
)

// inNetns runs fn on an OS thread moved to a new network namespace whose
// loopback is up. BPF_PROG_TEST_RUN gives the skb that namespace's loopback,
// so packets a program clones out are sent on it.
func inNetns(t *testing.T, fn func()) {
	t.Helper()
	inNetnsLo(t, true, fn)
}

// inNetnsLo is inNetns with loopback left down unless up: a redirect to a
// device that is down fails.
func inNetnsLo(t *testing.T, up bool, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		// The thread is never unlocked: it ends with the goroutine and takes
		// the namespace with it.
		runtime.LockOSThread()
		if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
			t.Errorf("unshare: %v", err)
			return
		}
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
		if err != nil {
			t.Errorf("socket: %v", err)
			return
		}
		defer func() { _ = unix.Close(fd) }()
		ifr, err := unix.NewIfreq("lo")
		if err != nil {
			t.Errorf("ifreq: %v", err)
			return
		}
		if up {
			ifr.SetUint16(unix.IFF_UP | unix.IFF_LOOPBACK | unix.IFF_RUNNING)
			if err := unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, ifr); err != nil {
				t.Errorf("lo up: %v", err)
				return
			}
		}
		fn()
	}()
	<-done
}

// capture is an AF_PACKET socket on the loopback of the current namespace.
type capture struct{ fd int }

func openCapture(t *testing.T) *capture {
	t.Helper()
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(htons(unix.ETH_P_ALL)))
	if err != nil {
		t.Fatalf("packet socket: %v", err)
	}
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ALL), Ifindex: 1}); err != nil {
		t.Fatalf("bind: %v", err)
	}
	tv := unix.NsecToTimeval(int64(20 * time.Millisecond))
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		t.Fatalf("timeout: %v", err)
	}
	return &capture{fd: fd}
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// drain returns the IPv4 datagrams seen since the last call. Egress clones
// appear twice on loopback, leaving and arriving; ingress clones only arrive.
func (c *capture) drain(ingress bool) [][]byte {
	var out [][]byte
	buf := make([]byte, 65536)
	for {
		n, from, err := unix.Recvfrom(c.fd, buf, 0)
		if err != nil {
			return out
		}
		ll, ok := from.(*unix.SockaddrLinklayer)
		if !ok || n < 14 {
			continue
		}
		outgoing := ll.Pkttype == unix.PACKET_OUTGOING
		if outgoing == ingress {
			continue
		}
		out = append(out, append([]byte(nil), buf[14:n]...))
	}
}

func (c *capture) close() { _ = unix.Close(c.fd) }

// runAll returns every packet a program emits for one input, in order: the
// clones, then the skb itself unless it was dropped.
func runAll(t *testing.T, prog *ebpf.Program, c *capture, pkt []byte, ingress bool, what string) [][]byte {
	t.Helper()
	c.drain(ingress)
	ret, out := runProgram(t, prog, pkt)
	got := c.drain(ingress)
	switch ret {
	case VerdictDrop:
	case uint32(VerdictPass & 0xffffffff):
		ip := out[14:]
		if len(ip) >= 4 {
			if l := int(ip[2])<<8 | int(ip[3]); l >= 20 && l <= len(ip) {
				ip = ip[:l]
			}
		}
		got = append(got, ip)
	default:
		t.Fatalf("%s: verdict %#x", what, ret)
	}
	return got
}

// corrupts reports whether a strategy draws random values, which the
// comparison cannot reproduce byte for byte.
func corrupts(dna string) bool { return strings.Contains(dna, ":corrupt") }

func TestDifferentialLibraryStrategies(t *testing.T) {
	k := requireBPF(t)
	packets := testPackets(t)
	inNetns(t, func() {
		c := openCapture(t)
		defer c.close()
		for i, dna := range geneva.Strategies {
			for _, ingress := range []bool{false, true} {
				dir := strategy.DirectionOutbound
				if ingress {
					dir = strategy.DirectionInbound
				}
				tg := testTarget(ingress)
				tg.Kernel = k
				for name, pkt := range packets {
					// Fresh strategy and maps per packet keep gas in step.
					s, err := strategy.ParseStrategy(dna)
					if err != nil {
						t.Fatal(err)
					}
					forest := s.Outbound
					if ingress {
						forest = s.Inbound
					}
					d, err := Compile(forest, tg)
					if err != nil {
						t.Fatalf("compile %d: %v", i, err)
					}
					want := libraryApply(t, s, pkt, dir)
					coll := loadDirection(t, d, tg)
					got := runAll(t, coll.Programs["geneva_gen"], c, pkt, ingress, dna+" on "+name)
					coll.Close()
					compareOutputs(t, dna, name, ingress, got, want)
				}
			}
		}
	})
}

func compareOutputs(t *testing.T, dna, name string, ingress bool, got, want [][]byte) {
	t.Helper()
	if len(got) != len(want) {
		t.Errorf("%q on %s (ingress %v): %d outputs, want %d", dna, name, ingress, len(got), len(want))
		return
	}
	for j := range want {
		if corrupts(dna) {
			if len(got[j]) < 20 || got[j][0]>>4 != want[j][0]>>4 {
				t.Errorf("%q on %s (ingress %v) output %d: malformed %s", dna, name, ingress, j, hex.EncodeToString(got[j]))
			}
			continue
		}
		if !bytes.Equal(got[j], want[j]) && !aliasEquivalent(got[j], want[j]) {
			t.Errorf("%q on %s (ingress %v) output %d:\n got %s\nwant %s", dna, name, ingress, j,
				hex.EncodeToString(got[j]), hex.EncodeToString(want[j]))
		}
	}
}

// TestDifferentialGas sends a run of packets through one loaded program and
// one parsed strategy, so gas is consumed on both sides.
func TestDifferentialGas(t *testing.T) {
	k := requireBPF(t)
	packets := testPackets(t)
	dnas := []string{
		`[TCP:flags:PA:2]-tamper{TCP:window:replace:1}-| \/`,
		`[TCP:flags:PA:-2]-tamper{TCP:window:replace:1}-| \/`,
		`[TCP:flags:PA:0]-drop-| \/`,
		`[TCP:flags:PA:1]-duplicate-| [TCP:flags:PA:-1]-tamper{TCP:urgptr:replace:5}-| \/`,
		`[TCP:options-timestamp::3]-fragment{tcp:-1:True}-| \/`,
	}
	inNetns(t, func() {
		c := openCapture(t)
		defer c.close()
		for _, dna := range dnas {
			s, err := strategy.ParseStrategy(dna)
			if err != nil {
				t.Fatal(err)
			}
			tg := testTarget(false)
			tg.Kernel = k
			d, err := Compile(s.Outbound, tg)
			if err != nil {
				t.Fatal(err)
			}
			coll := loadDirection(t, d, tg)
			for i := range 5 {
				name := []string{"data", "abc"}[i%2]
				want := libraryApply(t, s, packets[name], strategy.DirectionOutbound)
				got := runAll(t, coll.Programs["geneva_gen"], c, packets[name], false, dna)
				compareOutputs(t, dna, name, false, got, want)
			}
			coll.Close()
		}
	})
}

// TestSleepSetsDeliveryTime checks that a sleeping tree hands the last
// output to the qdisc with a delivery time the sum of its delays ahead.
func TestSleepSetsDeliveryTime(t *testing.T) {
	k := requireBPF(t)
	s, err := strategy.ParseStrategy(`[TCP:flags:PA]-sleep{0.25}(sleep{0.25}(tamper{TCP:window:replace:1},),)-| \/`)
	if err != nil {
		t.Fatal(err)
	}
	tg := testTarget(false)
	tg.Kernel = k
	d, err := Compile(s.Outbound, tg)
	if err != nil {
		t.Fatal(err)
	}
	if !d.Delay {
		t.Fatal("compiled direction does not report a delay")
	}
	coll := loadDirection(t, d, tg)
	pkt := testPackets(t)["abc"]
	frame := append([]byte{2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x08, 0x00}, pkt...)
	var ctxIn, ctxOut [48]uint32
	var now unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &now); err != nil {
		t.Fatal(err)
	}
	ret, err := coll.Programs["geneva_gen"].Run(&ebpf.RunOptions{
		Data: frame, DataOut: make([]byte, 4096), Context: ctxIn, ContextOut: &ctxOut,
	})
	if err != nil {
		t.Fatal(err)
	}
	if ret != uint32(VerdictPass&0xffffffff) {
		t.Fatalf("verdict %#x", ret)
	}
	tstamp := int64(ctxOut[skbTstamp/4]) | int64(ctxOut[skbTstamp/4+1])<<32
	ahead := time.Duration(tstamp - now.Nano())
	if ahead < 400*time.Millisecond || ahead > 600*time.Millisecond {
		t.Fatalf("delivery time %v ahead, want about 500ms", ahead)
	}
}

// TestInboundOutputsKeepOrder pins that several inbound outputs all leave as
// ingress clones, in the library's order, and the skb itself is dropped: the
// skb would otherwise reach the stack ahead of the queued clones.
func TestInboundOutputsKeepOrder(t *testing.T) {
	k := requireBPF(t)
	pkt := testPackets(t)["ack"]
	const dna = `\/ [TCP:flags:A]-tamper{TCP:window:replace:1}-| [TCP:flags:A]-tamper{TCP:window:replace:2}-|`
	inNetns(t, func() {
		c := openCapture(t)
		defer c.close()
		s, err := strategy.ParseStrategy(dna)
		if err != nil {
			t.Fatal(err)
		}
		tg := testTarget(true)
		tg.Kernel = k
		d, err := Compile(s.Inbound, tg)
		if err != nil {
			t.Fatal(err)
		}
		coll := loadDirection(t, d, tg)
		defer coll.Close()
		c.drain(true)
		ret, _ := runProgram(t, coll.Programs["geneva_gen"], pkt)
		if ret != VerdictDrop {
			t.Fatalf("verdict %#x, want drop", ret)
		}
		got := c.drain(true)
		if len(got) != 2 {
			t.Fatalf("%d outputs, want 2", len(got))
		}
		for i, g := range got {
			ihl := int(g[0]&0xf) * 4
			if w := int(g[ihl+14])<<8 | int(g[ihl+15]); w != i+1 {
				t.Errorf("output %d has window %d, want %d", i, w, i+1)
			}
		}
		compareOutputs(t, dna, "ack", true, got, libraryApply(t, s, pkt, strategy.DirectionInbound))
	})
}

// TestInboundUnsentOutputsPassOriginal pins that when no inbound clone can
// be sent, the original packet goes up the stack, restored from the
// outputs that overwrote the skb, instead of being dropped.
func TestInboundUnsentOutputsPassOriginal(t *testing.T) {
	k := requireBPF(t)
	pkt := testPackets(t)["ack"]
	const dna = `\/ [TCP:flags:A]-tamper{TCP:window:replace:1}-| [TCP:flags:A]-tamper{TCP:window:replace:2}-|`
	inNetnsLo(t, false, func() {
		s, err := strategy.ParseStrategy(dna)
		if err != nil {
			t.Fatal(err)
		}
		tg := testTarget(true)
		tg.Kernel = k
		d, err := Compile(s.Inbound, tg)
		if err != nil {
			t.Fatal(err)
		}
		coll := loadDirection(t, d, tg)
		defer coll.Close()
		ret, out := runProgram(t, coll.Programs["geneva_gen"], pkt)
		if ret != uint32(VerdictPass&0xffffffff) {
			t.Fatalf("verdict %#x, want pass", ret)
		}
		if !bytes.Equal(out[14:14+len(pkt)], pkt) {
			t.Fatalf("passed packet differs from the original:\n got %x\nwant %x", out[14:14+len(pkt)], pkt)
		}
		var per [][]byte
		if err := coll.Maps[string(StatsMap)].Lookup(uint32(0), &per); err != nil {
			t.Fatal(err)
		}
		var failed, errs uint64
		for _, b := range per {
			failed += binary.NativeEndian.Uint64(b[8*StatCloneFailed:])
			errs += binary.NativeEndian.Uint64(b[8*StatErrors:])
		}
		if failed != 2 || errs != 1 {
			t.Fatalf("clone failures %d errors %d, want 2 and 1", failed, errs)
		}
	})
}
