package bpfc

import (
	"bytes"
	"encoding/binary"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/getlantern/geneva/strategy"
)

// dispatchRig is both dispatchers with their maps, and generation programs
// in the prog arrays.
type dispatchRig struct {
	coll *ebpf.Collection
}

func newDispatchRig(t *testing.T, k Kernel, gens map[uint32]string) *dispatchRig {
	t.Helper()
	maps := map[string]*ebpf.MapSpec{
		string(FlowMap):     FlowSpec(1024),
		string(ConfigMap):   ConfigSpec(),
		string(ProgsInMap):  ProgsSpec(true),
		string(ProgsOutMap): ProgsSpec(false),
		string(CensorMap):   CensorSpec(),
		string(DispatchMap): DispatchSpec(),
		string(CanaryMap):   CanarySpec(),
		string(GasMap):      GasSpec(),
		string(StatsMap):    StatsSpec(),
	}
	progs := map[string]*ebpf.ProgramSpec{}
	for _, in := range []bool{false, true} {
		tg := testTarget(in)
		tg.Kernel = k
		if maps[string(ScratchMap)] == nil {
			s, err := ScratchSpec(tg.Layout)
			if err != nil {
				t.Fatal(err)
			}
			maps[string(ScratchMap)] = s
		}
		d, err := Dispatcher(DispatcherConfig{Target: tg, Port: 443, Canary: true})
		if err != nil {
			t.Fatal(err)
		}
		progs[d.Name] = d
		for gen, dna := range gens {
			s, err := strategy.ParseStrategy(dna)
			if err != nil {
				t.Fatal(err)
			}
			f := s.Outbound
			if in {
				f = s.Inbound
			}
			dir, err := Compile(f, tg)
			if err != nil {
				t.Fatal(err)
			}
			ps, err := dir.ProgramSpec(genProgName(gen, in), d.AttachType)
			if err != nil {
				t.Fatal(err)
			}
			progs[ps.Name] = ps
		}
	}
	coll, err := ebpf.NewCollectionWithOptions(&ebpf.CollectionSpec{Maps: maps, Programs: progs},
		ebpf.CollectionOptions{Programs: ebpf.ProgramOptions{LogSizeStart: 1 << 20}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { coll.Close() })
	for gen := range gens {
		for _, in := range []bool{false, true} {
			m := coll.Maps[string(ProgsOutMap)]
			if in {
				m = coll.Maps[string(ProgsInMap)]
			}
			if err := m.Put(gen, coll.Programs[genProgName(gen, in)]); err != nil {
				t.Fatal(err)
			}
		}
	}
	return &dispatchRig{coll: coll}
}

func genProgName(gen uint32, in bool) string {
	return "gen_" + itoa(int(gen)) + "_" + dirName(in)
}

func (r *dispatchRig) setActive(t *testing.T, gen uint32) {
	t.Helper()
	v := make([]byte, ConfigValueSize)
	binary.NativeEndian.PutUint32(v, gen)
	if err := r.coll.Maps[string(ConfigMap)].Put(uint32(0), v); err != nil {
		t.Fatal(err)
	}
}

func (r *dispatchRig) run(t *testing.T, pkt []byte, in bool) uint32 {
	t.Helper()
	name := "geneva_disp_out"
	if in {
		name = "geneva_disp_in"
	}
	ret, _ := runProgram(t, r.coll.Programs[name], pkt)
	return ret
}

func (r *dispatchRig) flow(t *testing.T, client, server []byte, cport, sport uint16) (gen, flags uint32, ok bool) {
	t.Helper()
	k := make([]byte, FlowKeySize)
	copy(k[0:4], client)
	copy(k[4:8], server)
	binary.BigEndian.PutUint16(k[8:], cport)
	binary.BigEndian.PutUint16(k[10:], sport)
	v := make([]byte, FlowValueSize)
	if err := r.coll.Maps[string(FlowMap)].Lookup(k, v); err != nil {
		return 0, 0, false
	}
	return binary.NativeEndian.Uint32(v[FlowGen:]), binary.NativeEndian.Uint32(v[FlowFlags:]), true
}

// age moves a flow's last packet back by d.
func (r *dispatchRig) age(t *testing.T, client, server []byte, cport, sport uint16, d time.Duration) {
	t.Helper()
	k := make([]byte, FlowKeySize)
	copy(k[0:4], client)
	copy(k[4:8], server)
	binary.BigEndian.PutUint16(k[8:], cport)
	binary.BigEndian.PutUint16(k[10:], sport)
	m := r.coll.Maps[string(FlowMap)]
	v := make([]byte, FlowValueSize)
	if err := m.Lookup(k, v); err != nil {
		t.Fatal(err)
	}
	seen := binary.NativeEndian.Uint64(v[FlowLastSeen:])
	binary.NativeEndian.PutUint64(v[FlowLastSeen:], seen-uint64(d))
	if err := m.Put(k, v); err != nil {
		t.Fatal(err)
	}
}

func (r *dispatchRig) counters(t *testing.T, m MapRef, n int) []uint64 {
	t.Helper()
	var per [][]byte
	if err := r.coll.Maps[string(m)].Lookup(uint32(0), &per); err != nil {
		t.Fatal(err)
	}
	out := make([]uint64, n)
	for _, b := range per {
		for i := range out {
			out[i] += binary.NativeEndian.Uint64(b[8*i:])
		}
	}
	return out
}

// reply turns a client packet into the server's: addresses and ports
// swapped. Checksums are not fixed; the dispatcher does not read them.
func reply(pkt []byte) []byte {
	p := append([]byte(nil), pkt...)
	ihl := int(p[0]&0xf) * 4
	for i := range 4 {
		p[12+i], p[16+i] = p[16+i], p[12+i]
	}
	for i := range 2 {
		p[ihl+i], p[ihl+2+i] = p[ihl+2+i], p[ihl+i]
	}
	return p
}

func withSeq(pkt []byte, seq uint32) []byte {
	p := append([]byte(nil), pkt...)
	binary.BigEndian.PutUint32(p[int(p[0]&0xf)*4+4:], seq)
	return p
}

func TestDispatcher(t *testing.T) {
	k := requireBPF(t)
	// In a fresh namespace 10.0.0.2 has no route, so the kernel would not
	// forward the SYN: it counts as local.
	inNetns(t, func() { testDispatcher(t, k) })
}

func testDispatcher(t *testing.T, k Kernel) {
	pk := testPackets(t)
	client, server := []byte{10, 0, 0, 1}, []byte{10, 0, 0, 2}
	// Generation 1 drops what it matches in both directions, so a DROP
	// verdict shows the packet reached it.
	r := newDispatchRig(t, k, map[uint32]string{
		1: `[TCP:flags:PA]-drop-| \/ [TCP:flags:A]-drop-|`,
	})
	const drop = uint32(VerdictDrop)
	pass := uint32(VerdictPass & 0xffffffff)

	// Nothing active: the SYN passes and its connection is recorded as
	// pass-through, so it stays untouched after an activation.
	if got := r.run(t, pk["syn"], true); got != pass {
		t.Fatalf("SYN with nothing active: verdict %#x", got)
	}
	if gen, _, ok := r.flow(t, client, server, 40000, 443); !ok || gen != 0 {
		t.Fatalf("SYN with nothing active: gen %d ok %v", gen, ok)
	}
	r.setActive(t, 1)
	r.run(t, pk["syn"], true)
	if gen, _, _ := r.flow(t, client, server, 40000, 443); gen != 0 {
		t.Fatalf("SYN retransmitted across activation moved to generation %d", gen)
	}
	if got := r.run(t, pk["ack"], true); got != pass {
		t.Fatalf("pass-through flow: verdict %#x", got)
	}
	// A SYN with another ISN does not replace a live entry...
	r.run(t, withSeq(pk["syn"], 2000), true)
	if gen, _, _ := r.flow(t, client, server, 40000, 443); gen != 0 {
		t.Fatalf("SYN with a new ISN replaced a live entry: generation %d", gen)
	}
	// A last packet stamped after the dispatcher read the clock (another
	// CPU) is not a flow silent for ages.
	r.age(t, client, server, 40000, 443, -time.Hour)
	r.run(t, withSeq(pk["syn"], 3000), true)
	if gen, _, _ := r.flow(t, client, server, 40000, 443); gen != 0 {
		t.Fatalf("SYN with a new ISN replaced an entry stamped ahead of the clock: generation %d", gen)
	}
	// ...but does once the flow has been silent long enough.
	r.age(t, client, server, 40000, 443, FlowReuseAfter+time.Second)
	if got := r.run(t, withSeq(pk["syn"], 2000), true); got != pass {
		t.Fatalf("SYN: verdict %#x", got)
	}
	gen, flags, ok := r.flow(t, client, server, 40000, 443)
	if !ok || gen != 1 || flags != 0 {
		t.Fatalf("flow after SYN: gen %d flags %#x ok %v", gen, flags, ok)
	}
	if got := r.run(t, pk["ack"], true); got != drop {
		t.Fatalf("inbound ACK of the flow: verdict %#x", got)
	}
	if got := r.run(t, reply(pk["data"]), false); got != drop {
		t.Fatalf("outbound data of the flow: verdict %#x", got)
	}
	if got := r.run(t, reply(pk["ack"]), false); got != pass {
		t.Fatalf("outbound ACK of the flow: verdict %#x", got)
	}
	// Another port is never touched.
	other := append([]byte(nil), pk["ack"]...)
	binary.BigEndian.PutUint16(other[22:], 8443)
	if got := r.run(t, other, true); got != pass {
		t.Fatalf("other port: verdict %#x", got)
	}

	// A new active generation keeps the flow pinned: a retransmitted SYN,
	// and a SYN with another ISN on the live connection.
	r.setActive(t, 2)
	r.run(t, withSeq(pk["syn"], 2000), true)
	r.run(t, withSeq(pk["syn"], 9999), true)
	if gen, _, _ := r.flow(t, client, server, 40000, 443); gen != 1 {
		t.Fatalf("SYN moved the flow to generation %d", gen)
	}
	if got := r.run(t, pk["ack"], true); got != drop {
		t.Fatalf("pinned flow: verdict %#x", got)
	}

	// An RST followed by more traffic was not a reset.
	r.run(t, testPacket(t, "R", nil, nil), true)
	if _, flags, _ := r.flow(t, client, server, 40000, 443); flags != FlowRST {
		t.Fatalf("flags after RST %#x", flags)
	}
	r.run(t, reply(pk["ack"]), false)
	if _, flags, _ := r.flow(t, client, server, 40000, 443); flags != 0 {
		t.Fatalf("flags after traffic following an RST %#x", flags)
	}

	// Closing bits, then a new connection on the tuple.
	r.run(t, testPacket(t, "FA", nil, nil), true)
	r.run(t, reply(testPacket(t, "R", nil, nil)), false)
	if _, flags, _ := r.flow(t, client, server, 40000, 443); flags != FlowFINClient|FlowRST {
		t.Fatalf("flags %#x", flags)
	}
	r.run(t, withSeq(pk["syn"], 9999), true)
	if gen, flags, _ := r.flow(t, client, server, 40000, 443); gen != 2 || flags != 0 {
		t.Fatalf("SYN after close: gen %d flags %#x", gen, flags)
	}
	// Generation 2 has no program, so its flows pass.
	if got := r.run(t, pk["ack"], true); got != pass {
		t.Fatalf("flow of a generation without a program: verdict %#x", got)
	}
	// With nothing active, a new connection after a close is pass-through.
	r.setActive(t, 0)
	r.run(t, reply(testPacket(t, "R", nil, nil)), false)
	r.run(t, withSeq(pk["syn"], 5), true)
	if gen, _, ok := r.flow(t, client, server, 40000, 443); !ok || gen != 0 {
		t.Fatalf("SYN after close with nothing active: gen %d ok %v", gen, ok)
	}

	// The canary ring holds the first sample of a tracked packet: the SYN
	// that was assigned generation 1.
	rd, err := ringbuf.NewReader(r.coll.Maps[string(CanaryMap)])
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rd.Close() }()
	rd.SetDeadline(time.Now().Add(time.Second))
	rec, err := rd.Read()
	if err != nil {
		t.Fatal(err)
	}
	syn := withSeq(pk["syn"], 2000)
	n := binary.NativeEndian.Uint32(rec.RawSample[0:])
	dir := binary.NativeEndian.Uint32(rec.RawSample[4:])
	if int(n) != min(len(syn), CanarySampleBytes) || dir != 0 ||
		!bytes.Equal(rec.RawSample[8:8+n], syn[:n]) {
		t.Fatalf("canary sample: len %d dir %d % x", n, dir, rec.RawSample[8:8+n])
	}

	// Censor counts: every inbound packet on the port.
	c := r.counters(t, CensorMap, NumCensorEvents)
	want := map[int]uint64{CensorSYN: 9, CensorACKOnly: 4, CensorFIN: 1, CensorRST: 1}
	for ev := range NumCensorEvents {
		if c[ev] != want[ev] {
			t.Errorf("censor event %d: %d, want %d (all %v)", ev, c[ev], want[ev], c)
		}
	}
	d := r.counters(t, DispatchMap, NumDispatchStats)
	if d[DispatchAssigned] != 2 || d[DispatchNoProgram] != 3 || d[DispatchUntracked] != 6 {
		t.Errorf("dispatch counters %v", d)
	}
}

// TestOutcomeCounts pins that a single output counts as tampered only when
// its bytes differ from the input.
func TestOutcomeCounts(t *testing.T) {
	k := requireBPF(t)
	pk := testPackets(t)
	for _, tc := range []struct {
		dna                 string
		unchanged, tampered uint64
	}{
		// The inbound SYN matches nothing. The outbound ACK's flags are
		// already A, so the first copy ends up identical.
		{`[TCP:flags:A]-tamper{TCP:flags:replace:A}-| \/`, 2, 0},
		{`[TCP:flags:A]-tamper{TCP:flags:replace:R}-| \/`, 1, 1},
	} {
		inNetns(t, func() {
			r := newDispatchRig(t, k, map[uint32]string{1: tc.dna})
			r.setActive(t, 1)
			r.run(t, pk["syn"], true)
			r.run(t, reply(pk["ack"]), false)
			s := r.counters(t, StatsMap, NumStats)
			if s[StatUnchanged] != tc.unchanged || s[StatTampered] != tc.tampered {
				t.Errorf("%s: unchanged %d tampered %d, want %d and %d", tc.dna,
					s[StatUnchanged], s[StatTampered], tc.unchanged, tc.tampered)
			}
		})
	}
}

// TestDispatcherSkipsForwardedSYN pins that on a host that forwards, a SYN
// for the port addressed to another host is not assigned a generation.
func TestDispatcherSkipsForwardedSYN(t *testing.T) {
	k := requireBPF(t)
	pk := testPackets(t)
	client, server := []byte{10, 0, 0, 1}, []byte{10, 0, 0, 2}
	inNetns(t, func() {
		if err := os.WriteFile("/proc/sys/net/ipv4/conf/all/forwarding", []byte("1"), 0o600); err != nil {
			t.Fatal(err)
		}
		// 10.0.0.2 is routed, not local: the SYN would be forwarded.
		if out, err := exec.Command("ip", "route", "add", "10.0.0.0/24", "dev", "lo").CombinedOutput(); err != nil {
			t.Fatalf("ip route: %v: %s", err, out)
		}
		r := newDispatchRig(t, k, map[uint32]string{1: `[TCP:flags:A]-drop-| \/`})
		r.setActive(t, 1)
		r.run(t, pk["syn"], true)
		if _, _, ok := r.flow(t, client, server, 40000, 443); ok {
			t.Fatal("forwarded SYN assigned")
		}
		if out, err := exec.Command("ip", "addr", "add", "10.0.0.2/32", "dev", "lo").CombinedOutput(); err != nil {
			t.Fatalf("ip addr: %v: %s", err, out)
		}
		r.run(t, pk["syn"], true)
		if gen, _, ok := r.flow(t, client, server, 40000, 443); !ok || gen != 1 {
			t.Fatalf("local SYN: gen %d ok %v", gen, ok)
		}
	})
}
