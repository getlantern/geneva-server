package bpfc

import (
	"encoding/binary"
	"testing"

	"github.com/cilium/ebpf"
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
	pk := testPackets(t)
	client, server := []byte{10, 0, 0, 1}, []byte{10, 0, 0, 2}
	// Generation 1 drops what it matches in both directions, so a DROP
	// verdict shows the packet reached it.
	r := newDispatchRig(t, k, map[uint32]string{
		1: `[TCP:flags:PA]-drop-| \/ [TCP:flags:A]-drop-|`,
	})
	const drop = uint32(VerdictDrop)
	pass := uint32(VerdictPass & 0xffffffff)

	// Nothing active: the SYN passes and no flow is recorded.
	if got := r.run(t, pk["syn"], true); got != pass {
		t.Fatalf("SYN with nothing active: verdict %#x", got)
	}
	if _, _, ok := r.flow(t, client, server, 40000, 443); ok {
		t.Fatal("flow recorded with nothing active")
	}
	if got := r.run(t, pk["ack"], true); got != pass {
		t.Fatalf("untracked ACK: verdict %#x", got)
	}

	// Activation assigns the next connection.
	r.setActive(t, 1)
	if got := r.run(t, pk["syn"], true); got != pass {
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

	// A new active generation keeps the flow pinned, retransmitted SYN
	// included; generation 2 has no program, so its flows pass.
	r.setActive(t, 2)
	r.run(t, pk["syn"], true)
	if gen, _, _ := r.flow(t, client, server, 40000, 443); gen != 1 {
		t.Fatalf("retransmitted SYN moved the flow to generation %d", gen)
	}
	if got := r.run(t, pk["ack"], true); got != drop {
		t.Fatalf("pinned flow: verdict %#x", got)
	}
	// A SYN with a new ISN is a new connection on the same tuple.
	r.run(t, withSeq(pk["syn"], 9999), true)
	if gen, _, _ := r.flow(t, client, server, 40000, 443); gen != 2 {
		t.Fatalf("new SYN: generation %d", gen)
	}
	if got := r.run(t, pk["ack"], true); got != pass {
		t.Fatalf("flow of a generation without a program: verdict %#x", got)
	}

	// Closing bits.
	fin := testPacket(t, "FA", nil, nil)
	r.run(t, fin, true)
	r.run(t, reply(testPacket(t, "R", nil, nil)), false)
	if _, flags, _ := r.flow(t, client, server, 40000, 443); flags != FlowFINClient|FlowRST {
		t.Fatalf("flags %#x", flags)
	}
	// A SYN after close opens a new connection even with the old ISN.
	r.setActive(t, 1)
	r.run(t, withSeq(pk["syn"], 9999), true)
	if gen, flags, _ := r.flow(t, client, server, 40000, 443); gen != 1 || flags != 0 {
		t.Fatalf("SYN after close: gen %d flags %#x", gen, flags)
	}
	// Deactivation removes a stale entry on the next SYN.
	r.setActive(t, 0)
	r.run(t, withSeq(pk["syn"], 5), true)
	if _, _, ok := r.flow(t, client, server, 40000, 443); ok {
		t.Fatal("SYN with nothing active kept the old entry")
	}

	// Censor counts: every inbound packet on the port.
	c := r.counters(t, CensorMap, NumCensorEvents)
	want := map[int]uint64{CensorSYN: 6, CensorACKOnly: 4, CensorFIN: 1}
	for ev := range NumCensorEvents {
		if c[ev] != want[ev] {
			t.Errorf("censor event %d: %d, want %d (all %v)", ev, c[ev], want[ev], c)
		}
	}
	d := r.counters(t, DispatchMap, NumDispatchStats)
	if d[DispatchAssigned] != 3 || d[DispatchNoProgram] != 4 || d[DispatchUntracked] != 1 {
		t.Errorf("dispatch counters %v", d)
	}
}
