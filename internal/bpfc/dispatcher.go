package bpfc

import (
	"encoding/binary"
	"fmt"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
)

// Maps the dispatchers use besides the shared scratch map.
const (
	FlowMap       MapRef = "geneva_flows"
	ConfigMap     MapRef = "geneva_config"
	ProgsInMap    MapRef = "geneva_progs_in"
	ProgsOutMap   MapRef = "geneva_progs_out"
	CensorMap     MapRef = "geneva_censor"
	CanaryMap     MapRef = "geneva_canary"
	DispatchMap   MapRef = "geneva_dispatch"
	MaxGeneration        = 0x0fff
)

// Flow table entry layout.
const (
	FlowKeySize   = 12 // client IPv4, server IPv4, client port, server port (network order)
	FlowValueSize = 24
	FlowGen       = 0  // u32 generation; 0 passes the flow through
	FlowISN       = 4  // u32 client initial sequence number
	FlowFlags     = 8  // u32 FlowFIN* bits
	FlowLastSeen  = 16 // u64 CLOCK_MONOTONIC ns of the last packet
)

// Flow flags.
const (
	FlowFINClient = 1 << 0
	FlowFINServer = 1 << 1
	FlowRST       = 1 << 2
)

// FlowReuseAfter is how long a flow must be silent before a SYN with
// another ISN may replace its entry. It matches how long a half-closed
// flow is kept.
const FlowReuseAfter = 2 * time.Minute

// Config map layout: one u32 holding the generation new flows get.
const ConfigValueSize = 8

// Censor events, in the order of the per-CPU counters in CensorMap. They
// follow internal/censor's classification.
const (
	CensorRST = iota
	CensorSYN
	CensorFIN
	CensorData
	CensorACKOnly
	CensorFragment
	CensorUndecodable
	NumCensorEvents
)

// Dispatcher counters, per CPU in DispatchMap.
const (
	DispatchUntracked     = iota // a packet on the port with no flow entry
	DispatchAssigned             // a flow assigned a generation
	DispatchNoProgram            // a flow whose generation has no program
	DispatchCanaryDropped        // a canary sample the ring buffer had no room for
	NumDispatchStats
)

// Canary samples: the direction, the captured length and the first bytes
// of the IPv4 datagram.
const (
	CanarySampleBytes = 120
	CanaryRecordSize  = 8 + CanarySampleBytes
	CanaryRingSize    = 256 << 10
)

// DispatcherConfig selects what a dispatcher handles.
type DispatcherConfig struct {
	Target Target
	// Port is the proxy's TCP port: the destination port inbound and the
	// source port outbound.
	Port uint16
	// Canary samples headers of tracked flows for the canary pool.
	Canary bool
}

// Dispatcher stack layout.
const (
	dsKey    = -8   // u32 map key
	dsHdr    = -48  // 20 bytes of IPv4 header, then 20 of TCP
	dsFlowK  = -64  // flow key
	dsFlowV  = -96  // flow value
	dsOld    = -72  // u64 generation and ISN of the entry a SYN may replace
	dsSample = -232 // canary record
	dsFib    = -320 // struct bpf_fib_lookup (64 bytes)
)

// bpf_fib_lookup results that mean the kernel delivers the packet locally:
// the route is not unicast (a local address), or the device does not
// forward at all.
const (
	fibNotForwarded = 4 // BPF_FIB_LKUP_RET_NOT_FWDED
	fibFwdDisabled  = 5 // BPF_FIB_LKUP_RET_FWD_DISABLED
)

// Dispatcher builds the program attached at one hook. It passes the clones
// generation programs emit, counts inbound censor events, assigns new flows
// to the active generation on the client's SYN, and tail-calls the
// program of the flow's generation. Anything else passes untouched.
func Dispatcher(c DispatcherConfig) (*ebpf.ProgramSpec, error) {
	t := c.Target
	if t.L2 < 0 || t.L2 > 64 {
		return nil, fmt.Errorf("link-layer header length %d", t.L2)
	}
	in := t.Ingress
	l2 := int32(t.L2)
	var ins asm.Instructions
	emit := func(i ...asm.Instruction) { ins = append(ins, i...) }
	pass := "pass"
	labels := 0
	censor := func(ev int) asm.Instructions { return perCPUAdd(CensorMap, ev, &labels) }
	dispatchStat := func(i int) asm.Instructions { return perCPUAdd(DispatchMap, i, &labels) }

	emit(asm.Mov.Reg(asm.R6, asm.R1))

	// Clones re-enter the hook carrying the tag.
	emit(
		asm.LoadMem(asm.R1, asm.R6, skbTCIndex, asm.Word),
		asm.JNE.Imm(asm.R1, CloneTag, "not_clone"),
		asm.Mov.Imm(asm.R1, 0),
		asm.StoreMem(asm.R6, skbTCIndex, asm.R1, asm.Word),
	)
	if !in {
		// The clone left through dev_queue_xmit, which cleared the delivery
		// time the generation program could have set; it re-enters on the
		// same CPU while that program waits in bpf_clone_redirect.
		emit(
			asm.FnGetSmpProcessorId.Call(),
			asm.StoreMem(asm.RFP, dsKey, asm.R0, asm.Word),
			asm.LoadMapPtr(asm.R1, 0).WithReference(string(ScratchMap)),
			asm.Mov.Reg(asm.R2, asm.RFP),
			asm.Add.Imm(asm.R2, dsKey),
			asm.FnMapLookupElem.Call(),
			asm.JEq.Imm(asm.R0, 0, pass),
			asm.LoadMem(asm.R7, asm.R0, int16(t.Layout.Meta().Base+mCloneDelay), asm.DWord),
			asm.JEq.Imm(asm.R7, 0, pass),
			asm.FnKtimeGetNs.Call(),
			asm.Add.Reg(asm.R0, asm.R7),
			asm.Mov.Reg(asm.R1, asm.R6),
			asm.Mov.Reg(asm.R2, asm.R0),
			asm.Mov.Imm(asm.R3, bpfClockMono),
			asm.FnSkbSetTstamp.Call(),
		)
	}
	emit(asm.Ja.Label(pass))

	// IPv4 only.
	var proto [2]byte
	binary.BigEndian.PutUint16(proto[:], 0x0800)
	emit(
		asm.LoadMem(asm.R1, asm.R6, skbProtocol, asm.Word).WithSymbol("not_clone"),
		asm.JNE.Imm(asm.R1, int32(binary.NativeEndian.Uint16(proto[:])), pass),
		// The first 20 bytes of the IPv4 header.
		asm.Mov.Reg(asm.R1, asm.R6),
		asm.Mov.Imm(asm.R2, l2),
		asm.Mov.Reg(asm.R3, asm.RFP),
		asm.Add.Imm(asm.R3, dsHdr),
		asm.Mov.Imm(asm.R4, 20),
		asm.FnSkbLoadBytes.Call(),
		asm.JNE.Imm(asm.R0, 0, pass),
		asm.LoadMem(asm.R1, asm.RFP, dsHdr, asm.Byte),
		asm.Mov.Reg(asm.R7, asm.R1),
		asm.And.Imm(asm.R7, 0x0f),
		asm.LSh.Imm(asm.R7, 2), // r7 = IP header length
		asm.RSh.Imm(asm.R1, 4),
		asm.JNE.Imm(asm.R1, 4, pass),
		asm.JLT.Imm(asm.R7, 20, pass),
		asm.LoadMem(asm.R1, asm.RFP, dsHdr+9, asm.Byte),
		asm.JNE.Imm(asm.R1, 6, pass),
	)
	// A fragment past the first carries no TCP header.
	emit(
		asm.LoadMem(asm.R1, asm.RFP, dsHdr+6, asm.Half),
		asm.HostTo(asm.BE, asm.R1, asm.Half),
		asm.And.Imm(asm.R1, 0x1fff),
	)
	if in {
		emit(asm.JEq.Imm(asm.R1, 0, "first_fragment"))
		emit(censor(CensorFragment)...)
		emit(asm.Ja.Label(pass))
		emit(asm.Mov.Imm(asm.R0, 0).WithSymbol("first_fragment"))
	} else {
		emit(asm.JNE.Imm(asm.R1, 0, pass))
	}

	// r8 = bytes of the datagram present: the total length, or what arrived
	// if that is less or the field is zero.
	emit(
		asm.LoadMem(asm.R8, asm.R6, skbLen, asm.Word),
		asm.Sub.Imm(asm.R8, l2),
		asm.LoadMem(asm.R1, asm.RFP, dsHdr+2, asm.Half),
		asm.HostTo(asm.BE, asm.R1, asm.Half),
		asm.JEq.Imm(asm.R1, 0, "len_done"),
		asm.JGT.Reg(asm.R1, asm.R8, "len_done"),
		asm.Mov.Reg(asm.R8, asm.R1),
		asm.Mov.Reg(asm.R8, asm.R8).WithSymbol("len_done"),
	)

	// The ports, then the rest of the TCP header.
	emit(
		asm.JGT.Imm(asm.R7, 60, pass),
		asm.Mov.Reg(asm.R1, asm.R7),
		asm.Add.Imm(asm.R1, 4),
		asm.JGT.Reg(asm.R1, asm.R8, pass),
		asm.Mov.Reg(asm.R1, asm.R6),
		asm.Mov.Reg(asm.R2, asm.R7),
		asm.Add.Imm(asm.R2, l2),
		asm.Mov.Reg(asm.R3, asm.RFP),
		asm.Add.Imm(asm.R3, dsHdr+20),
		asm.Mov.Imm(asm.R4, 4),
		asm.FnSkbLoadBytes.Call(),
		asm.JNE.Imm(asm.R0, 0, pass),
	)
	portOff := int16(dsHdr + 20) // source port
	if in {
		portOff += 2
	}
	var port [2]byte
	binary.BigEndian.PutUint16(port[:], c.Port)
	emit(
		asm.LoadMem(asm.R1, asm.RFP, portOff, asm.Half),
		asm.JNE.Imm(asm.R1, int32(binary.NativeEndian.Uint16(port[:])), pass),
	)
	undecodable := pass
	if in {
		undecodable = "undecodable"
	}
	emit(
		asm.Mov.Reg(asm.R1, asm.R7),
		asm.Add.Imm(asm.R1, 20),
		asm.JGT.Reg(asm.R1, asm.R8, undecodable),
		asm.Mov.Reg(asm.R1, asm.R6),
		asm.Mov.Reg(asm.R2, asm.R7),
		asm.Add.Imm(asm.R2, l2),
		asm.Mov.Reg(asm.R3, asm.RFP),
		asm.Add.Imm(asm.R3, dsHdr+20),
		asm.Mov.Imm(asm.R4, 20),
		asm.FnSkbLoadBytes.Call(),
		asm.JNE.Imm(asm.R0, 0, undecodable),
		// r9 = TCP flags
		asm.LoadMem(asm.R9, asm.RFP, dsHdr+20+13, asm.Byte),
	)
	if in {
		// The censor's view: every inbound packet on the port lands in one
		// bucket, by internal/censor's precedence.
		emit(
			asm.LoadMem(asm.R1, asm.RFP, dsHdr+20+12, asm.Byte),
			asm.RSh.Imm(asm.R1, 4),
			asm.LSh.Imm(asm.R1, 2), // TCP header length
			asm.JLT.Imm(asm.R1, 20, "undecodable"),
			asm.Add.Reg(asm.R1, asm.R7),
			asm.JGT.Reg(asm.R1, asm.R8, "undecodable"),
			asm.Mov.Reg(asm.R2, asm.R9),
			asm.And.Imm(asm.R2, 0x04),
			asm.JNE.Imm(asm.R2, 0, "c_rst"),
			asm.Mov.Reg(asm.R2, asm.R9),
			asm.And.Imm(asm.R2, 0x02),
			asm.JNE.Imm(asm.R2, 0, "c_syn"),
			asm.Mov.Reg(asm.R2, asm.R9),
			asm.And.Imm(asm.R2, 0x01),
			asm.JNE.Imm(asm.R2, 0, "c_fin"),
			asm.JLT.Reg(asm.R1, asm.R8, "c_data"),
		)
		emit(censor(CensorACKOnly)...)
		emit(asm.Ja.Label("classified"))
		for _, e := range []struct {
			label string
			ev    int
		}{{"c_rst", CensorRST}, {"c_syn", CensorSYN}, {"c_fin", CensorFIN}, {"c_data", CensorData}} {
			cs := censor(e.ev)
			cs[0] = cs[0].WithSymbol(e.label)
			emit(cs...)
			emit(asm.Ja.Label("classified"))
		}
		cs := censor(CensorUndecodable)
		cs[0] = cs[0].WithSymbol("undecodable")
		emit(cs...)
		emit(asm.Ja.Label(pass))
		emit(asm.Mov.Imm(asm.R0, 0).WithSymbol("classified"))
	}

	// Flow key: client address and port first.
	cIP, sIP, cPort, sPort := int16(dsHdr+12), int16(dsHdr+16), int16(dsHdr+20), int16(dsHdr+22)
	if !in {
		cIP, sIP, cPort, sPort = sIP, cIP, sPort, cPort
	}
	emit(
		asm.LoadMem(asm.R1, asm.RFP, cIP, asm.Word),
		asm.StoreMem(asm.RFP, dsFlowK, asm.R1, asm.Word),
		asm.LoadMem(asm.R1, asm.RFP, sIP, asm.Word),
		asm.StoreMem(asm.RFP, dsFlowK+4, asm.R1, asm.Word),
		asm.LoadMem(asm.R1, asm.RFP, cPort, asm.Half),
		asm.StoreMem(asm.RFP, dsFlowK+8, asm.R1, asm.Half),
		asm.LoadMem(asm.R1, asm.RFP, sPort, asm.Half),
		asm.StoreMem(asm.RFP, dsFlowK+10, asm.R1, asm.Half),
		asm.LoadMapPtr(asm.R1, 0).WithReference(string(FlowMap)),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, dsFlowK),
		asm.FnMapLookupElem.Call(),
		asm.Mov.Reg(asm.R7, asm.R0), // r7 = flow entry or NULL
	)
	if in {
		// A SYN without ACK opens a connection. It gets the active
		// generation, or 0 (pass-through) while none is active, so a
		// retransmission of it keeps its treatment across an activation.
		// A SYN with another ISN replaces only an entry whose flow ended
		// or went silent: the kernel answers a SYN on a live connection
		// with a challenge ACK, so one that claims to open it again is
		// spoofed or stale, and must not move the connection.
		emit(
			asm.Mov.Reg(asm.R1, asm.R9),
			asm.And.Imm(asm.R1, 0x12),
			asm.JNE.Imm(asm.R1, 0x02, "tracked"),
			asm.JEq.Imm(asm.R7, 0, "assign"),
			asm.LoadMem(asm.R1, asm.R7, FlowGen, asm.DWord),
			asm.StoreMem(asm.RFP, dsOld, asm.R1, asm.DWord),
			asm.LoadMem(asm.R1, asm.RFP, dsOld+FlowISN, asm.Word),
			asm.LoadMem(asm.R2, asm.RFP, dsHdr+20+4, asm.Word),
			asm.JEq.Reg(asm.R1, asm.R2, "tracked"),
			asm.LoadMem(asm.R1, asm.R7, FlowFlags, asm.Word),
			asm.Mov.Reg(asm.R2, asm.R1),
			asm.And.Imm(asm.R2, FlowRST),
			asm.JNE.Imm(asm.R2, 0, "assign"),
			asm.And.Imm(asm.R1, FlowFINClient|FlowFINServer),
			asm.JEq.Imm(asm.R1, FlowFINClient|FlowFINServer, "assign"),
			asm.FnKtimeGetNs.Call(),
			asm.LoadMem(asm.R1, asm.R7, FlowLastSeen, asm.DWord),
			asm.Sub.Reg(asm.R0, asm.R1),
			// Signed: another CPU can store a time later than ours.
			asm.LoadImm(asm.R1, int64(FlowReuseAfter), asm.DWord),
			asm.JSGT.Reg(asm.R0, asm.R1, "assign"),
			asm.Ja.Label("tracked"),
		)
		// Only a connection to this host is assigned: on a host that
		// forwards, a SYN for the same port bound elsewhere passes.
		emit(localDestination("assign", pass)...)
		emit(
			asm.Mov.Imm(asm.R8, 0),
			asm.StoreImm(asm.RFP, dsKey, 0, asm.Word),
			asm.LoadMapPtr(asm.R1, 0).WithReference(string(ConfigMap)),
			asm.Mov.Reg(asm.R2, asm.RFP),
			asm.Add.Imm(asm.R2, dsKey),
			asm.FnMapLookupElem.Call(),
			asm.JEq.Imm(asm.R0, 0, "store"),
			asm.LoadMem(asm.R8, asm.R0, 0, asm.Word),
			asm.StoreMem(asm.RFP, dsFlowV+FlowGen, asm.R8, asm.Word).WithSymbol("store"),
			asm.LoadMem(asm.R1, asm.RFP, dsHdr+20+4, asm.Word),
			asm.StoreMem(asm.RFP, dsFlowV+FlowISN, asm.R1, asm.Word),
			asm.StoreImm(asm.RFP, dsFlowV+FlowFlags, 0, asm.Word),
			asm.StoreImm(asm.RFP, dsFlowV+12, 0, asm.Word),
			asm.FnKtimeGetNs.Call(),
			asm.StoreMem(asm.RFP, dsFlowV+FlowLastSeen, asm.R0, asm.DWord),
			// Two copies of a SYN rarely run this at once (RSS and RPS
			// receive a 4-tuple on one CPU; veth without RPS uses the
			// sender's). When they do, only one claims the entry: a first
			// assignment only inserts, and a replacement swaps generation
			// and ISN only if they are still the ones it decided on; the
			// loser follows the winner's entry. A replacement's flags and
			// time are not part of the swap and are written first, so a
			// copy that reads the entry in between takes it as live and
			// runs under the previous generation: that one packet, not the
			// connection.
			asm.JNE.Imm(asm.R7, 0, "replace"),
			asm.LoadMapPtr(asm.R1, 0).WithReference(string(FlowMap)),
			asm.Mov.Reg(asm.R2, asm.RFP),
			asm.Add.Imm(asm.R2, dsFlowK),
			asm.Mov.Reg(asm.R3, asm.RFP),
			asm.Add.Imm(asm.R3, dsFlowV),
			asm.Mov.Imm(asm.R4, 1), // BPF_NOEXIST
			asm.FnMapUpdateElem.Call(),
			asm.JEq.Imm(asm.R0, 0, "stored"),
			asm.Ja.Label("relookup"),
			asm.LoadMem(asm.R0, asm.RFP, dsOld, asm.DWord).WithSymbol("replace"),
			asm.LoadMem(asm.R1, asm.RFP, dsFlowV+FlowGen, asm.DWord),
			atomicCmpXchg64(asm.R7, asm.R1, FlowGen),
			asm.LoadMem(asm.R1, asm.RFP, dsOld, asm.DWord),
			asm.JNE.Reg(asm.R0, asm.R1, "relookup"),
			asm.StoreImm(asm.R7, FlowFlags, 0, asm.Word),
			asm.LoadMem(asm.R1, asm.RFP, dsFlowV+FlowLastSeen, asm.DWord),
			asm.StoreMem(asm.R7, FlowLastSeen, asm.R1, asm.DWord),
			asm.Ja.Label("stored"),
			asm.LoadMapPtr(asm.R1, 0).WithReference(string(FlowMap)).WithSymbol("relookup"),
			asm.Mov.Reg(asm.R2, asm.RFP),
			asm.Add.Imm(asm.R2, dsFlowK),
			asm.FnMapLookupElem.Call(),
			asm.Mov.Reg(asm.R7, asm.R0),
			asm.Ja.Label("tracked"),
			asm.JEq.Imm(asm.R8, 0, "pass_through").WithSymbol("stored"),
		)
		emit(dispatchStat(DispatchAssigned)...)
		emit(asm.Ja.Label("dispatch"))
	}
	// An existing flow: refresh it and note how it ends. A later packet
	// without RST clears an RST mark: a connection that keeps talking was
	// not reset, and an inbound RST may be spoofed.
	finBit := int32(FlowFINServer)
	if in {
		finBit = FlowFINClient
	}
	emit(
		asm.JNE.Imm(asm.R7, 0, "found").WithSymbol("tracked"),
	)
	emit(dispatchStat(DispatchUntracked)...)
	emit(
		asm.Ja.Label(pass),
		asm.FnKtimeGetNs.Call().WithSymbol("found"),
		asm.StoreMem(asm.R7, FlowLastSeen, asm.R0, asm.DWord),
		asm.Mov.Imm(asm.R1, 0),
		asm.Mov.Reg(asm.R2, asm.R9),
		asm.And.Imm(asm.R2, 0x01),
		asm.JEq.Imm(asm.R2, 0, "no_fin"),
		asm.Or.Imm(asm.R1, finBit),
		asm.Mov.Reg(asm.R2, asm.R9).WithSymbol("no_fin"),
		asm.And.Imm(asm.R2, 0x04),
		asm.JNE.Imm(asm.R2, 0, "rst"),
		asm.LoadMem(asm.R2, asm.R7, FlowFlags, asm.Word),
		asm.And.Imm(asm.R2, FlowRST),
		asm.JEq.Imm(asm.R2, 0, "set_flags"),
		asm.Mov.Imm(asm.R2, ^int32(FlowRST)),
		atomicAnd(asm.R7, asm.R2, FlowFlags),
		asm.Ja.Label("set_flags"),
		asm.Or.Imm(asm.R1, FlowRST).WithSymbol("rst"),
		asm.JEq.Imm(asm.R1, 0, "flags_done").WithSymbol("set_flags"),
		atomicOr(asm.R7, asm.R1, FlowFlags),
		asm.LoadMem(asm.R8, asm.R7, FlowGen, asm.Word).WithSymbol("flags_done"),
		asm.JNE.Imm(asm.R8, 0, "dispatch"),
	)
	// Generation 0: a connection opened while no generation was active.
	emit(dispatchStat(DispatchUntracked)...)
	emit(asm.Ja.Label(pass))
	if in {
		emit(asm.Mov.Reg(asm.R8, asm.R8).WithSymbol("pass_through"))
		emit(dispatchStat(DispatchUntracked)...)
		emit(asm.Ja.Label(pass))
	}

	// r8 = generation. Sample, then hand over.
	emit(asm.Mov.Reg(asm.R8, asm.R8).WithSymbol("dispatch"))
	if c.Canary {
		emit(canarySample(l2, in, dispatchStat(DispatchCanaryDropped))...)
	}
	progs := ProgsOutMap
	if in {
		progs = ProgsInMap
	}
	emit(
		asm.Mov.Reg(asm.R1, asm.R6),
		asm.LoadMapPtr(asm.R2, 0).WithReference(string(progs)),
		asm.Mov.Reg(asm.R3, asm.R8),
		asm.FnTailCall.Call(),
	)
	emit(dispatchStat(DispatchNoProgram)...)
	emit(
		asm.LoadImm(asm.R0, -1, asm.DWord).WithSymbol(pass), // TCX_NEXT
		asm.Return(),
	)
	name := "geneva_disp_out"
	attach := ebpf.AttachTCXEgress
	if in {
		name = "geneva_disp_in"
		attach = ebpf.AttachTCXIngress
	}
	ins[0] = ins[0].WithSymbol(name)
	return &ebpf.ProgramSpec{
		Name:         name,
		Type:         ebpf.SchedCLS,
		AttachType:   attach,
		Instructions: ins,
		License:      "GPL",
	}, nil
}

// localDestination jumps to notLocal unless the kernel delivers the packet
// whose IPv4 and TCP headers are at dsHdr to this host. The first
// instruction carries symbol. It clobbers r0-r5.
func localDestination(symbol, notLocal string) asm.Instructions {
	ins := asm.Instructions{asm.Mov.Imm(asm.R1, 0).WithSymbol(symbol)}
	for i := int16(0); i < 64; i += 8 {
		ins = append(ins, asm.StoreMem(asm.RFP, dsFib+i, asm.R1, asm.DWord))
	}
	return append(ins,
		asm.StoreImm(asm.RFP, dsFib, 2, asm.Byte),   // family AF_INET
		asm.StoreImm(asm.RFP, dsFib+1, 6, asm.Byte), // l4_protocol TCP
		asm.LoadMem(asm.R1, asm.RFP, dsHdr+20, asm.Half),
		asm.StoreMem(asm.RFP, dsFib+2, asm.R1, asm.Half), // sport
		asm.LoadMem(asm.R1, asm.RFP, dsHdr+22, asm.Half),
		asm.StoreMem(asm.RFP, dsFib+4, asm.R1, asm.Half), // dport
		asm.LoadMem(asm.R1, asm.RFP, dsHdr+2, asm.Half),
		asm.HostTo(asm.BE, asm.R1, asm.Half),
		asm.StoreMem(asm.RFP, dsFib+6, asm.R1, asm.Half), // tot_len
		asm.LoadMem(asm.R1, asm.R6, skbIfindex, asm.Word),
		asm.StoreMem(asm.RFP, dsFib+8, asm.R1, asm.Word), // ifindex
		asm.LoadMem(asm.R1, asm.RFP, dsHdr+1, asm.Byte),
		asm.StoreMem(asm.RFP, dsFib+12, asm.R1, asm.Byte), // tos
		asm.LoadMem(asm.R1, asm.RFP, dsHdr+12, asm.Word),
		asm.StoreMem(asm.RFP, dsFib+16, asm.R1, asm.Word), // ipv4_src
		asm.LoadMem(asm.R1, asm.RFP, dsHdr+16, asm.Word),
		asm.StoreMem(asm.RFP, dsFib+32, asm.R1, asm.Word), // ipv4_dst
		asm.Mov.Reg(asm.R1, asm.R6),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, dsFib),
		asm.Mov.Imm(asm.R3, 64),
		asm.Mov.Imm(asm.R4, 0),
		asm.FnFibLookup.Call(),
		asm.JEq.Imm(asm.R0, fibNotForwarded, symbol+"_local"),
		asm.JNE.Imm(asm.R0, fibFwdDisabled, notLocal),
		asm.Mov.Imm(asm.R0, 0).WithSymbol(symbol+"_local"),
	)
}

// perCPUAdd adds one to counter i of a per-CPU array's single value. It
// clobbers r0-r5. labels numbers the jump target it needs.
func perCPUAdd(m MapRef, i int, labels *int) asm.Instructions {
	*labels++
	skip := fmt.Sprintf("count_%d", *labels)
	return asm.Instructions{
		asm.StoreImm(asm.RFP, dsKey, 0, asm.Word),
		asm.LoadMapPtr(asm.R1, 0).WithReference(string(m)),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, dsKey),
		asm.FnMapLookupElem.Call(),
		asm.JEq.Imm(asm.R0, 0, skip),
		asm.LoadMem(asm.R1, asm.R0, int16(8*i), asm.DWord),
		asm.Add.Imm(asm.R1, 1),
		asm.StoreMem(asm.R0, int16(8*i), asm.R1, asm.DWord),
		asm.Mov.Imm(asm.R0, 0).WithSymbol(skip),
	}
}

// canarySample copies the start of the datagram to the canary ring buffer.
// r8 must survive, so only r0-r5 are used.
func canarySample(l2 int32, in bool, dropped asm.Instructions) asm.Instructions {
	dir := int32(1) // strategy.DirectionOutbound
	if in {
		dir = 0
	}
	out := asm.Instructions{
		asm.LoadMem(asm.R4, asm.R6, skbLen, asm.Word),
		asm.Sub.Imm(asm.R4, l2),
		asm.JSLE.Imm(asm.R4, 0, "sample_done"),
		asm.JLE.Imm(asm.R4, CanarySampleBytes, "sample_len"),
		asm.Mov.Imm(asm.R4, CanarySampleBytes),
		asm.StoreMem(asm.RFP, dsSample, asm.R4, asm.Word).WithSymbol("sample_len"),
		asm.StoreImm(asm.RFP, dsSample+4, int64(dir), asm.Word),
		asm.Mov.Imm(asm.R1, 0),
	}
	// Zero the fixed-size payload buffer so short packets never leak
	// uninitialized stack bytes into the ring buffer.
	for off := int16(0); off < CanarySampleBytes; off += 8 {
		out = append(out, asm.StoreMem(asm.RFP, dsSample+8+off, asm.R1, asm.DWord))
	}
	out = append(out,
		asm.Mov.Reg(asm.R1, asm.R6),
		asm.Mov.Imm(asm.R2, l2),
		asm.Mov.Reg(asm.R3, asm.RFP),
		asm.Add.Imm(asm.R3, dsSample+8),
		asm.FnSkbLoadBytes.Call(),
		asm.JNE.Imm(asm.R0, 0, "sample_done"),
		asm.LoadMapPtr(asm.R1, 0).WithReference(string(CanaryMap)),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, dsSample),
		asm.Mov.Imm(asm.R3, CanaryRecordSize),
		asm.Mov.Imm(asm.R4, 0),
		asm.FnRingbufOutput.Call(),
		asm.JEq.Imm(asm.R0, 0, "sample_done"),
	)
	out = append(out, dropped...)
	return append(out, asm.Mov.Imm(asm.R0, 0).WithSymbol("sample_done"))
}

// atomicAnd is `*(u32 *)(dst + off) &= src` (see fetchAdd for the encoding).
func atomicAnd(dst, src asm.Register, off int16) asm.Instruction {
	return asm.Instruction{
		OpCode:   asm.OpCode(asm.StXClass).SetMode(asm.AtomicMode).SetSize(asm.Word),
		Dst:      dst,
		Src:      src,
		Offset:   off,
		Constant: int64(asm.AndAtomic >> 8),
	}
}

// atomicCmpXchg64 stores src at dst+off if the u64 there equals r0, and
// loads what was there into r0 either way.
func atomicCmpXchg64(dst, src asm.Register, off int16) asm.Instruction {
	return asm.Instruction{
		OpCode:   asm.OpCode(asm.StXClass).SetMode(asm.AtomicMode).SetSize(asm.DWord),
		Dst:      dst,
		Src:      src,
		Offset:   off,
		Constant: int64(asm.CmpXchg >> 8),
	}
}

func atomicOr(dst, src asm.Register, off int16) asm.Instruction {
	return asm.Instruction{
		OpCode:   asm.OpCode(asm.StXClass).SetMode(asm.AtomicMode).SetSize(asm.Word),
		Dst:      dst,
		Src:      src,
		Offset:   off,
		Constant: int64(asm.OrAtomic >> 8),
	}
}
