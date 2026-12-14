package bpfc

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/cilium/ebpf/asm"
	"github.com/getlantern/geneva/actions"
	"github.com/getlantern/geneva/strategy"
	"github.com/getlantern/geneva/triggers"
)

// Maps a generation program references besides the scratch map.
const (
	GasMap   MapRef = "geneva_gas"
	StatsMap MapRef = "geneva_stats"
)

// Per-generation statistics, u64 counters in StatsMap's single per-CPU value.
const (
	StatPacketsIn = iota
	StatBytesIn
	StatPacketsOut
	StatBytesOut
	StatUnchanged
	StatDropped
	StatTampered
	StatExpanded
	StatErrors
	StatCloneOK
	StatCloneFailed
	StatEmitFailed
	NumStats
)

// TC verdicts. Pass hands the packet to the next tcx program.
const (
	VerdictPass = math.MaxUint64 // TCX_NEXT
	VerdictDrop = 2              // TCX_DROP
)

// CloneTag marks a packet this datapath emitted with bpf_clone_redirect in
// skb->tc_index so the dispatcher passes it straight through when the clone
// re-enters the hook.
const CloneTag = 0x6765

// Limits of one direction's compiled forest.
const (
	MaxOutputs = 64 // packets one input can become, across all trees
	MaxTrees   = 64
	// MaxDelay bounds the delay one packet's sleeps can add up to. fq drops
	// a packet whose delivery time lies beyond its horizon, 10 seconds by
	// default.
	MaxDelay = 10 * time.Second
)

// ErrUnsupported reports a strategy the datapath cannot run.
var ErrUnsupported = errors.New("strategy not supported by the eBPF datapath")

// Direction is the result of compiling one forest.
type Direction struct {
	Program *Program
	Trees   int
	// Gas is the number of trees whose trigger has gas.
	Gas int
	// Delay reports whether any tree sleeps.
	Delay bool
}

// Compile compiles one direction of a strategy for a target.
func Compile(f strategy.Forest, t Target) (*Direction, error) {
	if len(f) > MaxTrees {
		return nil, fmt.Errorf("%w: %d action trees (max %d)", ErrUnsupported, len(f), MaxTrees)
	}
	c := &compiler{t: t, rt: rt{t}, nextSlot: 1}
	entry, err := c.entry(f)
	if err != nil {
		return nil, err
	}
	funcs := append([]*Func{entry, c.emitFunc()}, c.rt.Funcs()...)
	return &Direction{
		Program: &Program{Funcs: funcs, ScratchMap: ScratchMap},
		Trees:   len(f),
		Gas:     c.gas,
		Delay:   c.delay,
	}, nil
}

type compiler struct {
	t        Target
	rt       rt
	nextSlot int32
	sends    int
	gas      int
	delay    bool
}

// Entry function locals.
const (
	lRes Local = iota
	lDec
	lJ
	lOld
	lP
	lPre
	entryLocals
)

func (c *compiler) stat(i int, v Expr) Stmt {
	return MapAdd(StatsMap, 0, int16(8*i), v, false)
}

func (c *compiler) entry(f strategy.Forest) (*Func, error) {
	r := c.rt
	needFull := false
	var trigs []trig
	for i, at := range f {
		tr, err := c.trigger(at.Trigger)
		if err != nil {
			return nil, fmt.Errorf("action tree %d: %w", i, err)
		}
		needFull = needFull || tr.full
		trigs = append(trigs, tr)
	}

	pass := Return(Const(VerdictPass))
	body := []Stmt{
		// A GSO aggregate stands for several wire segments; the strategy
		// applies to segments, so an aggregate passes untouched. The
		// controller lowers gso_max_segs so egress produces none; a veth
		// peer can still deliver them on ingress.
		If(Gt(Ctx(skbGSOSegs, asm.Word), Const(1)), c.stat(StatErrors, Const(1)), pass),
		CallTo(lRes, fnLoad, boolConst(needFull)),
		If(Ge(lRes, Const(ErrRuntime)), c.stat(StatErrors, Const(1)), pass),
		c.stat(StatPacketsIn, Const(1)),
		c.stat(StatBytesIn, r.get(Const(slotOrig), sLen)),
		Set(lDec, r.get(Const(slotOrig), sDec)),
		// The engine fails open on a packet gopacket cannot decode.
		If(Eq(And(lDec, Const(decTCPOK)), Const(0)), c.stat(StatErrors, Const(1)), pass),
		// Per-packet accumulators live in scratch memory rather than on the
		// stack: values the verifier cannot see converge after each branch,
		// where stack constants would double its paths with every tree.
		r.mput(mMatched, Const(0)),
	}
	for i, tr := range trigs {
		if tr.never {
			continue
		}
		body = append(body, tr.pre...)
		hit := []Stmt{r.mput(mMatched, Or(r.mget(mMatched), Const(1<<uint(i))))}
		if tr.hasGas {
			c.gas++
			cnt := int16(8 * i)
			if tr.gas > 0 {
				hit = []Stmt{
					MapFetchAdd(lOld, GasMap, 0, cnt, Const(1)),
					If(Lt(lOld, Const(uint64(tr.gas))), hit...),
				}
			} else {
				hit = []Stmt{
					MapFetchAdd(lOld, GasMap, 0, cnt, Const(1)),
					If(AndC(Ge(lOld, Const(uint64(-tr.gas))), Ne(lOld, Const(math.MaxUint64))), hit...),
				}
			}
		}
		body = append(body, If(tr.cond, hit...))
	}
	body = append(body,
		If(Eq(r.mget(mMatched), Const(0)), c.stat(StatUnchanged, Const(1)), c.stat(StatPacketsOut, Const(1)),
			c.stat(StatBytesOut, r.get(Const(slotOrig), sLen)), pass),
	)
	if !needFull {
		body = append(body,
			CallTo(lRes, fnLoad, Const(1)),
			If(Ge(lRes, Const(ErrRuntime)), c.stat(StatErrors, Const(1)), pass),
		)
	}
	body = append(body,
		r.mput(mDirty, Const(0)),
		r.mput(mNOut, Const(0)),
		r.mput(mOrigPrep, Const(0)),
	)
	for i, at := range f {
		var tree []Stmt
		var err error
		if at.RootAction == nil {
			tree = c.send(slotOrig, 0)
		} else {
			tree, err = c.eval(at.RootAction, slotOrig, 0)
		}
		if err != nil {
			return nil, fmt.Errorf("action tree %d: %w", i, err)
		}
		body = append(body, If(Ne(And(r.mget(mMatched), Const(1<<uint(i))), Const(0)), tree...))
	}
	if c.sends > MaxOutputs {
		return nil, fmt.Errorf("%w: the strategy can emit %d packets for one input (max %d)",
			ErrUnsupported, c.sends, MaxOutputs)
	}
	nout := r.mget(mNOut)
	out0 := Load8(r.mm(mOut))
	body = append(body,
		// A single output is unchanged when it is the original, or a copy
		// that ended up byte for byte the same (a tamper that wrote the
		// value already there). Compared before output preparation rewrites
		// checksum fields.
		Set(lOld, Const(1)),
		If(AndC(Eq(nout, Const(1)), Ne(out0, Const(slotOrig))), CallTo(lOld, fnSame, out0)),
		// Phase one is done: every output is computed and nothing has been
		// emitted, so an error so far still leaves the packet untouched.
		// Slot 0 is the only slot several outputs can name; it is prepared
		// once.
		For(lJ, nout, MaxOutputs,
			Set(lP, Load8(r.mmAt(Add(Const(mOut), lJ)))),
			If(OrC(Ne(lP, Const(slotOrig)), Eq(r.mget(mOrigPrep), Const(0))),
				If(Eq(lP, Const(slotOrig)), r.mput(mOrigPrep, Const(1))),
				CallTo(lRes, fnPrepOut, lP),
				If(Ge(lRes, Const(ErrRuntime)), c.stat(StatErrors, Const(1)), pass),
			),
		),
		If(Eq(nout, Const(0)), c.stat(StatDropped, Const(1)), Return(Const(VerdictDrop))),
		IfElse(Eq(nout, Const(1)),
			[]Stmt{IfElse(Ne(lOld, Const(0)),
				[]Stmt{c.stat(StatUnchanged, Const(1))},
				[]Stmt{c.stat(StatTampered, Const(1))})},
			[]Stmt{c.stat(StatExpanded, Const(1))}),
		c.stat(StatPacketsOut, nout),
		// In the map, like mDirty: a stack value would be a constant the
		// verifier tracks per path.
		r.mput(mSent, Const(0)),
		For(lJ, nout, MaxOutputs,
			CallTo(lRes, fnEmit, lJ),
			If(Eq(lRes, Const(emitPass)), Return(Const(VerdictPass))),
			If(Eq(lRes, Const(emitDrop)), Return(Const(VerdictDrop))),
			If(Ge(lRes, Const(ErrRuntime)),
				c.stat(StatErrors, Const(1)),
				If(Ne(r.mget(mDirty), Const(0)), Return(Const(VerdictDrop))),
				pass),
		),
	)
	if c.t.Ingress {
		// Every output was a clone. When none could be sent the connection
		// would lose the packet: the original goes up the stack instead,
		// rewritten from slot 0 if an output overwrote the skb.
		body = append(body,
			If(Eq(r.mget(mSent), Const(0)),
				c.stat(StatErrors, Const(1)),
				If(Ne(r.mget(mDirty), Const(0)),
					CallTo(lRes, fnWriteOut, Const(slotOrig)),
					If(Ge(lRes, Const(ErrRuntime)), Return(Const(VerdictDrop))),
				),
				Return(Const(VerdictPass)),
			),
		)
	}
	body = append(body, Return(Const(VerdictDrop)))
	return &Func{
		Name:      "geneva_gen",
		Locals:    int(entryLocals),
		Body:      body,
		OnFail:    []Stmt{c.stat(StatErrors, Const(1))},
		FailValue: VerdictPass,
	}, nil
}

func boolConst(b bool) Expr {
	if b {
		return Const(1)
	}
	return Const(0)
}

// Results of the emit function.
const (
	emitNext = 0
	emitPass = 1
	emitDrop = 2
	fnEmit   = "geneva_emit"
)

// emitFunc sends output j: every output but the last as a clone, the last
// as the skb itself. Inbound, a clone redirected with BPF_F_INGRESS is
// queued to the CPU's backlog while the skb itself goes up the stack at
// once, ahead of it; so when there are several inbound outputs every one
// is a clone, they arrive in order, and the skb is dropped.
func (c *compiler) emitFunc() *Func {
	r := c.rt
	const (
		j Local = iota
		s
		last
		res
		ts
		d
		nLocals
	)
	flags := uint64(0)
	lastStmt := Set(last, Bool(Eq(Add(j, Const(1)), r.mget(mNOut))))
	if c.t.Ingress {
		flags = bpfFIngress
		lastStmt = Set(last, Bool(Eq(r.mget(mNOut), Const(1))))
	}
	body := []Stmt{
		Set(j, Param(1)),
		Set(s, Load8(r.mmAt(Add(Const(mOut), j)))),
		lastStmt,
		c.stat(StatBytesOut, r.get(s, sLen)),
		If(OrC(Ne(s, Const(slotOrig)), Ne(r.mget(mDirty), Const(0))),
			CallTo(res, fnWriteOut, s),
			If(Ge(res, Const(ErrRuntime)),
				c.stat(StatEmitFailed, Const(1)),
				// If nothing was sent and the skb is still clean, pass the
				// original; otherwise the skb may hold a partial write.
				If(Ne(last, Const(0)),
					If(AndC(Eq(r.mget(mDirty), Const(0)), Eq(r.mget(mSent), Const(0))),
						Return(Const(emitPass))),
					Return(Const(emitDrop))),
				Return(Const(emitNext)),
			),
		),
		If(Eq(last, Const(0)),
			// The clone leaves through dev_queue_xmit, which clears its
			// timestamp; the dispatcher reapplies this delay when the clone
			// re-enters the hook.
			r.mput(mCloneDelay, LoadN(r.mmAt(Add(Const(mOutDelay), Shl(j, Const(3)))), 8)),
			Raw(func(g *FuncGen) {
				g.Emit(asm.Mov.Imm(asm.R1, CloneTag))
				g.Emit(asm.StoreMem(RegCtx, skbTCIndex, asm.R1, asm.Word))
			}),
			HelperTo(res, asm.FnCloneRedirect, ArgCtx(), ArgVal(Ctx(skbIfindex, asm.Word)), ArgVal(Const(flags))),
			Raw(func(g *FuncGen) {
				g.Emit(asm.Mov.Imm(asm.R1, 0))
				g.Emit(asm.StoreMem(RegCtx, skbTCIndex, asm.R1, asm.Word))
			}),
			r.mput(mCloneDelay, Const(0)),
			IfElse(Eq(res, Const(0)),
				[]Stmt{c.stat(StatCloneOK, Const(1)), r.mput(mSent, Const(1))},
				[]Stmt{c.stat(StatCloneFailed, Const(1))}),
			Return(Const(emitNext)),
		),
	}
	if c.delay {
		body = append(body,
			Set(d, LoadN(r.mmAt(Add(Const(mOutDelay), Shl(j, Const(3)))), 8)),
			If(Ne(d, Const(0)),
				HelperTo(ts, asm.FnKtimeGetNs),
				Helper(asm.FnSkbSetTstamp, ArgCtx(), ArgVal(Add(ts, d)), ArgVal(Const(bpfClockMono))),
			))
	}
	body = append(body, Return(Const(emitPass)))
	return &Func{Name: fnEmit, Params: 1, Locals: int(nLocals), Body: body}
}

func (c *compiler) send(slot int32, delay time.Duration) []Stmt {
	c.sends++
	n := c.rt.mget(mNOut)
	return []Stmt{
		Store8(c.rt.mmAt(Add(Const(mOut), n)), Const(uint64(slot))),
		StoreN(c.rt.mmAt(Add(Const(mOutDelay), Shl(n, Const(3)))), 8, Const(uint64(delay/time.Nanosecond))),
		c.rt.mput(mNOut, Add(n, Const(1))),
	}
}

func (c *compiler) alloc() (int32, error) {
	if c.nextSlot > c.t.Layout.Outputs {
		return 0, fmt.Errorf("%w: the strategy needs more than %d packet buffers", ErrUnsupported, c.t.Layout.Outputs)
	}
	s := c.nextSlot
	c.nextSlot++
	return s, nil
}

func call(fn string, args ...Expr) []Stmt {
	return []Stmt{CallTo(lRes, fn, args...), If(Ge(lRes, Const(ErrRuntime)), Fail())}
}

// eval compiles an action applied to the packet in slot work with
// accumulated EDT delay. Slot 0 is the shared original: an action that
// changes it first copies it.
func (c *compiler) eval(a actions.Action, work int32, delay time.Duration) ([]Stmt, error) {
	switch a := a.(type) {
	case nil, *actions.SendAction:
		return c.send(work, delay), nil
	case *actions.DropAction:
		return nil, nil
	case *actions.SleepAction:
		if c.t.Ingress {
			return nil, fmt.Errorf("%w: sleep cannot delay inbound packets at TC ingress", ErrUnsupported)
		}
		c.delay = true
		if a.Duration < 0 || a.Duration > MaxDelay-delay {
			return nil, fmt.Errorf("%w: the strategy's sleeps can delay a packet more than %v (fq's default horizon)",
				ErrUnsupported, MaxDelay)
		}
		return c.eval(a.Action, work, delay+a.Duration)
	case *actions.DuplicateAction:
		var out []Stmt
		right := work
		if work != slotOrig {
			s, err := c.alloc()
			if err != nil {
				return nil, err
			}
			right = s
			out = append(out, call(fnCopy, Const(uint64(right)), Const(uint64(work)))...)
		}
		l, err := c.eval(a.Left, work, delay)
		if err != nil {
			return nil, err
		}
		rs, err := c.eval(a.Right, right, delay)
		if err != nil {
			return nil, err
		}
		return append(append(out, l...), rs...), nil
	case *actions.FragmentAction:
		d1, err := c.alloc()
		if err != nil {
			return nil, err
		}
		d2, err := c.alloc()
		if err != nil {
			return nil, err
		}
		size := uint64(a.FragSize)
		if a.FragSize < 0 {
			size = math.MaxUint64
		}
		var out []Stmt
		switch strings.ToUpper(a.Proto()) {
		case "TCP":
			out = call(fnFragTCP, Const(uint64(work)), Const(uint64(d1|d2<<8)), Const(size), Const(uint64(a.Overlap())))
		case "IP":
			out = call(fnFragIP, Const(uint64(work)), Const(uint64(d1|d2<<8)), Const(size))
		default:
			return nil, fmt.Errorf("%w: fragment protocol %q", ErrUnsupported, a.Proto())
		}
		first, second := d1, d2
		if !a.InOrder {
			first, second = d2, d1
		}
		l, err := c.eval(a.FirstFragmentAction, first, delay)
		if err != nil {
			return nil, err
		}
		rs, err := c.eval(a.SecondFragmentAction, second, delay)
		if err != nil {
			return nil, err
		}
		return append(append(out, l...), rs...), nil
	case *actions.TCPTamperAction:
		return c.tamper(&a.TamperAction, work, delay, true)
	case *actions.IPv4TamperAction:
		return c.tamper(&a.TamperAction, work, delay, false)
	default:
		return nil, fmt.Errorf("%w: action %T", ErrUnsupported, a)
	}
}

func (c *compiler) tamper(ta *actions.TamperAction, work int32, delay time.Duration, tcp bool) ([]Stmt, error) {
	var out []Stmt
	if work == slotOrig {
		s, err := c.alloc()
		if err != nil {
			return nil, err
		}
		out = append(out, call(fnCopy, Const(uint64(s)), Const(slotOrig))...)
		work = s
	}
	var op []Stmt
	var err error
	if tcp {
		op, err = c.tamperTCP(ta, work)
	} else {
		op, err = c.tamperIP(ta, work)
	}
	if err != nil {
		return nil, err
	}
	out = append(out, op...)
	child, err := c.eval(ta.Action, work, delay)
	return append(out, child...), err
}

// stageBytes writes constant bytes to slot V.
func (c *compiler) stageBytes(b []byte) []Stmt {
	v := Const(uint64(c.t.Layout.slotV()))
	var out []Stmt
	i := 0
	for ; i+8 <= len(b); i += 8 {
		out = append(out, StoreN(c.rt.pk(v, Const(uint64(i))), 8, Const(binary.NativeEndian.Uint64(b[i:]))))
	}
	for ; i < len(b); i++ {
		out = append(out, Store8(c.rt.pk(v, Const(uint64(i))), Const(uint64(b[i]))))
	}
	return out
}

// value computes a tamper's new value for a numeric field of bits width
// whose current value is cur, into lP.
func (c *compiler) value(ta *actions.TamperAction, cur Expr, bits int, parsed uint64) []Stmt {
	mask := uint64(1)<<bits - 1
	if bits == 32 {
		mask = math.MaxUint32
	}
	switch ta.Mode {
	case actions.TamperCorrupt:
		return []Stmt{HelperTo(lP, asm.FnGetPrandomU32), Set(lP, And(lP, Const(mask)))}
	case actions.TamperAdd:
		return []Stmt{Set(lP, And(Add(cur, Const(parsed)), Const(mask)))}
	default:
		return []Stmt{Set(lP, Const(parsed&mask))}
	}
}

func parseUint32(s string) (uint64, error) {
	if s == "" {
		return 0, nil
	}
	return strconv.ParseUint(s, 10, 32)
}

// tcpOptionLengths are the library's declared data lengths per option kind.
var tcpOptionLengths = map[string]struct {
	kind uint8
	n    int
}{
	"options-eol":       {0, 1},
	"options-nop":       {1, 1},
	"options-mss":       {2, 2},
	"options-wscale":    {3, 1},
	"options-sackok":    {4, 0},
	"options-sack":      {5, 0},
	"options-timestamp": {8, 8},
	"options-altchksum": {14, 3},
	"options-md5header": {19, 16},
	"options-uto":       {28, 2},
}

func (c *compiler) tamperTCP(ta *actions.TamperAction, s int32) ([]Stmt, error) {
	r := c.rt
	slot := Const(uint64(s))
	h := Const(uint64(c.t.Layout.slotH()))
	field := strings.ToLower(ta.Field)
	out := call(fnTCPPrep, slot)
	scalar := func(off uint64, size int) ([]Stmt, error) {
		parsed := uint64(0)
		if ta.Mode != actions.TamperCorrupt {
			v, err := parseUint32(ta.NewValue)
			if err != nil {
				return nil, fmt.Errorf("tamper %s: %w", ta.Field, err)
			}
			parsed = v
		}
		var cur Expr
		var store func(Expr) Stmt
		if size == 2 {
			cur = Load16(r.pk(h, Const(off)))
			store = func(e Expr) Stmt { return Store16(r.pk(h, Const(off)), e) }
		} else {
			cur = Load32(r.pk(h, Const(off)))
			store = func(e Expr) Stmt { return Store32(r.pk(h, Const(off)), e) }
		}
		st := c.value(ta, cur, size*8, parsed)
		return append(st, store(lP)), nil
	}
	flags := uint64(0)
	var op []Stmt
	var err error
	switch field {
	case "srcport":
		op, err = scalar(0, 2)
	case "dstport":
		op, err = scalar(2, 2)
	case "seq":
		op, err = scalar(4, 4)
	case "ack":
		op, err = scalar(8, 4)
	case "window":
		op, err = scalar(14, 2)
	case "urgptr":
		op, err = scalar(18, 2)
	case "chksum":
		op, err = scalar(16, 2)
		flags |= tfSkipCsum
	case "dataofs":
		parsed := uint64(0)
		if ta.Mode != actions.TamperCorrupt {
			if parsed, err = parseUint32(ta.NewValue); err != nil {
				return nil, fmt.Errorf("tamper %s: %w", ta.Field, err)
			}
		}
		b12 := Load8(r.pk(h, Const(12)))
		op = c.value(ta, Shr(b12, Const(4)), 8, parsed)
		op = append(op, Store8(r.pk(h, Const(12)), Or(Shl(And(lP, Const(0xf)), Const(4)), And(b12, Const(1)))))
	case "flags":
		if ta.Mode == actions.TamperAdd {
			return nil, fmt.Errorf("%w: add mode on TCP flags", ErrUnsupported)
		}
		if ta.Mode == actions.TamperCorrupt {
			op = []Stmt{HelperTo(lP, asm.FnGetPrandomU32), Set(lP, And(lP, Const(0xffff)))}
		} else {
			op = []Stmt{Set(lP, Const(tcpFlagBits(ta.NewValue)))}
		}
		op = append(op,
			Store8(r.pk(h, Const(13)), And(lP, Const(0xff))),
			Store8(r.pk(h, Const(12)), Or(And(Load8(r.pk(h, Const(12))), Const(0xf0)), And(Shr(lP, Const(8)), Const(1)))),
		)
	case "load":
		if ta.Mode == actions.TamperAdd {
			return nil, fmt.Errorf("%w: add mode on TCP load", ErrUnsupported)
		}
		flags |= tfLoad
		plen, stage, err := c.loadValue(ta, 40)
		if err != nil {
			return nil, err
		}
		out = append(out, stage...)
		return append(out, call(fnTCPFinish, slot, Const(flags), plen)...), nil
	default:
		spec, ok := tcpOptionLengths[field]
		if !ok {
			return nil, fmt.Errorf("%w: TCP field %q", ErrUnsupported, ta.Field)
		}
		if ta.Mode == actions.TamperAdd {
			return nil, fmt.Errorf("%w: add mode on TCP option", ErrUnsupported)
		}
		var vlen Expr
		var stage []Stmt
		switch {
		case ta.Mode == actions.TamperCorrupt:
			stage = []Stmt{Call(fnRand, Const(uint64(spec.n)))}
			vlen = Const(uint64(spec.n))
		case spec.kind >= 9:
			// The library's option kinds 14, 19 and 28 share its numbering
			// with the numeric header fields, so it parses their value as a
			// number and keeps no bytes: the option gets empty data.
			if _, err := parseUint32(ta.NewValue); err != nil {
				return nil, fmt.Errorf("tamper %s: %w", ta.Field, err)
			}
			vlen = Const(0)
		default:
			b := optionReplaceBytes(ta.NewValue, spec.n)
			if len(b) > 255 {
				return nil, fmt.Errorf("%w: option value longer than 255 bytes", ErrUnsupported)
			}
			stage = c.stageBytes(b)
			vlen = Const(uint64(len(b)))
		}
		out = append(out, stage...)
		out = append(out, call(fnTCPOpt, Const(uint64(spec.kind)|uint64(spec.n)<<8), vlen)...)
		return append(out, call(fnTCPFinish, slot, Const(tfOpt), Const(0))...), nil
	}
	if err != nil {
		return nil, err
	}
	out = append(out, op...)
	return append(out, call(fnTCPFinish, slot, Const(flags), Const(0))...), nil
}

// optionReplaceBytes reproduces the library's replace value for an option:
// a decimal number becomes its last n big-endian bytes, anything else its
// raw bytes.
func optionReplaceBytes(v string, n int) []byte {
	if val, err := strconv.ParseUint(v, 10, 64); err == nil {
		b := binary.BigEndian.AppendUint64(nil, val)
		return b[8-n:]
	}
	return []byte(v)
}

// loadValue stages a load tamper's payload in slot V and returns its length.
// hdrReserve is the minimum header space that will be prepended to the payload
// when reassembling the packet into a slot.
func (c *compiler) loadValue(ta *actions.TamperAction, hdrReserve int) (Expr, []Stmt, error) {
	if ta.Mode == actions.TamperCorrupt {
		return lP, []Stmt{
			HelperTo(lP, asm.FnGetPrandomU32),
			Set(lP, Mod(And(lP, Const(math.MaxUint32)), Const(1480))),
			Call(fnRand, lP),
		}, nil
	}
	b := []byte(ta.NewValue)
	maxPay := int(c.t.Layout.SlotSize) - hdrReserve
	if len(b) > maxPay {
		return nil, nil, fmt.Errorf("%w: load tamper value (%d bytes) exceeds maximum payload (%d)", ErrUnsupported, len(b), maxPay)
	}
	return Const(uint64(len(b))), c.stageBytes(b), nil
}

func tcpFlagBits(s string) uint64 {
	var f uint64
	for _, ch := range strings.ToLower(s) {
		switch ch {
		case 'f':
			f |= 0x001
		case 's':
			f |= 0x002
		case 'r':
			f |= 0x004
		case 'p':
			f |= 0x008
		case 'a':
			f |= 0x010
		case 'u':
			f |= 0x020
		case 'e':
			f |= 0x040
		case 'c':
			f |= 0x080
		case 'n':
			f |= 0x100
		}
	}
	return f
}

func (c *compiler) tamperIP(ta *actions.TamperAction, s int32) ([]Stmt, error) {
	r := c.rt
	slot := Const(uint64(s))
	t := Const(uint64(c.t.Layout.slotT()))
	field := strings.ToLower(ta.Field)
	out := call(fnIPPrep, slot)
	parsed := uint64(0)
	numeric := field != "srcip" && field != "dstip" && field != "load"
	if numeric && ta.Mode != actions.TamperCorrupt {
		v, err := parseUint32(ta.NewValue)
		if err != nil {
			return nil, fmt.Errorf("tamper %s: %w", ta.Field, err)
		}
		parsed = v
	}
	if ta.Mode == actions.TamperAdd {
		switch field {
		case "version", "verion", "ihl", "tos", "len", "fragoffset", "ttl", "protocol", "checksum":
		default:
			return nil, fmt.Errorf("%w: add mode on IP field %q", ErrUnsupported, ta.Field)
		}
	}
	flags := uint64(0)
	b0 := Load8(r.pk(t, Const(0)))
	var op []Stmt
	switch field {
	case "version", "verion":
		op = c.value(ta, Shr(b0, Const(4)), 8, parsed)
		op = append(op, Store8(r.pk(t, Const(0)), And(Or(Shl(lP, Const(4)), And(b0, Const(0xf))), Const(0xff))))
	case "ihl":
		op = c.value(ta, And(b0, Const(0xf)), 8, parsed)
		op = append(op, Store8(r.pk(t, Const(0)), And(Or(And(b0, Const(0xf0)), lP), Const(0xff))))
	case "tos":
		op = c.value(ta, Load8(r.pk(t, Const(1))), 8, parsed)
		op = append(op, Store8(r.pk(t, Const(1)), lP))
	case "len":
		op = c.value(ta, Load16(r.pk(t, Const(2))), 16, parsed)
		op = append(op, Store16(r.pk(t, Const(2)), lP))
	case "id":
		// The library's tamper has no case for the id field: it re-serializes
		// the header unchanged.
	case "fragoffset":
		ff := Load16(r.pk(t, Const(6)))
		op = c.value(ta, And(ff, Const(0x1fff)), 16, parsed)
		op = append(op, Store16(r.pk(t, Const(6)), And(Or(And(ff, Const(0xe000)), lP), Const(0xffff))))
	case "ttl":
		op = c.value(ta, Load8(r.pk(t, Const(8))), 8, parsed)
		op = append(op, Store8(r.pk(t, Const(8)), lP))
	case "protocol":
		op = c.value(ta, Load8(r.pk(t, Const(9))), 8, parsed)
		op = append(op, Store8(r.pk(t, Const(9)), lP))
	case "checksum":
		op = c.value(ta, Load16(r.pk(t, Const(10))), 16, parsed)
		op = append(op, Store16(r.pk(t, Const(10)), lP))
		flags |= ifSkipCsum
	case "srcip", "dstip":
		off := uint64(12)
		if field == "dstip" {
			off = 16
		}
		if ta.Mode == actions.TamperCorrupt {
			op = []Stmt{HelperTo(lP, asm.FnGetPrandomU32), StoreN(r.pk(t, Const(off)), 4, lP)}
		} else {
			ip := net.ParseIP(ta.NewValue).To4()
			if ip == nil {
				return nil, fmt.Errorf("tamper %s: %q is not an IPv4 address", ta.Field, ta.NewValue)
			}
			op = []Stmt{Store32(r.pk(t, Const(off)), Const(uint64(binary.BigEndian.Uint32(ip))))}
		}
		flags |= ifAddr
	case "load":
		flags |= ifLoad
		plen, stage, err := c.loadValue(ta, 20)
		if err != nil {
			return nil, err
		}
		out = append(out, stage...)
		return append(out, call(fnIPFinish, slot, Const(flags), plen)...), nil
	default:
		return nil, fmt.Errorf("%w: IP field %q", ErrUnsupported, ta.Field)
	}
	out = append(out, op...)
	return append(out, call(fnIPFinish, slot, Const(flags), Const(0))...), nil
}

// trig is a compiled trigger.
type trig struct {
	pre    []Stmt
	cond   Cond
	never  bool
	full   bool
	hasGas bool
	gas    int
}

func (c *compiler) trigger(t triggers.Trigger) (trig, error) {
	proto, field, value, err := triggerParts(t)
	if err != nil {
		return trig{}, err
	}
	var tr trig
	if g, ok := gasOf(t); ok {
		if g == 0 {
			tr.never = true
		}
		tr.hasGas = true
		tr.gas = g
	}
	r := c.rt
	o := Const(slotOrig)
	byteAt := func(off uint64) Expr { return Load8(r.pk(o, Const(off))) }
	switch proto {
	case "TCP":
		th := r.get(o, sIHL4)
		at := func(off uint64) Addr { return r.pk(o, Add(th, Const(off))) }
		num := func() (uint64, error) { return strconv.ParseUint(value, 0, 32) }
		eqNum := func(e Expr) (trig, error) {
			v, err := num()
			if err != nil {
				return tr, err
			}
			tr.cond = Eq(e, Const(v))
			return tr, nil
		}
		switch field {
		case "flags":
			wild := strings.HasSuffix(value, "*")
			want := tcpTriggerFlags(strings.TrimSuffix(value, "*"))
			if want < 0 {
				tr.never = true
				return tr, nil
			}
			actual := Or(Load8(at(13)), Shl(And(Load8(at(12)), Const(1)), Const(8)))
			if wild {
				tr.cond = Eq(And(actual, Const(uint64(want))), Const(uint64(want)))
			} else {
				tr.cond = Eq(actual, Const(uint64(want)))
			}
			return tr, nil
		case "load":
			tr.full = true
			pay := Add(th, r.get(o, sTHL))
			tr.cond = c.bytesEqual(o, pay, Sub(r.get(o, sIPEnd), pay), []byte(value))
			return tr, nil
		case "sport":
			return eqNum(Load16(at(0)))
		case "dport":
			return eqNum(Load16(at(2)))
		case "seq":
			return eqNum(Load32(at(4)))
		case "ack":
			return eqNum(Load32(at(8)))
		case "dataofs":
			return eqNum(Shr(Load8(at(12)), Const(4)))
		case "reserved":
			// The library reads byte 12 of the packet, which is the first
			// byte of the IPv4 source address.
			return eqNum(Shr(And(byteAt(12), Const(0xf)), Const(1)))
		case "window":
			return eqNum(Load16(at(14)))
		case "chksum":
			tr.full = true
			return eqNum(Load16(at(16)))
		case "urgptr":
			return eqNum(Load16(at(18)))
		}
		kind, ok := tcpTriggerOptionKinds[field]
		if !ok {
			return tr, fmt.Errorf("%w: TCP trigger field %q", ErrUnsupported, field)
		}
		tr.pre = []Stmt{CallTo(lPre, fnOptFind, o, Const(uint64(kind)))}
		found := Ne(lPre, Const(optNotFound))
		if value == "" {
			tr.cond = found
			return tr, nil
		}
		if kind == 0 || kind == 1 {
			tr.never = true
			return tr, nil
		}
		dlen := Sub(Load8(r.pk(o, Add(lPre, Const(1)))), Const(2))
		tr.cond = AndC(found, c.bytesEqual(o, Add(lPre, Const(2)), dlen, []byte(value)))
		return tr, nil
	case "IP":
		num := func(e Expr) (trig, error) {
			v, err := strconv.ParseUint(value, 0, 16)
			if err != nil {
				return tr, err
			}
			tr.cond = Eq(e, Const(v))
			return tr, nil
		}
		switch field {
		case "version":
			return num(Shr(byteAt(0), Const(4)))
		case "ihl":
			return num(And(byteAt(0), Const(0xf)))
		case "tos":
			return num(byteAt(1))
		case "len":
			return num(Load16(r.pk(o, Const(2))))
		case "id":
			return num(Load16(r.pk(o, Const(4))))
		case "flags":
			tr.cond = Eq(Shr(Load16(r.pk(o, Const(6))), Const(13)), Const(ipTriggerFlags(value)))
			return tr, nil
		case "frag":
			return num(And(Load16(r.pk(o, Const(6))), Const(0x1fff)))
		case "ttl":
			return num(byteAt(8))
		case "proto":
			return num(byteAt(9))
		case "chksum":
			return num(Load16(r.pk(o, Const(10))))
		case "src", "dst":
			ip := net.ParseIP(value).To4()
			if ip == nil {
				return tr, fmt.Errorf("%q is not an IPv4 address", value)
			}
			off := uint64(12)
			if field == "dst" {
				off = 16
			}
			tr.cond = Eq(Load32(r.pk(o, Const(off))), Const(uint64(binary.BigEndian.Uint32(ip))))
			return tr, nil
		case "load":
			tr.full = true
			ihl4 := r.get(o, sIHL4)
			tr.cond = c.bytesEqual(o, ihl4, Sub(r.get(o, sIPEnd), ihl4), []byte(value))
			return tr, nil
		}
		return tr, fmt.Errorf("%w: IP trigger field %q", ErrUnsupported, field)
	}
	return tr, fmt.Errorf("%w: trigger protocol %q", ErrUnsupported, proto)
}

// bytesEqual holds when the n bytes at off of a slot equal want.
func (c *compiler) bytesEqual(slot Expr, off, n Expr, want []byte) Cond {
	cond := Eq(n, Const(uint64(len(want))))
	i := 0
	for ; i+8 <= len(want); i += 8 {
		cond = AndC(cond, Eq(LoadN(c.rt.pk(slot, Add(off, Const(uint64(i)))), 8),
			Const(binary.NativeEndian.Uint64(want[i:]))))
	}
	for ; i < len(want); i++ {
		cond = AndC(cond, Eq(Load8(c.rt.pk(slot, Add(off, Const(uint64(i))))), Const(uint64(want[i]))))
	}
	return cond
}

var tcpTriggerOptionKinds = map[string]uint8{
	"options-eol":          0,
	"options-nop":          1,
	"options-mss":          2,
	"options-wscale":       3,
	"options-sackok":       4,
	"options-sack":         5,
	"options-timestamp":    8,
	"options-altchksum":    15,
	"options-altchksumopt": 14,
	"options-md5header":    19,
	"options-uto":          28,
}

// tcpTriggerFlags reproduces the library's flag letters; -1 never matches.
func tcpTriggerFlags(s string) int {
	f := 0
	for _, ch := range s {
		switch ch {
		case 'F':
			f |= 0x001
		case 'S':
			f |= 0x002
		case 'R':
			f |= 0x004
		case 'P':
			f |= 0x008
		case 'A':
			f |= 0x010
		case 'U':
			f |= 0x020
		case 'E':
			f |= 0x040
		case 'C':
			f |= 0x080
		case 'N':
			f |= 0x100
		default:
			return -1
		}
	}
	return f
}

func ipTriggerFlags(s string) uint64 {
	var f uint64
	for _, flag := range strings.Split(s, "+") {
		switch strings.ToLower(flag) {
		case "mf":
			f |= 1
		case "df":
			f |= 2
		case "evil":
			f |= 4
		}
	}
	return f
}

// triggerParts recovers a trigger's protocol, field and value from its
// canonical string form, "[proto:field:value]" or "[proto:field:value:gas]".
func triggerParts(t triggers.Trigger) (proto, field, value string, err error) {
	s := strings.TrimSuffix(strings.TrimPrefix(t.String(), "["), "]")
	parts := strings.SplitN(s, ":", 3)
	if len(parts) != 3 {
		return "", "", "", fmt.Errorf("unexpected trigger form %q", t.String())
	}
	val := parts[2]
	if _, hasGas := gasOf(t); hasGas {
		if i := strings.LastIndex(val, ":"); i >= 0 {
			val = val[:i]
		}
	}
	return strings.ToUpper(parts[0]), parts[1], val, nil
}

func gasOf(t triggers.Trigger) (int, bool) {
	switch t := t.(type) {
	case *triggers.TCPTrigger:
		return t.GasConfigured()
	case *triggers.IPTrigger:
		return t.GasConfigured()
	}
	return 0, false
}
