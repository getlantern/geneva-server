package bpfc

import (
	"github.com/cilium/ebpf/asm"
)

// Target describes where a program runs.
type Target struct {
	Layout Layout
	Kernel Kernel
	// L2 is the length of the link-layer header in front of the IPv4 header
	// at the TC hook (14 on Ethernet, 0 on raw-IP devices).
	L2 int
	// Ingress selects the inbound hook; outbound otherwise.
	Ingress bool
}

// ScratchMap is the name programs use for the shared per-CPU scratch map.
const ScratchMap MapRef = "geneva_scratch"

// Runtime function names.
const (
	fnDecode    = "g_decode"
	fnOptFind   = "g_optfind"
	fnOptStep   = "g_optstep"
	fnOptNext   = "g_optnext"
	fnCsum      = "g_csum"
	fnIPCsum    = "g_ipcsum"
	fnTCPCsum   = "g_tcpcsum"
	fnMove      = "g_move"
	fnCopy      = "g_copy"
	fnRand      = "g_rand"
	fnLoad      = "g_load"
	fnTCPPrep   = "g_tcp_prep"
	fnTCPOpt    = "g_tcp_opt"
	fnTCPFinish = "g_tcp_finish"
	fnIPPrep    = "g_ip_prep"
	fnIPFinish  = "g_ip_finish"
	fnFragTCP   = "g_frag_tcp"
	fnFragIP    = "g_frag_ip"
	fnPrepOut   = "g_prep_out"
	fnSame      = "g_same"
	fnWriteOut  = "g_writeout"
)

// tcp_finish and ip_finish flags.
const (
	tfOpt      = 1 << 0
	tfLoad     = 1 << 1
	tfSkipCsum = 1 << 2
	ifLoad     = 1 << 0
	ifSkipCsum = 1 << 1
	ifAddr     = 1 << 2
)

// BPF helper flag values.
const (
	bpfFRecomputeCsum = 1 << 0
	bpfFInvalidHash   = 1 << 1
	bpfFIngress       = 1 << 0
	bpfCsumLevelReset = 3
	bpfClockMono      = 1
)

// rt builds the runtime library for a target.
type rt struct {
	t Target
}

func (r rt) pk(slot, idx Expr) Addr   { return r.t.Layout.Pkt().At(slot, idx) }
func (r rt) sm(slot Expr, f int) Addr { return r.t.Layout.SlotMeta().Field(slot, f) }
func (r rt) mm(off int) Addr          { return r.t.Layout.Meta().Field(nil, off) }
func (r rt) mmAt(idx Expr) Addr       { return r.t.Layout.Meta().At(nil, idx) }
func (r rt) slotMax() int64           { return int64(r.t.Layout.SlotSize) }

func (r rt) get(slot Expr, f int) Expr { return LoadN(r.sm(slot, f), 8) }
func (r rt) put(slot Expr, f int, v Expr) Stmt {
	return StoreN(r.sm(slot, f), 8, v)
}
func (r rt) mget(off int) Expr         { return LoadN(r.mm(off), 8) }
func (r rt) mput(off int, v Expr) Stmt { return StoreN(r.mm(off), 8, v) }

// fold16 folds a 32-bit one's complement sum held in l to 16 bits.
func fold16(l Local) []Stmt {
	return []Stmt{
		Set(l, Add(And(l, Const(0xffffffff)), Shr(l, Const(32)))),
		Set(l, Add(And(l, Const(0xffff)), Shr(l, Const(16)))),
		Set(l, Add(And(l, Const(0xffff)), Shr(l, Const(16)))),
	}
}

func ifErr(l Local) Stmt { return If(Ge(l, Const(ErrRuntime)), Fail()) }

// Funcs returns the runtime library.
func (r rt) Funcs() []*Func {
	return []*Func{
		r.decode(), r.optStep(), r.optNext(), r.optFind(), r.csum(), r.ipcsum(), r.tcpcsum(), r.move(), r.copy(),
		r.rand(), r.load(), r.tcpPrep(), r.tcpOpt(), r.tcpFinish(), r.ipPrep(),
		r.ipFinish(), r.fragTCP(), r.fragIP(), r.prepOut(), r.writeOut(), r.same(),
	}
}

// decode reproduces gopacket's IPv4 and TCP decoding of a slot: which layers
// exist, whether each decoded without error, and the layer boundaries.
func (r rt) decode() *Func {
	const (
		s Local = iota
		n
		length
		ihl4
		end
		p
		t
		ol
		dec
		i
		q
		rem
		thl
		ok
		nLocals
	)
	done := []Stmt{r.put(s, sDec, dec), Return(Const(0))}
	// Each step is a global function so the verifier sees one continuing
	// path per iteration instead of one per option layout.
	optLoop := func(limit Expr, tcp bool) Stmt {
		return For(i, Const(40), 40,
			If(Ge(p, limit), Break()),
			CallTo(t, fnOptStep, s, p, limit, boolConst(tcp)),
			Set(p, And(t, Const(0xffff))),
			If(Ne(Shr(t, Const(32)), Const(0)),
				If(Ne(And(t, Const(optBad)), Const(0)), Set(ok, Const(0))),
				Break()),
		)
	}
	body := []Stmt{
		Set(s, Param(1)),
		Set(n, r.get(s, sLen)),
		Set(dec, Const(0)),
		If(Lt(n, Const(20)), done...),
		Set(dec, Const(decIPHeader)),
		Set(length, Load16(r.pk(s, Const(2)))),
		If(Eq(length, Const(0)), Set(length, And(n, Const(0xffff)))),
		Set(ihl4, Shl(And(Load8(r.pk(s, Const(0))), Const(0xf)), Const(2))),
		If(OrC(Lt(length, Const(20)), Lt(ihl4, Const(20))), done...),
		If(Gt(ihl4, length), done...),
		Set(end, length),
		If(Lt(n, length), append([]Stmt{If(Gt(ihl4, n), done...)}, Set(end, n))...),
		Set(dec, Or(dec, Const(decPayload))),
		r.put(s, sIHL4, ihl4),
		r.put(s, sIPEnd, end),
		Set(p, Const(20)),
		Set(ok, Const(1)),
		optLoop(ihl4, false),
		r.put(s, sIOptEnd, p),
		r.put(s, sIPSer, Add(Const(20), And(Add(Sub(p, Const(20)), Const(3)), Const(^uint64(3))))),
		If(Eq(ok, Const(0)), done...),
		Set(dec, Or(dec, Const(decIPOK))),
		If(Ne(And(Load16(r.pk(s, Const(6))), Const(0x3fff)), Const(0)),
			append([]Stmt{Set(dec, Or(dec, Const(decFrag)))}, done...)...),
		If(Ne(Load8(r.pk(s, Const(9))), Const(6)), done...),
		Set(dec, Or(dec, Const(decTCPHeader))),
		r.put(s, sTState, Const(tsShort)),
		If(Lt(Sub(end, ihl4), Const(20)), done...),
		r.put(s, sTState, Const(tsBadOff)),
		If(Lt(Shr(Load8(r.pk(s, Add(ihl4, Const(12)))), Const(4)), Const(5)), done...),
		Set(thl, Shl(Shr(Load8(r.pk(s, Add(ihl4, Const(12)))), Const(4)), Const(2))),
		r.put(s, sTState, Const(tsTrunc)),
		If(Gt(thl, Sub(end, ihl4)), done...),
		Set(dec, Or(dec, Const(decTCPPay))),
		r.put(s, sTHL, thl),
		Set(p, Add(ihl4, Const(20))),
		Set(q, Add(ihl4, thl)),
		Set(ok, Const(1)),
		optLoop(q, true),
		r.put(s, sTOptEnd, p),
		r.put(s, sTState, Const(tsBadOpt)),
		If(Eq(ok, Const(0)), done...),
		r.put(s, sTState, Const(tsOK)),
		Set(dec, Or(dec, Const(decTCPOK))),
	}
	body = append(body, done...)
	return &Func{Name: fnDecode, Params: 1, Locals: int(nLocals), Body: body}
}

// Flags in g_optstep's result above the next offset.
const (
	optStop = 1 << 32
	optBad  = 1 << 33
)

// optStep validates the option at p of an IPv4 (tcp 0) or TCP (tcp 1)
// header ending at limit the way gopacket does, and returns the offset after
// it, with optStop when parsing ends there and optBad when it fails.
func (r rt) optStep() *Func {
	const (
		s Local = iota
		p
		limit
		tcp
		t
		rem
		ol
		nLocals
	)
	bad := Return(Or(p, Const(optStop|optBad)))
	return &Func{Name: fnOptStep, Params: 4, Locals: int(nLocals), Body: []Stmt{
		Set(s, Param(1)),
		Set(p, Param(2)),
		Set(limit, Param(3)),
		Set(tcp, Param(4)),
		Set(t, Load8(r.pk(s, p))),
		If(Eq(t, Const(0)), Return(Or(Add(p, Const(1)), Const(optStop)))),
		If(Eq(t, Const(1)), Return(Add(p, Const(1)))),
		Set(rem, Sub(limit, p)),
		If(Lt(rem, Const(2)), bad),
		IfElse(Ne(tcp, Const(0)),
			[]Stmt{
				If(AndC(Eq(t, Const(30)), Lt(rem, Const(3))), bad),
				Set(ol, Load8(r.pk(s, Add(p, Const(1))))),
				If(Lt(ol, Const(2)), bad),
				If(AndC(Eq(t, Const(30)), Lt(ol, Const(3))), bad),
				If(Gt(ol, rem), bad),
			},
			[]Stmt{
				Set(ol, Load8(r.pk(s, Add(p, Const(1))))),
				If(Lt(rem, ol), bad),
				If(Le(ol, Const(2)), bad),
			}),
		Return(Add(p, ol)),
	}}
}

// optNext returns the offset after the already validated option at p. The
// entry at bad, if any, is a two-byte stand-in for an option that failed to
// parse.
func (r rt) optNext() *Func {
	const (
		s Local = iota
		p
		bad
		t
		nLocals
	)
	return &Func{Name: fnOptNext, Params: 3, Locals: int(nLocals), Body: []Stmt{
		If(Eq(p, bad), Return(Add(p, Const(2)))),
		Set(t, Load8(r.pk(s, p))),
		If(Le(t, Const(1)), Return(Add(p, Const(1)))),
		Set(t, Load8(r.pk(s, Add(p, Const(1))))),
		If(Lt(t, Const(2)), Fail()),
		Return(Add(p, t)),
	}}
}

// optFind returns the offset of the first parsed TCP option of a kind in a
// decoded slot, or optNotFound.
func (r rt) optFind() *Func {
	const (
		s Local = iota
		kind
		p
		end
		t
		i
		nLocals
	)
	return &Func{Name: fnOptFind, Params: 2, Locals: int(nLocals), Body: []Stmt{
		Set(s, Param(1)),
		Set(kind, Param(2)),
		Set(p, Add(r.get(s, sIHL4), Const(20))),
		Set(end, r.get(s, sTOptEnd)),
		For(i, Const(40), 40,
			If(Ge(p, end), Break()),
			If(Eq(Load8(r.pk(s, p)), kind), Return(p)),
			CallTo(t, fnOptNext, s, p, Const(optNotFound)),
			If(Ge(t, Const(ErrRuntime)), Fail()),
			Set(p, t),
		),
		Return(Const(optNotFound)),
	}}
}

const optNotFound = 0xffff

// csum returns the 32-bit one's complement sum (native byte order) of n
// bytes of a slot starting at an even offset.
func (r rt) csum() *Func {
	const (
		s Local = iota
		st
		n
		full
		acc
		k
		c
		res
		nLocals
	)
	chunks := int(r.t.Layout.SlotSize) / 512
	return &Func{Name: fnCsum, Params: 3, Locals: int(nLocals), Body: []Stmt{
		Set(s, Param(1)),
		Set(st, Param(2)),
		Set(n, Param(3)),
		If(Gt(Add(st, n), Const(uint64(r.slotMax()))), Fail()),
		Set(full, And(n, Const(^uint64(3)))),
		Set(acc, Const(0)),
		For(k, Shr(full, Const(9)), chunks,
			HelperTo(res, asm.FnCsumDiff, ArgVal(Const(0)), ArgVal(Const(0)),
				ArgPtr(r.pk(s, Add(st, Shl(k, Const(9))))), ArgSize(Const(512), 512, 512), ArgVal(Const(0))),
			If(SLt(res, Const(0)), Fail()),
			Set(acc, Add(acc, And(res, Const(0xffffffff)))),
		),
		Set(c, And(full, Const(511))),
		If(Ne(c, Const(0)),
			HelperTo(res, asm.FnCsumDiff, ArgVal(Const(0)), ArgVal(Const(0)),
				ArgPtr(r.pk(s, Add(st, Sub(full, c)))), ArgSize(c, 1, 512), ArgVal(Const(0))),
			If(SLt(res, Const(0)), Fail()),
			Set(acc, Add(acc, And(res, Const(0xffffffff)))),
		),
		Set(c, And(n, Const(3))),
		If(Ne(c, Const(0)),
			StoreN(r.mm(mPad), 4, Const(0)),
			For(k, c, 3,
				Store8(r.mmAt(Add(Const(mPad), k)), Load8(r.pk(s, Add(Add(st, full), k))))),
			HelperTo(res, asm.FnCsumDiff, ArgVal(Const(0)), ArgVal(Const(0)),
				ArgPtr(r.mm(mPad)), ArgSize(Const(4), 4, 4), ArgVal(Const(0))),
			If(SLt(res, Const(0)), Fail()),
			Set(acc, Add(acc, And(res, Const(0xffffffff)))),
		),
		Set(acc, Add(And(acc, Const(0xffffffff)), Shr(acc, Const(32)))),
		Set(acc, Add(And(acc, Const(0xffffffff)), Shr(acc, Const(32)))),
		Return(acc),
	}}
}

// ipcsum recomputes the IPv4 header checksum over the first hl bytes.
func (r rt) ipcsum() *Func {
	const (
		s Local = iota
		hl
		w
		nLocals
	)
	body := []Stmt{
		Set(s, Param(1)),
		Set(hl, Param(2)),
		StoreN(r.pk(s, Const(10)), 2, Const(0)),
		CallTo(w, fnCsum, s, Const(0), hl),
		ifErr(w),
	}
	body = append(body, fold16(w)...)
	body = append(body, StoreN(r.pk(s, Const(10)), 2, Xor(w, Const(0xffff))))
	return &Func{Name: fnIPCsum, Params: 2, Locals: int(nLocals), Body: body}
}

// tcpcsum recomputes the TCP checksum of the segment [th, end) using the
// addresses in the slot's IPv4 header for the pseudo header.
func (r rt) tcpcsum() *Func {
	const (
		s Local = iota
		th
		end
		w
		res
		nLocals
	)
	body := []Stmt{
		Set(s, Param(1)),
		Set(th, Param(2)),
		Set(end, Param(3)),
		If(Lt(end, Add(th, Const(18))), Fail()),
		StoreN(r.mm(mPseudo), 4, LoadN(r.pk(s, Const(12)), 4)),
		StoreN(r.mm(mPseudo+4), 4, LoadN(r.pk(s, Const(16)), 4)),
		Store8(r.mm(mPseudo+8), Const(0)),
		Store8(r.mm(mPseudo+9), Const(6)),
		Store16(r.mm(mPseudo+10), And(Sub(end, th), Const(0xffff))),
		StoreN(r.pk(s, Add(th, Const(16))), 2, Const(0)),
		CallTo(w, fnCsum, s, th, Sub(end, th)),
		ifErr(w),
		HelperTo(res, asm.FnCsumDiff, ArgVal(Const(0)), ArgVal(Const(0)),
			ArgPtr(r.mm(mPseudo)), ArgSize(Const(12), 12, 12), ArgVal(Const(0))),
		If(SLt(res, Const(0)), Fail()),
		Set(w, Add(w, And(res, Const(0xffffffff)))),
	}
	body = append(body, fold16(w)...)
	body = append(body, StoreN(r.pk(s, Add(th, Const(16))), 2, Xor(w, Const(0xffff))))
	return &Func{Name: fnTCPCsum, Params: 3, Locals: int(nLocals), Body: body}
}

// move copies n bytes from src[soff:] to dst[doff:]. The slots are packed
// as dst | src<<8. Source and destination must not overlap.
func (r rt) move() *Func {
	const (
		ds Local = iota
		doff
		soff
		n
		dst
		src
		res
		nLocals
	)
	max := Const(uint64(r.slotMax()))
	return &Func{Name: fnMove, Params: 4, Locals: int(nLocals), Body: []Stmt{
		Set(ds, Param(1)),
		Set(dst, And(ds, Const(0xff))),
		Set(src, Shr(ds, Const(8))),
		Set(doff, Param(2)),
		Set(soff, Param(3)),
		Set(n, Param(4)),
		If(Eq(n, Const(0)), Return(Const(0))),
		If(OrC(Gt(Add(doff, n), max), Gt(Add(soff, n), max)), Fail()),
		HelperTo(res, asm.FnProbeReadKernel, ArgPtr(r.pk(dst, doff)), ArgSize(n, 1, r.slotMax()),
			ArgPtr(r.pk(src, soff))),
		If(Ne(res, Const(0)), Fail()),
	}}
}

// copy duplicates a whole slot, its length and its flags.
func (r rt) copy() *Func {
	const (
		dst Local = iota
		src
		n
		res
		nLocals
	)
	return &Func{Name: fnCopy, Params: 2, Locals: int(nLocals), Body: []Stmt{
		Set(dst, Param(1)),
		Set(src, Param(2)),
		Set(n, r.get(src, sLen)),
		r.put(dst, sLen, n),
		r.put(dst, sFlags, r.get(src, sFlags)),
		CallTo(res, fnMove, Or(dst, Shl(src, Const(8))), Const(0), Const(0), n),
		ifErr(res),
	}}
}

// same reports whether a slot holds exactly the packet in slot 0: 1 if so,
// else 0.
func (r rt) same() *Func {
	const (
		s Local = iota
		n
		i
		nLocals
	)
	words := int(r.t.Layout.SlotSize) / 8
	return &Func{Name: fnSame, Params: 1, Locals: int(nLocals), Body: []Stmt{
		Set(s, Param(1)),
		Set(n, r.get(s, sLen)),
		If(Ne(n, r.get(Const(slotOrig), sLen)), Return(Const(0))),
		For(i, Shr(n, Const(3)), words,
			If(Ne(LoadN(r.pk(s, Shl(i, Const(3))), 8), LoadN(r.pk(Const(slotOrig), Shl(i, Const(3))), 8)),
				Return(Const(0)))),
		For(i, And(n, Const(7)), 7,
			If(Ne(Load8(r.pk(s, Add(And(n, Const(^uint64(7))), i))), Load8(r.pk(Const(slotOrig), Add(And(n, Const(^uint64(7))), i)))),
				Return(Const(0)))),
		Return(Const(1)),
	}}
}

// rand fills the value slot with n random bytes.
func (r rt) rand() *Func {
	const (
		n Local = iota
		i
		v
		nLocals
	)
	words := int(r.t.Layout.SlotSize) / 4
	return &Func{Name: fnRand, Params: 1, Locals: int(nLocals), Body: []Stmt{
		Set(n, Param(1)),
		For(i, Shr(Add(n, Const(3)), Const(2)), words,
			HelperTo(v, asm.FnGetPrandomU32),
			StoreN(r.pk(Const(uint64(r.t.Layout.slotV())), Shl(i, Const(2))), 4, v)),
	}}
}

// load copies the original packet's IPv4 datagram into slot 0 and decodes
// it. With full set it copies all of it and, for a CHECKSUM_PARTIAL packet,
// completes the TCP checksum the way the kernel will, so slot 0 holds what
// is about to go on the wire. Without it only the headers are copied.
func (r rt) load() *Func {
	const (
		full Local = iota
		n
		got
		res
		tot
		cs
		co
		w
		v
		nLocals
	)
	k := r.t.Kernel
	l2 := uint64(r.t.L2)
	readKern := Raw(func(g *FuncGen) {
		g.Emit(asm.Mov.Reg(asm.R1, RegCtx))
		g.Emit(asm.Instruction{
			OpCode:   asm.OpCode(asm.JumpClass).SetJumpOp(asm.Call),
			Src:      asm.PseudoKfuncCall,
			Constant: int64(k.CastToKernCtx),
		})
		g.Emit(asm.LoadMem(asm.R1, asm.R0, k.IPSummedByte, asm.Byte))
		g.Emit(asm.RSh.Imm(asm.R1, int32(k.IPSummedShift)))
		g.Emit(asm.And.Imm(asm.R1, 3))
		g.Emit(asm.StoreMem(asm.RFP, g.LocalOff(v), asm.R1, asm.DWord))
		g.Emit(asm.LoadMem(asm.R1, asm.R0, k.CsumStart, asm.Half))
		g.Emit(asm.LoadMem(asm.R2, asm.R0, k.NetworkHeader, asm.Half))
		g.Emit(asm.Sub.Reg(asm.R1, asm.R2))
		g.Emit(asm.StoreMem(asm.RFP, g.LocalOff(cs), asm.R1, asm.DWord))
		g.Emit(asm.LoadMem(asm.R1, asm.R0, k.CsumOffset, asm.Half))
		g.Emit(asm.StoreMem(asm.RFP, g.LocalOff(co), asm.R1, asm.DWord))
	})
	body := []Stmt{
		Set(full, Param(1)),
		Set(n, Sub(Ctx(skbLen, asm.Word), Const(l2))),
		If(OrC(Lt(n, Const(20)), Gt(n, Const(uint64(r.slotMax())))), Fail()),
		Set(got, n),
		If(AndC(Eq(full, Const(0)), Gt(got, Const(128))), Set(got, Const(128))),
		HelperTo(res, asm.FnSkbLoadBytes, ArgCtx(), ArgVal(Const(l2)),
			ArgPtr(r.pk(Const(slotOrig), Const(0))), ArgSize(got, 20, r.slotMax())),
		If(Ne(res, Const(0)), Fail()),
		// The kernel trims link-layer padding in ip_rcv; the strategy only
		// ever sees the datagram.
		Set(tot, Load16(r.pk(Const(slotOrig), Const(2)))),
		If(OrC(Lt(tot, Const(20)), Gt(tot, n)), Fail()),
		readKern,
		r.mput(mIPSummed, v),
		r.mput(mCsumStart, cs),
		r.mput(mCsumOff, co),
		r.put(Const(slotOrig), sFlags, Const(0)),
		r.mput(mFull, full),
	}
	norm := []Stmt{
		If(OrC(Gt(Add(Add(cs, co), Const(2)), n), Ne(And(cs, Const(1)), Const(0))), Fail()),
		CallTo(w, fnCsum, Const(slotOrig), cs, Sub(n, cs)),
		ifErr(w),
	}
	norm = append(norm, fold16(w)...)
	norm = append(norm,
		Set(w, Xor(w, Const(0xffff))),
		If(Eq(w, Const(0)), Set(w, Const(0xffff))),
		StoreN(r.pk(Const(slotOrig), Add(cs, co)), 2, w),
	)
	body = append(body, If(AndC(Ne(full, Const(0)), Eq(v, Const(checksumPartial))), norm...))
	body = append(body,
		r.put(Const(slotOrig), sLen, tot),
		Call(fnDecode, Const(slotOrig)),
	)
	return &Func{Name: fnLoad, Params: 1, Locals: int(nLocals), Body: body}
}

// tcpPrep decodes a slot for a TCP tamper and stages its TCP header in slot
// H as gopacket serializes the decoded struct: the reserved bits dropped,
// and for a header that failed to decode, only what was parsed before the
// error (an option that failed becomes a bare kind and length). It records
// the struct's payload as [mPay, mPEnd).
func (r rt) tcpPrep() *Func {
	const (
		s Local = iota
		th
		thl
		end
		st
		p
		n
		t
		res
		nLocals
	)
	h := Const(uint64(r.t.Layout.slotH()))
	move := func(n Expr) []Stmt {
		return []Stmt{CallTo(res, fnMove, Or(h, Shl(s, Const(8))), Const(0), th, n), ifErr(res)}
	}
	return &Func{Name: fnTCPPrep, Params: 1, Locals: int(nLocals), Body: []Stmt{
		Call(fnDecode, s),
		If(Eq(And(r.get(s, sDec), Const(decTCPHeader)), Const(0)), Fail()),
		Set(th, r.get(s, sIHL4)),
		Set(end, r.get(s, sIPEnd)),
		Set(st, r.get(s, sTState)),
		r.mput(mTH, th),
		r.mput(mPay, Const(0)),
		r.mput(mPEnd, Const(0)),
		r.mput(mBadOpt, Const(optNotFound)),
		r.mput(mHL, Const(20)),
		If(Eq(st, Const(tsShort)),
			StoreN(r.pk(h, Const(0)), 8, Const(0)),
			StoreN(r.pk(h, Const(8)), 8, Const(0)),
			StoreN(r.pk(h, Const(16)), 4, Const(0)),
			Return(Const(0))),
		If(OrC(Eq(st, Const(tsBadOff)), Eq(st, Const(tsTrunc))), move(Const(20))...),
		Set(thl, r.get(s, sTHL)),
		If(Eq(st, Const(tsBadOpt)),
			Block(move(Sub(r.get(s, sTOptEnd), th))...),
			Set(p, r.get(s, sTOptEnd)),
			Set(n, Sub(p, th)),
			Set(t, Load8(r.pk(s, p))),
			// gopacket validates MPTCP subtypes, which is not reproduced.
			If(Eq(t, Const(30)), Fail()),
			Store8(r.pk(h, n), t),
			IfElse(Ge(Sub(end, p), Const(2)),
				[]Stmt{Store8(r.pk(h, Add(n, Const(1))), Load8(r.pk(s, Add(p, Const(1)))))},
				[]Stmt{Store8(r.pk(h, Add(n, Const(1))), Const(0))}),
			r.mput(mBadOpt, n),
			r.mput(mHL, Add(n, Const(2))),
		),
		If(Eq(st, Const(tsOK)),
			Block(move(thl)...),
			r.mput(mHL, thl)),
		If(OrC(Eq(st, Const(tsOK)), Eq(st, Const(tsBadOpt))),
			r.mput(mPay, Add(th, thl)),
			r.mput(mPEnd, end)),
		Store8(r.pk(h, Const(12)), And(Load8(r.pk(h, Const(12))), Const(0xf1))),
	}}
}

// tcpOpt sets an option in the staged header: the first option of the kind
// gets new data, or the option is appended after the parsed options. kn is
// kind | dataLen<<8 where dataLen is the length the library declares for
// the kind; the data itself is the first vlen bytes of slot V.
func (r rt) tcpOpt() *Func {
	const (
		kn Local = iota
		vlen
		kind
		dl
		hl
		p
		t
		i
		found
		l0
		elen
		res
		tail
		nLocals
	)
	h := Const(uint64(r.t.Layout.slotH()))
	h2 := Const(uint64(r.t.Layout.slotH2()))
	v := Const(uint64(r.t.Layout.slotV()))
	return &Func{Name: fnTCPOpt, Params: 2, Locals: int(nLocals), Body: []Stmt{
		Set(kn, Param(1)),
		Set(kind, And(kn, Const(0xff))),
		Set(dl, Shr(kn, Const(8))),
		Set(vlen, Param(2)),
		Set(hl, r.mget(mHL)),
		Set(p, Const(20)),
		Set(found, Const(0)),
		Set(l0, Const(0)),
		For(i, Const(40), 40,
			If(Ge(p, hl), Break()),
			Set(t, Load8(r.pk(h, p))),
			If(Eq(t, kind), Set(found, Const(1)), Break()),
			CallTo(res, fnOptNext, h, p, r.mget(mBadOpt)),
			If(Ge(res, Const(ErrRuntime)), Fail()),
			Set(p, res),
			If(Eq(t, Const(0)), Break()),
		),
		If(Ne(found, Const(0)),
			IfElse(Le(kind, Const(1)),
				[]Stmt{Set(l0, Const(1))},
				[]Stmt{Set(l0, Load8(r.pk(h, Add(p, Const(1)))))}),
			If(Eq(p, r.mget(mBadOpt)), Set(l0, Const(2)))),
		If(Gt(Add(p, l0), hl), Fail()),
		// H2 = H[:p] + encoding + H[p+l0:hl]
		CallTo(res, fnMove, Or(h2, Shl(h, Const(8))), Const(0), Const(0), p),
		ifErr(res),
		Store8(r.pk(h2, p), kind),
		IfElse(OrC(Eq(kind, Const(0)), Eq(kind, Const(1))),
			[]Stmt{Set(elen, Const(1))},
			[]Stmt{
				Store8(r.pk(h2, Add(p, Const(1))), And(Add(dl, Const(2)), Const(0xff))),
				CallTo(res, fnMove, Or(h2, Shl(v, Const(8))), Add(p, Const(2)), Const(0), vlen),
				ifErr(res),
				Set(elen, Add(vlen, Const(2))),
			}),
		Set(tail, Sub(hl, Add(p, l0))),
		CallTo(res, fnMove, Or(h2, Shl(h, Const(8))), Add(p, elen), Add(p, l0), tail),
		ifErr(res),
		Set(hl, Add(Add(p, elen), tail)),
		CallTo(res, fnMove, Or(h, Shl(h2, Const(8))), Const(0), Const(0), hl),
		ifErr(res),
		r.mput(mHL, hl),
	}}
}

// tcpFinish assembles the tampered packet the way the library's TCP tamper
// serializes it, from the original IPv4 header, the staged TCP header and the
// payload (the slot's own, or plen bytes of slot V), and writes it back.
func (r rt) tcpFinish() *Func {
	const (
		s Local = iota
		flags
		plen
		ihl4
		hl
		ipser
		ts
		total
		b12
		fin12
		res
		i
		iopt
		nLocals
	)
	tt := Const(uint64(r.t.Layout.slotT()))
	h := Const(uint64(r.t.Layout.slotH()))
	v := Const(uint64(r.t.Layout.slotV()))
	return &Func{Name: fnTCPFinish, Params: 3, Locals: int(nLocals), Body: []Stmt{
		Set(s, Param(1)),
		Set(flags, Param(2)),
		Set(ihl4, r.mget(mTH)),
		Set(hl, r.mget(mHL)),
		IfElse(Ne(And(flags, Const(tfLoad)), Const(0)),
			[]Stmt{Set(plen, Param(3))},
			[]Stmt{Set(plen, Sub(r.mget(mPEnd), r.mget(mPay)))}),
		CallTo(res, fnMove, Or(tt, Shl(s, Const(8))), Const(0), Const(0), ihl4),
		ifErr(res),
		If(Ne(And(flags, Const(tfOpt|tfLoad)), Const(0)),
			Store16(r.pk(tt, Const(2)), And(Add(Add(ihl4, hl), plen), Const(0xffff)))),
		Call(fnIPCsum, tt, ihl4),
		// Re-serializing the IPv4 struct drops whatever follows the end of
		// its parsed options.
		Set(iopt, r.get(s, sIOptEnd)),
		Set(ipser, r.get(s, sIPSer)),
		For(i, Sub(ipser, iopt), 40, Store8(r.pk(tt, Add(iopt, i)), Const(0))),
		Set(ts, ipser),
		CallTo(res, fnMove, Or(tt, Shl(h, Const(8))), ts, Const(0), hl),
		ifErr(res),
		IfElse(Ne(And(flags, Const(tfLoad)), Const(0)),
			[]Stmt{CallTo(res, fnMove, Or(tt, Shl(v, Const(8))), Add(ts, hl), Const(0), plen)},
			[]Stmt{CallTo(res, fnMove, Or(tt, Shl(s, Const(8))), Add(ts, hl), r.mget(mPay), plen)}),
		ifErr(res),
		Set(total, Add(Add(ts, hl), plen)),
		Set(fin12, Load8(r.pk(tt, Add(ts, Const(12))))),
		Set(b12, fin12),
		If(Ne(And(flags, Const(tfOpt)), Const(0)),
			Set(b12, Shl(And(Shr(hl, Const(2)), Const(0xf)), Const(4))),
			Set(fin12, Or(b12, And(fin12, Const(1))))),
		IfElse(Eq(And(flags, Const(tfSkipCsum)), Const(0)),
			[]Stmt{
				Store8(r.pk(tt, Add(ts, Const(12))), b12),
				Call(fnTCPCsum, tt, ts, total),
				r.put(s, sFlags, And(r.get(s, sFlags), Const(^uint64(sfExplicitTCPCsum)))),
			},
			[]Stmt{
				r.put(s, sFlags, Or(r.get(s, sFlags), Const(sfExplicitTCPCsum))),
			}),
		Store8(r.pk(tt, Add(ts, Const(12))), fin12),
		r.put(tt, sLen, total),
		r.put(tt, sFlags, r.get(s, sFlags)),
		CallTo(res, fnCopy, s, tt),
		ifErr(res),
	}}
}

// ipPrep decodes a slot for an IPv4 tamper and stages its header in slot T.
func (r rt) ipPrep() *Func {
	const (
		s Local = iota
		dec
		res
		nLocals
	)
	tt := Const(uint64(r.t.Layout.slotT()))
	return &Func{Name: fnIPPrep, Params: 1, Locals: int(nLocals), Body: []Stmt{
		Set(s, Param(1)),
		Call(fnDecode, s),
		Set(dec, r.get(s, sDec)),
		If(Eq(And(dec, Const(decIPOK)), Const(0)), Fail()),
		r.mput(mPreTCP, And(dec, Const(decTCPHeader))),
		// The TCP layer is re-serialized from its struct.
		If(Ne(And(dec, Const(decTCPHeader)), Const(0)), Call(fnTCPPrep, s)),
		r.mput(mTH, r.get(s, sIHL4)),
		CallTo(res, fnMove, Or(tt, Shl(s, Const(8))), Const(0), Const(0), r.get(s, sIHL4)),
		ifErr(res),
	}}
}

// ipFinish assembles the packet the way the library's IPv4 tamper serializes
// it from the staged header in slot T and writes it back to the slot.
func (r rt) ipFinish() *Func {
	const (
		s Local = iota
		flags
		plen
		ihl4
		ipser
		iopt
		i
		res
		total
		hl
		pay
		pend
		st
		nLocals
	)
	tt := Const(uint64(r.t.Layout.slotT()))
	h := Const(uint64(r.t.Layout.slotH()))
	v := Const(uint64(r.t.Layout.slotV()))
	return &Func{Name: fnIPFinish, Params: 3, Locals: int(nLocals), Body: []Stmt{
		Set(s, Param(1)),
		Set(flags, Param(2)),
		Set(plen, Param(3)),
		Set(ihl4, r.mget(mTH)),
		Set(iopt, r.get(s, sIOptEnd)),
		Set(ipser, r.get(s, sIPSer)),
		For(i, Sub(ipser, iopt), 40, Store8(r.pk(tt, Add(iopt, i)), Const(0))),
		If(Ne(And(flags, Const(ifLoad)), Const(0)),
			Store16(r.pk(tt, Const(2)), And(Add(ipser, plen), Const(0xffff)))),
		If(Eq(And(flags, Const(ifSkipCsum)), Const(0)), Call(fnIPCsum, tt, ipser)),
		IfElse(Ne(And(flags, Const(ifLoad)), Const(0)),
			[]Stmt{
				CallTo(res, fnMove, Or(tt, Shl(v, Const(8))), ipser, Const(0), plen),
				ifErr(res),
				Set(total, Add(ipser, plen)),
			},
			[]Stmt{
				IfElse(Ne(r.mget(mPreTCP), Const(0)),
					[]Stmt{
						Set(hl, r.mget(mHL)),
						Set(pay, r.mget(mPay)),
						Set(pend, r.mget(mPEnd)),
						// A new address changes the pseudo header: the library
						// recomputes the checksum over the layer's raw Contents
						// and Payload, which a struct without Contents lacks.
						If(Ne(And(flags, Const(ifAddr)), Const(0)),
							Set(st, r.get(s, sTState)),
							If(OrC(Eq(st, Const(tsShort)), Eq(st, Const(tsBadOff))), Fail()),
							StoreN(r.pk(s, Const(12)), 8, LoadN(r.pk(tt, Const(12)), 8)),
							Call(fnTCPCsum, s, ihl4, r.get(s, sIPEnd)),
							StoreN(r.pk(h, Const(16)), 2, LoadN(r.pk(s, Add(ihl4, Const(16))), 2)),
							r.put(s, sFlags, And(r.get(s, sFlags), Const(^uint64(sfExplicitTCPCsum))))),
						CallTo(res, fnMove, Or(tt, Shl(h, Const(8))), ipser, Const(0), hl),
						ifErr(res),
						CallTo(res, fnMove, Or(tt, Shl(s, Const(8))), Add(ipser, hl), pay, Sub(pend, pay)),
						ifErr(res),
						Set(total, Add(Add(ipser, hl), Sub(pend, pay))),
					},
					[]Stmt{
						Set(pend, r.get(s, sIPEnd)),
						CallTo(res, fnMove, Or(tt, Shl(s, Const(8))), ipser, ihl4, Sub(pend, ihl4)),
						ifErr(res),
						Set(total, Add(ipser, Sub(pend, ihl4))),
					}),
			}),
		r.put(tt, sLen, total),
		r.put(tt, sFlags, r.get(s, sFlags)),
		CallTo(res, fnCopy, s, tt),
		ifErr(res),
	}}
}

// fixSums reproduces the library's updateChecksums on a freshly built
// fragment in slot s: the IPv4 header checksum, then the TCP checksum when a
// TCP header decodes. It is expanded in place, using the caller's local dec,
// to keep the call chain within the combined stack limit.
func (r rt) fixSums(s, dec Local) Stmt {
	return Block(
		Call(fnDecode, s),
		Set(dec, r.get(s, sDec)),
		If(Eq(And(dec, Const(decPayload)), Const(0)), Fail()),
		Call(fnIPCsum, s, r.get(s, sIHL4)),
		// The checksum covers the TCP layer's raw Contents and Payload; the
		// library indexes a nil Contents for the first two outcomes.
		If(Ne(And(dec, Const(decTCPHeader)), Const(0)),
			If(OrC(Eq(r.get(s, sTState), Const(tsShort)), Eq(r.get(s, sTState), Const(tsBadOff))), Fail()),
			Call(fnTCPCsum, s, r.get(s, sIHL4), r.get(s, sIPEnd))),
		r.put(s, sFlags, Const(0)),
	)
}

// fragTCP splits a segment's payload in two at size bytes, repeating overlap
// bytes in the first segment, as the library's fragmentTCPSegment does.
// Slots are packed as d1 | d2<<8. size is all ones for the midpoint.
func (r rt) fragTCP() *Func {
	const (
		src Local = iota
		dd
		size
		ov
		d1
		d2
		n
		dec
		plen
		fs
		hdrs
		ofs
		f1
		f2
		iphl
		seqo
		res
		nLocals
	)
	dup := []Stmt{
		CallTo(res, fnCopy, d1, src), ifErr(res),
		CallTo(res, fnCopy, d2, src), ifErr(res),
		Return(Const(0)),
	}
	return &Func{Name: fnFragTCP, Params: 4, Locals: int(nLocals), Body: []Stmt{
		Set(d1, And(dd, Const(0xff))),
		Set(d2, Shr(dd, Const(8))),
		Call(fnDecode, src),
		Set(dec, r.get(src, sDec)),
		If(Eq(And(dec, Const(decTCPHeader)), Const(0)), dup...),
		Set(plen, Const(0)),
		If(Ne(And(dec, Const(decTCPPay)), Const(0)),
			Set(plen, Sub(r.get(src, sIPEnd), Add(r.get(src, sIHL4), r.get(src, sTHL))))),
		If(Eq(plen, Const(0)), dup...),
		Set(n, r.get(src, sLen)),
		Set(fs, size),
		If(OrC(Eq(fs, Const(^uint64(0))), Gt(fs, Sub(plen, Const(1)))), Set(fs, Div(plen, Const(2)))),
		Set(hdrs, Sub(n, plen)),
		If(Gt(ov, Sub(plen, fs)), Set(ov, Sub(plen, fs))),
		Set(ofs, Sub(n, r.get(src, sIPEnd))),
		// First segment.
		Set(f1, Add(Add(hdrs, fs), ov)),
		CallTo(res, fnMove, Or(d1, Shl(src, Const(8))), Const(0), Const(0), f1),
		ifErr(res),
		If(Lt(f1, Add(ofs, Const(20))), Fail()),
		Store16(r.pk(d1, Add(ofs, Const(2))), And(Sub(f1, ofs), Const(0xffff))),
		Set(iphl, Shl(And(Load8(r.pk(d1, ofs)), Const(0xf)), Const(2))),
		r.put(d1, sLen, f1),
		r.fixSums(d1, dec),
		// Second segment: the headers, then the payload from fs on.
		Set(f2, Sub(n, fs)),
		CallTo(res, fnMove, Or(d2, Shl(src, Const(8))), Const(0), Const(0), hdrs),
		ifErr(res),
		CallTo(res, fnMove, Or(d2, Shl(src, Const(8))), hdrs, Add(hdrs, fs), Sub(plen, fs)),
		ifErr(res),
		Store16(r.pk(d2, Add(ofs, Const(2))), And(Sub(f2, ofs), Const(0xffff))),
		Set(seqo, Add(Add(ofs, iphl), Const(4))),
		If(Gt(Add(seqo, Const(4)), f2), Fail()),
		Store32(r.pk(d2, seqo), And(Add(Load32(r.pk(d2, seqo)), fs), Const(0xffffffff))),
		r.put(d2, sLen, f2),
		r.fixSums(d2, dec),
	}}
}

// fragIP splits a datagram's payload at size 8-byte blocks, as the library's
// FragmentIPPacket does. Slots are packed as d1 | d2<<8.
func (r rt) fragIP() *Func {
	const (
		src Local = iota
		dd
		size
		d1
		d2
		n
		dec
		plen
		fs
		ofs
		hl
		off
		end1
		ff
		res
		nLocals
	)
	dup := []Stmt{
		CallTo(res, fnCopy, d1, src), ifErr(res),
		CallTo(res, fnCopy, d2, src), ifErr(res),
		Return(Const(0)),
	}
	ipsum := func(d Local) []Stmt {
		return []Stmt{
			Call(fnDecode, d),
			If(Eq(And(r.get(d, sDec), Const(decPayload)), Const(0)), Fail()),
			Call(fnIPCsum, d, r.get(d, sIHL4)),
			r.put(d, sFlags, Const(0)),
		}
	}
	body := []Stmt{
		Set(d1, And(dd, Const(0xff))),
		Set(d2, Shr(dd, Const(8))),
		Call(fnDecode, src),
		Set(dec, r.get(src, sDec)),
		Set(plen, Const(0)),
		If(Ne(And(dec, Const(decPayload)), Const(0)),
			Set(plen, Sub(r.get(src, sIPEnd), r.get(src, sIHL4)))),
		If(Eq(plen, Const(0)), dup...),
		Set(fs, size),
		If(OrC(OrC(Eq(fs, Const(^uint64(0))), Gt(Mul(fs, Const(8)), plen)), Le(plen, Const(8))),
			Set(fs, Div(plen, Const(16)))),
		If(Eq(fs, Const(0)), dup...),
		Set(n, r.get(src, sLen)),
		Set(ofs, Sub(n, r.get(src, sIPEnd))),
		If(Gt(Add(ofs, Const(20)), n), Fail()),
		Set(hl, Shl(And(Load8(r.pk(src, ofs)), Const(0xf)), Const(2))),
		Set(off, Mul(fs, Const(8))),
		// First fragment: MF set, offset zero, cut after off payload bytes.
		CallTo(res, fnCopy, d1, src), ifErr(res),
		Store16(r.pk(d1, Add(ofs, Const(2))), And(Add(hl, off), Const(0xffff))),
		Set(ff, Load16(r.pk(d1, Add(ofs, Const(6))))),
		Store16(r.pk(d1, Add(ofs, Const(6))), And(Or(ff, Const(0x2000)), Const(0xe000))),
		Set(end1, And(Add(Add(ofs, hl), off), Const(0xffff))),
		If(Gt(end1, n), Fail()),
		r.put(d1, sLen, end1),
	}
	body = append(body, ipsum(d1)...)
	body = append(body,
		// Second fragment: the header, then the payload from off on.
		If(Gt(Add(Add(ofs, hl), off), n), Fail()),
		CallTo(res, fnMove, Or(d2, Shl(src, Const(8))), Const(0), Const(0), Add(ofs, hl)),
		ifErr(res),
		CallTo(res, fnMove, Or(d2, Shl(src, Const(8))), Add(ofs, hl), Add(Add(ofs, hl), off),
			Sub(n, Add(Add(ofs, hl), off))),
		ifErr(res),
		Store16(r.pk(d2, Add(ofs, Const(2))), And(Sub(Add(hl, plen), off), Const(0xffff))),
		Set(ff, Load16(r.pk(src, Add(ofs, Const(6))))),
		Store16(r.pk(d2, Add(ofs, Const(6))), And(Add(And(ff, Const(0xc000)), fs), Const(0xffff))),
		r.put(d2, sLen, Sub(n, off)),
	)
	body = append(body, ipsum(d2)...)
	return &Func{Name: fnFragIP, Params: 3, Locals: int(nLocals), Body: body}
}

// prepOut readies an output slot for transmission. On egress a
// CHECKSUM_PARTIAL skb still has its TCP checksum completed by the kernel
// after TC: the two bytes at csum_start+csum_offset become the folded sum of
// everything from csum_start. The value written there now is chosen so that
// the completed bytes equal the ones the strategy produced.
func (r rt) prepOut() *Func {
	const (
		s Local = iota
		cs
		k
		wl
		d
		dec
		strict
		w
		x
		nLocals
	)
	if r.t.Ingress {
		return &Func{Name: fnPrepOut, Params: 1, Locals: 1, Body: []Stmt{Set(0, Param(1))}}
	}
	body := []Stmt{
		Set(s, Param(1)),
		If(Ne(r.mget(mIPSummed), Const(checksumPartial)), Return(Const(0))),
		Set(cs, r.mget(mCsumStart)),
		Set(k, Add(cs, r.mget(mCsumOff))),
		Set(wl, r.get(s, sLen)),
		If(OrC(Lt(wl, Add(k, Const(2))), Ne(And(cs, Const(1)), Const(0))), Fail()),
		Set(d, LoadN(r.pk(s, k), 2)),
		Call(fnDecode, s),
		Set(dec, r.get(s, sDec)),
		Set(strict, Const(1)),
		If(AndC(AndC(Ne(And(dec, Const(decTCPOK)), Const(0)), Eq(r.get(s, sIHL4), cs)),
			Eq(r.mget(mCsumOff), Const(16))), Set(strict, Const(0))),
		If(AndC(Ne(strict, Const(0)), Eq(d, Const(0))), Fail()),
		StoreN(r.pk(s, k), 2, Const(0)),
		CallTo(w, fnCsum, s, cs, Sub(wl, cs)),
		ifErr(w),
	}
	body = append(body, fold16(w)...)
	body = append(body, Set(x, Add(Xor(d, Const(0xffff)), Xor(w, Const(0xffff)))))
	body = append(body, fold16(x)...)
	body = append(body, StoreN(r.pk(s, k), 2, x))
	return &Func{Name: fnPrepOut, Params: 1, Locals: int(nLocals), Body: body}
}

// writeOut replaces the skb's datagram with a slot.
func (r rt) writeOut() *Func {
	const (
		s Local = iota
		wl
		nl
		res
		nLocals
	)
	l2 := uint64(r.t.L2)
	flags := uint64(bpfFInvalidHash)
	if r.t.Ingress {
		flags |= bpfFRecomputeCsum
	}
	body := []Stmt{
		Set(s, Param(1)),
		Set(wl, r.get(s, sLen)),
		Set(nl, Add(wl, Const(l2))),
		// Both helpers check and fail before they change the skb, so the skb
		// is dirty only once one of them succeeded: a resize that succeeds
		// followed by a failed store leaves it half rewritten.
		If(Ne(nl, Ctx(skbLen, asm.Word)),
			HelperTo(res, asm.FnSkbChangeTail, ArgCtx(), ArgVal(nl), ArgVal(Const(0))),
			If(Ne(res, Const(0)), Fail()),
			r.mput(mDirty, Const(1))),
		HelperTo(res, asm.FnSkbStoreBytes, ArgCtx(), ArgVal(Const(l2)),
			ArgPtr(r.pk(s, Const(0))), ArgSize(wl, 1, r.slotMax()), ArgVal(Const(flags))),
		If(Ne(res, Const(0)), Fail()),
		r.mput(mDirty, Const(1)),
	}
	if r.t.Ingress {
		body = append(body,
			If(AndC(Eq(r.mget(mIPSummed), Const(checksumUnnecessary)),
				Ne(And(r.get(s, sFlags), Const(sfExplicitTCPCsum)), Const(0))),
				Helper(asm.FnCsumLevel, ArgCtx(), ArgVal(Const(bpfCsumLevelReset)))))
	}
	return &Func{Name: fnWriteOut, Params: 1, Locals: int(nLocals), Body: body}
}

// Offsets of struct __sk_buff fields.
const (
	skbLen      = 0
	skbMark     = 8
	skbProtocol = 16
	skbIfindex  = 40
	skbTCIndex  = 44
	skbTstamp   = 152
	skbGSOSegs  = 164
)
