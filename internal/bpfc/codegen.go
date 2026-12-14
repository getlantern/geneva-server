package bpfc

import (
	"fmt"
	"math"

	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

// Program is a set of IR functions compiled into one BPF program. Funcs[0] is
// the entry point; the rest are global subprograms the verifier checks once
// each, independently of their callers.
type Program struct {
	Funcs []*Func
	// ScratchMap names the per-CPU scratch array (indexed by CPU id) that
	// Region addresses resolve into.
	ScratchMap MapRef
}

// Stack layout of every function, as offsets from the frame pointer.
const (
	stackKey     = -8
	stackLocal0  = -16 // parameters 1..n are stored in locals 0..n-1
	maxArgTemps  = 5
	maxStackSize = 512
)

// Compile lowers p to instructions.
func (p *Program) Compile() (asm.Instructions, error) {
	if len(p.Funcs) == 0 {
		return nil, fmt.Errorf("program has no functions")
	}
	bodies := make(map[string]asm.Instructions, len(p.Funcs))
	for i, f := range p.Funcs {
		if _, dup := bodies[f.Name]; dup {
			return nil, fmt.Errorf("function %s defined twice", f.Name)
		}
		g := &FuncGen{prog: p, fn: f, entry: i == 0}
		insns, err := g.compile()
		if err != nil {
			return nil, fmt.Errorf("function %s: %w", f.Name, err)
		}
		bodies[f.Name] = insns
	}
	// The kernel rejects functions nothing calls, so only those reachable
	// from the entry point are emitted.
	reach := map[string]bool{p.Funcs[0].Name: true}
	queue := []string{p.Funcs[0].Name}
	for len(queue) > 0 {
		name := queue[0]
		queue = queue[1:]
		for _, ins := range bodies[name] {
			if !ins.IsFunctionCall() {
				continue
			}
			callee := ins.Reference()
			if _, ok := bodies[callee]; !ok {
				return nil, fmt.Errorf("function %s calls undefined %s", name, callee)
			}
			if !reach[callee] {
				reach[callee] = true
				queue = append(queue, callee)
			}
		}
	}
	var out asm.Instructions
	for _, f := range p.Funcs {
		if reach[f.Name] {
			out = append(out, bodies[f.Name]...)
		}
	}
	return out, nil
}

// FuncGen generates one function. Raw statements receive it.
type FuncGen struct {
	prog    *Program
	fn      *Func
	entry   bool
	insns   asm.Instructions
	pending string
	labels  int
	used    [11]bool
	loops   []string
	err     error
}

var tempRegs = []asm.Register{asm.R0, asm.R1, asm.R2, asm.R3, asm.R4, asm.R5, asm.R8, asm.R9}

// Ctx and Scratch are the registers that hold the context and scratch value
// pointer for the whole function.
const (
	RegCtx     = asm.R6
	RegScratch = asm.R7
)

func (g *FuncGen) fail(format string, a ...any) {
	if g.err == nil {
		g.err = fmt.Errorf(format, a...)
	}
}

// Emit appends an instruction, binding any pending label to it.
func (g *FuncGen) Emit(ins asm.Instruction) {
	if g.pending != "" {
		ins = ins.WithSymbol(g.pending)
		g.pending = ""
	}
	g.insns = append(g.insns, ins)
}

// NewLabel returns a function-unique label.
func (g *FuncGen) NewLabel() string {
	g.labels++
	return fmt.Sprintf("%s__L%d", g.fn.Name, g.labels)
}

// Bind binds label to the next emitted instruction.
func (g *FuncGen) Bind(label string) {
	if g.pending != "" {
		// Two labels at one position: a jump to the next instruction
		// carries the first.
		g.Emit(nop())
	}
	g.pending = label
}

// FailLabel is where a function returns ErrRuntime.
func (g *FuncGen) FailLabel() string { return g.fn.Name + "__fail" }

// Alloc takes a free temporary register.
func (g *FuncGen) Alloc() asm.Register {
	for _, r := range tempRegs {
		if !g.used[r] {
			g.used[r] = true
			return r
		}
	}
	g.fail("expression needs more than %d registers", len(tempRegs))
	return asm.R9
}

// Free returns a temporary register.
func (g *FuncGen) Free(r asm.Register) { g.used[r] = false }

// LocalOff is the frame offset of a local.
func (g *FuncGen) LocalOff(l Local) int16 {
	if int(l) < 0 || int(l) >= g.fn.Locals {
		g.fail("local %d out of range (%d locals)", l, g.fn.Locals)
	}
	return int16(stackLocal0 - 8*int(l))
}

func (g *FuncGen) argOff(j int) int16 {
	return int16(stackLocal0 - 8*g.fn.Locals - 8*j)
}

func (g *FuncGen) compile() (asm.Instructions, error) {
	f := g.fn
	if f.Params < 0 || f.Params > 4 {
		return nil, fmt.Errorf("%d params (max 4)", f.Params)
	}
	if -int(g.argOff(maxArgTemps)) > maxStackSize {
		return nil, fmt.Errorf("%d locals exceed the BPF stack", f.Locals)
	}
	// Prologue.
	g.Emit(asm.Mov.Reg(RegCtx, asm.R1))
	if f.Locals < f.Params {
		return nil, fmt.Errorf("%d locals cannot hold %d params", f.Locals, f.Params)
	}
	for i := 1; i <= f.Params; i++ {
		g.Emit(asm.StoreMem(asm.RFP, g.LocalOff(Local(i-1)), asm.Register(i+1), asm.DWord))
	}
	if !f.NoScratch {
		g.Emit(asm.FnGetSmpProcessorId.Call())
		g.Emit(asm.StoreMem(asm.RFP, stackKey, asm.R0, asm.Word))
		g.Emit(asm.LoadMapPtr(asm.R1, 0).WithReference(string(g.prog.ScratchMap)))
		g.Emit(asm.Mov.Reg(asm.R2, asm.RFP))
		g.Emit(asm.Add.Imm(asm.R2, stackKey))
		g.Emit(asm.FnMapLookupElem.Call())
		g.Emit(asm.JEq.Imm(asm.R0, 0, g.FailLabel()))
		g.Emit(asm.Mov.Reg(RegScratch, asm.R0))
	}
	g.stmts(f.Body)
	// Implicit return 0.
	g.Emit(asm.Mov.Imm(asm.R0, 0))
	g.Emit(asm.Return())
	g.Bind(g.FailLabel())
	g.stmts(f.OnFail)
	fv := uint64(ErrRuntime)
	if f.FailValue != 0 {
		fv = f.FailValue
	}
	g.LoadConst(asm.R0, fv)
	g.Emit(asm.Return())
	if g.err != nil {
		return nil, g.err
	}

	params := []btf.FuncParam{{Name: "ctx", Type: &btf.Pointer{Target: &btf.Struct{Name: "__sk_buff"}}}}
	for i := 1; i <= f.Params; i++ {
		params = append(params, btf.FuncParam{Name: fmt.Sprintf("p%d", i), Type: btfU64})
	}
	meta := &btf.Func{
		Name:    f.Name,
		Linkage: btf.GlobalFunc,
		Type:    &btf.FuncProto{Return: btfS64, Params: params},
	}
	g.insns[0] = btf.WithFuncMetadata(g.insns[0].WithSymbol(f.Name), meta)
	out := reachable(g.insns)
	if err := checkJumpDisplacements(out); err != nil {
		return nil, err
	}
	return out, nil
}

// checkJumpDisplacements verifies every label jump fits in a signed 16-bit
// BPF instruction offset (cilium/ebpf narrows offsets silently on marshal).
func checkJumpDisplacements(insns asm.Instructions) error {
	rawPos := make([]int, len(insns)+1)
	symPos := make(map[string]int)
	for i, ins := range insns {
		if s := ins.Symbol(); s != "" {
			symPos[s] = rawPos[i]
		}
		rawPos[i+1] = rawPos[i] + int(ins.Size()/asm.InstructionSize)
	}
	for i, ins := range insns {
		op := ins.OpCode
		if !op.Class().IsJump() || ins.IsFunctionCall() || ins.IsBuiltinCall() || ins.IsKfuncCall() || op.JumpOp() == asm.Exit {
			continue
		}
		ref := ins.Reference()
		if ref == "" {
			continue
		}
		target, ok := symPos[ref]
		if !ok {
			return fmt.Errorf("jump to undefined label %q", ref)
		}
		disp := target - rawPos[i+1]
		if disp < math.MinInt16 || disp > math.MaxInt16 {
			return fmt.Errorf("%w: branch to %s exceeds 16-bit jump displacement (%d instructions)", ErrUnsupported, ref, disp)
		}
	}
	return nil
}

// reachable drops the instructions control flow cannot reach, which the
// verifier rejects.
func reachable(insns asm.Instructions) asm.Instructions {
	at := make(map[string]int)
	for i, ins := range insns {
		if s := ins.Symbol(); s != "" {
			at[s] = i
		}
	}
	seen := make([]bool, len(insns))
	work := []int{0}
	for len(work) > 0 {
		i := work[len(work)-1]
		work = work[:len(work)-1]
		for i < len(insns) && !seen[i] {
			seen[i] = true
			ins := insns[i]
			op := ins.OpCode
			if !op.Class().IsJump() || ins.IsFunctionCall() || ins.IsBuiltinCall() || ins.IsKfuncCall() {
				i++
				continue
			}
			if op.JumpOp() == asm.Exit {
				break
			}
			if ref := ins.Reference(); ref != "" {
				if t, ok := at[ref]; ok {
					work = append(work, t)
				}
			} else {
				work = append(work, i+1+int(ins.Offset))
			}
			if op.JumpOp() == asm.Ja {
				break
			}
			i++
		}
	}
	out := insns[:0:0]
	for i, ins := range insns {
		if seen[i] {
			out = append(out, ins)
		}
	}
	return out
}

var (
	btfU64 = &btf.Int{Name: "unsigned long long", Size: 8}
	btfS64 = &btf.Int{Name: "long long", Size: 8, Encoding: btf.Signed}
)

func (g *FuncGen) stmts(ss []Stmt) {
	for _, s := range ss {
		g.stmt(s)
	}
}

func (g *FuncGen) stmt(s Stmt) {
	switch s := s.(type) {
	case setStmt:
		r := g.expr(s.e)
		g.Emit(asm.StoreMem(asm.RFP, g.LocalOff(s.dst), r, asm.DWord))
		g.Free(r)
	case storeStmt:
		v := g.expr(s.v)
		if s.be && s.size > 1 {
			g.Emit(asm.HostTo(asm.BE, v, sizeOf(s.size)))
		}
		a := g.Address(s.at)
		g.Emit(asm.StoreMem(a, 0, v, sizeOf(s.size)))
		g.Free(a)
		g.Free(v)
	case ifStmt:
		elseL := g.NewLabel()
		g.JumpIfFalse(s.c, elseL)
		g.stmts(s.then)
		if len(s.els) == 0 {
			g.Bind(elseL)
			return
		}
		endL := g.NewLabel()
		g.Emit(asm.Ja.Label(endL))
		g.Bind(elseL)
		g.stmts(s.els)
		g.Bind(endL)
	case loopStmt:
		top, end := g.NewLabel(), g.NewLabel()
		off := g.LocalOff(s.i)
		g.Emit(asm.Instruction{OpCode: asm.StoreImmOp(asm.DWord), Dst: asm.RFP, Offset: off})
		g.Bind(top)
		r := g.Alloc()
		g.Emit(asm.LoadMem(r, asm.RFP, off, asm.DWord))
		g.Emit(asm.JGE.Imm(r, int32(s.max), end))
		n := g.expr(s.n)
		g.Emit(asm.JGE.Reg(r, n, end))
		g.Free(n)
		g.Free(r)
		g.loops = append(g.loops, end)
		g.stmts(s.body)
		g.loops = g.loops[:len(g.loops)-1]
		r = g.Alloc()
		g.Emit(asm.LoadMem(r, asm.RFP, off, asm.DWord))
		g.Emit(asm.Add.Imm(r, 1))
		g.Emit(asm.StoreMem(asm.RFP, off, r, asm.DWord))
		g.Free(r)
		g.Emit(asm.Ja.Label(top))
		g.Bind(end)
	case breakStmt:
		if len(g.loops) == 0 {
			g.fail("break outside a loop")
			return
		}
		g.Emit(asm.Ja.Label(g.loops[len(g.loops)-1]))
	case returnStmt:
		r := g.expr(s.e)
		if r != asm.R0 {
			g.Emit(asm.Mov.Reg(asm.R0, r))
		}
		g.Free(r)
		g.Emit(asm.Return())
	case helperStmt:
		g.helper(s)
	case callStmt:
		if len(s.args) > 4 {
			g.fail("call %s: %d args (max 4)", s.fn, len(s.args))
			return
		}
		spill := make([]int, len(s.args))
		k := 0
		for j, a := range s.args {
			if g.simple(a) {
				continue
			}
			r := g.expr(a)
			spill[j] = k
			g.Emit(asm.StoreMem(asm.RFP, g.argOff(k), r, asm.DWord))
			g.Free(r)
			k++
		}
		g.Emit(asm.Mov.Reg(asm.R1, RegCtx))
		for j, a := range s.args {
			g.load(asm.Register(j+2), a, spill[j])
		}
		g.Emit(asm.Call.Label(s.fn))
		if s.keep {
			g.Emit(asm.StoreMem(asm.RFP, g.LocalOff(s.dst), asm.R0, asm.DWord))
		}
	case atomicAddStmt:
		v := g.expr(s.v)
		a := g.Address(s.at)
		if s.keep {
			g.Emit(fetchAdd(a, v, 0))
		} else {
			g.Emit(asm.AddAtomic.Mem(a, v, asm.DWord, 0))
		}
		if s.keep {
			g.Emit(asm.StoreMem(asm.RFP, g.LocalOff(s.dst), v, asm.DWord))
		}
		g.Free(a)
		g.Free(v)
	case rawStmt:
		s.emit(g)
	case blockStmt:
		g.stmts(s.body)
	case failStmt:
		g.Emit(asm.Ja.Label(g.FailLabel()))
	case mapAddStmt:
		v := g.expr(s.v)
		g.Emit(asm.StoreMem(asm.RFP, g.argOff(0), v, asm.DWord))
		g.Free(v)
		g.Emit(asm.StoreImm(asm.RFP, g.argOff(1), int64(s.key), asm.Word))
		g.Emit(asm.LoadMapPtr(asm.R1, 0).WithReference(string(s.m)))
		g.Emit(asm.Mov.Reg(asm.R2, asm.RFP))
		g.Emit(asm.Add.Imm(asm.R2, int32(g.argOff(1))))
		g.Emit(asm.FnMapLookupElem.Call())
		miss, end := g.NewLabel(), g.NewLabel()
		g.Emit(asm.JEq.Imm(asm.R0, 0, miss))
		g.Emit(asm.LoadMem(asm.R1, asm.RFP, g.argOff(0), asm.DWord))
		switch {
		case s.fetch:
			g.Emit(fetchAdd(asm.R0, asm.R1, s.off))
			g.Emit(asm.StoreMem(asm.RFP, g.LocalOff(s.dst), asm.R1, asm.DWord))
		case s.atomic:
			g.Emit(asm.AddAtomic.Mem(asm.R0, asm.R1, asm.DWord, s.off))
		default:
			g.Emit(asm.LoadMem(asm.R2, asm.R0, s.off, asm.DWord))
			g.Emit(asm.Add.Reg(asm.R2, asm.R1))
			g.Emit(asm.StoreMem(asm.R0, s.off, asm.R2, asm.DWord))
		}
		g.Emit(asm.Ja.Label(end))
		g.Bind(miss)
		if s.fetch {
			g.Emit(asm.LoadImm(asm.R1, -1, asm.DWord))
			g.Emit(asm.StoreMem(asm.RFP, g.LocalOff(s.dst), asm.R1, asm.DWord))
		} else {
			g.Emit(nop())
		}
		g.Bind(end)
	case mapGetStmt:
		k := g.expr(s.key)
		g.Emit(asm.StoreMem(asm.RFP, g.argOff(1), k, asm.Word))
		g.Free(k)
		g.Emit(asm.LoadMapPtr(asm.R1, 0).WithReference(string(s.m)))
		g.Emit(asm.Mov.Reg(asm.R2, asm.RFP))
		g.Emit(asm.Add.Imm(asm.R2, int32(g.argOff(1))))
		g.Emit(asm.FnMapLookupElem.Call())
		miss, end := g.NewLabel(), g.NewLabel()
		g.Emit(asm.JEq.Imm(asm.R0, 0, miss))
		g.Emit(asm.LoadMem(asm.R1, asm.R0, s.off, asm.DWord))
		g.Emit(asm.Ja.Label(end))
		g.Bind(miss)
		g.LoadConst(asm.R1, s.def)
		g.Bind(end)
		g.Emit(asm.StoreMem(asm.RFP, g.LocalOff(s.dst), asm.R1, asm.DWord))
	default:
		g.fail("unknown statement %T", s)
	}
}

func (g *FuncGen) helper(s helperStmt) {
	if len(s.args) > 5 {
		g.fail("helper %v: %d args", s.fn, len(s.args))
		return
	}
	// Complex arguments are evaluated into stack temporaries first:
	// evaluation uses r1..r5 as scratch, so argument registers are only
	// loaded at the end.
	spill := make([]int, len(s.args))
	k := 0
	for j, a := range s.args {
		var e Expr
		switch a := a.(type) {
		case scalarArg:
			e = a.e
		case sizeArg:
			e = a.e
		case ptrArg:
			r := g.Address(a.at)
			spill[j] = k
			g.Emit(asm.StoreMem(asm.RFP, g.argOff(k), r, asm.DWord))
			g.Free(r)
			k++
			continue
		default:
			continue
		}
		if g.simple(e) {
			continue
		}
		r := g.expr(e)
		spill[j] = k
		g.Emit(asm.StoreMem(asm.RFP, g.argOff(k), r, asm.DWord))
		g.Free(r)
		k++
	}
	for j, a := range s.args {
		dst := asm.Register(j + 1)
		switch a := a.(type) {
		case ctxArg:
			g.Emit(asm.Mov.Reg(dst, RegCtx))
		case scalarArg:
			g.load(dst, a.e, spill[j])
		case ptrArg:
			g.Emit(asm.LoadMem(dst, asm.RFP, g.argOff(spill[j]), asm.DWord))
		case sizeArg:
			g.load(dst, a.e, spill[j])
			g.Emit(asm.JGT.Imm(dst, int32(a.max), g.FailLabel()))
			if a.min > 0 {
				g.Emit(asm.JLT.Imm(dst, int32(a.min), g.FailLabel()))
			}
		case mapArg:
			g.Emit(asm.LoadMapPtr(dst, 0).WithReference(string(a.m)))
		}
	}
	g.Emit(s.fn.Call())
	if s.keep {
		g.Emit(asm.StoreMem(asm.RFP, g.LocalOff(s.dst), asm.R0, asm.DWord))
	}
}

// Address computes a bounded pointer into the scratch value.
func (g *FuncGen) Address(a Addr) asm.Register {
	if g.fn.NoScratch {
		g.fail("scratch access in a function without scratch")
	}
	r := g.expr(a.Idx)
	if a.R.IdxMask != -1 {
		g.Emit(asm.And.Imm(r, a.R.IdxMask))
	}
	if a.Slot != nil {
		s := g.expr(a.Slot)
		g.Emit(asm.JGE.Imm(s, a.R.Slots, g.FailLabel()))
		if sh := log2(a.R.Stride); sh >= 0 {
			g.Emit(asm.LSh.Imm(s, int32(sh)))
		} else {
			g.Emit(asm.Mul.Imm(s, a.R.Stride))
		}
		g.Emit(asm.Add.Reg(r, s))
		g.Free(s)
	}
	if a.R.Base != 0 {
		g.Emit(asm.Add.Imm(r, a.R.Base))
	}
	g.Emit(asm.Add.Reg(r, RegScratch))
	return r
}

func log2(v int32) int {
	for i := 0; i < 31; i++ {
		if int32(1)<<i == v {
			return i
		}
	}
	return -1
}

func sizeOf(n int) asm.Size {
	switch n {
	case 1:
		return asm.Byte
	case 2:
		return asm.Half
	case 4:
		return asm.Word
	default:
		return asm.DWord
	}
}

func fitsImm(v uint64) bool { return v <= math.MaxInt32 }

// LoadConst loads v into r.
func (g *FuncGen) LoadConst(r asm.Register, v uint64) {
	if fitsImm(v) {
		g.Emit(asm.Mov.Imm(r, int32(v)))
	} else {
		g.Emit(asm.LoadImm(r, int64(v), asm.DWord))
	}
}

// Expr evaluates e into a newly allocated register.
func (g *FuncGen) Expr(e Expr) asm.Register { return g.expr(e) }

func (g *FuncGen) expr(e Expr) asm.Register {
	switch e := e.(type) {
	case Const:
		r := g.Alloc()
		g.LoadConst(r, uint64(e))
		return r
	case Local:
		r := g.Alloc()
		g.Emit(asm.LoadMem(r, asm.RFP, g.LocalOff(e), asm.DWord))
		return r
	case paramExpr:
		if int(e) < 1 || int(e) > g.fn.Params {
			g.fail("param %d out of range", e)
		}
		r := g.Alloc()
		g.Emit(asm.LoadMem(r, asm.RFP, g.LocalOff(Local(e-1)), asm.DWord))
		return r
	case ctxExpr:
		r := g.Alloc()
		g.Emit(asm.LoadMem(r, RegCtx, e.off, e.size))
		return r
	case binExpr:
		a := g.expr(e.a)
		if c, ok := e.b.(Const); ok && fitsImm(uint64(c)) {
			g.Emit(e.op.Imm(a, int32(c)))
			return a
		}
		b := g.expr(e.b)
		g.Emit(e.op.Reg(a, b))
		g.Free(b)
		return a
	case loadExpr:
		a := g.Address(e.at)
		g.Emit(asm.LoadMem(a, a, 0, sizeOf(e.size)))
		if e.be && e.size > 1 {
			g.Emit(asm.HostTo(asm.BE, a, sizeOf(e.size)))
		}
		return a
	case condValue:
		r := g.Alloc()
		end := g.NewLabel()
		g.Emit(asm.Mov.Imm(r, 0))
		g.JumpIfFalse(e.c, end)
		g.Emit(asm.Mov.Imm(r, 1))
		g.Bind(end)
		return r
	default:
		g.fail("unknown expression %T", e)
		return g.Alloc()
	}
}

var negate = map[asm.JumpOp]asm.JumpOp{
	asm.JEq: asm.JNE, asm.JNE: asm.JEq,
	asm.JLT: asm.JGE, asm.JGE: asm.JLT,
	asm.JLE: asm.JGT, asm.JGT: asm.JLE,
	asm.JSLT: asm.JSGE, asm.JSGE: asm.JSLT,
	asm.JSLE: asm.JSGT, asm.JSGT: asm.JSLE,
}

// JumpIfFalse jumps to label when c does not hold.
func (g *FuncGen) JumpIfFalse(c Cond, label string) {
	switch c := c.(type) {
	case cmpCond:
		g.cmpJump(negate[c.op], c.a, c.b, label)
	case andCond:
		g.JumpIfFalse(c.a, label)
		g.JumpIfFalse(c.b, label)
	case orCond:
		t := g.NewLabel()
		g.JumpIfTrue(c.a, t)
		g.JumpIfFalse(c.b, label)
		g.Bind(t)
	case notCond:
		g.JumpIfTrue(c.c, label)
	}
}

// JumpIfTrue jumps to label when c holds.
func (g *FuncGen) JumpIfTrue(c Cond, label string) {
	switch c := c.(type) {
	case cmpCond:
		g.cmpJump(c.op, c.a, c.b, label)
	case andCond:
		f := g.NewLabel()
		g.JumpIfFalse(c.a, f)
		g.JumpIfTrue(c.b, label)
		g.Bind(f)
	case orCond:
		g.JumpIfTrue(c.a, label)
		g.JumpIfTrue(c.b, label)
	case notCond:
		g.JumpIfFalse(c.c, label)
	}
}

func (g *FuncGen) cmpJump(op asm.JumpOp, a, b Expr, label string) {
	ra := g.expr(a)
	if c, ok := b.(Const); ok && fitsImm(uint64(c)) {
		g.Emit(op.Imm(ra, int32(c), label))
	} else {
		rb := g.expr(b)
		g.Emit(op.Reg(ra, rb, label))
		g.Free(rb)
	}
	g.Free(ra)
}

// nop is `ja +0`.
func nop() asm.Instruction {
	return asm.Instruction{OpCode: asm.OpCode(asm.JumpClass).SetJumpOp(asm.Ja)}
}

// simple reports whether e loads into a register without scratch registers.
func (g *FuncGen) simple(e Expr) bool {
	switch e.(type) {
	case Const, Local, paramExpr:
		return true
	}
	return false
}

// load puts an argument into dst: simple expressions directly, others from
// spill temporary k.
func (g *FuncGen) load(dst asm.Register, e Expr, k int) {
	switch e := e.(type) {
	case Const:
		g.LoadConst(dst, uint64(e))
	case Local:
		g.Emit(asm.LoadMem(dst, asm.RFP, g.LocalOff(e), asm.DWord))
	case paramExpr:
		g.Emit(asm.LoadMem(dst, asm.RFP, g.LocalOff(Local(e-1)), asm.DWord))
	default:
		g.Emit(asm.LoadMem(dst, asm.RFP, g.argOff(k), asm.DWord))
	}
}

// fetchAdd is `src = atomic_fetch_add((u64 *)(dst + off), src)`.
//
// cilium/ebpf v0.22.0 encodes the immediate of an atomic instruction before
// deriving it from the opcode, so asm.FetchAdd goes out as a plain atomic add
// and src keeps the addend. An opcode without atomic op bits reads as
// AddAtomic, and the immediate is then taken from Constant.
func fetchAdd(dst, src asm.Register, off int16) asm.Instruction {
	return asm.Instruction{
		OpCode:   asm.OpCode(asm.StXClass).SetMode(asm.AtomicMode).SetSize(asm.DWord),
		Dst:      dst,
		Src:      src,
		Offset:   off,
		Constant: int64(asm.FetchAdd >> 8),
	}
}
