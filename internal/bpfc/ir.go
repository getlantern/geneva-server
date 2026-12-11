package bpfc

import (
	"github.com/cilium/ebpf/asm"
)

// The IR is a small structured language the strategy compiler and the
// datapath runtime are written in. Every value is an unsigned 64-bit integer.
// Memory is the per-CPU scratch value, addressed through Regions whose indexes
// are bounded by construction, so every access the code generator emits is
// one the verifier can prove in bounds.

// Expr is an IR expression. Expressions are pure: they never call helpers.
type Expr interface{ isExpr() }

// Local names a 64-bit stack slot of the enclosing function.
type Local int

// Const is an unsigned constant.
type Const uint64

type binExpr struct {
	op   asm.ALUOp
	a, b Expr
}

// loadExpr reads size bytes at region[slot][idx]. Multi-byte loads are big
// endian (network order) when be is set and native otherwise.
type loadExpr struct {
	at   Addr
	size int
	be   bool
}

// ctxExpr reads a field of the program context (struct __sk_buff).
type ctxExpr struct {
	off  int16
	size asm.Size
}

// paramExpr reads a function parameter (1..4; parameter 0 is the context).
type paramExpr int

func (Local) isExpr()     {}
func (Const) isExpr()     {}
func (binExpr) isExpr()   {}
func (loadExpr) isExpr()  {}
func (ctxExpr) isExpr()   {}
func (paramExpr) isExpr() {}

// Region is a window of the scratch value. An address inside it is
// Base + (slot * Stride) + (idx & IdxMask); slot is bounded by Slots.
type Region struct {
	Base    int32
	Stride  int32
	Slots   int32
	IdxMask int32
}

// Addr is a byte address in a region.
type Addr struct {
	R    Region
	Slot Expr // nil when the region has a single slot
	Idx  Expr
}

// At returns the address of idx in slot.
func (r Region) At(slot, idx Expr) Addr { return Addr{R: r, Slot: slot, Idx: idx} }

// Field returns the address of a fixed offset in slot.
func (r Region) Field(slot Expr, off int) Addr { return Addr{R: r, Slot: slot, Idx: Const(off)} }

func bin(op asm.ALUOp, a, b Expr) Expr { return binExpr{op, a, b} }

func Add(a, b Expr) Expr { return bin(asm.Add, a, b) }
func Sub(a, b Expr) Expr { return bin(asm.Sub, a, b) }
func Mul(a, b Expr) Expr { return bin(asm.Mul, a, b) }
func Div(a, b Expr) Expr { return bin(asm.Div, a, b) }
func Mod(a, b Expr) Expr { return bin(asm.Mod, a, b) }
func And(a, b Expr) Expr { return bin(asm.And, a, b) }
func Or(a, b Expr) Expr  { return bin(asm.Or, a, b) }
func Xor(a, b Expr) Expr { return bin(asm.Xor, a, b) }
func Shl(a, b Expr) Expr { return bin(asm.LSh, a, b) }
func Shr(a, b Expr) Expr { return bin(asm.RSh, a, b) }

// Load8/16/32/64 read big-endian values; LoadN reads native order.
func Load8(a Addr) Expr           { return loadExpr{a, 1, false} }
func Load16(a Addr) Expr          { return loadExpr{a, 2, true} }
func Load32(a Addr) Expr          { return loadExpr{a, 4, true} }
func LoadN(a Addr, size int) Expr { return loadExpr{a, size, false} }

// Ctx reads a context field.
func Ctx(off int16, size asm.Size) Expr { return ctxExpr{off, size} }

// Param reads function parameter n (1..4).
func Param(n int) Expr { return paramExpr(n) }

// Cond is a branch condition over unsigned comparisons.
type Cond interface{ isCond() }

type cmpCond struct {
	op   asm.JumpOp
	a, b Expr
}
type andCond struct{ a, b Cond }
type orCond struct{ a, b Cond }
type notCond struct{ c Cond }

func (cmpCond) isCond() {}
func (andCond) isCond() {}
func (orCond) isCond()  {}
func (notCond) isCond() {}

func Eq(a, b Expr) Cond   { return cmpCond{asm.JEq, a, b} }
func Ne(a, b Expr) Cond   { return cmpCond{asm.JNE, a, b} }
func Lt(a, b Expr) Cond   { return cmpCond{asm.JLT, a, b} }
func Le(a, b Expr) Cond   { return cmpCond{asm.JLE, a, b} }
func Gt(a, b Expr) Cond   { return cmpCond{asm.JGT, a, b} }
func Ge(a, b Expr) Cond   { return cmpCond{asm.JGE, a, b} }
func SLt(a, b Expr) Cond  { return cmpCond{asm.JSLT, a, b} }
func Not(c Cond) Cond     { return notCond{c} }
func AndC(a, b Cond) Cond { return andCond{a, b} }
func OrC(a, b Cond) Cond  { return orCond{a, b} }

// Stmt is an IR statement.
type Stmt interface{ isStmt() }

type setStmt struct {
	dst Local
	e   Expr
}
type storeStmt struct {
	at   Addr
	size int
	be   bool
	v    Expr
}
type ifStmt struct {
	c         Cond
	then, els []Stmt
}
type loopStmt struct {
	i    Local
	n    Expr
	max  int
	body []Stmt
}
type breakStmt struct{}
type returnStmt struct{ e Expr }
type helperStmt struct {
	dst  Local
	keep bool
	fn   asm.BuiltinFunc
	args []Arg
}
type callStmt struct {
	dst  Local
	keep bool
	fn   string
	args []Expr
}
type atomicAddStmt struct {
	dst  Local
	keep bool
	at   Addr
	v    Expr
}
type rawStmt struct{ emit func(*FuncGen) }
type mapAddStmt struct {
	m      MapRef
	key    uint32
	off    int16
	v      Expr
	atomic bool
	fetch  bool
	dst    Local
}
type mapGetStmt struct {
	dst Local
	m   MapRef
	key Expr
	off int16
	def uint64
}

func (setStmt) isStmt()       {}
func (storeStmt) isStmt()     {}
func (ifStmt) isStmt()        {}
func (loopStmt) isStmt()      {}
func (breakStmt) isStmt()     {}
func (returnStmt) isStmt()    {}
func (helperStmt) isStmt()    {}
func (callStmt) isStmt()      {}
func (atomicAddStmt) isStmt() {}
func (rawStmt) isStmt()       {}
func (mapAddStmt) isStmt()    {}
func (mapGetStmt) isStmt()    {}

// MapAdd adds v to the u64 at off of key in an array map. Per-CPU maps need
// no atomicity; shared ones take atomic set.
func MapAdd(m MapRef, key uint32, off int16, v Expr, atomic bool) Stmt {
	return mapAddStmt{m: m, key: key, off: off, v: v, atomic: atomic}
}

// MapFetchAdd atomically adds v to the u64 at off of key in an array map and
// stores the previous value in dst (all ones when the key is absent).
func MapFetchAdd(dst Local, m MapRef, key uint32, off int16, v Expr) Stmt {
	return mapAddStmt{m: m, key: key, off: off, v: v, atomic: true, fetch: true, dst: dst}
}

// MapGet loads the u64 at off of a 32-bit key's value into dst, or def when
// the key is absent.
func MapGet(dst Local, m MapRef, key Expr, off int16, def uint64) Stmt {
	return mapGetStmt{dst: dst, m: m, key: key, off: off, def: def}
}

// Set assigns e to dst.
func Set(dst Local, e Expr) Stmt { return setStmt{dst, e} }

// Store8/16/32 write big-endian values; StoreN writes native order.
func Store8(a Addr, v Expr) Stmt           { return storeStmt{a, 1, false, v} }
func Store16(a Addr, v Expr) Stmt          { return storeStmt{a, 2, true, v} }
func Store32(a Addr, v Expr) Stmt          { return storeStmt{a, 4, true, v} }
func StoreN(a Addr, size int, v Expr) Stmt { return storeStmt{a, size, false, v} }

// If runs then when c holds and els otherwise.
func If(c Cond, then ...Stmt) Stmt { return ifStmt{c: c, then: then} }

// IfElse is If with an else branch.
func IfElse(c Cond, then, els []Stmt) Stmt { return ifStmt{c, then, els} }

// For runs body with i = 0..n-1. max bounds the trip count for the verifier;
// n beyond max stops at max.
func For(i Local, n Expr, max int, body ...Stmt) Stmt { return loopStmt{i, n, max, body} }

// Break leaves the innermost loop.
func Break() Stmt { return breakStmt{} }

// Return returns e from the function.
func Return(e Expr) Stmt { return returnStmt{e} }

// Fail returns ErrRuntime from the function.
func Fail() Stmt { return failStmt{} }

type failStmt struct{}

func (failStmt) isStmt() {}

// Helper calls a BPF helper, discarding the result.
func Helper(fn asm.BuiltinFunc, args ...Arg) Stmt { return helperStmt{fn: fn, args: args} }

// HelperTo calls a BPF helper and stores its result in dst.
func HelperTo(dst Local, fn asm.BuiltinFunc, args ...Arg) Stmt {
	return helperStmt{dst: dst, keep: true, fn: fn, args: args}
}

// Call calls a function of the same program, discarding the result.
func Call(fn string, args ...Expr) Stmt { return callStmt{fn: fn, args: args} }

// CallTo calls a function of the same program and stores its result in dst.
func CallTo(dst Local, fn string, args ...Expr) Stmt {
	return callStmt{dst: dst, keep: true, fn: fn, args: args}
}

// AtomicFetchAdd adds v to the 64-bit value at a and stores the previous value
// in dst.
func AtomicFetchAdd(dst Local, a Addr, v Expr) Stmt {
	return atomicAddStmt{dst: dst, keep: true, at: a, v: v}
}

// AtomicAdd adds v to the 64-bit value at a.
func AtomicAdd(a Addr, v Expr) Stmt { return atomicAddStmt{at: a, v: v} }

// Raw emits instructions directly.
func Raw(emit func(*FuncGen)) Stmt { return rawStmt{emit} }

// Arg is a helper argument.
type Arg interface{ isArg() }

type ctxArg struct{}
type scalarArg struct{ e Expr }
type ptrArg struct{ at Addr }
type sizeArg struct {
	e        Expr
	min, max int64
}
type mapArg struct{ m MapRef }

func (ctxArg) isArg()    {}
func (scalarArg) isArg() {}
func (ptrArg) isArg()    {}
func (sizeArg) isArg()   {}
func (mapArg) isArg()    {}

// ArgCtx passes the program context.
func ArgCtx() Arg { return ctxArg{} }

// ArgVal passes a scalar.
func ArgVal(e Expr) Arg { return scalarArg{e} }

// ArgPtr passes a pointer into the scratch value.
func ArgPtr(a Addr) Arg { return ptrArg{a} }

// ArgSize passes a memory size, bounded to [min, max] for the verifier. A
// value outside the bounds fails the function.
func ArgSize(e Expr, min, max int64) Arg { return sizeArg{e, min, max} }

// ArgMap passes a map.
func ArgMap(m MapRef) Arg { return mapArg{m} }

// MapRef names a map the program references; the loader associates it.
type MapRef string

// Func is one BPF function. The first function of a program is its entry.
type Func struct {
	Name   string
	Params int // scalar parameters after the context (0..4)
	Locals int
	Body   []Stmt
	// NoScratch functions do not look up the scratch value.
	NoScratch bool
	// OnFail runs before the function returns FailValue (ErrRuntime when
	// zero) on a failure.
	OnFail    []Stmt
	FailValue uint64
}

// ErrRuntime is the value runtime functions return on failure. Runtime
// functions return values below it on success.
const ErrRuntime = 0x7fff_ffff_ffff_fff0

type condValue struct{ c Cond }

func (condValue) isExpr() {}

// Bool is 1 when c holds and 0 otherwise.
func Bool(c Cond) Expr { return condValue{c} }

type blockStmt struct{ body []Stmt }

func (blockStmt) isStmt() {}

// Block groups statements into one.
func Block(body ...Stmt) Stmt { return blockStmt{body} }
