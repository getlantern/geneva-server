package bpfdp

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/getlantern/geneva/strategy"
	"golang.org/x/sys/unix"

	"github.com/getlantern/geneva-server/internal/bpfc"
)

// generation is one strategy's loaded programs, outbound and inbound, each
// with its own gas and counter maps.
type generation struct {
	delay bool
	progs [2]*ebpf.Program
	gas   [2]*ebpf.Map
	stats [2]*ebpf.Map
}

func (g *generation) close() {
	for i := range 2 {
		for _, c := range []interface{ Close() error }{g.progs[i], g.gas[i], g.stats[i]} {
			if c != nil {
				_ = c.Close()
			}
		}
	}
}

// ErrRejected marks a strategy the datapath will never load: the compiler or
// the verifier refuses it. Any other Load error is operational (memory,
// permissions) and may not recur.
var ErrRejected = errors.New("strategy rejected by the datapath")

// Load compiles a strategy and loads it as generation id, ready to be
// tail-called by the dispatchers. Loading is where the verifier accepts or
// rejects it. It does not change which generation new connections get.
func (d *Datapath) Load(id uint32, s *strategy.Strategy) (retErr error) {
	if id == 0 || id > bpfc.MaxGeneration {
		return fmt.Errorf("generation %d out of range 1..%d", id, bpfc.MaxGeneration)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return errors.New("datapath is closed")
	}
	if d.gens[id] != nil {
		return fmt.Errorf("generation %d is already loaded", id)
	}
	g := &generation{}
	defer func() {
		if retErr != nil {
			g.close()
		}
	}()
	for i, t := range d.targets {
		f := s.Outbound
		if t.Ingress {
			f = s.Inbound
		}
		dir, err := bpfc.Compile(f, t)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrRejected, err)
		}
		if dir.Delay && !t.Ingress {
			g.delay = true
		}
		attach := ebpf.AttachTCXEgress
		if t.Ingress {
			attach = ebpf.AttachTCXIngress
		}
		spec, err := dir.ProgramSpec(fmt.Sprintf("gnv_g%d_%s", id, dirName(t.Ingress)), attach)
		if err != nil {
			return err
		}
		if g.gas[i], err = ebpf.NewMap(bpfc.GasSpec()); err != nil {
			return fmt.Errorf("gas map: %w", err)
		}
		if g.stats[i], err = ebpf.NewMap(bpfc.StatsSpec()); err != nil {
			return fmt.Errorf("stats map: %w", err)
		}
		g.progs[i], err = d.loadProgram(spec, map[string]*ebpf.Map{
			string(bpfc.GasMap):   g.gas[i],
			string(bpfc.StatsMap): g.stats[i],
		})
		if err != nil {
			if rejectedByVerifier(err) {
				err = fmt.Errorf("%w: %w", ErrRejected, err)
			}
			return fmt.Errorf("generation %d %s: %w", id, dirName(t.Ingress), err)
		}
	}
	// Flows of an earlier generation with this ID were purged when it was
	// removed; the slot is only filled once both programs loaded.
	for i := range 2 {
		if err := d.progs[i].Put(id, g.progs[i]); err != nil {
			for j := range i {
				_ = d.progs[j].Delete(id)
			}
			return fmt.Errorf("install generation %d: %w", id, err)
		}
	}
	d.gens[id] = g
	return nil
}

// rejectedByVerifier reports whether a program load failed because the
// verifier refused the program, which it does again on every load. The
// verifier refuses with EACCES or EINVAL, or E2BIG past its complexity
// limit, and leaves a log. A load that failed for want of memory or
// permission comes back as a VerifierError too, without a log or with
// another errno.
func rejectedByVerifier(err error) bool {
	var ve *ebpf.VerifierError
	if !errors.As(err, &ve) || len(ve.Log) == 0 {
		return false
	}
	return errors.Is(err, unix.EACCES) || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.E2BIG)
}

// Delays reports whether generation id holds outbound packets back, which
// needs an fq qdisc on the interface.
func (d *Datapath) Delays(id uint32) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	g := d.gens[id]
	return g != nil && g.delay
}

// Remove unloads generation id and forgets every flow still assigned to
// it, so a later generation reusing the ID never inherits them: their
// packets pass unprocessed. The caller must have made another generation
// (or none) active first. Removing an ID that is no longer loaded only
// purges its flows, so a call whose purge failed can be retried.
func (d *Datapath) Remove(id uint32) error {
	d.mu.Lock()
	if d.gens[id] != nil {
		active, err := d.activeLocked()
		if err != nil {
			d.mu.Unlock()
			return err
		}
		if active == id {
			d.mu.Unlock()
			return fmt.Errorf("generation %d is active", id)
		}
		if err := d.unloadLocked(id); err != nil {
			d.mu.Unlock()
			return err
		}
	}
	d.mu.Unlock()
	// An ID no longer loaded was unloaded by an earlier call whose purge
	// failed, or by Unload: finish it without holding d.mu across the scan.
	if _, err := d.purgeFlows(func(gen uint32) bool { return gen == id }, nil); err != nil {
		return fmt.Errorf("purge flows of generation %d: %w", id, err)
	}
	return nil
}

// Unload unloads generation id and keeps its flows: a later Load of the
// same strategy as id resumes them. Until then their packets pass
// unprocessed. It is for undoing loads, before any connection of this
// process was assigned to id; the flows may be pinned by a previous one.
func (d *Datapath) Unload(id uint32) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.gens[id] == nil {
		return nil
	}
	return d.unloadLocked(id)
}

func (d *Datapath) unloadLocked(id uint32) error {
	g := d.gens[id]
	var errs []error
	for i := range 2 {
		if err := d.progs[i].Delete(id); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("uninstall generation %d: %w", id, errors.Join(errs...))
	}
	if c, err := g.counters(); err == nil {
		d.retired.Add(c)
	}
	g.close()
	delete(d.gens, id)
	return nil
}

func (d *Datapath) activeLocked() (uint32, error) {
	v := make([]byte, bpfc.ConfigValueSize)
	if err := d.config.Lookup(uint32(0), v); err != nil {
		return 0, err
	}
	return getU32(v), nil
}

func countersFrom(v []uint64) Counters {
	return Counters{
		PacketsIn: v[bpfc.StatPacketsIn], BytesIn: v[bpfc.StatBytesIn],
		PacketsOut: v[bpfc.StatPacketsOut], BytesOut: v[bpfc.StatBytesOut],
		Unchanged: v[bpfc.StatUnchanged], Dropped: v[bpfc.StatDropped],
		Tampered: v[bpfc.StatTampered], Expanded: v[bpfc.StatExpanded],
		Errors: v[bpfc.StatErrors], CloneOK: v[bpfc.StatCloneOK],
		CloneFailed: v[bpfc.StatCloneFailed], EmitFailed: v[bpfc.StatEmitFailed],
	}
}

func (g *generation) counters() (Counters, error) {
	var out Counters
	for _, m := range g.stats {
		v, err := sumPerCPU(m, bpfc.NumStats)
		if err != nil {
			return Counters{}, err
		}
		out.Add(countersFrom(v))
	}
	return out, nil
}

// Counters reads generation id's counters.
func (d *Datapath) Counters(id uint32) (Counters, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	g := d.gens[id]
	if g == nil {
		return Counters{}, false, nil
	}
	c, err := g.counters()
	return c, err == nil, err
}

// Total sums the counters of every generation ever loaded by this
// datapath, removed ones included, so the totals only grow.
func (d *Datapath) Total() (Counters, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := d.retired
	for _, g := range d.gens {
		c, err := g.counters()
		if err != nil {
			return Counters{}, err
		}
		out.Add(c)
	}
	return out, nil
}

// sumPerCPU sums n u64 counters of a per-CPU array's single value.
func sumPerCPU(m *ebpf.Map, n int) ([]uint64, error) {
	var per [][]byte
	if err := m.Lookup(uint32(0), &per); err != nil {
		return nil, err
	}
	out := make([]uint64, n)
	for _, b := range per {
		for i := range out {
			out[i] += binary.NativeEndian.Uint64(b[8*i:])
		}
	}
	return out, nil
}

func dirName(ingress bool) string {
	if ingress {
		return "in"
	}
	return "out"
}

func putU32(b []byte, v uint32) { binary.NativeEndian.PutUint32(b, v) }
func getU32(b []byte) uint32    { return binary.NativeEndian.Uint32(b) }
