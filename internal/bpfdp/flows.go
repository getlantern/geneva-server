package bpfdp

import (
	"encoding/binary"
	"errors"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"

	"github.com/getlantern/geneva-server/internal/bpfc"
)

// Flow lifetimes, on the dispatchers' CLOCK_MONOTONIC.
const (
	// HalfClosedTimeout ends a flow that saw a FIN one way and then
	// nothing for this long, like conntrack's FIN_WAIT/CLOSE_WAIT.
	HalfClosedTimeout = bpfc.FlowReuseAfter
	// ClosedGrace keeps a closed flow's entry for late retransmissions.
	ClosedGrace = 30 * time.Second
	// MaxIdle drops a flow silent this long, like conntrack's ESTABLISHED
	// timeout.
	MaxIdle = 5 * 24 * time.Hour
)

type flow struct {
	gen, isn, flags uint32
	idle            time.Duration
}

func (f flow) closed() bool {
	return f.flags&bpfc.FlowRST != 0 ||
		f.flags&(bpfc.FlowFINClient|bpfc.FlowFINServer) == bpfc.FlowFINClient|bpfc.FlowFINServer
}

// live reports whether a flow holds its generation's drain open. A flow
// idle past idleAfter does not (0 disables that).
func (f flow) live(idleAfter time.Duration) bool {
	switch {
	case f.closed():
		return false
	case f.flags != 0 && f.idle >= HalfClosedTimeout:
		return false
	case idleAfter > 0 && f.idle >= idleAfter:
		return false
	case f.idle >= MaxIdle:
		return false
	}
	return true
}

func decodeFlow(val []byte, now uint64) flow {
	seen := binary.NativeEndian.Uint64(val[bpfc.FlowLastSeen:])
	var idle time.Duration
	if now > seen {
		idle = time.Duration(now - seen)
	}
	return flow{
		gen:   binary.NativeEndian.Uint32(val[bpfc.FlowGen:]),
		isn:   binary.NativeEndian.Uint32(val[bpfc.FlowISN:]),
		flags: binary.NativeEndian.Uint32(val[bpfc.FlowFlags:]),
		idle:  idle,
	}
}

// ended reports whether a flow's connection is over.
func (f flow) ended() bool {
	return (f.closed() && f.idle >= ClosedGrace) ||
		(f.flags != 0 && f.idle >= HalfClosedTimeout) ||
		f.idle >= MaxIdle
}

func monotonicNow() (uint64, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0, err
	}
	return uint64(ts.Nano()), nil
}

// eachFlow calls fn for every flow table entry, using batched lookups when
// supported and falling back to per-entry iteration.
func (d *Datapath) eachFlow(fn func(key []byte, f flow) error) error {
	now, err := monotonicNow()
	if err != nil {
		return err
	}
	const batchSize = 1024
	keys := make([][bpfc.FlowKeySize]byte, batchSize)
	vals := make([][bpfc.FlowValueSize]byte, batchSize)
	var cursor ebpf.MapBatchCursor
	for {
		n, err := d.flows.BatchLookup(&cursor, keys, vals, nil)
		if errors.Is(err, ebpf.ErrNotSupported) || errors.Is(err, unix.ENOSPC) {
			return d.eachFlowIter(now, fn)
		}
		for i := range n {
			if cerr := fn(keys[i][:], decodeFlow(vals[i][:], now)); cerr != nil {
				return cerr
			}
		}
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func (d *Datapath) eachFlowIter(now uint64, fn func(key []byte, f flow) error) error {
	key := make([]byte, bpfc.FlowKeySize)
	val := make([]byte, bpfc.FlowValueSize)
	it := d.flows.Iterate()
	for it.Next(&key, &val) {
		if err := fn(key, decodeFlow(val, now)); err != nil {
			return err
		}
	}
	return it.Err()
}

// FlowStats counts each generation's live flows and total retained entries
// in a single scan of the flow table. Pass-through flows (generation 0) are
// excluded.
func (d *Datapath) FlowStats(idleAfter time.Duration) (live, retained map[uint32]int, err error) {
	live = map[uint32]int{}
	retained = map[uint32]int{}
	err = d.eachFlow(func(_ []byte, f flow) error {
		if f.gen == 0 {
			return nil
		}
		retained[f.gen]++
		if f.live(idleAfter) {
			live[f.gen]++
		}
		return nil
	})
	return live, retained, err
}

// FlowCounts counts each generation's live flows. Pass-through flows
// (generation 0) are not counted.
func (d *Datapath) FlowCounts(idleAfter time.Duration) (map[uint32]int, error) {
	live, _, err := d.FlowStats(idleAfter)
	return live, err
}

// Retained counts each generation's flow table entries, those of ended
// connections the sweep has not deleted yet included: the dispatchers run
// a generation for every packet that finds an entry.
func (d *Datapath) Retained() (map[uint32]int, error) {
	_, retained, err := d.FlowStats(0)
	return retained, err
}

func (d *Datapath) isLoaded(gen uint32) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.gens[gen] != nil
}

// Sweep deletes flows that ended, and flows of generations that are not
// loaded. It runs without holding d.mu across the map scan.
func (d *Datapath) Sweep() (int, error) {
	d.mu.Lock()
	loaded := make(map[uint32]bool, len(d.gens))
	for id := range d.gens {
		loaded[id] = true
	}
	d.mu.Unlock()
	// Snapshot avoids locking per entry during the scan; deleteStale
	// rechecks d.isLoaded before deleting so a concurrent Load is safe.
	return d.purgeFlows(
		func(gen uint32) bool { return gen != 0 && !loaded[gen] },
		func(gen uint32) bool { return gen != 0 && !d.isLoaded(gen) },
	)
}

type staleFlow struct {
	key      []byte
	gen, isn uint32
}

// purgeFlows deletes flows whose generation matches, and flows that ended.
// scanMatch runs during the initial scan; confirmMatch (when non-nil)
// rechecks before deletion. Each entry is read again just before it is
// deleted and kept unless it is still the same connection and still
// selected.
func (d *Datapath) purgeFlows(scanMatch, confirmMatch func(gen uint32) bool) (int, error) {
	if confirmMatch == nil {
		confirmMatch = scanMatch
	}
	var stale []staleFlow
	err := d.eachFlow(func(key []byte, f flow) error {
		if f.ended() || scanMatch(f.gen) {
			stale = append(stale, staleFlow{key: append([]byte(nil), key...), gen: f.gen, isn: f.isn})
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return d.deleteStale(stale, confirmMatch)
}

// deleteStale deletes the flows a scan selected that are still the same
// connection and still selected.
func (d *Datapath) deleteStale(stale []staleFlow, match func(gen uint32) bool) (int, error) {
	if len(stale) == 0 {
		return 0, nil
	}
	now, err := monotonicNow()
	if err != nil {
		return 0, err
	}
	n := 0
	val := make([]byte, bpfc.FlowValueSize)
	for _, sf := range stale {
		err := d.flows.Lookup(sf.key, val)
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			continue
		}
		if err != nil {
			return n, err
		}
		f := decodeFlow(val, now)
		if f.gen != sf.gen || f.isn != sf.isn || (!f.ended() && !match(f.gen)) {
			continue
		}
		err = d.flows.Delete(sf.key)
		switch {
		case err == nil:
			n++
		case errors.Is(err, ebpf.ErrKeyNotExist):
		default:
			return n, err
		}
	}
	return n, nil
}
