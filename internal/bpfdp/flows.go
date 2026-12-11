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

// eachFlow calls fn for every flow table entry.
func (d *Datapath) eachFlow(fn func(key []byte, f flow) error) error {
	now, err := monotonicNow()
	if err != nil {
		return err
	}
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

// FlowCounts counts each generation's live flows. Pass-through flows
// (generation 0) are not counted.
func (d *Datapath) FlowCounts(idleAfter time.Duration) (map[uint32]int, error) {
	counts := map[uint32]int{}
	err := d.eachFlow(func(_ []byte, f flow) error {
		if f.gen != 0 && f.live(idleAfter) {
			counts[f.gen]++
		}
		return nil
	})
	return counts, err
}

// Retained counts each generation's flow table entries, those of ended
// connections the sweep has not deleted yet included: the dispatchers run
// a generation for every packet that finds an entry.
func (d *Datapath) Retained() (map[uint32]int, error) {
	counts := map[uint32]int{}
	err := d.eachFlow(func(_ []byte, f flow) error {
		if f.gen != 0 {
			counts[f.gen]++
		}
		return nil
	})
	return counts, err
}

// Sweep deletes flows that ended, and flows of generations that are not
// loaded. It returns how many it deleted.
func (d *Datapath) Sweep() (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.purgeFlows(func(gen uint32) bool { return gen != 0 && d.gens[gen] == nil })
}

type staleFlow struct {
	key      []byte
	gen, isn uint32
}

// purgeFlows deletes flows whose generation matches, and flows that ended.
// The dispatcher keeps updating entries while the scan runs: a connection
// can resume, or a new one replace the entry on the same tuple. Each entry
// is read again just before it is deleted and kept unless it is still the
// same connection and still selected. Userspace cannot make the read and
// the delete one operation, so a packet in between can still lose its
// entry; its connection then passes unprocessed, never under another
// generation.
func (d *Datapath) purgeFlows(match func(gen uint32) bool) (int, error) {
	var stale []staleFlow
	err := d.eachFlow(func(key []byte, f flow) error {
		if f.ended() || match(f.gen) {
			stale = append(stale, staleFlow{key: append([]byte(nil), key...), gen: f.gen, isn: f.isn})
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return d.deleteStale(stale, match)
}

// deleteStale deletes the flows a scan selected that are still the same
// connection and still selected.
func (d *Datapath) deleteStale(stale []staleFlow, match func(gen uint32) bool) (int, error) {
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
		now, err := monotonicNow()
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
