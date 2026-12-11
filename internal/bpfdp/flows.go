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
		seen := binary.NativeEndian.Uint64(val[bpfc.FlowLastSeen:])
		var idle time.Duration
		if now > seen {
			idle = time.Duration(now - seen)
		}
		f := flow{
			gen:   binary.NativeEndian.Uint32(val[bpfc.FlowGen:]),
			isn:   binary.NativeEndian.Uint32(val[bpfc.FlowISN:]),
			flags: binary.NativeEndian.Uint32(val[bpfc.FlowFlags:]),
			idle:  idle,
		}
		if err := fn(key, f); err != nil {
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
// A client can open a new connection on the same tuple while the scan
// runs, and the dispatcher replaces the entry, so each entry is read again
// and deleted only if it is still the connection the scan selected.
func (d *Datapath) purgeFlows(match func(gen uint32) bool) (int, error) {
	var stale []staleFlow
	err := d.eachFlow(func(key []byte, f flow) error {
		ended := (f.closed() && f.idle >= ClosedGrace) ||
			(f.flags != 0 && f.idle >= HalfClosedTimeout) ||
			f.idle >= MaxIdle
		if ended || match(f.gen) {
			stale = append(stale, staleFlow{key: append([]byte(nil), key...), gen: f.gen, isn: f.isn})
		}
		return nil
	})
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
		if binary.NativeEndian.Uint32(val[bpfc.FlowGen:]) != sf.gen ||
			binary.NativeEndian.Uint32(val[bpfc.FlowISN:]) != sf.isn {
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
