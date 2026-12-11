package bpfdp

import (
	"encoding/binary"
	"errors"
	"os"

	"github.com/cilium/ebpf/ringbuf"
	"github.com/getlantern/geneva/strategy"

	"github.com/getlantern/geneva-server/internal/bpfc"
)

// CensorCounts reads the inbound censor event counters, indexed by the
// bpfc.Censor* events.
func (d *Datapath) CensorCounts() ([]uint64, error) {
	return sumPerCPU(d.censor, bpfc.NumCensorEvents)
}

// DispatchCounts are the dispatchers' own counters.
type DispatchCounts struct {
	// Untracked packets on the port belong to no flow the datapath
	// assigned: they predate activation, or their entry was evicted.
	Untracked uint64 `json:"untracked"`
	// Assigned counts connections given a generation.
	Assigned uint64 `json:"assigned"`
	// NoProgram counts packets of flows whose generation has no program.
	NoProgram uint64 `json:"no_program"`
	// CanaryDropped counts samples the canary ring buffer had no room for.
	CanaryDropped uint64 `json:"canary_dropped"`
}

// DispatchCounts reads the dispatchers' counters.
func (d *Datapath) DispatchCounts() (DispatchCounts, error) {
	v, err := sumPerCPU(d.dispatch, bpfc.NumDispatchStats)
	if err != nil {
		return DispatchCounts{}, err
	}
	return DispatchCounts{
		Untracked: v[bpfc.DispatchUntracked], Assigned: v[bpfc.DispatchAssigned],
		NoProgram: v[bpfc.DispatchNoProgram], CanaryDropped: v[bpfc.DispatchCanaryDropped],
	}, nil
}

// ReadCanary delivers canary samples, each the start of an IPv4 datagram,
// until the datapath is closed. It is a no-op without Config.Canary.
func (d *Datapath) ReadCanary(fn func(raw []byte, dir strategy.Direction)) error {
	if d.canary == nil {
		return nil
	}
	var rec ringbuf.Record
	for {
		if err := d.canary.ReadInto(&rec); err != nil {
			if errors.Is(err, ringbuf.ErrClosed) || errors.Is(err, os.ErrClosed) {
				return nil
			}
			return err
		}
		b := rec.RawSample
		if len(b) < 8 {
			continue
		}
		n := int(binary.NativeEndian.Uint32(b[0:]))
		dir := strategy.Direction(binary.NativeEndian.Uint32(b[4:]))
		if n > len(b)-8 {
			n = len(b) - 8
		}
		fn(b[8:8+n], dir)
	}
}
