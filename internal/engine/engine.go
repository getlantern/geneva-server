// Package engine validates Geneva strategies for the eBPF datapath and
// defines the counters the control and telemetry surfaces report.
//
// Strategies run in the kernel, compiled per generation by internal/bpfc
// and loaded by internal/bpfdp. Nothing here touches packets.
package engine

import (
	"errors"
	"fmt"

	"github.com/getlantern/geneva"
	"github.com/getlantern/geneva/strategy"

	"github.com/getlantern/geneva-server/internal/bpfc"
	"github.com/getlantern/geneva-server/internal/bpfdp"
)

// ErrInvalidStrategy marks a strategy the caller supplied as unparseable,
// invalid, or beyond what the datapath can run. The control surface uses it
// to tell a client error (4xx) from an infrastructure failure (5xx).
var ErrInvalidStrategy = errors.New("invalid strategy")

// Validate parses a strategy, checks it against the library's rules, and
// compiles it for the datapath. Inbound sleep is rejected here: the
// receive path cannot hold a packet back.
func Validate(dna string) (*strategy.Strategy, error) {
	s, err := geneva.NewStrategy(dna)
	if err != nil {
		return nil, fmt.Errorf("%w: parse: %w", ErrInvalidStrategy, err)
	}
	if err := geneva.Validate(s); err != nil {
		return nil, fmt.Errorf("%w: validate: %w", ErrInvalidStrategy, err)
	}
	if err := bpfc.Check(s); err != nil {
		return nil, fmt.Errorf("%w: compile: %w", ErrInvalidStrategy, err)
	}
	return s, nil
}

// Outcome classifies what a strategy did to a single packet.
type Outcome int

const (
	// OutcomeUnchanged means no action tree matched, or the packet came out
	// byte for byte.
	OutcomeUnchanged Outcome = iota
	// OutcomeDropped means the strategy discarded the packet.
	OutcomeDropped
	// OutcomeTampered means one packet came out with different bytes.
	OutcomeTampered
	// OutcomeExpanded means more than one packet came out.
	OutcomeExpanded
)

func (o Outcome) String() string {
	switch o {
	case OutcomeUnchanged:
		return "unchanged"
	case OutcomeDropped:
		return "dropped"
	case OutcomeTampered:
		return "tampered"
	case OutcomeExpanded:
		return "expanded"
	default:
		return "unknown"
	}
}

// Snapshot is a set of cumulative packet counters with overhead ratios.
type Snapshot struct {
	PacketsIn      uint64  `json:"packets_in"`
	PacketsOut     uint64  `json:"packets_out"`
	BytesIn        uint64  `json:"bytes_in"`
	BytesOut       uint64  `json:"bytes_out"`
	Unchanged      uint64  `json:"unchanged"`
	Dropped        uint64  `json:"dropped"`
	Tampered       uint64  `json:"tampered"`
	Expanded       uint64  `json:"expanded"`
	Errors         uint64  `json:"errors"`
	Swaps          uint64  `json:"swaps"`
	PacketOverhead float64 `json:"packet_overhead"`
	ByteOverhead   float64 `json:"byte_overhead"`
}

// SnapshotOf converts datapath counters. Errors are the packets a program
// passed unprocessed after a runtime failure, and outputs it failed to
// emit.
func SnapshotOf(c bpfdp.Counters, swaps uint64) Snapshot {
	s := Snapshot{
		PacketsIn: c.PacketsIn, PacketsOut: c.PacketsOut,
		BytesIn: c.BytesIn, BytesOut: c.BytesOut,
		Unchanged: c.Unchanged, Dropped: c.Dropped,
		Tampered: c.Tampered, Expanded: c.Expanded,
		Errors: c.Errors + c.EmitFailed, Swaps: swaps,
	}
	if s.PacketsIn > 0 {
		s.PacketOverhead = float64(s.PacketsOut)/float64(s.PacketsIn) - 1
	}
	if s.BytesIn > 0 {
		s.ByteOverhead = float64(s.BytesOut)/float64(s.BytesIn) - 1
	}
	return s
}
