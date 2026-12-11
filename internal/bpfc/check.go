package bpfc

import (
	"fmt"

	"github.com/getlantern/geneva/strategy"
)

// DefaultOutputs is the number of packet buffers the datapath reserves per
// CPU for the copies a strategy edits. The number of packets one input can
// become is MaxOutputs; outputs that send the original need no buffer.
const DefaultOutputs = 16

// Check compiles both directions of a strategy for a nominal Ethernet
// target, reporting what the datapath cannot run. It needs no privileges
// and no BPF support: the kernel facts only change constants in the code.
func Check(s *strategy.Strategy) error {
	l, err := NewLayout(1500, DefaultOutputs)
	if err != nil {
		return err
	}
	for _, in := range []bool{false, true} {
		f, dir := s.Outbound, "outbound"
		if in {
			f, dir = s.Inbound, "inbound"
		}
		d, err := Compile(f, Target{Layout: l, L2: 14, Ingress: in})
		if err != nil {
			return fmt.Errorf("%s: %w", dir, err)
		}
		if _, err := d.Instructions(); err != nil {
			return fmt.Errorf("%s: %w", dir, err)
		}
	}
	return nil
}
