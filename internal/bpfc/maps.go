package bpfc

import (
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
)

// ScratchSpec is the per-CPU scratch map: an array with one value per
// possible CPU, indexed by smp_processor_id. A PERCPU_ARRAY would cap the
// value at 32 KiB.
func ScratchSpec(l Layout) (*ebpf.MapSpec, error) {
	cpus, err := ebpf.PossibleCPU()
	if err != nil {
		return nil, fmt.Errorf("possible CPUs: %w", err)
	}
	return &ebpf.MapSpec{
		Name:       string(ScratchMap),
		Type:       ebpf.Array,
		KeySize:    4,
		ValueSize:  uint32(l.ValueSize()),
		MaxEntries: uint32(cpus),
	}, nil
}

// GasSpec holds one generation direction's gas counters, one u64 per tree.
func GasSpec() *ebpf.MapSpec {
	return &ebpf.MapSpec{
		Name:       string(GasMap),
		Type:       ebpf.Array,
		KeySize:    4,
		ValueSize:  8 * MaxTrees,
		MaxEntries: 1,
	}
}

// StatsSpec holds one generation direction's counters.
func StatsSpec() *ebpf.MapSpec {
	return &ebpf.MapSpec{
		Name:       string(StatsMap),
		Type:       ebpf.PerCPUArray,
		KeySize:    4,
		ValueSize:  8 * NumStats,
		MaxEntries: 1,
	}
}

// ProgramSpec wraps a compiled direction for loading.
func (d *Direction) ProgramSpec(name string, attach ebpf.AttachType) (*ebpf.ProgramSpec, error) {
	insns, err := d.Program.Compile()
	if err != nil {
		return nil, err
	}
	return &ebpf.ProgramSpec{
		Name:         name,
		Type:         ebpf.SchedCLS,
		AttachType:   attach,
		Instructions: insns,
		License:      "GPL",
	}, nil
}

// Instructions reports the number of instructions of a compiled direction.
func (d *Direction) Instructions() (int, error) {
	insns, err := d.Program.Compile()
	if err != nil {
		return 0, err
	}
	n := 0
	for _, ins := range insns {
		n += int(ins.Size() / asm.InstructionSize)
	}
	return n, nil
}

// FlowSpec is the flow table: connection 4-tuple to generation.
func FlowSpec(entries uint32) *ebpf.MapSpec {
	return &ebpf.MapSpec{
		Name:       string(FlowMap),
		Type:       ebpf.LRUHash,
		KeySize:    FlowKeySize,
		ValueSize:  FlowValueSize,
		MaxEntries: entries,
	}
}

// ConfigSpec holds the generation new flows are assigned.
func ConfigSpec() *ebpf.MapSpec {
	return &ebpf.MapSpec{
		Name:       string(ConfigMap),
		Type:       ebpf.Array,
		KeySize:    4,
		ValueSize:  ConfigValueSize,
		MaxEntries: 1,
	}
}

// ProgsSpec maps generations to the programs of one direction.
func ProgsSpec(ingress bool) *ebpf.MapSpec {
	name := ProgsOutMap
	if ingress {
		name = ProgsInMap
	}
	return &ebpf.MapSpec{
		Name:       string(name),
		Type:       ebpf.ProgramArray,
		KeySize:    4,
		ValueSize:  4,
		MaxEntries: MaxGeneration + 1,
	}
}

// CensorSpec holds the inbound censor event counters.
func CensorSpec() *ebpf.MapSpec {
	return &ebpf.MapSpec{
		Name:       string(CensorMap),
		Type:       ebpf.PerCPUArray,
		KeySize:    4,
		ValueSize:  8 * NumCensorEvents,
		MaxEntries: 1,
	}
}

// DispatchSpec holds the dispatcher counters.
func DispatchSpec() *ebpf.MapSpec {
	return &ebpf.MapSpec{
		Name:       string(DispatchMap),
		Type:       ebpf.PerCPUArray,
		KeySize:    4,
		ValueSize:  8 * NumDispatchStats,
		MaxEntries: 1,
	}
}

// CanarySpec carries header samples to userspace in eval mode.
func CanarySpec() *ebpf.MapSpec {
	return &ebpf.MapSpec{
		Name:       string(CanaryMap),
		Type:       ebpf.RingBuf,
		MaxEntries: CanaryRingSize,
	}
}
