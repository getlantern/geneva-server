package censor

import "sync"

// Source supplies the inbound TCP event counts.
type Source interface {
	Count(e Event) uint64
	Snapshot() Snapshot
}

// KernelSource exposes the datapath's per-CPU classification counters.
type KernelSource struct {
	read func() ([]uint64, error)

	mu   sync.Mutex
	last [eventCount]uint64
}

// NewKernelSource returns a source backed by a slice-returning counter read
// indexed by Event (matching bpfc.Censor*).
func NewKernelSource(read func() ([]uint64, error)) *KernelSource {
	return &KernelSource{read: read}
}

func (k *KernelSource) load() [eventCount]uint64 {
	k.mu.Lock()
	defer k.mu.Unlock()
	counts, err := k.read()
	if err == nil {
		for e := Event(0); e < eventCount && int(e) < len(counts); e++ {
			k.last[e] = counts[e]
		}
	}
	return k.last
}

// Count returns the count for one event.
func (k *KernelSource) Count(e Event) uint64 {
	if e < 0 || e >= eventCount {
		return 0
	}
	return k.load()[e]
}

// Snapshot returns all event counts.
func (k *KernelSource) Snapshot() Snapshot {
	vals := k.load()
	s := Snapshot{Events: make(map[string]uint64, eventCount)}
	for e := Event(0); e < eventCount; e++ {
		s.Events[e.String()] = vals[e]
	}
	return s
}
