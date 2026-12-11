package censor

import (
	"context"
	"sync"
	"time"
)

// Source supplies the inbound TCP event counts.
type Source interface {
	Count(e Event) uint64
	Snapshot() Snapshot
}

// KernelSource exposes the datapath's classification counters as censor
// events.
type KernelSource struct {
	read func(context.Context) (map[string]uint64, error)
	ttl  time.Duration

	mu sync.Mutex
	// total is the monotonic count exported for each event. Accumulating
	// deltas keeps the exported series monotonic even if the counters behind
	// read start over.
	total [eventCount]uint64
	// lastRaw is the previous reading, to difference against.
	lastRaw  [eventCount]uint64
	lastRead time.Time
	// reading marks a read in flight, so concurrent callers return the
	// last-known totals instead of queueing behind it.
	reading bool
	// reads and readErrors are for diagnosis: a source that cannot read is
	// reporting stale numbers, and Reads is how a test proves that happened.
	reads, readErrors uint64
}

// NewKernelSource returns a source that reads counts through read, no more often
// than once per ttl. read is called with a short-lived context by whichever
// goroutine asks for a count.
//
// A ttl of zero or less reads on every call, which is what a test wants.
func NewKernelSource(read func(context.Context) (map[string]uint64, error), ttl time.Duration) *KernelSource {
	return &KernelSource{read: read, ttl: ttl}
}

// eventByName maps counter names back to events.
var eventByName = func() map[string]Event {
	m := make(map[string]Event, eventCount)
	for e := Event(0); e < eventCount; e++ {
		m[e.String()] = e
	}
	return m
}()

// refresh reads the counters if the cached values are older than the TTL.
// Failures leave the previous totals in place: stale counts are a better answer
// than zeroes, which would read as "the censor stopped".
//
// The read runs outside the lock: Count feeds the metric callback and Snapshot
// feeds /healthz, and neither may stall behind it. One caller reads; everyone
// else gets the last-known totals.
func (k *KernelSource) refresh() {
	k.mu.Lock()
	if k.reading || (k.ttl > 0 && !k.lastRead.IsZero() && time.Since(k.lastRead) < k.ttl) {
		k.mu.Unlock()
		return
	}
	k.reading = true
	k.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	raw, err := k.read(ctx)
	cancel()

	k.mu.Lock()
	defer k.mu.Unlock()
	k.reading = false
	k.lastRead = time.Now()
	k.reads++
	if err != nil {
		k.readErrors++
		return
	}
	for name, v := range raw {
		e, ok := eventByName[name]
		if !ok {
			continue
		}
		switch {
		case v >= k.lastRaw[e]:
			k.total[e] += v - k.lastRaw[e]
		default:
			// The counter went backwards, so it started over: everything
			// it holds now is new.
			k.total[e] += v
		}
		k.lastRaw[e] = v
	}
}

// Count returns the accumulated count for one event.
func (k *KernelSource) Count(e Event) uint64 {
	k.refresh()
	k.mu.Lock()
	defer k.mu.Unlock()
	if e < 0 || e >= eventCount {
		return 0
	}
	return k.total[e]
}

// Snapshot returns all accumulated counts.
func (k *KernelSource) Snapshot() Snapshot {
	k.refresh()
	k.mu.Lock()
	defer k.mu.Unlock()
	s := Snapshot{Events: make(map[string]uint64, eventCount)}
	for e := Event(0); e < eventCount; e++ {
		s.Events[e.String()] = k.total[e]
	}
	return s
}

// Reads reports how many times the counters have been read and how many of
// those failed. A source whose reads fail is reporting stale numbers, and this
// is what makes that observable.
func (k *KernelSource) Reads() (total, failed uint64) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.reads, k.readErrors
}
