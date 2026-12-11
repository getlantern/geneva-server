package censor

import (
	"errors"
	"testing"
)

func TestKernelSourceCounts(t *testing.T) {
	raw := make([]uint64, eventCount)
	raw[EventSYN] = 5
	raw[EventData] = 100
	raw[EventRST] = 1
	k := NewKernelSource(func() ([]uint64, error) { return raw, nil })

	if got := k.Count(EventSYN); got != 5 {
		t.Errorf("syn = %d, want 5", got)
	}
	snap := k.Snapshot()
	if snap.Events["data"] != 100 || snap.Events["rst"] != 1 {
		t.Errorf("snapshot = %v", snap.Events)
	}
	for _, want := range []string{"syn", "rst", "fin", "data", "ack_only", "fragment", "undecodable"} {
		if _, ok := snap.Events[want]; !ok {
			t.Errorf("event %q missing from snapshot", want)
		}
	}
}

func TestKernelSourceKeepsLastOnError(t *testing.T) {
	fail := false
	raw := make([]uint64, eventCount)
	raw[EventSYN] = 7
	k := NewKernelSource(func() ([]uint64, error) {
		if fail {
			return nil, errors.New("read failed")
		}
		return raw, nil
	})
	if got := k.Count(EventSYN); got != 7 {
		t.Fatalf("first read = %d, want 7", got)
	}
	fail = true
	if got := k.Count(EventSYN); got != 7 {
		t.Errorf("after error = %d, want 7", got)
	}
}
