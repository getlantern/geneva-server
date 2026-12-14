package bpfdp

import (
	"encoding/binary"
	"os"
	"testing"
	"time"

	"github.com/cilium/ebpf"

	"github.com/getlantern/geneva-server/internal/bpfc"
)

// TestPurgeRechecksBeforeDelete pins that a flow a scan selected as ended
// is kept when it resumed before the delete, and that a new
// connection on the tuple is never deleted for the old one.
func TestPurgeRechecksBeforeDelete(t *testing.T) {
	if os.Getenv("GENEVA_BPF_INTEGRATION") != "1" {
		t.Skip("set GENEVA_BPF_INTEGRATION=1 and run as root")
	}
	m, err := ebpf.NewMap(bpfc.FlowSpec(16))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	d := &Datapath{flows: m}
	now, err := monotonicNow()
	if err != nil {
		t.Fatal(err)
	}
	key := func(b byte) []byte {
		k := make([]byte, bpfc.FlowKeySize)
		k[0] = b
		return k
	}
	put := func(b byte, gen, isn, flags uint32, seen uint64) {
		k := key(b)
		v := make([]byte, bpfc.FlowValueSize)
		binary.NativeEndian.PutUint32(v[bpfc.FlowGen:], gen)
		binary.NativeEndian.PutUint32(v[bpfc.FlowISN:], isn)
		binary.NativeEndian.PutUint32(v[bpfc.FlowFlags:], flags)
		binary.NativeEndian.PutUint64(v[bpfc.FlowLastSeen:], seen)
		if err := m.Put(k, v); err != nil {
			t.Fatal(err)
		}
	}
	old := now - uint64(time.Minute)
	put(1, 1, 100, bpfc.FlowRST, old) // reset a minute ago: ended
	put(2, 1, 200, bpfc.FlowRST, old) // ended, then replaced by a new connection
	put(3, 1, 300, bpfc.FlowRST, old) // ended and stays so
	stale := []staleFlow{{key: key(1), gen: 1, isn: 100}, {key: key(2), gen: 1, isn: 200}, {key: key(3), gen: 1, isn: 300}}
	// The dispatcher acts between the scan and the deletes.
	put(1, 1, 100, 0, now)
	put(2, 1, 201, 0, now)
	n, err := d.deleteStale(stale, func(uint32) bool { return false })
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("deleted %d flows, want 1", n)
	}
	for k, want := range map[byte]bool{1: true, 2: true, 3: false} {
		v := make([]byte, bpfc.FlowValueSize)
		if got := m.Lookup(key(k), v) == nil; got != want {
			t.Errorf("flow %d present %v, want %v", k, got, want)
		}
	}
}
