package engine

import (
	"errors"
	"testing"

	"github.com/getlantern/geneva"

	"github.com/getlantern/geneva-server/internal/bpfdp"
)

func TestValidateAcceptsLibraryStrategies(t *testing.T) {
	for _, dna := range geneva.Strategies {
		if _, err := Validate(dna); err != nil {
			t.Errorf("Validate(%q): %v", dna, err)
		}
	}
}

func TestValidateRejects(t *testing.T) {
	for name, dna := range map[string]string{
		"unparseable":       `[TCP:flags:S]-nonsense-|`,
		"inbound duplicate": `\/ [TCP:flags:A]-duplicate-|`,
		"inbound sleep":     `\/ [TCP:flags:A]-sleep{0.1}-|`,
	} {
		if _, err := Validate(dna); !errors.Is(err, ErrInvalidStrategy) {
			t.Errorf("%s: Validate(%q) = %v, want ErrInvalidStrategy", name, dna, err)
		}
	}
}

func TestValidateAcceptsEmptyStrategy(t *testing.T) {
	if _, err := Validate(`\/`); err != nil {
		t.Fatal(err)
	}
}

func TestSnapshotOfOverhead(t *testing.T) {
	s := SnapshotOf(bpfdp.Counters{
		PacketsIn: 2, PacketsOut: 4, BytesIn: 100, BytesOut: 150,
		Errors: 1, EmitFailed: 2, Expanded: 2,
	}, 3)
	if s.PacketOverhead != 1.0 || s.ByteOverhead != 0.5 {
		t.Fatalf("overheads %v %v", s.PacketOverhead, s.ByteOverhead)
	}
	if s.Errors != 3 || s.Swaps != 3 || s.Expanded != 2 {
		t.Fatalf("snapshot %+v", s)
	}
	if z := SnapshotOf(bpfdp.Counters{}, 0); z.PacketOverhead != 0 || z.ByteOverhead != 0 {
		t.Fatalf("zero snapshot %+v", z)
	}
}
