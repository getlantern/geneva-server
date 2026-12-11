package steering

import (
	"strings"
	"testing"

	"github.com/getlantern/geneva"
	"github.com/getlantern/geneva/strategy"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/getlantern/geneva-server/internal/testutil"
)

func mustScope(t *testing.T, dna string) Scope {
	t.Helper()
	s, err := geneva.NewStrategy(dna)
	if err != nil {
		t.Fatalf("parse %q: %v", dna, err)
	}
	return Of(s)
}

func TestScopeCanonicalizesDuplicateAndSubsumedSelectors(t *testing.T) {
	duplicateDNA := strings.Repeat(`[TCP:flags:S]-duplicate-|`, 64) + ` \/`
	duplicate := mustScope(t, duplicateDNA)
	if got := duplicate.Outbound.Flags; len(got) != 1 || got[0] != (FlagMatch{Mask: 0xff, Value: 0x02}) {
		t.Fatalf("duplicate selector amplification was not canonicalized: %+v", got)
	}
	subsumed := mustScope(t, `[TCP:flags:S]-duplicate-|[TCP:flags:S*]-duplicate-| \/`)
	if got := subsumed.Outbound.Flags; len(got) != 1 || got[0] != (FlagMatch{Mask: 0x02, Value: 0x02}) {
		t.Fatalf("subsumed selector was not removed: %+v", got)
	}
}

func TestScopeOf(t *testing.T) {
	cases := []struct {
		name     string
		dna      string
		outbound Selector
		inbound  Selector
	}{
		{
			// The state an eval box boots in and the state a rollback leaves a
			// prod box in. Nothing may be steered.
			name: "empty",
		},
		{
			name:     "handshake outbound",
			dna:      `[TCP:flags:S]-duplicate-| \/`,
			outbound: Selector{Flags: []FlagMatch{{Mask: 0xff, Value: 0x02}}},
		},
		{
			// Geneva's non-wildcard flags trigger is equality, so the mask
			// covers the whole byte: [TCP:flags:S] must not fire on SYN-ACK.
			name:     "handshake with gas",
			dna:      `[TCP:flags:S:3]-duplicate-| \/`,
			outbound: Selector{Flags: []FlagMatch{{Mask: 0xff, Value: 0x02}}},
		},
		{
			name:     "wildcard is a subset match",
			dna:      `[TCP:flags:S*]-duplicate-| \/`,
			outbound: Selector{Flags: []FlagMatch{{Mask: 0x02, Value: 0x02}}},
		},
		{
			name:    "inbound only",
			dna:     `\/ [TCP:flags:R]-drop-|`,
			inbound: Selector{Flags: []FlagMatch{{Mask: 0xff, Value: 0x04}}},
		},
		{
			// A payload trigger can match any packet, so the whole
			// direction widens to everything rather than guessing.
			name:     "payload trigger widens to any",
			dna:      `[TCP:load:GET]-duplicate-| \/`,
			outbound: Selector{Any: true},
		},
		{
			name:     "ip trigger widens to any",
			dna:      `[IP:ttl:64]-duplicate-| \/`,
			outbound: Selector{Any: true},
		},
		{
			// One unexpressible trigger poisons its direction even when a
			// sibling tree is narrow: the direction acts on any packet.
			name:     "mixed forest widens to any",
			dna:      `[TCP:flags:S]-duplicate-|[TCP:load:GET]-drop-| \/`,
			outbound: Selector{Any: true},
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := mustScope(t, c.dna)
			assertSelector(t, "outbound", got.Outbound, c.outbound)
			assertSelector(t, "inbound", got.Inbound, c.inbound)
			wantIdle := c.outbound.Empty() && c.inbound.Empty()
			if got.Idle() != wantIdle {
				t.Errorf("Idle() = %v, want %v", got.Idle(), wantIdle)
			}
		})
	}
}

func assertSelector(t *testing.T, dir string, got, want Selector) {
	t.Helper()
	if got.Any != want.Any {
		t.Errorf("%s Any = %v, want %v", dir, got.Any, want.Any)
	}
	if len(got.Flags) != len(want.Flags) {
		t.Fatalf("%s flags = %+v, want %+v", dir, got.Flags, want.Flags)
	}
	for i := range want.Flags {
		if got.Flags[i] != want.Flags[i] {
			t.Errorf("%s flags[%d] = %+v, want %+v", dir, i, got.Flags[i], want.Flags[i])
		}
	}
}

// TestScopeNeverNarrowerThanStrategy checks the resource classification is
// sound: a packet outside the scope is one the strategy hands back byte for
// byte. A strategy classed handshake-scoped never acts on other packets.
func TestScopeNeverNarrowerThanStrategy(t *testing.T) {
	dnas := []string{
		"",
		`[TCP:flags:S]-duplicate-| \/`,
		`[TCP:flags:S*]-duplicate-| \/`,
		`[TCP:flags:SA]-tamper{TCP:flags:replace:R}-| \/`,
		`[TCP:flags:PA]-duplicate-| \/`,
		`[TCP:flags:F*]-drop-| \/`,
		`[TCP:flags:S]-duplicate-|[TCP:flags:R]-drop-| \/`,
		`[TCP:load:GET]-duplicate-| \/`,
		`\/ [TCP:flags:R]-drop-|`,
	}
	packets := []struct {
		name  string
		flags uint8
		raw   []byte
	}{
		{"syn", 0x02, testutil.BuildTCP(t, 1, testutil.TCPFlags{SYN: true}, nil)},
		{"syn-ack", 0x12, testutil.BuildTCP(t, 1, testutil.TCPFlags{SYN: true, ACK: true}, nil)},
		{"ack", 0x10, testutil.BuildTCP(t, 1, testutil.TCPFlags{ACK: true}, nil)},
		{"psh-ack-data", 0x18, testutil.BuildTCP(t, 1, testutil.TCPFlags{PSH: true, ACK: true}, []byte("GET"))},
		{"rst", 0x04, testutil.BuildTCP(t, 1, testutil.TCPFlags{RST: true}, nil)},
		{"fin-ack", 0x11, testutil.BuildTCP(t, 1, testutil.TCPFlags{FIN: true, ACK: true}, nil)},
	}

	for _, dna := range dnas {
		for _, dir := range []strategy.Direction{strategy.DirectionOutbound, strategy.DirectionInbound} {
			sc := mustScope(t, dna)
			sel := sc.Outbound
			if dir == strategy.DirectionInbound {
				sel = sc.Inbound
			}
			for _, p := range packets {
				if selectorMatches(sel, p.flags) {
					continue // in scope; nothing to prove
				}
				// A fresh strategy per packet: triggers consume gas, and a
				// shared one would let one case mask another.
				s, err := geneva.NewStrategy(dna)
				if err != nil {
					t.Fatalf("parse %q: %v", dna, err)
				}
				pkt := gopacket.NewPacket(append([]byte(nil), p.raw...), layers.LayerTypeIPv4, gopacket.Default)
				out, err := s.Apply(pkt, dir)
				if err != nil {
					t.Fatalf("dna=%q %s %s: Apply: %v", dna, dir, p.name, err)
				}
				if len(out) != 1 || string(out[0].Data()) != string(p.raw) {
					t.Errorf("dna=%q %s %s: outside the scope but the strategy changed it", dna, dir, p.name)
				}
			}
		}
	}
}

// selectorMatches is what a selector means.
func selectorMatches(sel Selector, flags uint8) bool {
	if sel.Any {
		return true
	}
	for _, f := range sel.Flags {
		if flags&f.Mask == f.Value {
			return true
		}
	}
	return false
}
