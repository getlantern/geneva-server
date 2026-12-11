// Package steering owns the adapter v1 lifecycle: generations, their
// durable state, and which one new connections get on the eBPF datapath.
//
// Scope classifies what a strategy acts on. Every packet on the port reaches
// the datapath's triggers either way; the scope decides the generation's
// resource class: a strategy that acts only on connection establishment
// costs a trigger check per packet, one that can act on any packet may
// rewrite or clone any of them.
package steering

import (
	"sort"
	"strconv"
	"strings"

	"github.com/getlantern/geneva/actions"
	"github.com/getlantern/geneva/strategy"
)

// Scope is the per-direction description of what a strategy can act on.
type Scope struct {
	Outbound Selector
	Inbound  Selector
}

// Selector is the TCP packets of one direction a strategy can act on: any
// packet, or those matching one of the flag matches.
type Selector struct {
	Any   bool
	Flags []FlagMatch
}

// Empty reports whether the direction acts on nothing.
func (s Selector) Empty() bool { return !s.Any && len(s.Flags) == 0 }

// FlagMatch matches the packets for which `tcp flags & Mask == Value`.
type FlagMatch struct {
	Mask  uint8
	Value uint8
}

// Idle reports whether the strategy can act on nothing at all.
func (s Scope) Idle() bool { return s.Outbound.Empty() && s.Inbound.Empty() }

// tcpFlagBits maps Geneva's flag letters to the bits of the TCP flags byte, from bit 0.
// Geneva also understands 'N' (the NS bit), which lives in the
// reserved nibble rather than the flags byte, so a trigger naming it cannot be
// expressed as a flags match and falls back to Any.
var tcpFlagBits = map[rune]uint8{
	'F': 0x01, // ffrom bit 0.
	'S': 0x02, // syn
	'R': 0x04, // rst
	'P': 0x08, // psh
	'A': 0x10, // ack
	'U': 0x20, // urg
	'E': 0x40, // ecn
	'C': 0x80, // cwr
}

// Of derives the scope of a parsed strategy. A nil strategy, or one with no
// action trees, yields a scope that steers nothing.
func Of(s *strategy.Strategy) Scope {
	if s == nil {
		return Scope{}
	}
	return Scope{
		Outbound: selectorOf(s.Outbound),
		Inbound:  selectorOf(s.Inbound),
	}
}

func selectorOf(f strategy.Forest) Selector {
	var sel Selector
	for _, tree := range f {
		if tree == nil || tree.Trigger == nil {
			continue
		}
		m, ok := flagMatchOf(tree)
		if !ok {
			// A trigger on anything but the flags can match any packet.
			return Selector{Any: true}
		}
		sel.Flags = append(sel.Flags, m)
	}
	sel.Flags = canonicalFlags(sel.Flags)
	return sel
}

func canonicalFlags(in []FlagMatch) []FlagMatch {
	unique := make(map[FlagMatch]struct{}, len(in))
	for _, match := range in {
		unique[match] = struct{}{}
	}
	out := make([]FlagMatch, 0, len(unique))
	for candidate := range unique {
		subsumed := false
		for broader := range unique {
			if candidate == broader {
				continue
			}
			// Every packet matching candidate also matches broader when broader
			// constrains only bits candidate already fixes to the same values.
			if broader.Mask & ^candidate.Mask == 0 && candidate.Value&broader.Mask == broader.Value {
				subsumed = true
				break
			}
		}
		if !subsumed {
			out = append(out, candidate)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Mask != out[j].Mask {
			return out[i].Mask < out[j].Mask
		}
		return out[i].Value < out[j].Value
	})
	return out
}

// flagMatchOf reduces one action tree's trigger to a flags match, reporting
// false when it cannot be expressed.
//
// The trigger's value is read back out of its String() form. That is the DNA
// serialization every strategy already round-trips through — it is the wire
// format, not a debug rendering — and the upstream trigger types keep their
// value field private.
func flagMatchOf(tree *actions.ActionTree) (FlagMatch, bool) {
	t := tree.Trigger
	if t.Protocol() != "TCP" || t.Field() != "flags" {
		return FlagMatch{}, false
	}
	value, ok := triggerValue(t.String())
	if !ok {
		return FlagMatch{}, false
	}

	wildcard := strings.HasSuffix(value, "*")
	value = strings.TrimSuffix(value, "*")
	if value == "" {
		return FlagMatch{}, false
	}

	var want uint8
	for _, c := range value {
		bit, ok := tcpFlagBits[c]
		if !ok {
			return FlagMatch{}, false
		}
		want |= bit
	}
	if wildcard {
		// "these bits set, others free"
		return FlagMatch{Mask: want, Value: want}, true
	}
	// Exact equality over the whole flags byte. Geneva's non-wildcard flags
	// match is equality, not "contains": `[TCP:flags:S]` does not fire on a
	// SYN-ACK.
	return FlagMatch{Mask: 0xff, Value: want}, true
}

// triggerValue extracts the value from a serialized trigger, i.e. "S" from
// "[TCP:flags:S]" and "S" from "[TCP:flags:S:3]" (the trailing field is gas).
func triggerValue(s string) (string, bool) {
	s = strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
	parts := strings.SplitN(s, ":", 3)
	if len(parts) != 3 {
		return "", false
	}
	value := parts[2]
	// Gas is a trailing ":<int>". Flag values never contain a colon themselves,
	// so splitting from the right is unambiguous for the fields we reduce.
	if i := strings.LastIndex(value, ":"); i >= 0 {
		if _, err := strconv.Atoi(value[i+1:]); err == nil {
			value = value[:i]
		}
	}
	return value, true
}
