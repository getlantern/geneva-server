// Package censor classifies inbound TCP packets on the steered port to expose
// the one censorship signal the client side cannot report.
//
// Clients behind a censor report only what they observe: a completed session's
// success and throughput. A connection the censor kills during the handshake
// produces no report at all — the client simply sees a dial failure, which is
// indistinguishable from the client never having dialled, from a routing
// problem, or from the client going offline. Silence is not evidence.
//
// The box, however, sees the censor's work directly: SYNs that arrive and are
// never followed by data, and RSTs injected mid-flow. The ratio of inbound
// "syn" to inbound "data" per market is therefore the cheapest available
// estimate of a test box's IP having been burned — and clean test-box IP supply
// is the binding cost of GA exploration, so that estimate is what an adaptive
// exploration posture has to budget against.
//
// The classification itself runs in the eBPF ingress dispatcher (see
// internal/bpfc), which counts every inbound packet on the port into one of
// these events whether or not a strategy acts on it. A packet whose ports it
// cannot read is not known to be on the port and is not counted.
package censor

// Event classifies an observed TCP packet.
type Event int

// The events, in classification precedence order. The order is that of the
// datapath's counters (bpfc.Censor*).
const (
	// EventRST is a reset — censor-injected or a client abort. Both matter.
	EventRST Event = iota
	// EventSYN is a connection attempt (inbound SYN/ACK does not occur on a
	// listening port, so this is always a client opening a connection).
	EventSYN
	// EventFIN is an orderly close.
	EventFIN
	// EventData is a segment carrying payload: the flow got past the handshake
	// and the censor let real bytes through.
	EventData
	// EventACKOnly is a bare acknowledgement.
	EventACKOnly
	// EventFragment is a non-initial IPv4 fragment: legitimate traffic that
	// carries no TCP header of its own, so it cannot be classified further.
	// Inbound fragmentation is worth counting in its own right — it is a censor
	// evasion and a middlebox behaviour, not something a normal proxy flow
	// produces.
	EventFragment
	// EventUndecodable is a packet to the port whose TCP header is truncated
	// or has an impossible data offset.
	EventUndecodable

	eventCount
)

func (e Event) String() string {
	switch e {
	case EventRST:
		return "rst"
	case EventSYN:
		return "syn"
	case EventFIN:
		return "fin"
	case EventData:
		return "data"
	case EventACKOnly:
		return "ack_only"
	case EventFragment:
		return "fragment"
	case EventUndecodable:
		return "undecodable"
	default:
		return "unknown"
	}
}

// Snapshot is a value copy of the counters.
type Snapshot struct {
	// Events maps each event's name to its count. Every event is present, so a
	// zero is reported as zero rather than as a missing series.
	Events map[string]uint64 `json:"events"`
}
