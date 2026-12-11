package bpfc

import "fmt"

// Layout describes the per-CPU scratch value every datapath program shares.
//
//	[ meta: 512 bytes of per-packet variables ]
//	[ slot meta: SlotMetaSize bytes per slot   ]
//	[ slots: SlotSize bytes per packet buffer  ]
//	[ slack ]
//
// Slot 0 holds the original packet. Slots 1..Outputs hold packets the
// strategy produces. The last few slots are working buffers.
type Layout struct {
	SlotSize int32
	Outputs  int32
}

// Fixed slot roles after the output slots.
const (
	slotOrig = 0
)

func (l Layout) slotH() int32  { return l.Outputs + 1 } // TCP header staging
func (l Layout) slotH2() int32 { return l.Outputs + 2 } // rebuilt TCP header
func (l Layout) slotT() int32  { return l.Outputs + 3 } // packet assembly
func (l Layout) slotV() int32  { return l.Outputs + 4 } // constant and random values

// Slots is the number of packet buffers.
func (l Layout) Slots() int32 { return l.Outputs + 5 }

const (
	metaSize     = 512
	slotMetaSize = 128
)

// NewLayout sizes the scratch value for an interface MTU.
func NewLayout(mtu int, outputs int) (Layout, error) {
	if outputs < 1 || outputs > 32 {
		return Layout{}, fmt.Errorf("outputs %d out of range", outputs)
	}
	// Room for the largest packet an action can grow: the MTU plus a
	// replaced 1480-byte payload's worth of headroom and appended options.
	need := mtu + 1024
	size := int32(2048)
	for int(size) < need {
		size *= 2
	}
	if size > 1<<16 {
		return Layout{}, fmt.Errorf("MTU %d too large for the scratch layout", mtu)
	}
	return Layout{SlotSize: size, Outputs: int32(outputs)}, nil
}

// Meta is the region of per-packet variables.
func (l Layout) Meta() Region { return Region{Base: 0, IdxMask: metaSize - 1} }

// SlotMeta is the region of per-slot variables.
func (l Layout) SlotMeta() Region {
	return Region{Base: metaSize, Stride: slotMetaSize, Slots: l.Slots(), IdxMask: slotMetaSize - 1}
}

// Pkt is the region of packet buffers.
func (l Layout) Pkt() Region {
	return Region{Base: l.pktBase(), Stride: l.SlotSize, Slots: l.Slots(), IdxMask: l.SlotSize - 1}
}

func (l Layout) pktBase() int32 { return metaSize + slotMetaSize*l.Slots() }

// ValueSize is the scratch map's value size. The slack after the last slot
// covers the largest variable-offset access the verifier has to allow past a
// slot's end: a copy of up to a full slot starting anywhere inside one.
func (l Layout) ValueSize() uint32 {
	return uint32(l.pktBase() + l.SlotSize*(l.Slots()+1))
}

// Per-packet variables (8 bytes each) in Meta.
const (
	mIPSummed   = 0   // skb ip_summed
	mCsumStart  = 8   // L3-relative checksum start (CHECKSUM_PARTIAL)
	mCsumOff    = 16  // checksum offset from mCsumStart
	mDirty      = 24  // the skb no longer holds the original packet
	mNOut       = 32  // number of outputs
	mDelay      = 40  // total EDT delay in ns
	mCloneDelay = 48  // delay the clone guard applies to a redirected clone
	mBusy       = 56  // a strategy program is running on this CPU
	mPseudo     = 64  // 16-byte TCP pseudo header buffer
	mPad        = 80  // 8-byte checksum remainder buffer
	mHL         = 88  // staged TCP header length
	mTH         = 96  // TCP header offset of the slot being tampered
	mPay        = 104 // TCP payload offset of the slot being tampered
	mPEnd       = 112 // end of that payload
	mPreTCP     = 120 // the slot decoded a TCP header before an IP tamper
	mOut        = 128 // output slot ids, one byte each (up to 64)
	mMatched    = 192 // bitmask of matched trees
	mFull       = 200 // the whole original packet is loaded and normalized
	mBadOpt     = 208 // offset in slot H of an option entry that failed to parse
	mOrigPrep   = 216 // slot 0 is prepared for output
	mSent       = 224 // a clone of this packet was sent
	mSample     = 256 // canary sample staging (up to 256 bytes)
)

// Per-slot variables (8 bytes each) in SlotMeta.
const (
	sLen     = 0  // bytes in the slot
	sDec     = 8  // decode flags (dec*)
	sIHL4    = 16 // IP header length from the IHL field
	sIPEnd   = 24 // end of the IP datagram: min(len, total length)
	sTHL     = 32 // TCP header length
	sIPSer   = 40 // serialized IP header length (20 + rounded options)
	sTOptEnd = 48 // end of the parsed TCP options, slot-relative
	sIOptEnd = 56 // end of the parsed IP options
	sFlags   = 64 // slot flags (sf*)
	sTState  = 72 // outcome of the gopacket TCP decode (ts*)
)

// Decode flags.
const (
	decIPOK      = 1 << 0 // the IPv4 header decoded completely
	decTCPOK     = 1 << 1 // a TCP header decoded completely
	decFrag      = 1 << 2 // the datagram is a fragment
	decPayload   = 1 << 3 // the IPv4 payload was assigned before any error
	decIPHeader  = 1 << 4 // at least 20 bytes and a total length were read
	decTCPHeader = 1 << 5 // the TCP layer exists (possibly with an error)
	decTCPPay    = 1 << 6 // the TCP header and payload were assigned
)

// Outcomes of gopacket's TCP decode. Except tsOK, the TCP layer is still
// added with what was parsed before the error, and the library goes on to
// serialize that partial struct.
const (
	tsOK     = 0
	tsShort  = 1 // fewer than 20 bytes: every field is zero
	tsBadOff = 2 // data offset below 5: no options, no payload
	tsTrunc  = 3 // header longer than the segment: no options, no payload
	tsBadOpt = 4 // an option failed to parse at sTOptEnd: options before it, the payload
)

// Slot flags.
const (
	sfExplicitTCPCsum = 1 << 0 // the TCP checksum was set by a tamper
)
