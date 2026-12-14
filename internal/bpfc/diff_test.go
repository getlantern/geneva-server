package bpfc

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"net"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/getlantern/geneva/strategy"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

// testPacket builds an IPv4/TCP packet.
func testPacket(t testing.TB, flags string, opts []layers.TCPOption, payload []byte) []byte {
	t.Helper()
	ip := &layers.IPv4{
		Version: 4, IHL: 5, TTL: 64, Id: 0x1234, Flags: layers.IPv4DontFragment,
		Protocol: layers.IPProtocolTCP,
		SrcIP:    net.IPv4(10, 0, 0, 1), DstIP: net.IPv4(10, 0, 0, 2),
	}
	tcp := &layers.TCP{
		SrcPort: 40000, DstPort: 443, Seq: 1000, Ack: 2000, Window: 64240, Options: opts,
	}
	for _, f := range flags {
		switch f {
		case 'S':
			tcp.SYN = true
		case 'A':
			tcp.ACK = true
		case 'P':
			tcp.PSH = true
		case 'F':
			tcp.FIN = true
		case 'R':
			tcp.RST = true
		}
	}
	if err := tcp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	buf := gopacket.NewSerializeBuffer()
	err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
		ip, tcp, gopacket.Payload(payload))
	if err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func testPackets(t testing.TB) map[string][]byte {
	ts := layers.TCPOption{OptionType: layers.TCPOptionKindTimestamps, OptionLength: 10,
		OptionData: []byte{0, 0, 0, 1, 0, 0, 0, 2}}
	nop := layers.TCPOption{OptionType: layers.TCPOptionKindNop, OptionLength: 1}
	return map[string][]byte{
		"syn": testPacket(t, "S", []layers.TCPOption{
			{OptionType: layers.TCPOptionKindMSS, OptionLength: 4, OptionData: []byte{0x05, 0xb4}},
			{OptionType: layers.TCPOptionKindSACKPermitted, OptionLength: 2},
			ts, nop,
			{OptionType: layers.TCPOptionKindWindowScale, OptionLength: 3, OptionData: []byte{7}},
		}, nil),
		"data": testPacket(t, "PA", []layers.TCPOption{nop, nop, ts}, bytes.Repeat([]byte("geneva!"), 40)),
		"ack":  testPacket(t, "A", nil, nil),
		"abc":  testPacket(t, "PA", nil, []byte("abc")),
	}
}

// libraryApply runs a forest the way the engine does: a decode error or an
// Apply error leaves the packet unchanged.
func libraryApply(t *testing.T, s *strategy.Strategy, pkt []byte, dir strategy.Direction) [][]byte {
	t.Helper()
	buf := append([]byte(nil), pkt...)
	p := gopacket.NewPacket(buf, layers.LayerTypeIPv4, gopacket.DecodeOptions{Lazy: true, NoCopy: true})
	if p.ErrorLayer() != nil {
		return [][]byte{pkt}
	}
	out, err := s.Apply(p, dir)
	if err != nil {
		return [][]byte{pkt}
	}
	res := make([][]byte, len(out))
	for i, o := range out {
		res[i] = o.Data()
	}
	return res
}

// aliasEquivalent reports whether got differs from the library's want only
// by a library bug. The TCP tamper re-serializes the header with
// append(tcp.Contents[:0], ...), and Contents shares its backing array with
// the payload, so a header that grows by k bytes copies its last k bytes
// over the first k payload bytes, and the checksum covers that damage. The
// compiled datapath keeps the payload, so got may differ from want in one
// run of k bytes right after the header, where want repeats the k bytes
// before it, and in the TCP checksum, which must be valid in both: the
// library computed want's over its damaged bytes, and a strategy that
// tampers the checksum is never excused. Without a damaged run there is
// nothing to excuse.
func aliasEquivalent(got, want []byte) bool {
	if len(got) != len(want) || len(got) < 40 || got[9] != 6 {
		return false
	}
	ihl := int(got[0]&0xf) * 4
	first, last := -1, -1
	for i := range got {
		if got[i] == want[i] || i == ihl+16 || i == ihl+17 {
			continue
		}
		if first < 0 {
			first = i
		}
		last = i
	}
	if first < 0 {
		return false
	}
	k := last - first + 1
	if first < ihl+20+k || k > 40 {
		return false
	}
	return bytes.Equal(want[first:last+1], want[first-k:first]) &&
		tcpChecksum(got, ihl) == 0 && tcpChecksum(want, ihl) == 0
}

// tcpChecksum returns the folded one's complement sum of the TCP segment
// and its pseudo header; zero (as ^0xffff) means the checksum field is valid.
func tcpChecksum(p []byte, ihl int) uint16 {
	seg := p[ihl:]
	var sum uint32
	add := func(b []byte) {
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(b[i])<<8 | uint32(b[i+1])
		}
		if len(b)%2 == 1 {
			sum += uint32(b[len(b)-1]) << 8
		}
	}
	add(p[12:20])
	sum += 6 + uint32(len(seg))
	add(seg)
	for sum > 0xffff {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

// runProgram runs a packet through a loaded program and returns the verdict
// and the resulting IPv4 datagram.
func runProgram(t *testing.T, prog *ebpf.Program, pkt []byte) (uint32, []byte) {
	t.Helper()
	frame := make([]byte, 14, 14+len(pkt))
	copy(frame[0:6], []byte{2, 0, 0, 0, 0, 2})
	copy(frame[6:12], []byte{2, 0, 0, 0, 0, 1})
	frame[12], frame[13] = 0x08, 0x00
	frame = append(frame, pkt...)
	out := make([]byte, 4096)
	ret, err := prog.Run(&ebpf.RunOptions{Data: frame, DataOut: out})
	if err != nil {
		t.Fatal(err)
	}
	return ret, out
}

func TestDifferentialSingleOutput(t *testing.T) {
	k := requireBPF(t)
	forests := []string{
		`[TCP:flags:PA]-tamper{TCP:flags:replace:R}-|`,
		`[TCP:flags:PA]-tamper{TCP:flags:replace:FRAPUEN}-|`,
		`[TCP:flags:S]-tamper{TCP:seq:replace:12345}-|`,
		`[TCP:flags:A]-tamper{TCP:seq:add:4294967295}-|`,
		`[TCP:flags:PA]-tamper{TCP:ack:replace:7}-|`,
		`[TCP:flags:PA]-tamper{TCP:window:replace:9}-|`,
		`[TCP:flags:PA]-tamper{TCP:urgptr:replace:3}-|`,
		`[TCP:flags:PA]-tamper{TCP:srcport:replace:81}-|`,
		`[TCP:flags:PA]-tamper{TCP:dstport:add:1}-|`,
		`[TCP:flags:PA]-tamper{TCP:dataofs:replace:10}-|`,
		`[TCP:flags:PA]-tamper{TCP:dataofs:replace:2}-|`,
		`[TCP:flags:PA]-tamper{TCP:chksum:replace:4660}-|`,
		`[TCP:flags:S]-tamper{TCP:options-mss:replace:1400}-|`,
		`[TCP:flags:S]-tamper{TCP:options-wscale:replace:2}-|`,
		`[TCP:flags:S]-tamper{TCP:options-timestamp:replace:4263716593}-|`,
		`[TCP:flags:S]-tamper{TCP:options-md5header:replace:12345}-|`,
		`[TCP:flags:S]-tamper{TCP:options-uto:replace:99}-|`,
		`[TCP:flags:S]-tamper{TCP:options-sackok:replace:}-|`,
		`[TCP:flags:A]-tamper{TCP:options-sackok:replace:}-|`,
		`[TCP:flags:PA]-tamper{TCP:options-nop:replace:}-|`,
		`[TCP:flags:PA]-tamper{TCP:options-eol:replace:}-|`,
		`[TCP:flags:PA]-tamper{TCP:options-altchksum:replace:90}-|`,
		`[TCP:flags:PA]-tamper{TCP:options-mss:replace:}-|`,
		`[TCP:flags:PA]-tamper{TCP:load:replace:hello}-|`,
		`[TCP:flags:S]-tamper{TCP:load:replace:GET / HTTP/1.1}-|`,
		`[TCP:flags:PA]-tamper{TCP:flags:replace:R}(tamper{IP:ttl:replace:3},)-|`,
		`[TCP:flags:PA]-tamper{IP:ttl:replace:10}-|`,
		`[TCP:flags:PA]-tamper{IP:ttl:add:250}-|`,
		`[TCP:flags:PA]-tamper{IP:tos:replace:4}-|`,
		`[TCP:flags:PA]-tamper{IP:len:replace:64}-|`,
		`[TCP:flags:PA]-tamper{IP:id:replace:5}-|`,
		`[TCP:flags:PA]-tamper{IP:fragoffset:replace:1}-|`,
		`[TCP:flags:PA]-tamper{IP:protocol:replace:17}-|`,
		`[TCP:flags:PA]-tamper{IP:checksum:replace:1}-|`,
		`[TCP:flags:PA]-tamper{IP:srcip:replace:10.9.8.7}-|`,
		`[TCP:flags:PA]-tamper{IP:dstip:replace:192.168.1.1}-|`,
		`[TCP:flags:PA]-tamper{IP:load:replace:xyz}-|`,
		`[TCP:flags:PA]-tamper{IP:version:replace:5}-|`,
		`[TCP:flags:PA]-tamper{IP:ihl:replace:6}-|`,
		`[TCP:flags:PA]-drop-|`,
		`[TCP:flags:PA]-drop-| [TCP:flags:A]-tamper{TCP:window:replace:1}-|`,
		`[TCP:flags:A*]-tamper{TCP:window:replace:1}-|`,
		`[TCP:dport:443]-tamper{TCP:window:replace:2}-|`,
		`[TCP:sport:40000]-tamper{TCP:window:replace:3}-|`,
		`[TCP:seq:1000]-tamper{TCP:window:replace:4}-|`,
		`[TCP:ack:0x7d0]-tamper{TCP:window:replace:5}-|`,
		`[TCP:dataofs:5]-tamper{TCP:window:replace:6}-|`,
		`[TCP:window:64240]-tamper{TCP:window:replace:7}-|`,
		`[TCP:urgptr:0]-tamper{TCP:window:replace:8}-|`,
		`[TCP:reserved:2]-tamper{TCP:window:replace:9}-|`,
		`[TCP:load:abc]-tamper{TCP:window:replace:10}-|`,
		`[TCP:load:]-tamper{TCP:window:replace:11}-|`,
		`[TCP:options-mss:]-tamper{TCP:window:replace:12}-|`,
		`[TCP:options-wscale:\x07]-tamper{TCP:window:replace:13}-|`,
		`[TCP:options-timestamp:]-tamper{TCP:window:replace:14}-|`,
		`[TCP:options-nop:]-tamper{TCP:window:replace:15}-|`,
		`[IP:ttl:64]-tamper{TCP:window:replace:16}-|`,
		`[IP:src:10.0.0.1]-tamper{TCP:window:replace:17}-|`,
		`[IP:dst:10.0.0.2]-tamper{TCP:window:replace:18}-|`,
		`[IP:flags:DF]-tamper{TCP:window:replace:19}-|`,
		`[IP:id:4660]-tamper{TCP:window:replace:20}-|`,
		`[IP:proto:6]-tamper{TCP:window:replace:21}-|`,
		`[IP:len:40]-tamper{TCP:window:replace:22}-|`,
		`[IP:load:]-tamper{TCP:window:replace:23}-|`,
	}
	packets := testPackets(t)
	for _, ingress := range []bool{false, true} {
		for _, f := range forests {
			dna := f + ` \/`
			dir := strategy.DirectionOutbound
			if ingress {
				dna = `\/ ` + f
				dir = strategy.DirectionInbound
			}
			s, err := strategy.ParseStrategy(dna)
			if err != nil {
				t.Fatalf("parse %q: %v", dna, err)
			}
			forest := s.Outbound
			if ingress {
				forest = s.Inbound
			}
			tg := testTarget(ingress)
			tg.Kernel = k
			d, err := Compile(forest, tg)
			if err != nil {
				t.Fatalf("compile %q: %v", dna, err)
			}
			for name, pkt := range packets {
				want := libraryApply(t, s, pkt, dir)
				if len(want) > 1 {
					t.Fatalf("%q on %s: library emitted %d packets", dna, name, len(want))
				}
				coll := loadDirection(t, d, tg)
				ret, out := runProgram(t, coll.Programs["geneva_gen"], pkt)
				coll.Close()
				switch {
				case len(want) == 0:
					if ret != VerdictDrop {
						t.Errorf("%q on %s (ingress %v): verdict %#x, want drop", dna, name, ingress, ret)
					}
				case ret != uint32(VerdictPass&0xffffffff):
					t.Errorf("%q on %s (ingress %v): verdict %#x, want pass", dna, name, ingress, ret)
				default:
					got := out[14 : 14+len(want[0])]
					if (!bytes.Equal(got, want[0]) && !aliasEquivalent(got, want[0])) || !tailZero(out[14+len(want[0]):]) {
						t.Errorf("%q on %s (ingress %v):\n got %s\nwant %s", dna, name, ingress,
							hex.EncodeToString(out[14:14+len(want[0])+8]), hex.EncodeToString(want[0]))
					}
				}
			}
		}
	}
}

func tailZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// TestAliasEquivalentNeedsDamage pins that the alias exception never
// excuses a checksum-only difference: a strategy that tampers the checksum
// must reproduce the library's value exactly.
func TestAliasEquivalentNeedsDamage(t *testing.T) {
	valid := testPacket(t, "A", nil, []byte("payload"))
	ihl := int(valid[0]&0xf) * 4
	binary.BigEndian.PutUint16(valid[ihl+16:], 0)
	binary.BigEndian.PutUint16(valid[ihl+16:], tcpChecksum(valid, ihl))
	if tcpChecksum(valid, ihl) != 0 {
		t.Fatal("test packet checksum is not valid")
	}
	bogus := append([]byte(nil), valid...)
	bogus[ihl+16] ^= 0x12
	if aliasEquivalent(valid, bogus) {
		t.Fatal("a valid checksum excused for the library's tampered one")
	}
}

// TestGSOAggregatePasses pins that a GSO aggregate, several wire segments in
// one skb, passes untouched and counts as an error instead of being treated
// as one packet.
func TestGSOAggregatePasses(t *testing.T) {
	k := requireBPF(t)
	st, err := strategy.ParseStrategy(`[TCP:flags:A]-tamper{IP:ttl:replace:9}-| \/`)
	if err != nil {
		t.Fatal(err)
	}
	tg := testTarget(false)
	tg.Kernel = k
	d, err := Compile(st.Outbound, tg)
	if err != nil {
		t.Fatal(err)
	}
	coll := loadDirection(t, d, tg)
	defer coll.Close()
	pkt := testPackets(t)["ack"]
	frame := append([]byte{2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x08, 0x00}, pkt...)
	ctx := make([]byte, 192) // struct __sk_buff
	binary.NativeEndian.PutUint32(ctx[skbGSOSegs:], 2)
	binary.NativeEndian.PutUint32(ctx[176:], 1448) // gso_size
	out := make([]byte, 4096)
	ret, err := coll.Programs["geneva_gen"].Run(&ebpf.RunOptions{Data: frame, DataOut: out, Context: ctx})
	if err != nil {
		t.Fatal(err)
	}
	if ret != uint32(VerdictPass&0xffffffff) || !bytes.Equal(out[14:14+len(pkt)], pkt) {
		t.Fatalf("verdict %#x, packet changed: %v", ret, !bytes.Equal(out[14:14+len(pkt)], pkt))
	}
	var per [][]byte
	if err := coll.Maps[string(StatsMap)].Lookup(uint32(0), &per); err != nil {
		t.Fatal(err)
	}
	var errs uint64
	for _, b := range per {
		errs += binary.NativeEndian.Uint64(b[8*StatErrors:])
	}
	if errs != 1 {
		t.Fatalf("errors %d, want 1", errs)
	}
}
