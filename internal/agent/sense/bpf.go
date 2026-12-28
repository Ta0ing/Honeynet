package sense

import "encoding/binary"

const (
	// SenseBPFSnapLen bounds kernel-to-userspace packet copies to L2+L3+L4 headers
	// (including QinQ tags, IPv6 extension headers, and full 60-byte TCP options).
	SenseBPFSnapLen = 512

	// Linux Classic BPF ancillary packet-type load offset (SKF_AD_OFF + SKF_AD_PKTTYPE)
	// and PACKET_OUTGOING value from <linux/filter.h> / <linux/if_packet.h>.
	bpfAncillaryPktType = 0xfffff004
	bpfPacketOutgoing   = 4

	bpfLD   = 0x00
	bpfLDX  = 0x01
	bpfST   = 0x02
	bpfALU  = 0x04
	bpfJMP  = 0x05
	bpfRET  = 0x06
	bpfMISC = 0x07

	bpfW = 0x00
	bpfH = 0x08
	bpfB = 0x10

	bpfIMM = 0x00
	bpfABS = 0x20
	bpfIND = 0x40
	bpfMEM = 0x60

	bpfADD = 0x00
	bpfAND = 0x50
	bpfLSH = 0x60

	bpfK = 0x00
	bpfX = 0x08

	bpfJA   = 0x00
	bpfJEQ  = 0x10
	bpfJGE  = 0x30
	bpfJSET = 0x40

	bpfTAX = 0x00
	bpfTXA = 0x80
)

// BPFInstruction is a portable representation of one Classic BPF sock_filter
// instruction (1:1 layout with unix.SockFilter on Linux).
type BPFInstruction struct {
	Code uint16
	Jt   uint8
	Jf   uint8
	K    uint32
}

type symbolicBPFInst struct {
	label string
	code  uint16
	k     uint32
	jt    string
	jf    string
	ja    string
}

// SenseBPFFilter builds the Classic BPF program attached to Linux AF_PACKET
// sockets via SO_ATTACH_FILTER. It drops outgoing frames and bulk established
// TCP traffic in-kernel, copying only ingress TCP SYN (without ACK) and UDP
// headers across untagged Ethernet, 802.1Q VLAN, and 802.1ad QinQ frames for
// both IPv4 and IPv6.
func SenseBPFFilter() []BPFInstruction {
	spec := []symbolicBPFInst{
		// 1. Drop local outgoing packets in-kernel before L2 parsing.
		{code: bpfLD | bpfW | bpfABS, k: bpfAncillaryPktType},
		{code: bpfJMP | bpfJEQ | bpfK, k: bpfPacketOutgoing, jt: "drop"},

		// 2. Untagged Ethernet + up to two 802.1Q (0x8100) / QinQ (0x88a8) tags.
		{code: bpfLDX | bpfW | bpfIMM, k: 14},
		{code: bpfLD | bpfH | bpfABS, k: 12},
		{code: bpfJMP | bpfJEQ | bpfK, k: etherVLAN, jt: "vlan1"},
		{code: bpfJMP | bpfJEQ | bpfK, k: etherQinQ, jt: "vlan1"},
		{code: bpfJMP | bpfJA, ja: "check_l3"},

		{label: "vlan1", code: bpfLDX | bpfW | bpfIMM, k: 18},
		{code: bpfLD | bpfH | bpfABS, k: 16},
		{code: bpfJMP | bpfJEQ | bpfK, k: etherVLAN, jt: "vlan2"},
		{code: bpfJMP | bpfJEQ | bpfK, k: etherQinQ, jt: "vlan2"},
		{code: bpfJMP | bpfJA, ja: "check_l3"},

		{label: "vlan2", code: bpfLDX | bpfW | bpfIMM, k: 22},
		{code: bpfLD | bpfH | bpfABS, k: 20},

		{label: "check_l3", code: bpfJMP | bpfJEQ | bpfK, k: etherIPv4, jt: "ipv4"},
		{code: bpfJMP | bpfJEQ | bpfK, k: etherIPv6, jt: "ipv6"},
		{code: bpfJMP | bpfJA, ja: "drop"},

		// 3. IPv4: verify version 4, drop non-first fragments, accept UDP or TCP SYN && !ACK.
		{label: "ipv4", code: bpfLD | bpfB | bpfIND, k: 0},
		{code: bpfALU | bpfAND | bpfK, k: 0xf0},
		{code: bpfJMP | bpfJEQ | bpfK, k: 0x40, jf: "drop"},
		{code: bpfLD | bpfH | bpfIND, k: 6},
		{code: bpfJMP | bpfJSET | bpfK, k: 0x1fff, jt: "drop"},
		{code: bpfLD | bpfB | bpfIND, k: 9},
		{code: bpfJMP | bpfJEQ | bpfK, k: 17, jt: "accept"},
		{code: bpfJMP | bpfJEQ | bpfK, k: 6, jf: "drop"},

		// Compute variable IPv4 TCP header start = L3_offset + (IHL * 4).
		{code: bpfMISC | bpfTXA},
		{code: bpfST, k: 0},
		{code: bpfLD | bpfB | bpfIND, k: 0},
		{code: bpfALU | bpfAND | bpfK, k: 0x0f},
		{code: bpfJMP | bpfJGE | bpfK, k: 5, jf: "drop"},
		{code: bpfALU | bpfLSH | bpfK, k: 2},
		{code: bpfLDX | bpfW | bpfMEM, k: 0},
		{code: bpfALU | bpfADD | bpfX},
		{code: bpfMISC | bpfTAX},
		{code: bpfLD | bpfB | bpfIND, k: 13},
		{code: bpfALU | bpfAND | bpfK, k: 0x12},
		{code: bpfJMP | bpfJEQ | bpfK, k: 0x02, jt: "accept", jf: "drop"},

		// 4. IPv6: verify version 6, inspect UDP/TCP directly, or walk one
		// bounded extension header (0, 43, 44, 51, 60) instead of passing
		// arbitrary extension-header traffic unconditionally to userspace.
		{label: "ipv6", code: bpfLD | bpfB | bpfIND, k: 0},
		{code: bpfALU | bpfAND | bpfK, k: 0xf0},
		{code: bpfJMP | bpfJEQ | bpfK, k: 0x60, jf: "drop"},
		{code: bpfLD | bpfB | bpfIND, k: 6},
		{code: bpfST, k: 1}, // save nextHeader
		{code: bpfMISC | bpfTXA},
		{code: bpfALU | bpfADD | bpfK, k: 40},
		{code: bpfMISC | bpfTAX}, // X = L3_offset + 40
		{code: bpfLD | bpfMEM, k: 1},
		{code: bpfJMP | bpfJEQ | bpfK, k: 17, jt: "accept"},
		{code: bpfJMP | bpfJEQ | bpfK, k: 6, jt: "ipv6_tcp"},
		{code: bpfJMP | bpfJEQ | bpfK, k: 44, jt: "ipv6_frag"},
		{code: bpfJMP | bpfJEQ | bpfK, k: 51, jt: "ipv6_ah"},
		{code: bpfJMP | bpfJEQ | bpfK, k: 0, jt: "ipv6_ext_tlv"},
		{code: bpfJMP | bpfJEQ | bpfK, k: 43, jt: "ipv6_ext_tlv"},
		{code: bpfJMP | bpfJEQ | bpfK, k: 60, jt: "ipv6_ext_tlv", jf: "drop"},

		// Fragment header (RFC 8200 §4.5): drop non-first fragments in-kernel.
		{label: "ipv6_frag", code: bpfLD | bpfH | bpfIND, k: 2},
		{code: bpfJMP | bpfJSET | bpfK, k: 0xfff8, jt: "drop"},
		{code: bpfLD | bpfB | bpfIND, k: 0},
		{code: bpfST, k: 1},
		{code: bpfMISC | bpfTXA},
		{code: bpfALU | bpfADD | bpfK, k: 8},
		{code: bpfMISC | bpfTAX},
		{code: bpfLD | bpfMEM, k: 1},
		{code: bpfJMP | bpfJA, ja: "ipv6_l4"},

		// Authentication Header (RFC 4302): length = (hdrlen + 2) * 4, capped <= 128B.
		{label: "ipv6_ah", code: bpfLD | bpfB | bpfIND, k: 1},
		{code: bpfJMP | bpfJGE | bpfK, k: 31, jt: "drop"},
		{code: bpfALU | bpfADD | bpfK, k: 2},
		{code: bpfALU | bpfLSH | bpfK, k: 2},
		{code: bpfALU | bpfADD | bpfX},
		{code: bpfST, k: 0},
		{code: bpfLD | bpfB | bpfIND, k: 0},
		{code: bpfLDX | bpfW | bpfMEM, k: 0},
		{code: bpfJMP | bpfJA, ja: "ipv6_l4"},

		// Hop-by-Hop / Routing / DestOpts: length = (hdrlen + 1) * 8, capped <= 128B.
		{label: "ipv6_ext_tlv", code: bpfLD | bpfB | bpfIND, k: 1},
		{code: bpfJMP | bpfJGE | bpfK, k: 16, jt: "drop"},
		{code: bpfALU | bpfADD | bpfK, k: 1},
		{code: bpfALU | bpfLSH | bpfK, k: 3},
		{code: bpfALU | bpfADD | bpfX},
		{code: bpfST, k: 0},
		{code: bpfLD | bpfB | bpfIND, k: 0},
		{code: bpfLDX | bpfW | bpfMEM, k: 0},

		{label: "ipv6_l4", code: bpfJMP | bpfJEQ | bpfK, k: 17, jt: "accept"},
		{code: bpfJMP | bpfJEQ | bpfK, k: 6, jt: "ipv6_tcp", jf: "drop"},

		{label: "ipv6_tcp", code: bpfLD | bpfB | bpfIND, k: 13},
		{code: bpfALU | bpfAND | bpfK, k: 0x12},
		{code: bpfJMP | bpfJEQ | bpfK, k: 0x02, jt: "accept", jf: "drop"},

		{label: "accept", code: bpfRET | bpfK, k: SenseBPFSnapLen},
		{label: "drop", code: bpfRET | bpfK, k: 0},
	}

	labels := make(map[string]int, 8)
	for i, inst := range spec {
		if inst.label != "" {
			labels[inst.label] = i
		}
	}

	out := make([]BPFInstruction, len(spec))
	for i, inst := range spec {
		item := BPFInstruction{Code: inst.code, K: inst.k}
		if inst.ja != "" {
			target := labels[inst.ja]
			item.K = uint32(target - (i + 1))
		}
		if inst.jt != "" {
			target := labels[inst.jt]
			item.Jt = uint8(target - (i + 1))
		}
		if inst.jf != "" {
			target := labels[inst.jf]
			item.Jf = uint8(target - (i + 1))
		}
		out[i] = item
	}
	return out
}

// EvaluateBPF executes a Classic BPF program in pure Go against an Ethernet
// frame and Linux skb->pkt_type (0 = ingress PACKET_HOST, 4 = PACKET_OUTGOING),
// returning the verdict snaplen (0 = drop, >0 = accept).
func EvaluateBPF(prog []BPFInstruction, packet []byte, pktType uint32) uint32 {
	var a, x uint32
	var mem [16]uint32

	for pc := 0; pc < len(prog); pc++ {
		inst := prog[pc]
		switch inst.Code {
		case bpfLD | bpfW | bpfABS:
			if inst.K == bpfAncillaryPktType {
				a = pktType
				continue
			}
			off := int(inst.K)
			if off < 0 || off+4 > len(packet) {
				return 0
			}
			a = binary.BigEndian.Uint32(packet[off : off+4])
		case bpfLD | bpfH | bpfABS:
			off := int(inst.K)
			if off < 0 || off+2 > len(packet) {
				return 0
			}
			a = uint32(binary.BigEndian.Uint16(packet[off : off+2]))
		case bpfLD | bpfB | bpfABS:
			off := int(inst.K)
			if off < 0 || off+1 > len(packet) {
				return 0
			}
			a = uint32(packet[off])
		case bpfLD | bpfH | bpfIND:
			off := int(x) + int(inst.K)
			if off < 0 || off+2 > len(packet) {
				return 0
			}
			a = uint32(binary.BigEndian.Uint16(packet[off : off+2]))
		case bpfLD | bpfB | bpfIND:
			off := int(x) + int(inst.K)
			if off < 0 || off+1 > len(packet) {
				return 0
			}
			a = uint32(packet[off])
		case bpfLDX | bpfW | bpfIMM:
			x = inst.K
		case bpfLDX | bpfW | bpfMEM:
			if inst.K >= uint32(len(mem)) {
				return 0
			}
			x = mem[inst.K]
		case bpfLD | bpfMEM:
			if inst.K >= uint32(len(mem)) {
				return 0
			}
			a = mem[inst.K]
		case bpfST:
			if inst.K >= uint32(len(mem)) {
				return 0
			}
			mem[inst.K] = a
		case bpfALU | bpfADD | bpfK:
			a += inst.K
		case bpfALU | bpfAND | bpfK:
			a &= inst.K
		case bpfALU | bpfLSH | bpfK:
			a <<= inst.K
		case bpfALU | bpfADD | bpfX:
			a += x
		case bpfMISC | bpfTAX:
			x = a
		case bpfMISC | bpfTXA:
			a = x
		case bpfJMP | bpfJA:
			pc += int(inst.K)
		case bpfJMP | bpfJEQ | bpfK:
			if a == inst.K {
				pc += int(inst.Jt)
			} else {
				pc += int(inst.Jf)
			}
		case bpfJMP | bpfJGE | bpfK:
			if a >= inst.K {
				pc += int(inst.Jt)
			} else {
				pc += int(inst.Jf)
			}
		case bpfJMP | bpfJSET | bpfK:
			if a&inst.K != 0 {
				pc += int(inst.Jt)
			} else {
				pc += int(inst.Jf)
			}
		case bpfRET | bpfK:
			return inst.K
		default:
			return 0
		}
	}
	return 0
}
