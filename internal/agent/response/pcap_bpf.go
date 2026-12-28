package response

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"time"
)

const (
	// PCAPMagicLittleEndian is the standard libpcap global header magic (0xa1b2c3d4).
	PCAPMagicLittleEndian = uint32(0xa1b2c3d4)
	PCAPVersionMajor      = uint16(2)
	PCAPVersionMinor      = uint16(4)
	PCAPLinkTypeEthernet  = uint32(1)
	PCAPSnapLen           = uint32(65535)
	PCAPGlobalHeaderLen   = 24
	PCAPPacketHeaderLen   = 16

	etherIPv4 = 0x0800
	etherVLAN = 0x8100
	etherQinQ = 0x88a8
	etherIPv6 = 0x86dd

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

// ErrPCAPLimitReached is returned by PCAPWriter once writing another frame
// would exceed the configured byte cap (<= 16 MiB).
var ErrPCAPLimitReached = errors.New("pcap ring byte limit reached")

// BPFInstruction mirrors Linux struct sock_filter for portable Classic BPF
// compilation and unit-testing across all operating systems.
type BPFInstruction struct {
	Code uint16
	Jt   uint8
	Jf   uint8
	K    uint32
}

type symbolicInst struct {
	label string
	code  uint16
	k     uint32
	jt    string
	jf    string
	ja    string
}

// BuildAttackerPCAPFilter compiles a Classic BPF program matching ONLY
// bidirectional Ethernet frames involving attackerIP (untagged, 802.1Q VLAN, or
// 802.1ad QinQ) while excluding TCP/UDP traffic on excludeControlPort (default
// :8443 Server control channel).
func BuildAttackerPCAPFilter(attackerIP netip.Addr, excludeControlPort uint16) ([]BPFInstruction, error) {
	if !attackerIP.IsValid() || attackerIP.Zone() != "" {
		return nil, fmt.Errorf("invalid attacker IP for BPF filter: %v", attackerIP)
	}
	attackerIP = attackerIP.Unmap()
	if excludeControlPort == 0 {
		excludeControlPort = DefaultControlPort
	}

	spec := []symbolicInst{
		// Untagged Ethernet + up to two 802.1Q (0x8100) / QinQ (0x88a8) tags.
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
	}

	if attackerIP.Is4() {
		raw := attackerIP.As4()
		w0 := binary.BigEndian.Uint32(raw[:])
		spec = append(spec,
			symbolicInst{label: "check_l3", code: bpfJMP | bpfJEQ | bpfK, k: etherIPv4, jt: "ipv4", jf: "drop"},
			symbolicInst{label: "ipv4", code: bpfLD | bpfB | bpfIND, k: 0},
			symbolicInst{code: bpfALU | bpfAND | bpfK, k: 0xf0},
			symbolicInst{code: bpfJMP | bpfJEQ | bpfK, k: 0x40, jf: "drop"},
			// Match bidirectional source or destination IPv4 address.
			symbolicInst{code: bpfLD | bpfW | bpfIND, k: 12},
			symbolicInst{code: bpfJMP | bpfJEQ | bpfK, k: w0, jt: "v4_matched"},
			symbolicInst{code: bpfLD | bpfW | bpfIND, k: 16},
			symbolicInst{code: bpfJMP | bpfJEQ | bpfK, k: w0, jt: "v4_matched", jf: "drop"},

			// Exclude Server control port for non-fragmented TCP (6) and UDP (17).
			symbolicInst{label: "v4_matched", code: bpfLD | bpfB | bpfIND, k: 9},
			symbolicInst{code: bpfJMP | bpfJEQ | bpfK, k: 6, jt: "v4_check_port"},
			symbolicInst{code: bpfJMP | bpfJEQ | bpfK, k: 17, jt: "v4_check_port", jf: "accept"},

			symbolicInst{label: "v4_check_port", code: bpfLD | bpfH | bpfIND, k: 6},
			symbolicInst{code: bpfJMP | bpfJSET | bpfK, k: 0x1fff, jt: "accept"},
			symbolicInst{code: bpfMISC | bpfTXA},
			symbolicInst{code: bpfST, k: 0},
			symbolicInst{code: bpfLD | bpfB | bpfIND, k: 0},
			symbolicInst{code: bpfALU | bpfAND | bpfK, k: 0x0f},
			symbolicInst{code: bpfJMP | bpfJGE | bpfK, k: 5, jf: "drop"},
			symbolicInst{code: bpfALU | bpfLSH | bpfK, k: 2},
			symbolicInst{code: bpfLDX | bpfW | bpfMEM, k: 0},
			symbolicInst{code: bpfALU | bpfADD | bpfX},
			symbolicInst{code: bpfMISC | bpfTAX},
			symbolicInst{code: bpfLD | bpfH | bpfIND, k: 0},
			symbolicInst{code: bpfJMP | bpfJEQ | bpfK, k: uint32(excludeControlPort), jt: "drop"},
			symbolicInst{code: bpfLD | bpfH | bpfIND, k: 2},
			symbolicInst{code: bpfJMP | bpfJEQ | bpfK, k: uint32(excludeControlPort), jt: "drop", jf: "accept"},
		)
	} else {
		raw := attackerIP.As16()
		w0 := binary.BigEndian.Uint32(raw[0:4])
		w1 := binary.BigEndian.Uint32(raw[4:8])
		w2 := binary.BigEndian.Uint32(raw[8:12])
		w3 := binary.BigEndian.Uint32(raw[12:16])
		spec = append(spec,
			symbolicInst{label: "check_l3", code: bpfJMP | bpfJEQ | bpfK, k: etherIPv6, jt: "ipv6", jf: "drop"},
			symbolicInst{label: "ipv6", code: bpfLD | bpfB | bpfIND, k: 0},
			symbolicInst{code: bpfALU | bpfAND | bpfK, k: 0xf0},
			symbolicInst{code: bpfJMP | bpfJEQ | bpfK, k: 0x60, jf: "drop"},
			// Match bidirectional source IPv6 address.
			symbolicInst{code: bpfLD | bpfW | bpfIND, k: 8},
			symbolicInst{code: bpfJMP | bpfJEQ | bpfK, k: w0, jf: "v6_check_dst"},
			symbolicInst{code: bpfLD | bpfW | bpfIND, k: 12},
			symbolicInst{code: bpfJMP | bpfJEQ | bpfK, k: w1, jf: "v6_check_dst"},
			symbolicInst{code: bpfLD | bpfW | bpfIND, k: 16},
			symbolicInst{code: bpfJMP | bpfJEQ | bpfK, k: w2, jf: "v6_check_dst"},
			symbolicInst{code: bpfLD | bpfW | bpfIND, k: 20},
			symbolicInst{code: bpfJMP | bpfJEQ | bpfK, k: w3, jt: "v6_matched"},
			// Match bidirectional destination IPv6 address.
			symbolicInst{label: "v6_check_dst", code: bpfLD | bpfW | bpfIND, k: 24},
			symbolicInst{code: bpfJMP | bpfJEQ | bpfK, k: w0, jf: "drop"},
			symbolicInst{code: bpfLD | bpfW | bpfIND, k: 28},
			symbolicInst{code: bpfJMP | bpfJEQ | bpfK, k: w1, jf: "drop"},
			symbolicInst{code: bpfLD | bpfW | bpfIND, k: 32},
			symbolicInst{code: bpfJMP | bpfJEQ | bpfK, k: w2, jf: "drop"},
			symbolicInst{code: bpfLD | bpfW | bpfIND, k: 36},
			symbolicInst{code: bpfJMP | bpfJEQ | bpfK, k: w3, jt: "v6_matched", jf: "drop"},
			// Exclude Server control port for direct TCP (6) and UDP (17).
			symbolicInst{label: "v6_matched", code: bpfLD | bpfB | bpfIND, k: 6},
			symbolicInst{code: bpfJMP | bpfJEQ | bpfK, k: 6, jt: "v6_check_port"},
			symbolicInst{code: bpfJMP | bpfJEQ | bpfK, k: 17, jt: "v6_check_port", jf: "accept"},

			symbolicInst{label: "v6_check_port", code: bpfLD | bpfH | bpfIND, k: 40},
			symbolicInst{code: bpfJMP | bpfJEQ | bpfK, k: uint32(excludeControlPort), jt: "drop"},
			symbolicInst{code: bpfLD | bpfH | bpfIND, k: 42},
			symbolicInst{code: bpfJMP | bpfJEQ | bpfK, k: uint32(excludeControlPort), jt: "drop", jf: "accept"},
		)
	}

	spec = append(spec,
		symbolicInst{label: "accept", code: bpfRET | bpfK, k: PCAPSnapLen},
		symbolicInst{label: "drop", code: bpfRET | bpfK, k: 0},
	)

	labels := make(map[string]int, 10)
	for i, inst := range spec {
		if inst.label != "" {
			labels[inst.label] = i
		}
	}
	out := make([]BPFInstruction, len(spec))
	for i, inst := range spec {
		item := BPFInstruction{Code: inst.code, K: inst.k}
		if inst.ja != "" {
			target, ok := labels[inst.ja]
			if !ok || target <= i {
				return nil, fmt.Errorf("invalid JA label %q at %d", inst.ja, i)
			}
			item.K = uint32(target - (i + 1))
		}
		if inst.jt != "" {
			target, ok := labels[inst.jt]
			diff := target - (i + 1)
			if !ok || diff < 0 || diff > 255 {
				return nil, fmt.Errorf("invalid JT label %q (diff=%d) at %d", inst.jt, diff, i)
			}
			item.Jt = uint8(diff)
		}
		if inst.jf != "" {
			target, ok := labels[inst.jf]
			diff := target - (i + 1)
			if !ok || diff < 0 || diff > 255 {
				return nil, fmt.Errorf("invalid JF label %q (diff=%d) at %d", inst.jf, diff, i)
			}
			item.Jf = uint8(diff)
		}
		out[i] = item
	}
	return out, nil
}

// EvaluatePCAPBPF executes a Classic BPF program in pure Go against an Ethernet
// frame, returning the snaplen verdict (0 = drop, >0 = accept).
func EvaluatePCAPBPF(prog []BPFInstruction, packet []byte) uint32 {
	var a, x uint32
	var mem [16]uint32
	for pc := 0; pc < len(prog); pc++ {
		inst := prog[pc]
		switch inst.Code {
		case bpfLD | bpfW | bpfABS:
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
		case bpfLD | bpfW | bpfIND:
			off := int(x) + int(inst.K)
			if off < 0 || off+4 > len(packet) {
				return 0
			}
			a = binary.BigEndian.Uint32(packet[off : off+4])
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
		case bpfST:
			if inst.K >= uint32(len(mem)) {
				return 0
			}
			mem[inst.K] = a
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

// PCAPWriter writes standard little-endian libpcap (0xa1b2c3d4) Ethernet
// captures strictly capped to maxBytes (<= 16 MiB).
type PCAPWriter struct {
	w        io.Writer
	snapLen  uint32
	maxBytes int64
	written  int64
}

// NewPCAPWriter writes the 24-byte libpcap global header and returns a bounded writer.
func NewPCAPWriter(w io.Writer, maxBytes int64, snapLen uint32) (*PCAPWriter, error) {
	if maxBytes <= 0 || maxBytes > MaxPCAPBytes {
		maxBytes = MaxPCAPBytes
	}
	if maxBytes < PCAPGlobalHeaderLen {
		return nil, ErrPCAPLimitReached
	}
	if snapLen == 0 {
		snapLen = PCAPSnapLen
	}
	var gh [PCAPGlobalHeaderLen]byte
	binary.LittleEndian.PutUint32(gh[0:4], PCAPMagicLittleEndian)
	binary.LittleEndian.PutUint16(gh[4:6], PCAPVersionMajor)
	binary.LittleEndian.PutUint16(gh[6:8], PCAPVersionMinor)
	binary.LittleEndian.PutUint32(gh[8:12], 0)
	binary.LittleEndian.PutUint32(gh[12:16], 0)
	binary.LittleEndian.PutUint32(gh[16:20], snapLen)
	binary.LittleEndian.PutUint32(gh[20:24], PCAPLinkTypeEthernet)
	if _, err := w.Write(gh[:]); err != nil {
		return nil, err
	}
	return &PCAPWriter{
		w:        w,
		snapLen:  snapLen,
		maxBytes: maxBytes,
		written:  PCAPGlobalHeaderLen,
	}, nil
}

// WritePacket appends one Ethernet frame with libpcap timestamp header,
// returning ErrPCAPLimitReached before exceeding maxBytes.
func (pw *PCAPWriter) WritePacket(ts time.Time, data []byte) error {
	origLen := uint32(len(data))
	incl := data
	if uint32(len(incl)) > pw.snapLen {
		incl = incl[:pw.snapLen]
	}
	need := int64(PCAPPacketHeaderLen + len(incl))
	if pw.written+need > pw.maxBytes {
		return ErrPCAPLimitReached
	}
	var ph [PCAPPacketHeaderLen]byte
	binary.LittleEndian.PutUint32(ph[0:4], uint32(ts.Unix()))
	binary.LittleEndian.PutUint32(ph[4:8], uint32(ts.Nanosecond()/1000))
	binary.LittleEndian.PutUint32(ph[8:12], uint32(len(incl)))
	binary.LittleEndian.PutUint32(ph[12:16], origLen)
	if _, err := pw.w.Write(ph[:]); err != nil {
		return err
	}
	if len(incl) > 0 {
		if _, err := pw.w.Write(incl); err != nil {
			return err
		}
	}
	pw.written += need
	return nil
}

// BytesWritten returns the exact number of libpcap bytes written so far.
func (pw *PCAPWriter) BytesWritten() int64 { return pw.written }
