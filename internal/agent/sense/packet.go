package sense

import (
	"encoding/binary"
	"net"
)

const (
	etherIPv4 = 0x0800
	etherIPv6 = 0x86dd
	etherVLAN = 0x8100
	etherQinQ = 0x88a8

	StackHintLinux            = "linux"
	StackHintWindows          = "windows"
	StackHintBSDMacOS         = "bsd_macos"
	StackHintStatelessScanner = "stateless_scanner"
)

func DecodePacket(packet []byte) (Probe, bool) {
	if len(packet) < 14 {
		return Probe{}, false
	}
	offset := 14
	etherType := binary.BigEndian.Uint16(packet[12:14])
	for etherType == etherVLAN || etherType == etherQinQ {
		if len(packet) < offset+4 {
			return Probe{}, false
		}
		etherType = binary.BigEndian.Uint16(packet[offset+2 : offset+4])
		offset += 4
	}
	switch etherType {
	case etherIPv4:
		return decodeIPv4(packet[offset:])
	case etherIPv6:
		return decodeIPv6(packet[offset:])
	default:
		return Probe{}, false
	}
}

func decodeIPv4(packet []byte) (Probe, bool) {
	if len(packet) < 20 || packet[0]>>4 != 4 {
		return Probe{}, false
	}
	headerLength := int(packet[0]&0x0f) * 4
	if headerLength < 20 || len(packet) < headerLength+8 || binary.BigEndian.Uint16(packet[6:8])&0x1fff != 0 {
		return Probe{}, false
	}
	ipTTL := int(packet[8])
	return decodeTransport(packet[9], packet[headerLength:], net.IP(packet[12:16]).String(), net.IP(packet[16:20]).String(), ipTTL)
}

func decodeIPv6(packet []byte) (Probe, bool) {
	if len(packet) < 40 || packet[0]>>4 != 6 {
		return Probe{}, false
	}
	ipTTL := int(packet[7])
	nextHeader := packet[6]
	payload := packet[40:]
	// Walk the common IPv6 extension headers before TCP/UDP. Bound both hop
	// count and cumulative header bytes so malformed packets cannot consume
	// unbounded CPU in the capture loop.
	walked := 0
	for range 8 {
		switch nextHeader {
		case 0, 43, 60: // Hop-by-Hop, Routing, Destination Options
			if len(payload) < 8 {
				return Probe{}, false
			}
			length := (int(payload[1]) + 1) * 8
			if length > len(payload) || walked+length > 256 {
				return Probe{}, false
			}
			walked += length
			nextHeader, payload = payload[0], payload[length:]
		case 44: // Fragment
			if len(payload) < 8 || walked+8 > 256 {
				return Probe{}, false
			}
			// Only the first fragment contains the transport header. Non-first
			// fragments cannot be classified safely without reassembly.
			if binary.BigEndian.Uint16(payload[2:4])>>3 != 0 {
				return Probe{}, false
			}
			walked += 8
			nextHeader, payload = payload[0], payload[8:]
		case 51: // Authentication Header
			if len(payload) < 8 {
				return Probe{}, false
			}
			length := (int(payload[1]) + 2) * 4
			if length > len(payload) || walked+length > 256 {
				return Probe{}, false
			}
			walked += length
			nextHeader, payload = payload[0], payload[length:]
		default:
			return decodeTransport(nextHeader, payload, net.IP(packet[8:24]).String(), net.IP(packet[24:40]).String(), ipTTL)
		}
	}
	return Probe{}, false
}

func decodeTransport(nextHeader byte, payload []byte, sourceIP, destIP string, ipTTL int) (Probe, bool) {
	if len(payload) < 4 {
		return Probe{}, false
	}
	probe := Probe{
		SourceIP:   sourceIP,
		DestIP:     destIP,
		SourcePort: int(binary.BigEndian.Uint16(payload[0:2])),
		DestPort:   int(binary.BigEndian.Uint16(payload[2:4])),
		IPTTL:      ipTTL,
	}
	switch nextHeader {
	case 6:
		if len(payload) < 20 || payload[13]&0x02 == 0 || payload[13]&0x10 != 0 {
			return Probe{}, false
		}
		dataOffset := int(payload[12]>>4) * 4
		if dataOffset < 20 || dataOffset > 60 {
			return Probe{}, false
		}
		probe.Protocol = "tcp"
		probe.TCPWindow = int(binary.BigEndian.Uint16(payload[14:16]))
		mss, optCount, hasWScale, hasSACK, hasTS := parseTCPSYNOptions(payload[20:min(dataOffset, len(payload))])
		probe.MSS = mss
		probe.StackHint = ClassifyTCPStack(ipTTL, probe.TCPWindow, mss, optCount, hasWScale, hasSACK, hasTS)
	case 17:
		if len(payload) < 8 {
			return Probe{}, false
		}
		probe.Protocol = "udp"
	default:
		return Probe{}, false
	}
	return probe, true
}

func parseTCPSYNOptions(opts []byte) (mss int, optCount int, hasWScale, hasSACK, hasTS bool) {
	for i := 0; i < len(opts); {
		kind := opts[i]
		if kind == 0 { // EOL
			break
		}
		if kind == 1 { // NOP
			i++
			continue
		}
		if i+2 > len(opts) {
			break
		}
		optLen := int(opts[i+1])
		if optLen < 2 || i+optLen > len(opts) {
			break
		}
		optCount++
		switch kind {
		case 2: // MSS
			if optLen == 4 {
				mss = int(binary.BigEndian.Uint16(opts[i+2 : i+4]))
			}
		case 3: // Window Scale
			hasWScale = true
		case 4: // SACK Permitted
			hasSACK = true
		case 8: // Timestamps
			hasTS = true
		}
		i += optLen
	}
	return mss, optCount, hasWScale, hasSACK, hasTS
}

// ClassifyTCPStack passively infers the originating TCP/IP stack family from a
// single ingress TCP SYN header (TTL/HopLimit, initial receive window, MSS, and
// TCP option presence) without transmitting any active probe.
func ClassifyTCPStack(ipTTL, tcpWindow, mss, optCount int, hasWScale, hasSACK, hasTS bool) string {
	// Raw / stateless SYN scanners (Masscan, ZMap, Nmap -sS, Scapy):
	// - Zero TCP options (20-byte bare TCP header), or
	// - Fixed 1024-byte window (Nmap -sS / Masscan signature), or
	// - Initial TTL ~255 (>128) without full OS TCP option negotiation.
	if optCount == 0 || tcpWindow == 1024 || (ipTTL > 128 && (!hasWScale || (!hasSACK && !hasTS))) {
		return StackHintStatelessScanner
	}
	if ipTTL > 64 && ipTTL <= 128 {
		return StackHintWindows
	}
	if ipTTL > 0 && ipTTL <= 64 {
		// XNU (macOS/iOS) and FreeBSD/OpenBSD advertise an unscaled SYN window of 65535.
		if tcpWindow == 65535 && mss != 65495 {
			return StackHintBSDMacOS
		}
		return StackHintLinux
	}
	if tcpWindow == 65535 {
		return StackHintBSDMacOS
	}
	return StackHintStatelessScanner
}
