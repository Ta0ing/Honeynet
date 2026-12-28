package darkip

import (
	"bytes"
	"encoding/binary"
	"net"
)

const (
	etherTypeIPv6         uint16 = 0x86dd
	ipProtoICMPv6         uint8  = 58
	icmpv6NeighborSolicit uint8  = 135
	icmpv6NeighborAdvert  uint8  = 136
	ndpOptSourceLinkAddr  uint8  = 1
	ndpOptTargetLinkAddr  uint8  = 2
)

// solicitedNodeMulticastAddr computes ff02::1:ffXX:XXXX for targetIP (RFC 4291 §2.7.1).
func solicitedNodeMulticastAddr(targetIP [16]byte) [16]byte {
	var out [16]byte
	out[0] = 0xff
	out[1] = 0x02
	out[11] = 0x01
	out[12] = 0xff
	out[13] = targetIP[13]
	out[14] = targetIP[14]
	out[15] = targetIP[15]
	return out
}

// multicastMACForIPv6 maps an IPv6 multicast address to its Ethernet MAC
// 33:33:XX:XX:XX:XX per RFC 2464 §7.
func multicastMACForIPv6(mcastIP [16]byte) net.HardwareAddr {
	return net.HardwareAddr{0x33, 0x33, mcastIP[12], mcastIP[13], mcastIP[14], mcastIP[15]}
}

// icmpv6Checksum computes the RFC 4443 §2.3 / RFC 8200 §8.1 checksum over the
// IPv6 pseudo-header and ICMPv6 payload.
func icmpv6Checksum(src, dst [16]byte, icmp []byte) uint16 {
	var sum uint32
	for i := 0; i < 16; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(src[i : i+2]))
		sum += uint32(binary.BigEndian.Uint16(dst[i : i+2]))
	}
	payloadLen := uint32(len(icmp))
	sum += payloadLen >> 16
	sum += payloadLen & 0xffff
	sum += uint32(ipProtoICMPv6)

	for i := 0; i+1 < len(icmp); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(icmp[i : i+2]))
	}
	if len(icmp)%2 == 1 {
		sum += uint32(icmp[len(icmp)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// buildNDPDADProbe builds an 86-byte RFC 4862 §5.4 IPv6 Duplicate Address
// Detection Neighbor Solicitation frame (src=::, dst=solicited-node multicast,
// hopLimit=255, no Source Link-Layer Address option).
func buildNDPDADProbe(srcMAC net.HardwareAddr, targetIP [16]byte) []byte {
	dstIP := solicitedNodeMulticastAddr(targetIP)
	dstMAC := multicastMACForIPv6(dstIP)

	frame := make([]byte, 14+40+24)
	// Ethernet header (14 bytes)
	copy(frame[0:6], dstMAC[:6])
	copy(frame[6:12], srcMAC[:6])
	binary.BigEndian.PutUint16(frame[12:14], etherTypeIPv6)

	// IPv6 header (40 bytes)
	ip := frame[14:54]
	ip[0] = 0x60 // Version 6
	binary.BigEndian.PutUint16(ip[4:6], 24)
	ip[6] = ipProtoICMPv6
	ip[7] = 255 // RFC 4861 §7.1.1 Hop Limit must be 255
	// ip[8:24] stays :: (unspecified source for DAD)
	copy(ip[24:40], dstIP[:])

	// ICMPv6 Neighbor Solicitation (24 bytes)
	icmp := frame[54:78]
	icmp[0] = icmpv6NeighborSolicit
	icmp[1] = 0
	// icmp[2:4] checksum filled below
	// icmp[4:8] reserved
	copy(icmp[8:24], targetIP[:])

	csum := icmpv6Checksum([16]byte{}, dstIP, icmp)
	binary.BigEndian.PutUint16(icmp[2:4], csum)
	return frame
}

func extractNDPLinkAddr(opts []byte, wantedType uint8) net.HardwareAddr {
	for i := 0; i+2 <= len(opts); {
		optType := opts[i]
		optUnits := int(opts[i+1])
		if optUnits == 0 {
			break
		}
		optLen := optUnits * 8
		if i+optLen > len(opts) {
			break
		}
		if optType == wantedType && optLen >= 8 {
			mac := make(net.HardwareAddr, 6)
			copy(mac, opts[i+2:i+8])
			return mac
		}
		i += optLen
	}
	return nil
}

// parseNDPConflict inspects an Ethernet frame (untagged or 802.1Q/QinQ-tagged)
// for any external host DAD-probing, sender-claiming, or Neighbor-Advertising
// claimedIP.
func parseNDPConflict(frame []byte, localMAC net.HardwareAddr, claimedIP [16]byte) (peerMAC net.HardwareAddr, trigger string, conflict bool) {
	peerMAC, trigger, _, conflict = parseNDPConflictWithAuxVLAN(frame, localMAC, claimedIP, 0)
	return peerMAC, trigger, conflict
}

// parseNDPConflictWithAuxVLAN inspects an Ethernet IPv6 NDP frame with an
// optional out-of-band VLAN ID obtained from Linux PACKET_AUXDATA.
func parseNDPConflictWithAuxVLAN(frame []byte, localMAC net.HardwareAddr, claimedIP [16]byte, auxVLAN uint16) (peerMAC net.HardwareAddr, trigger string, vlanID uint16, conflict bool) {
	ethType, off, tagVLAN, ok := stripVLANTags(frame)
	if !ok || ethType != etherTypeIPv6 || len(frame) < off+40+24 {
		return nil, "", 0, false
	}
	vlanID = tagVLAN
	if vlanID == 0 {
		vlanID = auxVLAN & 0x0fff
	}
	ethSrc := frame[6:12]
	if len(localMAC) >= 6 && bytes.Equal(ethSrc, localMAC[:6]) {
		return nil, "", 0, false
	}

	ip := frame[off:]
	if ip[0]>>4 != 6 || ip[7] != 255 {
		return nil, "", 0, false
	}
	payloadLen := int(binary.BigEndian.Uint16(ip[4:6]))
	if payloadLen < 24 || 40+payloadLen > len(ip) {
		return nil, "", 0, false
	}
	ipPayload := ip[40 : 40+payloadLen]
	nextHeader := ip[6]
	icmp, ok := walkIPv6ExtHeadersForICMPv6(nextHeader, ipPayload)
	if !ok || len(icmp) < 24 {
		return nil, "", 0, false
	}
	var srcIP, dstIP [16]byte
	copy(srcIP[:], ip[8:24])
	copy(dstIP[:], ip[24:40])

	if icmp[1] != 0 || icmpv6Checksum(srcIP, dstIP, icmp) != 0 {
		return nil, "", 0, false
	}
	var targetIP [16]byte
	copy(targetIP[:], icmp[8:24])
	if targetIP != claimedIP {
		return nil, "", 0, false
	}

	switch icmp[0] {
	case icmpv6NeighborSolicit:
		mac := extractNDPLinkAddr(icmp[24:], ndpOptSourceLinkAddr)
		if mac == nil {
			mac = make(net.HardwareAddr, 6)
			copy(mac, ethSrc)
		}
		if len(localMAC) >= 6 && bytes.Equal(mac, localMAC[:6]) {
			return nil, "", 0, false
		}
		if srcIP == ([16]byte{}) {
			return mac, formatVLANTrigger("ndp_dad_probe", vlanID), vlanID, true
		}
		if srcIP == claimedIP {
			return mac, formatVLANTrigger("ndp_ns_sender", vlanID), vlanID, true
		}
		// Normal neighbor resolution from another IP asking who-has claimedIP is not a conflict.
		return nil, "", 0, false

	case icmpv6NeighborAdvert:
		mac := extractNDPLinkAddr(icmp[24:], ndpOptTargetLinkAddr)
		if mac == nil {
			mac = make(net.HardwareAddr, 6)
			copy(mac, ethSrc)
		}
		if len(localMAC) >= 6 && bytes.Equal(mac, localMAC[:6]) {
			return nil, "", 0, false
		}
		return mac, formatVLANTrigger("ndp_na", vlanID), vlanID, true

	default:
		return nil, "", 0, false
	}
}

// walkIPv6ExtHeadersForICMPv6 walks common IPv6 extension headers (bounded by
// hop count and cumulative bytes, matching sense.decodeIPv6) until reaching
// ICMPv6 (proto 58). Non-initial or multi-part fragments are rejected.
func walkIPv6ExtHeadersForICMPv6(nextHeader uint8, payload []byte) ([]byte, bool) {
	walked := 0
	for range 8 {
		switch nextHeader {
		case ipProtoICMPv6:
			return payload, true
		case 0, 43, 60: // Hop-by-Hop, Routing, Destination Options
			if len(payload) < 8 {
				return nil, false
			}
			length := (int(payload[1]) + 1) * 8
			if length > len(payload) || walked+length > 256 {
				return nil, false
			}
			walked += length
			nextHeader, payload = payload[0], payload[length:]
		case 44: // Fragment Header (reject non-zero offset or More Fragments bit)
			if len(payload) < 8 || walked+8 > 256 {
				return nil, false
			}
			if binary.BigEndian.Uint16(payload[2:4])&0xfff9 != 0 {
				return nil, false
			}
			walked += 8
			nextHeader, payload = payload[0], payload[8:]
		case 51: // Authentication Header (RFC 4302)
			if len(payload) < 8 {
				return nil, false
			}
			length := (int(payload[1]) + 2) * 4
			if length > len(payload) || walked+length > 256 {
				return nil, false
			}
			walked += length
			nextHeader, payload = payload[0], payload[length:]
		default:
			return nil, false
		}
	}
	return nil, false
}
