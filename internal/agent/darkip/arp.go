package darkip

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
)

const (
	etherTypeARP  uint16 = 0x0806
	etherTypeVLAN uint16 = 0x8100
	etherTypeQinQ uint16 = 0x88a8
	arpOpRequest  uint16 = 1
	arpOpReply    uint16 = 2

	// Linux <linux/if_packet.h> TP_STATUS_VLAN_VALID bit in struct tpacket_auxdata.
	tpStatusVLANValid uint32 = 1 << 4
	tpacketAuxdataLen        = 20
)

// stripVLANTags walks an Ethernet header with up to two 802.1Q / 802.1ad tags,
// returning the inner EtherType, payload offset, outer VLAN ID (0 if untagged),
// and whether the header was complete.
func stripVLANTags(frame []byte) (ethType uint16, payloadOffset int, vlanID uint16, ok bool) {
	if len(frame) < 14 {
		return 0, 0, 0, false
	}
	payloadOffset = 14
	ethType = binary.BigEndian.Uint16(frame[12:14])
	for range 2 {
		if ethType != etherTypeVLAN && ethType != etherTypeQinQ {
			break
		}
		if len(frame) < payloadOffset+4 {
			return 0, 0, 0, false
		}
		if vlanID == 0 {
			vlanID = binary.BigEndian.Uint16(frame[payloadOffset : payloadOffset+2]) & 0x0fff
		}
		ethType = binary.BigEndian.Uint16(frame[payloadOffset+2 : payloadOffset+4])
		payloadOffset += 4
	}
	return ethType, payloadOffset, vlanID, true
}

// parseTPacketAuxdataVLAN decodes Linux PACKET_AUXDATA (struct tpacket_auxdata)
// and returns the 12-bit VLAN ID when TP_STATUS_VLAN_VALID is set.
func parseTPacketAuxdataVLAN(data []byte, endian binary.ByteOrder) (vlanID uint16, hasVLAN bool) {
	if len(data) < tpacketAuxdataLen || endian == nil {
		return 0, false
	}
	status := endian.Uint32(data[0:4])
	if status&tpStatusVLANValid == 0 {
		return 0, false
	}
	tci := endian.Uint16(data[16:18])
	return tci & 0x0fff, true
}

func formatVLANTrigger(base string, vlanID uint16) string {
	if vlanID == 0 {
		return base
	}
	return fmt.Sprintf("%s_vlan%d", base, vlanID)
}

// buildARPProbe builds a 42-byte RFC 5227 ARP Probe frame:
// sender IP = 0.0.0.0, target IP = targetIP, broadcast Ethernet destination.
func buildARPProbe(srcMAC net.HardwareAddr, targetIP [4]byte) []byte {
	frame := make([]byte, 42)
	// Ethernet header (14 bytes)
	copy(frame[0:6], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	copy(frame[6:12], srcMAC[:6])
	binary.BigEndian.PutUint16(frame[12:14], etherTypeARP)
	// ARP payload (28 bytes)
	binary.BigEndian.PutUint16(frame[14:16], 1)      // Hardware type: Ethernet
	binary.BigEndian.PutUint16(frame[16:18], 0x0800) // Protocol type: IPv4
	frame[18] = 6                                    // Hardware size
	frame[19] = 4                                    // Protocol size
	binary.BigEndian.PutUint16(frame[20:22], arpOpRequest)
	copy(frame[22:28], srcMAC[:6]) // Sender MAC
	// frame[28:32] stays 0.0.0.0 (RFC 5227 ARP Probe)
	// frame[32:38] stays 00:00:00:00:00:00
	copy(frame[38:42], targetIP[:]) // Target IP
	return frame
}

// parseARPConflict inspects an Ethernet frame (untagged or 802.1Q/QinQ-tagged)
// for any external host claiming, announcing, replying for, or RFC 5227
// DAD-probing claimedIP.
func parseARPConflict(frame []byte, localMAC net.HardwareAddr, claimedIP [4]byte) (peerMAC net.HardwareAddr, trigger string, conflict bool) {
	peerMAC, trigger, _, conflict = parseARPConflictWithAuxVLAN(frame, localMAC, claimedIP, 0)
	return peerMAC, trigger, conflict
}

// parseARPConflictWithAuxVLAN inspects an Ethernet ARP frame with optional
// out-of-band VLAN ID obtained from Linux PACKET_AUXDATA when the NIC/kernel
// strips the outer 802.1Q header before delivering the frame to userspace.
func parseARPConflictWithAuxVLAN(frame []byte, localMAC net.HardwareAddr, claimedIP [4]byte, auxVLAN uint16) (peerMAC net.HardwareAddr, trigger string, vlanID uint16, conflict bool) {
	ethType, off, tagVLAN, ok := stripVLANTags(frame)
	if !ok || ethType != etherTypeARP || len(frame) < off+28 {
		return nil, "", 0, false
	}
	vlanID = tagVLAN
	if vlanID == 0 {
		vlanID = auxVLAN & 0x0fff
	}
	arp := frame[off:]
	htype := binary.BigEndian.Uint16(arp[0:2])
	ptype := binary.BigEndian.Uint16(arp[2:4])
	if htype != 1 || ptype != 0x0800 || arp[4] != 6 || arp[5] != 4 {
		return nil, "", 0, false
	}
	op := binary.BigEndian.Uint16(arp[6:8])
	if op != arpOpRequest && op != arpOpReply {
		return nil, "", 0, false
	}
	sha := arp[8:14]
	if len(localMAC) >= 6 && bytes.Equal(sha, localMAC[:6]) {
		return nil, "", 0, false
	}
	var spa, tpa [4]byte
	copy(spa[:], arp[14:18])
	copy(tpa[:], arp[24:28])

	mac := make(net.HardwareAddr, 6)
	copy(mac, sha)

	if spa == claimedIP {
		switch {
		case op == arpOpReply:
			return mac, formatVLANTrigger("arp_reply", vlanID), vlanID, true
		case tpa == claimedIP:
			return mac, formatVLANTrigger("arp_announce", vlanID), vlanID, true
		default:
			return mac, formatVLANTrigger("arp_sender", vlanID), vlanID, true
		}
	}
	// RFC 5227 DAD Probe from a real host coming online for claimedIP:
	// sender IP = 0.0.0.0, target IP = claimedIP.
	if op == arpOpRequest && spa == ([4]byte{}) && tpa == claimedIP {
		return mac, formatVLANTrigger("arp_probe", vlanID), vlanID, true
	}
	return nil, "", 0, false
}

func isReservedOrLocalAddr(addr netip.Addr) bool {
	addr = addr.Unmap().WithZone("")
	if !addr.IsValid() || addr.IsUnspecified() || addr.IsLoopback() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() {
		return true
	}
	if addr.Is4() {
		b := addr.As4()
		if b[0] == 0 || b == [4]byte{255, 255, 255, 255} {
			return true
		}
	}
	return false
}
