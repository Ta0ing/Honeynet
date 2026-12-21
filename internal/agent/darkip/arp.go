package darkip

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
)

const (
	etherTypeARP uint16 = 0x0806
	arpOpRequest uint16 = 1
	arpOpReply   uint16 = 2
)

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

// parseARPConflict inspects an Ethernet frame for any external host claiming,
// announcing, replying for, or RFC 5227 DAD-probing claimedIP.
func parseARPConflict(frame []byte, localMAC net.HardwareAddr, claimedIP [4]byte) (peerMAC net.HardwareAddr, trigger string, conflict bool) {
	if len(frame) < 42 {
		return nil, "", false
	}
	if binary.BigEndian.Uint16(frame[12:14]) != etherTypeARP {
		return nil, "", false
	}
	htype := binary.BigEndian.Uint16(frame[14:16])
	ptype := binary.BigEndian.Uint16(frame[16:18])
	if htype != 1 || ptype != 0x0800 || frame[18] != 6 || frame[19] != 4 {
		return nil, "", false
	}
	op := binary.BigEndian.Uint16(frame[20:22])
	if op != arpOpRequest && op != arpOpReply {
		return nil, "", false
	}
	sha := frame[22:28]
	if len(localMAC) >= 6 && bytes.Equal(sha, localMAC[:6]) {
		return nil, "", false
	}
	var spa, tpa [4]byte
	copy(spa[:], frame[28:32])
	copy(tpa[:], frame[38:42])

	mac := make(net.HardwareAddr, 6)
	copy(mac, sha)

	if spa == claimedIP {
		switch {
		case op == arpOpReply:
			return mac, "arp_reply", true
		case tpa == claimedIP:
			return mac, "arp_announce", true
		default:
			return mac, "arp_sender", true
		}
	}
	// RFC 5227 DAD Probe from a real host coming online for claimedIP:
	// sender IP = 0.0.0.0, target IP = claimedIP.
	if op == arpOpRequest && spa == ([4]byte{}) && tpa == claimedIP {
		return mac, "arp_probe", true
	}
	return nil, "", false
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
