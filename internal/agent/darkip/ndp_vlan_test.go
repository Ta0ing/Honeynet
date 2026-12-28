package darkip

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

func buildNDPAdvertFrame(srcMAC net.HardwareAddr, srcIP, targetIP [16]byte, optMAC net.HardwareAddr) []byte {
	optLen := 0
	if len(optMAC) >= 6 {
		optLen = 8
	}
	icmpLen := 24 + optLen
	frame := make([]byte, 14+40+icmpLen)
	copy(frame[0:6], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	copy(frame[6:12], srcMAC[:6])
	binary.BigEndian.PutUint16(frame[12:14], etherTypeIPv6)

	ip := frame[14:54]
	ip[0] = 0x60
	binary.BigEndian.PutUint16(ip[4:6], uint16(icmpLen))
	ip[6] = ipProtoICMPv6
	ip[7] = 255
	copy(ip[8:24], srcIP[:])
	copy(ip[24:40], netip.MustParseAddr("ff02::1").AsSlice())

	icmp := frame[54 : 54+icmpLen]
	icmp[0] = icmpv6NeighborAdvert
	copy(icmp[8:24], targetIP[:])
	if optLen == 8 {
		icmp[24] = ndpOptTargetLinkAddr
		icmp[25] = 1
		copy(icmp[26:32], optMAC[:6])
	}
	var dstIP [16]byte
	copy(dstIP[:], ip[24:40])
	csum := icmpv6Checksum(srcIP, dstIP, icmp)
	binary.BigEndian.PutUint16(icmp[2:4], csum)
	return frame
}

func buildNDPNormalNSFrame(srcMAC net.HardwareAddr, srcIP, targetIP [16]byte) []byte {
	frame := make([]byte, 14+40+24)
	dstIP := solicitedNodeMulticastAddr(targetIP)
	copy(frame[0:6], multicastMACForIPv6(dstIP))
	copy(frame[6:12], srcMAC[:6])
	binary.BigEndian.PutUint16(frame[12:14], etherTypeIPv6)

	ip := frame[14:54]
	ip[0] = 0x60
	binary.BigEndian.PutUint16(ip[4:6], 24)
	ip[6] = ipProtoICMPv6
	ip[7] = 255
	copy(ip[8:24], srcIP[:])
	copy(ip[24:40], dstIP[:])

	icmp := frame[54:78]
	icmp[0] = icmpv6NeighborSolicit
	copy(icmp[8:24], targetIP[:])
	csum := icmpv6Checksum(srcIP, dstIP, icmp)
	binary.BigEndian.PutUint16(icmp[2:4], csum)
	return frame
}

func wrapVLANTag(frame []byte, tpid, vlanID uint16) []byte {
	out := make([]byte, 0, len(frame)+4)
	out = append(out, frame[:12]...)
	var tag [4]byte
	binary.BigEndian.PutUint16(tag[0:2], tpid)
	binary.BigEndian.PutUint16(tag[2:4], vlanID&0x0fff)
	out = append(out, tag[:]...)
	out = append(out, frame[12:]...)
	return out
}

func TestNDPDADProbeAndConflictDetectionRFC4862(t *testing.T) {
	localMAC := net.HardwareAddr{0x02, 0x00, 0x5e, 0x00, 0x00, 0x01}
	otherMAC := net.HardwareAddr{0x02, 0x00, 0x5e, 0x00, 0x00, 0x77}
	claimed := netip.MustParseAddr("2001:db8::200").As16()
	other := netip.MustParseAddr("2001:db8::99").As16()

	ownProbe := buildNDPDADProbe(localMAC, claimed)
	if len(ownProbe) != 78 {
		t.Fatalf("NDP DAD probe length = %d, want 78", len(ownProbe))
	}
	if _, _, conflict := parseNDPConflict(ownProbe, localMAC, claimed); conflict {
		t.Fatal("own NDP DAD probe triggered self-conflict")
	}

	dadProbe := buildNDPDADProbe(otherMAC, claimed)
	mac, trigger, conflict := parseNDPConflict(dadProbe, localMAC, claimed)
	if !conflict || trigger != "ndp_dad_probe" || mac.String() != otherMAC.String() {
		t.Fatalf("NDP DAD conflict = (%v, %q, %v)", mac, trigger, conflict)
	}

	// NA from another host claiming targetIP MUST trigger yield, extracting TLLAO MAC.
	tllaoMAC := net.HardwareAddr{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee}
	naFrame := buildNDPAdvertFrame(otherMAC, claimed, claimed, tllaoMAC)
	mac, trigger, conflict = parseNDPConflict(naFrame, localMAC, claimed)
	if !conflict || trigger != "ndp_na" || mac.String() != tllaoMAC.String() {
		t.Fatalf("NDP NA conflict = (%v, %q, %v)", mac, trigger, conflict)
	}

	// NS sender claim (src == target == claimed) MUST trigger yield.
	senderNS := buildNDPNormalNSFrame(otherMAC, claimed, claimed)
	mac, trigger, conflict = parseNDPConflict(senderNS, localMAC, claimed)
	if !conflict || trigger != "ndp_ns_sender" || mac.String() != otherMAC.String() {
		t.Fatalf("NDP NS sender conflict = (%v, %q, %v)", mac, trigger, conflict)
	}

	// Normal neighbor resolution asking who-has claimedIP from another IP MUST NOT conflict.
	normalNS := buildNDPNormalNSFrame(otherMAC, other, claimed)
	if _, _, conflict := parseNDPConflict(normalNS, localMAC, claimed); conflict {
		t.Fatal("normal NS resolution triggered false conflict")
	}

	// RFC 4861 anti-spoof: hop limit != 255 or bad checksum MUST be ignored.
	badHop := append([]byte(nil), dadProbe...)
	badHop[14+7] = 64
	if _, _, conflict := parseNDPConflict(badHop, localMAC, claimed); conflict {
		t.Fatal("invalid hopLimit NDP frame triggered conflict")
	}
	badCsum := append([]byte(nil), dadProbe...)
	badCsum[len(badCsum)-1] ^= 0xff
	if _, _, conflict := parseNDPConflict(badCsum, localMAC, claimed); conflict {
		t.Fatal("bad checksum NDP frame triggered conflict")
	}

	// Unrelated target IP MUST NOT conflict.
	otherProbe := buildNDPDADProbe(otherMAC, other)
	if _, _, conflict := parseNDPConflict(otherProbe, localMAC, claimed); conflict {
		t.Fatal("unrelated IPv6 target triggered conflict")
	}
}

func TestVLAN8021QAndPacketAuxdataParsing(t *testing.T) {
	localMAC := net.HardwareAddr{0x02, 0x00, 0x5e, 0x00, 0x00, 0x01}
	otherMAC := net.HardwareAddr{0x02, 0x00, 0x5e, 0x00, 0x00, 0x88}
	claimed4 := [4]byte{192, 0, 2, 200}
	claimed6 := netip.MustParseAddr("2001:db8::200").As16()

	// Inline 802.1Q ARP probe (VLAN 100).
	arpFrame := buildARPProbe(otherMAC, claimed4)
	vlanARP := wrapVLANTag(arpFrame, etherTypeVLAN, 100)
	mac, trigger, vlanID, conflict := parseARPConflictWithAuxVLAN(vlanARP, localMAC, claimed4, 0)
	if !conflict || vlanID != 100 || trigger != "arp_probe_vlan100" || mac.String() != otherMAC.String() {
		t.Fatalf("inline 802.1Q ARP = (%v, %q, %d, %v)", mac, trigger, vlanID, conflict)
	}

	// Inline QinQ (802.1ad + 802.1Q) ARP probe.
	qinqARP := wrapVLANTag(wrapVLANTag(arpFrame, etherTypeVLAN, 200), etherTypeQinQ, 300)
	_, trigger, vlanID, conflict = parseARPConflictWithAuxVLAN(qinqARP, localMAC, claimed4, 0)
	if !conflict || vlanID != 300 || trigger != "arp_probe_vlan300" {
		t.Fatalf("QinQ ARP = (%q, %d, %v)", trigger, vlanID, conflict)
	}

	// Kernel/NIC-stripped VLAN passed via PACKET_AUXDATA (untagged bytes + auxVLAN=150).
	_, trigger, vlanID, conflict = parseARPConflictWithAuxVLAN(arpFrame, localMAC, claimed4, 150)
	if !conflict || vlanID != 150 || trigger != "arp_probe_vlan150" {
		t.Fatalf("auxdata ARP = (%q, %d, %v)", trigger, vlanID, conflict)
	}

	// Inline 802.1Q IPv6 NDP DAD probe (VLAN 200).
	ndpFrame := wrapVLANTag(buildNDPDADProbe(otherMAC, claimed6), etherTypeVLAN, 200)
	_, trigger, vlanID, conflict = parseNDPConflictWithAuxVLAN(ndpFrame, localMAC, claimed6, 0)
	if !conflict || vlanID != 200 || trigger != "ndp_dad_probe_vlan200" {
		t.Fatalf("inline 802.1Q NDP = (%q, %d, %v)", trigger, vlanID, conflict)
	}

	// tpacket_auxdata binary decoder (LE and BE).
	for _, bo := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		raw := make([]byte, tpacketAuxdataLen)
		bo.PutUint32(raw[0:4], tpStatusVLANValid)
		bo.PutUint16(raw[16:18], 0x2000|409) // PCP=1, VID=409
		vid, ok := parseTPacketAuxdataVLAN(raw, bo)
		if !ok || vid != 409 {
			t.Fatalf("parseTPacketAuxdataVLAN(%v) = (%d, %v), want (409, true)", bo, vid, ok)
		}
		bo.PutUint32(raw[0:4], 0)
		if _, ok := parseTPacketAuxdataVLAN(raw, bo); ok {
			t.Fatalf("expected hasVLAN=false without TP_STATUS_VLAN_VALID")
		}
	}
	if _, ok := parseTPacketAuxdataVLAN(make([]byte, 8), binary.LittleEndian); ok {
		t.Fatal("expected hasVLAN=false for short auxdata")
	}
}

func TestSysctlPreflightWarnings(t *testing.T) {
	warns := evaluateSysctlPreflightWarnings("eth0", "0", "0", "1")
	if len(warns) != 3 {
		t.Fatalf("expected 3 warnings, got %d: %v", len(warns), warns)
	}
	for _, want := range []string{"arp_ignore=0", "arp_announce=0", "rp_filter=1"} {
		found := false
		for _, w := range warns {
			if strings.Contains(w, want) {
				found = true
			}
		}
		if !found {
			t.Fatalf("missing warning containing %q in %v", want, warns)
		}
	}
	if clean := evaluateSysctlPreflightWarnings("eth0", "1", "2", "2"); len(clean) != 0 {
		t.Fatalf("expected 0 warnings for safe sysctls, got %v", clean)
	}
}

type warningFakeBackend struct {
	fakeBackend
}

func (*warningFakeBackend) PreflightWarnings(iface string, isIPv6 bool) []string {
	if isIPv6 {
		return nil
	}
	return evaluateSysctlPreflightWarnings(iface, "0", "0", "1")
}

func TestManagerAllowsIPv6L2ClaimAndSurfacesPreflightWarnings(t *testing.T) {
	fb := &warningFakeBackend{}
	mgr, err := NewWithBackend(t.TempDir(), "node-v6", fb, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	mgr.hostAddrs = func() []netip.Addr { return nil }
	exp := time.Now().Add(time.Hour).Unix()

	receipt := mgr.Apply(context.Background(), protocol.DarkIPApply{
		NodeID:   "node-v6",
		Revision: 1,
		Leases: []protocol.DarkIPTarget{
			{LeaseID: "l-v6-ok", DomainID: "d1", IP: "2001:db8::250", PrefixLen: 128, Mode: protocol.DarkIPModeL2Claim, Interface: "eth0", ExpiresAt: &exp},
			{LeaseID: "l-v6-bad", DomainID: "d1", IP: "2001:db8::", PrefixLen: 64, Mode: protocol.DarkIPModeL2Claim, Interface: "eth0", ExpiresAt: &exp},
			{LeaseID: "l-v4-warn", DomainID: "d1", IP: "192.0.2.250", PrefixLen: 32, Mode: protocol.DarkIPModeL2Claim, Interface: "eth0", ExpiresAt: &exp},
		},
	}, "ref-v6")

	byID := map[string]protocol.DarkIPResult{}
	for _, r := range receipt.Results {
		byID[r.LeaseID] = r
	}
	if byID["l-v6-ok"].Status != protocol.DarkIPStatusActive {
		t.Fatalf("IPv6 /128 L2 claim failed: %+v", byID["l-v6-ok"])
	}
	if byID["l-v6-bad"].Status != protocol.DarkIPStatusError {
		t.Fatalf("IPv6 /64 L2 claim should be rejected: %+v", byID["l-v6-bad"])
	}
	if byID["l-v4-warn"].Status != protocol.DarkIPStatusActive {
		t.Fatalf("IPv4 /32 L2 claim with non-fatal warnings should stay active: %+v", byID["l-v4-warn"])
	}
	if len(receipt.Warnings) != 3 || len(mgr.Warnings()) != 3 {
		t.Fatalf("expected 3 non-fatal sysctl warnings, got receipt=%v manager=%v", receipt.Warnings, mgr.Warnings())
	}
	if _, ok := mgr.Lookup("2001:db8::250"); !ok {
		t.Fatal("IPv6 L2 claim missing from Lookup")
	}
}

func buildNDPDADWithExtHeader(srcMAC net.HardwareAddr, targetIP [16]byte, extHeaders ...struct {
	proto uint8
	body  []byte
}) []byte {
	dstIP := solicitedNodeMulticastAddr(targetIP)
	dstMAC := multicastMACForIPv6(dstIP)

	icmp := make([]byte, 24)
	icmp[0] = icmpv6NeighborSolicit
	copy(icmp[8:24], targetIP[:])
	binary.BigEndian.PutUint16(icmp[2:4], icmpv6Checksum([16]byte{}, dstIP, icmp))

	var extBuf []byte
	firstNext := ipProtoICMPv6
	if len(extHeaders) > 0 {
		firstNext = extHeaders[0].proto
	}
	for i, hdr := range extHeaders {
		next := ipProtoICMPv6
		if i+1 < len(extHeaders) {
			next = extHeaders[i+1].proto
		}
		chunk := append([]byte(nil), hdr.body...)
		chunk[0] = next
		extBuf = append(extBuf, chunk...)
	}

	frame := make([]byte, 14+40+len(extBuf)+len(icmp))
	copy(frame[0:6], dstMAC[:6])
	copy(frame[6:12], srcMAC[:6])
	binary.BigEndian.PutUint16(frame[12:14], etherTypeIPv6)

	ip := frame[14:54]
	ip[0] = 0x60
	binary.BigEndian.PutUint16(ip[4:6], uint16(len(extBuf)+len(icmp)))
	ip[6] = firstNext
	ip[7] = 255
	copy(ip[24:40], dstIP[:])
	copy(frame[54:], extBuf)
	copy(frame[54+len(extBuf):], icmp)
	return frame
}

func TestNDPConflictWalksIPv6ExtensionHeaders(t *testing.T) {
	localMAC := net.HardwareAddr{0x02, 0x00, 0x5e, 0x00, 0x00, 0x01}
	otherMAC := net.HardwareAddr{0x02, 0x00, 0x5e, 0x00, 0x00, 0x99}
	claimed := netip.MustParseAddr("2001:db8::210").As16()

	type extHdr = struct {
		proto uint8
		body  []byte
	}
	hbh := extHdr{proto: 0, body: []byte{0, 0, 1, 4, 0, 0, 0, 0}}       // 8-byte Hop-by-Hop
	dstOpts := extHdr{proto: 60, body: []byte{0, 0, 1, 4, 0, 0, 0, 0}}  // 8-byte Dest Options
	routing := extHdr{proto: 43, body: []byte{0, 0, 0, 0, 0, 0, 0, 0}}  // 8-byte Routing
	atomicFrag := extHdr{proto: 44, body: []byte{0, 0, 0, 0, 0, 0, 0, 1}} // offset=0, M=0
	nonInitFrag := extHdr{proto: 44, body: []byte{0, 0, 0, 0x09, 0, 0, 0, 1}} // offset=1, M=1
	ah := extHdr{proto: 51, body: []byte{0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}} // (1+2)*4 = 12 bytes

	for _, tc := range []struct {
		name string
		exts []extHdr
		want bool
	}{
		{"hop_by_hop", []extHdr{hbh}, true},
		{"chained_hbh_dst_routing", []extHdr{hbh, dstOpts, routing}, true},
		{"atomic_fragment", []extHdr{atomicFrag}, true},
		{"auth_header", []extHdr{ah}, true},
		{"non_initial_fragment_rejected", []extHdr{nonInitFrag}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			frame := buildNDPDADWithExtHeader(otherMAC, claimed, tc.exts...)
			mac, trigger, conflict := parseNDPConflict(frame, localMAC, claimed)
			if conflict != tc.want {
				t.Fatalf("parseNDPConflict() conflict=%v, want %v (mac=%v trigger=%q)", conflict, tc.want, mac, trigger)
			}
			if tc.want && (trigger != "ndp_dad_probe" || mac.String() != otherMAC.String()) {
				t.Fatalf("unexpected conflict details: mac=%v trigger=%q", mac, trigger)
			}
		})
	}
}
