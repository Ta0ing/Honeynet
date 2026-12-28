package sense

import (
	"encoding/binary"
	"reflect"
	"testing"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

func TestDetectorAggregatesDistinctPorts(t *testing.T) {
	detector, err := NewDetector(protocol.SenseConfig{TCPEnabled: true, DistinctPorts: 3, WindowSeconds: 10, CooldownSeconds: 60, ExcludedPorts: []int{22}, IgnoredCIDRs: []string{"10.0.0.0/8"}})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1000, 0)
	if result := detector.Observe(now, Probe{Protocol: "tcp", SourceIP: "10.1.2.3", DestPort: 80}); result != nil {
		t.Fatal("ignored network produced a detection")
	}
	for index, port := range []int{22, 80, 443, 8080} {
		result := detector.Observe(now.Add(time.Duration(index)*time.Second), Probe{Protocol: "tcp", SourceIP: "192.0.2.10", SourcePort: 50000 + index, DestIP: "192.0.2.20", DestPort: port})
		if index < 3 && result != nil {
			t.Fatalf("detected too early at index %d", index)
		}
		if index == 3 {
			if result == nil || result.DistinctPorts != 3 || result.Attempts != 3 {
				t.Fatalf("unexpected detection: %#v", result)
			}
		}
	}
	for _, port := range []int{9000, 9001, 9002} {
		if detector.Observe(now.Add(10*time.Second), Probe{Protocol: "tcp", SourceIP: "192.0.2.10", DestIP: "192.0.2.20", DestPort: port}) != nil {
			t.Fatal("cooldown did not suppress a repeated scan on the same target")
		}
	}
}

func TestDetectorWindowExpires(t *testing.T) {
	detector, err := NewDetector(protocol.SenseConfig{UDPEnabled: true, DistinctPorts: 3, WindowSeconds: 2, CooldownSeconds: 10})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(2000, 0)
	for _, port := range []int{53, 67} {
		if detector.Observe(now, Probe{Protocol: "udp", SourceIP: "198.51.100.1", DestPort: port}) != nil {
			t.Fatal("detected too early")
		}
	}
	if detector.Observe(now.Add(3*time.Second), Probe{Protocol: "udp", SourceIP: "198.51.100.1", DestPort: 161}) != nil {
		t.Fatal("expired session was not reset")
	}
}

func TestNormalizeConfigDoesNotMutateInput(t *testing.T) {
	input := DefaultConfig()
	input.ExcludedPorts = []int{443, 22, 443}
	input.IgnoredCIDRs = []string{" 10.0.0.0/8 ", "192.168.0.0/16"}
	portsBefore := append([]int(nil), input.ExcludedPorts...)
	cidrsBefore := append([]string(nil), input.IgnoredCIDRs...)

	normalized, err := NormalizeConfig(input)
	if err != nil {
		t.Fatalf("NormalizeConfig() error = %v", err)
	}
	if !reflect.DeepEqual(input.ExcludedPorts, portsBefore) || !reflect.DeepEqual(input.IgnoredCIDRs, cidrsBefore) {
		t.Fatalf("NormalizeConfig mutated its input: %#v", input)
	}
	if !reflect.DeepEqual(normalized.ExcludedPorts, []int{22, 443}) {
		t.Fatalf("ExcludedPorts = %#v", normalized.ExcludedPorts)
	}
	if !reflect.DeepEqual(normalized.IgnoredCIDRs, []string{"10.0.0.0/8", "192.168.0.0/16"}) {
		t.Fatalf("IgnoredCIDRs = %#v", normalized.IgnoredCIDRs)
	}
}

func TestNormalizeConfigCanonicalizesIPv6CIDRs(t *testing.T) {
	input := DefaultConfig()
	input.IgnoredCIDRs = []string{"fd12:3456:789a::1/48", "fd12:3456:789a::/48", "2001:0db8::/32"}
	normalized, err := NormalizeConfig(input)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(normalized.IgnoredCIDRs, []string{"2001:db8::/32", "fd12:3456:789a::/48"}) {
		t.Fatalf("canonical IPv6 CIDRs = %#v", normalized.IgnoredCIDRs)
	}
}

func TestDetectorAggregatesIPv6AndHonorsIgnoredULA(t *testing.T) {
	detector, err := NewDetector(protocol.SenseConfig{
		TCPEnabled: true, DistinctPorts: 3, WindowSeconds: 10, CooldownSeconds: 60,
		IgnoredCIDRs: []string{"fd00::/8"},
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(3000, 0)
	if result := detector.Observe(now, Probe{Protocol: "tcp", SourceIP: "fd12:3456::20", DestIP: "2001:db8::20", DestPort: 80}); result != nil {
		t.Fatal("ignored IPv6 ULA produced a detection")
	}
	var detected *Detection
	for index, port := range []int{80, 443, 8443} {
		detected = detector.Observe(now.Add(time.Duration(index)*time.Second), Probe{
			Protocol: "tcp", SourceIP: "2001:0db8:0:0::10", SourcePort: 50000 + index,
			DestIP: "2001:0db8:0:0::20", DestPort: port,
		})
	}
	if detected == nil || detected.SourceIP != "2001:db8::10" || detected.DestIP != "2001:db8::20" {
		t.Fatalf("IPv6 detection = %#v", detected)
	}
}

func TestDecodeIPv4TCPSYNAndUDP(t *testing.T) {
	tcp := ethernetIPv4Packet(6, 40000, 443, 0x02)
	probe, ok := DecodePacket(tcp)
	if !ok || probe.Protocol != "tcp" || probe.SourceIP != "192.0.2.1" || probe.DestPort != 443 {
		t.Fatalf("unexpected TCP probe: %#v %v", probe, ok)
	}
	ack := ethernetIPv4Packet(6, 40000, 443, 0x12)
	if _, ok := DecodePacket(ack); ok {
		t.Fatal("SYN-ACK was treated as a scan probe")
	}
	udp := ethernetIPv4Packet(17, 50000, 53, 0)
	probe, ok = DecodePacket(udp)
	if !ok || probe.Protocol != "udp" || probe.DestPort != 53 {
		t.Fatalf("unexpected UDP probe: %#v %v", probe, ok)
	}
}

func TestDecodeIPv6TransportAndExtensionHeaders(t *testing.T) {
	for _, test := range []struct {
		name      string
		protocol  byte
		extension bool
		flags     byte
		wantProto string
		wantDest  int
	}{
		{name: "tcp", protocol: 6, flags: 0x02, wantProto: "tcp", wantDest: 443},
		{name: "udp hop by hop", protocol: 17, extension: true, wantProto: "udp", wantDest: 53},
	} {
		t.Run(test.name, func(t *testing.T) {
			packet := ethernetIPv6Packet(test.protocol, 50000, test.wantDest, test.flags, test.extension)
			probe, ok := DecodePacket(packet)
			if !ok || probe.Protocol != test.wantProto || probe.SourceIP != "2001:db8::1" || probe.DestIP != "2001:db8::2" || probe.DestPort != test.wantDest {
				t.Fatalf("IPv6 probe = %#v, %v", probe, ok)
			}
		})
	}

	nonFirstFragment := ethernetIPv6Packet(6, 50000, 443, 0x02, false)
	ip := nonFirstFragment[14:]
	transport := append([]byte(nil), ip[40:]...)
	ip[6] = 44
	fragment := make([]byte, 8)
	fragment[0] = 6
	binary.BigEndian.PutUint16(fragment[2:4], 8) // fragment offset 1
	nonFirstFragment = append(nonFirstFragment[:14+40], append(fragment, transport...)...)
	if _, ok := DecodePacket(nonFirstFragment); ok {
		t.Fatal("non-first IPv6 fragment was treated as a scan probe")
	}
}

func ethernetIPv4Packet(protocol byte, sourcePort, destPort int, flags byte) []byte {
	transportLength := 20
	if protocol == 17 {
		transportLength = 8
	}
	packet := make([]byte, 14+20+transportLength)
	binary.BigEndian.PutUint16(packet[12:14], etherIPv4)
	ip := packet[14:]
	ip[0] = 0x45
	ip[9] = protocol
	copy(ip[12:16], []byte{192, 0, 2, 1})
	copy(ip[16:20], []byte{192, 0, 2, 2})
	transport := ip[20:]
	binary.BigEndian.PutUint16(transport[0:2], uint16(sourcePort))
	binary.BigEndian.PutUint16(transport[2:4], uint16(destPort))
	if protocol == 6 {
		transport[12] = 0x50
		transport[13] = flags
	}
	return packet
}

func ethernetIPv6Packet(protocol byte, sourcePort, destPort int, flags byte, extension bool) []byte {
	transportLength := 20
	if protocol == 17 {
		transportLength = 8
	}
	extensionLength := 0
	if extension {
		extensionLength = 8
	}
	packet := make([]byte, 14+40+extensionLength+transportLength)
	binary.BigEndian.PutUint16(packet[12:14], etherIPv6)
	ip := packet[14:]
	ip[0] = 0x60
	ip[6] = protocol
	if extension {
		ip[6] = 0
	}
	copy(ip[8:24], []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})
	copy(ip[24:40], []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2})
	offset := 40
	if extension {
		ip[offset] = protocol
		offset += 8
	}
	transport := ip[offset:]
	binary.BigEndian.PutUint16(transport[0:2], uint16(sourcePort))
	binary.BigEndian.PutUint16(transport[2:4], uint16(destPort))
	if protocol == 6 {
		transport[12] = 0x50
		transport[13] = flags
	}
	return packet
}

func wrapVLANTags(frame []byte, tpidTags ...uint16) []byte {
	if len(tpidTags) == 0 {
		return frame
	}
	out := make([]byte, 0, len(frame)+4*len(tpidTags))
	out = append(out, frame[:12]...)
	for i, tpid := range tpidTags {
		var tag [4]byte
		binary.BigEndian.PutUint16(tag[0:2], tpid)
		binary.BigEndian.PutUint16(tag[2:4], uint16(100+i))
		out = append(out, tag[:]...)
	}
	out = append(out, frame[12:]...)
	return out
}

func buildTCPSYNFingerprintFrame(ttl byte, window uint16, options []byte) []byte {
	pad := (4 - (len(options) % 4)) % 4
	tcpLen := 20 + len(options) + pad
	frame := make([]byte, 14+20+tcpLen)
	binary.BigEndian.PutUint16(frame[12:14], etherIPv4)
	ip := frame[14:]
	ip[0] = 0x45
	ip[8] = ttl
	ip[9] = 6
	copy(ip[12:16], []byte{198, 51, 100, 77})
	copy(ip[16:20], []byte{192, 0, 2, 200})
	tcp := ip[20:]
	binary.BigEndian.PutUint16(tcp[0:2], 51234)
	binary.BigEndian.PutUint16(tcp[2:4], 445)
	tcp[12] = byte((tcpLen / 4) << 4)
	tcp[13] = 0x02 // SYN only
	binary.BigEndian.PutUint16(tcp[14:16], window)
	copy(tcp[20:], options)
	return frame
}

func TestSenseClassicBPFFilterAcceptsOnlyIngressSYNsAndUDPWithVLANs(t *testing.T) {
	prog := SenseBPFFilter()
	if len(prog) == 0 || len(prog) > 128 {
		t.Fatalf("unexpected cBPF instruction count: %d", len(prog))
	}

	// Verify verifier invariant: all jumps strictly forward and within bounds.
	for pc, inst := range prog {
		class := inst.Code & 0x07
		if class == bpfJMP {
			op := inst.Code & 0xf0
			if op == bpfJA {
				target := pc + 1 + int(inst.K)
				if target <= pc || target >= len(prog) {
					t.Fatalf("invalid JA jump at pc=%d -> %d", pc, target)
				}
			} else {
				tTrue := pc + 1 + int(inst.Jt)
				tFalse := pc + 1 + int(inst.Jf)
				if tTrue <= pc || tTrue >= len(prog) || tFalse <= pc || tFalse >= len(prog) {
					t.Fatalf("invalid conditional jump at pc=%d -> jt=%d jf=%d", pc, tTrue, tFalse)
				}
			}
		}
	}

	v4SYN := ethernetIPv4Packet(6, 40000, 443, 0x02)
	v4SYNACK := ethernetIPv4Packet(6, 443, 40000, 0x12)
	v4ACK := ethernetIPv4Packet(6, 40000, 443, 0x10)
	v4PSHACK := ethernetIPv4Packet(6, 40000, 443, 0x18)
	v4UDP := ethernetIPv4Packet(17, 50000, 53, 0)
	v4ICMP := ethernetIPv4Packet(1, 0, 0, 0)

	// IPv4 with 4-byte IP option (IHL=6 -> 24-byte IPv4 header) TCP SYN
	v4OptionsSYN := make([]byte, 14+24+20)
	binary.BigEndian.PutUint16(v4OptionsSYN[12:14], etherIPv4)
	v4OptionsSYN[14] = 0x46 // Version 4, IHL 6 (24 bytes)
	v4OptionsSYN[14+9] = 6
	v4OptionsSYN[14+24+12] = 0x50
	v4OptionsSYN[14+24+13] = 0x02

	// IPv4 non-first fragment must be dropped in-kernel
	v4NonFirstFrag := append([]byte(nil), v4SYN...)
	binary.BigEndian.PutUint16(v4NonFirstFrag[14+6:14+8], 0x0001)

	v6SYN := ethernetIPv6Packet(6, 50000, 443, 0x02, false)
	v6SYNACK := ethernetIPv6Packet(6, 443, 50000, 0x12, false)
	v6ACK := ethernetIPv6Packet(6, 50000, 443, 0x10, false)
	v6UDP := ethernetIPv6Packet(17, 50000, 161, 0, false)
	v6ExtUDP := ethernetIPv6Packet(17, 50000, 53, 0, true)
	v6ExtSYN := ethernetIPv6Packet(6, 50000, 443, 0x02, true)
	v6ExtACK := ethernetIPv6Packet(6, 50000, 443, 0x10, true)
	v6ExtICMP := ethernetIPv6Packet(58, 0, 0, 0, true)

	// IPv6 oversized Hop-by-Hop hdrlen (>= 16) must be dropped in-kernel.
	v6ExtOversized := append([]byte(nil), v6ExtUDP...)
	v6ExtOversized[14+41] = 20

	// IPv6 first vs non-first Fragment headers wrapping TCP SYN.
	buildV6Frag := func(fragOffset uint16, proto, flags byte) []byte {
		base := ethernetIPv6Packet(proto, 50000, 443, flags, false)
		frag := make([]byte, 8)
		frag[0] = proto
		binary.BigEndian.PutUint16(frag[2:4], fragOffset<<3)
		out := make([]byte, 0, len(base)+8)
		out = append(out, base[:14+40]...)
		out[14+6] = 44
		out = append(out, frag...)
		out = append(out, base[14+40:]...)
		return out
	}
	v6FragFirstSYN := buildV6Frag(0, 6, 0x02)
	v6FragNonFirstSYN := buildV6Frag(1, 6, 0x02)

	// IPv6 AH (next header 51, hdrlen=1 -> 12 bytes) wrapping TCP SYN vs ACK.
	buildV6AH := func(proto, flags byte) []byte {
		base := ethernetIPv6Packet(proto, 50000, 443, flags, false)
		ah := make([]byte, 12)
		ah[0] = proto
		ah[1] = 1
		out := make([]byte, 0, len(base)+12)
		out = append(out, base[:14+40]...)
		out[14+6] = 51
		out = append(out, ah...)
		out = append(out, base[14+40:]...)
		return out
	}
	v6AHSYN := buildV6AH(6, 0x02)
	v6AHACK := buildV6AH(6, 0x10)

	cases := []struct {
		name    string
		frame   []byte
		pktType uint32
		accept  bool
	}{
		{"untagged ipv4 tcp syn", v4SYN, 0, true},
		{"outgoing ipv4 tcp syn dropped", v4SYN, bpfPacketOutgoing, false},
		{"untagged ipv4 tcp syn-ack dropped", v4SYNACK, 0, false},
		{"untagged ipv4 tcp ack dropped", v4ACK, 0, false},
		{"untagged ipv4 tcp psh-ack bulk business dropped", v4PSHACK, 0, false},
		{"untagged ipv4 ihl=6 options tcp syn", v4OptionsSYN, 0, true},
		{"untagged ipv4 non-first fragment dropped", v4NonFirstFrag, 0, false},
		{"untagged ipv4 udp", v4UDP, 0, true},
		{"untagged ipv4 icmp dropped", v4ICMP, 0, false},
		{"802.1Q vlan ipv4 tcp syn", wrapVLANTags(v4SYN, etherVLAN), 0, true},
		{"802.1Q vlan ipv4 tcp ack dropped", wrapVLANTags(v4ACK, etherVLAN), 0, false},
		{"802.1Q vlan ipv4 udp", wrapVLANTags(v4UDP, etherVLAN), 0, true},
		{"QinQ 802.1ad+802.1Q ipv4 tcp syn", wrapVLANTags(v4SYN, etherQinQ, etherVLAN), 0, true},
		{"QinQ 802.1ad+802.1Q ipv4 tcp psh-ack dropped", wrapVLANTags(v4PSHACK, etherQinQ, etherVLAN), 0, false},
		{"untagged ipv6 tcp syn", v6SYN, 0, true},
		{"untagged ipv6 tcp syn-ack dropped", v6SYNACK, 0, false},
		{"untagged ipv6 tcp ack dropped", v6ACK, 0, false},
		{"802.1Q vlan ipv6 udp", wrapVLANTags(v6UDP, etherVLAN), 0, true},
		{"QinQ ipv6 tcp syn", wrapVLANTags(v6SYN, etherQinQ, etherVLAN), 0, true},
		{"QinQ ipv6 tcp ack dropped", wrapVLANTags(v6ACK, etherQinQ, etherVLAN), 0, false},
		{"ipv6 hop-by-hop ext udp", v6ExtUDP, 0, true},
		{"ipv6 hop-by-hop ext tcp syn", v6ExtSYN, 0, true},
		{"ipv6 hop-by-hop ext tcp ack dropped", v6ExtACK, 0, false},
		{"ipv6 hop-by-hop ext icmpv6 dropped", v6ExtICMP, 0, false},
		{"ipv6 hop-by-hop oversized dropped", v6ExtOversized, 0, false},
		{"ipv6 first fragment tcp syn", v6FragFirstSYN, 0, true},
		{"ipv6 non-first fragment tcp syn dropped", v6FragNonFirstSYN, 0, false},
		{"ipv6 ah tcp syn", v6AHSYN, 0, true},
		{"ipv6 ah tcp ack dropped", v6AHACK, 0, false},
	}

	for _, tc := range cases {
		verdict := EvaluateBPF(prog, tc.frame, tc.pktType)
		gotAccept := verdict > 0
		if gotAccept != tc.accept {
			t.Fatalf("%s: EvaluateBPF verdict=%d (accept=%v), want accept=%v", tc.name, verdict, gotAccept, tc.accept)
		}
	}
}

func TestSensePassiveTCPSYNStackFingerprintingAndTelemetry(t *testing.T) {
	// TCP options:
	// Linux: MSS=1460 (02 04 05 b4), SACKPerm (04 02), TS (08 0a ...), NOP (01), WScale=7 (03 03 07)
	linuxOpts := []byte{
		0x02, 0x04, 0x05, 0xb4,
		0x04, 0x02,
		0x08, 0x0a, 0x01, 0x02, 0x03, 0x04, 0x00, 0x00, 0x00, 0x00,
		0x01,
		0x03, 0x03, 0x07,
	}
	// Windows: MSS=1460 (02 04 05 b4), NOP (01), WScale=8 (03 03 08), NOP (01), NOP (01), SACKPerm (04 02)
	winOpts := []byte{
		0x02, 0x04, 0x05, 0xb4,
		0x01,
		0x03, 0x03, 0x08,
		0x01, 0x01,
		0x04, 0x02,
	}
	// macOS / BSD: MSS=1460, NOP, WScale=6, NOP, NOP, TS, SACKPerm, EOL
	macOpts := []byte{
		0x02, 0x04, 0x05, 0xb4,
		0x01,
		0x03, 0x03, 0x06,
		0x01, 0x01,
		0x08, 0x0a, 0x0a, 0x0b, 0x0c, 0x0d, 0x00, 0x00, 0x00, 0x00,
		0x04, 0x02,
		0x00,
	}
	// Masscan / Nmap -sS stateless scanner: MSS=1460 only, TTL=255, Window=1024
	scannerOpts := []byte{0x02, 0x04, 0x05, 0xb4}

	cases := []struct {
		name     string
		ttl      byte
		window   uint16
		opts     []byte
		wantMSS  int
		wantHint string
	}{
		{"linux", 61, 64240, linuxOpts, 1460, StackHintLinux},
		{"windows", 125, 64240, winOpts, 1460, StackHintWindows},
		{"bsd_macos", 64, 65535, macOpts, 1460, StackHintBSDMacOS},
		{"stateless_scanner_masscan", 255, 1024, scannerOpts, 1460, StackHintStatelessScanner},
		{"stateless_scanner_zmap_no_opts", 250, 65535, nil, 0, StackHintStatelessScanner},
	}

	for _, tc := range cases {
		frame := buildTCPSYNFingerprintFrame(tc.ttl, tc.window, tc.opts)
		probe, ok := DecodePacket(frame)
		if !ok {
			t.Fatalf("%s: DecodePacket returned false", tc.name)
		}
		if probe.IPTTL != int(tc.ttl) || probe.TCPWindow != int(tc.window) || probe.MSS != tc.wantMSS || probe.StackHint != tc.wantHint {
			t.Fatalf("%s: got ttl=%d win=%d mss=%d hint=%q, want ttl=%d win=%d mss=%d hint=%q",
				tc.name, probe.IPTTL, probe.TCPWindow, probe.MSS, probe.StackHint,
				tc.ttl, tc.window, tc.wantMSS, tc.wantHint)
		}
	}

	// Verify Detector + BuildDetectionPayload preserve stack traits into sense event telemetry!
	detector, err := NewDetector(protocol.SenseConfig{TCPEnabled: true, DistinctPorts: 3, WindowSeconds: 10, CooldownSeconds: 60})
	if err != nil {
		t.Fatal(err)
	}
	baseFrame := buildTCPSYNFingerprintFrame(126, 64240, winOpts)
	baseProbe, _ := DecodePacket(baseFrame)
	now := time.Unix(5000, 0)
	var det *Detection
	for idx, port := range []int{135, 139, 445} {
		p := baseProbe
		p.DestPort = port
		det = detector.Observe(now.Add(time.Duration(idx)*time.Second), p)
	}
	if det == nil {
		t.Fatal("expected passive scan detection")
	}
	payload := BuildDetectionPayload(*det)
	if payload["ip_ttl"] != 126 || payload["tcp_window"] != 64240 || payload["mss"] != 1460 || payload["stack_hint"] != StackHintWindows {
		t.Fatalf("sense telemetry payload missing stack fingerprint fields: %#v", payload)
	}
	if gotHint := protocol.LookupStackHint(det.SourceIP); gotHint != StackHintWindows {
		t.Fatalf("protocol.LookupStackHint(%q) = %q, want %q", det.SourceIP, gotHint, StackHintWindows)
	}
}

func TestSensePlatformControlEndpointsExcludeServerRelayBGPAndEdgeTunnel(t *testing.T) {
	baseCfg := protocol.SenseConfig{
		Enabled: true, TCPEnabled: true, UDPEnabled: true,
		DistinctPorts: 3, WindowSeconds: 10, CooldownSeconds: 60,
	}
	endpoints := PlatformControlEndpoints{
		ServerURLs:        []string{"https://192.0.2.10:8443", "http://192.0.2.10:8080"},
		RelayEndpoints:    []string{"192.0.2.11:9443"},
		BGPPeerIPs:        []string{"192.0.2.254", "2001:db8::254"},
		EdgeTunnelAddrs:   []string{"[2001:db8::50]:7443"},
		TrustedProxyCIDRs: []string{"198.51.100.0/24"},
		ExtraPorts:        []int{7443},
	}

	merged, err := MergeControlEndpoints(baseCfg, endpoints)
	if err != nil {
		t.Fatalf("MergeControlEndpoints() error = %v", err)
	}
	for _, wantPort := range []int{179, 7443, 8080, 8443, 9443} {
		found := false
		for _, p := range merged.ExcludedPorts {
			if p == wantPort {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("merged ExcludedPorts %v missing %d", merged.ExcludedPorts, wantPort)
		}
	}
	for _, wantCIDR := range []string{"192.0.2.10/32", "192.0.2.11/32", "192.0.2.254/32", "198.51.100.0/24", "2001:db8::50/128", "2001:db8::254/128"} {
		found := false
		for _, c := range merged.IgnoredCIDRs {
			if c == wantCIDR {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("merged IgnoredCIDRs %v missing %s", merged.IgnoredCIDRs, wantCIDR)
		}
	}

	detector, err := NewDetectorWithControlEndpoints(baseCfg, endpoints)
	if err != nil {
		t.Fatalf("NewDetectorWithControlEndpoints() error = %v", err)
	}
	now := time.Unix(6000, 0)

	// Control traffic from Server, Relay, BGP peer, edge_lite tunnel, and trusted proxy must NEVER trigger port.scan.
	for _, ctrlIP := range []string{"192.0.2.10", "192.0.2.11", "192.0.2.254", "198.51.100.42", "2001:db8::50", "2001:db8::254"} {
		for idx, port := range []int{22, 80, 443, 3306} {
			if det := detector.Observe(now.Add(time.Duration(idx)*time.Second), Probe{
				Protocol: "tcp", SourceIP: ctrlIP, SourcePort: 40000 + idx, DestIP: "192.0.2.100", DestPort: port,
			}); det != nil {
				t.Fatalf("control IP %s triggered port.scan false positive: %#v", ctrlIP, det)
			}
		}
	}

	// Attacker scanning excluded control ports (8443/179/7443) does not count towards distinct port threshold,
	// while scanning actual exposed ports (22, 80, 443) DOES trigger port.scan — even if attacker spoofs source_port=179!
	for idx, port := range []int{179, 8443, 7443, 22, 80} {
		if det := detector.Observe(now.Add(time.Duration(idx)*time.Second), Probe{
			Protocol: "tcp", SourceIP: "203.0.113.77", SourcePort: 179, DestIP: "192.0.2.100", DestPort: port,
		}); det != nil {
			t.Fatalf("triggered too early on excluded port %d: %#v", port, det)
		}
	}
	det := detector.Observe(now.Add(6*time.Second), Probe{
		Protocol: "tcp", SourceIP: "203.0.113.77", SourcePort: 179, DestIP: "192.0.2.100", DestPort: 443,
	})
	if det == nil || det.DistinctPorts != 3 {
		t.Fatalf("expected attacker scan on 22/80/443 to trigger despite spoofed source_port=179, got %#v", det)
	}
}

func TestDetectorTargetAwareCooldownLRUEvictionAndStackHintBurstGuard(t *testing.T) {
	detector, err := NewDetector(protocol.SenseConfig{
		TCPEnabled: true, DistinctPorts: 3, WindowSeconds: 10, CooldownSeconds: 60,
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(7000, 0)
	// Trigger cooldown on target 192.0.2.20.
	for i, port := range []int{22, 80, 443} {
		det := detector.Observe(now.Add(time.Duration(i)*time.Millisecond), Probe{
			Protocol: "tcp", SourceIP: "198.51.100.5", DestIP: "192.0.2.20", DestPort: port,
		})
		if i == 2 && det == nil {
			t.Fatal("expected detection on target 192.0.2.20")
		}
	}
	// Same source scanning a DIFFERENT host (192.0.2.30) MUST NOT be suppressed by target A's cooldown.
	var detB *Detection
	for i, port := range []int{22, 80, 443} {
		detB = detector.Observe(now.Add(10*time.Millisecond+time.Duration(i)*time.Millisecond), Probe{
			Protocol: "tcp", SourceIP: "198.51.100.5", DestIP: "192.0.2.30", DestPort: port,
		})
	}
	if detB == nil || detB.DestIP != "192.0.2.30" {
		t.Fatalf("target-aware cooldown suppressed unrelated destination host: %#v", detB)
	}

	// Verify O(1) LRU eviction: touching session #0 keeps it alive when session #1 is evicted.
	lruDet, err := NewDetector(protocol.SenseConfig{
		TCPEnabled: true, DistinctPorts: 5, WindowSeconds: 60, CooldownSeconds: 60,
	})
	if err != nil {
		t.Fatal(err)
	}
	base := time.Unix(8000, 0)
	ipAt := func(idx int) string {
		return netipAddr(100, idx/250, idx%250)
	}
	for i := range maxSessions {
		lruDet.Observe(base, Probe{Protocol: "tcp", SourceIP: ipAt(i), DestIP: "192.0.2.99", DestPort: 80})
	}
	// Touch session #0 so session #1 becomes the LRU tail.
	lruDet.Observe(base, Probe{Protocol: "tcp", SourceIP: ipAt(0), DestIP: "192.0.2.99", DestPort: 443})
	// Inserting one more session must evict session #1 while preserving session #0.
	lruDet.Observe(base, Probe{Protocol: "tcp", SourceIP: ipAt(maxSessions), DestIP: "192.0.2.99", DestPort: 80})
	if len(lruDet.sessions) != maxSessions {
		t.Fatalf("sessions len = %d, want %d", len(lruDet.sessions), maxSessions)
	}
	if _, ok := lruDet.sessions["tcp|"+ipAt(0)+"|192.0.2.99"]; !ok {
		t.Fatal("MRU session #0 was erroneously evicted")
	}
	if _, ok := lruDet.sessions["tcp|"+ipAt(1)+"|192.0.2.99"]; ok {
		t.Fatal("LRU session #1 was not evicted")
	}

	// Verify RecordStackHint burst guard caps spoofed SYN storms per second.
	burstDet, err := NewDetector(protocol.SenseConfig{
		TCPEnabled: true, DistinctPorts: 5, WindowSeconds: 60, CooldownSeconds: 60,
	})
	if err != nil {
		t.Fatal(err)
	}
	recorded := 0
	burstDet.recordStackHintFn = func(_, _ string) { recorded++ }
	tBurst := time.Unix(9000, 0)
	for i := range 500 {
		burstDet.Observe(tBurst, Probe{
			Protocol: "tcp", SourceIP: netipAddr(101, i/250, i%250), DestIP: "192.0.2.10",
			DestPort: 80, IPTTL: 64, StackHint: StackHintLinux,
		})
	}
	if recorded != stackHintMaxPerSecond {
		t.Fatalf("recorded stack hints in 1s burst = %d, want cap %d", recorded, stackHintMaxPerSecond)
	}
	// After 1 second passes, budget replenishes.
	burstDet.Observe(tBurst.Add(time.Second), Probe{
		Protocol: "tcp", SourceIP: "198.51.100.250", DestIP: "192.0.2.10",
		DestPort: 80, IPTTL: 64, StackHint: StackHintLinux,
	})
	if recorded != stackHintMaxPerSecond+1 {
		t.Fatalf("recorded stack hints after window rollover = %d, want %d", recorded, stackHintMaxPerSecond+1)
	}
}

func netipAddr(a, b, c int) string {
	return "198." + itoa(a) + "." + itoa(b) + "." + itoa(c)
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	var buf [12]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}
