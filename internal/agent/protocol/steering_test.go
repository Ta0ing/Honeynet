package protocol

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestProvenanceAttachAndReadRoundTrip(t *testing.T) {
	ev := NewEvent("web.request", Endpoint{IP: "198.51.100.24", Port: 52100}, Endpoint{IP: "192.0.2.10", Port: 8080}, map[string]any{"path": "/login"}, "existing")
	want := Provenance{
		IngressMode:    IngressWAFTraction,
		DomainID:       "00000000-0000-4000-8300-000000000010",
		VerifiedBy:     "hmac",
		ProxyPeerIP:    "192.0.2.2",
		WAFID:          "safeline-dmz",
		TractionRuleID: "rule-sqli-01",
		LeaseID:        "00000000-0000-4000-8400-000000000001",
		OriginalHost:   "portal.example.invalid",
		OriginalURI:    "/login?next=/admin",
	}
	AttachProvenance(&ev, want)

	if got := ReadProvenance(ev.Payload, ev.Tags); got != want {
		t.Fatalf("in-memory ReadProvenance = %+v, want %+v", got, want)
	}

	raw, err := json.Marshal(ev)
	if err != nil {
		t.Fatalf("marshal event: %v", err)
	}
	var decoded Event
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal event: %v", err)
	}
	if got := ReadProvenance(decoded.Payload, decoded.Tags); got != want {
		t.Fatalf("round-trip ReadProvenance = %+v, want %+v", got, want)
	}

	// Re-attaching dark-IP provenance must replace stale traction/domain tags cleanly.
	dark := Provenance{
		IngressMode: IngressDarkIPMigration,
		DomainID:    "00000000-0000-4000-8300-000000000020",
		LeaseID:     "00000000-0000-4000-8500-000000000002",
		DarkIPMode:  DarkIPModeL3Sinkhole,
		MigratedIP:  "192.0.2.99",
	}
	AttachProvenance(&decoded, dark)
	if got := ReadProvenance(decoded.Payload, decoded.Tags); got != dark {
		t.Fatalf("updated ReadProvenance = %+v, want %+v", got, dark)
	}
	for _, tag := range decoded.Tags {
		if tag == TagWAFTraction || tag == DomainTagPrefix+want.DomainID {
			t.Fatalf("stale provenance tag retained: %v", decoded.Tags)
		}
	}

	// Legacy events without provenance default to direct ingress.
	if got := ReadProvenance(nil, nil); got.IngressMode != IngressDirect || got.DomainID != "" {
		t.Fatalf("legacy ReadProvenance = %+v, want direct", got)
	}
	// Tag-only events still project ingress mode and domain ID.
	tagOnly := ReadProvenance(map[string]any{}, []string{TagDarkIPMigration, DomainTagPrefix + dark.DomainID})
	if tagOnly.IngressMode != IngressDarkIPMigration || tagOnly.DomainID != dark.DomainID {
		t.Fatalf("tag-only ReadProvenance = %+v", tagOnly)
	}

	// Edge-forward provenance must normalize and round-trip without collapsing to direct.
	if got := NormalizeIngressMode("edge-forward"); got != IngressEdgeForward {
		t.Fatalf("NormalizeIngressMode(edge-forward) = %q, want %q", got, IngressEdgeForward)
	}
	if got := NormalizeIngressMode("EDGE_FORWARD"); got != IngressEdgeForward {
		t.Fatalf("NormalizeIngressMode(EDGE_FORWARD) = %q, want %q", got, IngressEdgeForward)
	}
	edge := Provenance{
		IngressMode: IngressEdgeForward,
		DomainID:    "00000000-0000-4000-8300-000000000030",
		VerifiedBy:  "spiffe_mtls",
		ProxyPeerIP: "192.0.2.5",
		LeaseID:     "00000000-0000-4000-8500-000000000003",
		MigratedIP:  "192.0.2.200",
		EdgeNodeID:  "edge-01",
		EdgeRouteID: "route-https",
		OrigDstPort: 443,
	}
	AttachProvenance(&decoded, edge)
	if got := ReadProvenance(decoded.Payload, decoded.Tags); got != edge {
		t.Fatalf("in-memory edge ReadProvenance = %+v, want %+v", got, edge)
	}
	for _, tag := range decoded.Tags {
		if tag == TagDarkIPMigration || tag == TagWAFTraction || tag == DomainTagPrefix+dark.DomainID {
			t.Fatalf("stale provenance tag retained after edge_forward: %v", decoded.Tags)
		}
	}
	edgeRaw, err := json.Marshal(decoded)
	if err != nil {
		t.Fatalf("marshal edge event: %v", err)
	}
	var edgeDecoded Event
	if err := json.Unmarshal(edgeRaw, &edgeDecoded); err != nil {
		t.Fatalf("unmarshal edge event: %v", err)
	}
	if got := ReadProvenance(edgeDecoded.Payload, edgeDecoded.Tags); got != edge {
		t.Fatalf("round-trip edge ReadProvenance = %+v, want %+v", got, edge)
	}
	// Verify json.Number decoding for orig_dst_port and tag-only edge-forward fallback.
	edgeNum := ReadProvenance(map[string]any{
		ProvenanceKey: map[string]any{
			"ingress_mode":  IngressEdgeForward,
			"orig_dst_port": json.Number("8443"),
		},
	}, nil)
	if edgeNum.IngressMode != IngressEdgeForward || edgeNum.OrigDstPort != 8443 {
		t.Fatalf("json.Number edge ReadProvenance = %+v", edgeNum)
	}
	edgeTagOnly := ReadProvenance(map[string]any{}, []string{TagEdgeForward, DomainTagPrefix + edge.DomainID})
	if edgeTagOnly.IngressMode != IngressEdgeForward || edgeTagOnly.DomainID != edge.DomainID {
		t.Fatalf("tag-only edge ReadProvenance = %+v", edgeTagOnly)
	}
}

func TestTractionSignatureSignAndVerify(t *testing.T) {
	const secret = "0123456789abcdef0123456789abcdef-synthetic-test-key"
	now := time.Unix(1797048900, 0).UTC()
	headers := SignTractionHeaders(secret, "198.51.100.42", "waf-rule-9", "lease-123", "openresty-edge", "oa.example.invalid", "/api/v1/user", now)
	if headers == nil {
		t.Fatal("SignTractionHeaders returned nil")
	}
	sig := headers[TractionHeaderSig]
	ts := headers[TractionHeaderTS]
	if !VerifyTractionSignature(secret, ts, "198.51.100.42", "waf-rule-9", "lease-123", "oa.example.invalid", sig, now.Add(30*time.Second), 60*time.Second) {
		t.Fatal("valid signature rejected within skew window")
	}
	// Uppercase hex (e.g. OpenResty encode_base16) and sha256= prefix must verify cleanly.
	if !VerifyTractionSignature(secret, ts, "198.51.100.42", "waf-rule-9", "lease-123", "oa.example.invalid", strings.ToUpper(sig), now, 60*time.Second) {
		t.Fatal("uppercase hex signature rejected")
	}
	if !VerifyTractionSignature(secret, ts, "198.51.100.42", "waf-rule-9", "lease-123", "oa.example.invalid", "sha256="+sig, now, 60*time.Second) {
		t.Fatal("sha256= prefixed signature rejected")
	}

	// Tampering, clock skew, bad IP, or newline smuggling must fail closed.
	if VerifyTractionSignature("wrong-secret", ts, "198.51.100.42", "waf-rule-9", "lease-123", "oa.example.invalid", sig, now, 60*time.Second) {
		t.Fatal("accepted wrong secret")
	}
	if VerifyTractionSignature(secret, ts, "198.51.100.43", "waf-rule-9", "lease-123", "oa.example.invalid", sig, now, 60*time.Second) {
		t.Fatal("accepted tampered client IP")
	}
	if VerifyTractionSignature(secret, ts, "198.51.100.42", "waf-rule-9", "lease-123", "oa.example.invalid", sig, now.Add(61*time.Second), 60*time.Second) {
		t.Fatal("accepted expired timestamp")
	}
	if VerifyTractionSignature(secret, ts, "198.51.100.42", "waf-rule-9", "lease-123", "oa.example.invalid", sig, now.Add(-61*time.Second), 60*time.Second) {
		t.Fatal("accepted future timestamp beyond skew")
	}
	if VerifyTractionSignature(secret, "+1797048900", "198.51.100.42", "waf-rule-9", "lease-123", "oa.example.invalid", sig, now, 60*time.Second) {
		t.Fatal("accepted non-canonical timestamp")
	}
	if VerifyTractionSignature(secret, ts, "not-an-ip", "waf-rule-9", "lease-123", "oa.example.invalid", sig, now, 60*time.Second) {
		t.Fatal("accepted invalid client IP")
	}
	if SignTractionHeaders(secret, "198.51.100.42", "bad\nrule", "lease-123", "waf", "oa.example.invalid", "/", now) != nil {
		t.Fatal("SignTractionHeaders accepted newline smuggling")
	}
}

func TestDecodeTractionWireConfig(t *testing.T) {
	valid := map[string]any{
		TractionConfigKey: map[string]any{
			"enabled":           true,
			"trusted_proxies":   []string{"192.0.2.10", "198.51.100.0/24"},
			"require_signature": true,
			"hmac_secret":       "0123456789abcdef0123456789abcdef",
		},
	}
	cfg, ok := DecodeTractionWireConfig(valid)
	if !ok {
		t.Fatal("expected valid traction wire config")
	}
	if cfg.MaxSkewSeconds != DefaultTractionMaxSkewSeconds || cfg.ProxyProtocol != ProxyProtocolOff {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	if len(cfg.TrustedProxies) != 2 || cfg.TrustedProxies[0] != "192.0.2.10/32" || cfg.TrustedProxies[1] != "198.51.100.0/24" {
		t.Fatalf("unexpected normalized trusted_proxies: %v", cfg.TrustedProxies)
	}

	for name, bad := range map[string]map[string]any{
		"nil":             nil,
		"disabled":        {TractionConfigKey: map[string]any{"enabled": false, "trusted_proxies": []string{"192.0.2.1/32"}}},
		"no_proxies":      {TractionConfigKey: map[string]any{"enabled": true, "require_signature": false}},
		"bad_proxy_cidr":  {TractionConfigKey: map[string]any{"enabled": true, "trusted_proxies": []string{"bad-cidr"}}},
		"missing_secret":  {TractionConfigKey: map[string]any{"enabled": true, "trusted_proxies": []string{"192.0.2.1/32"}, "require_signature": true}},
		"bad_proxy_proto": {TractionConfigKey: map[string]any{"enabled": true, "trusted_proxies": []string{"192.0.2.1/32"}, "proxy_protocol": "v99"}},
	} {
		if _, ok := DecodeTractionWireConfig(bad); ok {
			t.Fatalf("accepted invalid case %s", name)
		}
	}
}

func TestDarkIPAndInterfaceWireRoundTrip(t *testing.T) {
	exp := int64(1797052500)
	apply := DarkIPApply{
		NodeID:         "00000000-0000-4000-8000-000000000001",
		Revision:       7,
		ProtectedCIDRs: []string{"192.0.2.1/32", "198.51.100.0/24"},
		Leases: []DarkIPTarget{{
			LeaseID:   "00000000-0000-4000-8500-000000000001",
			DomainID:  "00000000-0000-4000-8300-000000000001",
			IP:        "192.0.2.200",
			PrefixLen: 32,
			Mode:      DarkIPModeL3Sinkhole,
			Interface: "eth0",
			ExpiresAt: &exp,
		}},
	}
	raw, err := json.Marshal(apply)
	if err != nil {
		t.Fatal(err)
	}
	var got DarkIPApply
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.Revision != 7 || len(got.Leases) != 1 || got.Leases[0].IP != "192.0.2.200" || *got.Leases[0].ExpiresAt != exp {
		t.Fatalf("unexpected DarkIPApply round-trip: %+v", got)
	}

	iface := NetworkInterface{
		Name:         "eth0",
		MAC:          "02:00:5e:10:00:01",
		MTU:          1500,
		Up:           true,
		Flags:        []string{"up", "broadcast", "multicast"},
		IPv4CIDRs:    []string{"192.0.2.10/24"},
		IPv6CIDRs:    []string{"2001:db8:1::10/64"},
		DefaultRoute: true,
		Kind:         "physical",
	}
	ifaceRaw, err := json.Marshal(iface)
	if err != nil {
		t.Fatal(err)
	}
	var gotIface NetworkInterface
	if err := json.Unmarshal(ifaceRaw, &gotIface); err != nil || gotIface.Name != "eth0" || !gotIface.DefaultRoute {
		t.Fatalf("unexpected NetworkInterface round-trip: %+v, err=%v", gotIface, err)
	}
}
