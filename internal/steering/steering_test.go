package steering_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/steering"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func TestProtectedSetAndBoundedDarkIPCandidates(t *testing.T) {
	guard := steering.BuildProtectedSet(steering.ProtectedInputs{
		ServerURLs:         []string{"https://192.0.2.1:8080", "https://192.0.2.2:8443"},
		DomainProtected:    []string{"192.0.2.3", "192.0.2.12/30"},
		TrustedProxyCIDRs:  []string{"192.0.2.4/32"},
		NodeAddresses:      []string{"192.0.2.5/28"}, // interface CIDR only protects .5, not whole /28!
		CoverageAddresses:  []string{"192.0.2.6"},
		KnownActiveAddrs:   []string{"192.0.2.7"},
		ActiveDarkIPLeases: []string{"192.0.2.8"},
	})

	// Traction checks core guardrails (server, domain protected, proxy, node, RFC reserved),
	// while still allowing ordinary external attacker IPs.
	for ip, wantReason := range map[string]string{
		"127.0.0.1":  steering.ReasonReservedOrNonUnicast,
		"192.0.2.1":  steering.ReasonServerControlIP,
		"192.0.2.3":  steering.ReasonProtectedAddress,
		"192.0.2.13": steering.ReasonProtectedAddress,
		"192.0.2.4":  steering.ReasonTrustedProxy,
		"192.0.2.5":  steering.ReasonNodeInterfaceIP,
	} {
		blocked, reason := guard.CheckTraction(netip.MustParseAddr(ip))
		if !blocked || reason != wantReason {
			t.Fatalf("CheckTraction(%s) = (%v, %q), want (true, %q)", ip, blocked, reason, wantReason)
		}
	}
	if blocked, reason := guard.CheckTraction(netip.MustParseAddr("198.51.100.99")); blocked {
		t.Fatalf("external attacker blocked: %s", reason)
	}

	// Host-only traction IP parser must reject subnets and reserved addresses.
	for _, bad := range []string{"", "192.0.2.0/24", "127.0.0.1", "0.0.0.0", "255.255.255.255", "fe80::1", "::ffff:192.0.2.1"} {
		if _, err := steering.ParseCanonicalHostIP(bad); err == nil {
			t.Fatalf("ParseCanonicalHostIP(%q) unexpectedly succeeded", bad)
		}
	}
	if addr, err := steering.ParseCanonicalHostIP("198.51.100.42/32"); err != nil || addr.String() != "198.51.100.42" {
		t.Fatalf("ParseCanonicalHostIP(/32) = (%v, %v)", addr, err)
	}

	// Dark-IP preview over 192.0.2.0/28 (16 slots: .0 net, .15 bcast, .1..8 & .12..14 excluded -> .9, .10, .11 candidates).
	domainCIDRs, _, err := steering.ParseAddrOrPrefixList([]string{"192.0.2.0/24"}, 16)
	if err != nil {
		t.Fatal(err)
	}
	preview, err := steering.PreviewDarkIPCandidates("192.0.2.0/28", domainCIDRs, guard)
	if err != nil {
		t.Fatalf("PreviewDarkIPCandidates: %v", err)
	}
	wantCandidates := "192.0.2.9,192.0.2.10,192.0.2.11"
	if got := strings.Join(preview.Candidates, ","); got != wantCandidates {
		t.Fatalf("candidates = %q, want %q (excluded=%+v)", got, wantCandidates, preview.Excluded)
	}

	// Out-of-domain CIDR and >1024 host (/21) CIDR must fail closed.
	if _, err := steering.PreviewDarkIPCandidates("198.51.100.0/28", domainCIDRs, guard); err == nil {
		t.Fatal("accepted out-of-domain CIDR")
	}
	if _, err := steering.PreviewDarkIPCandidates("10.0.0.0/21", nil, guard); err == nil {
		t.Fatal("accepted >1024 host CIDR")
	}
}

func TestWAFFeedFormatsETagExpiryAndSnippets(t *testing.T) {
	now := time.Date(2026, 12, 21, 5, 0, 0, 0, time.UTC)
	guard := steering.BuildProtectedSet(steering.ProtectedInputs{
		DomainProtected: []string{"198.51.100.1"},
	})
	input := steering.FeedInput{
		ConnectorID:   "conn-1",
		ConnectorName: "edge-waf",
		DomainID:      store.DefaultNetworkDomainID,
		FeedRevision:  4,
		KillSwitch:    false,
		GeneratedAt:   now,
		Guard:         guard,
		Leases: []steering.FeedLease{
			{LeaseID: "lease-protected", AttackerIP: "198.51.100.1", TargetUpstream: "192.0.2.10:18080", ExpiresAt: now.Add(time.Hour)},
			{LeaseID: "lease-expired", AttackerIP: "198.51.100.2", TargetUpstream: "192.0.2.10:18080", ExpiresAt: now.Add(-time.Second)},
			{LeaseID: "lease-short", AttackerIP: "198.51.100.30", TargetUpstream: "192.0.2.10:18080", RuleID: "sqli", ExpiresAt: now.Add(30 * time.Second)},
			{LeaseID: "lease-long", AttackerIP: "198.51.100.10", TargetUpstream: "192.0.2.10:18080", RuleID: "rce", ExpiresAt: now.Add(10 * time.Minute)},
		},
	}

	for _, format := range []string{
		steering.FeedFormatJSON,
		steering.FeedFormatNginxGeo,
		steering.FeedFormatNginxMap,
		steering.FeedFormatOpenRestyLua,
		steering.FeedFormatEnvoy,
		steering.FeedFormatSafeLine,
	} {
		out, err := steering.RenderFeed(input, format)
		if err != nil {
			t.Fatalf("RenderFeed(%s): %v", format, err)
		}
		if out.ActiveCount != 2 || out.ETag == "" {
			t.Fatalf("RenderFeed(%s) count=%d etag=%q", format, out.ActiveCount, out.ETag)
		}
		body := string(out.Body)
		if strings.Contains(body, "198.51.100.1\"") || strings.Contains(body, "198.51.100.2") {
			t.Fatalf("RenderFeed(%s) leaked protected or expired IP: %s", format, body)
		}
		if !strings.Contains(body, "198.51.100.10") || !strings.Contains(body, "198.51.100.30") {
			t.Fatalf("RenderFeed(%s) missing active leases: %s", format, body)
		}
	}

	// Advancing clock past lease-short's TTL must automatically change ETag and drop it.
	firstOut, _ := steering.RenderFeed(input, steering.FeedFormatJSON)
	later := input
	later.GeneratedAt = now.Add(35 * time.Second)
	laterOut, _ := steering.RenderFeed(later, steering.FeedFormatJSON)
	if laterOut.ActiveCount != 1 || laterOut.ETag == firstOut.ETag {
		t.Fatalf("TTL expiration did not invalidate ETag: first=%s later=%s count=%d", firstOut.ETag, laterOut.ETag, laterOut.ActiveCount)
	}

	// KillSwitch must immediately empty the rendered feed.
	killed := input
	killed.KillSwitch = true
	killedOut, err := steering.RenderFeed(killed, steering.FeedFormatNginxMap)
	if err != nil || killedOut.ActiveCount != 0 || strings.Contains(string(killedOut.Body), "198.51.100.10") {
		t.Fatalf("KillSwitch did not clear feed: %+v, body=%s", killedOut, string(killedOut.Body))
	}

	snippets := steering.RenderIntegrationSnippets(steering.SnippetInput{
		PublicURL:      "https://192.0.2.1:8443",
		ConnectorID:    "conn-1",
		ConnectorName:  "edge-waf",
		TargetUpstream: "192.0.2.10:18080",
	})
	for _, hdr := range []string{
		protocol.TractionHeaderClientIP,
		protocol.TractionHeaderRuleID,
		protocol.TractionHeaderLeaseID,
		protocol.TractionHeaderWAF,
		protocol.TractionHeaderHost,
		protocol.TractionHeaderURI,
		protocol.TractionHeaderTS,
		protocol.TractionHeaderSig,
		`"v1\n"`,
		steering.TractionSessionCookie,
		"Set-Cookie",
		".env",
	} {
		if !strings.Contains(snippets.OpenRestyLua, hdr) {
			t.Fatalf("OpenResty snippet missing %s", hdr)
		}
	}
	for _, want := range []string{steering.TractionSessionCookie, "Set-Cookie", "git/config"} {
		if !strings.Contains(snippets.NginxMap, want) {
			t.Fatalf("NginxMap snippet missing %s:\n%s", want, snippets.NginxMap)
		}
		if !strings.Contains(snippets.Envoy, want) {
			t.Fatalf("Envoy snippet missing %s:\n%s", want, snippets.Envoy)
		}
	}
}

func TestNetDeviceRenderAllVendorsProtectedBypassAndInjectionGuard(t *testing.T) {
	guard := steering.BuildProtectedSet(steering.ProtectedInputs{
		DomainProtected: []string{"192.0.2.1", "192.0.2.128/25"},
	})

	// Attempting to render commands for a protected Dark IP must fail closed.
	if _, err := steering.RenderDeviceCommands(steering.DeviceRenderInput{
		LeaseID:   "lease-bad",
		Vendor:    steering.VendorHuaweiVRP,
		Mode:      protocol.DarkIPModeL3PBR,
		DarkIP:    "192.0.2.1",
		NextHopIP: "192.0.2.10",
		Guard:     guard,
	}); err == nil {
		t.Fatal("rendered device commands for protected gateway IP")
	}

	// CLI injection in DeviceMeta must fail closed.
	if _, err := steering.RenderDeviceCommands(steering.DeviceRenderInput{
		LeaseID:   "lease-inj",
		Vendor:    steering.VendorCiscoIOSXE,
		Mode:      protocol.DarkIPModeL3PBR,
		DarkIP:    "192.0.2.50",
		NextHopIP: "192.0.2.10",
		Meta:      steering.DeviceMeta{PolicyName: "BAD; reload\n"},
		Guard:     guard,
	}); err == nil {
		t.Fatal("accepted CLI injection in PolicyName")
	}

	for _, vendor := range steering.SupportedVendors() {
		for _, mode := range []string{protocol.DarkIPModeL3Sinkhole, protocol.DarkIPModeL3PBR} {
			pair, err := steering.RenderDeviceCommands(steering.DeviceRenderInput{
				LeaseID:   "00000000-0000-4000-8500-000000000099",
				Vendor:    vendor,
				Mode:      mode,
				DarkIP:    "192.0.2.50",
				NextHopIP: "192.0.2.10",
				Meta:      steering.DeviceMeta{VRF: "vrf_prod"},
				Guard:     guard,
			})
			if err != nil {
				t.Fatalf("RenderDeviceCommands(%s, %s): %v", vendor, mode, err)
			}
			if pair.ApplyCommands == "" || pair.RollbackCommands == "" || len(pair.ApplyDigest) != 64 || len(pair.RollbackDigest) != 64 || pair.ApplyDigest == pair.RollbackDigest {
				t.Fatalf("incomplete command pair for %s/%s: %+v", vendor, mode, pair)
			}
			if pair.ProtectedBypassCount < 3 {
				t.Fatalf("expected protected bypass count >= 3 (gateway, subnet, nexthop), got %d", pair.ProtectedBypassCount)
			}
			// In PBR mode, protected bypass rules MUST precede redirect/permit rules!
			if mode == protocol.DarkIPModeL3PBR && (vendor == steering.VendorHuaweiVRP || vendor == steering.VendorH3CComware || vendor == steering.VendorCiscoIOSXE || vendor == steering.VendorLinuxPBR) {
				bypassMarker := "192.0.2.1"
				targetMarker := "192.0.2.50"
				bIdx := strings.Index(pair.ApplyCommands, bypassMarker)
				tIdx := strings.Index(pair.ApplyCommands, targetMarker)
				if bIdx < 0 || tIdx < 0 || bIdx > tIdx {
					t.Fatalf("%s PBR did not emit protected bypass before target redirect:\n%s", vendor, pair.ApplyCommands)
				}
			}
			// Linux PBR renders transit forwarding (via <nextHop>) in custom table, never RTN_LOCAL in custom table.
			if vendor == steering.VendorLinuxPBR {
				if !strings.Contains(pair.ApplyCommands, "ip -4 route replace 192.0.2.50/32 via 192.0.2.10 table 58900 proto 190") {
					t.Fatalf("linux_pbr missing expected transit forwarding route:\n%s", pair.ApplyCommands)
				}
				if strings.Contains(pair.ApplyCommands, "route replace local") || strings.Contains(pair.ApplyCommands, "route add local") {
					t.Fatalf("linux_pbr transit router snippet must not emit local route into custom table:\n%s", pair.ApplyCommands)
				}
			}
		}
	}
}

func TestSteeringDispatcherSignedHTTPSAndSupersession(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	if err := db.AutoMigrate(&store.SteeringDelivery{}); err != nil {
		t.Fatal(err)
	}

	const secret = "0123456789abcdef0123456789abcdef-steering-hook"
	fixedNow := time.Date(2026, 12, 21, 5, 30, 0, 0, time.UTC)
	var mu sync.Mutex
	received := []string{}
	failFirst := true

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if err := steering.VerifyWebhookNotice(
			secret,
			r.Header.Get("X-Honeynet-Timestamp"),
			r.Header.Get("Idempotency-Key"),
			r.Header.Get("X-Honeynet-Signature"),
			body,
			fixedNow,
			5*time.Minute,
		); err != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if failFirst {
			failFirst = false
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		received = append(received, r.Header.Get("Idempotency-Key"))
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	disp := steering.NewDispatcher(db, func(connectorType, connectorID string) (bool, string, string, error) {
		return true, srv.URL + "/hooks/steering", secret, nil
	})
	disp.SetClient(srv.Client())
	disp.SetClock(func() time.Time { return fixedNow })

	if err := disp.SendTest(context.Background(), srv.URL+"/hooks/steering", secret, steering.ConnectorTypeTraction, "conn-1"); err == nil {
		t.Fatal("expected initial simulated 503 on SendTest")
	}

	// Enqueue an apply, then supersede it with a revoke before processing!
	applyPayload := steering.BuildNoticePayload("honeynet.traction.apply", "lease-1", fixedNow, map[string]any{"attacker_ip": "198.51.100.24"})
	if err := steering.Enqueue(db, store.SteeringDelivery{
		Kind:          steering.DeliveryTractionApply,
		ConnectorType: steering.ConnectorTypeTraction,
		ConnectorID:   "conn-1",
		LeaseID:       "lease-1",
		LeaseRevision: 1,
		Payload:       applyPayload,
		NextAttempt:   fixedNow,
	}); err != nil {
		t.Fatal(err)
	}
	if err := steering.SupersedePending(db, steering.ConnectorTypeTraction, "conn-1", "lease-1"); err != nil {
		t.Fatal(err)
	}
	revokePayload := steering.BuildNoticePayload("honeynet.traction.revoke", "lease-1", fixedNow, map[string]any{"attacker_ip": "198.51.100.24"})
	if err := steering.Enqueue(db, store.SteeringDelivery{
		Kind:          steering.DeliveryTractionRevoke,
		ConnectorType: steering.ConnectorTypeTraction,
		ConnectorID:   "conn-1",
		LeaseID:       "lease-1",
		LeaseRevision: 2,
		Payload:       revokePayload,
		NextAttempt:   fixedNow,
	}); err != nil {
		t.Fatal(err)
	}

	if err := disp.ProcessDue(context.Background()); err != nil {
		t.Fatal(err)
	}

	var rows []store.SteeringDelivery
	if err := db.Order("lease_revision ASC").Find(&rows).Error; err != nil || len(rows) != 2 {
		t.Fatalf("deliveries = %+v, err = %v", rows, err)
	}
	if rows[0].Status != "superseded" || rows[1].Status != "sent" || rows[1].HTTPStatus != http.StatusNoContent {
		t.Fatalf("unexpected delivery states: %+v", rows)
	}
	mu.Lock()
	gotCount := len(received)
	mu.Unlock()
	if gotCount != 1 {
		t.Fatalf("expected exactly 1 webhook delivered (revoke only), got %d", gotCount)
	}
}

func TestParseUnicastAddrOrPrefixListAndCIDRKnownAssets(t *testing.T) {
	_, formatted, err := steering.ParseUnicastAddrOrPrefixList([]string{
		"192.0.2.10/32",
		"192.0.2.4/30",
		"2001:db8:2::/126",
	}, 64)
	if err != nil {
		t.Fatalf("ParseUnicastAddrOrPrefixList returned unexpected error: %v", err)
	}
	if len(formatted) != 3 || formatted[0] != "192.0.2.4/30" || formatted[1] != "192.0.2.10" || formatted[2] != "2001:db8:2::/126" {
		t.Fatalf("unexpected canonical formatting: %v", formatted)
	}
	if _, _, err := steering.ParseUnicastAddrOrPrefixList([]string{"127.0.0.0/8"}, 64); err == nil {
		t.Fatal("expected loopback CIDR rejection")
	}

	guard := steering.BuildProtectedSet(steering.ProtectedInputs{
		DomainProtected:  []string{"192.0.2.1"},
		KnownActiveAddrs: formatted,
	})
	preview, err := steering.PreviewDarkIPCandidates("192.0.2.0/29", nil, guard)
	if err != nil {
		t.Fatal(err)
	}
	for _, excludedIP := range []string{"192.0.2.4", "192.0.2.5", "192.0.2.6"} {
		for _, c := range preview.Candidates {
			if c == excludedIP {
				t.Fatalf("subnet-imported known active IP %s leaked into candidates: %v", excludedIP, preview.Candidates)
			}
		}
	}
}
