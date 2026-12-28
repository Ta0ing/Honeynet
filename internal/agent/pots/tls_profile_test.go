package pots

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/honeynet/honeynet/internal/agent/potcert"
	"github.com/honeynet/honeynet/internal/agent/protocol"
)

func TestTLSProfilesDistinctParametersAndCerts(t *testing.T) {
	retiredCNs := map[string]bool{
		"web-edge-01.internal":     true,
		"WIN-IIS-SRV01.corp.local": true,
		"app-tomcat-01.internal":   true,
		"gw-appliance.local":       true,
	}
	retiredOrgs := map[string]bool{
		"Nginx Edge Operations":       true,
		"Microsoft Corporation":       true,
		"Apache Software Foundation":  true,
		"Embedded Network Appliance":  true,
	}
	profiles := []struct {
		name         string
		wantMaxVer   uint16
		wantServer   string
		wantH2       bool
		wantMinProto string
	}{
		{TLSProfileNginxModern, tls.VersionTLS13, "nginx/1.24.0", true, "h2"},
		{TLSProfileIISWindows, tls.VersionTLS13, "Microsoft-IIS/10.0", true, "h2"},
		{TLSProfileTomcatJava, tls.VersionTLS13, "Apache-Coyote/1.1", true, "http/1.1"},
		{TLSProfileApplianceLegacy, tls.VersionTLS12, "WebServer/1.0", false, "http/1.1"},
	}

	for _, tc := range profiles {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := BuildTLSProfileConfig(map[string]any{"tls_profile": tc.name, "persona_seed": "inst-a"}, nil)
			if err != nil {
				t.Fatalf("BuildTLSProfileConfig(%s): %v", tc.name, err)
			}
			if cfg.MaxVersion != tc.wantMaxVer {
				t.Fatalf("MaxVersion = %#x, want %#x", cfg.MaxVersion, tc.wantMaxVer)
			}
			if len(cfg.CipherSuites) == 0 || len(cfg.CurvePreferences) == 0 {
				t.Fatalf("expected explicit CipherSuites and CurvePreferences")
			}
			if len(cfg.NextProtos) == 0 || cfg.NextProtos[0] != tc.wantMinProto {
				t.Fatalf("NextProtos = %v, want first=%s", cfg.NextProtos, tc.wantMinProto)
			}
			hasH2 := false
			for _, proto := range cfg.NextProtos {
				if proto == "h2" {
					hasH2 = true
				}
			}
			if hasH2 != tc.wantH2 {
				t.Fatalf("hasH2 = %v, want %v (NextProtos=%v)", hasH2, tc.wantH2, cfg.NextProtos)
			}
			if len(cfg.Certificates) != 1 || cfg.Certificates[0].Leaf == nil {
				t.Fatalf("expected 1 generated leaf certificate")
			}
			gotCN := cfg.Certificates[0].Leaf.Subject.CommonName
			gotOrg := ""
			if len(cfg.Certificates[0].Leaf.Subject.Organization) > 0 {
				gotOrg = cfg.Certificates[0].Leaf.Subject.Organization[0]
			}
			if gotCN == "" || retiredCNs[gotCN] {
				t.Fatalf("cert CN = %q (retired or empty)", gotCN)
			}
			if gotOrg == "" || retiredOrgs[gotOrg] {
				t.Fatalf("cert Org = %q (retired or empty)", gotOrg)
			}
			// Different instance seeds must yield distinct deterministic subjects across a small set.
			distinct := map[string]bool{gotCN + "|" + gotOrg: true}
			for _, s := range []string{"inst-b", "inst-c", "inst-d", "inst-e"} {
				alt, err := BuildTLSProfileConfig(map[string]any{"tls_profile": tc.name, "persona_seed": s}, nil)
				if err != nil {
					t.Fatal(err)
				}
				altOrg := ""
				if len(alt.Certificates[0].Leaf.Subject.Organization) > 0 {
					altOrg = alt.Certificates[0].Leaf.Subject.Organization[0]
				}
				distinct[alt.Certificates[0].Leaf.Subject.CommonName+"|"+altOrg] = true
			}
			if len(distinct) < 3 {
				t.Fatalf("expected distinct seeded CN/Org variants for %s, got %d", tc.name, len(distinct))
			}

			persona := resolveHTTPPersona(map[string]any{"tls_profile": tc.name, "persona_seed": "inst-a"})
			if persona.ServerHeader != tc.wantServer {
				t.Fatalf("ServerHeader = %q, want %q", persona.ServerHeader, tc.wantServer)
			}
			if tc.name == TLSProfileIISWindows {
				if strings.Contains(persona.WWWAuthenticate, "WIN-IIS-SRV01") {
					t.Fatalf("IIS realm still uses retired static host: %q", persona.WWWAuthenticate)
				}
				shortHost, _, _ := strings.Cut(gotCN, ".")
				if !strings.Contains(persona.WWWAuthenticate, shortHost) {
					t.Fatalf("IIS realm %q does not match seeded cert host %q", persona.WWWAuthenticate, shortHost)
				}
			}
		})
	}

	if _, err := BuildTLSProfileConfig(map[string]any{"tls_profile": "unknown-profile"}, nil); err == nil {
		t.Fatal("expected error for unknown tls_profile")
	}
}

func TestHTTPSServiceWithApplianceLegacyTLSProfileAndPersonaResponses(t *testing.T) {
	certs, err := potcert.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	port := freePort(t)
	tgt := target("https", port)
	tgt.Config["tls_profile"] = TLSProfileApplianceLegacy

	events := make(chan protocol.Event, 16)
	svc := &HTTPService{secure: true, tlsProvider: certs}
	if err := svc.Start(context.Background(), tgt, func(ev protocol.Event) { events <- ev }); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer svc.Stop()

	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
				NextProtos:         []string{"h2", "http/1.1"},
			},
		},
	}

	base := "https://127.0.0.1:" + strconv.Itoa(port)

	// 1. Unknown path returns realistic 404 + TLS 1.2 + WebServer/1.0 + appliance cert CN.
	resp, err := client.Get(base + "/missing-path")
	if err != nil {
		t.Fatalf("GET /missing-path: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", resp.StatusCode)
	}
	if resp.TLS == nil || resp.TLS.Version != tls.VersionTLS12 {
		t.Fatalf("TLS version = %v, want TLS 1.2 (%#x)", resp.TLS, tls.VersionTLS12)
	}
	if resp.TLS.NegotiatedProtocol == "h2" {
		t.Fatalf("appliance-legacy should not negotiate h2")
	}
	wantCN, _ := seededPersonaCertSubject(TLSProfileApplianceLegacy, personaSeedFromConfig(TLSProfileApplianceLegacy, tgt.Config))
	if len(resp.TLS.PeerCertificates) == 0 || resp.TLS.PeerCertificates[0].Subject.CommonName != wantCN || resp.TLS.PeerCertificates[0].Subject.CommonName == "gw-appliance.local" {
		t.Fatalf("unexpected peer cert CN: got %+v, want %q", resp.TLS.PeerCertificates, wantCN)
	}
	if got := resp.Header.Get("Server"); got != "WebServer/1.0" {
		t.Fatalf("Server header = %q, want WebServer/1.0", got)
	}
	if !strings.Contains(string(body), "404 Not Found") {
		t.Fatalf("unexpected 404 body: %q", string(body))
	}

	// 2. /admin returns persona 401 with WWW-Authenticate.
	resp, err = client.Get(base + "/admin")
	if err != nil {
		t.Fatalf("GET /admin: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(resp.Header.Get("WWW-Authenticate"), "Basic") {
		t.Fatalf("GET /admin = status %d, WWW-Authenticate=%q", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
	}
}

func TestHTTPPersonaServerHeaderOverrideAndDefaultCompat(t *testing.T) {
	// Default (unset) preserves legacy "nginx" header and HasProfile=false.
	def := resolveHTTPPersona(nil)
	if def.ServerHeader != "nginx" || def.HasProfile {
		t.Fatalf("default persona = %+v, want ServerHeader=nginx HasProfile=false", def)
	}
	// Explicit server_header overrides profile header, rejects CRLF injection.
	custom := resolveHTTPPersona(map[string]any{
		"tls_profile":   TLSProfileIISWindows,
		"server_header": "CustomEdge/2.1",
	})
	if custom.ServerHeader != "CustomEdge/2.1" {
		t.Fatalf("custom ServerHeader = %q, want CustomEdge/2.1", custom.ServerHeader)
	}
	injected := resolveHTTPPersona(map[string]any{
		"tls_profile":   TLSProfileIISWindows,
		"server_header": "Bad\r\nX-Injected: 1",
	})
	if injected.ServerHeader != "Microsoft-IIS/10.0" {
		t.Fatalf("CRLF server_header was not rejected: got %q", injected.ServerHeader)
	}
}

func TestPersonaCert397DayValidityAnd30DayAutoRotation(t *testing.T) {
	baseNow := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	curNow := baseNow
	origNow := personaCertNow
	personaCertNow = func() time.Time { return curNow }
	defer func() {
		personaCertNow = origNow
		personaCertMu.Lock()
		clear(personaCertCache)
		personaCertMu.Unlock()
	}()

	personaCertMu.Lock()
	clear(personaCertCache)
	personaCertMu.Unlock()

	cfg := map[string]any{
		"tls_profile": TLSProfileNginxModern,
		"tls_cert_cn": "rotate-test.internal",
		"bind":        "192.0.2.55",
	}
	tls1, err := BuildTLSProfileConfig(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	leaf1 := tls1.Certificates[0].Leaf
	validDays := leaf1.NotAfter.Sub(baseNow) / (24 * time.Hour)
	if validDays != PersonaCertValidDays {
		t.Fatalf("cert validity = %d days, want %d", validDays, PersonaCertValidDays)
	}

	// Within >30 days remaining (e.g. day 360), cached cert MUST be reused.
	curNow = baseNow.Add(360 * 24 * time.Hour)
	tls2, err := BuildTLSProfileConfig(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if tls2.Certificates[0].Leaf.SerialNumber.Cmp(leaf1.SerialNumber) != 0 {
		t.Fatalf("expected cached cert reuse at day 360 (>30d remaining)")
	}

	// At 29 days remaining (day 368), personaCertCache MUST auto-rotate to a new 397d leaf!
	curNow = baseNow.Add((PersonaCertValidDays - 29) * 24 * time.Hour)
	tls3, err := BuildTLSProfileConfig(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	leaf3 := tls3.Certificates[0].Leaf
	if leaf3.SerialNumber.Cmp(leaf1.SerialNumber) == 0 {
		t.Fatalf("expected cert rotation within 30-day renewal window")
	}
	if gotDays := leaf3.NotAfter.Sub(curNow) / (24 * time.Hour); gotDays != PersonaCertValidDays {
		t.Fatalf("rotated cert validity = %d days, want %d", gotDays, PersonaCertValidDays)
	}
}
