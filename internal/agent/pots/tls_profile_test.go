package pots

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/honeynet/honeynet/internal/agent/potcert"
	"github.com/honeynet/honeynet/internal/agent/protocol"
)

func TestTLSProfilesDistinctParametersAndCerts(t *testing.T) {
	profiles := []struct {
		name         string
		wantMaxVer   uint16
		wantServer   string
		wantCN       string
		wantH2       bool
		wantMinProto string
	}{
		{TLSProfileNginxModern, tls.VersionTLS13, "nginx/1.24.0", "web-edge-01.internal", true, "h2"},
		{TLSProfileIISWindows, tls.VersionTLS13, "Microsoft-IIS/10.0", "WIN-IIS-SRV01.corp.local", true, "h2"},
		{TLSProfileTomcatJava, tls.VersionTLS13, "Apache-Coyote/1.1", "app-tomcat-01.internal", true, "http/1.1"},
		{TLSProfileApplianceLegacy, tls.VersionTLS12, "WebServer/1.0", "gw-appliance.local", false, "http/1.1"},
	}

	for _, tc := range profiles {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := BuildTLSProfileConfig(map[string]any{"tls_profile": tc.name}, nil)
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
			if gotCN := cfg.Certificates[0].Leaf.Subject.CommonName; gotCN != tc.wantCN {
				t.Fatalf("cert CN = %q, want %q", gotCN, tc.wantCN)
			}
			persona := resolveHTTPPersona(map[string]any{"tls_profile": tc.name})
			if persona.ServerHeader != tc.wantServer {
				t.Fatalf("ServerHeader = %q, want %q", persona.ServerHeader, tc.wantServer)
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
	if len(resp.TLS.PeerCertificates) == 0 || resp.TLS.PeerCertificates[0].Subject.CommonName != "gw-appliance.local" {
		t.Fatalf("unexpected peer cert CN: %+v", resp.TLS.PeerCertificates)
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
