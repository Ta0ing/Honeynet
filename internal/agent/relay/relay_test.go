package relay

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestRelayForwardsOpaqueTLSInTCPAndConnectModes(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok-from-gateway")
	}))
	defer upstream.Close()
	upURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}

	srv, err := New(Config{
		ListenAddr: "127.0.0.1:0",
		Upstream:   upURL.Host,
		Mode:       ModeAuto,
		AllowCIDRs: []string{"127.0.0.1/32"},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr, err := srv.Listen(ctx)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx) }()
	defer func() {
		cancel()
		<-done
	}()

	baseTLS := upstream.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	baseTLS.ServerName = upURL.Hostname()

	// 1. Transparent TCP TLS passthrough: point directly to relay address.
	tcpClient := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: baseTLS},
	}
	resp, err := tcpClient.Get("https://" + addr.String() + "/ping")
	if err != nil {
		t.Fatalf("TCP passthrough failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "ok-from-gateway" {
		t.Fatalf("TCP passthrough body = %q", string(body))
	}

	// 2. HTTP CONNECT mode: point proxy to relay and target to upstream.
	proxyURL, _ := url.Parse("http://" + addr.String())
	connectClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: baseTLS,
		},
	}
	resp, err = connectClient.Get(upstream.URL + "/ping")
	if err != nil {
		t.Fatalf("CONNECT passthrough failed: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "ok-from-gateway" {
		t.Fatalf("CONNECT passthrough body = %q", string(body))
	}

	// 3. Reject CONNECT to any non-upstream host (no open proxy).
	raw, err := net.DialTimeout("tcp", addr.String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_, _ = io.WriteString(raw, "CONNECT evil.example.invalid:443 HTTP/1.1\r\nHost: evil.example.invalid:443\r\n\r\n")
	reply := make([]byte, 128)
	n, _ := raw.Read(reply)
	if !strings.Contains(string(reply[:n]), "403 Forbidden") {
		t.Fatalf("expected 403 Forbidden for non-upstream CONNECT, got %q", string(reply[:n]))
	}
}

func TestRelayRejectsDisallowedSourceCIDR(t *testing.T) {
	srv, err := New(Config{
		ListenAddr: "127.0.0.1:0",
		Upstream:   "127.0.0.1:8443",
		Mode:       ModeTCP,
		AllowCIDRs: []string{"192.0.2.0/24"},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr, err := srv.Listen(ctx)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ctx) }()

	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", addr.String(), &tls.Config{InsecureSkipVerify: true})
	if err == nil {
		_ = conn.Close()
		t.Fatal("expected disallowed client CIDR connection to be closed")
	}
}
