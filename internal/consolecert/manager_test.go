package consolecert

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"testing"
	"time"

	"golang.org/x/crypto/acme"
)

const testIP = "192.0.2.10"

func testManager(t *testing.T) (*Manager, *tls.Config) {
	t.Helper()
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{[]byte("local")}}}}
	m, err := Attach(cfg, "https://"+testIP, t.TempDir(), "terms")
	if err != nil {
		t.Fatal(err)
	}
	return m, cfg
}

func TestRequiresPublicConsole(t *testing.T) {
	for _, u := range []string{"https://localhost", "http://" + testIP, "https://10.2.3.4", "https://127.0.0.1", "https://[::1]", "https://" + testIP + ":8443", "https://[::ffff:10.0.0.1]"} {
		if _, err := Attach(&tls.Config{Certificates: []tls.Certificate{{}}}, u, t.TempDir(), "terms"); err == nil {
			t.Errorf("accepted %s", u)
		}
	}
	for _, cfg := range []*tls.Config{nil, {}} {
		if _, err := Attach(cfg, "https://"+testIP, t.TempDir(), "terms"); err == nil {
			t.Error("accepted missing or external TLS")
		}
	}
	if _, err := Attach(&tls.Config{Certificates: []tls.Certificate{{}}}, "https://"+testIP, t.TempDir(), ""); err == nil {
		t.Error("no terms accepted")
	}
}

func testPair(t *testing.T, ip string, remaining time.Duration) ([]byte, *x509.CertPool) {
	t.Helper()
	key, data, err := newKey()
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(remaining),
		IPAddresses: []net.IP{net.ParseIP(ip)}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	return append(data, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...), roots
}

type peer struct {
	net.Conn
	ip string
}

func (p peer) RemoteAddr() net.Addr { return &net.TCPAddr{IP: net.ParseIP(p.ip)} }

func TestAtomicRenewalAndLoopbackSeparation(t *testing.T) {
	m, cfg := testManager(t)
	pick := func(ip string) *tls.Certificate {
		cert, err := cfg.GetCertificate(&tls.ClientHelloInfo{Conn: peer{ip: ip}})
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}
	local := pick("127.0.0.1")
	if pick("192.0.2.50") != local {
		t.Fatal("missing bootstrap")
	}
	data, roots := testPair(t, testIP, 160*time.Hour)
	if err := m.publish(data, roots); err != nil {
		t.Fatal(err)
	}
	first := pick("192.0.2.50")
	if first == local || pick("127.0.0.1") != local || pick("::1") != local {
		t.Fatal("wrong certificate on loopback or public connection")
	}
	other, otherRoots := testPair(t, "192.0.2.11", 160*time.Hour)
	short, shortRoots := testPair(t, testIP, time.Hour)
	for _, err := range []error{m.publish(data, otherRoots), m.publish(other, otherRoots), m.publish(nil, roots), m.publish(short, shortRoots)} {
		if err == nil {
			t.Fatal("untrusted, wrong host, invalid, or nearly expired replacement accepted")
		}
	}
	stored, err := os.ReadFile(m.path())
	if err != nil || !bytes.Equal(stored, data) || pick("192.0.2.50") != first {
		t.Fatal("lost last known good certificate")
	}
	info, err := os.Stat(m.path())
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("insecure cache")
	}
	next, roots := testPair(t, testIP, 160*time.Hour)
	if err = m.publish(next, roots); err != nil || pick("192.0.2.50") == first {
		t.Fatal("renewal was not swapped", err)
	}
}

func TestCertificateStatusAndExpiry(t *testing.T) {
	m, cfg := testManager(t)
	if s := m.Status(); s.State != "pending" || s.Trusted {
		t.Fatal(s)
	}
	for _, tt := range []struct {
		remaining time.Duration
		state     string
		trusted   bool
	}{
		{96 * time.Hour, "ready", true}, {23 * time.Hour, "expiring", true}, {-time.Hour, "invalid", false},
	} {
		cert := &tls.Certificate{Leaf: &x509.Certificate{NotBefore: time.Now().Add(-7 * 24 * time.Hour), NotAfter: time.Now().Add(tt.remaining)}}
		m.public.Store(cert)
		status := m.Status()
		if status.Trusted != tt.trusted || status.State != tt.state || status.Expires == nil {
			t.Fatal(status)
		}
		selected, err := cfg.GetCertificate(&tls.ClientHelloInfo{Conn: peer{ip: testIP}})
		if err != nil || (selected == cert) != tt.trusted {
			t.Error("invalid certificate selected", err)
		}
	}
}

func TestALPNOnlyWhilePending(t *testing.T) {
	m, cfg := testManager(t)
	hello := &tls.ClientHelloInfo{SupportedProtos: []string{acme.ALPNProto}}
	if _, err := cfg.GetConfigForClient(hello); err == nil {
		t.Fatal("challenge served while idle")
	}
	key, err := account(m.dir + "/test.key")
	if err != nil {
		t.Fatal(err)
	}
	reloaded, err := account(m.dir + "/test.key")
	if err != nil || !key.Equal(reloaded) {
		t.Fatal("account not persisted")
	}
	client := acme.Client{Key: key}
	challenge, err := client.TLSALPN01ChallengeCert("test-token", testIP)
	if err != nil {
		t.Fatal(err)
	}
	m.challenge.Store(&challenge)
	response, err := cfg.GetConfigForClient(hello)
	if err != nil || !response.SessionTicketsDisabled || len(response.NextProtos) != 1 || response.NextProtos[0] != acme.ALPNProto {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(response.Certificates[0].Certificate[0])
	if err != nil || leaf.VerifyHostname(testIP) != nil || len(leaf.UnhandledCriticalExtensions) != 1 || leaf.UnhandledCriticalExtensions[0].String() != "1.3.6.1.5.5.7.1.31" {
		t.Fatal("invalid IP challenge")
	}
	hello.SupportedProtos = append(hello.SupportedProtos, "h2")
	if response, err = cfg.GetConfigForClient(hello); err != nil || response != nil {
		t.Fatal("normal client saw challenge")
	}
}
