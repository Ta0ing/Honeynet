package nodepki

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"net"
	"testing"
	"time"
)

func TestAuthorityPersistsCAAndIssuesNodeIdentity(t *testing.T) {
	dir := t.TempDir()
	authority, err := LoadOrCreate(dir, []string{"localhost", "127.0.0.1"}, 30*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := authority.CAFingerprint()
	if len(authority.CACertificateDER()) == 0 || string(authority.CACertificateDER()) == string(authority.CACertificatePEM()) {
		t.Fatal("CA DER export is empty or not distinct from PEM encoding")
	}
	reloaded, err := LoadOrCreate(dir, []string{"localhost", "127.0.0.1"}, 30*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.CAFingerprint() != fingerprint {
		t.Fatal("CA changed after reload")
	}
	enrollment, err := authority.IssueNode("node-123", "office node")
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(enrollment.CertificatePEM)
	if block == nil {
		t.Fatal("node certificate is not PEM")
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if CertificateNodeID(certificate) != "node-123" || CertificateSerial(certificate) != enrollment.Serial {
		t.Fatalf("unexpected node identity: %q %q", CertificateNodeID(certificate), CertificateSerial(certificate))
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(authority.CACertificatePEM())
	if _, err := certificate.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("verify node certificate: %v", err)
	}
	caBlock, _ := pem.Decode(authority.CACertificatePEM())
	sum := sha256.Sum256(caBlock.Bytes)
	if hex.EncodeToString(sum[:]) != fingerprint {
		t.Fatal("CA fingerprint does not match certificate")
	}
}

func TestServerTLSRequiresValidPresentedClientCertificate(t *testing.T) {
	authority, err := LoadOrCreate(t.TempDir(), []string{"localhost", "127.0.0.1"}, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	enrollment, err := authority.IssueNode("node-tls", "TLS node")
	if err != nil {
		t.Fatal(err)
	}
	clientCertificate, err := tls.X509KeyPair(enrollment.CertificatePEM, enrollment.PrivateKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(enrollment.CACertificate)
	listener, err := tls.Listen("tcp", "127.0.0.1:0", authority.ServerTLSConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	done := make(chan error, 1)
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			done <- acceptErr
			return
		}
		defer connection.Close()
		done <- connection.(*tls.Conn).Handshake()
	}()
	connection, err := tls.Dial("tcp", listener.Addr().String(), &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: "127.0.0.1", Certificates: []tls.Certificate{clientCertificate}})
	if err != nil {
		t.Fatal(err)
	}
	connection.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, _, err := net.SplitHostPort(listener.Addr().String()); err != nil {
		t.Fatal(err)
	}
}

func TestAuthorityIssuesConfiguredLongLivedNodeCertificate(t *testing.T) {
	const validity = 400 * 24 * time.Hour
	authority, err := LoadOrCreate(t.TempDir(), []string{"localhost"}, validity)
	if err != nil {
		t.Fatal(err)
	}
	enrollment, err := authority.IssueNode("node-long-lived", "长期节点")
	if err != nil {
		t.Fatal(err)
	}
	remaining := time.Until(enrollment.ExpiresAt)
	if remaining < 399*24*time.Hour || remaining > validity+time.Hour {
		t.Fatalf("issued certificate lifetime = %s, want about 400 days", remaining)
	}
}

func TestAuthorityIssuesSandboxNodeCertificate(t *testing.T) {
	authority, err := LoadOrCreate(t.TempDir(), []string{"localhost", "127.0.0.1"}, 30*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	sandbox, err := authority.IssueSandboxNode("sbx-01", "DMZ sandbox", []string{"sandbox.local", "127.0.0.1", "2001:db8::9", "sandbox.local", "127.0.0.1", " "})
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(sandbox.CertificatePEM)
	if block == nil {
		t.Fatal("sandbox certificate is not PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if got := CertificateSandboxID(cert); got != "sbx-01" {
		t.Fatalf("CertificateSandboxID = %q, want sbx-01", got)
	}
	if !IsSandboxCertificate(cert) {
		t.Fatal("IsSandboxCertificate(sandbox) = false, want true")
	}
	if IsSandboxCertificate(nil) {
		t.Fatal("IsSandboxCertificate(nil) = true, want false")
	}
	if len(cert.DNSNames) != 1 || cert.DNSNames[0] != "sandbox.local" {
		t.Fatalf("unexpected DNS SANs: %v", cert.DNSNames)
	}
	if len(cert.IPAddresses) != 2 {
		t.Fatalf("unexpected IP SANs: %v", cert.IPAddresses)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(authority.CACertificatePEM())
	for _, usage := range []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth} {
		if _, err := cert.Verify(x509.VerifyOptions{Roots: pool, DNSName: "sandbox.local", KeyUsages: []x509.ExtKeyUsage{usage}}); err != nil {
			t.Fatalf("verify sandbox cert for usage %v: %v", usage, err)
		}
	}

	// Regular node certificate must never match CertificateSandboxID.
	node, err := authority.IssueNode("edge-01", "edge node")
	if err != nil {
		t.Fatal(err)
	}
	nodeBlock, _ := pem.Decode(node.CertificatePEM)
	nodeCert, err := x509.ParseCertificate(nodeBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if got := CertificateSandboxID(nodeCert); got != "" {
		t.Fatalf("regular node cert returned sandbox ID %q, want empty", got)
	}
	if IsSandboxCertificate(nodeCert) {
		t.Fatal("IsSandboxCertificate(regular node) = true, want false")
	}
	if got := CertificateNodeID(nodeCert); got != "edge-01" {
		t.Fatalf("CertificateNodeID = %q, want edge-01", got)
	}

	if _, err := authority.IssueSandboxNode("   ", "bad", nil); err == nil {
		t.Fatal("expected error for blank sandbox node ID")
	}

	// Mutual TLS 1.3 handshake using the sandbox cert on both server and client sides.
	serverPair, err := tls.X509KeyPair(sandbox.CertificatePEM, sandbox.PrivateKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	clientPair, err := tls.X509KeyPair(node.CertificatePEM, node.PrivateKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{serverPair},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan error, 1)
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			done <- acceptErr
			return
		}
		defer conn.Close()
		done <- conn.(*tls.Conn).Handshake()
	}()
	conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		MinVersion:   tls.VersionTLS13,
		RootCAs:      pool,
		ServerName:   "127.0.0.1",
		Certificates: []tls.Certificate{clientPair},
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if err := <-done; err != nil {
		t.Fatalf("sandbox server handshake: %v", err)
	}
}
