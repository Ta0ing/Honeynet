package nodepki

import (
	"crypto/x509"
	"testing"
	"time"
)

func TestCreateServerCertificateDeduplicatesSANs(t *testing.T) {
	dir := t.TempDir()
	names := []string{"127.0.0.1", "127.0.0.1", "::1", "0:0:0:0:0:0:0:1", "localhost", "LOCALHOST", "gw.example", "127.0.0.1", "127.0.0.1"}
	authority, err := LoadOrCreate(dir, names, 30*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg := authority.ServerTLSConfig()
	if len(tlsCfg.Certificates) == 0 || len(tlsCfg.Certificates[0].Certificate) == 0 {
		t.Fatal("missing server certificate")
	}
	leaf, err := x509.ParseCertificate(tlsCfg.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if len(leaf.IPAddresses) != 2 {
		t.Fatalf("expected 2 deduplicated IP SANs (127.0.0.1, ::1), got %v", leaf.IPAddresses)
	}
	if len(leaf.DNSNames) != 2 {
		t.Fatalf("expected 2 deduplicated DNS SANs (localhost, gw.example), got %v", leaf.DNSNames)
	}
}
