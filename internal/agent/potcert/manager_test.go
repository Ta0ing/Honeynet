package potcert

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestManagerPersistsAndRotatesCertificate(t *testing.T) {
	directory := t.TempDir()
	manager, err := New(directory)
	if err != nil {
		t.Fatal(err)
	}
	first, err := manager.certificate()
	if err != nil {
		t.Fatal(err)
	}
	secondManager, err := New(directory)
	if err != nil {
		t.Fatal(err)
	}
	second, err := secondManager.certificate()
	if err != nil {
		t.Fatal(err)
	}
	if first.Leaf.SerialNumber.Cmp(second.Leaf.SerialNumber) != 0 {
		t.Fatal("certificate was not reused from the node state directory")
	}
	manager.now = func() time.Time { return first.Leaf.NotAfter.Add(-renewBefore + time.Minute) }
	rotated, err := manager.certificate()
	if err != nil {
		t.Fatal(err)
	}
	if first.Leaf.SerialNumber.Cmp(rotated.Leaf.SerialNumber) == 0 {
		t.Fatal("certificate did not rotate inside the renewal window")
	}
	if rotated.Leaf.Subject.CommonName != first.Leaf.Subject.CommonName {
		t.Fatalf("rotated CN changed: got %q, want %q", rotated.Leaf.Subject.CommonName, first.Leaf.Subject.CommonName)
	}
	keyInfo, err := os.Stat(filepath.Join(directory, "pot-tls", "server.key"))
	if err != nil {
		t.Fatal(err)
	}
	if keyInfo.Mode().Perm() != 0600 {
		t.Fatalf("private key mode = %o, want 600", keyInfo.Mode().Perm())
	}
}

func TestManagerDoesNotLeakOSHostnameAndDerivesSeededIdentity(t *testing.T) {
	dirA := t.TempDir()
	mgrA, err := New(dirA)
	if err != nil {
		t.Fatal(err)
	}
	certA, err := mgrA.certificate()
	if err != nil {
		t.Fatal(err)
	}

	realHost, _ := os.Hostname()
	if realHost != "" && !strings.EqualFold(realHost, "localhost") {
		for _, san := range certA.Leaf.DNSNames {
			if strings.EqualFold(san, realHost) || strings.Contains(strings.ToLower(san), strings.ToLower(realHost)) {
				t.Fatalf("potcert leaked real OS hostname %q in DNS SANs %v", realHost, certA.Leaf.DNSNames)
			}
		}
		if strings.Contains(strings.ToLower(certA.Leaf.Subject.CommonName), strings.ToLower(realHost)) {
			t.Fatalf("potcert leaked real OS hostname %q in CN %q", realHost, certA.Leaf.Subject.CommonName)
		}
	}

	if len(certA.Leaf.DNSNames) != 2 || certA.Leaf.DNSNames[0] != "localhost" {
		t.Fatalf("unexpected DNS SANs: %v", certA.Leaf.DNSNames)
	}
	sanPattern := regexp.MustCompile(`^[a-z]+(?:-[a-z]+)?-\d{2}\.[a-z.]+$`)
	if !sanPattern.MatchString(certA.Leaf.DNSNames[1]) {
		t.Fatalf("synthetic DNS SAN %q does not match expected format", certA.Leaf.DNSNames[1])
	}
	if certA.Leaf.Subject.CommonName == "Enterprise Secure Gateway" {
		t.Fatalf("static legacy CN was not scrubbed")
	}

	seedInfo, err := os.Stat(filepath.Join(dirA, "pot-tls", nodeSeedFilename))
	if err != nil {
		t.Fatal(err)
	}
	if seedInfo.Mode().Perm() != 0600 {
		t.Fatalf("seed file mode = %o, want 600", seedInfo.Mode().Perm())
	}

	seen := map[string]bool{}
	for _, seed := range []string{"seed-1", "seed-2", "seed-3", "seed-4", "seed-5", "seed-6"} {
		cn, org, dns := syntheticIdentity(seed)
		if cn == "" || org == "" || dns != cn {
			t.Fatalf("invalid syntheticIdentity(%q): cn=%q org=%q dns=%q", seed, cn, org, dns)
		}
		seen[cn+"|"+org] = true
	}
	if len(seen) < 4 {
		t.Fatalf("expected diverse synthetic identities across seeds, got %d unique", len(seen))
	}
}

func TestManagerPersistsBindCertsAndEnforcesBoundedLRU(t *testing.T) {
	dir := t.TempDir()
	mgr1, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	mgr1.maxBindCerts = 2

	certA1, err := mgr1.certificateForBind("198.51.100.10")
	if err != nil {
		t.Fatal(err)
	}
	if len(certA1.Leaf.IPAddresses) != 1 || certA1.Leaf.IPAddresses[0].String() != "198.51.100.10" {
		t.Fatalf("unexpected bind cert SANs: %v", certA1.Leaf.IPAddresses)
	}
	keyPath := filepath.Join(dir, "pot-tls", bindCertsSubdir, bindDiskKey("198.51.100.10")+".key")
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("bind key not persisted: %v", err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("bind key mode = %o, want 600", info.Mode().Perm())
	}

	// Reload from disk with a new Manager instance -> serial number must match.
	mgr2, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	mgr2.maxBindCerts = 2
	certA2, err := mgr2.certificateForBind("198.51.100.10")
	if err != nil {
		t.Fatal(err)
	}
	if certA1.Leaf.SerialNumber.Cmp(certA2.Leaf.SerialNumber) != 0 {
		t.Fatal("non-loopback bind cert was not persisted across Manager restart")
	}

	// Insert two more distinct bind IPs with maxBindCerts=2 -> bounded LRU/disk GC kicks in.
	if _, err := mgr2.certificateForBind("198.51.100.11"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(15 * time.Millisecond)
	if _, err := mgr2.certificateForBind("198.51.100.12"); err != nil {
		t.Fatal(err)
	}
	mgr2.mu.Lock()
	memCount := len(mgr2.bindCerts)
	mgr2.mu.Unlock()
	if memCount > 2 {
		t.Fatalf("in-memory bindCerts exceeded limit 2: got %d", memCount)
	}
	entries, err := os.ReadDir(filepath.Join(dir, "pot-tls", bindCertsSubdir))
	if err != nil {
		t.Fatal(err)
	}
	crtCount := 0
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".crt") {
			crtCount++
		}
	}
	if crtCount > 2 {
		t.Fatalf("persisted bind cert count exceeded limit 2: got %d", crtCount)
	}
}
