//go:build intelligence_integration

package threatintel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// Use the exact downloaded archive through the production updater, including
// TLS, ZipCrypto, CRC, GCM, activation and a cold restart. Never contact the
// publisher during the test. No production paths are updated.
func TestPublisherArchiveAgainstSDK(t *testing.T) {
	archive, password := os.Getenv("HONEYPOT_TEST_THREAT_INTEL_ARCHIVE"), os.Getenv("HONEYPOT_THREAT_INTEL_ARCHIVE_PASSWORD")
	if archive == "" || password == "" {
		t.Fatal("set HONEYPOT_TEST_THREAT_INTEL_ARCHIVE and HONEYPOT_THREAT_INTEL_ARCHIVE_PASSWORD")
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.ServeFile(w, r, archive) }))
	defer srv.Close()
	cfg := Config{Enabled: true, DatabasePath: filepath.Join(t.TempDir(), "intelligence.db"), DownloadURL: srv.URL, ArchivePassword: password, HTTPClient: srv.Client()}
	m, err := NewManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err = m.Update(t.Context()); err != nil {
		t.Fatal(err)
	}
	fresh, err := NewManager(Config{Enabled: true, DatabasePath: cfg.DatabasePath})
	if err != nil {
		t.Fatal(err)
	}
	status := fresh.Status()
	if !status.Loaded || status.RecordCount != m.Status().RecordCount || status.DatabaseUpdated == nil || status.Limited != (status.RecordCount < fullFeedRecords) {
		t.Fatal("installed feed did not survive restart")
	}
	t.Logf("records=%d limited=%v export=%s", status.RecordCount, status.Limited, status.DatabaseUpdated.Format("2006-01-02 15:04"))
	checkSDK(t, fresh.database.Load(), []string{"13.196.249.206", "62.210.142.161", "192.0.2.254", "2001:db8::1"})
}

func TestSyntheticSDKHits(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fixture.db")
	ips := []string{"192.0.2.10", "2001:db8::42"}
	data := make(map[string]Result)
	for i, ip := range ips {
		data[md5Hex(ip+"_a")] = Result{Level: i + 1, Labels: []string{"Fixture"}, Behaviors: []string{"Synthetic"}}
	}
	writeTestDatabase(t, path, databaseHeader{StreamMode: true, SlowMode: true, SlowModeKeySize: 1}, data)
	db, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	checkSDK(t, db, ips)
}

func checkSDK(t *testing.T, d *Database, ips []string) {
	t.Helper()
	var reference struct {
		Stats struct {
			Total  int  `json:"total_items"`
			Stream bool `json:"stream_mode"`
			Slow   bool `json:"slow_mode"`
			Size   int  `json:"slow_mode_key_size"`
		}
		Matches []*Result
		Digest  string
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	args := append([]string{"testdata/reference.py", d.Path()}, ips...)
	cmd := exec.CommandContext(ctx, "python3", args...)
	// The reference only needs the extracted database, never the ZIP password.
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"), "PYTHONPATH=" + os.Getenv("PYTHONPATH"), "PYTHONDONTWRITEBYTECODE=1"}
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("Python reference failed (install intelligence-db 1.0.2 and cryptography): %v", err)
	}
	if err = json.Unmarshal(out, &reference); err != nil {
		t.Fatal(err)
	}
	s := reference.Stats
	if s.Total != d.Count() || s.Slow != d.SlowMode() || s.Size != d.SlowKeySize() || !s.Stream || len(reference.Matches) != len(ips) {
		t.Fatal("Go metadata differs from SDK")
	}
	sum := sha256.New()
	for _, key := range slices.Sorted(maps.Keys(d.items)) {
		row := d.items[key]
		sum.Write([]byte(key))
		sum.Write([]byte{byte(row.Level)})
		for _, labels := range [][]string{row.Labels, row.Behaviors} {
			sum.Write([]byte{byte(len(labels))})
			for _, v := range labels {
				sum.Write([]byte{byte(len(v))})
				sum.Write([]byte(v))
			}
		}
	}
	if hex.EncodeToString(sum.Sum(nil)) != reference.Digest {
		t.Fatal("SDK index or projected data differ")
	}
	hits := 0
	for i, ip := range ips {
		got, ok := d.Lookup(ip)
		want := reference.Matches[i]
		if ok != (want != nil) || ok && (got.Level != want.Level || !slices.Equal(got.Labels, want.Labels) || !slices.Equal(got.Behaviors, want.Behaviors)) {
			t.Fatalf("lookup %d differs from SDK", i)
		}
		if ok {
			hits++
		}
	}
	t.Logf("verified %d projected rows, %d queries, %d hits", s.Total, len(ips), hits)
}
