//go:build intelligence_integration

package threatintel

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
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
	hits := publisherHits(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.ServeFile(w, r, archive) }))
	defer srv.Close()
	cfg := Config{Enabled: true, DatabasePath: filepath.Join(t.TempDir(), "intelligence.db"), DownloadURL: srv.URL, ArchivePassword: password, HTTPClient: srv.Client(), AllowLimitedFeed: true}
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
	if !status.Loaded || !status.MetadataVerified || status.DatabaseSHA256 != m.Status().DatabaseSHA256 ||
		status.RecordCount != m.Status().RecordCount || status.DatabaseUpdated == nil || status.Limited != (status.RecordCount < fullFeedRecords) {
		t.Fatal("installed feed did not survive restart")
	}
	t.Logf("records=%d limited=%v export=%s", status.RecordCount, status.Limited, status.DatabaseUpdated.Format("2006-01-02 15:04"))
	db := fresh.database.Load()
	if !publisherHitsMatch(db, hits) {
		t.Fatal("reloaded archive missed a known hit or returned an unexpected result")
	}
	checkSDK(t, db, []string{hits[0].ip, hits[1].ip, publisherMiss, "2001:db8::1"})
	if status.Limited {
		cfg.AllowLimitedFeed = false
		cfg.DatabasePath = filepath.Join(t.TempDir(), "server.db")
		server, err := NewManager(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err = server.Update(t.Context()); err == nil || !strings.Contains(err.Error(), "低于完整库验收基线") || server.Status().Loaded {
			t.Fatalf("unexpected result for undersized archive with Server settings: %v", err)
		}
		t.Log("Server rejected the limited archive on first install")
	}
}

// Exercise the actual Server threshold without a licensed data dump.
func TestSyntheticFullFeedDowngrade(t *testing.T) {
	const password = "synthetic"
	archive := filepath.Join(t.TempDir(), "offline.zip")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.ServeFile(w, r, archive) }))
	defer srv.Close()
	cfg := Config{Enabled: true, DatabasePath: filepath.Join(t.TempDir(), "intel.db"), DownloadURL: srv.URL, HTTPClient: srv.Client(), ArchivePassword: password}
	m, err := NewManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	items := make(map[string]Result, fullFeedRecords)
	for i := 0; i < fullFeedRecords-2; i++ {
		items[md5Hex(fmt.Sprintf("synthetic-index-%d", i))] = Result{Level: 1}
	}
	items[md5Hex("192.0.2.10")] = Result{Level: 2}
	items[md5Hex("2001:db8::42")] = Result{Level: 3}
	update := func() error {
		data := testDatabaseBytes(t, databaseHeader{StreamMode: true}, items)
		if err := os.WriteFile(archive, encryptedTestZIP(t, password, data), 0600); err != nil {
			t.Fatal(err)
		}
		return m.Update(t.Context())
	}
	if err := update(); err != nil {
		t.Fatal(err)
	}
	before := m.Status()
	if before.Limited || !before.MetadataVerified || before.RecordCount != fullFeedRecords {
		t.Fatalf("unexpected full data status: %+v", before)
	}
	delete(items, md5Hex("2001:db8::42"))
	if err := update(); err == nil || !strings.Contains(err.Error(), "低于完整库验收基线") {
		t.Fatalf("unexpected downgrade result: %v", err)
	}
	restarted, err := NewManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, manager := range []*Manager{m, restarted} {
		status := manager.Status()
		if !status.Loaded || !status.MetadataVerified || status.DatabaseSHA256 != before.DatabaseSHA256 || status.RecordCount != before.RecordCount {
			t.Fatalf("lost complete feed: %+v", status)
		}
		for _, ip := range []string{"192.0.2.10", "2001:db8::42"} {
			if _, ok := manager.Lookup(ip); !ok {
				t.Fatalf("lost IP %s", ip)
			}
		}
	}
	t.Logf("preserved %d synthetic rows after rejecting %d, including cold restart", before.RecordCount, len(items))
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
	input, err := json.Marshal(map[string]any{"database": d.Path(), "queries": ips})
	if err != nil {
		t.Fatal("cannot encode SDK input")
	}
	cmd := exec.CommandContext(ctx, "python3", "testdata/reference.py")
	cmd.Stdin = bytes.NewReader(input)
	// The reference only needs the extracted database, never the ZIP password.
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"), "PYTHONPATH=" + os.Getenv("PYTHONPATH"), "PYTHONDONTWRITEBYTECODE=1"}
	out, err := cmd.Output()
	if err != nil {
		t.Fatal("Python reference failed (requires intelligence-db 1.0.2 and cryptography)")
	}
	if err = json.Unmarshal(out, &reference); err != nil {
		t.Fatal("invalid SDK response")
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
