package threatintel

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFullFeedAdmission(t *testing.T) {
	now := time.Now()
	full := Status{Loaded: true, RecordCount: fullFeedRecords, DatabaseUpdated: &now}
	for _, tc := range []struct {
		name         string
		previous     Status
		count        int
		export       time.Time
		allowLimited bool
		accept       bool
	}{
		{"first install sample", Status{}, 2, now, false, false},
		{"first complete feed", Status{}, fullFeedRecords, now, false, true},
		{"one under baseline", full, fullFeedRecords - 1, now, true, false},
		{"equal count and time", full, fullFeedRecords, now, false, true},
		{"older", full, fullFeedRecords + 1, now.Add(-time.Minute), false, false},
		{"undated", full, fullFeedRecords + 1, time.Time{}, false, false},
		{"future", full, fullFeedRecords, now.Add(72 * time.Hour), false, false},
		{"isolated sample", Status{}, 2, now, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateCandidate(tc.previous, tc.count, tc.export, tc.allowLimited); (err == nil) != tc.accept {
				t.Fatalf("unexpected candidate result: %v", err)
			}
		})
	}
}

func TestSampleIsolationAndMetadataBinding(t *testing.T) {
	const password = "isolated-test"
	data := testDatabaseBytes(t, databaseHeader{StreamMode: true}, map[string]Result{
		md5Hex("192.0.2.7"): {Level: 1}, md5Hex("2001:db8::7"): {Level: 2},
	})
	archive := encryptedTestZIP(t, password, data)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(archive) }))
	defer server.Close()
	path := filepath.Join(t.TempDir(), "test.db")
	cfg := Config{Enabled: true, DatabasePath: path, DownloadURL: server.URL + "/share-id", HTTPClient: server.Client(), ArchivePassword: password}
	open := func() *Manager {
		t.Helper()
		m, err := NewManager(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	m := open()
	if err := m.Update(t.Context()); err == nil || !strings.Contains(err.Error(), "100000") || m.Status().Loaded || m.Status().LastSuccessfulAt != nil {
		t.Fatalf("unexpected sample admission: %v %+v", err, m.Status())
	}
	if files, err := os.ReadDir(filepath.Dir(path)); err != nil || len(files) != 0 {
		t.Fatalf("sample left files on disk: %v, %v", files, err)
	}
	cfg.AllowLimitedFeed = true
	m = open()
	if err := m.Update(t.Context()); err != nil {
		t.Fatal(err)
	}
	cfg.AllowLimitedFeed = false
	m = open()
	status := m.Status()
	if !status.Loaded || !status.Limited || !status.MetadataVerified || status.RecordCount != 2 || status.DatabaseSHA256 != fmt.Sprintf("%x", sha256.Sum256(data)) ||
		status.DatabaseUpdated == nil || status.InstalledAt == nil || status.LastSuccessfulAt == nil {
		t.Fatalf("bad post-restart status: %+v", status)
	}
	for _, ip := range []string{"::ffff:192.0.2.7", "2001:0db8:0:0::7"} {
		if _, ok := m.Lookup(ip); !ok {
			t.Fatalf("lookup %s missing", ip)
		}
	}
	// A complete record boundary still passes GCM. Only the digest reveals
	// that this is no longer the database installed alongside the metadata.
	writeTestDatabase(t, path, databaseHeader{StreamMode: true}, map[string]Result{md5Hex("192.0.2.7"): {Level: 1}})
	m = open()
	if m.Status().Loaded || m.Status().MetadataVerified || !strings.Contains(m.Status().LastError, "SHA-256") {
		t.Fatalf("mismatched database accepted: %+v", m.Status())
	}
}

func TestUpdateRollsBackWhenMetadataCannotBeSaved(t *testing.T) {
	const password = "fixture-secret"
	path := filepath.Join(t.TempDir(), "private-path.db")
	old := testDatabaseBytes(t, databaseHeader{StreamMode: true}, map[string]Result{md5Hex("192.0.2.8"): {Level: 1}})
	if err := os.WriteFile(path, old, 0600); err != nil {
		t.Fatal(err)
	}
	archive := encryptedTestZIP(t, password, testDatabaseBytes(t, databaseHeader{StreamMode: true}, map[string]Result{md5Hex("192.0.2.8"): {Level: 3}}))
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(archive) }))
	defer server.Close()
	m, err := NewManager(Config{Enabled: true, DatabasePath: path, DownloadURL: server.URL + "/private-share", ArchivePassword: password, HTTPClient: server.Client(), AllowLimitedFeed: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path+".meta.json", 0700); err != nil {
		t.Fatal(err)
	}
	if err = m.Update(t.Context()); err == nil {
		t.Fatal("metadata failure was ignored")
	}
	s := m.Status()
	result, ok := m.Lookup("192.0.2.8")
	onDisk, readErr := os.ReadFile(path)
	if !ok || result.Level != 1 || !s.Loaded || s.MetadataVerified || s.LastSuccessfulAt != nil || readErr != nil || !bytes.Equal(old, onDisk) {
		t.Fatalf("lost previous feed: %v %+v", readErr, s)
	}
	payload, _ := json.Marshal(s)
	for _, secret := range []string{password, "private-path", "private-share", server.URL} {
		if strings.Contains(err.Error(), secret) || bytes.Contains(payload, []byte(secret)) {
			t.Fatal("private configuration exposed")
		}
	}
}

func TestRejectsTruncatedEncryptedPayload(t *testing.T) {
	data := testDatabaseBytes(t, databaseHeader{StreamMode: true}, map[string]Result{md5Hex("192.0.2.7"): {Level: 1}})
	path := filepath.Join(t.TempDir(), "test.db")
	if err := os.WriteFile(path, append(data, 0, 0, 0, 64), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("missing encrypted payload accepted as EOF")
	}
}

func TestRedirectDoesNotDisclosePrivateLink(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/private" {
			http.Redirect(w, r, "/download", http.StatusFound)
			return
		}
		if r.Referer() != "" {
			t.Error("download endpoint received a private referrer")
		}
		_, _ = w.Write([]byte("test"))
	}))
	defer server.Close()
	m, err := NewManager(Config{DownloadURL: server.URL + "/private?token=test", HTTPClient: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	var body bytes.Buffer
	if err := m.download(t.Context(), &body); err != nil || body.String() != "test" {
		t.Fatalf("download failed: %v", err)
	}
}

func TestArchiveRequiresPasswordAndUniqueMetadata(t *testing.T) {
	for _, tc := range []struct {
		name   string
		names  []string
		reason string
	}{
		{"plaintext", []string{"feed.db", "readme.txt"}, "not password protected"},
		{"ambiguous version", []string{"feed.db", "readme.txt", "README.TXT"}, "multiple metadata files"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			writer := zip.NewWriter(&buf)
			for _, name := range tc.names {
				w, err := writer.Create(name)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = w.Write([]byte("placeholder")); err != nil {
					t.Fatal(err)
				}
			}
			if err := writer.Close(); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "feed.zip")
			if err := os.WriteFile(path, buf.Bytes(), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := extractDatabaseArchive(path, "fixture", io.Discard); err == nil || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("unexpected archive result: %v", err)
			}
		})
	}
}
