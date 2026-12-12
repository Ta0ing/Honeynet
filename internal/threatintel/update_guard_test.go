package threatintel

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDownloaderRetainsFullerAndNewerData(t *testing.T) {
	const pw = "local-fixture"
	current := map[string]Result{
		md5Hex("192.0.2.17"): {Level: 3},
		md5Hex("192.0.2.18"): {Level: 2},
		md5Hex("192.0.2.19"): {Level: 1},
	}
	candidate := encryptedTestZIP(t, pw, testDatabaseBytes(t, databaseHeader{StreamMode: true}, map[string]Result{md5Hex("192.0.2.1"): {Level: 2}}))
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(candidate) }))
	defer srv.Close()
	cfg := Config{Enabled: true, DatabasePath: filepath.Join(t.TempDir(), "db"), DownloadURL: srv.URL + "/private-share-id", ArchivePassword: pw, HTTPClient: srv.Client()}
	writeTestDatabase(t, cfg.DatabasePath, databaseHeader{StreamMode: true}, current)
	if err := writeMetadata(cfg.DatabasePath+".meta.json", metadata{SourceUpdatedAt: time.Date(2026, 8, 20, 8, 0, 0, 0, time.UTC)}); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(cfg.DatabasePath)
	if err != nil {
		t.Fatal(err)
	}
	check := func(msg string) {
		t.Helper()
		m, err := NewManager(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err = m.Update(t.Context()); err == nil || !strings.Contains(err.Error(), msg) {
			t.Fatalf("unexpected result: %v", err)
		}
		v, ok := m.Lookup("192.0.2.17")
		if !ok || v.Level != 3 || !m.Status().Loaded || !m.Status().Limited || m.Status().RecordCount != 3 || m.Status().LastSuccessfulAt != nil {
			t.Fatal("old feed unavailable")
		}
		data, err := os.ReadFile(cfg.DatabasePath)
		if err != nil || !bytes.Equal(original, data) {
			t.Fatal("old file changed")
		}
	}
	check("降幅")
	candidate = encryptedTestZIP(t, pw, testDatabaseBytes(t, databaseHeader{StreamMode: true}, current))
	check("早于当前版本")
	srv.Close()
	check("下载情报库失败")
}

type failedTransport struct{}

func (failedTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("remote internal error")
}
func TestDownloadErrorsKeepShareURLPrivate(t *testing.T) {
	const secret = "private-share-id"
	m, err := NewManager(Config{Enabled: true, DatabasePath: filepath.Join(t.TempDir(), "db"), DownloadURL: "https://example.invalid/" + secret, ArchivePassword: "fixture", HTTPClient: &http.Client{Transport: failedTransport{}}})
	if err != nil {
		t.Fatal(err)
	}
	err = m.Update(t.Context())
	if err == nil || strings.Contains(m.Status().LastError, secret) || strings.Contains(err.Error(), secret) || strings.Contains(m.Status().LastError, "remote internal") {
		t.Fatal("download leaked private data")
	}
}
