package main

import (
	"archive/zip"
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWebCloneCLIArchiveAndReadinessHelper(t *testing.T) {
	dir := t.TempDir()
	zipPath := filepath.Join(dir, "portal.zip")
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	f, _ := zw.Create("index.html")
	_, _ = f.Write([]byte(`<!doctype html><html><body><form action="/login" method="post"><input name="u"><input type="password" name="p"></form></body></html>`))
	_ = zw.Close()
	if err := os.WriteFile(zipPath, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(dir, "out.tar.zst")
	res, err := executeWebCloneCLI(context.Background(), webcloneCLIOptions{
		Archive: zipPath,
		Name:    "cli-portal",
		Out:     outPath,
	})
	if err != nil {
		t.Fatalf("executeWebCloneCLI: %v", err)
	}
	if res.Name != "cli-portal" || res.SHA256 == "" || res.FileCount < 1 {
		t.Fatalf("unexpected webclone result: %+v", res)
	}
	if _, err := os.Stat(outPath); err != nil {
		t.Fatalf("expected output bundle at %s: %v", outPath, err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	if err := waitForContinuousReadiness(context.Background(), srv.URL+"/healthz", false, 3*time.Second, 600*time.Millisecond); err != nil {
		t.Fatalf("waitForContinuousReadiness: %v", err)
	}
}
