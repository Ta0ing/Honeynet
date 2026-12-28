package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestParseBackfillSince(t *testing.T) {
	now := time.Date(2026, 12, 26, 6, 0, 0, 0, time.UTC)

	if got, err := parseBackfillSince("", now); err != nil || got != nil {
		t.Fatalf("empty since = (%v, %v), want (nil, nil)", got, err)
	}
	gotRFC, err := parseBackfillSince("2026-12-20T08:00:00+08:00", now)
	if err != nil || gotRFC == nil || !gotRFC.Equal(time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("RFC3339 since = (%v, %v)", gotRFC, err)
	}
	gotDur, err := parseBackfillSince("720h", now)
	if err != nil || gotDur == nil || !gotDur.Equal(now.Add(-720*time.Hour)) {
		t.Fatalf("duration since = (%v, %v)", gotDur, err)
	}
	for _, bad := range []string{"0s", "-10m", "not-a-time"} {
		if _, err := parseBackfillSince(bad, now); err == nil {
			t.Fatalf("expected error for invalid --since %q", bad)
		}
	}
}

func TestParseBackfillFlagsValidation(t *testing.T) {
	opts, err := parseBackfillFlags([]string{"--dry-run", "--since", "24h", "--batch-size", "2000"})
	if err != nil {
		t.Fatalf("valid flags failed: %v", err)
	}
	if !opts.DryRun || opts.Since != "24h" || opts.BatchSize != 2000 || opts.Rebuild {
		t.Fatalf("unexpected opts: %+v", opts)
	}

	defOpts, err := parseBackfillFlags(nil)
	if err != nil || defOpts.BatchSize != 500 || defOpts.DryRun || defOpts.Rebuild {
		t.Fatalf("unexpected default opts: %+v err=%v", defOpts, err)
	}

	for _, args := range [][]string{
		{"--batch-size", "0"},
		{"--batch-size", "2001"},
		{"--since", "24h", "--rebuild"},
		{"--since", "bogus"},
	} {
		if _, err := parseBackfillFlags(args); err == nil {
			t.Fatalf("expected error for args %v", args)
		}
	}
}

func TestResolveBackfillConfigPath(t *testing.T) {
	if got := resolveBackfillConfigPath("/tmp/custom.yaml"); got != "/tmp/custom.yaml" {
		t.Fatalf("explicit config = %q", got)
	}
	t.Setenv("HONEYPOT_CONFIG", "/tmp/env.yaml")
	if got := resolveBackfillConfigPath(""); got != "/tmp/env.yaml" {
		t.Fatalf("env config = %q", got)
	}
	t.Setenv("HONEYPOT_CONFIG", "")
	tmp := t.TempDir()
	origDir, _ := os.Getwd()
	if err := os.Chdir(tmp); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origDir) })
	if err := os.MkdirAll(filepath.Join(tmp, "configs"), 0o755); err != nil {
		t.Fatal(err)
	}
	example := filepath.Join(tmp, "configs", "server.example.yaml")
	if err := os.WriteFile(example, []byte("server:\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat("/etc/honeynet/server.yaml"); err != nil {
		if got := resolveBackfillConfigPath(""); got != "configs/server.example.yaml" {
			t.Fatalf("fallback config = %q, want configs/server.example.yaml", got)
		}
	}
}
