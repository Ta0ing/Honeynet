package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/honeynet/honeynet/internal/config"
	"github.com/honeynet/honeynet/internal/httpapi"
	"github.com/honeynet/honeynet/internal/store"
)

type backfillCLIOptions struct {
	ConfigPath string
	Since      string
	BatchSize  int
	DryRun     bool
	Rebuild    bool
}

func runBackfillCorrelationCLI(args []string) error {
	opts, err := parseBackfillFlags(args)
	if err != nil {
		return err
	}
	cfgPath := resolveBackfillConfigPath(opts.ConfigPath)
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	since, err := parseBackfillSince(opts.Since, time.Now().UTC())
	if err != nil {
		return err
	}
	db, err := store.Open(cfg)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	if sqlDB, dbErr := db.DB(); dbErr == nil {
		defer sqlDB.Close()
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	summary, err := httpapi.BackfillCorrelation(ctx, db, cfg, httpapi.BackfillOptions{
		Since:     since,
		BatchSize: opts.BatchSize,
		DryRun:    opts.DryRun,
		Rebuild:   opts.Rebuild,
	})
	if err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(summary)
}

func parseBackfillFlags(args []string) (backfillCLIOptions, error) {
	fs := flag.NewFlagSet("backfill-correlation", flag.ContinueOnError)
	var opts backfillCLIOptions
	fs.StringVar(&opts.ConfigPath, "config", "", "path to server YAML configuration (default /etc/honeynet/server.yaml or configs/server.example.yaml)")
	fs.StringVar(&opts.Since, "since", "", "optional RFC3339 timestamp or positive Go duration (e.g. 720h); default replays all events")
	fs.IntVar(&opts.BatchSize, "batch-size", httpapi.DefaultBackfillBatchSize, fmt.Sprintf("event batch size (1..%d)", httpapi.MaxBackfillBatchSize))
	fs.BoolVar(&opts.DryRun, "dry-run", false, "compute convergence summary without mutating the database")
	fs.BoolVar(&opts.Rebuild, "rebuild", false, "deterministically rebuild attack_episodes and attacker_dossiers inside a transaction while preserving promoted_incident links")
	if err := fs.Parse(args); err != nil {
		return backfillCLIOptions{}, err
	}
	if opts.BatchSize < 1 || opts.BatchSize > httpapi.MaxBackfillBatchSize {
		return backfillCLIOptions{}, fmt.Errorf("--batch-size must be between 1 and %d", httpapi.MaxBackfillBatchSize)
	}
	if opts.Rebuild && strings.TrimSpace(opts.Since) != "" {
		return backfillCLIOptions{}, fmt.Errorf("--rebuild cannot be combined with --since")
	}
	if _, err := parseBackfillSince(opts.Since, time.Now().UTC()); err != nil {
		return backfillCLIOptions{}, err
	}
	return opts, nil
}

func resolveBackfillConfigPath(explicit string) string {
	if trimmed := strings.TrimSpace(explicit); trimmed != "" {
		return trimmed
	}
	if envPath := strings.TrimSpace(os.Getenv("HONEYPOT_CONFIG")); envPath != "" {
		return envPath
	}
	for _, candidate := range []string{"/etc/honeynet/server.yaml", "configs/server.example.yaml"} {
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
	}
	return "/etc/honeynet/server.yaml"
}

func parseBackfillSince(raw string, now time.Time) (*time.Time, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	if t, err := time.Parse(time.RFC3339Nano, trimmed); err == nil {
		utc := t.UTC()
		return &utc, nil
	}
	if d, err := time.ParseDuration(trimmed); err == nil {
		if d <= 0 {
			return nil, fmt.Errorf("invalid --since duration %q: must be positive", raw)
		}
		since := now.UTC().Add(-d)
		return &since, nil
	}
	return nil, fmt.Errorf("invalid --since %q: expected RFC3339 timestamp or positive Go duration (e.g. 720h)", raw)
}
