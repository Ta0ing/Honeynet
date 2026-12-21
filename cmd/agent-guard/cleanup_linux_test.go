//go:build linux

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/honeynet/honeynet/internal/agent/darkip"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"golang.org/x/sys/unix"
)

func TestCleanupDarkIPStateClearsManifestAndUsesRTTableLocalProto190(t *testing.T) {
	if darkip.RouteTableID != unix.RT_TABLE_LOCAL || darkip.RouteProtoID != 190 {
		t.Fatalf("unexpected darkip constants: table=%d proto=%d", darkip.RouteTableID, darkip.RouteProtoID)
	}
	if darkip.LegacyRouteTableID != 190 || darkip.LegacyRulePriority != 19000 {
		t.Fatalf("unexpected legacy constants: table=%d rule=%d", darkip.LegacyRouteTableID, darkip.LegacyRulePriority)
	}

	// Empty state dir is a safe no-op.
	cleanupDarkIPState("")

	dir := t.TempDir()
	manifestPath := filepath.Join(dir, "darkip-leases.json")
	seed := darkip.Manifest{
		Revision: 9,
		Entries: []darkip.ManifestEntry{
			{
				LeaseID: "lease-local",
				CIDR:    "198.51.100.42/32",
				Mode:    protocol.DarkIPModeL3Sinkhole,
				TableID: darkip.RouteTableID,
				ProtoID: darkip.RouteProtoID,
			},
			{
				LeaseID: "lease-legacy",
				CIDR:    "198.51.100.43/32",
				Mode:    protocol.DarkIPModeL3Sinkhole,
				TableID: darkip.LegacyRouteTableID,
				ProtoID: darkip.RouteProtoID,
			},
		},
	}
	data, err := json.Marshal(seed)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifestPath, data, 0600); err != nil {
		t.Fatal(err)
	}

	cleanupDarkIPState(dir)

	afterRaw, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	var after darkip.Manifest
	if err := json.Unmarshal(afterRaw, &after); err != nil {
		t.Fatal(err)
	}
	if after.Revision != 9 || len(after.Entries) != 0 {
		t.Fatalf("expected cleared manifest entries preserving revision 9, got %+v", after)
	}
}
