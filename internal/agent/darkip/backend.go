package darkip

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

const (
	// Dedicated Linux routing table, protocol marker, and policy rule priority.
	// Using a numeric table avoids mutating /etc/iproute2/rt_tables (read-only
	// under systemd ProtectSystem=strict), and RouteProtoID guarantees cleanup
	// only ever removes Honeynet-owned routes.
	RouteTableID = 190
	RouteProtoID = 190
	RulePriority = 19000

	manifestFilename = "darkip-leases.json"
)

var (
	ErrUnsupported      = errors.New("dark-IP mode is not supported on this Agent platform")
	ErrConflictDetected = errors.New("active host conflict detected on IP before binding")
)

// ConflictYieldEvent describes an immediate local L2 conflict yield.
type ConflictYieldEvent struct {
	LeaseID        string
	DomainID       string
	IP             string
	Mode           string
	Interface      string
	PeerMAC        string
	Trigger        string
	YieldLatencyMS int64
	At             time.Time
}

// ManifestEntry is persisted atomically before mutating OS network state so
// both Agent restarts and agent-guard crash cleanup know the exact owned set.
type ManifestEntry struct {
	LeaseID   string `json:"lease_id"`
	DomainID  string `json:"domain_id,omitempty"`
	CIDR      string `json:"cidr"`
	Mode      string `json:"mode"`
	Interface string `json:"interface,omitempty"`
	TableID   int    `json:"table_id,omitempty"`
	ProtoID   int    `json:"proto_id,omitempty"`
	ExpiresAt *int64 `json:"expires_at,omitempty"`
}

// Manifest stores the Agent's active Dark-IP ownership record.
type Manifest struct {
	Revision int64           `json:"revision"`
	Entries  []ManifestEntry `json:"entries"`
}

// Backend abstracts OS network operations so Manager lifecycle, guardrails,
// TTL expiry, and conflict yield are deterministically testable on all OSes.
type Backend interface {
	Capabilities() []string
	AddL3Sinkhole(prefix netip.Prefix) ([]string, error)
	DelL3Sinkhole(prefix netip.Prefix) error
	AddL2Claim(ctx context.Context, target protocol.DarkIPTarget, prefix netip.Prefix, onYield func(peerMAC, trigger string, latency time.Duration)) error
	DelL2Claim(iface string, prefix netip.Prefix) error
	FlushAll(manifest Manifest) error
}

// CleanupStateDir removes any leftover Honeynet-owned Dark-IP routes and L2
// addresses recorded in <stateDir>/darkip-leases.json. Called by agent-guard
// on startup and after unexpected Agent exit/crash.
func CleanupStateDir(stateDir string) error {
	path := filepath.Join(stateDir, manifestFilename)
	var manifest Manifest
	if raw, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(raw, &manifest)
	}
	backend := newPlatformBackend()
	err := backend.FlushAll(manifest)
	if len(manifest.Entries) > 0 {
		manifest.Entries = nil
		_ = writeManifestAtomic(path, manifest)
	}
	return err
}

func writeManifestAtomic(path string, manifest Manifest) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
