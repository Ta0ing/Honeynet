package response

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

const (
	// NftTableName is the isolated Linux nftables inet table exclusively owned
	// by Honeynet active response. System tables and iptables are never touched.
	NftTableName = "honeynet_guard_response"

	// PfAnchorName is the isolated macOS pf anchor exclusively owned by Honeynet.
	PfAnchorName = "com.honeynet.response"

	// ManifestFilename records desired response leases atomically before mutating
	// kernel firewall state so agent-guard can recover cleanly from SIGKILL.
	ManifestFilename = "response-leases.json"

	// PCAPTempDirName holds bounded temporary attacker PCAP captures inside
	// <stateDir> so crash recovery can sweep orphaned partial captures.
	PCAPTempDirName = "pcap-tmp"

	MinTTLSeconds       = protocol.ResponseMinTTLSeconds
	MaxTTLSeconds       = protocol.ResponseMaxTTLSeconds
	MinPCAPSeconds      = protocol.ResponsePCAPMinSeconds
	MaxPCAPSeconds      = protocol.ResponsePCAPMaxSeconds
	MaxPCAPBytes        = protocol.ResponsePCAPMaxBytes
	DefaultControlPort  = uint16(8443)
)

var (
	ErrUnsupported      = errors.New("active response backend is not supported on this platform")
	ErrProtectedAddress = errors.New("attacker IP overlaps protected bypass address")
	ErrInvalidHostIP    = errors.New("attacker IP must be a single canonical unicast host IP (/32 or /128)")
	ErrInvalidTTL       = errors.New("response lease TTL outside allowed bounds")
)

// ManifestEntry records one persisted active-response lease.
type ManifestEntry struct {
	LeaseID         string `json:"lease_id"`
	NetworkDomainID string `json:"network_domain_id,omitempty"`
	EpisodeID       string `json:"episode_id,omitempty"`
	AttackerIP      string `json:"attacker_ip"`
	Action          string `json:"action"`
	RatePerSec      int    `json:"rate_per_sec,omitempty"`
	Burst           int    `json:"burst,omitempty"`
	PCAPMaxBytes    int64  `json:"pcap_max_bytes,omitempty"`
	ExpiresAtUnix   int64  `json:"expires_at"`
}

// Manifest is atomically written to <stateDir>/response-leases.json (0600)
// before any OS firewall mutation.
type Manifest struct {
	Revision       int64           `json:"revision"`
	ProtectedCIDRs []string        `json:"protected_cidrs,omitempty"`
	Entries        []ManifestEntry `json:"entries"`
}

// Backend abstracts platform firewall operations so Manager guardrails, TTL
// expiry, and receipt digests are deterministically testable on every OS.
type Backend interface {
	Capabilities() []string
	Reconcile(protected []netip.Prefix, active []protocol.ResponseLease, now time.Time) error
	FlushAll() error
}

// CleanupStateDir flushes the isolated Honeynet active-response firewall table,
// clears entries in <stateDir>/response-leases.json while preserving the highest
// seen revision, and removes stale <stateDir>/pcap-tmp files. Safe to invoke
// idempotently from agent-guard.
func CleanupStateDir(stateDir string) error {
	if stateDir == "" {
		return nil
	}
	path := filepath.Join(stateDir, ManifestFilename)
	var manifest Manifest
	if raw, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(raw, &manifest)
	}
	backend := newPlatformBackend()
	err := backend.FlushAll()
	if len(manifest.Entries) > 0 {
		manifest.Entries = nil
		if wErr := writeManifestAtomic(path, manifest); wErr != nil && err == nil {
			err = wErr
		}
	}
	if rmErr := cleanupPCAPTempDir(stateDir); rmErr != nil && err == nil {
		err = rmErr
	}
	return err
}

func cleanupPCAPTempDir(stateDir string) error {
	if strings.TrimSpace(stateDir) == "" {
		return nil
	}
	return os.RemoveAll(filepath.Join(stateDir, PCAPTempDirName))
}

// ParseCanonicalHostIP validates that raw represents strictly one canonical
// unicast host address (IPv4 /32 or IPv6 /128). Any broader CIDR prefix,
// loopback, link-local, multicast, unspecified, zone ID, or IPv4-mapped IPv6
// address is rejected fail-closed.
func ParseCanonicalHostIP(raw string) (netip.Addr, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Addr{}, ErrInvalidHostIP
	}
	var addr netip.Addr
	if strings.Contains(s, "/") {
		pfx, err := netip.ParsePrefix(s)
		if err != nil || !pfx.IsValid() || pfx.Addr().Zone() != "" || pfx.Addr().Is4In6() {
			return netip.Addr{}, fmt.Errorf("%w: %q", ErrInvalidHostIP, raw)
		}
		if !pfx.IsSingleIP() {
			return netip.Addr{}, fmt.Errorf("%w: prefix %q broader than single host", ErrInvalidHostIP, raw)
		}
		addr = pfx.Addr()
	} else {
		parsed, err := netip.ParseAddr(s)
		if err != nil || !parsed.IsValid() || parsed.Zone() != "" || parsed.Is4In6() {
			return netip.Addr{}, fmt.Errorf("%w: %q", ErrInvalidHostIP, raw)
		}
		addr = parsed
	}
	if addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
		return netip.Addr{}, fmt.Errorf("%w: reserved/local address %s", ErrInvalidHostIP, addr)
	}
	return addr, nil
}

func parseProtectedCIDRs(rawList []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(rawList))
	for _, raw := range rawList {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if pfx, err := netip.ParsePrefix(raw); err == nil {
			if pfx.Addr().Is4In6() {
				continue
			}
			out = append(out, pfx.Masked())
			continue
		}
		if addr, err := netip.ParseAddr(raw); err == nil && addr.IsValid() && addr.Zone() == "" {
			addr = addr.Unmap()
			out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
			continue
		}
		return nil, fmt.Errorf("invalid protected CIDR %q", raw)
	}
	return out, nil
}

func defaultDNSServers() []netip.Addr {
	return parseResolvConfNameservers("/etc/resolv.conf")
}

func parseResolvConfNameservers(path string) []netip.Addr {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []netip.Addr
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if idx := strings.IndexAny(line, "#;"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		if addr, err := netip.ParseAddr(fields[1]); err == nil && addr.IsValid() {
			out = append(out, addr.Unmap().WithZone(""))
		}
	}
	return out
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
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if err := f.Chmod(0600); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}
