package response

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/honeynet/honeynet/internal/agent/netinfo"
	"github.com/honeynet/honeynet/internal/agent/protocol"
)

// PCAPUploadFunc receives a completed bounded attacker-scoped libpcap stream
// along with its SHA-256 hex digest for upload into the HNVAULT1 artifact vault.
type PCAPUploadFunc func(ctx context.Context, lease protocol.ResponseLease, sha256Hex string, r io.Reader) error

// PCAPCaptureFunc runs a single attacker-scoped capture into dst (testable hook).
type PCAPCaptureFunc func(ctx context.Context, attackerIP netip.Addr, excludeControlPort uint16, maxBytes int64, dst io.Writer) error

// ManagerOptions configures optional overrides for tests and runtime wiring.
type ManagerOptions struct {
	Backend            Backend
	HostAddrs          func() []netip.Addr
	DNSServers         func() []netip.Addr
	Now                func() time.Time
	ServerPeerIP       string
	ExcludeControlPort uint16
	PCAPUpload         PCAPUploadFunc
	PCAPCapture        PCAPCaptureFunc
	OnReceipt          func(protocol.ResponseReceipt)
}

type activeCapture struct {
	lease  protocol.ResponseLease
	cancel context.CancelFunc
	done   chan struct{}
}

// Manager reconciles Server-issued cmd.response.apply snapshots mirroring
// darkip.Manager: atomic pre-mutation manifest persistence, strict /32 & /128
// single-host validation, bounded TTL enforcement, auto-merged protected bypass
// set (local host/gateway, DNS servers, active :8443 peer), canonical SHA-256
// receipt digests, 5s TTL reaping, KillSwitch instant flush, and pure-Go cBPF
// ring-PCAP capture orchestration.
type Manager struct {
	mu           sync.RWMutex
	nodeID       string
	stateDir     string
	manifestPath string
	backend      Backend
	hostAddrs    func() []netip.Addr
	dnsServers   func() []netip.Addr
	now          func() time.Time
	serverPeer   netip.Addr
	controlPort  uint16
	pcapUpload   PCAPUploadFunc
	pcapCapture  PCAPCaptureFunc
	onReceipt    func(protocol.ResponseReceipt)

	revision     int64
	protected    []netip.Prefix
	leases       map[string]protocol.ResponseLease
	captures     map[string]*activeCapture
	pcapSHAs     map[string]string
	shuttingDown bool

	reaperWG sync.WaitGroup
	stopCh   chan struct{}
	stopOnce sync.Once
}

// New initializes a response Manager backed by the current OS platform backend.
func New(stateDir, nodeID string, opts ManagerOptions) (*Manager, error) {
	backend := opts.Backend
	if backend == nil {
		backend = newPlatformBackend()
	}
	hostAddrs := opts.HostAddrs
	if hostAddrs == nil {
		hostAddrs = netinfo.HostProtectedAddrs
	}
	dnsServers := opts.DNSServers
	if dnsServers == nil {
		dnsServers = defaultDNSServers
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	controlPort := opts.ExcludeControlPort
	if controlPort == 0 {
		controlPort = DefaultControlPort
	}
	pcapCapture := opts.PCAPCapture
	if pcapCapture == nil {
		pcapCapture = captureAttackerPCAP
	}

	stateDir = strings.TrimSpace(stateDir)
	m := &Manager{
		nodeID:       nodeID,
		stateDir:     stateDir,
		manifestPath: filepath.Join(stateDir, ManifestFilename),
		backend:      backend,
		hostAddrs:    hostAddrs,
		dnsServers:   dnsServers,
		now:          nowFn,
		controlPort:  controlPort,
		pcapUpload:   opts.PCAPUpload,
		pcapCapture:  pcapCapture,
		onReceipt:    opts.OnReceipt,
		leases:       make(map[string]protocol.ResponseLease),
		captures:     make(map[string]*activeCapture),
		pcapSHAs:     make(map[string]string),
		stopCh:       make(chan struct{}),
	}
	if opts.ServerPeerIP != "" {
		m.SetServerPeerIP(opts.ServerPeerIP)
	}
	if err := m.cleanupPriorManifest(); err != nil {
		return nil, err
	}
	return m, nil
}

// SetServerPeerIP updates the active :8443 Server peer IP merged into the
// highest-priority kernel bypass set.
func (m *Manager) SetServerPeerIP(raw string) {
	addr, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(raw), "[]"))
	if err != nil || !addr.IsValid() {
		return
	}
	m.mu.Lock()
	m.serverPeer = addr.Unmap().WithZone("")
	m.mu.Unlock()
}

// Start runs the 5s background TTL reaper until ctx is cancelled or Shutdown runs.
func (m *Manager) Start(ctx context.Context) {
	m.reaperWG.Add(1)
	go func() {
		defer m.reaperWG.Done()
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-m.stopCh:
				return
			case <-ticker.C:
				m.reapExpired()
			}
		}
	}()
}

// Capabilities reports the truthful active-response capabilities on this node.
func (m *Manager) Capabilities() []string {
	caps := append([]string(nil), m.backend.Capabilities()...)
	if pcapCaptureSupported() && !slices.Contains(caps, protocol.ResponsePCAPCapability) {
		caps = append(caps, protocol.ResponsePCAPCapability)
	}
	return caps
}

// Revision returns the highest applied response revision.
func (m *Manager) Revision() int64 {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.revision
}

// ProtectedPrefixes returns the currently merged protected CIDR bypass list.
func (m *Manager) ProtectedPrefixes() []netip.Prefix {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return append([]netip.Prefix(nil), m.protected...)
}

// Apply reconciles a full cmd.response.apply snapshot and returns a signed
// canonical SHA-256 ResponseReceipt.
func (m *Manager) Apply(ctx context.Context, cmd protocol.ResponseApply) protocol.ResponseReceipt {
	m.mu.Lock()
	defer m.mu.Unlock()

	receipt := protocol.ResponseReceipt{
		NodeID:          m.nodeID,
		AppliedRevision: cmd.Revision,
		ActiveLeaseIDs:  []string{},
		Status:          protocol.ResponseStatusError,
	}
	if cmd.NodeID != "" && cmd.NodeID != m.nodeID {
		receipt.Error = "response snapshot node_id mismatch"
		return receipt
	}
	if m.shuttingDown {
		receipt.Error = "response manager is shutting down"
		return receipt
	}
	if cmd.Revision < 0 || (cmd.Revision > 0 && cmd.Revision < m.revision) {
		receipt.Error = "stale response revision"
		return receipt
	}

	if cmd.KillSwitch {
		return m.killSwitchLocked(cmd.Revision)
	}

	protected, err := m.buildMergedProtectedLocked(cmd.ProtectedCIDRs)
	if err != nil {
		receipt.Error = err.Error()
		return receipt
	}

	now := m.now()
	desired := make(map[string]protocol.ResponseLease, len(cmd.Leases))
	active := make([]protocol.ResponseLease, 0, len(cmd.Leases))
	bypassed := false
	var firstErr string

	for _, lease := range cmd.Leases {
		lease.LeaseID = strings.TrimSpace(lease.LeaseID)
		if lease.LeaseID == "" {
			receipt.Error = "missing response lease_id"
			return receipt
		}
		if _, dup := desired[lease.LeaseID]; dup {
			receipt.Error = "duplicate response lease_id: " + lease.LeaseID
			return receipt
		}
		desired[lease.LeaseID] = lease

		canonIP, ipErr := ParseCanonicalHostIP(lease.AttackerIP)
		if ipErr != nil {
			firstErr = appendErr(firstErr, fmt.Sprintf("lease %s: %v", lease.LeaseID, ipErr))
			continue
		}
		lease.AttackerIP = canonIP.String()

		// Enforce highest-priority protected bypass set before any OS mutation.
		if isProtectedIP(canonIP, protected) {
			bypassed = true
			continue
		}

		// Skip already-expired leases; enforce mandatory bounded TTL for active leases.
		rem := lease.ExpiresAtUnix - now.Unix()
		if rem <= 0 {
			continue
		}
		if err := validateLeaseActionAndTTL(&lease, rem); err != nil {
			firstErr = appendErr(firstErr, fmt.Sprintf("lease %s: %v", lease.LeaseID, err))
			continue
		}
		active = append(active, lease)
	}

	// Atomically persist response-leases.json (0600) BEFORE mutating kernel state.
	prevLeases := m.leases
	nextMap := make(map[string]protocol.ResponseLease, len(active))
	for _, l := range active {
		nextMap[l.LeaseID] = l
	}
	manifest := buildManifest(cmd.Revision, protected, active)
	if err := writeManifestAtomic(m.manifestPath, manifest); err != nil {
		receipt.Error = "persist response manifest: " + err.Error()
		return receipt
	}

	// Reconcile firewall backend with block_ingress + rate_limit leases.
	fwActive := filterFirewallLeases(active)
	if err := m.backend.Reconcile(protected, fwActive, now); err != nil {
		// Roll back persisted manifest entries on hard backend error.
		_ = writeManifestAtomic(m.manifestPath, buildManifest(m.revision, m.protected, mapValues(prevLeases)))
		receipt.Error = err.Error()
		return receipt
	}

	// Reconcile attacker-scoped ring-PCAP capture goroutines.
	m.reconcileCapturesLocked(ctx, active, now)

	m.protected = protected
	m.leases = nextMap
	if cmd.Revision > m.revision {
		m.revision = cmd.Revision
	}

	activeIDs, digest := canonicalDigest(active)
	receipt.AppliedRevision = m.revision
	receipt.AppliedDigest = digest
	receipt.ActiveLeaseIDs = activeIDs
	if firstErr != "" {
		receipt.Status = protocol.ResponseStatusError
		receipt.Error = firstErr
	} else if bypassed {
		receipt.Status = protocol.ResponseStatusBypassedProtected
	} else {
		receipt.Status = protocol.ResponseStatusSynced
	}
	return receipt
}

// KillSwitch immediately cancels every capture, flushes the isolated firewall
// table, clears response-leases.json, and returns a synced receipt.
func (m *Manager) KillSwitch(revision int64) protocol.ResponseReceipt {
	m.mu.Lock()
	defer m.mu.Unlock()
	if revision < m.revision {
		revision = m.revision
	}
	return m.killSwitchLocked(revision)
}

func (m *Manager) killSwitchLocked(revision int64) protocol.ResponseReceipt {
	m.stopAllCapturesLocked()
	m.leases = make(map[string]protocol.ResponseLease)
	clear(m.pcapSHAs)
	if revision > m.revision {
		m.revision = revision
	}
	_ = writeManifestAtomic(m.manifestPath, Manifest{
		Revision:       m.revision,
		ProtectedCIDRs: prefixesToStrings(m.protected),
	})
	err := m.backend.FlushAll()
	activeIDs, digest := canonicalDigest(nil)
	rec := protocol.ResponseReceipt{
		NodeID:          m.nodeID,
		AppliedRevision: m.revision,
		AppliedDigest:   digest,
		ActiveLeaseIDs:  activeIDs,
		Status:          protocol.ResponseStatusSynced,
	}
	if err != nil {
		rec.Status = protocol.ResponseStatusError
		rec.Error = err.Error()
	}
	return rec
}

// Shutdown stops all captures, waits for the reaper and in-flight capture
// goroutines to exit (outside m.mu), flushes the isolated firewall table, and
// clears persisted manifest entries.
func (m *Manager) Shutdown() {
	m.stopOnce.Do(func() { close(m.stopCh) })
	m.mu.Lock()
	m.shuttingDown = true
	pending := m.stopAllCapturesLocked()
	m.leases = make(map[string]protocol.ResponseLease)
	clear(m.pcapSHAs)
	rev := m.revision
	prot := prefixesToStrings(m.protected)
	m.mu.Unlock()

	for _, done := range pending {
		<-done
	}
	m.reaperWG.Wait()

	_ = m.backend.FlushAll()
	_ = writeManifestAtomic(m.manifestPath, Manifest{
		Revision:       rev,
		ProtectedCIDRs: prot,
	})
}

func (m *Manager) reapExpired() {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	var remaining []protocol.ResponseLease
	changed := false
	for id, lease := range m.leases {
		if lease.ExpiresAtUnix <= now.Unix() {
			delete(m.leases, id)
			delete(m.pcapSHAs, id)
			if capState := m.captures[id]; capState != nil {
				capState.cancel()
				delete(m.captures, id)
			}
			changed = true
			continue
		}
		remaining = append(remaining, lease)
	}
	if !changed {
		return
	}
	_ = writeManifestAtomic(m.manifestPath, buildManifest(m.revision, m.protected, remaining))
	_ = m.backend.Reconcile(m.protected, filterFirewallLeases(remaining), now)
}

func (m *Manager) cleanupPriorManifest() error {
	_ = cleanupPCAPTempDir(m.stateDir)
	raw, err := os.ReadFile(m.manifestPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var prior Manifest
	if json.Unmarshal(raw, &prior) == nil {
		m.revision = prior.Revision
		if len(prior.Entries) > 0 {
			_ = m.backend.FlushAll()
			prior.Entries = nil
			_ = writeManifestAtomic(m.manifestPath, prior)
		}
	}
	return nil
}

func (m *Manager) buildMergedProtectedLocked(cmdCIDRs []string) ([]netip.Prefix, error) {
	parsed, err := parseProtectedCIDRs(cmdCIDRs)
	if err != nil {
		return nil, err
	}
	seen := make(map[netip.Prefix]struct{}, len(parsed))
	out := make([]netip.Prefix, 0, len(parsed)+8)
	addPrefix := func(pfx netip.Prefix) {
		pfx = pfx.Masked()
		if !pfx.IsValid() {
			return
		}
		if _, dup := seen[pfx]; !dup {
			seen[pfx] = struct{}{}
			out = append(out, pfx)
		}
	}
	addAddr := func(addr netip.Addr) {
		addr = addr.Unmap().WithZone("")
		if addr.IsValid() {
			addPrefix(netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	for _, pfx := range parsed {
		addPrefix(pfx)
	}
	if m.hostAddrs != nil {
		for _, addr := range m.hostAddrs() {
			addAddr(addr)
		}
	}
	if m.dnsServers != nil {
		for _, addr := range m.dnsServers() {
			addAddr(addr)
		}
	}
	if m.serverPeer.IsValid() {
		addAddr(m.serverPeer)
	}
	return out, nil
}

func (m *Manager) reconcileCapturesLocked(parentCtx context.Context, active []protocol.ResponseLease, now time.Time) {
	want := make(map[string]protocol.ResponseLease)
	for _, l := range active {
		if l.Action == protocol.ResponseActionCapturePCAP {
			want[l.LeaseID] = l
		}
	}
	for id, running := range m.captures {
		if next, ok := want[id]; !ok || next.AttackerIP != running.lease.AttackerIP || next.ExpiresAtUnix != running.lease.ExpiresAtUnix {
			running.cancel()
			delete(m.captures, id)
		}
	}
	for id, lease := range want {
		if _, exists := m.captures[id]; exists {
			continue
		}
		addr, err := ParseCanonicalHostIP(lease.AttackerIP)
		if err != nil {
			continue
		}
		dur := time.Duration(lease.ExpiresAtUnix-now.Unix()) * time.Second
		if dur > MaxPCAPSeconds*time.Second {
			dur = MaxPCAPSeconds * time.Second
		}
		if dur <= 0 {
			continue
		}
		capCtx, cancel := context.WithTimeout(parentCtx, dur)
		state := &activeCapture{lease: lease, cancel: cancel, done: make(chan struct{})}
		m.captures[id] = state
		go m.runCapture(capCtx, state, addr)
	}
}

func (m *Manager) runCapture(ctx context.Context, state *activeCapture, attackerIP netip.Addr) {
	defer close(state.done)
	defer state.cancel()

	maxBytes := state.lease.PCAPMaxBytes
	if maxBytes <= 0 || maxBytes > MaxPCAPBytes {
		maxBytes = MaxPCAPBytes
	}
	tmpDir := ""
	if m.stateDir != "" {
		tmpDir = filepath.Join(m.stateDir, PCAPTempDirName)
		if err := os.MkdirAll(tmpDir, 0700); err != nil {
			return
		}
	}
	tmp, err := os.CreateTemp(tmpDir, "honeynet-pcap-*.pcap")
	if err != nil {
		return
	}
	tmpName := tmp.Name()
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}()
	_ = tmp.Chmod(0600)

	capErr := m.pcapCapture(ctx, attackerIP, m.controlPort, maxBytes, tmp)
	if capErr != nil && !errors.Is(capErr, context.DeadlineExceeded) && !errors.Is(capErr, context.Canceled) && !errors.Is(capErr, ErrPCAPLimitReached) {
		return
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return
	}
	hasher := sha256.New()
	if _, err := io.Copy(hasher, tmp); err != nil {
		return
	}
	digest := hex.EncodeToString(hasher.Sum(nil))
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return
	}
	if m.pcapUpload != nil {
		uploadCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		err = m.pcapUpload(uploadCtx, state.lease, digest, tmp)
		cancel()
		if err != nil {
			return
		}
	}

	m.mu.Lock()
	if m.shuttingDown {
		m.mu.Unlock()
		return
	}
	if _, stillActive := m.leases[state.lease.LeaseID]; stillActive {
		m.pcapSHAs[state.lease.LeaseID] = digest
	}
	if len(m.pcapSHAs) > 256 {
		clear(m.pcapSHAs)
	}
	activeIDs, appliedDigest := canonicalDigest(mapValues(m.leases))
	rev := m.revision
	cb := m.onReceipt
	m.mu.Unlock()

	if cb != nil {
		cb(protocol.ResponseReceipt{
			NodeID:          m.nodeID,
			AppliedRevision: rev,
			AppliedDigest:   appliedDigest,
			ActiveLeaseIDs:  activeIDs,
			PCAPArtifactSHA: digest,
			Status:          protocol.ResponseStatusSynced,
		})
	}
}

func (m *Manager) stopAllCapturesLocked() []<-chan struct{} {
	if len(m.captures) == 0 {
		return nil
	}
	doneChs := make([]<-chan struct{}, 0, len(m.captures))
	for id, st := range m.captures {
		st.cancel()
		doneChs = append(doneChs, st.done)
		delete(m.captures, id)
	}
	return doneChs
}

func validateLeaseActionAndTTL(lease *protocol.ResponseLease, remSeconds int64) error {
	switch lease.Action {
	case protocol.ResponseActionBlock, protocol.ResponseActionRateLimit:
		if remSeconds < MinTTLSeconds || remSeconds > MaxTTLSeconds {
			return fmt.Errorf("%w: %ds outside [%d, %d]", ErrInvalidTTL, remSeconds, MinTTLSeconds, MaxTTLSeconds)
		}
		if lease.Action == protocol.ResponseActionRateLimit {
			if lease.RatePerSec < 0 || lease.Burst < 0 {
				return errors.New("rate_limit requires non-negative rate_per_sec and burst")
			}
		}
	case protocol.ResponseActionCapturePCAP:
		if remSeconds < MinPCAPSeconds || remSeconds > MaxPCAPSeconds {
			return fmt.Errorf("%w: capture_pcap %ds outside [%d, %d]", ErrInvalidTTL, remSeconds, MinPCAPSeconds, MaxPCAPSeconds)
		}
		if lease.PCAPMaxBytes < 0 || lease.PCAPMaxBytes > MaxPCAPBytes {
			return fmt.Errorf("pcap_max_bytes %d exceeds limit %d", lease.PCAPMaxBytes, MaxPCAPBytes)
		}
		if lease.PCAPMaxBytes == 0 {
			lease.PCAPMaxBytes = MaxPCAPBytes
		}
	default:
		return fmt.Errorf("unsupported response action %q", lease.Action)
	}
	return nil
}

func isProtectedIP(addr netip.Addr, protected []netip.Prefix) bool {
	for _, pfx := range protected {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

func filterFirewallLeases(leases []protocol.ResponseLease) []protocol.ResponseLease {
	out := make([]protocol.ResponseLease, 0, len(leases))
	for _, l := range leases {
		if l.Action == protocol.ResponseActionBlock || l.Action == protocol.ResponseActionRateLimit {
			out = append(out, l)
		}
	}
	return out
}

func buildManifest(revision int64, protected []netip.Prefix, active []protocol.ResponseLease) Manifest {
	sorted := append([]protocol.ResponseLease(nil), active...)
	slices.SortFunc(sorted, func(a, b protocol.ResponseLease) int {
		return strings.Compare(a.LeaseID, b.LeaseID)
	})
	entries := make([]ManifestEntry, 0, len(sorted))
	for _, l := range sorted {
		entries = append(entries, ManifestEntry{
			LeaseID:         l.LeaseID,
			NetworkDomainID: l.NetworkDomainID,
			EpisodeID:       l.EpisodeID,
			AttackerIP:      l.AttackerIP,
			Action:          l.Action,
			RatePerSec:      l.RatePerSec,
			Burst:           l.Burst,
			PCAPMaxBytes:    l.PCAPMaxBytes,
			ExpiresAtUnix:   l.ExpiresAtUnix,
		})
	}
	return Manifest{
		Revision:       revision,
		ProtectedCIDRs: prefixesToStrings(protected),
		Entries:        entries,
	}
}

func canonicalDigest(active []protocol.ResponseLease) ([]string, string) {
	sorted := append([]protocol.ResponseLease(nil), active...)
	slices.SortFunc(sorted, func(a, b protocol.ResponseLease) int {
		return strings.Compare(a.LeaseID, b.LeaseID)
	})
	ids := make([]string, 0, len(sorted))
	for _, l := range sorted {
		ids = append(ids, l.LeaseID)
	}
	raw, _ := json.Marshal(sorted)
	sum := sha256.Sum256(raw)
	return ids, hex.EncodeToString(sum[:])
}

func prefixesToStrings(pfxs []netip.Prefix) []string {
	out := make([]string, 0, len(pfxs))
	for _, p := range pfxs {
		if p.IsValid() {
			out = append(out, p.Masked().String())
		}
	}
	return uniqueSorted(out)
}

func mapValues(m map[string]protocol.ResponseLease) []protocol.ResponseLease {
	out := make([]protocol.ResponseLease, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

func appendErr(existing, next string) string {
	if existing == "" {
		return next
	}
	return existing + "; " + next
}
