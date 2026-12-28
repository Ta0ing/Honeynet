package darkip

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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

type activeLease struct {
	target protocol.DarkIPTarget
	prefix netip.Prefix
	status string
	errMsg string
}

// Manager reconciles Server-issued Dark-IP sinkhole and L2 guarded-claim leases,
// enforces local protected-IP guardrails, persists an atomic ownership manifest
// for agent-guard crash cleanup, reaps expired leases, and provides O(1) lookup
// for centralized event provenance attribution.
type Manager struct {
	mu           sync.RWMutex
	nodeID       string
	manifestPath string
	backend      Backend
	hostAddrs    func() []netip.Addr
	now          func() time.Time
	onEvent      func(protocol.Event)
	onAsyncYield func(protocol.DarkIPReceipt)

	revision    int64
	leases      map[string]*activeLease
	exactIdx    map[netip.Addr]*activeLease
	cidrIdx     []*activeLease
	warnings    []string
	catchAllMu  sync.Mutex
	catchAllCfg CatchAllConfig
	catchAll    catchAllResponder
	stopped     bool

	stopCh   chan struct{}
	stopOnce sync.Once
}

// New initializes a Dark-IP Manager backed by the current OS platform backend.
func New(
	stateDir, nodeID string,
	onEvent func(protocol.Event),
	onAsyncYield func(protocol.DarkIPReceipt),
) (*Manager, error) {
	return NewWithBackend(stateDir, nodeID, newPlatformBackend(), onEvent, onAsyncYield)
}

// NewWithBackend constructs a Manager with an explicit Backend (used in tests).
func NewWithBackend(
	stateDir, nodeID string,
	backend Backend,
	onEvent func(protocol.Event),
	onAsyncYield func(protocol.DarkIPReceipt),
) (*Manager, error) {
	if backend == nil {
		backend = newPlatformBackend()
	}
	m := &Manager{
		nodeID:       nodeID,
		manifestPath: filepath.Join(stateDir, manifestFilename),
		backend:      backend,
		hostAddrs:    defaultHostProtectedAddrs,
		now:          time.Now,
		onEvent:      onEvent,
		onAsyncYield: onAsyncYield,
		leases:       make(map[string]*activeLease),
		exactIdx:     make(map[netip.Addr]*activeLease),
		stopCh:       make(chan struct{}),
	}
	m.catchAll = newCatchAllResponder(m.Lookup, onEvent)
	if err := m.cleanupPriorManifest(); err != nil {
		return nil, err
	}
	return m, nil
}

// Start runs the background TTL reaper until ctx is cancelled or Shutdown is called.
func (m *Manager) Start(ctx context.Context) {
	go func() {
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

// Capabilities reports the truthful Dark-IP capabilities of this Agent.
func (m *Manager) Capabilities() []string {
	caps := []string{protocol.DarkIPReceiptCapability}
	for _, c := range m.backend.Capabilities() {
		if !slices.Contains(caps, c) {
			caps = append(caps, c)
		}
	}
	return caps
}

type preflightWarner interface {
	PreflightWarnings(iface string, isIPv6 bool) []string
}

// Warnings returns non-fatal host preflight warnings observed during the most
// recent Dark-IP snapshot apply (such as arp_ignore/arp_announce/rp_filter).
func (m *Manager) Warnings() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return slices.Clone(m.warnings)
}

// Revision returns the highest applied Dark-IP snapshot revision.
func (m *Manager) Revision() int64 {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.revision
}

// Apply reconciles the full desired Dark-IP lease snapshot from cmd.darkip.apply.
func (m *Manager) Apply(ctx context.Context, cmd protocol.DarkIPApply, refID string) protocol.DarkIPReceipt {
	return m.ApplyWithCatchAll(ctx, cmd, refID, CatchAllConfig{})
}

// ApplyWithCatchAll reconciles the desired Dark-IP lease snapshot along with
// optional catch-all port probe responder settings.
func (m *Manager) ApplyWithCatchAll(ctx context.Context, cmd protocol.DarkIPApply, refID string, catchAll CatchAllConfig) protocol.DarkIPReceipt {
	receipt, shouldReconcile := m.applySnapshot(ctx, cmd, refID, catchAll)
	if shouldReconcile {
		caWarns, caErr := m.reconcileCatchAll(ctx)
		warnings := receipt.Warnings
		for _, w := range caWarns {
			if !slices.Contains(warnings, w) {
				warnings = append(warnings, w)
			}
		}
		if caErr != nil {
			warnings = append(warnings, "dark-IP catch-all responder: "+caErr.Error())
		}
		receipt.Warnings = warnings
	}
	return receipt
}

func (m *Manager) applySnapshot(ctx context.Context, cmd protocol.DarkIPApply, refID string, catchAll CatchAllConfig) (protocol.DarkIPReceipt, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()

	receipt := protocol.DarkIPReceipt{
		Operation: protocol.DarkIPOperation,
		RefID:     refID,
		NodeID:    m.nodeID,
		Revision:  cmd.Revision,
		Results:   make([]protocol.DarkIPResult, 0, len(cmd.Leases)),
	}
	if cmd.NodeID != "" && cmd.NodeID != m.nodeID {
		receipt.Error = "dark-IP snapshot node_id mismatch"
		return receipt, false
	}
	if cmd.Revision < 0 || (cmd.Revision > 0 && cmd.Revision < m.revision) {
		receipt.Error = "stale dark-IP revision"
		return receipt, false
	}
	if cmd.Leases == nil {
		receipt.Error = "missing dark-IP leases snapshot"
		return receipt, false
	}

	protected, err := parseProtectedCIDRs(cmd.ProtectedCIDRs)
	if err != nil {
		receipt.Error = fmt.Sprintf("invalid protected_cidrs: %v", err)
		return receipt, false
	}

	// Build desired map and check duplicate lease IDs.
	desired := make(map[string]protocol.DarkIPTarget, len(cmd.Leases))
	for _, target := range cmd.Leases {
		if strings.TrimSpace(target.LeaseID) == "" {
			receipt.Error = "missing dark-IP lease_id"
			return receipt, false
		}
		if _, dup := desired[target.LeaseID]; dup {
			receipt.Error = "duplicate dark-IP lease_id: " + target.LeaseID
			return receipt, false
		}
		desired[target.LeaseID] = target
	}

	// Remove leases no longer in desired snapshot, or whose parameters changed.
	for id, current := range m.leases {
		next, exists := desired[id]
		if !exists || !sameDarkIPTarget(current.target, next) {
			if current.status == protocol.DarkIPStatusActive {
				m.withdrawLocked(current)
			}
			delete(m.leases, id)
		}
	}

	// Collect owned active addresses so we don't reject our own already-claimed IPs.
	ownedAddrs := make(map[netip.Addr]struct{}, len(m.leases))
	for _, cur := range m.leases {
		if cur.status == protocol.DarkIPStatusActive && cur.prefix.IsValid() {
			ownedAddrs[cur.prefix.Addr()] = struct{}{}
		}
	}
	hostProtected := m.hostProtectedSet(ownedAddrs)

	now := m.now()
	allOK := true
	var warnings []string

	for _, target := range cmd.Leases {
		if current := m.leases[target.LeaseID]; current != nil {
			if current.status == protocol.DarkIPStatusConflictYielded {
				// Irreversible yield: never auto-reclaim a yielded lease ID.
				receipt.Results = append(receipt.Results, protocol.DarkIPResult{
					LeaseID: target.LeaseID, IP: target.IP, Mode: target.Mode,
					Status: protocol.DarkIPStatusConflictYielded, Success: false, Error: current.errMsg,
				})
				allOK = false
				continue
			}
			if current.status == protocol.DarkIPStatusActive {
				if isExpired(target.ExpiresAt, now) {
					m.withdrawLocked(current)
					delete(m.leases, target.LeaseID)
					receipt.Results = append(receipt.Results, protocol.DarkIPResult{
						LeaseID: target.LeaseID, IP: target.IP, Mode: target.Mode,
						Status: protocol.DarkIPStatusStopped, Success: true,
					})
					continue
				}
				current.target.ExpiresAt = target.ExpiresAt
				receipt.Results = append(receipt.Results, protocol.DarkIPResult{
					LeaseID: target.LeaseID, IP: target.IP, Mode: target.Mode,
					Status: protocol.DarkIPStatusActive, Success: true,
				})
				continue
			}
		}

		if isExpired(target.ExpiresAt, now) {
			receipt.Results = append(receipt.Results, protocol.DarkIPResult{
				LeaseID: target.LeaseID, IP: target.IP, Mode: target.Mode,
				Status: protocol.DarkIPStatusStopped, Success: true,
			})
			continue
		}

		prefix, valErr := validateTarget(target, protected, hostProtected)
		if valErr != nil {
			allOK = false
			m.leases[target.LeaseID] = &activeLease{target: target, status: protocol.DarkIPStatusError, errMsg: valErr.Error()}
			receipt.Results = append(receipt.Results, protocol.DarkIPResult{
				LeaseID: target.LeaseID, IP: target.IP, Mode: target.Mode,
				Status: protocol.DarkIPStatusError, Success: false, Error: valErr.Error(),
			})
			continue
		}

		// Record ownership in the manifest BEFORE mutating OS network state.
		lease := &activeLease{target: target, prefix: prefix, status: protocol.DarkIPStatusActive}
		m.leases[target.LeaseID] = lease
		if err := m.persistManifestLocked(cmd.Revision); err != nil {
			delete(m.leases, target.LeaseID)
			allOK = false
			receipt.Results = append(receipt.Results, protocol.DarkIPResult{
				LeaseID: target.LeaseID, IP: target.IP, Mode: target.Mode,
				Status: protocol.DarkIPStatusError, Success: false, Error: "persist dark-IP manifest: " + err.Error(),
			})
			continue
		}

		switch target.Mode {
		case protocol.DarkIPModeL3Sinkhole, protocol.DarkIPModeL3PBR:
			warns, err := m.backend.AddL3Sinkhole(prefix)
			if err != nil {
				lease.status = protocol.DarkIPStatusError
				lease.errMsg = err.Error()
				allOK = false
				receipt.Results = append(receipt.Results, protocol.DarkIPResult{
					LeaseID: target.LeaseID, IP: target.IP, Mode: target.Mode,
					Status: protocol.DarkIPStatusError, Success: false, Error: err.Error(),
				})
				continue
			}
			for _, w := range warns {
				if !slices.Contains(warnings, w) {
					warnings = append(warnings, w)
				}
			}
			receipt.Results = append(receipt.Results, protocol.DarkIPResult{
				LeaseID: target.LeaseID, IP: target.IP, Mode: target.Mode,
				Status: protocol.DarkIPStatusActive, Success: true,
			})

		case protocol.DarkIPModeL2Claim:
			if warner, ok := m.backend.(preflightWarner); ok {
				for _, w := range warner.PreflightWarnings(target.Interface, prefix.Addr().Is6()) {
					if !slices.Contains(warnings, w) {
						warnings = append(warnings, w)
					}
				}
			}
			leaseID := target.LeaseID
			capturedTarget := target
			err := m.backend.AddL2Claim(ctx, target, prefix, func(peerMAC, trigger string, latency time.Duration) {
				m.handleAsyncConflictYield(leaseID, capturedTarget, peerMAC, trigger, latency)
			})
			if err != nil {
				status := protocol.DarkIPStatusError
				if errors.Is(err, ErrConflictDetected) {
					status = protocol.DarkIPStatusConflictYielded
				}
				lease.status = status
				lease.errMsg = err.Error()
				allOK = false
				receipt.Results = append(receipt.Results, protocol.DarkIPResult{
					LeaseID: target.LeaseID, IP: target.IP, Mode: target.Mode,
					Status: status, Success: false, Error: err.Error(),
				})
				continue
			}
			receipt.Results = append(receipt.Results, protocol.DarkIPResult{
				LeaseID: target.LeaseID, IP: target.IP, Mode: target.Mode,
				Status: protocol.DarkIPStatusActive, Success: true,
			})

		default:
			lease.status = protocol.DarkIPStatusError
			lease.errMsg = "unsupported dark-IP mode: " + target.Mode
			allOK = false
			receipt.Results = append(receipt.Results, protocol.DarkIPResult{
				LeaseID: target.LeaseID, IP: target.IP, Mode: target.Mode,
				Status: protocol.DarkIPStatusError, Success: false, Error: lease.errMsg,
			})
		}
	}

	if cmd.Revision > m.revision {
		m.revision = cmd.Revision
	}
	m.catchAllCfg = cloneCatchAllConfig(catchAll)
	if m.catchAllCfg.NodeSeed == "" {
		m.catchAllCfg.NodeSeed = m.nodeID
	}
	m.warnings = slices.Clone(warnings)
	m.rebuildIndexLocked()
	_ = m.persistManifestLocked(m.revision)

	receipt.Warnings = warnings
	receipt.Success = allOK
	if !allOK {
		for _, r := range receipt.Results {
			if !r.Success && r.Error != "" {
				receipt.Error = r.Error
				break
			}
		}
	}
	return receipt, true
}

func (m *Manager) reconcileCatchAll(ctx context.Context) ([]string, error) {
	if m.catchAll == nil {
		return nil, nil
	}
	// Strict lock order: catchAllMu -> mu (brief snapshot read only).
	// Never hold m.mu while calling Reconcile, which waits on handlers that call Lookup().
	m.catchAllMu.Lock()
	defer m.catchAllMu.Unlock()

	m.mu.RLock()
	stopped := m.stopped
	cfg := cloneCatchAllConfig(m.catchAllCfg)
	activePrefixes := m.activePrefixesLocked()
	m.mu.RUnlock()

	if stopped {
		return nil, nil
	}
	return m.catchAll.Reconcile(ctx, cfg, activePrefixes)
}

func cloneCatchAllConfig(cfg CatchAllConfig) CatchAllConfig {
	cfg.FallbackPorts = slices.Clone(cfg.FallbackPorts)
	cfg.UDPFallbackPorts = slices.Clone(cfg.UDPFallbackPorts)
	cfg.ExcludedPorts = slices.Clone(cfg.ExcludedPorts)
	return cfg
}

func (m *Manager) handleAsyncConflictYield(leaseID string, target protocol.DarkIPTarget, peerMAC, trigger string, latency time.Duration) {
	now := m.now()
	reason := fmt.Sprintf("real host %s detected via %s (yielded in %dms)", peerMAC, trigger, latency.Milliseconds())
	if peerMAC == "" {
		reason = fmt.Sprintf("L2 conflict watcher failed (%s; yielded in %dms)", trigger, latency.Milliseconds())
	}

	m.mu.Lock()
	changed := false
	if cur := m.leases[leaseID]; cur != nil && cur.status != protocol.DarkIPStatusConflictYielded {
		cur.status = protocol.DarkIPStatusConflictYielded
		cur.errMsg = reason
		changed = true
	}
	rev := m.revision
	m.rebuildIndexLocked()
	_ = m.persistManifestLocked(rev)
	m.mu.Unlock()

	if changed {
		rCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		_, _ = m.reconcileCatchAll(rCtx)
		cancel()
	}

	if m.onEvent != nil {
		ev := protocol.NewEvent(protocol.DarkIPConflictEvent,
			protocol.Endpoint{IP: target.IP},
			protocol.Endpoint{IP: target.IP},
			map[string]any{
				"lease_id":         leaseID,
				"domain_id":        target.DomainID,
				"claimed_ip":       target.IP,
				"interface":        target.Interface,
				"real_host_mac":    peerMAC,
				"trigger_type":     trigger,
				"yield_latency_ms": latency.Milliseconds(),
				"reason":           reason,
			},
			"darkip", "conflict",
		)
		ev.Service = "darkip"
		ev.TS = now.Unix()
		protocol.AttachProvenance(&ev, protocol.Provenance{
			IngressMode: protocol.IngressDarkIPMigration,
			DomainID:    target.DomainID,
			LeaseID:     leaseID,
			DarkIPMode:  target.Mode,
			MigratedIP:  target.IP,
		})
		m.onEvent(ev)
	}

	if m.onAsyncYield != nil {
		m.onAsyncYield(protocol.DarkIPReceipt{
			Operation: protocol.DarkIPOperation,
			NodeID:    m.nodeID,
			Revision:  rev,
			Success:   false,
			Error:     reason,
			Results: []protocol.DarkIPResult{{
				LeaseID: leaseID,
				IP:      target.IP,
				Mode:    target.Mode,
				Status:  protocol.DarkIPStatusConflictYielded,
				Success: false,
				Error:   reason,
			}},
		})
	}
}

// Lookup performs an O(1) exact-host check (followed by small CIDR prefix scan)
// to attribute incoming pot traffic destined to a migrated Dark IP.
func (m *Manager) Lookup(dstIP string) (protocol.Provenance, bool) {
	addr, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(dstIP), "[]"))
	if err != nil {
		return protocol.Provenance{}, false
	}
	addr = addr.Unmap().WithZone("")

	m.mu.RLock()
	defer m.mu.RUnlock()
	if lease := m.exactIdx[addr]; lease != nil {
		return leaseProvenance(lease, addr.String()), true
	}
	for _, lease := range m.cidrIdx {
		if lease.prefix.Contains(addr) {
			return leaseProvenance(lease, addr.String()), true
		}
	}
	return protocol.Provenance{}, false
}

func leaseProvenance(lease *activeLease, dstIP string) protocol.Provenance {
	return protocol.Provenance{
		IngressMode: protocol.IngressDarkIPMigration,
		DomainID:    lease.target.DomainID,
		LeaseID:     lease.target.LeaseID,
		DarkIPMode:  lease.target.Mode,
		MigratedIP:  dstIP,
	}
}

// Statuses returns current lease observations for Agent heartbeats.
func (m *Manager) Statuses() []protocol.DarkIPObservation {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]protocol.DarkIPObservation, 0, len(m.leases))
	for _, l := range m.leases {
		out = append(out, protocol.DarkIPObservation{
			LeaseID: l.target.LeaseID,
			IP:      l.target.IP,
			Mode:    l.target.Mode,
			Status:  l.status,
			Error:   l.errMsg,
		})
	}
	slices.SortFunc(out, func(a, b protocol.DarkIPObservation) int {
		return strings.Compare(a.LeaseID, b.LeaseID)
	})
	return out
}

// CatchAllBoundPorts reports TCP ports currently bound by the catch-all responder.
func (m *Manager) CatchAllBoundPorts() []int {
	if m.catchAll == nil {
		return nil
	}
	return m.catchAll.BoundPorts()
}

// CatchAllBoundUDPPorts reports UDP ports currently bound by the catch-all responder.
func (m *Manager) CatchAllBoundUDPPorts() []int {
	if m.catchAll == nil {
		return nil
	}
	return m.catchAll.BoundUDPPorts()
}

// Shutdown withdraws every managed Dark-IP route and secondary address cleanly.
func (m *Manager) Shutdown() {
	m.stopOnce.Do(func() { close(m.stopCh) })
	m.mu.Lock()
	m.stopped = true
	m.catchAllCfg = CatchAllConfig{}
	m.mu.Unlock()

	if m.catchAll != nil {
		m.catchAllMu.Lock()
		_ = m.catchAll.Shutdown()
		m.catchAllMu.Unlock()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	manifest := m.snapshotManifestLocked(m.revision)
	for id, lease := range m.leases {
		if lease.status == protocol.DarkIPStatusActive {
			m.withdrawLocked(lease)
		}
		delete(m.leases, id)
	}
	_ = m.backend.FlushAll(manifest)
	_ = cleanupCatchAllRules()
	m.rebuildIndexLocked()
	_ = m.persistManifestLocked(m.revision)
}

func (m *Manager) activePrefixesLocked() []netip.Prefix {
	out := make([]netip.Prefix, 0, len(m.leases))
	for _, l := range m.leases {
		if l.status == protocol.DarkIPStatusActive && l.prefix.IsValid() {
			out = append(out, l.prefix)
		}
	}
	return out
}

func (m *Manager) reapExpired() {
	m.mu.Lock()
	now := m.now()
	changed := false
	for id, lease := range m.leases {
		if lease.status == protocol.DarkIPStatusActive && isExpired(lease.target.ExpiresAt, now) {
			m.withdrawLocked(lease)
			delete(m.leases, id)
			changed = true
		}
	}
	if changed {
		m.rebuildIndexLocked()
		_ = m.persistManifestLocked(m.revision)
	}
	m.mu.Unlock()

	if changed {
		rCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		_, _ = m.reconcileCatchAll(rCtx)
		cancel()
	}
}

func (m *Manager) withdrawLocked(lease *activeLease) {
	if !lease.prefix.IsValid() {
		return
	}
	switch lease.target.Mode {
	case protocol.DarkIPModeL3Sinkhole, protocol.DarkIPModeL3PBR:
		_ = m.backend.DelL3Sinkhole(lease.prefix)
	case protocol.DarkIPModeL2Claim:
		_ = m.backend.DelL2Claim(lease.target.Interface, lease.prefix)
	}
}

func (m *Manager) cleanupPriorManifest() error {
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
			_ = m.backend.FlushAll(prior)
			prior.Entries = nil
			_ = writeManifestAtomic(m.manifestPath, prior)
		}
	}
	return nil
}

func (m *Manager) rebuildIndexLocked() {
	exact := make(map[netip.Addr]*activeLease)
	var cidrs []*activeLease
	for _, lease := range m.leases {
		if lease.status != protocol.DarkIPStatusActive || !lease.prefix.IsValid() {
			continue
		}
		if lease.prefix.IsSingleIP() {
			exact[lease.prefix.Addr()] = lease
		} else {
			cidrs = append(cidrs, lease)
		}
	}
	m.exactIdx = exact
	m.cidrIdx = cidrs
}

func (m *Manager) snapshotManifestLocked(revision int64) Manifest {
	entries := make([]ManifestEntry, 0, len(m.leases))
	for _, l := range m.leases {
		if l.status != protocol.DarkIPStatusActive || !l.prefix.IsValid() {
			continue
		}
		entry := ManifestEntry{
			LeaseID:   l.target.LeaseID,
			DomainID:  l.target.DomainID,
			CIDR:      l.prefix.String(),
			Mode:      l.target.Mode,
			Interface: l.target.Interface,
			ExpiresAt: l.target.ExpiresAt,
		}
		if l.target.Mode == protocol.DarkIPModeL3Sinkhole || l.target.Mode == protocol.DarkIPModeL3PBR {
			entry.TableID = RouteTableID
			entry.ProtoID = RouteProtoID
		}
		entries = append(entries, entry)
	}
	slices.SortFunc(entries, func(a, b ManifestEntry) int {
		return strings.Compare(a.LeaseID, b.LeaseID)
	})
	return Manifest{Revision: revision, Entries: entries}
}

func (m *Manager) persistManifestLocked(revision int64) error {
	return writeManifestAtomic(m.manifestPath, m.snapshotManifestLocked(revision))
}

func defaultHostProtectedAddrs() []netip.Addr {
	all := netinfo.HostProtectedAddrs()
	loAliases := preboundLoopbackAliases()
	if len(loAliases) == 0 {
		return all
	}
	out := make([]netip.Addr, 0, len(all))
	for _, addr := range all {
		if _, isAlias := loAliases[addr.Unmap().WithZone("")]; !isAlias {
			out = append(out, addr)
		}
	}
	return out
}

func (m *Manager) hostProtectedSet(owned map[netip.Addr]struct{}) map[netip.Addr]struct{} {
	out := make(map[netip.Addr]struct{})
	if m.hostAddrs == nil {
		return out
	}
	for _, addr := range m.hostAddrs() {
		addr = addr.Unmap().WithZone("")
		if _, isOwned := owned[addr]; !isOwned {
			out[addr] = struct{}{}
		}
	}
	return out
}

func parseProtectedCIDRs(rawList []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(rawList))
	for _, raw := range rawList {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if pfx, err := netip.ParsePrefix(raw); err == nil {
			out = append(out, pfx.Masked())
			continue
		}
		if addr, err := netip.ParseAddr(raw); err == nil {
			addr = addr.Unmap()
			bits := 128
			if addr.Is4() {
				bits = 32
			}
			out = append(out, netip.PrefixFrom(addr, bits))
			continue
		}
		return nil, fmt.Errorf("invalid CIDR %q", raw)
	}
	return out, nil
}

func validateTarget(target protocol.DarkIPTarget, protected []netip.Prefix, hostProtected map[netip.Addr]struct{}) (netip.Prefix, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(target.IP))
	if err != nil || !addr.IsValid() || addr.Zone() != "" || addr.Is4In6() {
		return netip.Prefix{}, fmt.Errorf("invalid dark IP %q", target.IP)
	}
	if isReservedOrLocalAddr(addr) {
		return netip.Prefix{}, fmt.Errorf("refusing reserved/local IP %s", addr)
	}
	bits := target.PrefixLen
	if bits == 0 {
		if addr.Is4() {
			bits = 32
		} else {
			bits = 128
		}
	}
	switch target.Mode {
	case protocol.DarkIPModeL2Claim:
		if (addr.Is4() && bits != 32) || (addr.Is6() && bits != 128) {
			return netip.Prefix{}, errors.New("L2 guarded claim requires an IPv4 /32 or IPv6 /128 host address")
		}
		if strings.TrimSpace(target.Interface) == "" {
			return netip.Prefix{}, errors.New("L2 guarded claim requires interface")
		}
	case protocol.DarkIPModeL3Sinkhole, protocol.DarkIPModeL3PBR:
		if addr.Is4() && (bits < 24 || bits > 32) {
			return netip.Prefix{}, fmt.Errorf("IPv4 L3 sinkhole prefix /%d outside safe /24../32 range", bits)
		}
		if addr.Is6() && (bits < 120 || bits > 128) {
			return netip.Prefix{}, fmt.Errorf("IPv6 L3 sinkhole prefix /%d outside safe /120../128 range", bits)
		}
	default:
		return netip.Prefix{}, fmt.Errorf("unsupported dark-IP mode %q", target.Mode)
	}

	pfx := netip.PrefixFrom(addr, bits).Masked()
	for _, guard := range protected {
		if pfx.Overlaps(guard) {
			return netip.Prefix{}, fmt.Errorf("dark IP %s overlaps protected address %s", pfx, guard)
		}
	}
	for hostAddr := range hostProtected {
		if pfx.Contains(hostAddr) {
			return netip.Prefix{}, fmt.Errorf("dark IP %s overlaps live host or gateway IP %s", pfx, hostAddr)
		}
	}
	return pfx, nil
}

func isExpired(expiresAt *int64, now time.Time) bool {
	return expiresAt != nil && *expiresAt > 0 && now.Unix() >= *expiresAt
}

func sameDarkIPTarget(a, b protocol.DarkIPTarget) bool {
	return a.LeaseID == b.LeaseID &&
		a.DomainID == b.DomainID &&
		a.IP == b.IP &&
		a.PrefixLen == b.PrefixLen &&
		a.Mode == b.Mode &&
		a.Interface == b.Interface
}
