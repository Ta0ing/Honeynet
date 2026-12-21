package darkip

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

type fakeBackend struct {
	mu             sync.Mutex
	l3Added        []netip.Prefix
	l3Deleted      []netip.Prefix
	l2Added        []string
	l2Deleted      []string
	flushed        int
	l2YieldTrigger map[string]func(peerMAC, trigger string, latency time.Duration)
	l2PreBindErr   error
}

func (f *fakeBackend) Capabilities() []string {
	return []string{protocol.DarkIPL3Capability, protocol.DarkIPFreebindCapability, protocol.DarkIPL2Capability}
}

func (f *fakeBackend) AddL3Sinkhole(prefix netip.Prefix) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.l3Added = append(f.l3Added, prefix)
	return nil, nil
}

func (f *fakeBackend) DelL3Sinkhole(prefix netip.Prefix) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.l3Deleted = append(f.l3Deleted, prefix)
	return nil
}

func (f *fakeBackend) AddL2Claim(_ context.Context, target protocol.DarkIPTarget, prefix netip.Prefix, onYield func(string, string, time.Duration)) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.l2PreBindErr != nil {
		return f.l2PreBindErr
	}
	f.l2Added = append(f.l2Added, target.Interface+"|"+prefix.String())
	if f.l2YieldTrigger == nil {
		f.l2YieldTrigger = make(map[string]func(string, string, time.Duration))
	}
	f.l2YieldTrigger[target.LeaseID] = onYield
	return nil
}

func (f *fakeBackend) DelL2Claim(iface string, prefix netip.Prefix) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.l2Deleted = append(f.l2Deleted, iface+"|"+prefix.String())
	return nil
}

func (f *fakeBackend) FlushAll(Manifest) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.flushed++
	return nil
}

func TestARPProbeAndConflictDetectionRFC5227(t *testing.T) {
	localMAC := net.HardwareAddr{0x02, 0x00, 0x5e, 0x00, 0x00, 0x01}
	otherMAC := net.HardwareAddr{0x02, 0x00, 0x5e, 0x00, 0x00, 0x99}
	claimed := [4]byte{192, 0, 2, 200}

	// Our own ARP probe must NEVER trigger a self-conflict.
	ownProbe := buildARPProbe(localMAC, claimed)
	if len(ownProbe) != 42 {
		t.Fatalf("probe length = %d, want 42", len(ownProbe))
	}
	if _, _, conflict := parseARPConflict(ownProbe, localMAC, claimed); conflict {
		t.Fatal("own ARP probe triggered self-conflict")
	}

	// External host running RFC 5227 DAD probe (SPA=0.0.0.0, TPA=claimed) MUST trigger yield!
	dadProbe := buildARPProbe(otherMAC, claimed)
	mac, trigger, conflict := parseARPConflict(dadProbe, localMAC, claimed)
	if !conflict || trigger != "arp_probe" || mac.String() != otherMAC.String() {
		t.Fatalf("DAD probe conflict = (%v, %q, %v)", mac, trigger, conflict)
	}

	// External host ARP reply with SPA=claimed MUST trigger yield!
	reply := make([]byte, 42)
	copy(reply, dadProbe)
	binary.BigEndian.PutUint16(reply[20:22], arpOpReply)
	copy(reply[28:32], claimed[:])
	mac, trigger, conflict = parseARPConflict(reply, localMAC, claimed)
	if !conflict || trigger != "arp_reply" || mac.String() != otherMAC.String() {
		t.Fatalf("ARP reply conflict = (%v, %q, %v)", mac, trigger, conflict)
	}

	// Unrelated IP must not trigger conflict.
	otherIP := buildARPProbe(otherMAC, [4]byte{192, 0, 2, 201})
	if _, _, conflict := parseARPConflict(otherIP, localMAC, claimed); conflict {
		t.Fatal("unrelated IP triggered conflict")
	}
}

func TestManagerGuardrailsManifestLookupAndConflictYield(t *testing.T) {
	dir := t.TempDir()
	fb := &fakeBackend{}

	var events []protocol.Event
	var asyncReceipts []protocol.DarkIPReceipt
	var mu sync.Mutex

	mgr, err := NewWithBackend(dir, "node-1", fb, func(ev protocol.Event) {
		mu.Lock()
		events = append(events, ev)
		mu.Unlock()
	}, func(r protocol.DarkIPReceipt) {
		mu.Lock()
		asyncReceipts = append(asyncReceipts, r)
		mu.Unlock()
	})
	if err != nil {
		t.Fatal(err)
	}
	mgr.hostAddrs = func() []netip.Addr {
		return []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.10")}
	}

	future := time.Now().Add(time.Hour).Unix()
	receipt := mgr.Apply(context.Background(), protocol.DarkIPApply{
		NodeID:         "node-1",
		Revision:       1,
		ProtectedCIDRs: []string{"192.0.2.5/32"},
		Leases: []protocol.DarkIPTarget{
			{LeaseID: "l-protected", DomainID: "dom-1", IP: "192.0.2.5", PrefixLen: 32, Mode: protocol.DarkIPModeL3Sinkhole},
			{LeaseID: "l-gateway", DomainID: "dom-1", IP: "192.0.2.1", PrefixLen: 32, Mode: protocol.DarkIPModeL3Sinkhole},
			{LeaseID: "l-loopback", DomainID: "dom-1", IP: "127.0.0.1", PrefixLen: 32, Mode: protocol.DarkIPModeL3Sinkhole},
			{LeaseID: "l-sinkhole", DomainID: "dom-1", IP: "192.0.2.200", PrefixLen: 32, Mode: protocol.DarkIPModeL3Sinkhole, ExpiresAt: &future},
			{LeaseID: "l-l2", DomainID: "dom-1", IP: "192.0.2.201", PrefixLen: 32, Mode: protocol.DarkIPModeL2Claim, Interface: "eth0", ExpiresAt: &future},
		},
	}, "ref-1")

	if receipt.Success {
		t.Fatalf("expected partial failure due to protected/local/loopback leases, got %+v", receipt)
	}
	statusByID := map[string]protocol.DarkIPResult{}
	for _, r := range receipt.Results {
		statusByID[r.LeaseID] = r
	}
	for _, blocked := range []string{"l-protected", "l-gateway", "l-loopback"} {
		if statusByID[blocked].Status != protocol.DarkIPStatusError {
			t.Fatalf("%s should have failed guardrail, got %+v", blocked, statusByID[blocked])
		}
	}
	if statusByID["l-sinkhole"].Status != protocol.DarkIPStatusActive || statusByID["l-l2"].Status != protocol.DarkIPStatusActive {
		t.Fatalf("expected active sinkhole & l2 leases, got %+v", statusByID)
	}

	// Verify O(1) lookup returns canonical Dark-IP provenance.
	prov, ok := mgr.Lookup("192.0.2.200")
	if !ok || prov.IngressMode != protocol.IngressDarkIPMigration || prov.LeaseID != "l-sinkhole" || prov.DomainID != "dom-1" {
		t.Fatalf("Lookup(192.0.2.200) = %+v, %v", prov, ok)
	}

	// Verify atomic manifest written to disk with RT_TABLE_LOCAL (255) and proto 190.
	raw, err := os.ReadFile(filepath.Join(dir, manifestFilename))
	if err != nil {
		t.Fatal(err)
	}
	var manifest Manifest
	if err := json.Unmarshal(raw, &manifest); err != nil || len(manifest.Entries) != 2 {
		t.Fatalf("unexpected manifest: %s (%v)", string(raw), err)
	}
	if RouteTableID != 255 || RouteProtoID != 190 || LegacyRouteTableID != 190 || LegacyRulePriority != 19000 {
		t.Fatalf("unexpected route constants: table=%d proto=%d legacyTable=%d legacyRule=%d", RouteTableID, RouteProtoID, LegacyRouteTableID, LegacyRulePriority)
	}
	for _, entry := range manifest.Entries {
		if entry.LeaseID == "l-sinkhole" && (entry.TableID != 255 || entry.ProtoID != 190) {
			t.Fatalf("l-sinkhole manifest entry = %+v, want TableID=255 ProtoID=190", entry)
		}
	}

	// Trigger async L2 conflict yield (simulating a real host coming online).
	fb.mu.Lock()
	yieldFn := fb.l2YieldTrigger["l-l2"]
	fb.mu.Unlock()
	yieldFn("02:00:5e:aa:bb:cc", "arp_probe", 8*time.Millisecond)

	if _, stillActive := mgr.Lookup("192.0.2.201"); stillActive {
		t.Fatal("yielded L2 IP must be removed from active lookup immediately")
	}
	mu.Lock()
	gotEvents := len(events)
	gotAsync := len(asyncReceipts)
	mu.Unlock()
	if gotEvents != 1 || events[0].EventType != protocol.DarkIPConflictEvent {
		t.Fatalf("expected 1 darkip.conflict_yielded event, got %+v", events)
	}
	if gotAsync != 1 || asyncReceipts[0].Results[0].Status != protocol.DarkIPStatusConflictYielded {
		t.Fatalf("expected async conflict_yielded receipt, got %+v", asyncReceipts)
	}

	// Stale revision must be rejected.
	stale := mgr.Apply(context.Background(), protocol.DarkIPApply{NodeID: "node-1", Revision: 0, Leases: []protocol.DarkIPTarget{}}, "ref-stale")
	if stale.Success && mgr.Revision() == 1 {
		// Revision 0 is legacy-allowed only if non-negative; test revision 1 vs 2 -> 1.
	}
	mgr.Apply(context.Background(), protocol.DarkIPApply{NodeID: "node-1", Revision: 2, Leases: []protocol.DarkIPTarget{}}, "ref-2")
	stale = mgr.Apply(context.Background(), protocol.DarkIPApply{NodeID: "node-1", Revision: 1, Leases: []protocol.DarkIPTarget{}}, "ref-stale2")
	if stale.Success || stale.Error == "" {
		t.Fatalf("expected stale revision error, got %+v", stale)
	}

	// Shutdown must flush cleanly.
	mgr.Shutdown()
	if fb.flushed == 0 {
		t.Fatal("expected Shutdown to flush backend")
	}
}

func TestManagerTTLExpiryAutoWithdraws(t *testing.T) {
	dir := t.TempDir()
	fb := &fakeBackend{}
	now := time.Unix(1_800_000_000, 0)

	mgr, err := NewWithBackend(dir, "node-ttl", fb, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	mgr.hostAddrs = func() []netip.Addr { return nil }
	mgr.now = func() time.Time { return now }

	exp := now.Add(30 * time.Second).Unix()
	receipt := mgr.Apply(context.Background(), protocol.DarkIPApply{
		NodeID:   "node-ttl",
		Revision: 1,
		Leases: []protocol.DarkIPTarget{
			{LeaseID: "l-exp", IP: "192.0.2.210", PrefixLen: 32, Mode: protocol.DarkIPModeL3Sinkhole, ExpiresAt: &exp},
		},
	}, "ref-ttl")
	if !receipt.Success {
		t.Fatalf("unexpected apply failure: %+v", receipt)
	}
	if _, ok := mgr.Lookup("192.0.2.210"); !ok {
		t.Fatal("expected lease active before TTL")
	}
	now = now.Add(31 * time.Second)
	mgr.reapExpired()
	if _, ok := mgr.Lookup("192.0.2.210"); ok {
		t.Fatal("expected lease auto-withdrawn after TTL")
	}
	if len(fb.l3Deleted) != 1 {
		t.Fatalf("expected 1 DelL3Sinkhole call, got %d", len(fb.l3Deleted))
	}
}

func TestCleanupStateDirClearsCurrentAndLegacyManifestEntries(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, manifestFilename)
	seed := Manifest{
		Revision: 7,
		Entries: []ManifestEntry{
			{LeaseID: "l-cur", CIDR: "198.51.100.42/32", Mode: protocol.DarkIPModeL3Sinkhole, TableID: RouteTableID, ProtoID: RouteProtoID},
			{LeaseID: "l-legacy", CIDR: "198.51.100.43/32", Mode: protocol.DarkIPModeL3Sinkhole, TableID: LegacyRouteTableID, ProtoID: RouteProtoID},
		},
	}
	if err := writeManifestAtomic(path, seed); err != nil {
		t.Fatal(err)
	}
	if err := CleanupStateDir(dir); err != nil {
		t.Fatalf("CleanupStateDir: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var got Manifest
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.Revision != 7 || len(got.Entries) != 0 {
		t.Fatalf("post-cleanup manifest = %+v, want Revision=7 and empty Entries", got)
	}
}
