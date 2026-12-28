package response

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

type fakeBackend struct {
	mu          sync.Mutex
	caps        []string
	manifest    string
	sawManifest bool
	lastProt    []netip.Prefix
	lastActive  []protocol.ResponseLease
	reconciles  int
	flushes     int
	reconcileFn func() error
}

func (f *fakeBackend) Capabilities() []string { return f.caps }

func (f *fakeBackend) Reconcile(protected []netip.Prefix, active []protocol.ResponseLease, _ time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.manifest != "" {
		if info, err := os.Stat(f.manifest); err == nil && info.Mode().Perm() == 0600 {
			f.sawManifest = true
		}
	}
	f.reconciles++
	f.lastProt = append([]netip.Prefix(nil), protected...)
	f.lastActive = append([]protocol.ResponseLease(nil), active...)
	if f.reconcileFn != nil {
		return f.reconcileFn()
	}
	return nil
}

func (f *fakeBackend) FlushAll() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.flushes++
	f.lastActive = nil
	return nil
}

func TestProtocolResponseContractsRoundTrip(t *testing.T) {
	if protocol.ResponseApplyCommand != "cmd.response.apply" ||
		protocol.ResponseReceiptType != "response.receipt" ||
		protocol.ResponseBlockCapability != "response.block_nft" ||
		protocol.ResponseRateCapability != "response.ratelimit" ||
		protocol.ResponsePCAPCapability != "response.ring_pcap" ||
		protocol.ResponseActionBlock != "block_ingress" ||
		protocol.ResponseActionRateLimit != "rate_limit" ||
		protocol.ResponseActionCapturePCAP != "capture_pcap" {
		t.Fatal("unexpected response protocol constants")
	}
	cmd := protocol.ResponseApply{
		NodeID:         "node-1",
		Revision:       4,
		ProtectedCIDRs: []string{"192.0.2.1/32"},
		Leases: []protocol.ResponseLease{{
			LeaseID:         "l1",
			NetworkDomainID: "dom-1",
			AttackerIP:      "198.51.100.42",
			Action:          protocol.ResponseActionRateLimit,
			RatePerSec:      10,
			Burst:           20,
			ExpiresAtUnix:   1700000600,
		}},
	}
	raw, err := json.Marshal(cmd)
	if err != nil {
		t.Fatal(err)
	}
	var got protocol.ResponseApply
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.Revision != 4 || len(got.Leases) != 1 || got.Leases[0].RatePerSec != 10 {
		t.Fatalf("round-trip mismatch: %+v", got)
	}
}

func TestParseCanonicalHostIP(t *testing.T) {
	valid := map[string]string{
		"198.51.100.42":    "198.51.100.42",
		"198.51.100.42/32": "198.51.100.42",
		"2001:db8::42":     "2001:db8::42",
		"2001:db8::42/128": "2001:db8::42",
	}
	for in, want := range valid {
		got, err := ParseCanonicalHostIP(in)
		if err != nil || got.String() != want {
			t.Fatalf("ParseCanonicalHostIP(%q) = %v, %v; want %q", in, got, err, want)
		}
	}
	invalid := []string{
		"",
		"198.51.100.0/24",
		"198.51.100.0/31",
		"0.0.0.0/0",
		"2001:db8::/64",
		"2001:db8::/127",
		"127.0.0.1",
		"::1",
		"0.0.0.0",
		"::",
		"169.254.1.1",
		"fe80::1",
		"fe80::1%eth0",
		"224.0.0.1",
		"::ffff:198.51.100.42",
	}
	for _, raw := range invalid {
		if got, err := ParseCanonicalHostIP(raw); err == nil {
			t.Fatalf("expected ParseCanonicalHostIP(%q) error, got %v", raw, got)
		}
	}
}

func TestManagerGuardrailsManifestDigestReaperAndKillSwitch(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(1700000000, 0)
	var mu sync.Mutex
	curNow := now

	backend := &fakeBackend{
		caps:     []string{protocol.ResponseBlockCapability, protocol.ResponseRateCapability},
		manifest: filepath.Join(dir, ManifestFilename),
	}
	mgr, err := New(dir, "node-1", ManagerOptions{
		Backend: backend,
		HostAddrs: func() []netip.Addr {
			return []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.10")}
		},
		DNSServers: func() []netip.Addr {
			return []netip.Addr{netip.MustParseAddr("192.0.2.53")}
		},
		ServerPeerIP: "192.0.2.250",
		Now: func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return curNow
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Shutdown()

	// 1. Protected IPs (gateway, DNS, :8443 server peer, cmd ProtectedCIDRs) are bypassed.
	rec := mgr.Apply(context.Background(), protocol.ResponseApply{
		NodeID:         "node-1",
		Revision:       1,
		ProtectedCIDRs: []string{"192.0.2.99/32"},
		Leases: []protocol.ResponseLease{
			{LeaseID: "l-gw", AttackerIP: "192.0.2.1", Action: protocol.ResponseActionBlock, ExpiresAtUnix: now.Unix() + 300},
			{LeaseID: "l-dns", AttackerIP: "192.0.2.53", Action: protocol.ResponseActionBlock, ExpiresAtUnix: now.Unix() + 300},
			{LeaseID: "l-srv", AttackerIP: "192.0.2.250", Action: protocol.ResponseActionBlock, ExpiresAtUnix: now.Unix() + 300},
			{LeaseID: "l-cmd", AttackerIP: "192.0.2.99", Action: protocol.ResponseActionBlock, ExpiresAtUnix: now.Unix() + 300},
			{LeaseID: "l-ok", AttackerIP: "198.51.100.42", Action: protocol.ResponseActionBlock, ExpiresAtUnix: now.Unix() + 300},
		},
	})
	if rec.Status != protocol.ResponseStatusBypassedProtected {
		t.Fatalf("expected bypassed_protected, got %+v", rec)
	}
	if len(rec.ActiveLeaseIDs) != 1 || rec.ActiveLeaseIDs[0] != "l-ok" || len(rec.AppliedDigest) != 64 {
		t.Fatalf("unexpected receipt: %+v", rec)
	}
	if !backend.sawManifest {
		t.Fatal("expected atomic 0600 response-leases.json persisted before backend Reconcile")
	}

	// 2. Rejects broader prefix and out-of-bounds TTLs.
	bad := mgr.Apply(context.Background(), protocol.ResponseApply{
		NodeID:   "node-1",
		Revision: 2,
		Leases: []protocol.ResponseLease{
			{LeaseID: "l-cidr", AttackerIP: "198.51.100.0/24", Action: protocol.ResponseActionBlock, ExpiresAtUnix: now.Unix() + 300},
			{LeaseID: "l-short", AttackerIP: "198.51.100.43", Action: protocol.ResponseActionBlock, ExpiresAtUnix: now.Unix() + 30},
			{LeaseID: "l-long", AttackerIP: "198.51.100.44", Action: protocol.ResponseActionBlock, ExpiresAtUnix: now.Unix() + 90000},
		},
	})
	if bad.Status != protocol.ResponseStatusError || len(bad.ActiveLeaseIDs) != 0 {
		t.Fatalf("expected error on invalid prefix/TTL, got %+v", bad)
	}

	// 3. Canonical digest is order-independent.
	rA := mgr.Apply(context.Background(), protocol.ResponseApply{
		NodeID:   "node-1",
		Revision: 3,
		Leases: []protocol.ResponseLease{
			{LeaseID: "b", AttackerIP: "198.51.100.2", Action: protocol.ResponseActionBlock, ExpiresAtUnix: now.Unix() + 300},
			{LeaseID: "a", AttackerIP: "198.51.100.1", Action: protocol.ResponseActionRateLimit, RatePerSec: 10, Burst: 20, ExpiresAtUnix: now.Unix() + 300},
		},
	})
	rB := mgr.Apply(context.Background(), protocol.ResponseApply{
		NodeID:   "node-1",
		Revision: 4,
		Leases: []protocol.ResponseLease{
			{LeaseID: "a", AttackerIP: "198.51.100.1", Action: protocol.ResponseActionRateLimit, RatePerSec: 10, Burst: 20, ExpiresAtUnix: now.Unix() + 300},
			{LeaseID: "b", AttackerIP: "198.51.100.2", Action: protocol.ResponseActionBlock, ExpiresAtUnix: now.Unix() + 300},
		},
	})
	if rA.Status != protocol.ResponseStatusSynced || rB.Status != protocol.ResponseStatusSynced || rA.AppliedDigest != rB.AppliedDigest {
		t.Fatalf("digest mismatch: %+v vs %+v", rA, rB)
	}

	// 4. Stale revision rejected.
	if stale := mgr.Apply(context.Background(), protocol.ResponseApply{NodeID: "node-1", Revision: 2}); stale.Status != protocol.ResponseStatusError {
		t.Fatalf("expected stale revision error, got %+v", stale)
	}

	// 5. Reaper withdraws expired leases.
	mu.Lock()
	curNow = now.Add(301 * time.Second)
	mu.Unlock()
	mgr.reapExpired()
	backend.mu.Lock()
	left := len(backend.lastActive)
	backend.mu.Unlock()
	if left != 0 {
		t.Fatalf("expected 0 active leases after expiry reap, got %d", left)
	}

	// 6. KillSwitch flushes instantly.
	flushesBefore := backend.flushes
	ks := mgr.KillSwitch(10)
	if ks.Status != protocol.ResponseStatusSynced || len(ks.ActiveLeaseIDs) != 0 || backend.flushes <= flushesBefore {
		t.Fatalf("kill switch failed: %+v flushes=%d", ks, backend.flushes)
	}
}

func TestManagerCapturePCAPUploadAndAsyncReceipt(t *testing.T) {
	now := time.Unix(1700000000, 0)
	payload := []byte("synthetic-pcap-stream-bytes")
	wantSum := sha256.Sum256(payload)
	wantHex := hex.EncodeToString(wantSum[:])

	uploaded := make(chan string, 1)
	receipts := make(chan protocol.ResponseReceipt, 1)

	mgr, err := New(t.TempDir(), "node-pcap", ManagerOptions{
		Backend:    &fakeBackend{},
		HostAddrs:  func() []netip.Addr { return nil },
		DNSServers: func() []netip.Addr { return nil },
		Now:        func() time.Time { return now },
		PCAPCapture: func(_ context.Context, ip netip.Addr, port uint16, maxBytes int64, dst io.Writer) error {
			if ip.String() != "198.51.100.77" || port != 8443 || maxBytes != 1024 {
				t.Errorf("unexpected capture args ip=%s port=%d max=%d", ip, port, maxBytes)
			}
			_, err := dst.Write(payload)
			return err
		},
		PCAPUpload: func(_ context.Context, lease protocol.ResponseLease, digest string, r io.Reader) error {
			data, _ := io.ReadAll(r)
			if !bytes.Equal(data, payload) || digest != wantHex || lease.LeaseID != "pcap-1" {
				t.Errorf("unexpected upload data=%q digest=%s lease=%+v", data, digest, lease)
			}
			uploaded <- digest
			return nil
		},
		OnReceipt: func(r protocol.ResponseReceipt) { receipts <- r },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Shutdown()

	rec := mgr.Apply(context.Background(), protocol.ResponseApply{
		NodeID:   "node-pcap",
		Revision: 1,
		Leases: []protocol.ResponseLease{{
			LeaseID:       "pcap-1",
			AttackerIP:    "198.51.100.77",
			Action:        protocol.ResponseActionCapturePCAP,
			PCAPMaxBytes:  1024,
			ExpiresAtUnix: now.Unix() + 120,
		}},
	})
	if rec.Status != protocol.ResponseStatusSynced {
		t.Fatalf("apply failed: %+v", rec)
	}
	select {
	case got := <-uploaded:
		if got != wantHex {
			t.Fatalf("uploaded digest = %s, want %s", got, wantHex)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for PCAP upload")
	}
	select {
	case asyncRec := <-receipts:
		if asyncRec.PCAPArtifactSHA != wantHex {
			t.Fatalf("receipt pcap_artifact_sha256 = %s, want %s", asyncRec.PCAPArtifactSHA, wantHex)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for async PCAP receipt")
	}
}

func TestBuildNftAndPfRulesetInvariants(t *testing.T) {
	now := time.Unix(1700000000, 0)
	prot := []netip.Prefix{
		netip.MustParsePrefix("192.0.2.1/32"),
		netip.MustParsePrefix("2001:db8::1/128"),
	}
	leases := []protocol.ResponseLease{
		{LeaseID: "l-b4", AttackerIP: "198.51.100.42", Action: protocol.ResponseActionBlock, ExpiresAtUnix: now.Unix() + 300},
		{LeaseID: "l-b6", AttackerIP: "2001:db8::99", Action: protocol.ResponseActionBlock, ExpiresAtUnix: now.Unix() + 120},
		{LeaseID: "l-r4", AttackerIP: "198.51.100.43", Action: protocol.ResponseActionRateLimit, RatePerSec: 10, Burst: 20, ExpiresAtUnix: now.Unix() + 1800},
	}

	nft := BuildNftRuleset(prot, leases, now)
	if !strings.Contains(nft, "table inet honeynet_guard_response") {
		t.Fatalf("missing isolated nft table:\n%s", nft)
	}
	idxP4 := strings.Index(nft, "ip saddr @protected_v4 accept")
	idxP6 := strings.Index(nft, "ip6 saddr @protected_v6 accept")
	idxDrop := strings.Index(nft, "ip saddr @blocked_v4 drop")
	if idxP4 < 0 || idxP6 < 0 || idxDrop < 0 || idxP4 > idxDrop || idxP6 > idxDrop {
		t.Fatalf("protected accept rules must appear before drop rules:\n%s", nft)
	}
	for _, want := range []string{
		"flags timeout",
		"198.51.100.42 timeout 300s",
		"2001:db8::99 timeout 120s",
		"198.51.100.43 timeout 1800s",
		"meter rl_meter_v4_10_20 { ip saddr limit rate over 10/second burst 20 packets } drop",
	} {
		if !strings.Contains(nft, want) {
			t.Fatalf("missing %q in nft ruleset:\n%s", want, nft)
		}
	}

	pf := BuildPfAnchorRuleset(prot, leases, now)
	if !strings.Contains(pf, "com.honeynet.response") || !strings.Contains(pf, "pass in quick from <honeynet_protected> to any") || !strings.Contains(pf, "block drop in quick from 198.51.100.42 to any") {
		t.Fatalf("unexpected pf anchor ruleset:\n%s", pf)
	}
	idxTable := strings.Index(pf, "table <honeynet_ratelimit> persist")
	idxProt := strings.Index(pf, "pass in quick from <honeynet_protected> to any")
	idxRLDrop := strings.Index(pf, "block drop quick from <honeynet_ratelimit> to any")
	idxOverload := strings.Index(pf, "overload <honeynet_ratelimit>")
	if idxTable < 0 || idxProt < 0 || idxRLDrop < 0 || idxOverload < 0 {
		t.Fatalf("missing pf ratelimit table or drop rule:\n%s", pf)
	}
	if !(idxTable < idxProt && idxProt < idxRLDrop && idxRLDrop < idxOverload) {
		t.Fatalf("invalid pf rule order (table < protected < ratelimit_drop < overload):\n%s", pf)
	}
	// Block-only ruleset omits unused ratelimit table and drop rule.
	pfBlockOnly := BuildPfAnchorRuleset(prot, leases[:1], now)
	if strings.Contains(pfBlockOnly, "honeynet_ratelimit") {
		t.Fatalf("unexpected honeynet_ratelimit in block-only pf ruleset:\n%s", pfBlockOnly)
	}
}

func TestCaptureUsesStateDirTempAndCleanupStateDirRemovesPCAPTemp(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(1700000000, 0)
	wantDir := filepath.Join(dir, PCAPTempDirName)

	mgr, err := New(dir, "node-pcap-dir", ManagerOptions{
		Backend:    &fakeBackend{},
		HostAddrs:  func() []netip.Addr { return nil },
		DNSServers: func() []netip.Addr { return nil },
		Now:        func() time.Time { return now },
		PCAPCapture: func(_ context.Context, _ netip.Addr, _ uint16, _ int64, dst io.Writer) error {
			f, ok := dst.(*os.File)
			if !ok {
				t.Errorf("expected *os.File temp capture destination, got %T", dst)
				return nil
			}
			if filepath.Dir(f.Name()) != wantDir {
				t.Errorf("temp pcap dir = %q, want %q", filepath.Dir(f.Name()), wantDir)
			}
			_, err := dst.Write([]byte("pcap"))
			return err
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Shutdown()

	rec := mgr.Apply(context.Background(), protocol.ResponseApply{
		NodeID:   "node-pcap-dir",
		Revision: 1,
		Leases: []protocol.ResponseLease{{
			LeaseID:       "pcap-tmp-1",
			AttackerIP:    "198.51.100.77",
			Action:        protocol.ResponseActionCapturePCAP,
			ExpiresAtUnix: now.Unix() + 120,
		}},
	})
	if rec.Status != protocol.ResponseStatusSynced {
		t.Fatalf("apply failed: %+v", rec)
	}
	mgr.Shutdown()

	// Simulate orphaned partial captures left behind by SIGKILL.
	if err := os.MkdirAll(wantDir, 0700); err != nil {
		t.Fatal(err)
	}
	staleFile := filepath.Join(wantDir, "honeynet-pcap-stale.pcap")
	if err := os.WriteFile(staleFile, []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	keepFile := filepath.Join(dir, "keep.txt")
	if err := os.WriteFile(keepFile, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := CleanupStateDir(dir); err != nil {
		t.Fatalf("CleanupStateDir failed: %v", err)
	}
	if _, err := os.Stat(staleFile); !os.IsNotExist(err) {
		t.Fatalf("expected stale pcap temp file removed, err=%v", err)
	}
	if _, err := os.Stat(keepFile); err != nil {
		t.Fatalf("unrelated file in stateDir was removed: %v", err)
	}
}

func TestParseResolvConfNameservers(t *testing.T) {
	p := filepath.Join(t.TempDir(), "resolv.conf")
	content := "# comment\nnameserver 192.0.2.53\nnameserver 2001:db8::53 # inline\nsearch corp.local\n"
	if err := os.WriteFile(p, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	got := parseResolvConfNameservers(p)
	if len(got) != 2 || got[0].String() != "192.0.2.53" || got[1].String() != "2001:db8::53" {
		t.Fatalf("unexpected DNS servers: %v", got)
	}
}

func buildEthIPv4(vlanTags []uint16, proto uint8, src, dst netip.Addr, sport, dport uint16) []byte {
	var buf bytes.Buffer
	buf.Write(make([]byte, 12)) // dst/src MAC
	for _, tag := range vlanTags {
		_ = binary.Write(&buf, binary.BigEndian, tag)
		buf.Write([]byte{0x00, 0x64}) // TCI
	}
	_ = binary.Write(&buf, binary.BigEndian, uint16(etherIPv4))
	ip := make([]byte, 20)
	ip[0] = 0x45
	ip[9] = proto
	s := src.As4()
	d := dst.As4()
	copy(ip[12:16], s[:])
	copy(ip[16:20], d[:])
	buf.Write(ip)
	l4 := make([]byte, 8)
	binary.BigEndian.PutUint16(l4[0:2], sport)
	binary.BigEndian.PutUint16(l4[2:4], dport)
	buf.Write(l4)
	return buf.Bytes()
}

func buildEthIPv6(vlanTags []uint16, nextHdr uint8, src, dst netip.Addr, sport, dport uint16) []byte {
	var buf bytes.Buffer
	buf.Write(make([]byte, 12))
	for _, tag := range vlanTags {
		_ = binary.Write(&buf, binary.BigEndian, tag)
		buf.Write([]byte{0x00, 0x64})
	}
	_ = binary.Write(&buf, binary.BigEndian, uint16(etherIPv6))
	ip := make([]byte, 40)
	ip[0] = 0x60
	ip[6] = nextHdr
	s := src.As16()
	d := dst.As16()
	copy(ip[8:24], s[:])
	copy(ip[24:40], d[:])
	buf.Write(ip)
	l4 := make([]byte, 8)
	binary.BigEndian.PutUint16(l4[0:2], sport)
	binary.BigEndian.PutUint16(l4[2:4], dport)
	buf.Write(l4)
	return buf.Bytes()
}

func TestAttackerPCAPFilterIPv4AndIPv6(t *testing.T) {
	att4 := netip.MustParseAddr("198.51.100.42")
	vic4 := netip.MustParseAddr("192.0.2.10")
	other4 := netip.MustParseAddr("203.0.113.9")

	prog4, err := BuildAttackerPCAPFilter(att4, 8443)
	if err != nil {
		t.Fatal(err)
	}
	cases4 := []struct {
		name string
		pkt  []byte
		want bool
	}{
		{"untagged ingress tcp", buildEthIPv4(nil, 6, att4, vic4, 55555, 22), true},
		{"untagged egress tcp", buildEthIPv4(nil, 6, vic4, att4, 22, 55555), true},
		{"vlan tcp", buildEthIPv4([]uint16{etherVLAN}, 6, att4, vic4, 55555, 443), true},
		{"qinq udp", buildEthIPv4([]uint16{etherQinQ, etherVLAN}, 17, att4, vic4, 55555, 53), true},
		{"icmp match", buildEthIPv4(nil, 1, att4, vic4, 0, 0), true},
		{"exclude tcp dport 8443", buildEthIPv4(nil, 6, att4, vic4, 55555, 8443), false},
		{"exclude tcp sport 8443", buildEthIPv4(nil, 6, vic4, att4, 8443, 55555), false},
		{"exclude udp dport 8443", buildEthIPv4(nil, 17, att4, vic4, 55555, 8443), false},
		{"drop unrelated ip", buildEthIPv4(nil, 6, other4, vic4, 55555, 22), false},
	}
	for _, tc := range cases4 {
		got := EvaluatePCAPBPF(prog4, tc.pkt) > 0
		if got != tc.want {
			t.Fatalf("IPv4 %s: got=%v want=%v", tc.name, got, tc.want)
		}
	}

	att6 := netip.MustParseAddr("2001:db8::42")
	vic6 := netip.MustParseAddr("2001:db8::10")
	other6 := netip.MustParseAddr("2001:db8::99")

	prog6, err := BuildAttackerPCAPFilter(att6, 8443)
	if err != nil {
		t.Fatal(err)
	}
	cases6 := []struct {
		name string
		pkt  []byte
		want bool
	}{
		{"v6 ingress tcp", buildEthIPv6(nil, 6, att6, vic6, 55555, 22), true},
		{"v6 egress tcp", buildEthIPv6(nil, 6, vic6, att6, 22, 55555), true},
		{"v6 vlan udp", buildEthIPv6([]uint16{etherVLAN}, 17, att6, vic6, 55555, 53), true},
		{"v6 icmpv6", buildEthIPv6(nil, 58, att6, vic6, 0, 0), true},
		{"v6 exclude dport 8443", buildEthIPv6(nil, 6, att6, vic6, 55555, 8443), false},
		{"v6 exclude sport 8443", buildEthIPv6(nil, 17, vic6, att6, 8443, 55555), false},
		{"v6 drop unrelated", buildEthIPv6(nil, 6, other6, vic6, 55555, 22), false},
	}
	for _, tc := range cases6 {
		got := EvaluatePCAPBPF(prog6, tc.pkt) > 0
		if got != tc.want {
			t.Fatalf("IPv6 %s: got=%v want=%v", tc.name, got, tc.want)
		}
	}
}

func TestPCAPWriterFormatAndByteCap(t *testing.T) {
	var buf bytes.Buffer
	const capBytes = PCAPGlobalHeaderLen + PCAPPacketHeaderLen + 60
	pw, err := NewPCAPWriter(&buf, capBytes, 1500)
	if err != nil {
		t.Fatal(err)
	}
	pkt := bytes.Repeat([]byte{0xab}, 60)
	if err := pw.WritePacket(time.Unix(1700000000, 123456000), pkt); err != nil {
		t.Fatal(err)
	}
	if err := pw.WritePacket(time.Unix(1700000001, 0), pkt); !errors.Is(err, ErrPCAPLimitReached) {
		t.Fatalf("expected ErrPCAPLimitReached, got %v", err)
	}
	raw := buf.Bytes()
	if len(raw) != capBytes {
		t.Fatalf("len=%d want=%d", len(raw), capBytes)
	}
	if magic := binary.LittleEndian.Uint32(raw[0:4]); magic != 0xa1b2c3d4 {
		t.Fatalf("bad pcap magic: %#x", magic)
	}
	if maj := binary.LittleEndian.Uint16(raw[4:6]); maj != 2 {
		t.Fatalf("bad version major: %d", maj)
	}
	if min := binary.LittleEndian.Uint16(raw[6:8]); min != 4 {
		t.Fatalf("bad version minor: %d", min)
	}
	if link := binary.LittleEndian.Uint32(raw[20:24]); link != 1 {
		t.Fatalf("bad linktype: %d", link)
	}
}

func TestManagerShutdownJoinsCaptureAndReaperAndSuppressesLateReceipt(t *testing.T) {
	now := time.Unix(1700000000, 0)
	started := make(chan struct{})
	release := make(chan struct{})
	captureDone := make(chan struct{})
	var lateReceipt sync.Mutex
	receiptCount := 0

	mgr, err := New(t.TempDir(), "node-sd", ManagerOptions{
		Backend:    &fakeBackend{},
		HostAddrs:  func() []netip.Addr { return nil },
		DNSServers: func() []netip.Addr { return nil },
		Now:        func() time.Time { return now },
		PCAPCapture: func(ctx context.Context, _ netip.Addr, _ uint16, _ int64, dst io.Writer) error {
			close(started)
			<-ctx.Done()
			<-release
			_, _ = dst.Write([]byte("pcap-partial"))
			close(captureDone)
			return ctx.Err()
		},
		OnReceipt: func(protocol.ResponseReceipt) {
			lateReceipt.Lock()
			receiptCount++
			lateReceipt.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	reaperCtx, reaperCancel := context.WithCancel(context.Background())
	defer reaperCancel()
	mgr.Start(reaperCtx)

	rec := mgr.Apply(context.Background(), protocol.ResponseApply{
		NodeID:   "node-sd",
		Revision: 1,
		Leases: []protocol.ResponseLease{{
			LeaseID:       "pcap-sd",
			AttackerIP:    "198.51.100.88",
			Action:        protocol.ResponseActionCapturePCAP,
			ExpiresAtUnix: now.Unix() + 120,
		}},
	})
	if rec.Status != protocol.ResponseStatusSynced {
		t.Fatalf("apply failed: %+v", rec)
	}
	<-started

	shutdownReturned := make(chan struct{})
	go func() {
		mgr.Shutdown()
		close(shutdownReturned)
	}()

	select {
	case <-shutdownReturned:
		t.Fatal("Shutdown returned before in-flight capture finished")
	case <-time.After(30 * time.Millisecond):
	}
	close(release)
	<-captureDone
	select {
	case <-shutdownReturned:
	case <-time.After(2 * time.Second):
		t.Fatal("Shutdown did not return after capture finished")
	}

	lateReceipt.Lock()
	got := receiptCount
	lateReceipt.Unlock()
	if got != 0 {
		t.Fatalf("expected 0 late receipts after Shutdown, got %d", got)
	}
}
