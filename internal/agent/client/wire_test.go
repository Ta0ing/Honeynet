package client

import (
	"archive/tar"
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/honeynet/honeynet/internal/agent/config"
	"github.com/honeynet/honeynet/internal/agent/pots"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	agentruntime "github.com/honeynet/honeynet/internal/agent/runtime"
	"github.com/honeynet/honeynet/internal/nodepki"
	"github.com/klauspost/compress/zstd"
)

func TestEdgeLiteFailClosedAndCapabilities(t *testing.T) {
	dir := t.TempDir()
	badTemplate := &config.Config{
		ServerURL:    "https://server.example.invalid",
		AgentURL:     "https://server.example.invalid:8443",
		NodeID:       "edge-bad-1",
		Role:         protocol.AgentRoleEdgeLite,
		TemplateRoot: filepath.Join(dir, "templates"),
		StateDir:     filepath.Join(dir, "state-1"),
	}
	if _, err := New(badTemplate, "test"); err == nil {
		t.Fatal("expected edge_lite with template_root to fail closed")
	}

	badBundle := &config.Config{
		ServerURL:    "https://server.example.invalid",
		AgentURL:     "https://server.example.invalid:8443",
		NodeID:       "edge-bad-2",
		Role:         protocol.AgentRoleEdgeLite,
		WebBundleDir: filepath.Join(dir, "bundles"),
		StateDir:     filepath.Join(dir, "state-2"),
	}
	if _, err := New(badBundle, "test"); err == nil {
		t.Fatal("expected edge_lite with web_bundle_dir to fail closed")
	}

	goodCfg := &config.Config{
		ServerURL:  "https://server.example.invalid",
		AgentURL:   "https://server.example.invalid:8443",
		NodeID:     "edge-1",
		Role:       protocol.AgentRoleEdgeLite,
		StateDir:   filepath.Join(dir, "state-edge"),
		ConfigPath: filepath.Join(dir, "edge.json"),
	}
	if err := goodCfg.Normalize(); err != nil {
		t.Fatal(err)
	}
	c, err := New(goodCfg, "test")
	if err != nil {
		t.Fatal(err)
	}
	defer c.edge.Shutdown()
	defer c.queue.Close()

	if c.runtime != nil {
		t.Fatal("edge_lite must hard-disable local pots runtime")
	}
	if c.decoys != nil {
		t.Fatal("edge_lite without EdgeFileDecoys must disable decoy manager")
	}
	caps := c.capabilities()
	if !slices.Contains(caps, protocol.EdgeForwardCapability) {
		t.Fatalf("edge_lite missing %s: %v", protocol.EdgeForwardCapability, caps)
	}
	if slices.Contains(caps, "decoy.file") {
		t.Fatalf("edge_lite without EdgeFileDecoys must not advertise decoy.file: %v", caps)
	}
	for _, capName := range caps {
		if strings.HasPrefix(capName, "pot.") || capName == protocol.PotReceiptCapability {
			t.Fatalf("edge_lite must NEVER advertise pot capability %q: %v", capName, caps)
		}
	}

	// Verify cmd.edge.apply -> edge.receipt & cmd.pot.apply rejected safely.
	sess, reader := controlTestPair(t)
	edgePayload, _ := json.Marshal(protocol.EdgeForwardApply{
		NodeID:         "edge-1",
		Revision:       2,
		ProtectedCIDRs: []string{"192.0.2.1/32"},
		Tunnels: []protocol.EdgeTunnelRoute{
			{
				RouteID:         "r-1",
				NetworkDomainID: "dom-1",
				ListenMode:      protocol.EdgeListenModeDarkIPTProxy,
				Protocol:        "tcp",
				ListenPort:      0,
				SandboxNodeID:   "sbx-1",
				SandboxAddr:     "198.51.100.55:9443",
				TargetPotID:     "pot-http",
			},
		},
	})
	if err := c.applyEdgeCommand(t.Context(), sess, wsEnvelope{ID: "ref-edge-1", Type: protocol.EdgeApplyCommand, Payload: edgePayload}); err != nil {
		t.Fatal(err)
	}
	var edgeEnv wsEnvelope
	if err := reader.ReadJSON(&edgeEnv); err != nil {
		t.Fatal(err)
	}
	if edgeEnv.Type != protocol.EdgeReceiptType {
		t.Fatalf("expected %s, got %q", protocol.EdgeReceiptType, edgeEnv.Type)
	}
	var edgeReceipt protocol.EdgeReceipt
	if err := json.Unmarshal(edgeEnv.Payload, &edgeReceipt); err != nil {
		t.Fatal(err)
	}
	if edgeReceipt.Status != protocol.EdgeReceiptStatusSynced || edgeReceipt.AppliedRevision != 2 {
		t.Fatalf("unexpected edge receipt: %+v", edgeReceipt)
	}

	// Sense merge must exclude the edge tunnel sandbox endpoint automatically.
	merged, err := c.mergeSenseControlEndpoints(protocol.SenseConfig{Enabled: true, TCPEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(merged.IgnoredCIDRs, "198.51.100.55/32") || !slices.Contains(merged.ExcludedPorts, 9443) {
		t.Fatalf("expected edge sandbox endpoint in merged sense config: %+v", merged)
	}

	// cmd.pot.apply must return error receipt without panicking.
	potPayload, _ := json.Marshal(protocol.PotApply{NodeID: "edge-1", Revision: 1, Pots: []protocol.PotTarget{}})
	if err := c.applyPotCommand(t.Context(), sess, wsEnvelope{ID: "ref-pot-1", Payload: potPayload}); err != nil {
		t.Fatal(err)
	}
	var potEnv wsEnvelope
	if err := reader.ReadJSON(&potEnv); err != nil {
		t.Fatal(err)
	}
	var potReceipt protocol.PotReceipt
	if err := json.Unmarshal(potEnv.Payload, &potReceipt); err != nil {
		t.Fatal(err)
	}
	if potReceipt.Success || potReceipt.Error == "" {
		t.Fatalf("expected edge_lite pot rejection, got %+v", potReceipt)
	}

	// Enable EdgeFileDecoys and verify decoy.file capability appears.
	goodDecoys := *goodCfg
	goodDecoys.StateDir = filepath.Join(dir, "state-edge-decoy")
	goodDecoys.EdgeFileDecoys = true
	cd, err := New(&goodDecoys, "test")
	if err != nil {
		t.Fatal(err)
	}
	defer cd.edge.Shutdown()
	defer cd.queue.Close()
	if cd.decoys == nil || !slices.Contains(cd.capabilities(), "decoy.file") {
		t.Fatalf("expected decoy.file capability with EdgeFileDecoys=true: %v", cd.capabilities())
	}
}

func TestSandboxRoleCapabilitiesAndFailClosed(t *testing.T) {
	dir := t.TempDir()
	bad := &config.Config{
		ServerURL:         "https://server.example.invalid",
		AgentURL:          "https://server.example.invalid:8443",
		NodeID:            "sbx-bad",
		Role:              protocol.AgentRoleSandbox,
		SandboxListenAddr: "127.0.0.1:9443",
		StateDir:          filepath.Join(dir, "state-bad"),
		ConfigPath:        filepath.Join(dir, "bad.json"),
	}
	if err := bad.Normalize(); err != nil {
		t.Fatal(err)
	}
	if _, err := New(bad, "test"); err == nil {
		t.Fatal("expected sandbox without allowed_edge_node_ids to fail closed")
	}

	good := *bad
	good.NodeID = "sbx-1"
	good.StateDir = filepath.Join(dir, "state-good")
	good.AllowedEdgeNodeIDs = []string{"edge-1"}
	c, err := New(&good, "test")
	if err != nil {
		t.Fatal(err)
	}
	defer c.queue.Close()
	if c.sandbox == nil {
		t.Fatal("expected sandbox receiver initialized")
	}
	caps := c.capabilities()
	if !slices.Contains(caps, protocol.SandboxReceiverCapability) {
		t.Fatalf("sandbox missing %s: %v", protocol.SandboxReceiverCapability, caps)
	}
}

func TestResponseSyncAndAutoMergedServerPeerProtection(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{
		ServerURL:  "https://203.0.113.10:8080",
		AgentURL:   "https://203.0.113.10:8443",
		ProxyURL:   "http://198.51.100.9:3128",
		NodeID:     "node-resp",
		StateDir:   dir,
		ConfigPath: filepath.Join(dir, "agent.json"),
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatal(err)
	}
	c, err := New(cfg, "test")
	if err != nil {
		t.Fatal(err)
	}
	defer c.queue.Close()

	// Use the real manager with active :8443 peer IP auto-merged into exemptions.
	c.setServerPeerIP("203.0.113.99")
	c.setBGPPeerIPs([]string{"192.0.2.179"})

	sess, reader := controlTestPair(t)
	now := time.Now().Unix()
	payload, _ := json.Marshal(protocol.ResponseApply{
		NodeID:   "node-resp",
		Revision: 3,
		Leases: []protocol.ResponseLease{
			{
				LeaseID:       "lease-server-peer",
				AttackerIP:    "203.0.113.99",
				Action:        protocol.ResponseActionBlock,
				ExpiresAtUnix: now + 300,
			},
		},
	})
	if err := c.applyResponseCommand(t.Context(), sess, wsEnvelope{ID: "ref-resp-1", Type: protocol.ResponseApplyCommand, Payload: payload}); err != nil {
		t.Fatal(err)
	}
	var env wsEnvelope
	if err := reader.ReadJSON(&env); err != nil {
		t.Fatal(err)
	}
	if env.Type != protocol.ResponseReceiptType {
		t.Fatalf("expected %s, got %q", protocol.ResponseReceiptType, env.Type)
	}
	var rec protocol.ResponseReceipt
	if err := json.Unmarshal(env.Payload, &rec); err != nil {
		t.Fatal(err)
	}
	// On non-Linux hosts without firewall mutation support, bypassed_protected
	// still proves the server peer IP was rejected BEFORE backend mutation.
	if rec.Status != protocol.ResponseStatusBypassedProtected && rec.Status != protocol.ResponseStatusError {
		t.Fatalf("unexpected response receipt: %+v", rec)
	}
	if rec.Status == protocol.ResponseStatusError && len(rec.ActiveLeaseIDs) != 0 {
		t.Fatalf("server peer lease must never become active: %+v", rec)
	}
	if len(rec.ActiveLeaseIDs) != 0 {
		t.Fatalf("expected server peer IP exempted, got active leases %v", rec.ActiveLeaseIDs)
	}

	// Verify sense.MergeControlEndpoints incorporates Server, Proxy, Peer, and BGP endpoints.
	merged, err := c.mergeSenseControlEndpoints(protocol.SenseConfig{Enabled: true, TCPEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, wantCIDR := range []string{"203.0.113.10/32", "198.51.100.9/32", "203.0.113.99/32", "192.0.2.179/32"} {
		if !slices.Contains(merged.IgnoredCIDRs, wantCIDR) {
			t.Fatalf("missing control CIDR %s in %v", wantCIDR, merged.IgnoredCIDRs)
		}
	}
	for _, wantPort := range []int{8080, 8443, 3128, 179} {
		if !slices.Contains(merged.ExcludedPorts, wantPort) {
			t.Fatalf("missing control port %d in %v", wantPort, merged.ExcludedPorts)
		}
	}
}

func TestArtifactUploadDedupPutQuotaAndCleanup(t *testing.T) {
	payload := []byte("sample-binary-bytes-for-vault")
	sum := sha256.Sum256(payload)
	sha := hex.EncodeToString(sum[:])

	var heads, puts atomic.Int32
	var gotKind, gotSize, gotEventID string
	var gotBody []byte
	var headStatus atomic.Int32
	headStatus.Store(http.StatusNotFound)
	var putStatus atomic.Int32
	putStatus.Store(http.StatusCreated)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodHead:
			heads.Add(1)
			w.WriteHeader(int(headStatus.Load()))
		case http.MethodPut:
			puts.Add(1)
			gotKind = r.Header.Get("X-Artifact-Kind")
			gotSize = r.Header.Get("X-Artifact-Size")
			gotEventID = r.Header.Get("X-Source-Event-ID")
			gotBody, _ = io.ReadAll(r.Body)
			w.WriteHeader(int(putStatus.Load()))
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer srv.Close()

	c := &Client{
		cfg:  &config.Config{AgentURL: srv.URL, StateDir: t.TempDir()},
		http: srv.Client(),
	}

	// 1. HEAD 404 -> PUT streams body with exact headers.
	tmpFile, err := os.CreateTemp(t.TempDir(), "spool-*")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = tmpFile.Write(payload)
	_ = tmpFile.Close()

	deduped, err := c.uploadArtifactStream(t.Context(), "sample", sha, int64(len(payload)), "evt-123", func() (io.ReadCloser, error) {
		return os.Open(tmpFile.Name())
	})
	if err != nil || deduped {
		t.Fatalf("upload miss failed: deduped=%v err=%v", deduped, err)
	}
	if heads.Load() != 1 || puts.Load() != 1 || gotKind != "malware_sample" || gotSize != "29" || gotEventID != "evt-123" || !bytes.Equal(gotBody, payload) {
		t.Fatalf("unexpected PUT metadata: heads=%d puts=%d kind=%q size=%q evt=%q body=%q", heads.Load(), puts.Load(), gotKind, gotSize, gotEventID, gotBody)
	}

	// 2. HEAD 200 -> zero-byte dedup (no PUT).
	headStatus.Store(http.StatusOK)
	deduped, err = c.uploadArtifactStream(t.Context(), "sample", sha, int64(len(payload)), "evt-124", func() (io.ReadCloser, error) {
		t.Fatal("openReader must not be called on HEAD 200 dedup")
		return nil, nil
	})
	if err != nil || !deduped || puts.Load() != 1 {
		t.Fatalf("expected zero-byte dedup: deduped=%v puts=%d err=%v", deduped, puts.Load(), err)
	}

	// 3. 507 Vault quota exceeded -> graceful errVaultQuotaExceeded.
	headStatus.Store(http.StatusNotFound)
	putStatus.Store(http.StatusInsufficientStorage)
	_, err = c.uploadArtifactStream(t.Context(), "pcap", sha, int64(len(payload)), "ep-1", func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(payload)), nil
	})
	if !errors.Is(err, errVaultQuotaExceeded) || gotKind != "pcap_slice" {
		t.Fatalf("expected errVaultQuotaExceeded & pcap_slice: kind=%q err=%v", gotKind, err)
	}

	// 4. PCAPUploadFunc wrapper handles io.ReadSeeker and offline server gracefully.
	cOffline := &Client{cfg: &config.Config{AgentURL: "http://127.0.0.1:1", StateDir: t.TempDir()}, http: &http.Client{Timeout: 200 * time.Millisecond}}
	if err := cOffline.uploadPCAPArtifact(t.Context(), protocol.ResponseLease{EpisodeID: "ep-off"}, sha, bytes.NewReader(payload)); err == nil {
		t.Fatal("expected offline pcap upload error")
	}

	// 5. Verify handleCapturedUpload executes without panic on quota/offline.
	c.handleCapturedUpload(&pots.UploadStream{Kind: "sample", SHA256: sha, Size: int64(len(payload))})
}

func makeTestTarZst(t *testing.T, entries []struct {
	name     string
	typeflag byte
	body     []byte
	linkname string
}) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw, err := zstd.NewWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(zw)
	for _, e := range entries {
		tf := e.typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		hdr := &tar.Header{
			Name:     e.name,
			Typeflag: tf,
			Mode:     0644,
			Size:     int64(len(e.body)),
			Linkname: e.linkname,
		}
		if tf == tar.TypeSymlink {
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if tf == tar.TypeReg && len(e.body) > 0 {
			if _, err := tw.Write(e.body); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestWebBundleSyncVerifyAtomicExtractAndRejectMalicious(t *testing.T) {
	manifest := []byte(`{"portal":{"root":"root","index":"index.html","https":false}}`)
	indexHTML := []byte(`<!doctype html><html><body>Login</body></html>`)
	validArchive := makeTestTarZst(t, []struct {
		name     string
		typeflag byte
		body     []byte
		linkname string
	}{
		{name: "config.json", body: manifest},
		{name: "portal/root/index.html", body: indexHTML},
	})
	sum := sha256.Sum256(validArchive)
	validSHA := hex.EncodeToString(sum[:])

	var fetches atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetches.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(validArchive)
	}))
	defer srv.Close()

	stateDir := t.TempDir()
	c := &Client{
		cfg:  &config.Config{AgentURL: srv.URL, StateDir: stateDir, WebBundleDir: filepath.Join(stateDir, "web-bundles")},
		http: srv.Client(),
	}

	dir1, err := c.ensureWebBundle(t.Context(), validSHA)
	if err != nil {
		t.Fatal(err)
	}
	dir2, err := c.ensureWebBundle(t.Context(), validSHA)
	if err != nil || dir1 != dir2 || fetches.Load() != 1 {
		t.Fatalf("expected cached reuse: dir1=%q dir2=%q fetches=%d err=%v", dir1, dir2, fetches.Load(), err)
	}
	got, err := os.ReadFile(filepath.Join(dir1, "portal", "root", "index.html"))
	if err != nil || !bytes.Equal(got, indexHTML) {
		t.Fatalf("extracted index mismatch: %q %v", got, err)
	}

	// SHA mismatch rejected.
	wrongSHA := strings.Repeat("a", 64)
	if _, err := c.ensureWebBundle(t.Context(), wrongSHA); err == nil {
		t.Fatal("expected sha256 mismatch error")
	}

	// Malicious archives rejected.
	badCases := map[string][]byte{
		"symlink": makeTestTarZst(t, []struct {
			name     string
			typeflag byte
			body     []byte
			linkname string
		}{
			{name: "config.json", body: manifest},
			{name: "portal/root/evil", typeflag: tar.TypeSymlink, linkname: "/etc/passwd"},
		}),
		"traversal": makeTestTarZst(t, []struct {
			name     string
			typeflag byte
			body     []byte
			linkname string
		}{
			{name: "config.json", body: manifest},
			{name: "../escape.txt", body: []byte("nope")},
		}),
		"elf": makeTestTarZst(t, []struct {
			name     string
			typeflag byte
			body     []byte
			linkname string
		}{
			{name: "config.json", body: manifest},
			{name: "portal/root/bin", body: []byte("\x7fELF\x02\x01\x01\x00")},
		}),
		"forbidden_ext": makeTestTarZst(t, []struct {
			name     string
			typeflag byte
			body     []byte
			linkname string
		}{
			{name: "config.json", body: manifest},
			{name: "portal/root/secret.pem", body: []byte("-----BEGIN")},
		}),
		"git_segment": makeTestTarZst(t, []struct {
			name     string
			typeflag byte
			body     []byte
			linkname string
		}{
			{name: "config.json", body: manifest},
			{name: "portal/root/.git/config", body: []byte("[core]")},
		}),
		"web_inf_segment": makeTestTarZst(t, []struct {
			name     string
			typeflag byte
			body     []byte
			linkname string
		}{
			{name: "config.json", body: manifest},
			{name: "portal/root/web-inf/web.xml", body: []byte("<web-app/>")},
		}),
	}
	for name, archive := range badCases {
		t.Run("reject_"+name, func(t *testing.T) {
			if err := extractWebBundleArchive(archive, t.TempDir()); err == nil {
				t.Fatalf("expected %s bundle rejected", name)
			}
		})
	}

	// Relative StateDir/WebBundleDir must resolve to absolute path for pots.resolveWebBundle.
	relClient := &Client{cfg: &config.Config{StateDir: "relative-state", WebBundleDir: "relative-state/bundles"}}
	if got := relClient.webBundleRoot(); !filepath.IsAbs(got) {
		t.Fatalf("webBundleRoot() returned relative path %q", got)
	}
	relFallback := &Client{cfg: &config.Config{StateDir: "relative-state"}}
	if got := relFallback.webBundleRoot(); !filepath.IsAbs(got) {
		t.Fatalf("webBundleRoot() fallback returned relative path %q", got)
	}
}

func TestReconcilePotsBundleFailureMarksRuntimeUnready(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	dir := t.TempDir()
	c := &Client{
		cfg:     &config.Config{NodeID: "local", AgentURL: srv.URL, StateDir: dir, WebBundleDir: filepath.Join(dir, "web-bundles")},
		http:    srv.Client(),
		runtime: agentruntime.New(func(protocol.Event) {}),
	}
	defer c.runtime.Shutdown()

	cmd := protocol.PotApply{
		NodeID:   "local",
		Revision: 1,
		Pots: []protocol.PotTarget{
			{
				ID:            "pot-bundle",
				Service:       "http",
				Port:          8080,
				DesiredStatus: "running",
				Config:        map[string]any{"bind": "127.0.0.1", "web_bundle_sha256": strings.Repeat("b", 64)},
			},
		},
	}
	receipt := c.reconcilePots(t.Context(), &wsSession{}, "ref-bundle-fail", cmd)
	if receipt.Success || c.runtime.Ready() {
		t.Fatalf("expected failed receipt and unready runtime: receipt=%+v ready=%v", receipt, c.runtime.Ready())
	}
	if len(receipt.Results) != 1 || receipt.Results[0].PotID != "pot-bundle" || receipt.Results[0].Success {
		t.Fatalf("expected single failed result for pot-bundle, got %+v", receipt.Results)
	}
}

func TestDialBrokeredSandboxViaHTTPConnectProxy(t *testing.T) {
	// 1. Start a mock mTLS :8443 server that accepts Upgrade: honeynet-tunnel-v1.
	auth, err := nodepki.LoadOrCreate(t.TempDir(), []string{"127.0.0.1"}, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	edgeEnroll, err := auth.IssueNode("edge-1", "edge-one")
	if err != nil {
		t.Fatal(err)
	}
	edgeCert, err := tls.X509KeyPair(edgeEnroll.CertificatePEM, edgeEnroll.PrivateKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(auth.CACertificatePEM())

	upstreamLn, err := tls.Listen("tcp", "127.0.0.1:0", auth.ServerTLSConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer upstreamLn.Close()
	go func() {
		conn, err := upstreamLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		if !strings.EqualFold(req.Header.Get("Upgrade"), protocol.EdgeTunnelALPN) {
			_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
			return
		}
		_, _ = conn.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: honeynet-tunnel-v1\r\nConnection: Upgrade\r\n\r\n"))
		buf := make([]byte, 4)
		if _, err := io.ReadFull(br, buf); err == nil {
			_, _ = conn.Write(buf)
		}
	}()

	// 2. Start a minimal HTTP CONNECT proxy verifying Proxy-Authorization and target host.
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("edge:secret"))
	var gotConnect atomic.Bool
	var gotAuthOK atomic.Bool
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyLn.Close()
	go func() {
		pc, err := proxyLn.Accept()
		if err != nil {
			return
		}
		defer pc.Close()
		br := bufio.NewReader(pc)
		req, err := http.ReadRequest(br)
		if err != nil || req.Method != http.MethodConnect {
			return
		}
		gotConnect.Store(true)
		if req.Header.Get("Proxy-Authorization") == wantAuth {
			gotAuthOK.Store(true)
		}
		up, err := net.DialTimeout("tcp", req.Host, 3*time.Second)
		if err != nil {
			_, _ = pc.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
			return
		}
		defer up.Close()
		_, _ = pc.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		go func() { _, _ = io.Copy(up, br) }()
		_, _ = io.Copy(pc, up)
	}()

	proxyURL := (&url.URL{Scheme: "http", User: url.UserPassword("edge", "secret"), Host: proxyLn.Addr().String()}).String()
	c := &Client{
		cfg: &config.Config{
			NodeID:        "edge-1",
			AgentURL:      "https://" + upstreamLn.Addr().String(),
			ProxyURL:      proxyURL,
			TLSServerName: "127.0.0.1",
			StateDir:      t.TempDir(),
		},
		tls: &tls.Config{
			MinVersion:   tls.VersionTLS13,
			RootCAs:      caPool,
			Certificates: []tls.Certificate{edgeCert},
			ServerName:   "127.0.0.1",
		},
	}

	conn, err := c.dialBrokeredSandbox(t.Context(), protocol.EdgeTunnelRoute{
		RouteID:       "r-broker-1",
		SandboxNodeID: "sbx-1",
	})
	if err != nil {
		t.Fatalf("dialBrokeredSandbox via CONNECT proxy failed: %v", err)
	}
	defer conn.Close()
	if !gotConnect.Load() || !gotAuthOK.Load() {
		t.Fatalf("expected authenticated HTTP CONNECT proxy traversal: connect=%v authOK=%v", gotConnect.Load(), gotAuthOK.Load())
	}
	if _, err := conn.Write([]byte("PING")); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, 4)
	if _, err := io.ReadFull(conn, echo); err != nil || string(echo) != "PING" {
		t.Fatalf("unexpected tunnel echo: %q %v", echo, err)
	}
}

func TestHandleCapturedUploadConcurrencyCapDropsGracefully(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := &Client{
		cfg:  &config.Config{AgentURL: srv.URL, StateDir: t.TempDir()},
		http: srv.Client(),
	}
	sem := c.artifactSemaphore()
	for range cap(sem) {
		sem <- struct{}{}
	}
	defer func() {
		for range cap(sem) {
			<-sem
		}
	}()

	done := make(chan struct{})
	go func() {
		defer close(done)
		c.handleCapturedUpload(&pots.UploadStream{
			Kind:   "sample",
			SHA256: strings.Repeat("c", 64),
			Size:   16,
		})
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("handleCapturedUpload blocked despite saturated concurrency semaphore")
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 HTTP requests when semaphore is full, got %d", hits.Load())
	}
}

func TestSegmentedQueueOptInAndMaintenanceSuppression(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{
		ServerURL:      "https://server.example.invalid",
		AgentURL:       "https://server.example.invalid:8443",
		NodeID:         "node-seg",
		SegmentedQueue: true,
		StateDir:       dir,
		ConfigPath:     filepath.Join(dir, "agent.json"),
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatal(err)
	}
	c, err := New(cfg, "test")
	if err != nil {
		t.Fatal(err)
	}
	defer c.queue.Close()
	if _, isSeg := c.queue.SegmentStats(); !isSeg {
		t.Fatal("expected segmented queue enabled when cfg.SegmentedQueue=true")
	}
	if err := c.queue.Add(protocol.NewEvent("test.seg", protocol.Endpoint{IP: "198.51.100.1", Port: 1234}, protocol.Endpoint{IP: "192.0.2.1", Port: 80}, map[string]any{"ok": true}, "test")); err != nil {
		t.Fatal(err)
	}
	if err := c.queue.Ack([]string{c.queue.Batch(1)[0].EventID}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "cursor.bin")); err != nil {
		t.Fatalf("expected cursor.bin created for segmented queue: %v", err)
	}

	decoys := applyDefaultMaintenanceSuppression([]protocol.DecoyTarget{
		{ID: "d-default", Config: map[string]any{"path": "/tmp/a"}},
		{ID: "d-explicit", Config: map[string]any{"path": "/tmp/b", "suppress_maintenance_actors": false}},
	}, true)
	if decoys[0].Config["suppress_maintenance_actors"] != true {
		t.Fatalf("expected default maintenance suppression applied: %+v", decoys[0].Config)
	}
	if decoys[1].Config["suppress_maintenance_actors"] != false {
		t.Fatalf("explicit false must not be overridden: %+v", decoys[1].Config)
	}
}

func TestDefaultConfigLoadEnablesSegmentedQueueAndMigratesLegacy(t *testing.T) {
	dir := t.TempDir()
	legacyPath := filepath.Join(dir, "pending-events.json")
	legacyData := `[{"event_id":"legacy-1","pot_id":"pot-1","service":"ssh","event_type":"ssh.login","ts":1700000000,"src":{"ip":"198.51.100.1","port":5000},"dst":{"ip":"192.0.2.1","port":22},"payload":{"attempt":1}}]`
	if err := os.WriteFile(legacyPath, []byte(legacyData), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(filepath.Join(dir, "agent.json"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.ServerURL = "https://server.example.invalid"
	cfg.AgentURL = "https://server.example.invalid:8443"
	cfg.NodeID = "node-default-seg"
	cfg.StateDir = dir
	if err := cfg.Normalize(); err != nil {
		t.Fatal(err)
	}
	c, err := New(&cfg, "test")
	if err != nil {
		t.Fatal(err)
	}
	defer c.queue.Close()
	if _, isSeg := c.queue.SegmentStats(); !isSeg {
		t.Fatal("expected segmented queue enabled by default from config.Load")
	}
	if c.queue.Len() != 1 || c.queue.Batch(1)[0].EventID != "legacy-1" {
		t.Fatalf("expected legacy event migrated on default startup, got len=%d", c.queue.Len())
	}
	if _, err := os.Stat(filepath.Join(dir, "cursor.bin")); err != nil {
		t.Fatalf("expected cursor.bin after migration: %v", err)
	}
}
