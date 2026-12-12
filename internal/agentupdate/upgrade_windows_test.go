//go:build windows

package agentupdate

import (
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/honeynet/honeynet/internal/agent/config"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/detection"
	"github.com/honeynet/honeynet/internal/nodepki"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	testNode       = "windows-loopback"
	initialVersion = "0.0.0-windows-check"
	goodVersion    = "0.0.1-windows-check"
	unreadyVersion = "0.0.2-windows-check"
)

// Only the isolated Actions job may create the actual Agent's fixed SCM name.
// CreateService must succeed before any operation (including cleanup) on it.
func TestWindowsHostedAgentUpgrade(t *testing.T) {
	work := os.Getenv("HONEYNET_WINDOWS_SERVICE_TEST")
	if work == "" {
		t.Skip("requires scripts/test-windows-runtime.ps1 -HostedServiceCheck")
	}
	if os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" ||
		os.Getenv("RUNNER_OS") != "Windows" || !filepath.IsAbs(work) ||
		!strings.EqualFold(filepath.Dir(work), filepath.Clean(os.Getenv("RUNNER_TEMP"))) ||
		!strings.HasPrefix(filepath.Base(work), "Honeynet runtime ") {
		t.Fatal("SCM validation requires the hosted runner's disposable directory")
	}
	dir := filepath.Join(work, "Agent install")
	target := filepath.Join(dir, "agent.exe")
	initial := filepath.Join(work, "agent.exe")
	good := filepath.Join(work, "candidate.exe")
	unready := filepath.Join(work, "unready.exe")
	requireWindowsOK(t, copyExecutable(initial, target))
	g := newWindowsGateway(t, good, unready)
	cfg := config.Config{
		ConfigPath: filepath.Join(dir, "agent.json"), StateDir: filepath.Join(dir, "state"),
		TemplateRoot: filepath.Join(dir, "templates"), NodeID: testNode, RegistrationToken: g.token,
		ServerURL: g.url, AgentURL: g.url, CAFingerprint: g.ca.CAFingerprint(),
	}
	requireWindowsOK(t, cfg.Save())
	manager := Manager{StateDir: cfg.StateDir}
	service := newTestAgentService(t, target, cfg.ConfigPath)
	requireWindowsOK(t, service.Start())
	first := g.connect(t, service, initialVersion)
	first.ready(t, "", "")
	g.checkEvent(t)
	saved, err := config.Load(cfg.ConfigPath)
	requireWindowsOK(t, err)
	if !saved.HasCertificate() || saved.RegistrationToken != "" || saved.UpdatePublicKey != g.signer.PublicKey() {
		t.Fatal("Agent did not persist enrollment and update trust")
	}
	t.Log("LocalService Agent enrolled, applied rules and delivered a loopback event over mTLS")

	update := g.command(t, goodVersion, good)
	invalid := update
	invalid.Size++
	first.upgrade(t, invalid, "signature verification failed")
	if g.downloads.Load() != 0 || manager.Status() != nil || windowsDigest(t, target) != windowsDigest(t, initial) {
		t.Fatal("invalid signature reached download or changed the installed Agent")
	}
	corrupt := update
	corrupt.URL = "/unready"
	first.upgrade(t, corrupt, "SHA-256")
	if g.downloads.Load() != 1 || manager.Status() != nil || windowsDigest(t, target) != windowsDigest(t, initial) {
		t.Fatal("unexpected payload changed the installed Agent")
	}
	first.upgrade(t, update, "")
	second := g.connect(t, service, goodVersion)
	g.checkPending(t, &manager, target, good, initial, first.pid, second.pid)
	second.ready(t, "healthy", update.TaskID)
	healthy := manager.Status()
	if healthy == nil || healthy.Status != "healthy" || !healthy.BusinessReady || time.Since(healthy.InstalledAt) < ObservationWindow ||
		healthy.RuleDigest != detection.Digest(g.rules) || healthy.PotRevision != g.pots.Revision {
		t.Fatal("missing stable readiness evidence")
	}
	if _, err := os.Stat(healthy.BackupPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("confirmed backup was not released")
	}
	g.checkEvent(t)
	t.Log("tampering rejected, signed update restarted with a new PID and passed business checks")

	// Keep heartbeats and the listener alive, but omit the fresh ruleset.
	// The real two-minute Agent watchdog must restore the known-good binary.
	next := g.command(t, unreadyVersion, unready)
	second.upgrade(t, next, "")
	third := g.connect(t, service, unreadyVersion)
	g.checkPending(t, &manager, target, unready, good, second.pid, third.pid)
	third.awaitRollback(t)
	restored := g.connect(t, service, goodVersion)
	restored.ready(t, "rolled_back", next.TaskID)
	state := manager.Status()
	if state == nil || state.Status != "rolled_back" || state.BusinessReady || state.RollbackAttempts != 1 ||
		!strings.Contains(state.LastError, "waiting for detection rules") || time.Now().Before(state.HealthDeadline) ||
		restored.pid == third.pid || windowsDigest(t, target) != windowsDigest(t, good) {
		t.Fatal("watchdog did not restore the last confirmed Agent")
	}
	g.checkEvent(t)
	if g.enrollments.Load() != 1 || g.downloads.Load() != 3 {
		t.Fatal("unexpected enrollment or download count")
	}
	t.Log("watchdog restored the previous image, mTLS identity, listener, rule match and upload")
}

func requireWindowsOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func windowsDigest(t *testing.T, path string) string {
	t.Helper()
	f, err := os.Open(path)
	requireWindowsOK(t, err)
	defer f.Close()
	sum := sha256.New()
	_, err = io.Copy(sum, f)
	requireWindowsOK(t, err)
	return fmt.Sprintf("%x", sum.Sum(nil))
}

func newTestAgentService(t *testing.T, exe, cfg string) *mgr.Service {
	t.Helper()
	scm, err := mgr.Connect()
	requireWindowsOK(t, err)
	t.Cleanup(func() { scm.Disconnect() })
	s, err := scm.CreateService("HoneynetAgent", exe, mgr.Config{
		StartType: mgr.StartManual, ServiceStartName: "NT AUTHORITY\\LocalService",
	}, "--config", cfg)
	requireWindowsOK(t, err)
	t.Cleanup(func() {
		if status, err := s.Query(); err == nil && status.State == svc.Running {
			if _, err := s.Control(svc.Stop); err != nil {
				t.Error(err)
			}
		}
		if err := waitService(s, svc.Stopped); err != nil {
			t.Error(err)
		}
		status, err := s.Query()
		if err != nil || status.ProcessId != 0 || status.Win32ExitCode != 0 {
			t.Errorf("unclean SCM shutdown: exit %d, error %v", status.Win32ExitCode, err)
		}
		if err := s.Delete(); err != nil {
			t.Error(err)
		}
		if err := s.Close(); err != nil {
			t.Error(err)
		}
		for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(100 * time.Millisecond) {
			found, err := scm.OpenService(s.Name)
			if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
				return
			}
			if err == nil {
				found.Close()
			}
			if time.Now().After(deadline) {
				t.Fatal("temporary Agent service still registered")
			}
		}
	})
	// Grant only query/start on this disposable service to LocalService.
	sid, err := windows.CreateWellKnownSid(windows.WinLocalServiceSid)
	requireWindowsOK(t, err)
	sd, err := windows.GetSecurityInfo(s.Handle, windows.SE_SERVICE, windows.DACL_SECURITY_INFORMATION)
	requireWindowsOK(t, err)
	acl, _, err := sd.DACL()
	requireWindowsOK(t, err)
	acl, err = windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessMode: windows.GRANT_ACCESS, AccessPermissions: windows.SERVICE_QUERY_STATUS | windows.SERVICE_START,
		Trustee: windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeType: windows.TRUSTEE_IS_USER,
			TrusteeValue: windows.TrusteeValueFromSID(sid)},
	}}, acl)
	requireWindowsOK(t, err)
	requireWindowsOK(t, windows.SetSecurityInfo(s.Handle, windows.SE_SERVICE, windows.DACL_SECURITY_INFORMATION, nil, nil, acl, nil))
	return s
}

type windowsGateway struct {
	ca                     *nodepki.Authority
	signer                 *Signer
	token, url             string
	connections            chan *websocket.Conn
	events                 chan protocol.Event
	downloads, enrollments atomic.Int32
	rules                  []detection.Rule
	pots                   protocol.PotApply
}

func newWindowsGateway(t *testing.T, good, unready string) *windowsGateway {
	t.Helper()
	pki := t.TempDir()
	ca, err := nodepki.LoadOrCreate(pki, []string{"127.0.0.1"}, 30*24*time.Hour)
	requireWindowsOK(t, err)
	signer, err := LoadOrCreateSigner(pki)
	requireWindowsOK(t, err)
	node, err := ca.IssueNode(testNode, testNode)
	requireWindowsOK(t, err)
	probe, err := net.Listen("tcp4", "127.0.0.1:0")
	requireWindowsOK(t, err)
	port := probe.Addr().(*net.TCPAddr).Port
	requireWindowsOK(t, probe.Close())
	g := &windowsGateway{
		ca: ca, signer: signer, token: rand.Text(),
		connections: make(chan *websocket.Conn, 5), events: make(chan protocol.Event, 10),
		rules: []detection.Rule{{Key: "loopback", Name: "Loopback check", Revision: 1,
			Patterns: []detection.Pattern{{ID: "path", Field: "path", Operator: detection.PatternContains, Value: "/check/"}}}},
		pots: protocol.PotApply{NodeID: testNode, Revision: 7, Pots: []protocol.PotTarget{{
			ID: "local-http", Service: "http", DesiredStatus: "running", Port: port,
			Config: map[string]any{"bind": "127.0.0.1", "body": "agent-ready"},
		}}},
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/agent/v1/register" && r.Method == http.MethodPost &&
			r.Header.Get("X-Node-ID") == testNode && r.Header.Get("X-Node-Token") == g.token && g.enrollments.Add(1) == 1 {
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"ca_certificate": string(node.CACertificate), "client_certificate": string(node.CertificatePEM),
				"client_key": string(node.PrivateKeyPEM), "certificate_expires_at": node.ExpiresAt,
				"update_public_key": signer.PublicKey(), "update_key_id": signer.KeyID(),
			}})
			return
		}
		if len(r.TLS.VerifiedChains) == 0 || nodepki.CertificateSerial(r.TLS.PeerCertificates[0]) != node.Serial {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/agent/v1/ws":
			upgrader := websocket.Upgrader{}
			conn, err := upgrader.Upgrade(w, r, nil)
			if err == nil {
				select {
				case g.connections <- conn:
				default:
					conn.Close()
				}
			}
		case "/candidate", "/unready":
			g.downloads.Add(1)
			path := good
			if r.URL.Path == "/unready" {
				path = unready
			}
			http.ServeFile(w, r, path)
		case "/agent/v1/events:batch":
			z, err := gzip.NewReader(r.Body)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			defer z.Close()
			var batch []protocol.Event
			if json.NewDecoder(io.LimitReader(z, protocol.MaxBatchJSONBytes)).Decode(&batch) != nil || len(batch) != 1 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"ack_ids": []string{batch[0].EventID}}})
			select {
			case g.events <- batch[0]:
			default:
				t.Error("unexpected event backlog")
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	server.TLS = ca.ServerTLSConfig()
	server.StartTLS()
	t.Cleanup(server.Close)
	g.url = server.URL
	return g
}

func (g *windowsGateway) command(t *testing.T, version, path string) Command {
	t.Helper()
	fi, err := os.Stat(path)
	requireWindowsOK(t, err)
	d := Descriptor{Version: version, OS: "windows", Arch: runtime.GOARCH, Size: fi.Size(), SHA256: windowsDigest(t, path)}
	signature, err := g.signer.Sign(d)
	requireWindowsOK(t, err)
	url := "/candidate"
	if version == unreadyVersion {
		url = "/unready"
	}
	return Command{TaskID: rand.Text(), RolloutID: rand.Text(), Attempt: 1, Version: version, OS: d.OS,
		Arch: d.Arch, Size: d.Size, SHA256: d.SHA256, Signature: signature, URL: url}
}

func (g *windowsGateway) checkPending(t *testing.T, m *Manager, target, candidate, old string, oldPID, newPID uint32) {
	t.Helper()
	state := m.Status()
	if oldPID == newPID || state == nil || state.Status != "awaiting_health" || state.BusinessReady ||
		state.BootAttempts != 1 || state.Baseline == nil || !state.Baseline.QueueReady ||
		state.Baseline.RuleDigest != detection.Digest(g.rules) || state.Baseline.PotRevision != g.pots.Revision ||
		len(state.Baseline.RunningPots) != 1 || state.Baseline.RunningPots[0] != "local-http" ||
		windowsDigest(t, target) != windowsDigest(t, candidate) || windowsDigest(t, state.BackupPath) != windowsDigest(t, old) {
		t.Fatal("incorrect pending image, backup, process or business baseline")
	}
}

func (g *windowsGateway) checkEvent(t *testing.T) {
	t.Helper()
	path := "/check/" + rand.Text()
	client := http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d%s", g.pots.Pots[0].Port, path))
	requireWindowsOK(t, err)
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, 100))
	requireWindowsOK(t, err)
	if response.StatusCode != http.StatusOK || string(data) != "agent-ready" {
		t.Fatal("loopback Agent HTTP listener did not respond")
	}
	deadline := time.After(10 * time.Second)
	for {
		select {
		case event := <-g.events:
			if event.Payload["path"] != path {
				continue
			}
			if event.PotID != "local-http" || event.RuleRevision != 1 || len(event.Detections) != 1 || event.Detections[0].RuleKey != "loopback" {
				t.Fatal("Agent did not report the expected loopback rule match")
			}
			return
		case <-deadline:
			t.Fatal("no matching loopback event received")
		}
	}
}

type windowsControl struct {
	conn *websocket.Conn
	pid  uint32
}

type windowsFrame struct {
	ID, Type string
	Payload  struct {
		Version, OS, Arch        string
		Operation, Status, Error string
		TaskID                   string `json:"task_id"`
		Healthy, Success         bool
		Upgrade                  *Report
	}
}

func (g *windowsGateway) connect(t *testing.T, service *mgr.Service, version string) *windowsControl {
	t.Helper()
	var c windowsControl
	select {
	case c.conn = <-g.connections:
		t.Cleanup(func() { c.conn.Close() })
	case <-time.After(60 * time.Second):
		status, _ := service.Query()
		t.Fatalf("no Agent %s handshake, SCM state %d, exit %d/%d", version, status.State, status.Win32ExitCode, status.ServiceSpecificExitCode)
	}
	requireWindowsOK(t, c.conn.SetReadDeadline(time.Now().Add(105*time.Second)))
	hello := c.read(t)
	if hello.Type != "hello" || hello.Payload.Version != version || hello.Payload.OS != "windows" || hello.Payload.Arch != runtime.GOARCH {
		t.Fatalf("unexpected Agent handshake, expected %s/%s", version, runtime.GOARCH)
	}
	requireWindowsOK(t, waitService(service, svc.Running))
	status, err := service.Query()
	requireWindowsOK(t, err)
	if status.ProcessId == 0 || status.State != svc.Running {
		t.Fatal("Agent connected without a running service process")
	}
	c.pid = status.ProcessId
	c.send(t, "hello.ack", map[string]string{"node_id": testNode})
	if version != unreadyVersion {
		c.send(t, "cmd.rules.apply", map[string]any{"revision": 1, "rules": g.rules, "digest": detection.Digest(g.rules)})
	}
	c.send(t, "cmd.pot.apply", g.pots)
	return &c
}

func (c *windowsControl) send(t *testing.T, kind string, payload any) {
	t.Helper()
	requireWindowsOK(t, c.conn.SetWriteDeadline(time.Now().Add(5*time.Second)))
	requireWindowsOK(t, c.conn.WriteJSON(map[string]any{"id": rand.Text(), "type": kind, "payload": payload}))
}

func (c *windowsControl) read(t *testing.T) windowsFrame {
	t.Helper()
	var frame windowsFrame
	requireWindowsOK(t, c.conn.ReadJSON(&frame))
	if frame.Type == "heartbeat" {
		c.send(t, "heartbeat.ack", map[string]string{"ref_id": frame.ID})
	}
	return frame
}

func (c *windowsControl) ready(t *testing.T, want, task string) {
	t.Helper()
	rollbackResult := false
	for {
		frame := c.read(t)
		p := frame.Payload
		switch frame.Type {
		case "result":
			if p.Operation == "upgrade" && want == "rolled_back" {
				rollbackResult = p.TaskID == task && p.Status == want && !p.Success
			} else if !p.Success {
				t.Fatalf("Agent rejected %s snapshot", p.Operation)
			}
		case "heartbeat":
			if !p.Healthy {
				continue
			}
			if want == "" && p.Upgrade == nil {
				return
			}
			if u := p.Upgrade; u != nil && u.TaskID == task && u.Status == want && u.BusinessReady == (want == "healthy") {
				if want == "rolled_back" && !rollbackResult {
					t.Fatal("missing explicit rollback result")
				}
				return
			}
		}
	}
}

func (c *windowsControl) upgrade(t *testing.T, cmd Command, rejection string) {
	t.Helper()
	c.send(t, "cmd.agent.upgrade", cmd)
	for {
		frame := c.read(t)
		p := frame.Payload
		if frame.Type == "result" && p.Operation == "upgrade" && p.TaskID == cmd.TaskID {
			if p.Success != (rejection == "") || !strings.Contains(p.Error, rejection) {
				t.Fatalf("unexpected Agent update result (expected rejection %q)", rejection)
			}
			return
		}
	}
}

func (c *windowsControl) awaitRollback(t *testing.T) {
	t.Helper()
	requireWindowsOK(t, c.conn.SetReadDeadline(time.Now().Add(150*time.Second)))
	observed := false
	for {
		var frame windowsFrame
		if err := c.conn.ReadJSON(&frame); err != nil {
			if !observed {
				t.Fatal("no pending business health evidence before disconnect")
			}
			return
		}
		if frame.Type == "heartbeat" {
			p := frame.Payload
			if p.Healthy || p.Upgrade == nil || p.Upgrade.BusinessReady || p.Upgrade.Status != "awaiting_health" {
				t.Fatal("Agent confirmed an incomplete snapshot")
			}
			observed = observed || strings.Contains(p.Upgrade.LastError, "waiting for detection rules")
			c.send(t, "heartbeat.ack", map[string]string{"ref_id": frame.ID})
		}
	}
}
