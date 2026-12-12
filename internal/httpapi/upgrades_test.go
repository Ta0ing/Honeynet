package httpapi

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/agentupdate"
	"github.com/honeynet/honeynet/internal/config"
	"github.com/honeynet/honeynet/internal/detection"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func openUpgradeTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	if err := db.AutoMigrate(&store.Node{}, &store.UpgradeTask{}, &store.DetectionRule{}, &store.UpgradeRollout{}); err != nil {
		t.Fatal(err)
	}
	return db
}

func TestResolveRolloutNodesCombinesGroupsAndExplicitNodes(t *testing.T) {
	db := openUpgradeTestDB(t)
	nodes := []store.Node{
		{Base: store.NewBase(), Name: "离线节点", GroupName: "办公网", Status: "offline", OS: "linux", Arch: "amd64"},
		{Base: store.NewBase(), Name: "在线节点", GroupName: "办公网", Status: "online", OS: "linux", Arch: "amd64"},
		{Base: store.NewBase(), Name: "生产节点", GroupName: "生产网", Status: "online", OS: "linux", Arch: "arm64"},
	}
	if err := db.Create(&nodes).Error; err != nil {
		t.Fatal(err)
	}
	resolved, err := resolveRolloutNodes(db, []string{nodes[2].ID, nodes[2].ID}, []string{"办公网"})
	if err != nil {
		t.Fatal(err)
	}
	if len(resolved) != 3 {
		t.Fatalf("resolved %d nodes, want 3", len(resolved))
	}
	if resolved[0].Status != "online" || resolved[1].Status != "online" {
		t.Fatalf("online canaries were not ordered first: %#v", resolved)
	}
}

func TestResolveRolloutNodesRejectsUnknownAndRevokedTargets(t *testing.T) {
	db := openUpgradeTestDB(t)
	revoked := store.Node{Base: store.NewBase(), Name: "已撤销", GroupName: "隔离区", Status: "revoked", OS: "linux", Arch: "amd64"}
	if err := db.Create(&revoked).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := resolveRolloutNodes(db, nil, []string{"不存在"}); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("unknown group returned %v", err)
	}
	if _, err := resolveRolloutNodes(db, nil, []string{"隔离区"}); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("revoked target returned %v", err)
	}
}

func TestCreateRolloutRejectsWindowsWithoutStableSupervisor(t *testing.T) {
	db := openUpgradeTestDB(t)
	if err := db.AutoMigrate(&store.AgentRelease{}, &store.AgentBuild{}, &store.UpgradeRollout{}); err != nil {
		t.Fatal(err)
	}
	release := store.AgentRelease{Base: store.NewBase(), Version: "2.0.0", Status: "active"}
	node := store.Node{Base: store.NewBase(), Name: "Windows 节点", GroupName: "办公网", Status: "online", OS: "windows", Arch: "amd64"}
	if err := db.Create(&release).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&node).Error; err != nil {
		t.Fatal(err)
	}
	build := store.AgentBuild{Base: store.NewBase(), ReleaseID: release.ID, OS: "windows", Arch: "amd64", Filename: "unused.exe", SHA256: strings.Repeat("a", 64), Signature: "signature", Size: 1}
	if err := db.Create(&build).Error; err != nil {
		t.Fatal(err)
	}
	manager := &UpgradeManager{db: db, hub: NewHub(), wake: make(chan struct{}, 1)}
	_, err := manager.CreateRollout(createRolloutInput{Name: "unsafe Windows rollout", ReleaseID: release.ID, NodeIDs: []string{node.ID}}, "admin")
	if err == nil || !strings.Contains(err.Error(), "Linux stable supervisor") {
		t.Fatalf("Windows remote rollout returned %v", err)
	}
}

func TestUpgradeResultPreservesAutomaticRollbackOutcome(t *testing.T) {
	db := openUpgradeTestDB(t)
	task := store.UpgradeTask{
		Base: store.NewBase(), RolloutID: "rollout-1", NodeID: "node-1", BuildID: "build-1",
		FromVersion: "1.0.0", TargetVersion: "2.0.0", Status: "restarting", Attempt: 1,
	}
	if err := db.Create(&task).Error; err != nil {
		t.Fatal(err)
	}
	manager := &UpgradeManager{db: db, hub: NewHub(), wake: make(chan struct{}, 1)}
	report := nodeUpgradeReport{TaskID: task.ID, RolloutID: task.RolloutID, Status: "rolled_back", LastError: "health check failed"}
	manager.NodeResult("other", task.FromVersion, report, false)
	if err := db.First(&task, "id = ?", task.ID).Error; err != nil || task.Status != "restarting" {
		t.Fatalf("accepted result from another node: %#v, %v", task, err)
	}
	manager.NodeResult(task.NodeID, task.FromVersion, report, false)
	if err := db.First(&task, "id = ?", task.ID).Error; err != nil {
		t.Fatal(err)
	}
	if task.Status != "rolled_back" || task.ConfirmedVersion != task.FromVersion || task.CompletedAt == nil || task.LastError != "health check failed" {
		t.Fatalf("rollback result was not preserved: %#v", task)
	}
	if !isUpgradeFailure(task.Status) || !isUpgradeFailure("rollback_failed") || isUpgradeFailure("succeeded") {
		t.Fatal("upgrade failure classification is incorrect")
	}
}

func TestUpgradeHeartbeatWaitsForMatchingHealthyState(t *testing.T) {
	db := openUpgradeTestDB(t)
	task := store.UpgradeTask{
		Base: store.NewBase(), RolloutID: "rollout-1", NodeID: "node-1", BuildID: "build-1",
		FromVersion: "1.0.0", TargetVersion: "2.0.0", Status: "restarting", Attempt: 1,
	}
	if err := db.Create(&task).Error; err != nil {
		t.Fatal(err)
	}
	manager := &UpgradeManager{db: db, hub: NewHub(), wake: make(chan struct{}, 1)}
	node := store.Node{Base: store.Base{ID: task.NodeID}, Version: task.TargetVersion, Status: "online",
		PotRevision: 3, PotAppliedRevision: 3, PotSyncStatus: "synced"}
	if err := db.Create(&node).Error; err != nil {
		t.Fatal(err)
	}
	report := nodeUpgradeReport{TaskID: task.ID, RolloutID: task.RolloutID, TargetVersion: task.TargetVersion,
		Status: "healthy", Attempt: 1, BusinessReady: true, PotRevision: 3, RuleDigest: detection.Digest(nil)}
	for _, tc := range []struct {
		name   string
		change func(*nodeUpgradeReport)
	}{
		{"awaiting", func(r *nodeUpgradeReport) { r.Status = "awaiting_health" }},
		{"legacy handshake", func(r *nodeUpgradeReport) { r.BusinessReady = false }},
		{"other task", func(r *nodeUpgradeReport) { r.TaskID = "other" }},
		{"other rollout", func(r *nodeUpgradeReport) { r.RolloutID = "other" }},
		{"other target", func(r *nodeUpgradeReport) { r.TargetVersion = "3.0.0" }},
		{"other attempt", func(r *nodeUpgradeReport) { r.Attempt++ }},
		{"stale rules", func(r *nodeUpgradeReport) { r.RuleDigest = "old" }},
		{"stale revision", func(r *nodeUpgradeReport) { r.PotRevision-- }},
	} {
		invalid := report
		tc.change(&invalid)
		manager.NodeHeartbeat(task.NodeID, task.TargetVersion, true, &invalid)
		if err := db.First(&task, "id = ?", task.ID).Error; err != nil || task.Status != "restarting" {
			t.Fatalf("%s completed task: %#v, %v", tc.name, task, err)
		}
	}
	manager.NodeHeartbeat(task.NodeID, task.TargetVersion, false, &report)
	manager.NodeHeartbeat(task.NodeID, task.TargetVersion, true, nil)
	if err := db.Model(&node).Update("pot_sync_status", "pending").Error; err != nil {
		t.Fatal(err)
	}
	manager.NodeHeartbeat(task.NodeID, task.TargetVersion, true, &report)
	if err := db.First(&task, "id = ?", task.ID).Error; err != nil || task.Status != "restarting" {
		t.Fatalf("missing readiness completed task: %#v, %v", task, err)
	}
	if err := db.Model(&node).Update("pot_sync_status", "synced").Error; err != nil {
		t.Fatal(err)
	}
	manager.NodeHeartbeat(task.NodeID, task.TargetVersion, true, &report)
	if err := db.First(&task, "id = ?", task.ID).Error; err != nil {
		t.Fatal(err)
	}
	if task.Status != "succeeded" || task.ConfirmedVersion != "2.0.0" ||
		task.ConfirmedPotRevision != 3 || task.ConfirmedRuleDigest != report.RuleDigest {
		t.Fatalf("healthy heartbeat did not complete task: %#v", task)
	}
}

func TestUpgradeTaskViewIncludesNodeIdentity(t *testing.T) {
	task := store.UpgradeTask{Base: store.NewBase(), NodeID: "node-1", Status: "pending", TargetVersion: "2.0.0"}
	node := store.Node{Base: store.Base{ID: "node-1"}, Name: "杭州节点", GroupName: "公网", Status: "online", Version: "1.0.0", OS: "linux", Arch: "amd64"}
	view := upgradeTaskView(task, node)
	nodeView, ok := view["node"].(gin.H)
	if !ok || nodeView["name"] != "杭州节点" || nodeView["group"] != "公网" {
		t.Fatalf("unexpected task node view: %#v", view["node"])
	}
}

func TestScanReleaseSnapshotsImmutableVersionedArtifact(t *testing.T) {
	db := openUpgradeTestDB(t)
	if err := db.AutoMigrate(&store.AgentRelease{}, &store.AgentBuild{}, &store.UpgradeRollout{}); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	downloads := filepath.Join(root, "downloads")
	pki := filepath.Join(root, "pki")
	if err := os.MkdirAll(downloads, 0755); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(downloads, "honeynet-agent-linux-amd64")
	if err := os.WriteFile(source, []byte("first Agent binary"), 0755); err != nil {
		t.Fatal(err)
	}
	signer, err := agentupdate.LoadOrCreateSigner(pki)
	if err != nil {
		t.Fatal(err)
	}
	manager := &UpgradeManager{db: db, cfg: config.Config{DownloadsDir: downloads, PKIDir: pki}, signer: signer}
	_, builds, err := manager.ScanRelease("1.0.0", "first")
	if err != nil {
		t.Fatal(err)
	}
	if len(builds) != 1 || !strings.HasPrefix(builds[0].Filename, "honeynet-agent-release-1.0.0-linux-amd64-") {
		t.Fatalf("unexpected versioned builds: %#v", builds)
	}
	artifact := filepath.Join(pki, "agent-releases", builds[0].Filename)
	before, err := os.ReadFile(artifact)
	if err != nil || string(before) != "first Agent binary" {
		t.Fatalf("artifact = %q, %v", before, err)
	}
	if err := os.WriteFile(source, []byte("second Agent binary"), 0755); err != nil {
		t.Fatal(err)
	}
	if _, _, err := manager.ScanRelease("2.0.0", "second"); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(artifact)
	if err != nil || string(after) != "first Agent binary" {
		t.Fatalf("old release artifact changed: %q, %v", after, err)
	}
	cfg := config.Config{DownloadsDir: downloads, PKIDir: pki}
	if _, err := verifyAgentBuildArtifact(cfg, builds[0], true); err != nil {
		t.Fatalf("valid immutable artifact was rejected: %v", err)
	}
	if err := os.WriteFile(artifact, []byte("xxxxx Agent binary"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyAgentBuildArtifact(cfg, builds[0], true); err == nil {
		t.Fatal("corrupted release artifact passed SHA-256 verification")
	}
}

type upgradeSocket struct {
	command  agentupdate.Command
	writeErr error
}

func (*upgradeSocket) Close() error                     { return nil }
func (*upgradeSocket) SetWriteDeadline(time.Time) error { return nil }
func (s *upgradeSocket) WriteJSON(value any) error {
	if err := json.Unmarshal(value.(AgentEnvelope).Payload, &s.command); err != nil {
		return err
	}
	return s.writeErr
}

func TestSameVersionRequiresNewTaskEvidenceAndRollbackPausesWave(t *testing.T) {
	db := openUpgradeTestDB(t)
	if err := db.AutoMigrate(&store.AgentBuild{}); err != nil {
		t.Fatal(err)
	}
	node := store.Node{Base: store.NewBase(), Version: "2.0", Status: "online", PotRevision: 1, PotAppliedRevision: 1, PotSyncStatus: "synced"}
	rollout := store.UpgradeRollout{Base: store.NewBase(), Status: "running"}
	build := store.AgentBuild{Base: store.NewBase(), OS: "linux", Arch: "amd64"}
	task := store.UpgradeTask{Base: store.NewBase(), NodeID: node.ID, RolloutID: rollout.ID, BuildID: build.ID, TargetVersion: node.Version, Status: "pending"}
	next := store.UpgradeTask{Base: store.NewBase(), NodeID: "other", RolloutID: rollout.ID, Wave: 1, Status: "pending"}
	for _, row := range []any{&node, &rollout, &build, &task, &next} {
		if err := db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	socket := &upgradeSocket{}
	client := &agentConnection{nodeID: node.ID, conn: socket}
	gateway := &AgentGateway{connections: map[string]*agentConnection{node.ID: client}}
	manager := NewUpgradeManager(db, config.Config{}, nil, gateway, NewHub())
	manager.NodeHeartbeat(node.ID, node.Version, true, nil)
	manager.reconcileRollout(&rollout)
	if err := db.First(&task, "id = ?", task.ID).Error; err != nil || task.Status != "pending" || socket.command.TaskID != "" {
		t.Fatalf("deployed before session bootstrap: %#v %v", task, err)
	}
	client.bootstrapDone = true
	socket.writeErr = io.ErrUnexpectedEOF
	manager.reconcileRollout(&rollout)
	if err := db.First(&task, "id = ?", task.ID).Error; err != nil || task.Status != "pending" || socket.command.Attempt != 1 {
		t.Fatalf("ambiguous write did not preserve the first attempt: %#v %v", task, err)
	}
	socket.writeErr = nil
	manager.reconcileRollout(&rollout)
	if err := db.First(&task, "id = ?", task.ID).Error; err != nil || task.Status != "deploying" ||
		socket.command.TaskID != task.ID || socket.command.Attempt != 2 || socket.command.Version != node.Version {
		t.Fatalf("version bypassed observation: %#v %#v %v", task, socket.command, err)
	}
	report := nodeUpgradeReport{TaskID: task.ID, RolloutID: rollout.ID, Attempt: 1, TargetVersion: task.TargetVersion,
		Status: "healthy", BusinessReady: true, RuleDigest: detection.Digest(nil), PotRevision: 1}
	manager.NodeHeartbeat(node.ID, node.Version, true, &report)
	if err := db.First(&task, "id = ?", task.ID).Error; err != nil || task.Status != "deploying" {
		t.Fatalf("late receipt confirmed the retry: %#v %v", task, err)
	}
	report.Attempt = 2
	manager.NodeHeartbeat(node.ID, node.Version, true, &report)
	manager.reconcileRollout(&rollout)
	if err := db.First(&rollout, "id = ?", rollout.ID).Error; err != nil || rollout.CurrentWave != 1 {
		t.Fatalf("confirmed wave did not advance: %#v %v", rollout, err)
	}
	if err := db.Model(&next).Updates(map[string]any{"status": "restarting", "attempt": 2, "from_version": "1.0", "target_version": "2.0"}).Error; err != nil {
		t.Fatal(err)
	}
	report = nodeUpgradeReport{TaskID: next.ID, RolloutID: rollout.ID, Attempt: 1, TargetVersion: "2.0", Status: "rolled_back", LastError: "pot x: listener failed"}
	manager.NodeHeartbeat(next.NodeID, "1.0", true, &report)
	if err := db.First(&next, "id = ?", next.ID).Error; err != nil || next.Status != "restarting" {
		t.Fatalf("stale rollback changed retry: %#v %v", next, err)
	}
	report.Attempt = 2
	manager.NodeHeartbeat(next.NodeID, "1.0", true, &report)
	manager.reconcileRollout(&rollout)
	if err := db.First(&rollout, "id = ?", rollout.ID).Error; err != nil || rollout.Status != "paused" {
		t.Fatalf("rollback did not pause rollout: %#v %v", rollout, err)
	}
	if err := db.First(&next, "id = ?", next.ID).Error; err != nil || next.Status != "rolled_back" ||
		next.ConfirmedVersion != "1.0" || next.LastError != report.LastError {
		t.Fatalf("missing rollback evidence: %#v %v", next, err)
	}
}

func TestActiveRolloutRechecksLegacySuccessAndTimesOutWithoutEvidence(t *testing.T) {
	db := openUpgradeTestDB(t)
	now := time.Now()
	node := store.Node{Base: store.NewBase(), Version: "2", Status: "offline"}
	rollout := store.UpgradeRollout{Base: store.NewBase(), Status: "running"}
	task := store.UpgradeTask{Base: store.NewBase(), NodeID: node.ID, RolloutID: rollout.ID, TargetVersion: node.Version,
		Status: "succeeded", ConfirmedVersion: node.Version, CompletedAt: &now}
	next := store.UpgradeTask{Base: store.NewBase(), RolloutID: rollout.ID, NodeID: "next", Wave: 1, Status: "pending"}
	for _, row := range []any{&node, &rollout, &task, &next} {
		if err := db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	manager := NewUpgradeManager(db, config.Config{}, nil, NewAgentGateway(nil, nil), NewHub())
	manager.reconcileRollout(&rollout)
	var got store.UpgradeTask
	if err := db.First(&got, "id = ?", task.ID).Error; err != nil || got.Status != "pending" || got.ConfirmedVersion != "" || got.CompletedAt != nil {
		t.Fatalf("legacy success escaped observation: %+v %v", got, err)
	}
	if err := db.Model(&task).Updates(map[string]any{
		"status": "restarting", "attempt": 1, "last_error": "waiting for pot demo", "started_at": now.Add(-11 * time.Minute),
	}).Error; err != nil {
		t.Fatal(err)
	}
	manager.reconcileRollout(&rollout)
	manager.reconcileRollout(&rollout)
	if err := db.First(&rollout, "id = ?", rollout.ID).Error; err != nil || rollout.Status != "paused" || rollout.CurrentWave != 0 {
		t.Fatalf("advanced unverified rollout: %+v %v", rollout, err)
	}
	if err := db.First(&got, "id = ?", task.ID).Error; err != nil || got.Status != "failed" ||
		!strings.Contains(got.LastError, "业务就绪") || !strings.Contains(got.LastError, "pot demo") {
		t.Fatalf("missing timeout reason: %+v %v", got, err)
	}
}

func TestUpgradeRollbackRequiresRestoredVersion(t *testing.T) {
	db := openUpgradeTestDB(t)
	task := store.UpgradeTask{Base: store.NewBase(), RolloutID: "rollout", NodeID: "node", Status: "restarting",
		FromVersion: "1", TargetVersion: "2", Attempt: 1}
	if err := db.Create(&task).Error; err != nil {
		t.Fatal(err)
	}
	manager := NewUpgradeManager(db, config.Config{}, nil, nil, NewHub())
	report := nodeUpgradeReport{TaskID: task.ID, RolloutID: task.RolloutID, TargetVersion: task.TargetVersion, Status: "rolled_back", LastError: "rule error"}
	manager.NodeHeartbeat(task.NodeID, "2", false, &report)
	if err := db.First(&task, "id = ?", task.ID).Error; err != nil || task.Status != "rollback_failed" ||
		task.ConfirmedVersion != "2" || !strings.Contains(task.LastError, "rule error") {
		t.Fatalf("wrong rollback version accepted: %+v %v", task, err)
	}
}
