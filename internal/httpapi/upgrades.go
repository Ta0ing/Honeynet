package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/agentupdate"
	"github.com/honeynet/honeynet/internal/config"
	"github.com/honeynet/honeynet/internal/detection"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/gorm"
)

type UpgradeManager struct {
	db       *gorm.DB
	cfg      config.Config
	signer   *agentupdate.Signer
	agents   *AgentGateway
	hub      *Hub
	wake     chan struct{}
	start    sync.Once
	isLeader func() bool
}

var supportedAgentBuilds = []struct{ OS, Arch string }{
	{"linux", "386"}, {"linux", "amd64"}, {"linux", "arm"}, {"linux", "arm64"}, {"linux", "loong64"},
	{"darwin", "amd64"}, {"darwin", "arm64"},
	{"windows", "386"}, {"windows", "amd64"}, {"windows", "arm64"},
}

func NewUpgradeManager(db *gorm.DB, cfg config.Config, signer *agentupdate.Signer, agents *AgentGateway, hub *Hub) *UpgradeManager {
	return &UpgradeManager{db: db, cfg: cfg, signer: signer, agents: agents, hub: hub, wake: make(chan struct{}, 1)}
}

func (m *UpgradeManager) Start(ctx context.Context) {
	m.start.Do(func() {
		go func() {
			ticker := time.NewTicker(3 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
				case <-m.wake:
				}
				m.reconcile()
			}
		}()
	})
}

func (m *UpgradeManager) notify() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

func (m *UpgradeManager) ScanRelease(version, notes string) (store.AgentRelease, []store.AgentBuild, error) {
	version = strings.TrimSpace(version)
	notes = strings.TrimSpace(notes)
	if version == "" {
		version = strings.TrimSpace(m.cfg.Version)
	}
	if version == "" {
		return store.AgentRelease{}, nil, errors.New("release version is required")
	}
	if len([]rune(notes)) > 1024 {
		return store.AgentRelease{}, nil, errors.New("release notes exceed 1024 characters")
	}
	base, err := filepath.Abs(m.cfg.DownloadsDir)
	if err != nil {
		return store.AgentRelease{}, nil, err
	}
	artifactBase, err := filepath.Abs(filepath.Join(m.cfg.PKIDir, "agent-releases"))
	if err != nil {
		return store.AgentRelease{}, nil, err
	}
	if err := os.MkdirAll(artifactBase, 0700); err != nil {
		return store.AgentRelease{}, nil, fmt.Errorf("create Agent release artifact directory: %w", err)
	}
	release := store.AgentRelease{Base: store.NewBase(), Version: version, Notes: notes, Status: "active", KeyID: m.signer.KeyID()}
	var existingRelease store.AgentRelease
	if queryErr := m.db.Where("version = ?", version).First(&existingRelease).Error; queryErr == nil {
		var rolloutCount int64
		if countErr := m.db.Model(&store.UpgradeRollout{}).Where("release_id = ?", existingRelease.ID).Count(&rolloutCount).Error; countErr != nil {
			return store.AgentRelease{}, nil, countErr
		}
		if rolloutCount > 0 {
			return store.AgentRelease{}, nil, errors.New("release has rollout history and is immutable; publish a new version instead")
		}
	} else if !errors.Is(queryErr, gorm.ErrRecordNotFound) {
		return store.AgentRelease{}, nil, queryErr
	}
	builds := make([]store.AgentBuild, 0, len(supportedAgentBuilds))
	for _, platform := range supportedAgentBuilds {
		filename := "honeynet-agent-" + platform.OS + "-" + platform.Arch
		if platform.OS == "windows" {
			filename += ".exe"
		}
		path := filepath.Join(base, filename)
		file, err := os.Open(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return store.AgentRelease{}, nil, err
		}
		hash := sha256.New()
		size, copyErr := io.Copy(hash, file)
		closeErr := file.Close()
		if copyErr != nil {
			return store.AgentRelease{}, nil, copyErr
		}
		if closeErr != nil {
			return store.AgentRelease{}, nil, closeErr
		}
		digest := hex.EncodeToString(hash.Sum(nil))
		descriptor := agentupdate.Descriptor{Version: version, OS: platform.OS, Arch: platform.Arch, SHA256: digest, Size: size}
		signature, err := m.signer.Sign(descriptor)
		if err != nil {
			return store.AgentRelease{}, nil, err
		}
		artifactName := releaseArtifactFilename(version, platform.OS, platform.Arch, digest, platform.OS == "windows")
		if err := snapshotReleaseArtifact(path, filepath.Join(artifactBase, artifactName), digest, size); err != nil {
			return store.AgentRelease{}, nil, fmt.Errorf("snapshot Agent build %s/%s: %w", platform.OS, platform.Arch, err)
		}
		builds = append(builds, store.AgentBuild{Base: store.NewBase(), ReleaseID: release.ID, OS: platform.OS, Arch: platform.Arch, Filename: artifactName, SHA256: digest, Signature: signature, Size: size})
	}
	if len(builds) == 0 {
		return store.AgentRelease{}, nil, errors.New("no Agent binaries were found in downloads_dir")
	}
	err = m.db.Transaction(func(tx *gorm.DB) error {
		var existing store.AgentRelease
		if err := tx.Where("version = ?", version).First(&existing).Error; err == nil {
			var rolloutCount int64
			if err := tx.Model(&store.UpgradeRollout{}).Where("release_id = ?", existing.ID).Count(&rolloutCount).Error; err != nil {
				return err
			}
			if rolloutCount > 0 {
				return errors.New("release has rollout history and is immutable; publish a new version instead")
			}
			release.ID = existing.ID
			release.CreatedAt = existing.CreatedAt
			if err := tx.Model(&existing).Updates(map[string]any{"notes": release.Notes, "status": "active", "key_id": release.KeyID}).Error; err != nil {
				return err
			}
			if err := tx.Unscoped().Where("release_id = ?", existing.ID).Delete(&store.AgentBuild{}).Error; err != nil {
				return err
			}
		} else if !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		} else if err := tx.Create(&release).Error; err != nil {
			return err
		}
		for i := range builds {
			builds[i].ReleaseID = release.ID
			if err := tx.Create(&builds[i]).Error; err != nil {
				return err
			}
		}
		return nil
	})
	return release, builds, err
}

func releaseArtifactFilename(version, osName, arch, digest string, windows bool) string {
	safe := func(value string) string {
		return strings.Map(func(character rune) rune {
			if character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' || character >= '0' && character <= '9' || strings.ContainsRune("._+-", character) {
				return character
			}
			return '-'
		}, value)
	}
	filename := fmt.Sprintf("honeynet-agent-release-%s-%s-%s-%s", safe(version), safe(osName), safe(arch), digest[:12])
	if windows {
		filename += ".exe"
	}
	return filename
}

func snapshotReleaseArtifact(source, target, expectedDigest string, expectedSize int64) error {
	if info, err := os.Stat(target); err == nil && info.Size() == expectedSize {
		file, openErr := os.Open(target)
		if openErr == nil {
			hash := sha256.New()
			_, copyErr := io.Copy(hash, file)
			closeErr := file.Close()
			if copyErr == nil && closeErr == nil && strings.EqualFold(hex.EncodeToString(hash.Sum(nil)), expectedDigest) {
				return nil
			}
		}
	}
	input, err := os.Open(source)
	if err != nil {
		return err
	}
	defer input.Close()
	temporary, err := os.CreateTemp(filepath.Dir(target), ".agent-release-*.tmp")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	hash := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(temporary, hash), io.LimitReader(input, expectedSize+1))
	syncErr := temporary.Sync()
	closeErr := temporary.Close()
	if copyErr != nil {
		return copyErr
	}
	if syncErr != nil {
		return syncErr
	}
	if closeErr != nil {
		return closeErr
	}
	if written != expectedSize || !strings.EqualFold(hex.EncodeToString(hash.Sum(nil)), expectedDigest) {
		return errors.New("Agent build changed while it was being snapshotted")
	}
	if err := os.Chmod(temporaryPath, 0600); err != nil {
		return err
	}
	return os.Rename(temporaryPath, target)
}

type createRolloutInput struct {
	Name         string   `json:"name"`
	ReleaseID    string   `json:"release_id"`
	NodeIDs      []string `json:"node_ids"`
	GroupNames   []string `json:"group_names"`
	Strategy     string   `json:"strategy"`
	CanaryCount  int      `json:"canary_count"`
	BatchSize    int      `json:"batch_size"`
	PauseSeconds int      `json:"pause_seconds"`
}

func (m *UpgradeManager) CreateRollout(input createRolloutInput, createdBy string) (store.UpgradeRollout, error) {
	input.Name = strings.TrimSpace(input.Name)
	if input.Name == "" || input.ReleaseID == "" || len(input.NodeIDs)+len(input.GroupNames) == 0 {
		return store.UpgradeRollout{}, errors.New("rollout name, release and at least one node or node group are required")
	}
	if len([]rune(input.Name)) > 128 {
		return store.UpgradeRollout{}, errors.New("rollout name exceeds 128 characters")
	}
	var release store.AgentRelease
	if err := m.db.First(&release, "id = ? AND status = ?", input.ReleaseID, "active").Error; err != nil {
		return store.UpgradeRollout{}, errors.New("release does not exist or is not active")
	}
	var builds []store.AgentBuild
	if err := m.db.Where("release_id = ?", release.ID).Find(&builds).Error; err != nil {
		return store.UpgradeRollout{}, err
	}
	buildByPlatform := map[string]store.AgentBuild{}
	for _, build := range builds {
		buildByPlatform[build.OS+"/"+build.Arch] = build
	}
	nodes, err := resolveRolloutNodes(m.db, input.NodeIDs, input.GroupNames)
	if err != nil {
		return store.UpgradeRollout{}, err
	}
	for _, node := range nodes {
		known, canSelfUpgrade := nodeSupportsCapability(node, "control.self_upgrade")
		if known && !canSelfUpgrade {
			return store.UpgradeRollout{}, fmt.Errorf("node %s (%s) does not advertise control.self_upgrade (immutable runtime or disabled supervisor)", node.Name, node.OS)
		}
		if !canSelfUpgrade && node.OS != "linux" {
			return store.UpgradeRollout{}, fmt.Errorf("node %s uses %s: remote Agent rollout in this release requires control.self_upgrade or the Linux stable supervisor; use the signed offline package for Windows", node.Name, node.OS)
		}
	}
	ids := make([]string, 0, len(nodes))
	for _, node := range nodes {
		ids = append(ids, node.ID)
	}
	var occupied int64
	if err := m.db.Table("upgrade_tasks AS task").
		Joins("JOIN upgrade_rollouts AS rollout ON rollout.id = task.rollout_id AND rollout.deleted_at IS NULL").
		Where("task.deleted_at IS NULL AND task.node_id IN ? AND rollout.status IN ?", ids, []string{"running", "paused"}).
		Count(&occupied).Error; err != nil {
		return store.UpgradeRollout{}, err
	}
	if occupied > 0 {
		return store.UpgradeRollout{}, errors.New("one or more nodes already belong to an active rollout")
	}
	if input.CanaryCount < 0 {
		input.CanaryCount = 0
	}
	if input.CanaryCount > len(nodes) {
		input.CanaryCount = len(nodes)
	}
	if input.BatchSize <= 0 {
		input.BatchSize = len(nodes)
	}
	if input.PauseSeconds < 0 || input.PauseSeconds > 86400 {
		return store.UpgradeRollout{}, errors.New("pause_seconds must be between 0 and 86400")
	}
	if input.Strategy == "" {
		input.Strategy = "canary"
	}
	if input.Strategy != "canary" {
		return store.UpgradeRollout{}, errors.New("only the canary rollout strategy is supported")
	}
	now := time.Now()
	rollout := store.UpgradeRollout{
		Base: store.NewBase(), Name: input.Name, ReleaseID: release.ID, Version: release.Version,
		Strategy: input.Strategy, CanaryCount: input.CanaryCount, BatchSize: input.BatchSize, PauseSeconds: input.PauseSeconds,
		Status: "running", CurrentWave: 0, CreatedBy: createdBy, StartedAt: &now,
	}
	tasks := make([]store.UpgradeTask, 0, len(nodes))
	verifiedBuilds := make(map[string]bool, len(builds))
	for index, node := range nodes {
		build, ok := buildByPlatform[node.OS+"/"+node.Arch]
		if !ok {
			return store.UpgradeRollout{}, fmt.Errorf("release has no build for node %s (%s/%s)", node.Name, node.OS, node.Arch)
		}
		if !verifiedBuilds[build.ID] {
			if _, err := verifyAgentBuildArtifact(m.cfg, build, true); err != nil {
				return store.UpgradeRollout{}, fmt.Errorf("release build %s/%s is unavailable or corrupted: %w", build.OS, build.Arch, err)
			}
			verifiedBuilds[build.ID] = true
		}
		wave := rolloutWave(index, input.CanaryCount, input.BatchSize)
		tasks = append(tasks, store.UpgradeTask{Base: store.NewBase(), RolloutID: rollout.ID, NodeID: node.ID, BuildID: build.ID, Wave: wave, FromVersion: node.Version, TargetVersion: release.Version, Status: "pending"})
	}
	if err := m.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(&rollout).Error; err != nil {
			return err
		}
		return tx.Create(&tasks).Error
	}); err != nil {
		return store.UpgradeRollout{}, err
	}
	m.notify()
	return rollout, nil
}

func resolveRolloutNodes(db *gorm.DB, nodeIDs, groupNames []string) ([]store.Node, error) {
	ids := uniqueStrings(nodeIDs)
	groups := uniqueStrings(groupNames)
	if len(ids)+len(groups) == 0 {
		return nil, errors.New("at least one node or node group is required")
	}
	query := db.Model(&store.Node{})
	switch {
	case len(ids) > 0 && len(groups) > 0:
		query = query.Where("id IN ? OR group_name IN ?", ids, groups)
	case len(ids) > 0:
		query = query.Where("id IN ?", ids)
	default:
		query = query.Where("group_name IN ?", groups)
	}
	var nodes []store.Node
	if err := query.Find(&nodes).Error; err != nil {
		return nil, err
	}
	byID := make(map[string]bool, len(nodes))
	byGroup := make(map[string]bool, len(nodes))
	for _, node := range nodes {
		byID[node.ID] = true
		byGroup[node.GroupName] = true
		if node.Status == "revoked" {
			return nil, fmt.Errorf("node %s is revoked and cannot be upgraded", node.Name)
		}
	}
	for _, id := range ids {
		if !byID[id] {
			return nil, fmt.Errorf("node %s does not exist", id)
		}
	}
	for _, group := range groups {
		if !byGroup[group] {
			return nil, fmt.Errorf("node group %s does not exist or is empty", group)
		}
	}
	sort.Slice(nodes, func(i, j int) bool {
		leftOnline := nodes[i].Status == "online" || nodes[i].Status == "degraded"
		rightOnline := nodes[j].Status == "online" || nodes[j].Status == "degraded"
		if leftOnline != rightOnline {
			return leftOnline
		}
		if nodes[i].GroupName != nodes[j].GroupName {
			return nodes[i].GroupName < nodes[j].GroupName
		}
		if nodes[i].Name != nodes[j].Name {
			return nodes[i].Name < nodes[j].Name
		}
		return nodes[i].ID < nodes[j].ID
	})
	return nodes, nil
}

func rolloutWave(index, canaryCount, batchSize int) int {
	if canaryCount <= 0 {
		return index / batchSize
	}
	if index < canaryCount {
		return 0
	}
	return 1 + (index-canaryCount)/batchSize
}

type nodeUpgradeReport = agentupdate.Report

// Only a dispatched task can accept feedback. A legacy installer cannot
// persist the attempt number, so it can only identify an initial attempt.
func (m *UpgradeManager) activeTask(nodeID string, report nodeUpgradeReport) *gorm.DB {
	statuses := []string{"deploying", "restarting"}
	if report.Status == "rolled_back" || report.Status == "rollback_failed" {
		statuses = append(statuses, "failed")
	}
	query := m.db.Model(&store.UpgradeTask{}).
		Where("id = ? AND node_id = ? AND rollout_id = ? AND status IN ?", report.TaskID, nodeID, report.RolloutID, statuses)
	if report.Attempt > 0 {
		query = query.Where("attempt = ?", report.Attempt)
	} else {
		query = query.Where("attempt <= 1")
	}
	if report.TargetVersion != "" {
		query = query.Where("target_version = ?", report.TargetVersion)
	}
	return query
}

func (m *UpgradeManager) NodeHeartbeat(nodeID, version string, ready bool, report *nodeUpgradeReport) {
	if nodeID == "" || version == "" || report == nil || report.TaskID == "" || report.RolloutID == "" || report.TargetVersion == "" {
		return
	}
	switch report.Status {
	case "failed", "rolled_back", "rollback_failed":
		m.NodeResult(nodeID, version, *report, false)
		return
	case "awaiting_health", "rolling_back":
		if version == report.TargetVersion && report.LastError != "" {
			m.activeTask(nodeID, *report).Update("last_error", sanitizeUpgradeError(report.LastError))
		}
		return
	case "healthy":
		if !ready || !report.BusinessReady || version != report.TargetVersion || report.PotRevision <= 0 || report.RuleDigest == "" {
			return
		}
	default:
		return
	}
	var count int64
	if err := m.activeTask(nodeID, *report).Count(&count).Error; err != nil || count != 1 {
		return
	}
	rules, _, err := loadAgentRules(m.db)
	if err != nil || report.RuleDigest != detection.Digest(rules) {
		return
	}
	// Check the current committed snapshot in the task update itself. The
	// observed revision may have changed while the heartbeat was in flight.
	node := m.db.Model(&store.Node{}).Select("1").
		Where("id = ? AND version = ? AND status = ?", nodeID, version, "online").
		Where("pot_revision = ? AND pot_applied_revision = pot_revision AND pot_sync_status = ?", report.PotRevision, "synced")
	result := m.activeTask(nodeID, *report).Where("EXISTS (?)", node).Updates(map[string]any{
		"status": "succeeded", "confirmed_version": version, "completed_at": time.Now(), "last_error": "",
		"confirmed_pot_revision": report.PotRevision, "confirmed_rule_digest": report.RuleDigest,
	})
	if result.Error == nil && result.RowsAffected == 1 {
		m.hub.Broadcast("upgrade.status", gin.H{"rollout_id": report.RolloutID, "task_id": report.TaskID, "node_id": nodeID, "status": "succeeded"})
		m.notify()
	}
}

func (m *UpgradeManager) NodeResult(nodeID, version string, report nodeUpgradeReport, success bool) {
	if nodeID == "" || report.TaskID == "" || report.RolloutID == "" {
		return
	}
	updates := map[string]any{"status": "restarting", "last_error": ""}
	query := m.activeTask(nodeID, report)
	if success {
		query = query.Where("status = ?", "deploying")
		if version != "" {
			updates["from_version"] = version
		}
	} else {
		status := "failed"
		if report.Status == "rolled_back" || report.Status == "rollback_failed" {
			status = report.Status
			// A restored older Agent only includes its running version in
			// hello and heartbeat. The authenticated node row holds that value.
			if version == "" {
				var node store.Node
				if m.db.Select("version").First(&node, "id = ?", nodeID).Error != nil {
					return
				}
				version = node.Version
			}
			if status == "rolled_back" {
				var task store.UpgradeTask
				if result := m.activeTask(nodeID, report).Select("from_version").Limit(1).Find(&task); result.Error != nil || result.RowsAffected != 1 {
					return
				}
				if version == "" || version != task.FromVersion {
					status = "rollback_failed"
					report.LastError = fmt.Sprintf("rollback expected %s, running %s: %s", task.FromVersion, version, report.LastError)
				}
			}
			updates["confirmed_version"] = version
		}
		updates["status"] = status
		updates["last_error"] = sanitizeUpgradeError(report.LastError)
		updates["completed_at"] = time.Now()
	}
	result := query.Updates(updates)
	if result.Error == nil && result.RowsAffected == 1 {
		m.hub.Broadcast("upgrade.status", gin.H{"task_id": report.TaskID, "rollout_id": report.RolloutID, "node_id": nodeID,
			"status": updates["status"], "error": updates["last_error"]})
		m.notify()
	}
}

func (m *UpgradeManager) reconcile() {
	if m.isLeader != nil && !m.isLeader() {
		return
	}
	var rollouts []store.UpgradeRollout
	if err := m.db.Where("status = ?", "running").Order("created_at").Find(&rollouts).Error; err != nil {
		return
	}
	for i := range rollouts {
		m.reconcileRollout(&rollouts[i])
	}
}

func resetUpgradeTask() map[string]any {
	return map[string]any{
		"status": "pending", "started_at": nil, "completed_at": nil, "last_error": "",
		"confirmed_version": "", "confirmed_pot_revision": 0, "confirmed_rule_digest": "",
	}
}

func (m *UpgradeManager) reconcileRollout(rollout *store.UpgradeRollout) {
	var tasks []store.UpgradeTask
	if m.db.Where("rollout_id = ? AND wave = ?", rollout.ID, rollout.CurrentWave).Order("created_at").Find(&tasks).Error != nil {
		return
	}
	if len(tasks) == 0 {
		m.completeRollout(rollout)
		return
	}
	allSucceeded := true
	latestCompletion := time.Time{}
	for i := range tasks {
		task := &tasks[i]
		if isUpgradeFailure(task.Status) {
			m.db.Model(rollout).Update("status", "paused")
			m.hub.Broadcast("upgrade.status", gin.H{"rollout_id": rollout.ID, "status": "paused"})
			return
		}
		if task.Status != "succeeded" {
			allSucceeded = false
		} else if task.ConfirmedVersion != task.TargetVersion || task.ConfirmedPotRevision <= 0 || task.ConfirmedRuleDigest == "" {
			// An in-flight wave can include pre-migration version-only success.
			// Recheck it before expanding. Completed rollouts stay historical.
			m.db.Model(task).Where("status = ?", "succeeded").Updates(resetUpgradeTask())
			allSucceeded = false
		}
		if task.CompletedAt != nil && task.CompletedAt.After(latestCompletion) {
			latestCompletion = *task.CompletedAt
		}
	}
	if allSucceeded {
		if !latestCompletion.IsZero() && time.Since(latestCompletion) < time.Duration(rollout.PauseSeconds)*time.Second {
			return
		}
		var remaining int64
		if err := m.db.Model(&store.UpgradeTask{}).Where("rollout_id = ? AND wave > ?", rollout.ID, rollout.CurrentWave).Count(&remaining).Error; err != nil {
			return
		}
		if remaining == 0 {
			m.completeRollout(rollout)
			return
		}
		next := rollout.CurrentWave + 1
		if m.db.Model(rollout).Where("status = ? AND current_wave = ?", "running", rollout.CurrentWave).Update("current_wave", next).RowsAffected != 1 {
			return
		}
		m.hub.Broadcast("upgrade.status", gin.H{"rollout_id": rollout.ID, "status": "running", "current_wave": next})
		m.notify()
		return
	}
	for i := range tasks {
		task := &tasks[i]
		if task.Status == "deploying" || task.Status == "restarting" {
			started := task.CreatedAt
			if task.StartedAt != nil {
				started = *task.StartedAt
			}
			if time.Since(started) > 10*time.Minute {
				now := time.Now()
				message := "升级后 10 分钟内未确认业务就绪"
				if task.LastError != "" {
					message += "，" + task.LastError
				}
				m.db.Model(task).Where("status IN ? AND attempt = ?", []string{"deploying", "restarting"}, task.Attempt).
					Updates(map[string]any{"status": "failed", "last_error": sanitizeUpgradeError(message), "completed_at": now})
				m.notify()
				return
			}
			continue
		}
		if task.Status != "pending" {
			continue
		}
		var node store.Node
		if m.db.First(&node, "id = ?", task.NodeID).Error != nil {
			continue
		}
		if !m.agents.Online(node.ID) {
			continue
		}
		var build store.AgentBuild
		if m.db.First(&build, "id = ?", task.BuildID).Error != nil {
			continue
		}
		now := time.Now()
		attempt := task.Attempt + 1
		result := m.db.Model(task).Where("status = ?", "pending").Updates(map[string]any{
			"status": "deploying", "attempt": attempt, "started_at": now, "from_version": node.Version,
		})
		if result.RowsAffected != 1 {
			continue
		}
		m.hub.Broadcast("upgrade.status", gin.H{"rollout_id": rollout.ID, "task_id": task.ID, "node_id": node.ID, "status": "deploying"})
		payload := agentupdate.Command{
			TaskID: task.ID, RolloutID: rollout.ID, Attempt: attempt, Version: task.TargetVersion, OS: build.OS, Arch: build.Arch,
			URL: "/agent/v1/updates/" + build.ID, SHA256: build.SHA256, Signature: build.Signature, Size: build.Size,
		}
		if err := m.agents.SendUpgrade(node.ID, payload); err != nil {
			// Only the local offline check proves nothing went over the wire.
			// A failed write may still have delivered the complete command.
			used := attempt
			if errors.Is(err, errNodeOffline) {
				used--
			}
			m.db.Model(task).Where("status = ? AND attempt = ?", "deploying", attempt).Updates(map[string]any{
				"status": "pending", "last_error": sanitizeUpgradeError(err.Error()), "started_at": nil, "attempt": used,
			})
		}
	}
}

func isUpgradeFailure(status string) bool {
	return status == "failed" || status == "rolled_back" || status == "rollback_failed"
}

func (m *UpgradeManager) completeRollout(rollout *store.UpgradeRollout) {
	now := time.Now()
	m.db.Model(rollout).Updates(map[string]any{"status": "completed", "completed_at": now})
	m.hub.Broadcast("upgrade.status", gin.H{"rollout_id": rollout.ID, "status": "completed"})
}

func (a *API) listAgentReleases(c *gin.Context) {
	var releases []store.AgentRelease
	if err := a.db.Order("created_at DESC").Find(&releases).Error; err != nil {
		fail(c, 500, "UPGRADE_QUERY_FAILED", "查询发布版本失败")
		return
	}
	buildsByRelease := make(map[string][]store.AgentBuild, len(releases))
	if len(releases) > 0 {
		releaseIDs := make([]string, 0, len(releases))
		for _, release := range releases {
			releaseIDs = append(releaseIDs, release.ID)
		}
		var allBuilds []store.AgentBuild
		if err := a.db.Where("release_id IN ?", releaseIDs).Order("os,arch").Find(&allBuilds).Error; err != nil {
			fail(c, 500, "UPGRADE_QUERY_FAILED", "查询发布构建失败")
			return
		}
		for _, build := range allBuilds {
			buildsByRelease[build.ReleaseID] = append(buildsByRelease[build.ReleaseID], build)
		}
	}
	items := make([]gin.H, 0, len(releases))
	for _, release := range releases {
		builds := buildsByRelease[release.ID]
		if builds == nil {
			builds = []store.AgentBuild{}
		}
		availableBuilds := 0
		for _, build := range builds {
			if _, err := verifyAgentBuildArtifact(a.cfg, build, false); err == nil {
				availableBuilds++
			}
		}
		items = append(items, gin.H{"release": release, "builds": builds, "available": len(builds) > 0 && availableBuilds == len(builds), "available_builds": availableBuilds})
	}
	ok(c, items)
}

func (a *API) scanAgentRelease(c *gin.Context) {
	var req struct {
		Version string `json:"version"`
		Notes   string `json:"notes"`
	}
	if c.ShouldBindJSON(&req) != nil && c.Request.ContentLength > 0 {
		fail(c, 400, "INVALID_ARGUMENT", "发布信息格式错误")
		return
	}
	release, builds, err := a.upgrades.ScanRelease(req.Version, req.Notes)
	if err != nil {
		fail(c, 400, "RELEASE_SCAN_FAILED", err.Error())
		return
	}
	created(c, gin.H{"release": release, "builds": builds, "public_key": a.updateSigner.PublicKey()})
}

func (a *API) listUpgradeRollouts(c *gin.Context) {
	var rollouts []store.UpgradeRollout
	if err := a.db.Order("created_at DESC").Find(&rollouts).Error; err != nil {
		fail(c, 500, "UPGRADE_QUERY_FAILED", "查询升级批次失败")
		return
	}
	tasksByRollout := make(map[string][]store.UpgradeTask, len(rollouts))
	nodeByID := map[string]store.Node{}
	if len(rollouts) > 0 {
		rolloutIDs := make([]string, 0, len(rollouts))
		for _, rollout := range rollouts {
			rolloutIDs = append(rolloutIDs, rollout.ID)
		}
		var allTasks []store.UpgradeTask
		if err := a.db.Where("rollout_id IN ?", rolloutIDs).Order("wave,created_at").Find(&allTasks).Error; err != nil {
			fail(c, 500, "UPGRADE_QUERY_FAILED", "查询升级任务失败")
			return
		}
		seenNodes := make(map[string]struct{}, len(allTasks))
		nodeIDs := make([]string, 0, len(allTasks))
		for _, task := range allTasks {
			tasksByRollout[task.RolloutID] = append(tasksByRollout[task.RolloutID], task)
			if task.NodeID != "" {
				if _, ok := seenNodes[task.NodeID]; !ok {
					seenNodes[task.NodeID] = struct{}{}
					nodeIDs = append(nodeIDs, task.NodeID)
				}
			}
		}
		if len(nodeIDs) > 0 {
			var nodes []store.Node
			if err := a.db.Select("id", "name", "group_name", "status", "version", "ip", "public_ip", "os", "arch").Where("id IN ?", nodeIDs).Find(&nodes).Error; err != nil {
				fail(c, 500, "UPGRADE_QUERY_FAILED", "查询升级节点失败")
				return
			}
			nodeByID = make(map[string]store.Node, len(nodes))
			for _, node := range nodes {
				nodeByID[node.ID] = node
			}
		}
	}
	items := make([]gin.H, 0, len(rollouts))
	for _, rollout := range rollouts {
		tasks := tasksByRollout[rollout.ID]
		taskViews := make([]gin.H, 0, len(tasks))
		counts := map[string]int{}
		for _, task := range tasks {
			counts[task.Status]++
			taskViews = append(taskViews, upgradeTaskView(task, nodeByID[task.NodeID]))
		}
		finished := counts["succeeded"] + counts["failed"] + counts["rolled_back"] + counts["rollback_failed"] + counts["cancelled"]
		percent := 0
		if len(tasks) > 0 {
			percent = finished * 100 / len(tasks)
		}
		items = append(items, gin.H{"rollout": rollout, "tasks": taskViews, "counts": counts, "progress": gin.H{"total": len(tasks), "finished": finished, "percent": percent}})
	}
	ok(c, items)
}

func upgradeTaskView(task store.UpgradeTask, node store.Node) gin.H {
	data, _ := json.Marshal(task)
	view := gin.H{}
	_ = json.Unmarshal(data, &view)
	view["node"] = gin.H{
		"id": node.ID, "name": node.Name, "group": node.GroupName, "status": node.Status,
		"version": node.Version, "ip": node.IP, "public_ip": node.PublicIP, "os": node.OS, "arch": node.Arch,
	}
	return view
}

func (a *API) createUpgradeRollout(c *gin.Context) {
	var req createRolloutInput
	if c.ShouldBindJSON(&req) != nil {
		fail(c, 400, "INVALID_ARGUMENT", "灰度发布参数格式错误")
		return
	}
	rollout, err := a.upgrades.CreateRollout(req, currentUser(c).ID)
	if err != nil {
		fail(c, 400, "ROLLOUT_CREATE_FAILED", err.Error())
		return
	}
	created(c, rollout)
}

func (a *API) updateUpgradeRolloutStatus(status string) gin.HandlerFunc {
	return func(c *gin.Context) {
		if !map[string]bool{"running": true, "paused": true, "cancelled": true}[status] {
			fail(c, 400, "INVALID_STATUS", "升级状态无效")
			return
		}
		updates := map[string]any{"status": status}
		if status == "running" {
			a.db.Model(&store.UpgradeTask{}).Where("rollout_id = ? AND status IN ?", c.Param("id"), []string{"failed", "rolled_back", "rollback_failed"}).Updates(resetUpgradeTask())
		}
		if status == "cancelled" {
			now := time.Now()
			updates["completed_at"] = now
			a.db.Model(&store.UpgradeTask{}).Where("rollout_id = ? AND status = ?", c.Param("id"), "pending").Updates(map[string]any{"status": "cancelled", "completed_at": now})
		}
		result := a.db.Model(&store.UpgradeRollout{}).Where("id = ? AND status IN ?", c.Param("id"), []string{"running", "paused"}).Updates(updates)
		if result.RowsAffected == 0 {
			fail(c, 404, "ROLLOUT_NOT_FOUND", "灰度发布不存在或已结束")
			return
		}
		a.upgrades.notify()
		a.hub.Broadcast("upgrade.status", gin.H{"rollout_id": c.Param("id"), "status": status})
		okEmpty(c)
	}
}

func (a *API) downloadAgentUpdate(c *gin.Context) {
	var build store.AgentBuild
	if a.db.First(&build, "id = ?", c.Param("id")).Error != nil {
		fail(c, 404, "BUILD_NOT_FOUND", "升级构建不存在")
		return
	}
	node := c.MustGet("agent.node").(store.Node)
	if node.OS != build.OS || node.Arch != build.Arch {
		fail(c, 403, "PLATFORM_MISMATCH", "升级构建与节点平台不匹配")
		return
	}
	path, err := verifyAgentBuildArtifact(a.cfg, build, false)
	if err != nil {
		fail(c, 404, "BUILD_NOT_FOUND", "升级构建文件不存在")
		return
	}
	c.Header("Cache-Control", "private, no-store")
	c.FileAttachment(path, build.Filename)
}

func verifyAgentBuildArtifact(cfg config.Config, build store.AgentBuild, checksum bool) (string, error) {
	if filepath.Base(build.Filename) != build.Filename || build.Filename == "" {
		return "", errors.New("invalid build filename")
	}
	base := cfg.DownloadsDir
	if strings.HasPrefix(build.Filename, "honeynet-agent-release-") {
		base = filepath.Join(cfg.PKIDir, "agent-releases")
	}
	base, err := filepath.Abs(base)
	if err != nil {
		return "", err
	}
	path := filepath.Join(base, build.Filename)
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Size() != build.Size {
		return "", errors.New("build size does not match signed metadata")
	}
	if !checksum {
		return path, nil
	}
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	hash := sha256.New()
	_, copyErr := io.Copy(hash, file)
	closeErr := file.Close()
	if copyErr != nil {
		return "", copyErr
	}
	if closeErr != nil {
		return "", closeErr
	}
	if !strings.EqualFold(hex.EncodeToString(hash.Sum(nil)), build.SHA256) {
		return "", errors.New("build SHA-256 does not match signed metadata")
	}
	return path, nil
}

func uniqueStrings(values []string) []string {
	seen := map[string]bool{}
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value != "" && !seen[value] {
			seen[value] = true
			result = append(result, value)
		}
	}
	return result
}

func sanitizeUpgradeError(value string) string {
	value = strings.TrimSpace(value)
	if len(value) > 900 {
		value = value[:900]
	}
	return value
}
