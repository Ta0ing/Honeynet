package decoy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/decoyconfig"
)

type Sink func(protocol.Event)

type fileMonitor interface {
	Stop() error
}

type ownedFile struct {
	Path          string `json:"path"`
	SHA256        string `json:"sha256"`
	CompanionPath string `json:"companion_path,omitempty"`
	CompanionSHA  string `json:"companion_sha256,omitempty"`
}

type manifest struct {
	Files map[string]ownedFile `json:"files"`
}

type instance struct {
	target           protocol.DecoyTarget
	monitor          fileMonitor
	companionMonitor fileMonitor
	status           string
	managedPath      string
	companionPath    string
	lastError        string
	hitCount         atomic.Int64
	lastHitUnix      atomic.Int64
}

type Manager struct {
	mu           sync.Mutex
	manifestPath string
	instances    map[string]*instance
	owned        map[string]ownedFile
	sink         Sink
}

func New(stateDir string, sink Sink) (*Manager, error) {
	manager := &Manager{
		manifestPath: filepath.Join(stateDir, "decoys", "manifest.json"),
		instances:    map[string]*instance{}, owned: map[string]ownedFile{}, sink: sink,
	}
	if err := manager.loadManifest(); err != nil {
		return nil, err
	}
	return manager, nil
}

func (m *Manager) Apply(ctx context.Context, targets []protocol.DecoyTarget) []protocol.DecoyResult {
	m.mu.Lock()
	defer m.mu.Unlock()
	desired := make(map[string]protocol.DecoyTarget, len(targets))
	cleanupErrors := map[string]error{}
	for _, target := range targets {
		desired[target.ID] = target
	}
	for id, current := range m.instances {
		target, exists := desired[id]
		if !exists || target.Status != "enabled" || !sameTarget(current.target, target) {
			if current.monitor != nil {
				_ = current.monitor.Stop()
			}
			if current.companionMonitor != nil {
				_ = current.companionMonitor.Stop()
			}
			delete(m.instances, id)
			if !exists || target.Status != "enabled" || current.managedPath != targetPath(target) {
				if err := m.cleanupOwnedLocked(id); err != nil {
					cleanupErrors[id] = err
				}
			}
		}
	}
	for id := range m.owned {
		target, exists := desired[id]
		if !exists || target.Status != "enabled" {
			if err := m.cleanupOwnedLocked(id); err != nil {
				cleanupErrors[id] = err
			}
		}
	}
	results := make([]protocol.DecoyResult, 0, len(targets))
	for _, target := range targets {
		if target.ID == "" || target.Name == "" {
			results = append(results, protocol.DecoyResult{DecoyID: target.ID, Status: "error", Success: false, LastError: "decoy id and name are required"})
			continue
		}
		if target.Status != "enabled" {
			if err := cleanupErrors[target.ID]; err != nil {
				results = append(results, protocol.DecoyResult{DecoyID: target.ID, Status: "error", Success: false, LastError: "remove managed decoy: " + err.Error()})
				continue
			}
			results = append(results, protocol.DecoyResult{DecoyID: target.ID, Status: "stopped", Success: true})
			continue
		}
		if current := m.instances[target.ID]; current != nil {
			results = append(results, current.result(true))
			continue
		}
		current, err := m.startLocked(ctx, target)
		if err != nil {
			results = append(results, protocol.DecoyResult{DecoyID: target.ID, Status: "error", Success: false, LastError: err.Error()})
			continue
		}
		m.instances[target.ID] = current
		results = append(results, current.result(true))
	}
	return results
}

func (m *Manager) startLocked(_ context.Context, target protocol.DecoyTarget) (*instance, error) {
	cleanTarget, suppressMaintenance, err := extractDecoyControlFlags(target)
	if err != nil {
		return nil, err
	}
	spec, content, mode, err := parseTargetSpec(cleanTarget)
	if err != nil {
		return nil, err
	}
	current := &instance{target: target}
	if target.Type == "network" {
		current.status = "passive"
		return current, nil
	}
	if !filepath.IsAbs(spec.Path) || filepath.Clean(spec.Path) == filepath.VolumeName(spec.Path)+string(filepath.Separator) {
		return nil, errors.New("decoy path is not an absolute non-root path on this Agent platform")
	}
	spec.Path = filepath.Clean(spec.Path)
	current.managedPath = spec.Path
	if err := m.ensureFileLocked(target.ID, spec, content, os.FileMode(mode)); err != nil {
		return nil, err
	}
	emitHit := func(hitPath, action string, actor *AccessActor) {
		m.processHit(current, target, spec.MonitorExisting, suppressMaintenance, hitPath, action, actor)
	}
	monitor, err := newFileMonitor(spec.Path, func(action string, actor *AccessActor) {
		emitHit(spec.Path, action, actor)
	})
	if err != nil {
		_ = m.cleanupOwnedLocked(target.ID)
		return nil, fmt.Errorf("monitor decoy file: %w", err)
	}
	current.monitor = monitor
	if !spec.MonitorExisting && spec.CanarySSHPrivateKey != "" {
		compPath := decoyconfig.CompanionSSHKeyPath(spec.Path)
		current.companionPath = compPath
		if compMon, compErr := newFileMonitor(compPath, func(action string, actor *AccessActor) {
			emitHit(compPath, action, actor)
		}); compErr == nil {
			current.companionMonitor = compMon
		}
	}
	current.status = "monitoring"
	return current, nil
}

func (m *Manager) ensureFileLocked(id string, spec decoyconfig.Spec, content []byte, mode os.FileMode) error {
	owned, known := m.owned[id]
	primaryCreated := false

	info, err := os.Lstat(spec.Path)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return errors.New("decoy path exists but is not a regular file")
		}
		if known && owned.Path == spec.Path {
			current, readErr := os.ReadFile(spec.Path)
			if readErr != nil {
				return readErr
			}
			if digest(current) != owned.SHA256 {
				return errors.New("Agent-owned decoy was modified; preserving it as evidence and refusing to overwrite it")
			}
			if digest(content) != owned.SHA256 {
				if err := replaceOwnedFile(spec.Path, content, mode); err != nil {
					return err
				}
			}
		} else {
			if !spec.MonitorExisting {
				return errors.New("decoy path already exists; enable monitor_existing to watch it without modifying or deleting it")
			}
			return nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	} else {
		parent := filepath.Dir(spec.Path)
		if parentInfo, statErr := os.Stat(parent); statErr != nil {
			if !errors.Is(statErr, os.ErrNotExist) || !spec.CreateParent {
				return errors.New("decoy parent directory does not exist; enable create_parent to create it")
			}
			if err := os.MkdirAll(parent, 0750); err != nil {
				return fmt.Errorf("create decoy parent: %w", err)
			}
		} else if !parentInfo.IsDir() {
			return errors.New("decoy parent path is not a directory")
		}
		if err := createExclusiveFile(spec.Path, content, mode); err != nil {
			return err
		}
		primaryCreated = true
	}

	companionPath := ""
	companionSHA := ""
	companionCreated := false
	if !spec.MonitorExisting && spec.CanarySSHPrivateKey != "" {
		companionPath = decoyconfig.CompanionSSHKeyPath(spec.Path)
		companionBytes := []byte(spec.CanarySSHPrivateKey)
		companionSHA = digest(companionBytes)
		compInfo, compErr := os.Lstat(companionPath)
		if compErr == nil {
			if compInfo.Mode()&os.ModeSymlink != 0 || !compInfo.Mode().IsRegular() {
				if primaryCreated {
					_ = os.Remove(spec.Path)
				}
				return errors.New("decoy companion key path exists but is not a regular file")
			}
			if known && owned.CompanionPath == companionPath {
				curComp, readErr := os.ReadFile(companionPath)
				if readErr != nil {
					if primaryCreated {
						_ = os.Remove(spec.Path)
					}
					return readErr
				}
				if digest(curComp) != owned.CompanionSHA {
					if primaryCreated {
						_ = os.Remove(spec.Path)
					}
					return errors.New("Agent-owned decoy companion key was modified; preserving it as evidence and refusing to overwrite it")
				}
				if companionSHA != owned.CompanionSHA {
					if err := replaceOwnedFile(companionPath, companionBytes, 0600); err != nil {
						if primaryCreated {
							_ = os.Remove(spec.Path)
						}
						return err
					}
				}
			} else {
				if primaryCreated {
					_ = os.Remove(spec.Path)
				}
				return errors.New("decoy companion key path already exists; refusing to overwrite existing host file")
			}
		} else if !errors.Is(compErr, os.ErrNotExist) {
			if primaryCreated {
				_ = os.Remove(spec.Path)
			}
			return compErr
		} else {
			if err := createExclusiveFile(companionPath, companionBytes, 0600); err != nil {
				if primaryCreated {
					_ = os.Remove(spec.Path)
				}
				return fmt.Errorf("create companion key file: %w", err)
			}
			companionCreated = true
		}
	}

	if known && owned.CompanionPath != "" && owned.CompanionPath != companionPath {
		if oldComp, readErr := os.ReadFile(owned.CompanionPath); readErr == nil && digest(oldComp) == owned.CompanionSHA {
			_ = os.Remove(owned.CompanionPath)
		}
	}

	m.owned[id] = ownedFile{
		Path:          spec.Path,
		SHA256:        digest(content),
		CompanionPath: companionPath,
		CompanionSHA:  companionSHA,
	}
	if err := m.saveManifestLocked(); err != nil {
		if primaryCreated {
			_ = os.Remove(spec.Path)
		}
		if companionCreated {
			_ = os.Remove(companionPath)
		}
		if known {
			m.owned[id] = owned
		} else {
			delete(m.owned, id)
		}
		return fmt.Errorf("persist decoy ownership: %w", err)
	}
	return nil
}

func createExclusiveFile(path string, content []byte, mode os.FileMode) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return fmt.Errorf("create decoy file: %w", err)
	}
	writeErr := error(nil)
	if _, err = file.Write(content); err != nil {
		writeErr = err
	} else if err = file.Sync(); err != nil {
		writeErr = err
	}
	if closeErr := file.Close(); writeErr == nil {
		writeErr = closeErr
	}
	if writeErr != nil {
		_ = os.Remove(path)
		return fmt.Errorf("write decoy file: %w", writeErr)
	}
	if err := os.Chmod(path, mode); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

func (m *Manager) cleanupOwnedLocked(id string) error {
	record, exists := m.owned[id]
	if !exists {
		return nil
	}
	content, err := os.ReadFile(record.Path)
	if err == nil && digest(content) == record.SHA256 {
		if err := os.Remove(record.Path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if record.CompanionPath != "" {
		compContent, compErr := os.ReadFile(record.CompanionPath)
		if compErr == nil && digest(compContent) == record.CompanionSHA {
			if err := os.Remove(record.CompanionPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		} else if compErr != nil && !errors.Is(compErr, os.ErrNotExist) {
			return compErr
		}
	}
	delete(m.owned, id)
	return m.saveManifestLocked()
}

func (m *Manager) Statuses() []protocol.DecoyStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	statuses := make([]protocol.DecoyStatus, 0, len(m.instances))
	for _, current := range m.instances {
		status := protocol.DecoyStatus{ID: current.target.ID, Status: current.status, ManagedPath: current.managedPath, LastError: current.lastError, HitCount: current.hitCount.Load()}
		if value := current.lastHitUnix.Load(); value > 0 {
			lastHit := time.Unix(0, value)
			status.LastHitAt = &lastHit
		}
		statuses = append(statuses, status)
	}
	return statuses
}

func (m *Manager) Shutdown() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, current := range m.instances {
		if current.monitor != nil {
			_ = current.monitor.Stop()
		}
		if current.companionMonitor != nil {
			_ = current.companionMonitor.Stop()
		}
		delete(m.instances, id)
	}
}

func (m *Manager) loadManifest() error {
	raw, err := os.ReadFile(m.manifestPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var state manifest
	if err := json.Unmarshal(raw, &state); err != nil {
		quarantinePath := fmt.Sprintf("%s.corrupt-%d", m.manifestPath, time.Now().UTC().UnixNano())
		if renameErr := os.Rename(m.manifestPath, quarantinePath); renameErr != nil {
			return fmt.Errorf("quarantine invalid decoy manifest after parse error %v: %w", err, renameErr)
		}
		// An unreadable ownership record must never be guessed. Quarantine it and
		// continue without ownership so existing evidence cannot be deleted.
		return nil
	}
	if state.Files != nil {
		m.owned = state.Files
	}
	return nil
}

func (m *Manager) saveManifestLocked() error {
	if err := os.MkdirAll(filepath.Dir(m.manifestPath), 0700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(manifest{Files: m.owned}, "", "  ")
	if err != nil {
		return err
	}
	temporary := m.manifestPath + ".tmp"
	if err := os.WriteFile(temporary, raw, 0600); err != nil {
		return err
	}
	if err := os.Rename(temporary, m.manifestPath); err != nil {
		return err
	}
	return os.Chmod(m.manifestPath, 0600)
}

func (current *instance) result(success bool) protocol.DecoyResult {
	result := protocol.DecoyResult{DecoyID: current.target.ID, Status: current.status, Success: success, ManagedPath: current.managedPath, LastError: current.lastError, HitCount: current.hitCount.Load()}
	if value := current.lastHitUnix.Load(); value > 0 {
		lastHit := time.Unix(0, value)
		result.LastHitAt = &lastHit
	}
	return result
}

func sameTarget(left, right protocol.DecoyTarget) bool {
	a, _ := json.Marshal(left)
	b, _ := json.Marshal(right)
	return string(a) == string(b)
}

func (m *Manager) processHit(current *instance, target protocol.DecoyTarget, monitorExisting, suppressMaintenance bool, hitPath, action string, actor *AccessActor) {
	maintenance := actor != nil && (actor.MaintenanceActor || IsMaintenanceActor(actor))
	if monitorExisting && maintenance && suppressMaintenance {
		return
	}
	now := time.Now()
	if current != nil {
		current.hitCount.Add(1)
		current.lastHitUnix.Store(now.UnixNano())
	}
	payload := map[string]any{
		"decoy_id":   target.ID,
		"decoy_name": target.Name,
		"decoy_type": target.Type,
		"path":       hitPath,
		"action":     action,
	}
	if actor != nil && actor.PID > 0 {
		payload["actor_pid"] = actor.PID
		if actor.HasUID {
			payload["actor_uid"] = actor.UID
		}
		if actor.Comm != "" {
			payload["actor_comm"] = actor.Comm
		}
		if actor.Exe != "" {
			payload["actor_exe"] = actor.Exe
		}
		if actor.Cmdline != "" {
			payload["actor_cmdline"] = actor.Cmdline
		}
	}
	if monitorExisting && maintenance {
		payload["maintenance_actor"] = true
	}
	event := protocol.NewEvent("decoy."+target.Type, protocol.Endpoint{}, protocol.Endpoint{}, payload, "decoy", "local")
	event.DecoyID = target.ID
	event.Service = "decoy"
	m.sink(event)
}

func extractDecoyControlFlags(target protocol.DecoyTarget) (protocol.DecoyTarget, bool, error) {
	if len(target.Config) == 0 {
		return target, false, nil
	}
	raw, exists := target.Config["suppress_maintenance_actors"]
	if !exists {
		return target, false, nil
	}
	var suppress bool
	if raw != nil {
		val, ok := raw.(bool)
		if !ok {
			return target, false, errors.New("suppress_maintenance_actors must be a boolean")
		}
		suppress = val
	}
	cloned := make(map[string]any, len(target.Config)-1)
	for k, v := range target.Config {
		if k == "suppress_maintenance_actors" {
			continue
		}
		cloned[k] = v
	}
	target.Config = cloned
	return target, suppress, nil
}

func targetPath(target protocol.DecoyTarget) string {
	cleanTarget, _, err := extractDecoyControlFlags(target)
	if err != nil {
		return ""
	}
	spec, _, _, err := parseTargetSpec(cleanTarget)
	if err != nil {
		return ""
	}
	if spec.Path == "" {
		return ""
	}
	return filepath.Clean(spec.Path)
}

func digest(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

func replaceOwnedFile(path string, content []byte, mode os.FileMode) error {
	temporary, err := os.CreateTemp(filepath.Dir(path), ".honeynet-decoy-*")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if err := temporary.Chmod(mode); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(content); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(temporaryPath, path)
}
