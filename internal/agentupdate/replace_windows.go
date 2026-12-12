//go:build windows

package agentupdate

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const serviceTimeout = 30 * time.Second

func replaceExecutable(staged, current, statePath, serviceName string) error {
	return startWindowsHelper(staged, current, statePath, serviceName)
}

func restoreExecutable(backup, current, statePath, serviceName string) error {
	return startWindowsHelper(backup, current, statePath, serviceName)
}

// The Agent exits itself after reporting the install result or after the
// watchdog requests rollback. Never stop another process on a stale PID.
func startWindowsHelper(source, target, statePath, serviceName string) error {
	service, err := openAgentService(serviceName)
	if err != nil {
		return err
	}
	defer service.Close()
	status, err := service.Query()
	if err != nil {
		return err
	}
	if status.ProcessId != uint32(os.Getpid()) {
		return errors.New("only the running Windows Agent service may initiate an update")
	}
	command := exec.Command(source,
		"--update-helper", "--update-source", source, "--update-target", target,
		"--update-state", statePath, "--update-service", serviceName, "--update-parent", strconv.Itoa(os.Getpid()),
	)
	if err := command.Start(); err != nil {
		return err
	}
	_ = command.Process.Release()
	return nil
}

func openAgentService(name string) (*mgr.Service, error) {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return nil, err
	}
	defer windows.CloseServiceHandle(scm)
	ptr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	h, err := windows.OpenService(scm, ptr, windows.SERVICE_QUERY_STATUS|windows.SERVICE_START)
	if err != nil {
		return nil, err
	}
	return &mgr.Service{Name: name, Handle: h}, nil
}

func waitForParent(pid int) error {
	if pid <= 0 || pid == os.Getpid() {
		return errors.New("invalid Windows Agent parent")
	}
	parent, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
	if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
		return nil // The service process already exited.
	}
	if err != nil {
		return err
	}
	defer windows.CloseHandle(parent)
	status, err := windows.WaitForSingleObject(parent, uint32(serviceTimeout/time.Millisecond))
	if err != nil {
		return err
	}
	if status != windows.WAIT_OBJECT_0 {
		return errors.New("Windows Agent parent did not exit")
	}
	return nil
}

func waitService(s *mgr.Service, want svc.State) error {
	for deadline := time.Now().Add(serviceTimeout); ; time.Sleep(100 * time.Millisecond) {
		status, err := s.Query()
		if err != nil {
			return err
		}
		if status.State == want {
			return nil
		}
		if time.Now().After(deadline) || (want == svc.Running && status.State == svc.Stopped) {
			return fmt.Errorf("Windows Agent service state %d, expected %d (exit %d)", status.State, want, status.Win32ExitCode)
		}
	}
}

func startService(s *mgr.Service) error {
	if err := s.Start(); err != nil {
		return err
	}
	return waitService(s, svc.Running)
}

// A single same-directory MoveFileEx(REPLACE_EXISTING) keeps the old path
// intact on a sharing violation. Never unlink the last runnable image.
func replaceWindowsFile(source, target string, timeout time.Duration) error {
	prepared := target + ".replace"
	defer os.Remove(prepared)
	defer os.Remove(prepared + ".tmp")
	if err := copyExecutable(source, prepared); err != nil {
		return fmt.Errorf("prepare Windows Agent replacement: %w", err)
	}
	for deadline := time.Now().Add(timeout); ; time.Sleep(250 * time.Millisecond) {
		err := os.Rename(prepared, target)
		if err == nil {
			return nil
		}
		if time.Now().After(deadline) || (!errors.Is(err, windows.ERROR_SHARING_VIOLATION) && !errors.Is(err, windows.ERROR_ACCESS_DENIED)) {
			return fmt.Errorf("replace Windows Agent: %w", err)
		}
	}
}

func RunUpdateHelper(source, target, statePath, serviceName string, parentPID int) error {
	if serviceName == "" {
		return replaceWindowsFile(source, target, 0)
	}
	service, err := openAgentService(serviceName)
	if err != nil {
		return err
	}
	defer service.Close()
	if err := waitForParent(parentPID); err != nil {
		return err
	}
	if err := waitService(service, svc.Stopped); err != nil {
		return err
	}
	m := Manager{StateDir: filepath.Dir(statePath)}
	state, err := m.loadState()
	if err != nil {
		return err
	}
	backup := filepath.Join(m.StateDir, "updates", "agent-"+safeVersion(state.PreviousVersion)+".rollback")
	staged := filepath.Join(filepath.Dir(target), ".honeynet-agent-"+safeVersion(state.TargetVersion)+".new")
	if statePath != m.statePath() || state.ExecutablePath != target || state.BackupPath != backup ||
		!(state.Status == "awaiting_health" && source == staged || state.Status == "rolling_back" && source == backup) {
		return errors.New("Windows Agent helper does not match the pending update")
	}

	err = replaceWindowsFile(source, target, 15*time.Second)
	replaced := err == nil
	if replaced {
		err = startService(service)
	}
	if err == nil {
		return nil // Business readiness is confirmed only by the Agent.
	}

	// A failed start can itself launch a rollback helper. Do not overwrite
	// its state, a later task, or a service that has since become active.
	current, readErr := m.loadState()
	status, queryErr := service.Query()
	if readErr != nil || queryErr != nil || status.State != svc.Stopped ||
		current.Status != state.Status || current.TaskID != state.TaskID ||
		current.Attempt != state.Attempt || !current.InstalledAt.Equal(state.InstalledAt) {
		return errors.Join(err, readErr, queryErr)
	}
	current.LastError = err.Error()
	if state.Status == "rolling_back" {
		current.Status = "rollback_failed"
		return errors.Join(err, m.saveState(current))
	}
	current.Status = "rolling_back"
	current.RollbackAttempts++
	if saveErr := m.saveState(current); saveErr != nil {
		return errors.Join(err, saveErr)
	}
	if replaced {
		if restoreErr := replaceWindowsFile(backup, target, 15*time.Second); restoreErr != nil {
			current.Status = "rollback_failed"
			current.LastError += "; restore: " + restoreErr.Error()
			return errors.Join(err, restoreErr, m.saveState(current))
		}
	}
	// The previous binary's CheckStartup confirms rolled_back. A failed
	// restart leaves the backup and rolling_back state available for retry.
	return errors.Join(err, startService(service))
}
