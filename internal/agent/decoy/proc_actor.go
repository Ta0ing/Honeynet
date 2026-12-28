package decoy

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

const (
	maxProcPIDScan       = 512
	maxProcFDsPerPID     = 64
	maxProcScanDuration  = 25 * time.Millisecond
	maxProcCmdlineRead   = 512
	maxProcCmdlineOutput = 256
)

// AccessActor records best-effort local process attribution for a decoy file
// open/read/modify event observed on Linux via /proc/[pid]/fd.
type AccessActor struct {
	PID              int    `json:"actor_pid,omitempty"`
	UID              int    `json:"actor_uid,omitempty"`
	HasUID           bool   `json:"-"`
	Comm             string `json:"actor_comm,omitempty"`
	Exe              string `json:"actor_exe,omitempty"`
	Cmdline          string `json:"actor_cmdline,omitempty"`
	MaintenanceActor bool   `json:"maintenance_actor,omitempty"`
}

var benignMaintenanceDaemons = map[string]struct{}{
	"honeynet-agent":       {},
	"honeynet-agent-guard": {},
	"logrotate":            {},
	"cron":                 {},
	"anacron":              {},
	"crond":                {},
	"atd":                  {},
	"dpkg":                 {},
	"apt":                  {},
	"apt-compat":           {},
	"apt-get":              {},
	"apt.systemd.daily":    {},
	"rpm":                  {},
	"dnf":                  {},
	"packagekit":           {},
	"packagekitd":          {},
	"mandb":                {},
	"man-db":               {},
	"catman":               {},
	"updatedb":             {},
	"mlocate":              {},
	"sadc":                 {},
	"sa1":                  {},
	"debian-sa1":           {},
	"sadf":                 {},
	"sysstat":              {},
}

// IsMaintenanceActorName reports whether name matches a known benign OS
// maintenance or Honeynet platform daemon.
func IsMaintenanceActorName(name string) bool {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return false
	}
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(trimmed, "\\", "/")))
	_, ok := benignMaintenanceDaemons[base]
	return ok
}

var untrustedActorPrefixes = []string{"/tmp", "/var/tmp", "/dev/shm"}

func isUntrustedActorPath(raw string) bool {
	trimmed := strings.TrimSpace(strings.Trim(raw, `"'`))
	if trimmed == "" || !strings.HasPrefix(trimmed, "/") {
		return false
	}
	clean := filepath.Clean(trimmed)
	for _, prefix := range untrustedActorPrefixes {
		if clean == prefix || strings.HasPrefix(clean, prefix+"/") {
			return true
		}
	}
	return false
}

func isShellWrapperBase(base string) bool {
	switch base {
	case "sh", "dash", "bash":
		return true
	default:
		return false
	}
}

// IsMaintenanceActor reports whether actor matches a known benign OS
// maintenance or Honeynet platform daemon, rejecting binaries and scripts
// executing out of world-writable staging directories (/tmp, /var/tmp, /dev/shm)
// as well as empty-Exe shell wrapper spoofs.
func IsMaintenanceActor(actor *AccessActor) bool {
	if actor == nil {
		return false
	}
	exe := strings.TrimSpace(actor.Exe)
	if exe != "" && isUntrustedActorPath(exe) {
		return false
	}
	fields := strings.Fields(actor.Cmdline)
	if len(fields) > 0 {
		if isUntrustedActorPath(fields[0]) {
			return false
		}
		if len(fields) > 1 && isUntrustedActorPath(fields[1]) {
			return false
		}
		base0 := strings.ToLower(filepath.Base(strings.Trim(fields[0], `"'`)))
		if isShellWrapperBase(base0) {
			for _, tok := range fields[1:] {
				if isUntrustedActorPath(tok) {
					return false
				}
			}
		}
	}
	if exe != "" && IsMaintenanceActorName(filepath.Clean(exe)) {
		return true
	}
	if comm := strings.TrimSpace(actor.Comm); comm != "" {
		if IsMaintenanceActorName(comm) {
			return true
		}
		// Linux /proc/<pid>/comm truncates process names at 15 bytes:
		// "honeynet-agent-guard" -> "honeynet-agent-".
		if comm == "honeynet-agent-" && (exe == "" || strings.EqualFold(filepath.Base(exe), "honeynet-agent-guard")) {
			return true
		}
	}
	if len(fields) > 0 {
		if IsMaintenanceActorName(fields[0]) {
			return true
		}
		// Handle cron/systemd shell wrappers like "/bin/sh /etc/cron.daily/apt-compat".
		base0 := strings.ToLower(filepath.Base(strings.Trim(fields[0], `"'`)))
		if len(fields) > 1 && isShellWrapperBase(base0) && exe != "" {
			if IsMaintenanceActorName(fields[1]) {
				return true
			}
		}
	}
	return false
}

// identifyProcActor performs a fast, bounded scan of procRoot/<pid>/fd
// (newest PIDs first, skipping selfPID) to attribute which local process holds
// an open file descriptor referencing targetPath.
func identifyProcActor(procRoot, targetPath string, selfPID int) *AccessActor {
	if procRoot == "" || targetPath == "" {
		return nil
	}
	deadline := time.Now().Add(maxProcScanDuration)
	cleanTarget := filepath.Clean(targetPath)
	targetInfo, targetStatErr := os.Stat(cleanTarget)

	procDir, err := os.Open(procRoot)
	if err != nil {
		return nil
	}
	names, err := procDir.Readdirnames(4096)
	_ = procDir.Close()
	if err != nil && len(names) == 0 {
		return nil
	}

	pids := make([]int, 0, min(len(names), maxProcPIDScan))
	for _, name := range names {
		if len(name) == 0 || name[0] < '1' || name[0] > '9' {
			continue
		}
		pid, convErr := strconv.Atoi(name)
		if convErr != nil || pid <= 0 || pid == selfPID {
			continue
		}
		pids = append(pids, pid)
	}
	if len(pids) == 0 {
		return nil
	}
	// Newest short-lived commands (cat, grep, curl, scp, python3) normally carry
	// the highest numeric PIDs; scanning descending maximizes hit rate before exit.
	sort.Sort(sort.Reverse(sort.IntSlice(pids)))
	if len(pids) > maxProcPIDScan {
		pids = pids[:maxProcPIDScan]
	}

	for idx, pid := range pids {
		if idx&7 == 7 && time.Now().After(deadline) {
			break
		}
		pidDir := filepath.Join(procRoot, strconv.Itoa(pid))
		if procPIDHoldsTarget(filepath.Join(pidDir, "fd"), cleanTarget, targetInfo, targetStatErr == nil) {
			return readProcActorDetails(pidDir, pid)
		}
	}
	return nil
}

func procPIDHoldsTarget(fdDirPath, cleanTarget string, targetInfo os.FileInfo, hasTargetInfo bool) bool {
	fdDir, err := os.Open(fdDirPath)
	if err != nil {
		return false
	}
	fds, _ := fdDir.Readdirnames(maxProcFDsPerPID)
	_ = fdDir.Close()

	for _, fdName := range fds {
		fdPath := filepath.Join(fdDirPath, fdName)
		if link, err := os.Readlink(fdPath); err == nil {
			cleanLink := filepath.Clean(strings.TrimSuffix(link, " (deleted)"))
			if cleanLink == cleanTarget {
				return true
			}
		}
		if hasTargetInfo {
			if fdInfo, err := os.Stat(fdPath); err == nil && os.SameFile(targetInfo, fdInfo) {
				return true
			}
		}
	}
	return false
}

func readProcActorDetails(pidDir string, pid int) *AccessActor {
	actor := &AccessActor{PID: pid}

	if rawComm, err := readBoundedFile(filepath.Join(pidDir, "comm"), 64); err == nil {
		actor.Comm = protocol.TruncateUTF8Safe(strings.TrimSpace(string(rawComm)), 64)
	}
	if exeLink, err := os.Readlink(filepath.Join(pidDir, "exe")); err == nil {
		exeClean := strings.TrimSpace(strings.TrimSuffix(exeLink, " (deleted)"))
		actor.Exe = protocol.TruncateUTF8Safe(exeClean, 512)
	}
	if rawCmd, err := readBoundedFile(filepath.Join(pidDir, "cmdline"), maxProcCmdlineRead); err == nil && len(rawCmd) > 0 {
		rawCmd = bytes.TrimRight(rawCmd, "\x00")
		replaced := bytes.ReplaceAll(rawCmd, []byte{0}, []byte{' '})
		sanitized := strings.Map(func(r rune) rune {
			if r == '\r' || r == '\n' || r == '\t' {
				return ' '
			}
			if r < 0x20 || r == 0x7f {
				return -1
			}
			return r
		}, string(replaced))
		actor.Cmdline = protocol.TruncateUTF8Safe(strings.TrimSpace(sanitized), maxProcCmdlineOutput)
	}
	if actor.Cmdline == "" && actor.Comm != "" {
		actor.Cmdline = actor.Comm
	}
	if rawStatus, err := readBoundedFile(filepath.Join(pidDir, "status"), 4096); err == nil {
		if uid, ok := parseProcStatusUID(string(rawStatus)); ok {
			actor.UID = uid
			actor.HasUID = true
		}
	}
	actor.MaintenanceActor = IsMaintenanceActor(actor)
	return actor
}

func parseProcStatusUID(statusText string) (int, bool) {
	for _, line := range strings.Split(statusText, "\n") {
		if !strings.HasPrefix(line, "Uid:") {
			continue
		}
		fields := strings.Fields(strings.TrimPrefix(line, "Uid:"))
		if len(fields) == 0 {
			return 0, false
		}
		// Prefer effective UID (fields[1]) when present, falling back to real UID (fields[0]).
		idx := 0
		if len(fields) >= 2 {
			idx = 1
		}
		uid, err := strconv.Atoi(fields[idx])
		if err != nil || uid < 0 {
			return 0, false
		}
		return uid, true
	}
	return 0, false
}

func readBoundedFile(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxBytes))
}
