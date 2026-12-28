package decoy

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

func TestIdentifyProcActorAttributesProcessAndSkipsSelfPID(t *testing.T) {
	root := t.TempDir()
	decoyFile := filepath.Join(root, "opt", "app", ".env")
	if err := os.MkdirAll(filepath.Dir(decoyFile), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(decoyFile, []byte("DB_PASSWORD=secret\n"), 0600); err != nil {
		t.Fatal(err)
	}
	fakeExe := filepath.Join(root, "usr", "bin", "python3")
	if err := os.MkdirAll(filepath.Dir(fakeExe), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fakeExe, []byte("elf"), 0755); err != nil {
		t.Fatal(err)
	}

	procRoot := filepath.Join(root, "proc")
	selfPID := 1024
	attackerPID := 4192

	// Populate selfPID holding decoyFile: must be skipped!
	selfFD := filepath.Join(procRoot, strconv.Itoa(selfPID), "fd")
	if err := os.MkdirAll(selfFD, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(decoyFile, filepath.Join(selfFD, "3")); err != nil {
		t.Fatal(err)
	}

	// Populate unrelated PID 2048 holding /dev/null.
	otherFD := filepath.Join(procRoot, "2048", "fd")
	if err := os.MkdirAll(otherFD, 0755); err != nil {
		t.Fatal(err)
	}
	_ = os.Symlink(filepath.Join(root, "unrelated"), filepath.Join(otherFD, "0"))

	// Populate attackerPID 4192 holding decoyFile with realistic /proc metadata (uid=0 root!).
	attDir := filepath.Join(procRoot, strconv.Itoa(attackerPID))
	if err := os.MkdirAll(filepath.Join(attDir, "fd"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(decoyFile, filepath.Join(attDir, "fd", "4")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(fakeExe, filepath.Join(attDir, "exe")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(attDir, "comm"), []byte("python3\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(attDir, "cmdline"), []byte("python3\x00-c\x00open('/opt/app/.env').read()\x00"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(attDir, "status"), []byte("Name:\tpython3\nState:\tR (running)\nUid:\t1000\t0\t0\t0\n"), 0644); err != nil {
		t.Fatal(err)
	}

	actor := identifyProcActor(procRoot, decoyFile, selfPID)
	if actor == nil {
		t.Fatal("expected identifyProcActor to resolve attacker process, got nil")
	}
	if actor.PID != attackerPID {
		t.Fatalf("actor.PID = %d, want %d", actor.PID, attackerPID)
	}
	if !actor.HasUID || actor.UID != 0 {
		t.Fatalf("actor.UID = %d (has=%v), want effective uid 0", actor.UID, actor.HasUID)
	}
	if actor.Comm != "python3" {
		t.Fatalf("actor.Comm = %q, want python3", actor.Comm)
	}
	if actor.Exe != fakeExe {
		t.Fatalf("actor.Exe = %q, want %q", actor.Exe, fakeExe)
	}
	if actor.Cmdline != "python3 -c open('/opt/app/.env').read()" {
		t.Fatalf("actor.Cmdline = %q", actor.Cmdline)
	}

	// Verify return is nil when only selfPID holds the file.
	if err := os.RemoveAll(attDir); err != nil {
		t.Fatal(err)
	}
	if got := identifyProcActor(procRoot, decoyFile, selfPID); got != nil {
		t.Fatalf("expected nil when only selfPID holds target, got %+v", got)
	}
}

func TestMaintenanceActorTaggingAndSuppression(t *testing.T) {
	daemons := []string{
		"honeynet-agent", "honeynet-agent-guard", "logrotate", "cron", "anacron", "crond", "atd",
		"dpkg", "apt", "apt-compat", "rpm", "dnf", "packagekit", "mandb", "man-db", "catman",
		"updatedb", "mlocate", "sadc", "sa1", "sadf", "sysstat",
	}
	for _, daemon := range daemons {
		actor := &AccessActor{PID: 321, Comm: daemon, Exe: "/usr/sbin/" + daemon}
		if !IsMaintenanceActor(actor) {
			t.Fatalf("expected %q to be classified as maintenance actor", daemon)
		}
	}
	// Truncated Linux comm ("honeynet-agent-" from "honeynet-agent-guard") must match.
	if !IsMaintenanceActor(&AccessActor{PID: 100, Comm: "honeynet-agent-"}) {
		t.Fatal("expected truncated honeynet-agent- comm to match")
	}
	// Spoofed binary running out of /tmp must NEVER be treated as benign maintenance actor.
	for _, spoof := range []*AccessActor{
		{PID: 666, Comm: "cron", Exe: "/tmp/cron"},
		{PID: 668, Comm: "cron", Exe: "", Cmdline: "/tmp/cron --daemon"},
		{PID: 669, Comm: "cron", Exe: "", Cmdline: "/bin/sh /tmp/cron"},
		{PID: 670, Comm: "sh", Exe: "", Cmdline: "/bin/sh /tmp/cron"},
		{PID: 671, Comm: "sh", Exe: "/bin/sh", Cmdline: "/bin/sh /tmp/cron"},
		{PID: 672, Comm: "bash", Exe: "/bin/bash", Cmdline: "/bin/bash -e /var/tmp/apt-compat"},
		{PID: 673, Comm: "sh", Exe: "/bin/sh", Cmdline: "/bin/sh -c '/dev/shm/logrotate'"},
		{PID: 674, Comm: "cron", Exe: "", Cmdline: "/etc/../tmp/cron"},
		{PID: 675, Comm: "sh", Exe: "", Cmdline: "/bin/sh /etc/cron.daily/apt-compat"},
		{PID: 667, Comm: "python3", Exe: "/usr/bin/python3", Cmdline: "python3 -c open('/etc/shadow')"},
	} {
		if IsMaintenanceActor(spoof) {
			t.Fatalf("spoofed actor must not be treated as maintenance actor: %+v", spoof)
		}
	}
	// Legitimate cron shell wrapper with real system exe still matches.
	if !IsMaintenanceActor(&AccessActor{PID: 676, Comm: "sh", Exe: "/bin/sh", Cmdline: "/bin/sh /etc/cron.daily/apt-compat"}) {
		t.Fatal("expected legitimate /bin/sh /etc/cron.daily/apt-compat to match")
	}

	// Verify /proc resolution automatically sets MaintenanceActor = true on logrotate.
	root := t.TempDir()
	sharedFile := filepath.Join(root, "var", "log", "app.log")
	if err := os.MkdirAll(filepath.Dir(sharedFile), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sharedFile, []byte("existing\n"), 0644); err != nil {
		t.Fatal(err)
	}
	procRoot := filepath.Join(root, "proc")
	lrDir := filepath.Join(procRoot, "5150")
	if err := os.MkdirAll(filepath.Join(lrDir, "fd"), 0755); err != nil {
		t.Fatal(err)
	}
	_ = os.Symlink(sharedFile, filepath.Join(lrDir, "fd", "3"))
	_ = os.WriteFile(filepath.Join(lrDir, "comm"), []byte("logrotate\n"), 0644)
	_ = os.WriteFile(filepath.Join(lrDir, "cmdline"), []byte("/usr/sbin/logrotate\x00/etc/logrotate.conf\x00"), 0644)

	resolved := identifyProcActor(procRoot, sharedFile, 1)
	if resolved == nil || !resolved.MaintenanceActor {
		t.Fatalf("expected resolved logrotate actor with MaintenanceActor=true, got %+v", resolved)
	}

	// Verify Manager tags maintenance_actor=true by default on monitor_existing,
	// and suppresses the false-positive alert when suppress_maintenance_actors=true.
	events := make(chan protocol.Event, 8)
	mgr, err := New(filepath.Join(root, "state"), func(ev protocol.Event) { events <- ev })
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Shutdown()

	sharedDecoy := protocol.DecoyTarget{
		ID: "shared-1", Name: "Shared Log", Type: "file", Status: "enabled",
		Config: map[string]any{"path": sharedFile, "monitor_existing": true},
	}
	if res := mgr.Apply(t.Context(), []protocol.DecoyTarget{sharedDecoy}); len(res) != 1 || !res[0].Success {
		t.Fatalf("Apply default shared decoy failed: %#v", res)
	}
	mgr.mu.Lock()
	inst := mgr.instances[sharedDecoy.ID]
	mgr.mu.Unlock()
	mgr.processHit(inst, sharedDecoy, true, false, sharedFile, "opened", resolved)
	select {
	case ev := <-events:
		if ev.Payload["maintenance_actor"] != true || ev.Payload["actor_comm"] != "logrotate" {
			t.Fatalf("expected maintenance_actor=true tag on default monitor_existing, got %#v", ev.Payload)
		}
	default:
		t.Fatal("expected tagged decoy event when suppress_maintenance_actors is false")
	}

	// Now enable suppress_maintenance_actors=true: benign maintenance daemon is suppressed,
	// while non-maintenance actor (e.g. cat/python3) still fires!
	suppressedDecoy := protocol.DecoyTarget{
		ID: "shared-1", Name: "Shared Log", Type: "file", Status: "enabled",
		Config: map[string]any{"path": sharedFile, "monitor_existing": true, "suppress_maintenance_actors": true},
	}
	if res := mgr.Apply(t.Context(), []protocol.DecoyTarget{suppressedDecoy}); len(res) != 1 || !res[0].Success {
		t.Fatalf("Apply suppressed shared decoy failed: %#v", res)
	}
	mgr.mu.Lock()
	inst2 := mgr.instances[suppressedDecoy.ID]
	mgr.mu.Unlock()
	mgr.processHit(inst2, suppressedDecoy, true, true, sharedFile, "opened", resolved)
	select {
	case ev := <-events:
		t.Fatalf("expected maintenance actor hit to be suppressed, got %#v", ev)
	default:
	}

	attacker := &AccessActor{PID: 9999, Comm: "cat", Exe: "/bin/cat", Cmdline: "cat " + sharedFile}
	mgr.processHit(inst2, suppressedDecoy, true, true, sharedFile, "opened", attacker)
	select {
	case ev := <-events:
		if _, hasMaint := ev.Payload["maintenance_actor"]; hasMaint || ev.Payload["actor_comm"] != "cat" {
			t.Fatalf("unexpected payload for non-maintenance actor: %#v", ev.Payload)
		}
	default:
		t.Fatal("non-maintenance actor hit was wrongly suppressed")
	}
}
