//go:build darwin

package decoy

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func waitAction(t *testing.T, ch <-chan string, want string) {
	t.Helper()
	deadline := time.After(3 * time.Second)
	for {
		select {
		case got := <-ch:
			if got == want {
				return
			}
		case <-deadline:
			t.Fatalf("timed out waiting for decoy action %q", want)
		}
	}
}

func TestDarwinKqueueMonitorWriteAttribAtimeAndRemove(t *testing.T) {
	if got := MonitorCapability(); got != "decoy.monitor.kqueue" {
		t.Fatalf("MonitorCapability() = %q, want decoy.monitor.kqueue", got)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "canary.env")
	if err := os.WriteFile(path, []byte("DB_PASSWORD=initial\n"), 0600); err != nil {
		t.Fatal(err)
	}

	// Set an older baseline atime so subsequent atime updates are strictly newer.
	past := time.Now().Add(-10 * time.Minute).Truncate(time.Second)
	if err := os.Chtimes(path, past, past); err != nil {
		t.Fatal(err)
	}

	var beforeStat unix.Stat_t
	if err := unix.Lstat(path, &beforeStat); err != nil {
		t.Fatal(err)
	}

	monitor, err := newDarwinMonitor()
	if err != nil {
		t.Fatalf("newDarwinMonitor: %v", err)
	}
	defer monitor.Close()

	actions := make(chan string, 16)
	if err := monitor.Add(path, func(action string) { actions <- action }); err != nil {
		t.Fatalf("Add: %v", err)
	}

	// Verify passive polling does NOT mutate atime or emit spurious events.
	time.Sleep(350 * time.Millisecond)
	var afterIdleStat unix.Stat_t
	if err := unix.Lstat(path, &afterIdleStat); err != nil {
		t.Fatal(err)
	}
	if afterIdleStat.Atim != beforeStat.Atim {
		t.Fatalf("monitor modified atime while idle: before=%+v after=%+v", beforeStat.Atim, afterIdleStat.Atim)
	}
	select {
	case unexpected := <-actions:
		t.Fatalf("unexpected idle event: %q", unexpected)
	default:
	}

	// 1. Live write detection via EVFILT_VNODE NOTE_WRITE/NOTE_EXTEND.
	if err := os.WriteFile(path, []byte("DB_PASSWORD=modified\n"), 0600); err != nil {
		t.Fatal(err)
	}
	waitAction(t, actions, "modified")

	// 2. Live attribute change detection via NOTE_ATTRIB.
	if err := os.Chmod(path, 0640); err != nil {
		t.Fatal(err)
	}
	waitAction(t, actions, "metadata_changed")

	// 3. Live Atim access detection without modifying content or mtime.
	var curStat unix.Stat_t
	if err := unix.Lstat(path, &curStat); err != nil {
		t.Fatal(err)
	}
	mtime := time.Unix(curStat.Mtim.Sec, curStat.Mtim.Nsec)
	newerAtime := time.Now().Add(5 * time.Second).Truncate(time.Second)
	if err := os.Chtimes(path, newerAtime, mtime); err != nil {
		t.Fatal(err)
	}
	waitAction(t, actions, "read")

	// 4. Remove stops further events for the removed path.
	if err := monitor.Remove(path); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	// Drain any queued events from prior operations.
	for len(actions) > 0 {
		<-actions
	}
	if err := os.WriteFile(path, []byte("after-remove"), 0640); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-actions:
		t.Fatalf("received event %q after Remove()", got)
	case <-time.After(300 * time.Millisecond):
	}
}

func TestDarwinKqueueMonitorConcurrentAddRemoveClose(t *testing.T) {
	dir := t.TempDir()
	monitor, err := newDarwinMonitor()
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		p := filepath.Join(dir, "file-"+string(rune('a'+i))+".txt")
		if err := os.WriteFile(p, []byte("hello"), 0600); err != nil {
			t.Fatal(err)
		}
		wg.Add(1)
		go func(targetPath string) {
			defer wg.Done()
			if err := monitor.Add(targetPath, func(string) {}); err != nil {
				return
			}
			_ = os.WriteFile(targetPath, []byte("updated"), 0600)
			_ = monitor.Remove(targetPath)
		}(p)
	}
	wg.Wait()

	if err := monitor.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// Idempotent second Close.
	if err := monitor.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}
