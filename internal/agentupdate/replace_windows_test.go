//go:build windows

package agentupdate

import (
	"os"
	"path/filepath"
	"testing"
)

// An empty service name suppresses SCM operations. Exercise only file-level
// replacement, failed preparation and restoration in a disposable directory.
func TestWindowsUpdateHelperTempFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "Agent test")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "agent.exe")
	next := filepath.Join(dir, "candidate.exe")
	backup := filepath.Join(dir, "backup.exe")
	for path, body := range map[string]string{target: "old", next: "new", backup: "old"} {
		if err := os.WriteFile(path, []byte(body), 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, step := range []struct {
		source string
		want   string
		fail   bool
	}{
		{next, "new", false},
		{filepath.Join(dir, "missing.exe"), "new", true},
		{backup, "old", false},
	} {
		err := RunUpdateHelper(step.source, target, "", "", 0)
		if (err != nil) != step.fail {
			t.Fatalf("source %q: %v", step.source, err)
		}
		if data, err := os.ReadFile(target); err != nil || string(data) != step.want {
			t.Fatalf("after %q: got %q, %v", step.source, data, err)
		}
		if _, err := os.Stat(target + ".replace"); !os.IsNotExist(err) {
			t.Fatalf("staged file not cleaned up: %v", err)
		}
	}
}

// A reader without FILE_SHARE_DELETE emulates a process retaining the image.
// The helper must preserve the old path, remove scratch files and allow retry.
func TestWindowsLockedTarget(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "installed.exe")
	source := filepath.Join(dir, "candidate.exe")
	if err := os.WriteFile(target, []byte("old"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(source, []byte("new"), 0700); err != nil {
		t.Fatal(err)
	}
	lock, err := os.Open(target)
	if err != nil {
		t.Fatal(err)
	}
	err = replaceWindowsFile(source, target, 0)
	if closeErr := lock.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if err == nil {
		t.Fatal("replacement unexpectedly bypassed a delete lock")
	}
	if data, err := os.ReadFile(target); err != nil || string(data) != "old" {
		t.Fatal("failed replacement lost the old Agent")
	}
	for _, suffix := range []string{".replace", ".replace.tmp"} {
		if _, err := os.Stat(target + suffix); !os.IsNotExist(err) {
			t.Fatal("failed replacement left temporary files")
		}
	}
	if err := replaceWindowsFile(source, target, 0); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(target); err != nil || string(data) != "new" {
		t.Fatal("retry did not install candidate")
	}
}
