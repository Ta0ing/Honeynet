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
