//go:build darwin

package response

import (
	"bytes"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

type darwinBackend struct {
	pfctlPath string
	isRoot    bool
}

func newPlatformBackend() Backend {
	pfctlPath, _ := exec.LookPath("pfctl")
	return &darwinBackend{
		pfctlPath: pfctlPath,
		isRoot:    os.Geteuid() == 0,
	}
}

func (b *darwinBackend) Capabilities() []string {
	if b.pfctlPath != "" && b.isRoot {
		return []string{protocol.ResponseBlockPFCapability, protocol.ResponseRateCapability}
	}
	return nil
}

func (b *darwinBackend) Reconcile(protected []netip.Prefix, active []protocol.ResponseLease, now time.Time) error {
	if b.pfctlPath == "" || !b.isRoot {
		if len(active) == 0 {
			return nil
		}
		return fmt.Errorf("%w: darwin pf anchor %s requires root and pfctl", ErrUnsupported, PfAnchorName)
	}
	ruleset := BuildPfAnchorRuleset(protected, active, now)
	cmd := exec.Command(b.pfctlPath, "-a", PfAnchorName, "-f", "-")
	cmd.Stdin = strings.NewReader(ruleset)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("apply pf anchor %s: %w (%s)", PfAnchorName, err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func (b *darwinBackend) FlushAll() error {
	if b.pfctlPath == "" || !b.isRoot {
		return nil
	}
	cmd := exec.Command(b.pfctlPath, "-a", PfAnchorName, "-F", "all")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.ToLower(stderr.String())
		if strings.Contains(msg, "no such file") || strings.Contains(msg, "permission denied") || strings.Contains(msg, "operation not permitted") {
			return nil
		}
		return fmt.Errorf("flush pf anchor %s: %w (%s)", PfAnchorName, err, strings.TrimSpace(stderr.String()))
	}
	return nil
}
