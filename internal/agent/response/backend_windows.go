//go:build windows

package response

import (
	"fmt"
	"net/netip"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

// windowsBackend truthfully reports Windows Filtering Platform (WFP) dynamic
// session status. Until a pure-Go FWPM_SESSION_FLAG_DYNAMIC sublayer driver is
// enabled, it intentionally does not advertise response.block_wfp so the
// control plane routes containment to upstream WAF traction or EDL exports.
type windowsBackend struct{}

func newPlatformBackend() Backend { return windowsBackend{} }

func (windowsBackend) Capabilities() []string { return nil }

func (windowsBackend) Reconcile(_ []netip.Prefix, active []protocol.ResponseLease, _ time.Time) error {
	if len(active) == 0 {
		return nil
	}
	return fmt.Errorf("%w: Windows dynamic WFP session (FWPM_SESSION_FLAG_DYNAMIC) is not active on this build", ErrUnsupported)
}

func (windowsBackend) FlushAll() error { return nil }
