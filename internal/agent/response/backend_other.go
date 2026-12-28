//go:build !linux && !darwin && !windows

package response

import (
	"net/netip"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

type unsupportedBackend struct{}

func newPlatformBackend() Backend { return unsupportedBackend{} }

func (unsupportedBackend) Capabilities() []string { return nil }

func (unsupportedBackend) Reconcile(_ []netip.Prefix, active []protocol.ResponseLease, _ time.Time) error {
	if len(active) == 0 {
		return nil
	}
	return ErrUnsupported
}

func (unsupportedBackend) FlushAll() error { return nil }
