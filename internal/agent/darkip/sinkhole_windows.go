//go:build windows

package darkip

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

type windowsBackend struct{}

func newPlatformBackend() Backend { return windowsBackend{} }

// Capabilities truthfully reports portable bound-IP Dark-IP catch-all support
// on Windows without claiming Linux-only netlink sinkhole or IP_FREEBIND capabilities.
func (windowsBackend) Capabilities() []string {
	return []string{DarkIPCatchAllCapability}
}

// AddL3Sinkhole succeeds on Windows when the target /32 or /128 Dark-IP has
// already been bound as a local single-host address on an adapter, and fails
// closed with ErrUnsupported otherwise.
func (windowsBackend) AddL3Sinkhole(prefix netip.Prefix) ([]string, error) {
	if hasPreboundHostAlias(prefix) {
		return []string{fmt.Sprintf("windows Dark-IP using pre-bound local host alias %s", prefix.Masked())}, nil
	}
	return nil, fmt.Errorf("%w: windows does not manage netlink sinkhole routes; pre-bind %s as a /32 or /128 local adapter address or use a Linux CAP_NET_ADMIN node", ErrUnsupported, prefix.Masked())
}

func (windowsBackend) DelL3Sinkhole(netip.Prefix) error { return nil }

func (windowsBackend) AddL2Claim(context.Context, protocol.DarkIPTarget, netip.Prefix, func(string, string, time.Duration)) error {
	return fmt.Errorf("%w: windows does not support AF_PACKET guarded L2 ARP claim", ErrUnsupported)
}

func (windowsBackend) DelL2Claim(string, netip.Prefix) error { return nil }

func (windowsBackend) FlushAll(Manifest) error { return nil }
