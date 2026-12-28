//go:build darwin

package darkip

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

type darwinBackend struct{}

func newPlatformBackend() Backend { return darwinBackend{} }

// Capabilities truthfully reports portable bound-IP Dark-IP catch-all support
// on darwin without claiming Linux-only netlink sinkhole or IP_FREEBIND capabilities.
func (darwinBackend) Capabilities() []string {
	return []string{DarkIPCatchAllCapability}
}

// AddL3Sinkhole succeeds on darwin when the target /32 or /128 Dark-IP has
// already been bound/aliased as a local single-host address (e.g. `ifconfig lo0 alias <ip>/32`),
// and fails closed with ErrUnsupported otherwise.
func (darwinBackend) AddL3Sinkhole(prefix netip.Prefix) ([]string, error) {
	if hasPreboundHostAlias(prefix) {
		return []string{fmt.Sprintf("darwin Dark-IP using pre-bound local host alias %s", prefix.Masked())}, nil
	}
	return nil, fmt.Errorf("%w: darwin does not manage kernel sinkhole routes; pre-bind %s as a /32 or /128 local alias or use a Linux CAP_NET_ADMIN node", ErrUnsupported, prefix.Masked())
}

func (darwinBackend) DelL3Sinkhole(netip.Prefix) error { return nil }

func (darwinBackend) AddL2Claim(context.Context, protocol.DarkIPTarget, netip.Prefix, func(string, string, time.Duration)) error {
	return fmt.Errorf("%w: darwin does not support AF_PACKET guarded L2 ARP claim", ErrUnsupported)
}

func (darwinBackend) DelL2Claim(string, netip.Prefix) error { return nil }

func (darwinBackend) FlushAll(Manifest) error { return nil }
