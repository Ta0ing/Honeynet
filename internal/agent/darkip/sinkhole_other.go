//go:build !linux && !darwin && !windows

package darkip

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

type unsupportedBackend struct{}

func newPlatformBackend() Backend { return unsupportedBackend{} }

func (unsupportedBackend) Capabilities() []string {
	return []string{DarkIPCatchAllCapability}
}

func (unsupportedBackend) AddL3Sinkhole(prefix netip.Prefix) ([]string, error) {
	if hasPreboundHostAlias(prefix) {
		return []string{fmt.Sprintf("portable Dark-IP using pre-bound local host alias %s", prefix.Masked())}, nil
	}
	return nil, ErrUnsupported
}

func (unsupportedBackend) DelL3Sinkhole(netip.Prefix) error { return nil }

func (unsupportedBackend) AddL2Claim(context.Context, protocol.DarkIPTarget, netip.Prefix, func(string, string, time.Duration)) error {
	return ErrUnsupported
}

func (unsupportedBackend) DelL2Claim(string, netip.Prefix) error { return nil }

func (unsupportedBackend) FlushAll(Manifest) error { return nil }
