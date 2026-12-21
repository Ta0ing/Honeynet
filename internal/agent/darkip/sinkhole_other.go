//go:build !linux && !darwin && !windows

package darkip

import (
	"context"
	"net/netip"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

type unsupportedBackend struct{}

func newPlatformBackend() Backend { return unsupportedBackend{} }

func (unsupportedBackend) Capabilities() []string { return nil }

func (unsupportedBackend) AddL3Sinkhole(netip.Prefix) ([]string, error) {
	return nil, ErrUnsupported
}

func (unsupportedBackend) DelL3Sinkhole(netip.Prefix) error { return nil }

func (unsupportedBackend) AddL2Claim(context.Context, protocol.DarkIPTarget, netip.Prefix, func(string, string, time.Duration)) error {
	return ErrUnsupported
}

func (unsupportedBackend) DelL2Claim(string, netip.Prefix) error { return nil }

func (unsupportedBackend) FlushAll(Manifest) error { return nil }
