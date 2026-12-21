//go:build windows

package darkip

import (
	"context"
	"net/netip"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

type windowsBackend struct{}

func newPlatformBackend() Backend { return windowsBackend{} }

func (windowsBackend) Capabilities() []string { return nil }

func (windowsBackend) AddL3Sinkhole(netip.Prefix) ([]string, error) {
	return nil, ErrUnsupported
}

func (windowsBackend) DelL3Sinkhole(netip.Prefix) error { return nil }

func (windowsBackend) AddL2Claim(context.Context, protocol.DarkIPTarget, netip.Prefix, func(string, string, time.Duration)) error {
	return ErrUnsupported
}

func (windowsBackend) DelL2Claim(string, netip.Prefix) error { return nil }

func (windowsBackend) FlushAll(Manifest) error { return nil }
