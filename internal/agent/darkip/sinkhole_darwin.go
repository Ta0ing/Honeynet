//go:build darwin

package darkip

import (
	"context"
	"net/netip"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

type darwinBackend struct{}

func newPlatformBackend() Backend { return darwinBackend{} }

func (darwinBackend) Capabilities() []string { return nil }

func (darwinBackend) AddL3Sinkhole(netip.Prefix) ([]string, error) {
	return nil, ErrUnsupported
}

func (darwinBackend) DelL3Sinkhole(netip.Prefix) error { return nil }

func (darwinBackend) AddL2Claim(context.Context, protocol.DarkIPTarget, netip.Prefix, func(string, string, time.Duration)) error {
	return ErrUnsupported
}

func (darwinBackend) DelL2Claim(string, netip.Prefix) error { return nil }

func (darwinBackend) FlushAll(Manifest) error { return nil }
