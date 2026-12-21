//go:build linux

package darkip

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

type linuxBackend struct {
	mu       sync.Mutex
	watchers map[string]*l2Watcher
	caps     linuxCaps
}

func newPlatformBackend() Backend {
	return &linuxBackend{
		watchers: make(map[string]*l2Watcher),
		caps:     probeLinuxCaps(),
	}
}

func (b *linuxBackend) Capabilities() []string {
	var out []string
	if b.caps.freebind {
		out = append(out, protocol.DarkIPFreebindCapability)
	}
	if b.caps.netAdmin {
		out = append(out, protocol.DarkIPL3Capability, protocol.DarkIPSecondaryCapability)
	}
	if b.caps.netAdmin && b.caps.netRaw {
		out = append(out, protocol.DarkIPL2Capability)
	}
	return out
}

func (b *linuxBackend) loopbackIndex() (int, error) {
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		return 0, fmt.Errorf("lookup loopback interface lo: %w", err)
	}
	return lo.Index, nil
}

func (b *linuxBackend) AddL3Sinkhole(prefix netip.Prefix) ([]string, error) {
	if !b.caps.netAdmin {
		return nil, fmt.Errorf("%w: CAP_NET_ADMIN is required for Linux L3 sinkhole routes", ErrUnsupported)
	}
	loIndex, err := b.loopbackIndex()
	if err != nil {
		return nil, err
	}
	if err := nlEnsureRule(RulePriority, RouteTableID, prefix.Addr().Is6()); err != nil {
		return nil, fmt.Errorf("ensure policy rule pref %d table %d: %w", RulePriority, RouteTableID, err)
	}
	if err := nlAddLocalRoute(prefix, loIndex, RouteTableID, RouteProtoID); err != nil {
		return nil, fmt.Errorf("add local sinkhole route %s: %w", prefix, err)
	}
	if prefix.Addr().Is4() {
		return checkStrictRPFilterWarnings(), nil
	}
	return nil, nil
}

func (b *linuxBackend) DelL3Sinkhole(prefix netip.Prefix) error {
	if !b.caps.netAdmin {
		return nil
	}
	loIndex, err := b.loopbackIndex()
	if err != nil {
		return err
	}
	return nlDelLocalRoute(prefix, loIndex, RouteTableID, RouteProtoID)
}

func (b *linuxBackend) AddL2Claim(
	ctx context.Context,
	target protocol.DarkIPTarget,
	prefix netip.Prefix,
	onYield func(peerMAC, trigger string, latency time.Duration),
) error {
	if !b.caps.netAdmin || !b.caps.netRaw {
		return fmt.Errorf("%w: CAP_NET_ADMIN and CAP_NET_RAW are required for L2 guarded claim", ErrUnsupported)
	}
	key := target.Interface + "|" + prefix.String()
	b.mu.Lock()
	if old := b.watchers[key]; old != nil {
		old.stop()
		delete(b.watchers, key)
	}
	b.mu.Unlock()

	watcher, err := startLinuxL2Claim(ctx, target, prefix, func(peerMAC, trigger string, latency time.Duration) {
		b.mu.Lock()
		delete(b.watchers, key)
		b.mu.Unlock()
		if onYield != nil {
			onYield(peerMAC, trigger, latency)
		}
	})
	if err != nil {
		return err
	}
	b.mu.Lock()
	b.watchers[key] = watcher
	b.mu.Unlock()
	return nil
}

func (b *linuxBackend) DelL2Claim(ifaceName string, prefix netip.Prefix) error {
	key := ifaceName + "|" + prefix.String()
	b.mu.Lock()
	if w := b.watchers[key]; w != nil {
		w.stop()
		delete(b.watchers, key)
	}
	b.mu.Unlock()
	if !b.caps.netAdmin {
		return nil
	}
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil
	}
	return nlDelSecondaryAddr(iface.Index, prefix)
}

func (b *linuxBackend) FlushAll(manifest Manifest) error {
	b.mu.Lock()
	for k, w := range b.watchers {
		w.stop()
		delete(b.watchers, k)
	}
	b.mu.Unlock()
	if !b.caps.netAdmin {
		return nil
	}
	var firstErr error
	if loIndex, err := b.loopbackIndex(); err == nil {
		if err := nlFlushOwnedRoutes(loIndex, RouteTableID, RouteProtoID); err != nil {
			firstErr = err
		}
	}
	for _, entry := range manifest.Entries {
		if entry.Mode != protocol.DarkIPModeL2Claim || entry.Interface == "" {
			continue
		}
		pfx, err := netip.ParsePrefix(entry.CIDR)
		if err != nil {
			continue
		}
		if iface, err := net.InterfaceByName(entry.Interface); err == nil {
			if err := nlDelSecondaryAddr(iface.Index, pfx); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}
