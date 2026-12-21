//go:build !linux

package darkip

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

type fallbackCatchAllResponder struct {
	mu         sync.Mutex
	lookup     func(string) (protocol.Provenance, bool)
	emit       func(protocol.Event)
	listeners  []net.Listener
	boundPorts []int
	wg         sync.WaitGroup
}

func newCatchAllResponder(lookup func(string) (protocol.Provenance, bool), emit func(protocol.Event)) catchAllResponder {
	return &fallbackCatchAllResponder{lookup: lookup, emit: emit}
}

func (r *fallbackCatchAllResponder) Reconcile(ctx context.Context, cfg CatchAllConfig, activePrefixes []netip.Prefix) ([]string, error) {
	cfg = cfg.normalized()

	r.mu.Lock()
	defer r.mu.Unlock()

	r.stopLocked()
	if !cfg.Enabled || len(activePrefixes) == 0 {
		return nil, nil
	}

	bindHost := cfg.BindAddress
	if bindHost == "" {
		bindHost = "127.0.0.1"
	}
	var warnings []string
	for _, port := range cfg.effectiveFallbackPorts() {
		var lc net.ListenConfig
		ln, err := lc.Listen(ctx, "tcp", net.JoinHostPort(bindHost, strconv.Itoa(port)))
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("dark-IP catch-all fallback port %d skipped: %v", port, err))
			continue
		}
		r.listeners = append(r.listeners, ln)
		if tcpAddr, ok := ln.Addr().(*net.TCPAddr); ok {
			r.boundPorts = append(r.boundPorts, tcpAddr.Port)
		}
		r.wg.Add(1)
		go r.acceptLoop(ln, cfg)
	}
	return warnings, nil
}

func (r *fallbackCatchAllResponder) acceptLoop(ln net.Listener, cfg CatchAllConfig) {
	defer r.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go handleCatchAllConn(conn, cfg, r.lookup, r.emit)
	}
}

func (r *fallbackCatchAllResponder) BoundPorts() []int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]int(nil), r.boundPorts...)
}

func (r *fallbackCatchAllResponder) Shutdown() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopLocked()
	return nil
}

func (r *fallbackCatchAllResponder) stopLocked() {
	for _, ln := range r.listeners {
		_ = ln.Close()
	}
	r.listeners = nil
	r.boundPorts = nil
	r.wg.Wait()
}

func cleanupCatchAllRules() error { return nil }

func originalDstAddr(conn net.Conn) protocol.Endpoint {
	return endpointFromAddr(conn.LocalAddr())
}
