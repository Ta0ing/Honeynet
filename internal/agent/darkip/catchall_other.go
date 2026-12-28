//go:build !linux

package darkip

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

type fallbackCatchAllResponder struct {
	mu            sync.Mutex
	lookup        func(string) (protocol.Provenance, bool)
	emit          func(protocol.Event)
	listeners     []net.Listener
	packetConns   []net.PacketConn
	boundPorts    []int
	boundUDPPorts []int
	udpDedup      udpFlowDedup
	connSem       chan struct{}
	wg            sync.WaitGroup
}

func newCatchAllResponder(lookup func(string) (protocol.Provenance, bool), emit func(protocol.Event)) catchAllResponder {
	return &fallbackCatchAllResponder{
		lookup:  lookup,
		emit:    emit,
		connSem: make(chan struct{}, maxCatchAllConns),
	}
}

func (r *fallbackCatchAllResponder) Reconcile(ctx context.Context, cfg CatchAllConfig, activePrefixes []netip.Prefix) ([]string, error) {
	// Preserve ReadTimeout == 0 sentinel so handleCatchAllConn applies jitter.
	cfg = cfg.normalizedForListen()

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.connSem == nil {
		r.connSem = make(chan struct{}, maxCatchAllConns)
	}

	r.stopLocked()
	if !cfg.Enabled || len(activePrefixes) == 0 {
		return nil, nil
	}

	bindHosts, warnings := resolveCatchAllBindHosts(cfg, activePrefixes, false)
	if len(bindHosts) == 0 {
		return warnings, nil
	}
	fallbackIP := fallbackProvenanceIP(activePrefixes)
	tcpPorts := cfg.effectiveFallbackPorts()
	udpPorts := cfg.effectiveUDPFallbackPorts()

	for _, bindHost := range bindHosts {
		for _, port := range tcpPorts {
			var lc net.ListenConfig
			ln, err := lc.Listen(ctx, "tcp", net.JoinHostPort(bindHost, strconv.Itoa(port)))
			if err != nil {
				warnings = append(warnings, fmt.Sprintf("dark-IP catch-all TCP fallback %s:%d skipped: %v", bindHost, port, err))
				continue
			}
			r.listeners = append(r.listeners, ln)
			if tcpAddr, ok := ln.Addr().(*net.TCPAddr); ok {
				r.boundPorts = append(r.boundPorts, tcpAddr.Port)
			}
			r.wg.Add(1)
			go r.acceptLoop(ln, cfg, fallbackIP)
		}

		for _, port := range udpPorts {
			var lc net.ListenConfig
			pc, err := lc.ListenPacket(ctx, "udp", net.JoinHostPort(bindHost, strconv.Itoa(port)))
			if err != nil {
				warnings = append(warnings, fmt.Sprintf("dark-IP catch-all UDP fallback %s:%d skipped: %v", bindHost, port, err))
				continue
			}
			r.packetConns = append(r.packetConns, pc)
			if udpAddr, ok := pc.LocalAddr().(*net.UDPAddr); ok {
				r.boundUDPPorts = append(r.boundUDPPorts, udpAddr.Port)
			}
			r.wg.Add(1)
			go r.udpReadLoop(pc, cfg, fallbackIP)
		}
	}
	return warnings, nil
}

func (r *fallbackCatchAllResponder) acceptLoop(ln net.Listener, cfg CatchAllConfig, fallbackIP string) {
	defer r.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		dispatchCatchAllConn(r.connSem, conn, cfg, fallbackIP, r.lookup, r.emit)
	}
}

func (r *fallbackCatchAllResponder) udpReadLoop(pc net.PacketConn, cfg CatchAllConfig, fallbackIP string) {
	defer r.wg.Done()
	buf := make([]byte, max(4096, cfg.MaxProbeBytes+256))
	dst := endpointFromAddr(pc.LocalAddr())
	errCount := 0
	for {
		n, raddr, err := pc.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) || errors.Is(err, syscall.EBADF) {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				errCount = 0
				continue
			}
			if errCount == 0 {
				log.Printf("darkip: catch-all UDP read transient error on %s: %v", pc.LocalAddr(), err)
			}
			backoff := time.Duration(1<<min(errCount, 5)) * 10 * time.Millisecond
			if backoff > 250*time.Millisecond {
				backoff = 250 * time.Millisecond
			}
			errCount++
			time.Sleep(backoff)
			continue
		}
		errCount = 0
		src := endpointFromAddr(raddr)
		handleCatchAllUDPProbe(src, dst, buf[:n], cfg, &r.udpDedup, fallbackIP, r.lookup, r.emit)
	}
}

func (r *fallbackCatchAllResponder) BoundPorts() []int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]int(nil), r.boundPorts...)
}

func (r *fallbackCatchAllResponder) BoundUDPPorts() []int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]int(nil), r.boundUDPPorts...)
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
	for _, pc := range r.packetConns {
		_ = pc.Close()
	}
	r.listeners = nil
	r.packetConns = nil
	r.boundPorts = nil
	r.boundUDPPorts = nil
	r.udpDedup.Reset()
	r.wg.Wait()
}

func cleanupCatchAllRules() error { return nil }

func originalDstAddr(conn net.Conn) protocol.Endpoint {
	return endpointFromAddr(conn.LocalAddr())
}
