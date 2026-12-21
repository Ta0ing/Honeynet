//go:build linux

package darkip

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"github.com/honeynet/honeynet/internal/agent/protocol"
	"golang.org/x/sys/unix"
)

const soOriginalDst = 80 // Linux SO_ORIGINAL_DST

type linuxCatchAllResponder struct {
	mu         sync.Mutex
	lookup     func(string) (protocol.Provenance, bool)
	emit       func(protocol.Event)
	listeners  []net.Listener
	boundPorts []int
	nftActive  bool
	tproxyPort int
	activeCfg  CatchAllConfig
	wg         sync.WaitGroup
}

func newCatchAllResponder(lookup func(string) (protocol.Provenance, bool), emit func(protocol.Event)) catchAllResponder {
	return &linuxCatchAllResponder{lookup: lookup, emit: emit}
}

func (r *linuxCatchAllResponder) Reconcile(ctx context.Context, cfg CatchAllConfig, activePrefixes []netip.Prefix) ([]string, error) {
	cfg = cfg.normalized()

	r.mu.Lock()
	defer r.mu.Unlock()

	if !cfg.Enabled || len(activePrefixes) == 0 {
		r.stopLocked()
		return nil, nil
	}

	// Tear down prior listeners/rules before applying the new desired snapshot.
	r.stopLocked()
	r.activeCfg = cfg

	var warnings []string

	// Attempt privileged Linux TPROXY + isolated nftables table mode first.
	if cfg.BindAddress == "" && len(cfg.FallbackPorts) == 0 {
		if err := r.startTProxyLocked(ctx, cfg, activePrefixes); err == nil {
			return nil, nil
		} else {
			warnings = append(warnings, fmt.Sprintf("dark-IP catch-all TPROXY unavailable (%v); falling back to high-value scan ports", err))
		}
	}

	// Fallback: bind configured high-value scan ports directly (using IP_FREEBIND if permitted).
	bindHost := cfg.BindAddress
	if bindHost == "" {
		bindHost = "0.0.0.0"
	}
	ports := cfg.effectiveFallbackPorts()
	for _, port := range ports {
		lc := net.ListenConfig{
			Control: func(_, _ string, rawConn syscall.RawConn) error {
				var sockErr error
				_ = rawConn.Control(func(fd uintptr) {
					_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
					_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_FREEBIND, 1)
				})
				return sockErr
			},
		}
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

func (r *linuxCatchAllResponder) startTProxyLocked(ctx context.Context, cfg CatchAllConfig, activePrefixes []netip.Prefix) error {
	nftPath, err := exec.LookPath("nft")
	if err != nil {
		return fmt.Errorf("nft binary not found: %w", err)
	}
	lc := net.ListenConfig{
		Control: func(_, _ string, rawConn syscall.RawConn) error {
			var setErr error
			if err := rawConn.Control(func(fd uintptr) {
				_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
				if err := unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_TRANSPARENT, 1); err != nil {
					setErr = err
				}
			}); err != nil {
				return err
			}
			return setErr
		},
	}
	ln, err := lc.Listen(ctx, "tcp4", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("bind IP_TRANSPARENT listener: %w", err)
	}
	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok || tcpAddr.Port == 0 {
		_ = ln.Close()
		return fmt.Errorf("unexpected TPROXY listener address %v", ln.Addr())
	}

	// Ensure a clean slate before installing the isolated table.
	_ = cleanupCatchAllRules()
	ruleset := buildCatchAllNftRuleset(activePrefixes, tcpAddr.Port, cfg.ExcludedPorts)
	cmd := exec.CommandContext(ctx, nftPath, "-f", "-")
	cmd.Stdin = strings.NewReader(ruleset)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		_ = ln.Close()
		_ = cleanupCatchAllRules()
		return fmt.Errorf("apply nftables catch-all ruleset: %v (%s)", err, strings.TrimSpace(stderr.String()))
	}

	r.listeners = append(r.listeners, ln)
	r.boundPorts = append(r.boundPorts, tcpAddr.Port)
	r.tproxyPort = tcpAddr.Port
	r.nftActive = true
	r.wg.Add(1)
	go r.acceptLoop(ln, cfg)
	return nil
}

func (r *linuxCatchAllResponder) acceptLoop(ln net.Listener, cfg CatchAllConfig) {
	defer r.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go handleCatchAllConn(conn, cfg, r.lookup, r.emit)
	}
}

func (r *linuxCatchAllResponder) BoundPorts() []int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]int(nil), r.boundPorts...)
}

func (r *linuxCatchAllResponder) Shutdown() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopLocked()
	return cleanupCatchAllRules()
}

func (r *linuxCatchAllResponder) stopLocked() {
	if r.nftActive {
		_ = cleanupCatchAllRules()
		r.nftActive = false
		r.tproxyPort = 0
	}
	for _, ln := range r.listeners {
		_ = ln.Close()
	}
	r.listeners = nil
	r.boundPorts = nil
	r.wg.Wait()
}

// cleanupCatchAllRules removes the isolated Honeynet catch-all nftables table
// if present. Safe to invoke idempotently from Shutdown() and agent-guard.
func cleanupCatchAllRules() error {
	nftPath, err := exec.LookPath("nft")
	if err != nil {
		return nil
	}
	cmd := exec.Command(nftPath, "delete", "table", "inet", CatchAllNftTable)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.ToLower(stderr.String())
		if strings.Contains(msg, "no such file") || strings.Contains(msg, "does not exist") || strings.Contains(msg, "operation not permitted") || strings.Contains(msg, "permission denied") {
			return nil
		}
		return fmt.Errorf("delete nft table inet %s: %w (%s)", CatchAllNftTable, err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// originalDstAddr returns the real destination endpoint of a catch-all socket,
// using SO_ORIGINAL_DST when redirected via NAT or conn.LocalAddr() for TPROXY/direct.
func originalDstAddr(conn net.Conn) protocol.Endpoint {
	if tc, ok := conn.(*net.TCPConn); ok {
		if rawConn, err := tc.SyscallConn(); err == nil {
			var orig protocol.Endpoint
			var found bool
			_ = rawConn.Control(func(fd uintptr) {
				var sa unix.RawSockaddrInet4
				saLen := uint32(unsafe.Sizeof(sa))
				_, _, errno := unix.Syscall6(
					unix.SYS_GETSOCKOPT,
					fd,
					uintptr(unix.SOL_IP),
					uintptr(soOriginalDst),
					uintptr(unsafe.Pointer(&sa)),
					uintptr(unsafe.Pointer(&saLen)),
					0,
				)
				if errno == 0 && sa.Family == unix.AF_INET {
					port := int(sa.Port>>8) | int(sa.Port&0xff)<<8
					ip := netip.AddrFrom4(sa.Addr).String()
					if port > 0 && ip != "127.0.0.1" {
						orig = protocol.Endpoint{IP: ip, Port: port}
						found = true
					}
				}
			})
			if found {
				return orig
			}
		}
	}
	return endpointFromAddr(conn.LocalAddr())
}
