//go:build linux

package darkip

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/honeynet/honeynet/internal/agent/protocol"
	"golang.org/x/sys/unix"
)

const (
	soOriginalDst   = 80 // Linux SO_ORIGINAL_DST / IP6T_SO_ORIGINAL_DST
	ipv6Transparent = 75 // Linux IPV6_TRANSPARENT
	ipv6Freebind    = 78 // Linux IPV6_FREEBIND
)

type linuxCatchAllResponder struct {
	mu            sync.Mutex
	lookup        func(string) (protocol.Provenance, bool)
	emit          func(protocol.Event)
	listeners     []net.Listener
	packetConns   []net.PacketConn
	boundPorts    []int
	boundUDPPorts []int
	nftActive     bool
	tproxyPort    int
	tproxyUDPPort int
	activeCfg     CatchAllConfig
	udpDedup      udpFlowDedup
	connSem       chan struct{}
	wg            sync.WaitGroup
}

func newCatchAllResponder(lookup func(string) (protocol.Provenance, bool), emit func(protocol.Event)) catchAllResponder {
	return &linuxCatchAllResponder{
		lookup:  lookup,
		emit:    emit,
		connSem: make(chan struct{}, maxCatchAllConns),
	}
}

func (r *linuxCatchAllResponder) Reconcile(ctx context.Context, cfg CatchAllConfig, activePrefixes []netip.Prefix) ([]string, error) {
	// Preserve ReadTimeout == 0 sentinel so handleCatchAllConn applies jitter.
	cfg = cfg.normalizedForListen()

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.connSem == nil {
		r.connSem = make(chan struct{}, maxCatchAllConns)
	}

	if !cfg.Enabled || len(activePrefixes) == 0 {
		r.stopLocked()
		return nil, nil
	}

	fallbackIP := fallbackProvenanceIP(activePrefixes)
	var warnings []string

	// Attempt privileged Linux TPROXY + atomic isolated nftables table replace first (TCP + UDP).
	if cfg.BindAddress == "" {
		if err := r.startTProxyLocked(ctx, cfg, activePrefixes, fallbackIP); err == nil {
			r.activeCfg = cfg
			return nil, nil
		} else {
			warnings = append(warnings, fmt.Sprintf("dark-IP catch-all TPROXY unavailable (%v); falling back to high-value TCP+UDP scan ports", err))
		}
	}

	// Tear down prior listeners/nft rules before binding fallback ports.
	r.stopLocked()
	r.activeCfg = cfg

	bindHosts, hostWarns := resolveCatchAllBindHosts(cfg, activePrefixes, true)
	warnings = append(warnings, hostWarns...)

	tcpPorts := cfg.effectiveFallbackPorts()
	udpPorts := cfg.effectiveUDPFallbackPorts()

	for _, bindHost := range bindHosts {
		isV6 := strings.Contains(bindHost, ":")
		freebindControl := func(_, _ string, rawConn syscall.RawConn) error {
			_ = rawConn.Control(func(fd uintptr) {
				_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
				if isV6 {
					_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, ipv6Freebind, 1)
					_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVORIGDSTADDR, 1)
				} else {
					_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_FREEBIND, 1)
					_ = unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_RECVORIGDSTADDR, 1)
				}
			})
			return nil
		}

		for _, port := range tcpPorts {
			lc := net.ListenConfig{Control: freebindControl}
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
			lc := net.ListenConfig{Control: freebindControl}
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

func (r *linuxCatchAllResponder) startTProxyLocked(ctx context.Context, cfg CatchAllConfig, activePrefixes []netip.Prefix, fallbackIP string) error {
	nftPath, err := exec.LookPath("nft")
	if err != nil {
		return fmt.Errorf("nft binary not found: %w", err)
	}
	hasV4, hasV6 := false, false
	for _, pfx := range activePrefixes {
		if !pfx.IsValid() {
			continue
		}
		if pfx.Addr().Is4() {
			hasV4 = true
		} else if pfx.Addr().Is6() {
			hasV6 = true
		}
	}
	if !hasV4 && !hasV6 {
		return errors.New("no valid active Dark-IP prefixes")
	}

	var openedListeners []net.Listener
	var openedPackets []net.PacketConn
	closeAllOpened := func() {
		for _, l := range openedListeners {
			_ = l.Close()
		}
		for _, p := range openedPackets {
			_ = p.Close()
		}
	}

	var tcp4Port, tcp6Port, udp4Port, udp6Port int

	if hasV4 {
		lcTCP4 := net.ListenConfig{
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
		ln4, err := lcTCP4.Listen(ctx, "tcp4", "127.0.0.1:0")
		if err != nil {
			return fmt.Errorf("bind IP_TRANSPARENT TCPv4 listener: %w", err)
		}
		openedListeners = append(openedListeners, ln4)
		tcpAddr4, ok := ln4.Addr().(*net.TCPAddr)
		if !ok || tcpAddr4.Port == 0 {
			closeAllOpened()
			return fmt.Errorf("unexpected TPROXY TCPv4 listener address %v", ln4.Addr())
		}
		tcp4Port = tcpAddr4.Port

		if !cfg.DisableUDP {
			lcUDP4 := net.ListenConfig{
				Control: func(_, _ string, rawConn syscall.RawConn) error {
					var setErr error
					if err := rawConn.Control(func(fd uintptr) {
						_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
						if err := unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_TRANSPARENT, 1); err != nil {
							setErr = err
							return
						}
						_ = unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_RECVORIGDSTADDR, 1)
					}); err != nil {
						return err
					}
					return setErr
				},
			}
			pc4, uErr := lcUDP4.ListenPacket(ctx, "udp4", "127.0.0.1:0")
			if uErr != nil {
				closeAllOpened()
				return fmt.Errorf("bind IP_TRANSPARENT UDPv4 socket: %w", uErr)
			}
			openedPackets = append(openedPackets, pc4)
			uAddr4, uOK := pc4.LocalAddr().(*net.UDPAddr)
			if !uOK || uAddr4.Port == 0 {
				closeAllOpened()
				return fmt.Errorf("unexpected TPROXY UDPv4 socket address %v", pc4.LocalAddr())
			}
			udp4Port = uAddr4.Port
		}
	}

	if hasV6 {
		lcTCP6 := net.ListenConfig{
			Control: func(_, _ string, rawConn syscall.RawConn) error {
				var setErr error
				if err := rawConn.Control(func(fd uintptr) {
					_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
					_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_V6ONLY, 1)
					if err := unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, ipv6Transparent, 1); err != nil {
						setErr = err
					}
				}); err != nil {
					return err
				}
				return setErr
			},
		}
		ln6, err := lcTCP6.Listen(ctx, "tcp6", "[::1]:0")
		if err != nil {
			closeAllOpened()
			return fmt.Errorf("bind IPV6_TRANSPARENT TCPv6 listener: %w", err)
		}
		openedListeners = append(openedListeners, ln6)
		tcpAddr6, ok := ln6.Addr().(*net.TCPAddr)
		if !ok || tcpAddr6.Port == 0 {
			closeAllOpened()
			return fmt.Errorf("unexpected TPROXY TCPv6 listener address %v", ln6.Addr())
		}
		tcp6Port = tcpAddr6.Port

		if !cfg.DisableUDP {
			lcUDP6 := net.ListenConfig{
				Control: func(_, _ string, rawConn syscall.RawConn) error {
					var setErr error
					if err := rawConn.Control(func(fd uintptr) {
						_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
						_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_V6ONLY, 1)
						if err := unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, ipv6Transparent, 1); err != nil {
							setErr = err
							return
						}
						_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVORIGDSTADDR, 1)
					}); err != nil {
						return err
					}
					return setErr
				},
			}
			pc6, uErr := lcUDP6.ListenPacket(ctx, "udp6", "[::1]:0")
			if uErr != nil {
				closeAllOpened()
				return fmt.Errorf("bind IPV6_TRANSPARENT UDPv6 socket: %w", uErr)
			}
			openedPackets = append(openedPackets, pc6)
			uAddr6, uOK := pc6.LocalAddr().(*net.UDPAddr)
			if !uOK || uAddr6.Port == 0 {
				closeAllOpened()
				return fmt.Errorf("unexpected TPROXY UDPv6 socket address %v", pc6.LocalAddr())
			}
			udp6Port = uAddr6.Port
		}
	}

	// Atomically install/replace the isolated table inside one `nft -f -` transaction.
	ruleset := buildCatchAllNftRulesetDualStack(activePrefixes, tcp4Port, tcp6Port, udp4Port, udp6Port, cfg.ExcludedPorts)
	cmd := exec.CommandContext(ctx, nftPath, "-f", "-")
	cmd.Stdin = strings.NewReader(ruleset)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		closeAllOpened()
		if !r.nftActive {
			_ = cleanupCatchAllRules()
		}
		return fmt.Errorf("apply nftables catch-all ruleset: %v (%s)", err, strings.TrimSpace(stderr.String()))
	}

	// Swap out old listeners/sockets only after the new nftables table commits.
	r.closeSocketsAndWaitLocked()
	r.nftActive = true
	if tcp4Port > 0 {
		r.tproxyPort = tcp4Port
	} else {
		r.tproxyPort = tcp6Port
	}
	if udp4Port > 0 {
		r.tproxyUDPPort = udp4Port
	} else {
		r.tproxyUDPPort = udp6Port
	}
	for _, ln := range openedListeners {
		r.listeners = append(r.listeners, ln)
		if tcpAddr, ok := ln.Addr().(*net.TCPAddr); ok {
			r.boundPorts = append(r.boundPorts, tcpAddr.Port)
		}
		r.wg.Add(1)
		go r.acceptLoop(ln, cfg, fallbackIP)
	}
	for _, pc := range openedPackets {
		r.packetConns = append(r.packetConns, pc)
		if udpAddr, ok := pc.LocalAddr().(*net.UDPAddr); ok {
			r.boundUDPPorts = append(r.boundUDPPorts, udpAddr.Port)
		}
		r.wg.Add(1)
		go r.udpReadLoop(pc, cfg, fallbackIP)
	}
	return nil
}

func (r *linuxCatchAllResponder) acceptLoop(ln net.Listener, cfg CatchAllConfig, fallbackIP string) {
	defer r.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		dispatchCatchAllConn(r.connSem, conn, cfg, fallbackIP, r.lookup, r.emit)
	}
}

func (r *linuxCatchAllResponder) udpReadLoop(pc net.PacketConn, cfg CatchAllConfig, fallbackIP string) {
	defer r.wg.Done()
	buf := make([]byte, max(4096, cfg.MaxProbeBytes+256))
	oob := make([]byte, 256)
	localDst := endpointFromAddr(pc.LocalAddr())
	udpConn, isUDPConn := pc.(*net.UDPConn)

	errCount := 0
	for {
		var (
			n    int
			src  protocol.Endpoint
			dst  = localDst
			rErr error
		)
		if isUDPConn {
			var oobn int
			var raddr *net.UDPAddr
			n, oobn, _, raddr, rErr = udpConn.ReadMsgUDP(buf, oob)
			if rErr == nil {
				if raddr != nil {
					src = endpointFromAddr(raddr)
				}
				if origDst, ok := parseOrigDstFromOOB(oob[:oobn]); ok {
					dst = origDst
				}
			}
		} else {
			var raddr net.Addr
			n, raddr, rErr = pc.ReadFrom(buf)
			if rErr == nil && raddr != nil {
				src = endpointFromAddr(raddr)
			}
		}
		if rErr != nil {
			if errors.Is(rErr, net.ErrClosed) || errors.Is(rErr, unix.EBADF) {
				return
			}
			var ne net.Error
			if errors.As(rErr, &ne) && ne.Timeout() {
				errCount = 0
				continue
			}
			if errCount == 0 {
				log.Printf("darkip: catch-all UDP read transient error on %s: %v", pc.LocalAddr(), rErr)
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
		handleCatchAllUDPProbe(src, dst, buf[:n], cfg, &r.udpDedup, fallbackIP, r.lookup, r.emit)
	}
}

func parseOrigDstFromOOB(oob []byte) (protocol.Endpoint, bool) {
	if len(oob) == 0 {
		return protocol.Endpoint{}, false
	}
	msgs, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return protocol.Endpoint{}, false
	}
	for _, m := range msgs {
		if (m.Header.Level == unix.SOL_IP || m.Header.Level == unix.IPPROTO_IP) &&
			m.Header.Type == unix.IP_ORIGDSTADDR && len(m.Data) >= int(unsafe.Sizeof(unix.RawSockaddrInet4{})) {
			sa := (*unix.RawSockaddrInet4)(unsafe.Pointer(&m.Data[0]))
			if sa.Family == unix.AF_INET {
				port := int(sa.Port>>8) | int(sa.Port&0xff)<<8
				ip := netip.AddrFrom4(sa.Addr).String()
				if port > 0 && ip != "127.0.0.1" {
					return protocol.Endpoint{IP: ip, Port: port}, true
				}
			}
		}
		if (m.Header.Level == unix.SOL_IPV6 || m.Header.Level == unix.IPPROTO_IPV6) &&
			m.Header.Type == unix.IPV6_ORIGDSTADDR && len(m.Data) >= int(unsafe.Sizeof(unix.RawSockaddrInet6{})) {
			sa6 := (*unix.RawSockaddrInet6)(unsafe.Pointer(&m.Data[0]))
			if sa6.Family == unix.AF_INET6 {
				port := int(sa6.Port>>8) | int(sa6.Port&0xff)<<8
				ip := netip.AddrFrom16(sa6.Addr).String()
				if port > 0 && ip != "::1" {
					return protocol.Endpoint{IP: ip, Port: port}, true
				}
			}
		}
	}
	return protocol.Endpoint{}, false
}

func (r *linuxCatchAllResponder) BoundPorts() []int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]int(nil), r.boundPorts...)
}

func (r *linuxCatchAllResponder) BoundUDPPorts() []int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]int(nil), r.boundUDPPorts...)
}

func (r *linuxCatchAllResponder) Shutdown() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopLocked()
	return cleanupCatchAllRules()
}

func (r *linuxCatchAllResponder) closeSocketsAndWaitLocked() {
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

func (r *linuxCatchAllResponder) stopLocked() {
	if r.nftActive {
		_ = cleanupCatchAllRules()
		r.nftActive = false
		r.tproxyPort = 0
		r.tproxyUDPPort = 0
	}
	r.closeSocketsAndWaitLocked()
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
				var sa6 unix.RawSockaddrInet6
				sa6Len := uint32(unsafe.Sizeof(sa6))
				_, _, errno6 := unix.Syscall6(
					unix.SYS_GETSOCKOPT,
					fd,
					uintptr(unix.IPPROTO_IPV6),
					uintptr(soOriginalDst),
					uintptr(unsafe.Pointer(&sa6)),
					uintptr(unsafe.Pointer(&sa6Len)),
					0,
				)
				if errno6 == 0 && sa6.Family == unix.AF_INET6 {
					port := int(sa6.Port>>8) | int(sa6.Port&0xff)<<8
					ip := netip.AddrFrom16(sa6.Addr).String()
					if port > 0 && ip != "::1" {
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
