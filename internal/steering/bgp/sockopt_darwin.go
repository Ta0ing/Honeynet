//go:build darwin

package bgp

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const darwinMD5UnsupportedReason = "RFC 2385 TCP_MD5SIG is not supported by the darwin/macOS kernel TCP stack"

// PlatformTCPMD5Support reports whether this OS kernel supports RFC 2385 TCP_MD5SIG.
func PlatformTCPMD5Support() (bool, string) {
	return false, darwinMD5UnsupportedReason
}

func applyDialerSockopts(network string, cfg PeerConfig, rawConn syscall.RawConn, out *sockoptOutcome) error {
	if cfg.MD5Password != "" {
		if len(cfg.MD5Password) > TCPMD5SigMaxKeyLen {
			return ErrMD5KeyTooLong
		}
		if out != nil {
			out.MD5Enforced = false
			out.MD5UnsupportedReason = darwinMD5UnsupportedReason
		}
		return fmt.Errorf("%w: %s", ErrMD5Unavailable, darwinMD5UnsupportedReason)
	}
	if cfg.EBGPMultihopTTL <= 0 {
		return nil
	}
	ttl := min(255, cfg.EBGPMultihopTTL)
	isV6 := strings.HasSuffix(network, "6") || cfg.PeerIP.Unmap().Is6()
	var sockErr error
	if err := rawConn.Control(func(fd uintptr) {
		if isV6 {
			sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, ttl)
		} else {
			sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TTL, ttl)
		}
	}); err != nil {
		return err
	}
	if sockErr != nil {
		return fmt.Errorf("set BGP multihop TTL=%d: %w", ttl, sockErr)
	}
	if out != nil {
		out.TTLEnforced = true
		out.AppliedTTL = ttl
	}
	return nil
}

// ApplyListenerTCPMD5 is a truthful no-op on darwin where kernel TCP_MD5SIG is unavailable.
func ApplyListenerTCPMD5(_ syscall.RawConn, _ netip.Addr, password string) (bool, error) {
	if len(password) > TCPMD5SigMaxKeyLen {
		return false, ErrMD5KeyTooLong
	}
	return false, nil
}

func readSocketHopLimit(conn net.Conn) (int, error) {
	tc, ok := conn.(*net.TCPConn)
	if !ok {
		return 0, errors.New("not a TCPConn")
	}
	raw, err := tc.SyscallConn()
	if err != nil {
		return 0, err
	}
	isV6 := false
	if addr, ok := tc.RemoteAddr().(*net.TCPAddr); ok && addr.IP != nil && addr.IP.To4() == nil {
		isV6 = true
	}
	var ttl int
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		if isV6 {
			ttl, sockErr = unix.GetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS)
		} else {
			ttl, sockErr = unix.GetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TTL)
		}
	}); err != nil {
		return 0, err
	}
	return ttl, sockErr
}
