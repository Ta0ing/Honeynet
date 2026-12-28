//go:build linux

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

// Compile-time assertion that unix.TCP_MD5SIG equals RFC 2385 Linux constant 14.
const (
	_ uint8 = 14 - unix.TCP_MD5SIG
	_ uint8 = unix.TCP_MD5SIG - 14
)

// PlatformTCPMD5Support reports whether this OS kernel supports RFC 2385 TCP_MD5SIG.
func PlatformTCPMD5Support() (bool, string) {
	return true, ""
}

func buildLinuxTCPMD5Sig(peerIP netip.Addr, password string) (unix.TCPMD5Sig, error) {
	peerIP = peerIP.Unmap().WithZone("")
	if !peerIP.IsValid() {
		return unix.TCPMD5Sig{}, errors.New("invalid BGP peer IP for TCP_MD5SIG")
	}
	if len(password) > TCPMD5SigMaxKeyLen {
		return unix.TCPMD5Sig{}, ErrMD5KeyTooLong
	}
	var sig unix.TCPMD5Sig
	if peerIP.Is4() {
		sig.Addr.Family = unix.AF_INET
		a4 := peerIP.As4()
		// struct sockaddr_in: sin_family (2B), sin_port (2B -> Data[0:2]), sin_addr (4B -> Data[2:6])
		copy(sig.Addr.Data[2:6], a4[:])
	} else {
		sig.Addr.Family = unix.AF_INET6
		a16 := peerIP.As16()
		// struct sockaddr_in6: sin6_family (2B), sin6_port (2B -> Data[0:2]), sin6_flowinfo (4B -> Data[2:6]), sin6_addr (16B -> Data[6:22])
		copy(sig.Addr.Data[6:22], a16[:])
	}
	sig.Keylen = uint16(len(password))
	copy(sig.Key[:], []byte(password))
	return sig, nil
}

func applyDialerSockopts(network string, cfg PeerConfig, rawConn syscall.RawConn, out *sockoptOutcome) error {
	if cfg.MD5Password != "" && len(cfg.MD5Password) > TCPMD5SigMaxKeyLen {
		return ErrMD5KeyTooLong
	}
	var sockErr error
	ctrlErr := rawConn.Control(func(fd uintptr) {
		if cfg.EBGPMultihopTTL > 0 {
			ttl := min(255, cfg.EBGPMultihopTTL)
			isV6 := strings.HasSuffix(network, "6") || cfg.PeerIP.Unmap().Is6()
			var err error
			if isV6 {
				err = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, ttl)
			} else {
				err = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TTL, ttl)
			}
			if err != nil {
				sockErr = fmt.Errorf("set BGP multihop TTL=%d: %w", ttl, err)
				return
			}
			if out != nil {
				out.TTLEnforced = true
				out.AppliedTTL = ttl
			}
		}
		if cfg.MD5Password != "" {
			sig, err := buildLinuxTCPMD5Sig(cfg.PeerIP, cfg.MD5Password)
			if err != nil {
				sockErr = err
				return
			}
			err = unix.SetsockoptTCPMD5Sig(int(fd), unix.IPPROTO_TCP, unix.TCP_MD5SIG, &sig)
			if err == nil {
				if out != nil {
					out.MD5Enforced = true
					out.MD5UnsupportedReason = ""
				}
				return
			}
			if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) || errors.Is(err, unix.ENOPROTOOPT) || errors.Is(err, unix.EOPNOTSUPP) {
				reason := fmt.Sprintf("linux kernel TCP_MD5SIG unavailable (%v); CAP_NET_ADMIN and CONFIG_TCP_MD5SIG are required", err)
				if out != nil {
					out.MD5Enforced = false
					out.MD5UnsupportedReason = reason
				}
				sockErr = fmt.Errorf("%w: %s: %w", ErrMD5Unavailable, reason, err)
				return
			}
			sockErr = fmt.Errorf("set TCP_MD5SIG: %w", err)
		}
	})
	if ctrlErr != nil {
		return ctrlErr
	}
	return sockErr
}

// ApplyListenerTCPMD5 attaches an RFC 2385 TCP_MD5SIG key for peerIP onto a
// listening socket when supported and permitted by the Linux kernel.
func ApplyListenerTCPMD5(rawConn syscall.RawConn, peerIP netip.Addr, password string) (bool, error) {
	if password == "" {
		return false, nil
	}
	sig, err := buildLinuxTCPMD5Sig(peerIP, password)
	if err != nil {
		return false, err
	}
	var enforced bool
	var sockErr error
	if err := rawConn.Control(func(fd uintptr) {
		if sErr := unix.SetsockoptTCPMD5Sig(int(fd), unix.IPPROTO_TCP, unix.TCP_MD5SIG, &sig); sErr == nil {
			enforced = true
		} else if !errors.Is(sErr, unix.EPERM) && !errors.Is(sErr, unix.EACCES) && !errors.Is(sErr, unix.ENOPROTOOPT) && !errors.Is(sErr, unix.EOPNOTSUPP) {
			sockErr = sErr
		}
	}); err != nil {
		return false, err
	}
	return enforced, sockErr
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
