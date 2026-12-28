//go:build !linux && !darwin && !windows

package bgp

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
)

const otherMD5UnsupportedReason = "RFC 2385 TCP_MD5SIG is not supported on this OS platform"

// PlatformTCPMD5Support reports whether this OS kernel supports RFC 2385 TCP_MD5SIG.
func PlatformTCPMD5Support() (bool, string) {
	return false, otherMD5UnsupportedReason
}

func applyDialerSockopts(_ string, cfg PeerConfig, _ syscall.RawConn, out *sockoptOutcome) error {
	if cfg.MD5Password != "" {
		if len(cfg.MD5Password) > TCPMD5SigMaxKeyLen {
			return ErrMD5KeyTooLong
		}
		if out != nil {
			out.MD5Enforced = false
			out.MD5UnsupportedReason = otherMD5UnsupportedReason
		}
		return fmt.Errorf("%w: %s", ErrMD5Unavailable, otherMD5UnsupportedReason)
	}
	return nil
}

// ApplyListenerTCPMD5 is a truthful no-op on unsupported OS platforms.
func ApplyListenerTCPMD5(_ syscall.RawConn, _ netip.Addr, password string) (bool, error) {
	if len(password) > TCPMD5SigMaxKeyLen {
		return false, ErrMD5KeyTooLong
	}
	return false, nil
}

func readSocketHopLimit(_ net.Conn) (int, error) {
	return 0, errors.New("socket hop limit inspection unsupported on this OS")
}
