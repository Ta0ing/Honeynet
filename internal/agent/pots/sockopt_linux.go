//go:build linux

package pots

import (
	"fmt"
	"syscall"

	"golang.org/x/sys/unix"
)

func supportsFreebind() bool { return true }

func socketControl(spec listenSpec) func(network, address string, c syscall.RawConn) error {
	if !spec.Freebind && spec.BindInterface == "" {
		return nil
	}
	return func(network, address string, c syscall.RawConn) error {
		var sockErr error
		if err := c.Control(func(fd uintptr) {
			if spec.Freebind {
				if spec.IPv6 {
					if err := unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_FREEBIND, 1); err != nil {
						sockErr = fmt.Errorf("enable IPV6_FREEBIND: %w", err)
						return
					}
				} else {
					if err := unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_FREEBIND, 1); err != nil {
						sockErr = fmt.Errorf("enable IP_FREEBIND: %w", err)
						return
					}
				}
			}
			if spec.BindInterface != "" {
				if err := unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, spec.BindInterface); err != nil {
					sockErr = fmt.Errorf("bind to interface %s: %w", spec.BindInterface, err)
					return
				}
			}
		}); err != nil {
			return err
		}
		return sockErr
	}
}
