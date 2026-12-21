//go:build darwin

package pots

import (
	"fmt"
	"syscall"

	"golang.org/x/sys/unix"
)

func supportsFreebind() bool { return false }

func socketControl(spec listenSpec) func(network, address string, c syscall.RawConn) error {
	if spec.BindInterfaceIndex <= 0 {
		return nil
	}
	return func(network, address string, c syscall.RawConn) error {
		var sockErr error
		if err := c.Control(func(fd uintptr) {
			if spec.IPv6 {
				if err := unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, spec.BindInterfaceIndex); err != nil {
					sockErr = fmt.Errorf("bind IPv6 socket to interface %s: %w", spec.BindInterface, err)
					return
				}
			} else {
				if err := unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, spec.BindInterfaceIndex); err != nil {
					sockErr = fmt.Errorf("bind IPv4 socket to interface %s: %w", spec.BindInterface, err)
					return
				}
			}
		}); err != nil {
			return err
		}
		return sockErr
	}
}
