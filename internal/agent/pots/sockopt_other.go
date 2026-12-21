//go:build !linux && !darwin && !windows

package pots

import "syscall"

func supportsFreebind() bool { return false }

func socketControl(_ listenSpec) func(network, address string, c syscall.RawConn) error {
	return nil
}
