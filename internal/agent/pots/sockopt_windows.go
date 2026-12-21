//go:build windows

package pots

import "syscall"

func supportsFreebind() bool { return false }

func socketControl(_ listenSpec) func(network, address string, c syscall.RawConn) error {
	// Windows binds to the resolved unicast IP of the selected NIC via listenSpec.Address.
	return nil
}
