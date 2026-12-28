//go:build !linux

package tunnel

import (
	"net"
	"net/netip"
)

func originalTCPLocalAddrPort(conn net.Conn) netip.AddrPort {
	return addrPortFromNetAddr(conn.LocalAddr())
}
