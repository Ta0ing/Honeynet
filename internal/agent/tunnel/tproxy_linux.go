//go:build linux

package tunnel

import (
	"net"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/unix"
)

const soOriginalDst = 80 // Linux SO_ORIGINAL_DST / IP6T_SO_ORIGINAL_DST

func originalTCPLocalAddrPort(conn net.Conn) netip.AddrPort {
	if tc, ok := conn.(*net.TCPConn); ok {
		if rawConn, err := tc.SyscallConn(); err == nil {
			var found netip.AddrPort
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
					port := uint16(sa.Port>>8) | uint16(sa.Port&0xff)<<8
					ip := netip.AddrFrom4(sa.Addr)
					if port > 0 && !ip.IsLoopback() {
						found = netip.AddrPortFrom(ip, port)
						return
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
					port := uint16(sa6.Port>>8) | uint16(sa6.Port&0xff)<<8
					ip := netip.AddrFrom16(sa6.Addr).Unmap()
					if port > 0 && !ip.IsLoopback() {
						found = netip.AddrPortFrom(ip, port)
					}
				}
			})
			if found.IsValid() {
				return found
			}
		}
	}
	return addrPortFromNetAddr(conn.LocalAddr())
}
