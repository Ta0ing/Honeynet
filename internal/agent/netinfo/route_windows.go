//go:build windows

package netinfo

import "net/netip"

func defaultRouteInfo() (string, netip.Addr) {
	return probeDefaultInterfaceByDial(), netip.Addr{}
}
