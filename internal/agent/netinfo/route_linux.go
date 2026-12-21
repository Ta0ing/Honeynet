//go:build linux

package netinfo

import (
	"bufio"
	"encoding/hex"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

func defaultRouteInfo() (string, netip.Addr) {
	if iface, gw := parseProcNetRoute("/proc/net/route"); iface != "" {
		return iface, gw
	}
	return probeDefaultInterfaceByDial(), netip.Addr{}
}

func parseProcNetRoute(path string) (string, netip.Addr) {
	file, err := os.Open(path)
	if err != nil {
		return "", netip.Addr{}
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	first := true
	bestIface := ""
	var bestGW netip.Addr
	bestMetric := int(^uint(0) >> 1)
	for scanner.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(scanner.Text())
		if len(fields) < 8 {
			continue
		}
		// Destination 00000000 and Mask 00000000 identify the IPv4 default route.
		if fields[1] != "00000000" || fields[7] != "00000000" {
			continue
		}
		flags, err := strconv.ParseUint(fields[3], 16, 32)
		if err != nil || flags&0x1 == 0 { // RTF_UP
			continue
		}
		metric, err := strconv.Atoi(fields[6])
		if err != nil {
			metric = 0
		}
		if bestIface != "" && metric >= bestMetric {
			continue
		}
		bestIface = fields[0]
		bestMetric = metric
		bestGW = parseLittleEndianIPv4Hex(fields[2])
	}
	return bestIface, bestGW
}

func parseLittleEndianIPv4Hex(raw string) netip.Addr {
	if len(raw) != 8 {
		return netip.Addr{}
	}
	b, err := hex.DecodeString(raw)
	if err != nil || len(b) != 4 {
		return netip.Addr{}
	}
	// /proc/net/route stores IPv4 addresses in host byte order on little-endian CPUs.
	// On Linux x86_64/arm64/386/arm/loong64 (all little-endian), reverse bytes.
	return netip.AddrFrom4([4]byte{b[3], b[2], b[1], b[0]})
}
