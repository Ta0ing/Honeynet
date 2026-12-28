//go:build linux

package darkip

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	fraPriority = 6
	fraTable    = 15

	capNetAdmin = 12
	capNetRaw   = 13

	// Compile-time check that cross-platform RouteTableID matches Linux RT_TABLE_LOCAL (255).
	_ uint8 = RouteTableID - unix.RT_TABLE_LOCAL
	_ uint8 = unix.RT_TABLE_LOCAL - RouteTableID
)

var netlinkSeq atomic.Uint32

type linuxCaps struct {
	netAdmin bool
	netRaw   bool
	freebind bool
}

func probeLinuxCaps() linuxCaps {
	var caps linuxCaps
	if data, err := os.ReadFile("/proc/self/status"); err == nil {
		for line := range strings.SplitSeq(string(data), "\n") {
			if rest, ok := strings.CutPrefix(line, "CapEff:"); ok {
				mask, err := strconv.ParseUint(strings.TrimSpace(rest), 16, 64)
				if err == nil {
					caps.netAdmin = (mask & (1 << capNetAdmin)) != 0
					caps.netRaw = (mask & (1 << capNetRaw)) != 0
				}
				break
			}
		}
	}
	if fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0); err == nil {
		caps.freebind = unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_FREEBIND, 1) == nil
		_ = unix.Close(fd)
	}
	return caps
}

func openNetlinkRoute() (int, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return -1, err
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 3})
	return fd, nil
}

func netlinkDo(msgType uint16, flags uint16, payload []byte) error {
	fd, err := openNetlinkRoute()
	if err != nil {
		return err
	}
	defer unix.Close(fd)

	seq := netlinkSeq.Add(1)
	pkt := buildNetlinkPacket(msgType, flags|unix.NLM_F_REQUEST|unix.NLM_F_ACK, seq, payload)
	if err := unix.Sendto(fd, pkt, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	buf := make([]byte, 16<<10)
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return err
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return err
		}
		for _, m := range msgs {
			if m.Header.Seq != seq {
				continue
			}
			switch m.Header.Type {
			case unix.NLMSG_ERROR:
				if len(m.Data) < 4 {
					return errors.New("short netlink error")
				}
				code := int32(binary.NativeEndian.Uint32(m.Data[:4]))
				if code == 0 {
					return nil
				}
				return unix.Errno(-code)
			case unix.NLMSG_DONE:
				return nil
			}
		}
	}
}

func netlinkDump(msgType uint16, payload []byte) ([]syscall.NetlinkMessage, error) {
	fd, err := openNetlinkRoute()
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)

	seq := netlinkSeq.Add(1)
	pkt := buildNetlinkPacket(msgType, unix.NLM_F_REQUEST|unix.NLM_F_DUMP, seq, payload)
	if err := unix.Sendto(fd, pkt, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, err
	}
	buf := make([]byte, 64<<10)
	var out []syscall.NetlinkMessage
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return nil, err
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return nil, err
		}
		for _, m := range msgs {
			if m.Header.Seq != seq {
				continue
			}
			switch m.Header.Type {
			case unix.NLMSG_DONE:
				return out, nil
			case unix.NLMSG_ERROR:
				if len(m.Data) >= 4 {
					code := int32(binary.NativeEndian.Uint32(m.Data[:4]))
					if code != 0 {
						return nil, unix.Errno(-code)
					}
				}
				return out, nil
			default:
				out = append(out, m)
			}
		}
	}
}

func buildNetlinkPacket(msgType, flags uint16, seq uint32, payload []byte) []byte {
	hdrLen := unix.SizeofNlMsghdr
	total := hdrLen + len(payload)
	pkt := make([]byte, total)
	hdr := (*unix.NlMsghdr)(unsafe.Pointer(&pkt[0]))
	hdr.Len = uint32(total)
	hdr.Type = msgType
	hdr.Flags = flags
	hdr.Seq = seq
	copy(pkt[hdrLen:], payload)
	return pkt
}

func appendRtAttr(buf *bytes.Buffer, attrType uint16, data []byte) {
	attrLen := unix.SizeofRtAttr + len(data)
	var hdr [4]byte
	binary.NativeEndian.PutUint16(hdr[0:2], uint16(attrLen))
	binary.NativeEndian.PutUint16(hdr[2:4], attrType)
	buf.Write(hdr[:])
	buf.Write(data)
	if pad := (4 - (attrLen % 4)) % 4; pad > 0 {
		buf.Write(make([]byte, pad))
	}
}

func appendRtAttrUint32(buf *bytes.Buffer, attrType uint16, value uint32) {
	var raw [4]byte
	binary.NativeEndian.PutUint32(raw[:], value)
	appendRtAttr(buf, attrType, raw[:])
}

func validateLocalRouteOp(prefix netip.Prefix, table, proto int, allowLegacy bool) error {
	if proto != RouteProtoID || proto == unix.RTPROT_UNSPEC || proto == unix.RTPROT_KERNEL {
		return fmt.Errorf("refusing local route operation with non-Honeynet protocol %d", proto)
	}
	switch table {
	case unix.RT_TABLE_LOCAL:
	case LegacyRouteTableID:
		if !allowLegacy {
			return fmt.Errorf("refusing to install local route into legacy table %d (must use RT_TABLE_LOCAL=%d)", table, unix.RT_TABLE_LOCAL)
		}
	default:
		return fmt.Errorf("refusing local route operation on unmanaged table %d", table)
	}
	if !prefix.IsValid() || prefix.Bits() <= 0 {
		return fmt.Errorf("refusing local route operation on invalid prefix %v", prefix)
	}
	if isReservedOrLocalAddr(prefix.Addr()) {
		return fmt.Errorf("refusing local route operation on reserved/local prefix %s", prefix)
	}
	return nil
}

func nlAddLocalRoute(prefix netip.Prefix, loIndex, table, proto int) error {
	prefix = prefix.Masked()
	if err := validateLocalRouteOp(prefix, table, proto, false); err != nil {
		return err
	}
	payload := encodeLocalRoutePayload(prefix, loIndex, table, proto)
	err := netlinkDo(unix.RTM_NEWROUTE, unix.NLM_F_CREATE|unix.NLM_F_EXCL, payload)
	if errors.Is(err, unix.EEXIST) {
		owned, checkErr := nlHasOwnedLocalRoute(prefix, table, proto)
		if checkErr == nil && owned {
			return nil
		}
		return fmt.Errorf("refusing to overwrite existing non-Honeynet local route for %s in table %d", prefix, table)
	}
	return err
}

func nlDelLocalRoute(prefix netip.Prefix, loIndex, table, proto int) error {
	prefix = prefix.Masked()
	if err := validateLocalRouteOp(prefix, table, proto, true); err != nil {
		return err
	}
	payload := encodeLocalRoutePayload(prefix, loIndex, table, proto)
	err := netlinkDo(unix.RTM_DELROUTE, 0, payload)
	if errors.Is(err, unix.ESRCH) || errors.Is(err, unix.ENOENT) {
		return nil
	}
	return err
}

func encodeLocalRoutePayload(prefix netip.Prefix, loIndex, table, proto int) []byte {
	family := uint8(unix.AF_INET)
	scope := uint8(unix.RT_SCOPE_HOST)
	dstBytes := prefix.Addr().AsSlice()
	if prefix.Addr().Is6() {
		family = uint8(unix.AF_INET6)
		scope = uint8(unix.RT_SCOPE_UNIVERSE)
	}
	rtTable := uint8(unix.RT_TABLE_UNSPEC)
	if table > 0 && table < 256 {
		rtTable = uint8(table)
	}
	msg := unix.RtMsg{
		Family:   family,
		Dst_len:  uint8(prefix.Bits()),
		Table:    rtTable,
		Protocol: uint8(proto),
		Scope:    scope,
		Type:     unix.RTN_LOCAL,
	}
	var buf bytes.Buffer
	buf.Write(unsafe.Slice((*byte)(unsafe.Pointer(&msg)), unix.SizeofRtMsg))
	appendRtAttr(&buf, unix.RTA_DST, dstBytes)
	if loIndex > 0 {
		appendRtAttrUint32(&buf, unix.RTA_OIF, uint32(loIndex))
	}
	appendRtAttrUint32(&buf, unix.RTA_TABLE, uint32(table))
	return buf.Bytes()
}

func nlDelRule(pref, table int, ipv6 bool) error {
	// Never touch kernel-managed local/main/default routing rules.
	if pref <= 0 || table != LegacyRouteTableID ||
		table == unix.RT_TABLE_LOCAL || table == unix.RT_TABLE_MAIN || table == unix.RT_TABLE_DEFAULT {
		return fmt.Errorf("refusing to delete protected policy rule pref %d table %d", pref, table)
	}
	payload := encodeRulePayload(pref, table, ipv6)
	err := netlinkDo(unix.RTM_DELRULE, 0, payload)
	if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ESRCH) ||
		errors.Is(err, unix.EAFNOSUPPORT) || errors.Is(err, unix.EOPNOTSUPP) {
		return nil
	}
	return err
}

func encodeRulePayload(pref, table int, ipv6 bool) []byte {
	family := uint8(unix.AF_INET)
	if ipv6 {
		family = uint8(unix.AF_INET6)
	}
	rtTable := uint8(unix.RT_TABLE_UNSPEC)
	if table > 0 && table < 256 {
		rtTable = uint8(table)
	}
	msg := unix.RtMsg{
		Family:   family,
		Table:    rtTable,
		Protocol: RouteProtoID,
		Scope:    unix.RT_SCOPE_UNIVERSE,
		Type:     unix.RTN_UNICAST,
	}
	var buf bytes.Buffer
	buf.Write(unsafe.Slice((*byte)(unsafe.Pointer(&msg)), unix.SizeofRtMsg))
	appendRtAttrUint32(&buf, fraPriority, uint32(pref))
	appendRtAttrUint32(&buf, fraTable, uint32(table))
	return buf.Bytes()
}

// parseOwnedLocalRoute strictly validates a dumped RTM_NEWROUTE message and
// returns its destination prefix ONLY when it belongs to Honeynet
// (rtm_table == expectedTable, rtm_protocol == RouteProtoID (190),
// rtm_type == RTN_LOCAL, non-reserved destination). System RTPROT_KERNEL
// routes in RT_TABLE_LOCAL are guaranteed never to match.
func parseOwnedLocalRoute(m syscall.NetlinkMessage, expectedTable, expectedProto int) (netip.Prefix, int, bool) {
	if expectedProto != RouteProtoID || (expectedTable != unix.RT_TABLE_LOCAL && expectedTable != LegacyRouteTableID) {
		return netip.Prefix{}, 0, false
	}
	if m.Header.Type != unix.RTM_NEWROUTE || len(m.Data) < unix.SizeofRtMsg {
		return netip.Prefix{}, 0, false
	}
	rt := (*unix.RtMsg)(unsafe.Pointer(&m.Data[0]))
	if int(rt.Protocol) != expectedProto || rt.Protocol == unix.RTPROT_KERNEL || rt.Protocol == unix.RTPROT_UNSPEC {
		return netip.Prefix{}, 0, false
	}
	if rt.Type != unix.RTN_LOCAL || rt.Dst_len == 0 {
		return netip.Prefix{}, 0, false
	}
	if rt.Family != unix.AF_INET && rt.Family != unix.AF_INET6 {
		return netip.Prefix{}, 0, false
	}
	attrs, err := syscall.ParseNetlinkRouteAttr(&m)
	if err != nil {
		return netip.Prefix{}, 0, false
	}
	routeTable := int(rt.Table)
	var dst []byte
	var oif int
	for _, a := range attrs {
		switch a.Attr.Type {
		case unix.RTA_TABLE:
			if len(a.Value) >= 4 {
				routeTable = int(binary.NativeEndian.Uint32(a.Value[:4]))
			}
		case unix.RTA_DST:
			dst = a.Value
		case unix.RTA_OIF:
			if len(a.Value) >= 4 {
				oif = int(binary.NativeEndian.Uint32(a.Value[:4]))
			}
		}
	}
	if routeTable != expectedTable || len(dst) == 0 {
		return netip.Prefix{}, 0, false
	}
	if (rt.Family == unix.AF_INET && len(dst) != 4) || (rt.Family == unix.AF_INET6 && len(dst) != 16) {
		return netip.Prefix{}, 0, false
	}
	addr, ok := netip.AddrFromSlice(dst)
	if !ok {
		return netip.Prefix{}, 0, false
	}
	addr = addr.Unmap()
	if int(rt.Dst_len) > addr.BitLen() || isReservedOrLocalAddr(addr) {
		return netip.Prefix{}, 0, false
	}
	return netip.PrefixFrom(addr, int(rt.Dst_len)).Masked(), oif, true
}

func nlHasOwnedLocalRoute(target netip.Prefix, table, proto int) (bool, error) {
	if proto != RouteProtoID || (table != unix.RT_TABLE_LOCAL && table != LegacyRouteTableID) {
		return false, fmt.Errorf("invalid owned-route check table=%d proto=%d", table, proto)
	}
	target = target.Masked()
	family := uint8(unix.AF_INET)
	if target.Addr().Is6() {
		family = uint8(unix.AF_INET6)
	}
	msg := unix.RtMsg{Family: family}
	payload := unsafe.Slice((*byte)(unsafe.Pointer(&msg)), unix.SizeofRtMsg)
	msgs, err := netlinkDump(unix.RTM_GETROUTE, payload)
	if err != nil {
		return false, err
	}
	for _, m := range msgs {
		pfx, _, ok := parseOwnedLocalRoute(m, table, proto)
		if ok && pfx == target {
			return true, nil
		}
	}
	return false, nil
}

func nlFlushOwnedRoutes(loIndex, table, proto int) error {
	if proto != RouteProtoID {
		return fmt.Errorf("refusing to flush routes with non-Honeynet protocol %d", proto)
	}
	if table != unix.RT_TABLE_LOCAL && table != LegacyRouteTableID {
		return fmt.Errorf("refusing to flush routes from unmanaged routing table %d", table)
	}
	var firstErr error
	for _, family := range []uint8{unix.AF_INET, unix.AF_INET6} {
		msg := unix.RtMsg{Family: family}
		payload := unsafe.Slice((*byte)(unsafe.Pointer(&msg)), unix.SizeofRtMsg)
		msgs, err := netlinkDump(unix.RTM_GETROUTE, payload)
		if err != nil {
			if family == unix.AF_INET6 && (errors.Is(err, unix.EAFNOSUPPORT) || errors.Is(err, unix.EOPNOTSUPP)) {
				continue
			}
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		for _, m := range msgs {
			pfx, oif, ok := parseOwnedLocalRoute(m, table, proto)
			if !ok {
				continue
			}
			delOIF := oif
			if delOIF <= 0 {
				delOIF = loIndex
			}
			if err := nlDelLocalRoute(pfx, delOIF, table, proto); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

// nlFlushLegacySinkhole defensively removes any leftover table 190 routes
// (proto 190) and policy rules (pref 19000 -> table 190) from older Agents.
func nlFlushLegacySinkhole(loIndex int) error {
	firstErr := nlFlushOwnedRoutes(loIndex, LegacyRouteTableID, RouteProtoID)
	for _, ipv6 := range []bool{false, true} {
		if err := nlDelRule(LegacyRulePriority, LegacyRouteTableID, ipv6); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func nlAddSecondaryAddr(ifIndex int, prefix netip.Prefix) error {
	payload := encodeAddrPayload(ifIndex, prefix, true)
	err := netlinkDo(unix.RTM_NEWADDR, unix.NLM_F_CREATE|unix.NLM_F_EXCL, payload)
	if errors.Is(err, unix.EEXIST) {
		return nil
	}
	return err
}

func nlDelSecondaryAddr(ifIndex int, prefix netip.Prefix) error {
	payload := encodeAddrPayload(ifIndex, prefix, false)
	err := netlinkDo(unix.RTM_DELADDR, 0, payload)
	if errors.Is(err, unix.EADDRNOTAVAIL) || errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ESRCH) {
		return nil
	}
	return err
}

func encodeAddrPayload(ifIndex int, prefix netip.Prefix, withFlags bool) []byte {
	addr := prefix.Addr().Unmap()
	family := uint8(unix.AF_INET)
	if addr.Is6() {
		family = uint8(unix.AF_INET6)
	}
	msg := unix.IfAddrmsg{
		Family:    family,
		Prefixlen: uint8(prefix.Bits()),
		Scope:     unix.RT_SCOPE_UNIVERSE,
		Index:     uint32(ifIndex),
	}
	var buf bytes.Buffer
	buf.Write(unsafe.Slice((*byte)(unsafe.Pointer(&msg)), unix.SizeofIfAddrmsg))
	raw := addr.AsSlice()
	appendRtAttr(&buf, unix.IFA_LOCAL, raw)
	appendRtAttr(&buf, unix.IFA_ADDRESS, raw)
	if withFlags {
		var flags uint32
		if addr.Is6() {
			flags = uint32(unix.IFA_F_NODAD | unix.IFA_F_NOPREFIXROUTE)
		} else {
			flags = uint32(unix.IFA_F_SECONDARY | unix.IFA_F_NOPREFIXROUTE)
		}
		appendRtAttrUint32(&buf, unix.IFA_FLAGS, flags)
	}
	return buf.Bytes()
}

func readTrimmedSysctl(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

func maxSysctlValue(a, b string) string {
	ai, errA := strconv.Atoi(a)
	bi, errB := strconv.Atoi(b)
	switch {
	case errA != nil && errB != nil:
		return ""
	case errA != nil:
		return b
	case errB != nil:
		return a
	case bi > ai:
		return b
	default:
		return a
	}
}

func checkL2SysctlPreflightWarnings(iface string, isIPv6 bool) []string {
	if isIPv6 {
		return nil
	}
	iface = strings.TrimSpace(iface)
	if iface == "" || strings.ContainsAny(iface, "/\\") {
		return nil
	}
	base := "/proc/sys/net/ipv4/conf/"
	arpIgnore := maxSysctlValue(readTrimmedSysctl(base+iface+"/arp_ignore"), readTrimmedSysctl(base+"all/arp_ignore"))
	arpAnnounce := maxSysctlValue(readTrimmedSysctl(base+iface+"/arp_announce"), readTrimmedSysctl(base+"all/arp_announce"))
	rpFilter := maxSysctlValue(readTrimmedSysctl(base+iface+"/rp_filter"), readTrimmedSysctl(base+"all/rp_filter"))
	return evaluateSysctlPreflightWarnings(iface, arpIgnore, arpAnnounce, rpFilter)
}

func checkStrictRPFilterWarnings() []string {
	entries, err := os.ReadDir("/proc/sys/net/ipv4/conf")
	if err != nil {
		return nil
	}
	var strict []string
	for _, entry := range entries {
		name := entry.Name()
		if name == "lo" || name == "default" {
			continue
		}
		if readTrimmedSysctl("/proc/sys/net/ipv4/conf/"+name+"/rp_filter") == "1" {
			strict = append(strict, name)
		}
	}
	if len(strict) == 0 {
		return nil
	}
	return evaluateSysctlPreflightWarnings(strings.Join(strict, ","), "", "", "1")
}
