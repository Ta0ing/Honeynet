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

func nlAddLocalRoute(prefix netip.Prefix, loIndex, table, proto int) error {
	prefix = prefix.Masked()
	payload := encodeLocalRoutePayload(prefix, loIndex, table, proto)
	return netlinkDo(unix.RTM_NEWROUTE, unix.NLM_F_CREATE|unix.NLM_F_REPLACE, payload)
}

func nlDelLocalRoute(prefix netip.Prefix, loIndex, table, proto int) error {
	prefix = prefix.Masked()
	payload := encodeLocalRoutePayload(prefix, loIndex, table, proto)
	err := netlinkDo(unix.RTM_DELROUTE, 0, payload)
	if errors.Is(err, unix.ESRCH) || errors.Is(err, unix.ENOENT) {
		return nil
	}
	return err
}

func encodeLocalRoutePayload(prefix netip.Prefix, loIndex, table, proto int) []byte {
	family := uint8(unix.AF_INET)
	dstBytes := prefix.Addr().AsSlice()
	if prefix.Addr().Is6() {
		family = uint8(unix.AF_INET6)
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
		Scope:    unix.RT_SCOPE_HOST,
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

func nlEnsureRule(pref, table int, ipv6 bool) error {
	payload := encodeRulePayload(pref, table, ipv6)
	err := netlinkDo(unix.RTM_NEWRULE, unix.NLM_F_CREATE|unix.NLM_F_EXCL, payload)
	if errors.Is(err, unix.EEXIST) {
		return nil
	}
	return err
}

func nlDelRule(pref, table int, ipv6 bool) error {
	payload := encodeRulePayload(pref, table, ipv6)
	err := netlinkDo(unix.RTM_DELRULE, 0, payload)
	if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ESRCH) {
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

func nlFlushOwnedRoutes(loIndex, table, proto int) error {
	var firstErr error
	for _, family := range []uint8{unix.AF_INET, unix.AF_INET6} {
		msg := unix.RtMsg{Family: family}
		payload := unsafe.Slice((*byte)(unsafe.Pointer(&msg)), unix.SizeofRtMsg)
		msgs, err := netlinkDump(unix.RTM_GETROUTE, payload)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		for _, m := range msgs {
			if m.Header.Type != unix.RTM_NEWROUTE || len(m.Data) < unix.SizeofRtMsg {
				continue
			}
			rt := (*unix.RtMsg)(unsafe.Pointer(&m.Data[0]))
			if int(rt.Protocol) != proto || rt.Type != unix.RTN_LOCAL {
				continue
			}
			attrs, err := syscall.ParseNetlinkRouteAttr(&m)
			if err != nil {
				continue
			}
			routeTable := int(rt.Table)
			var dst []byte
			for _, a := range attrs {
				switch a.Attr.Type {
				case unix.RTA_TABLE:
					if len(a.Value) >= 4 {
						routeTable = int(binary.NativeEndian.Uint32(a.Value[:4]))
					}
				case unix.RTA_DST:
					dst = a.Value
				}
			}
			if routeTable != table || len(dst) == 0 {
				continue
			}
			addr, ok := netip.AddrFromSlice(dst)
			if !ok {
				continue
			}
			pfx := netip.PrefixFrom(addr.Unmap(), int(rt.Dst_len))
			if err := nlDelLocalRoute(pfx, loIndex, table, proto); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		_ = nlDelRule(RulePriority, table, family == unix.AF_INET6)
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
		flags := uint32(unix.IFA_F_SECONDARY | unix.IFA_F_NOPREFIXROUTE)
		appendRtAttrUint32(&buf, unix.IFA_FLAGS, flags)
	}
	return buf.Bytes()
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
		raw, err := os.ReadFile("/proc/sys/net/ipv4/conf/" + name + "/rp_filter")
		if err != nil {
			continue
		}
		if strings.TrimSpace(string(raw)) == "1" {
			strict = append(strict, name)
		}
	}
	if len(strict) == 0 {
		return nil
	}
	return []string{fmt.Sprintf("strict rp_filter=1 detected on %s; asymmetric PBR return traffic may be dropped unless set to 2 (loose) or 0", strings.Join(strict, ","))}
}
