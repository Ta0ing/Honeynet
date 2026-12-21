//go:build linux

package darkip

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

func buildSyntheticRouteMsg(family, dstLen, tableField, proto, scope, routeType uint8, dst []byte, oif uint32, rtaTable *uint32) syscall.NetlinkMessage {
	msg := unix.RtMsg{
		Family:   family,
		Dst_len:  dstLen,
		Table:    tableField,
		Protocol: proto,
		Scope:    scope,
		Type:     routeType,
	}
	var buf bytes.Buffer
	buf.Write(unsafe.Slice((*byte)(unsafe.Pointer(&msg)), unix.SizeofRtMsg))
	if len(dst) > 0 {
		appendRtAttr(&buf, unix.RTA_DST, dst)
	}
	if oif > 0 {
		appendRtAttrUint32(&buf, unix.RTA_OIF, oif)
	}
	if rtaTable != nil {
		appendRtAttrUint32(&buf, unix.RTA_TABLE, *rtaTable)
	}
	data := buf.Bytes()
	return syscall.NetlinkMessage{
		Header: syscall.NlMsghdr{
			Len:  uint32(unix.SizeofNlMsghdr + len(data)),
			Type: unix.RTM_NEWROUTE,
		},
		Data: data,
	}
}

func TestEncodeLocalRoutePayloadUsesRTTableLocalAndProto190(t *testing.T) {
	if RouteTableID != unix.RT_TABLE_LOCAL {
		t.Fatalf("RouteTableID = %d, want unix.RT_TABLE_LOCAL (%d)", RouteTableID, unix.RT_TABLE_LOCAL)
	}
	if unix.RT_TABLE_LOCAL != 255 {
		t.Fatalf("unix.RT_TABLE_LOCAL = %d, want 255", unix.RT_TABLE_LOCAL)
	}
	if RouteProtoID != 190 {
		t.Fatalf("RouteProtoID = %d, want 190", RouteProtoID)
	}
	if LegacyRouteTableID != 190 || LegacyRulePriority != 19000 {
		t.Fatalf("legacy constants = (%d, %d), want (190, 19000)", LegacyRouteTableID, LegacyRulePriority)
	}

	cases := []struct {
		name      string
		prefix    string
		wantFam   uint8
		wantScope uint8
		wantBits  uint8
	}{
		{name: "ipv4_host", prefix: "198.51.100.42/32", wantFam: unix.AF_INET, wantScope: unix.RT_SCOPE_HOST, wantBits: 32},
		{name: "ipv4_subnet", prefix: "198.51.100.16/28", wantFam: unix.AF_INET, wantScope: unix.RT_SCOPE_HOST, wantBits: 28},
		{name: "ipv6_host", prefix: "2001:db8::42/128", wantFam: unix.AF_INET6, wantScope: unix.RT_SCOPE_UNIVERSE, wantBits: 128},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pfx := netip.MustParsePrefix(tc.prefix)
			payload := encodeLocalRoutePayload(pfx, 1, unix.RT_TABLE_LOCAL, RouteProtoID)
			if len(payload) < unix.SizeofRtMsg {
				t.Fatalf("short payload: %d", len(payload))
			}
			rt := (*unix.RtMsg)(unsafe.Pointer(&payload[0]))
			if rt.Family != tc.wantFam || rt.Dst_len != tc.wantBits || rt.Table != unix.RT_TABLE_LOCAL ||
				rt.Protocol != RouteProtoID || rt.Scope != tc.wantScope || rt.Type != unix.RTN_LOCAL {
				t.Fatalf("unexpected RtMsg: %+v", *rt)
			}

			msg := syscall.NetlinkMessage{
				Header: syscall.NlMsghdr{
					Len:  uint32(unix.SizeofNlMsghdr + len(payload)),
					Type: unix.RTM_NEWROUTE,
				},
				Data: payload,
			}
			attrs, err := syscall.ParseNetlinkRouteAttr(&msg)
			if err != nil {
				t.Fatalf("ParseNetlinkRouteAttr: %v", err)
			}
			var gotTable, gotOIF uint32
			var gotDst []byte
			for _, a := range attrs {
				switch a.Attr.Type {
				case unix.RTA_TABLE:
					gotTable = binary.NativeEndian.Uint32(a.Value[:4])
				case unix.RTA_OIF:
					gotOIF = binary.NativeEndian.Uint32(a.Value[:4])
				case unix.RTA_DST:
					gotDst = a.Value
				}
			}
			if gotTable != unix.RT_TABLE_LOCAL || gotOIF != 1 || !bytes.Equal(gotDst, pfx.Masked().Addr().AsSlice()) {
				t.Fatalf("attrs mismatch: table=%d oif=%d dst=%x", gotTable, gotOIF, gotDst)
			}
		})
	}
}

func TestParseOwnedLocalRouteStrictProto190Isolation(t *testing.T) {
	tblLocal := uint32(unix.RT_TABLE_LOCAL)
	tblLegacy := uint32(LegacyRouteTableID)
	tblMain := uint32(unix.RT_TABLE_MAIN)

	darkV4 := netip.MustParseAddr("198.51.100.42").AsSlice()
	darkV6 := netip.MustParseAddr("2001:db8::42").AsSlice()
	hostV4 := netip.MustParseAddr("192.0.2.10").AsSlice()
	loopV4 := netip.MustParseAddr("127.0.0.1").AsSlice()
	loopV6 := netip.MustParseAddr("::1").AsSlice()

	// Honeynet-owned IPv4 & IPv6 routes in RT_TABLE_LOCAL (proto 190) MUST match.
	ownedV4 := buildSyntheticRouteMsg(unix.AF_INET, 32, unix.RT_TABLE_LOCAL, RouteProtoID, unix.RT_SCOPE_HOST, unix.RTN_LOCAL, darkV4, 1, &tblLocal)
	if pfx, oif, ok := parseOwnedLocalRoute(ownedV4, unix.RT_TABLE_LOCAL, RouteProtoID); !ok || pfx.String() != "198.51.100.42/32" || oif != 1 {
		t.Fatalf("expected owned IPv4 route match, got (%v, %d, %v)", pfx, oif, ok)
	}
	ownedV6 := buildSyntheticRouteMsg(unix.AF_INET6, 128, unix.RT_TABLE_LOCAL, RouteProtoID, unix.RT_SCOPE_UNIVERSE, unix.RTN_LOCAL, darkV6, 1, &tblLocal)
	if pfx, oif, ok := parseOwnedLocalRoute(ownedV6, unix.RT_TABLE_LOCAL, RouteProtoID); !ok || pfx.String() != "2001:db8::42/128" || oif != 1 {
		t.Fatalf("expected owned IPv6 route match, got (%v, %d, %v)", pfx, oif, ok)
	}

	// Legacy table 190 (proto 190) matches ONLY when explicitly flushing LegacyRouteTableID.
	legacyV4 := buildSyntheticRouteMsg(unix.AF_INET, 32, LegacyRouteTableID, RouteProtoID, unix.RT_SCOPE_HOST, unix.RTN_LOCAL, darkV4, 1, &tblLegacy)
	if _, _, ok := parseOwnedLocalRoute(legacyV4, unix.RT_TABLE_LOCAL, RouteProtoID); ok {
		t.Fatal("legacy table 190 route must not match RT_TABLE_LOCAL flush")
	}
	if pfx, _, ok := parseOwnedLocalRoute(legacyV4, LegacyRouteTableID, RouteProtoID); !ok || pfx.String() != "198.51.100.42/32" {
		t.Fatalf("expected legacy table 190 route match, got (%v, %v)", pfx, ok)
	}

	// System routes in RT_TABLE_LOCAL MUST NEVER match.
	rejectCases := []struct {
		name string
		msg  syscall.NetlinkMessage
	}{
		{
			name: "kernel_host_local",
			msg:  buildSyntheticRouteMsg(unix.AF_INET, 32, unix.RT_TABLE_LOCAL, unix.RTPROT_KERNEL, unix.RT_SCOPE_HOST, unix.RTN_LOCAL, hostV4, 2, &tblLocal),
		},
		{
			name: "kernel_loopback_v4",
			msg:  buildSyntheticRouteMsg(unix.AF_INET, 32, unix.RT_TABLE_LOCAL, unix.RTPROT_KERNEL, unix.RT_SCOPE_HOST, unix.RTN_LOCAL, loopV4, 1, &tblLocal),
		},
		{
			name: "kernel_loopback_v6",
			msg:  buildSyntheticRouteMsg(unix.AF_INET6, 128, unix.RT_TABLE_LOCAL, unix.RTPROT_KERNEL, unix.RT_SCOPE_UNIVERSE, unix.RTN_LOCAL, loopV6, 1, &tblLocal),
		},
		{
			name: "kernel_broadcast",
			msg:  buildSyntheticRouteMsg(unix.AF_INET, 32, unix.RT_TABLE_LOCAL, unix.RTPROT_KERNEL, unix.RT_SCOPE_LINK, unix.RTN_BROADCAST, hostV4, 2, &tblLocal),
		},
		{
			name: "unspec_proto",
			msg:  buildSyntheticRouteMsg(unix.AF_INET, 32, unix.RT_TABLE_LOCAL, unix.RTPROT_UNSPEC, unix.RT_SCOPE_HOST, unix.RTN_LOCAL, darkV4, 1, &tblLocal),
		},
		{
			name: "boot_proto",
			msg:  buildSyntheticRouteMsg(unix.AF_INET, 32, unix.RT_TABLE_LOCAL, unix.RTPROT_BOOT, unix.RT_SCOPE_HOST, unix.RTN_LOCAL, darkV4, 1, &tblLocal),
		},
		{
			name: "static_proto",
			msg:  buildSyntheticRouteMsg(unix.AF_INET, 32, unix.RT_TABLE_LOCAL, unix.RTPROT_STATIC, unix.RT_SCOPE_HOST, unix.RTN_LOCAL, darkV4, 1, &tblLocal),
		},
		{
			name: "broadcast_with_proto190",
			msg:  buildSyntheticRouteMsg(unix.AF_INET, 32, unix.RT_TABLE_LOCAL, RouteProtoID, unix.RT_SCOPE_LINK, unix.RTN_BROADCAST, darkV4, 1, &tblLocal),
		},
		{
			name: "unicast_with_proto190",
			msg:  buildSyntheticRouteMsg(unix.AF_INET, 32, unix.RT_TABLE_LOCAL, RouteProtoID, unix.RT_SCOPE_UNIVERSE, unix.RTN_UNICAST, darkV4, 1, &tblLocal),
		},
		{
			name: "loopback_even_with_proto190",
			msg:  buildSyntheticRouteMsg(unix.AF_INET, 32, unix.RT_TABLE_LOCAL, RouteProtoID, unix.RT_SCOPE_HOST, unix.RTN_LOCAL, loopV4, 1, &tblLocal),
		},
		{
			name: "loopback_v6_even_with_proto190",
			msg:  buildSyntheticRouteMsg(unix.AF_INET6, 128, unix.RT_TABLE_LOCAL, RouteProtoID, unix.RT_SCOPE_UNIVERSE, unix.RTN_LOCAL, loopV6, 1, &tblLocal),
		},
		{
			name: "main_table_even_with_proto190",
			msg:  buildSyntheticRouteMsg(unix.AF_INET, 32, unix.RT_TABLE_MAIN, RouteProtoID, unix.RT_SCOPE_HOST, unix.RTN_LOCAL, darkV4, 1, &tblMain),
		},
		{
			name: "zero_prefixlen",
			msg:  buildSyntheticRouteMsg(unix.AF_INET, 0, unix.RT_TABLE_LOCAL, RouteProtoID, unix.RT_SCOPE_HOST, unix.RTN_LOCAL, darkV4, 1, &tblLocal),
		},
	}

	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			if pfx, _, ok := parseOwnedLocalRoute(tc.msg, unix.RT_TABLE_LOCAL, RouteProtoID); ok {
				t.Fatalf("unexpected match for %s: %v", tc.name, pfx)
			}
		})
	}

	// Passing a non-190 expectedProto must always fail closed even against an owned route.
	if _, _, ok := parseOwnedLocalRoute(ownedV4, unix.RT_TABLE_LOCAL, unix.RTPROT_KERNEL); ok {
		t.Fatal("parseOwnedLocalRoute accepted RTPROT_KERNEL as expectedProto")
	}
	if _, _, ok := parseOwnedLocalRoute(ownedV4, unix.RT_TABLE_LOCAL, unix.RTPROT_UNSPEC); ok {
		t.Fatal("parseOwnedLocalRoute accepted RTPROT_UNSPEC as expectedProto")
	}
}

func TestLocalRouteAndRuleSafetyGuardrails(t *testing.T) {
	validV4 := netip.MustParsePrefix("198.51.100.42/32")
	loopV4 := netip.MustParsePrefix("127.0.0.1/32")
	loopV6 := netip.MustParsePrefix("::1/128")
	defaultV4 := netip.MustParsePrefix("0.0.0.0/0")

	if err := validateLocalRouteOp(validV4, unix.RT_TABLE_LOCAL, RouteProtoID, false); err != nil {
		t.Fatalf("expected valid RT_TABLE_LOCAL proto 190 op, got %v", err)
	}
	if err := validateLocalRouteOp(validV4, LegacyRouteTableID, RouteProtoID, false); err == nil {
		t.Fatal("expected add into legacy table 190 to be rejected")
	}
	if err := validateLocalRouteOp(validV4, LegacyRouteTableID, RouteProtoID, true); err != nil {
		t.Fatalf("expected legacy table 190 delete/flush op to be allowed, got %v", err)
	}

	for _, tc := range []struct {
		name   string
		prefix netip.Prefix
		table  int
		proto  int
	}{
		{"proto_kernel", validV4, unix.RT_TABLE_LOCAL, unix.RTPROT_KERNEL},
		{"proto_unspec", validV4, unix.RT_TABLE_LOCAL, unix.RTPROT_UNSPEC},
		{"proto_other", validV4, unix.RT_TABLE_LOCAL, 42},
		{"table_main", validV4, unix.RT_TABLE_MAIN, RouteProtoID},
		{"loopback_v4", loopV4, unix.RT_TABLE_LOCAL, RouteProtoID},
		{"loopback_v6", loopV6, unix.RT_TABLE_LOCAL, RouteProtoID},
		{"default_route", defaultV4, unix.RT_TABLE_LOCAL, RouteProtoID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateLocalRouteOp(tc.prefix, tc.table, tc.proto, true); err == nil {
				t.Fatalf("validateLocalRouteOp(%s) unexpectedly succeeded", tc.name)
			}
		})
	}

	// nlFlushOwnedRoutes must refuse non-190 protocols and unmanaged tables before touching netlink.
	if err := nlFlushOwnedRoutes(1, unix.RT_TABLE_LOCAL, unix.RTPROT_KERNEL); err == nil {
		t.Fatal("nlFlushOwnedRoutes allowed RTPROT_KERNEL")
	}
	if err := nlFlushOwnedRoutes(1, unix.RT_TABLE_LOCAL, unix.RTPROT_UNSPEC); err == nil {
		t.Fatal("nlFlushOwnedRoutes allowed RTPROT_UNSPEC")
	}
	if err := nlFlushOwnedRoutes(1, unix.RT_TABLE_MAIN, RouteProtoID); err == nil {
		t.Fatal("nlFlushOwnedRoutes allowed RT_TABLE_MAIN")
	}

	// nlDelRule must refuse deleting kernel local/main/default rules.
	if err := nlDelRule(0, unix.RT_TABLE_LOCAL, false); err == nil {
		t.Fatal("nlDelRule allowed deleting rule 0 -> RT_TABLE_LOCAL")
	}
	if err := nlDelRule(LegacyRulePriority, unix.RT_TABLE_LOCAL, false); err == nil {
		t.Fatal("nlDelRule allowed deleting rule -> RT_TABLE_LOCAL")
	}
	if err := nlDelRule(32766, unix.RT_TABLE_MAIN, false); err == nil {
		t.Fatal("nlDelRule allowed deleting rule -> RT_TABLE_MAIN")
	}
}
