package netinfo

import (
	"net"
	"net/netip"
	"testing"
)

func TestCollectInterfacesReturnsStructuredInventory(t *testing.T) {
	items := CollectInterfaces()
	if len(items) == 0 {
		t.Fatal("expected at least one network interface")
	}
	foundLoopback := false
	for _, item := range items {
		if item.Name == "" {
			t.Fatal("interface missing name")
		}
		if item.Kind == "loopback" {
			foundLoopback = true
		}
	}
	if !foundLoopback {
		t.Fatalf("expected loopback interface in %+v", items)
	}
}

func TestClassifyInterfaceKinds(t *testing.T) {
	cases := []struct {
		iface net.Interface
		want  string
	}{
		{net.Interface{Name: "lo0", Flags: net.FlagLoopback}, "loopback"},
		{net.Interface{Name: "eth0.100", Flags: net.FlagUp}, "vlan"},
		{net.Interface{Name: "docker0", Flags: net.FlagUp}, "bridge"},
		{net.Interface{Name: "wg0", Flags: net.FlagUp | net.FlagPointToPoint}, "tunnel"},
		{net.Interface{Name: "veth123", Flags: net.FlagUp}, "virtual"},
		{net.Interface{Name: "ens192", Flags: net.FlagUp | net.FlagBroadcast}, "physical"},
	}
	for _, tc := range cases {
		if got := classifyInterface(tc.iface); got != tc.want {
			t.Fatalf("classifyInterface(%q) = %q, want %q", tc.iface.Name, got, tc.want)
		}
	}
}

func TestAddrToPrefixNormalizesIPv4AndIPv6(t *testing.T) {
	v4 := &net.IPNet{IP: net.ParseIP("192.0.2.15"), Mask: net.CIDRMask(24, 32)}
	pfx, ok := addrToPrefix(v4)
	if !ok || pfx != netip.MustParsePrefix("192.0.2.15/24") {
		t.Fatalf("v4 prefix = %v, %v", pfx, ok)
	}
	v6 := &net.IPNet{IP: net.ParseIP("2001:db8::10"), Mask: net.CIDRMask(64, 128)}
	pfx, ok = addrToPrefix(v6)
	if !ok || pfx != netip.MustParsePrefix("2001:db8::10/64") {
		t.Fatalf("v6 prefix = %v, %v", pfx, ok)
	}
}
