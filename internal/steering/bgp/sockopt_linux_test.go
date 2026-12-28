//go:build linux

package bgp

import (
	"errors"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

func TestBuildLinuxTCPMD5SigStructLayoutIPv4AndIPv6(t *testing.T) {
	if unix.TCP_MD5SIG != 14 {
		t.Fatalf("unix.TCP_MD5SIG = %d, want 14", unix.TCP_MD5SIG)
	}

	v4 := netip.MustParseAddr("192.0.2.254")
	sig4, err := buildLinuxTCPMD5Sig(v4, "rfc2385-key")
	if err != nil {
		t.Fatalf("buildLinuxTCPMD5Sig(v4): %v", err)
	}
	if sig4.Addr.Family != unix.AF_INET || sig4.Keylen != uint16(len("rfc2385-key")) {
		t.Fatalf("unexpected v4 TCPMD5Sig header: family=%d keylen=%d", sig4.Addr.Family, sig4.Keylen)
	}
	raw4 := (*unix.RawSockaddrInet4)(unsafe.Pointer(&sig4.Addr))
	if netip.AddrFrom4(raw4.Addr) != v4 {
		t.Fatalf("sockaddr_in sin_addr = %v, want %v", netip.AddrFrom4(raw4.Addr), v4)
	}
	if gotKey := string(sig4.Key[:sig4.Keylen]); gotKey != "rfc2385-key" {
		t.Fatalf("key = %q, want rfc2385-key", gotKey)
	}

	v6 := netip.MustParseAddr("2001:db8:42::254")
	sig6, err := buildLinuxTCPMD5Sig(v6, "ipv6-md5-secret")
	if err != nil {
		t.Fatalf("buildLinuxTCPMD5Sig(v6): %v", err)
	}
	if sig6.Addr.Family != unix.AF_INET6 || sig6.Keylen != uint16(len("ipv6-md5-secret")) {
		t.Fatalf("unexpected v6 TCPMD5Sig header: family=%d keylen=%d", sig6.Addr.Family, sig6.Keylen)
	}
	raw6 := (*unix.RawSockaddrInet6)(unsafe.Pointer(&sig6.Addr))
	if netip.AddrFrom16(raw6.Addr) != v6 {
		t.Fatalf("sockaddr_in6 sin6_addr = %v, want %v", netip.AddrFrom16(raw6.Addr), v6)
	}

	tooLong := make([]byte, TCPMD5SigMaxKeyLen+1)
	if _, err := buildLinuxTCPMD5Sig(v4, string(tooLong)); err != ErrMD5KeyTooLong {
		t.Fatalf("expected ErrMD5KeyTooLong for 81-byte password, got %v", err)
	}
}

func TestApplyDialerSockoptsLinuxMD5FailClosedOrEnforced(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	rawConn, err := ln.(*net.TCPListener).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var out sockoptOutcome
	applyErr := applyDialerSockopts("tcp4", PeerConfig{
		PeerIP:      netip.MustParseAddr("127.0.0.1"),
		MD5Password: "rfc2385-fail-closed-test",
	}, rawConn, &out)
	if applyErr == nil {
		if !out.MD5Enforced || out.MD5UnsupportedReason != "" {
			t.Fatalf("applyDialerSockopts returned nil without enforcing MD5: %+v", out)
		}
		return
	}
	if !errors.Is(applyErr, ErrMD5Unavailable) {
		t.Fatalf("expected ErrMD5Unavailable, got %v", applyErr)
	}
	if out.MD5Enforced || out.MD5UnsupportedReason == "" {
		t.Fatalf("expected MD5Enforced=false with reason, got %+v", out)
	}
	if !errors.Is(applyErr, syscall.EPERM) && !errors.Is(applyErr, syscall.EACCES) && !errors.Is(applyErr, syscall.ENOPROTOOPT) && !errors.Is(applyErr, syscall.EOPNOTSUPP) {
		t.Logf("unexpected underlying errno (still fail-closed): %v", applyErr)
	}
}
