package bgp

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// loopbackBGPPeer implements an in-process RFC 4271 BGP-4 route reflector /
// router peer over 127.0.0.1:0 for deterministic wire-level testing.
type loopbackBGPPeer struct {
	t        *testing.T
	ln       net.Listener
	asn      uint32
	routerID netip.Addr

	mu            sync.Mutex
	ribIn         map[netip.Prefix]DecodedUpdate
	updates       []DecodedUpdate
	notifications []NotificationMessage
	peerOpen      *OpenMessage
}

func startLoopbackBGPPeer(t *testing.T, asn uint32) *loopbackBGPPeer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback BGP peer: %v", err)
	}
	p := &loopbackBGPPeer{
		t:        t,
		ln:       ln,
		asn:      asn,
		routerID: netip.MustParseAddr("192.0.2.254"),
		ribIn:    map[netip.Prefix]DecodedUpdate{},
	}
	t.Cleanup(func() { _ = ln.Close() })
	go p.acceptLoop()
	return p
}

func (p *loopbackBGPPeer) addrPort() (netip.Addr, int) {
	tcpAddr := p.ln.Addr().(*net.TCPAddr)
	addr, _ := netip.AddrFromSlice(tcpAddr.IP)
	return addr.Unmap(), tcpAddr.Port
}

func (p *loopbackBGPPeer) acceptLoop() {
	for {
		conn, err := p.ln.Accept()
		if err != nil {
			return
		}
		go p.serveConn(conn)
	}
}

func (p *loopbackBGPPeer) serveConn(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	msgType, payload, err := ReadMessage(conn)
	if err != nil || msgType != MsgOpen {
		return
	}
	openMsg, err := DecodeOpen(payload)
	if err != nil {
		return
	}
	p.mu.Lock()
	p.peerOpen = &openMsg
	p.mu.Unlock()

	replyOpen, err := EncodeOpen(p.asn, 90, p.routerID)
	if err != nil {
		return
	}
	if _, err := conn.Write(replyOpen); err != nil {
		return
	}
	// Expect KEEPALIVE, send KEEPALIVE
	msgType, _, err = ReadMessage(conn)
	if err != nil || msgType != MsgKeepalive {
		return
	}
	if _, err := conn.Write(EncodeKeepalive()); err != nil {
		return
	}

	for {
		mType, mPayload, rErr := ReadMessage(conn)
		if rErr != nil {
			return
		}
		switch mType {
		case MsgKeepalive:
			_, _ = conn.Write(EncodeKeepalive())
		case MsgUpdate:
			upd, uErr := DecodeUpdate(mPayload, openMsg.HasFourOctetASN)
			if uErr != nil {
				continue
			}
			p.mu.Lock()
			p.updates = append(p.updates, upd)
			for _, w := range upd.Withdrawn {
				delete(p.ribIn, w)
			}
			for _, a := range upd.Announced {
				p.ribIn[a] = upd
			}
			p.mu.Unlock()
		case MsgNotification:
			if notif, nErr := DecodeNotification(mPayload); nErr == nil {
				p.mu.Lock()
				p.notifications = append(p.notifications, notif)
				p.mu.Unlock()
			}
			return
		}
	}
}

func (p *loopbackBGPPeer) activeRoutes() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]string, 0, len(p.ribIn))
	for pfx := range p.ribIn {
		out = append(out, pfx.String())
	}
	slices.Sort(out)
	return out
}

func TestHostRouteGuardrailsAndCommunities(t *testing.T) {
	for _, bad := range []string{
		"192.0.2.0/24",
		"192.0.2.0/31",
		"0.0.0.0/32",
		"0.1.2.3/32",
		"127.0.0.1/32",
		"224.0.0.1/32",
		"240.0.0.1/32",
		"255.255.255.255/32",
		"2001:db8::/64",
		"2001:db8::/127",
		"::/128",
		"::1/128",
		"fe80::1/128",
		"ff02::1/128",
	} {
		pfx := netip.MustParsePrefix(bad)
		if err := ValidateHostRoutePrefix(pfx); !errors.Is(err, ErrNonHostPrefix) {
			t.Fatalf("expected ErrNonHostPrefix for %s, got %v", bad, err)
		}
		nh := netip.MustParseAddr("192.0.2.10")
		if pfx.Addr().Is6() {
			nh = netip.MustParseAddr("2001:db8::10")
		}
		if _, err := EncodeUpdate(UpdateSpec{Announced: []netip.Prefix{pfx}, NextHop: nh, LocalASN: 64501}); !errors.Is(err, ErrNonHostPrefix) {
			t.Fatalf("EncodeUpdate accepted non-host prefix %s: %v", bad, err)
		}
	}

	for _, good := range []string{"192.0.2.42/32", "2001:db8:42::1/128", "fd12:3456:789a::99/128"} {
		if err := ValidateHostRoutePrefix(netip.MustParsePrefix(good)); err != nil {
			t.Fatalf("ValidateHostRoutePrefix(%s) unexpected error: %v", good, err)
		}
	}

	comm, err := ParseCommunity("65000:666")
	if err != nil || FormatCommunity(comm) != "65000:666" {
		t.Fatalf("unexpected community round-trip: %v / %s", err, FormatCommunity(comm))
	}
	if _, err := ParseCommunity("bad-community"); err != nil {
		// expected error
	} else {
		t.Fatal("expected error on malformed community")
	}
}

func TestPureGoBGPSpeakerFullFSMAnnounceWithdrawAndCease(t *testing.T) {
	peer := startLoopbackBGPPeer(t, 4200000001) // 4-byte ASN eBGP peer
	peerIP, peerPort := peer.addrPort()
	comm, err := ParseCommunity("65000:666")
	if err != nil {
		t.Fatal(err)
	}

	mgr := NewManager(nil)
	defer mgr.Close()

	initial := []HostRoute{
		{Prefix: netip.MustParsePrefix("192.0.2.200/32"), NextHop: netip.MustParseAddr("192.0.2.11")},
		{Prefix: netip.MustParsePrefix("192.0.2.201/32"), NextHop: netip.MustParseAddr("192.0.2.11")},
	}
	mgr.UpsertPeer(PeerConfig{
		ID:               "peer-1",
		Name:             "core-rr-01",
		DomainID:         "dom-1",
		Enabled:          true,
		PeerIP:           peerIP,
		PeerPort:         peerPort,
		PeerASN:          4200000001,
		LocalASN:         4200000002,
		RouterID:         netip.MustParseAddr("192.0.2.10"),
		HoldTimeSeconds:  30,
		KeepaliveSeconds: 5,
		Communities:      []uint32{comm},
		LocalPref:        200,
	}, initial)

	// Wait for Established + initial 2 /32 routes in peer's RIB-In
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		st, ok := mgr.Status("peer-1")
		if ok && st.SessionState == StateEstablished && slices.Equal(peer.activeRoutes(), []string{"192.0.2.200/32", "192.0.2.201/32"}) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	st, ok := mgr.Status("peer-1")
	if !ok || st.SessionState != StateEstablished || st.AnnouncedCount != 2 {
		t.Fatalf("expected Established with 2 routes, got %+v", st)
	}
	if !slices.Equal(peer.activeRoutes(), []string{"192.0.2.200/32", "192.0.2.201/32"}) {
		t.Fatalf("peer RIB-In = %v, want 2 /32 routes", peer.activeRoutes())
	}

	// Verify 4-byte ASN path attribute and 65000:666 community on wire
	peer.mu.Lock()
	upd := peer.ribIn[netip.MustParsePrefix("192.0.2.200/32")]
	peer.mu.Unlock()
	if upd.NextHop != netip.MustParseAddr("192.0.2.11") || !slices.Equal(upd.ASPath, []uint32{4200000002}) || !slices.Equal(upd.Communities, []uint32{comm}) {
		t.Fatalf("unexpected wire UPDATE attributes: %+v", upd)
	}

	// Differential SyncPeer: drop .200, keep .201, add .202
	ann, wdr, _, err := mgr.SyncPeer("peer-1", []HostRoute{
		{Prefix: netip.MustParsePrefix("192.0.2.201/32"), NextHop: netip.MustParseAddr("192.0.2.11")},
		{Prefix: netip.MustParsePrefix("192.0.2.202/32"), NextHop: netip.MustParseAddr("192.0.2.12")},
	}, false)
	if err != nil || ann != 1 || wdr != 1 {
		t.Fatalf("SyncPeer diff = (ann=%d wdr=%d err=%v), want (1, 1, nil)", ann, wdr, err)
	}
	for time.Now().Before(time.Now().Add(2 * time.Second)) {
		if slices.Equal(peer.activeRoutes(), []string{"192.0.2.201/32", "192.0.2.202/32"}) {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !slices.Equal(peer.activeRoutes(), []string{"192.0.2.201/32", "192.0.2.202/32"}) {
		t.Fatalf("peer RIB-In after diff = %v", peer.activeRoutes())
	}

	// Emergency WithdrawAll
	wCount, stAfter, err := mgr.WithdrawAll("peer-1", false)
	if err != nil || wCount != 2 || stAfter.AnnouncedCount != 0 {
		t.Fatalf("WithdrawAll = (%d, %+v, %v)", wCount, stAfter, err)
	}
	for time.Now().Before(time.Now().Add(2 * time.Second)) {
		if len(peer.activeRoutes()) == 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if len(peer.activeRoutes()) != 0 {
		t.Fatalf("expected empty peer RIB-In after WithdrawAll, got %v", peer.activeRoutes())
	}

	// Re-announce 1 route, then RemovePeer -> must withdraw & send NOTIFICATION Cease
	_, _, _, err = mgr.SyncPeer("peer-1", []HostRoute{
		{Prefix: netip.MustParsePrefix("198.51.100.77/32"), NextHop: netip.MustParseAddr("192.0.2.11")},
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	for time.Now().Before(time.Now().Add(2 * time.Second)) {
		if len(peer.activeRoutes()) == 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	mgr.RemovePeer("peer-1")
	for time.Now().Before(time.Now().Add(2 * time.Second)) {
		peer.mu.Lock()
		nCount := len(peer.notifications)
		peer.mu.Unlock()
		if nCount > 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if len(peer.activeRoutes()) != 0 {
		t.Fatalf("expected RemovePeer to withdraw active route before Cease, got %v", peer.activeRoutes())
	}
	peer.mu.Lock()
	notifs := append([]NotificationMessage(nil), peer.notifications...)
	peer.mu.Unlock()
	if len(notifs) == 0 || notifs[0].ErrorCode != ErrCease {
		t.Fatalf("expected RFC 4271 NOTIFICATION Cease on RemovePeer, got %+v", notifs)
	}
}

func TestMPBGPIPv6HostRoutesMultihopTTLAndTruthfulMD5Status(t *testing.T) {
	// Verify OPEN capability negotiation includes both AFI=1/SAFI=1 and AFI=2/SAFI=1.
	openFrame, err := EncodeOpen(64512, 90, netip.MustParseAddr("192.0.2.1"))
	if err != nil {
		t.Fatal(err)
	}
	decodedOpen, err := DecodeOpen(openFrame[HeaderLen:])
	if err != nil {
		t.Fatalf("DecodeOpen: %v", err)
	}
	if !decodedOpen.HasIPv4Unicast || !decodedOpen.HasIPv6Unicast || !decodedOpen.HasFourOctetASN {
		t.Fatalf("expected dual-stack Multiprotocol + 4-byte ASN capabilities in OPEN, got %+v", decodedOpen)
	}

	// Verify extended-length MP_REACH_NLRI / MP_UNREACH_NLRI (>15 IPv6 /128 prefixes > 255 bytes).
	manyV6 := make([]netip.Prefix, 20)
	for i := range manyV6 {
		addr := netip.MustParseAddr("2001:db8:900::")
		a16 := addr.As16()
		a16[15] = byte(i + 1)
		manyV6[i] = netip.PrefixFrom(netip.AddrFrom16(a16), 128)
	}
	v6NH := netip.MustParseAddr("2001:db8:1::10")
	extAnnFrame, err := EncodeUpdate(UpdateSpec{
		Announced:   manyV6,
		NextHop:     v6NH,
		LocalASN:    4200000002,
		FourOctetAS: true,
	})
	if err != nil {
		t.Fatalf("EncodeUpdate(20x IPv6 /128): %v", err)
	}
	decAnn, err := DecodeUpdate(extAnnFrame[HeaderLen:], true)
	if err != nil || len(decAnn.Announced) != 20 || decAnn.NextHop != v6NH {
		t.Fatalf("DecodeUpdate(20x IPv6 /128) = %+v, err=%v", decAnn, err)
	}
	extWdrFrame, err := EncodeUpdate(UpdateSpec{Withdrawn: manyV6})
	if err != nil {
		t.Fatalf("EncodeUpdate(withdraw 20x IPv6 /128): %v", err)
	}
	decWdr, err := DecodeUpdate(extWdrFrame[HeaderLen:], true)
	if err != nil || len(decWdr.Withdrawn) != 20 {
		t.Fatalf("DecodeUpdate(withdraw 20x IPv6 /128) = %+v, err=%v", decWdr, err)
	}

	// Start loopback BGP peer for dual-stack MP-BGP + multihop TTL=7 verification (without MD5,
	// because MD5 now fails closed whenever kernel TCP_MD5SIG is unavailable).
	peer := startLoopbackBGPPeer(t, 64500)
	peerIP, peerPort := peer.addrPort()

	mgr := NewManager(nil)
	defer mgr.Close()

	dualRoutes := []HostRoute{
		{Prefix: netip.MustParsePrefix("192.0.2.210/32"), NextHop: netip.MustParseAddr("192.0.2.11")},
		{Prefix: netip.MustParsePrefix("2001:db8:42::210/128"), NextHop: netip.MustParseAddr("2001:db8:42::11")},
		{Prefix: netip.MustParsePrefix("2001:db8:42::211/128"), NextHop: netip.MustParseAddr("2001:db8:42::11")},
	}
	mgr.UpsertPeer(PeerConfig{
		ID:               "peer-dual",
		Name:             "mpbgp-rr-01",
		DomainID:         "dom-dual",
		Enabled:          true,
		PeerIP:           peerIP,
		PeerPort:         peerPort,
		PeerASN:          64500,
		LocalASN:         64501,
		RouterID:         netip.MustParseAddr("192.0.2.10"),
		HoldTimeSeconds:  30,
		KeepaliveSeconds: 5,
		EBGPMultihopTTL:  7,
	}, dualRoutes)

	wantActive := []string{"192.0.2.210/32", "2001:db8:42::210/128", "2001:db8:42::211/128"}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		st, ok := mgr.Status("peer-dual")
		if ok && st.SessionState == StateEstablished && slices.Equal(peer.activeRoutes(), wantActive) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	st, ok := mgr.Status("peer-dual")
	if !ok || st.SessionState != StateEstablished || !slices.Equal(peer.activeRoutes(), wantActive) {
		t.Fatalf("expected Established dual-stack RIB %v, got status=%+v peerRIB=%v", wantActive, st, peer.activeRoutes())
	}

	// Verify kernel IP_TTL was actually programmed to EBGPMultihopTTL=7 on the live dialer socket!
	if hopLimit, hErr := mgr.ActiveSocketHopLimit("peer-dual"); hErr == nil && hopLimit != 7 {
		t.Fatalf("live BGP socket IP_TTL = %d, want 7", hopLimit)
	} else if hErr != nil && (runtime.GOOS == "linux" || runtime.GOOS == "darwin") {
		t.Fatalf("ActiveSocketHopLimit failed on %s: %v", runtime.GOOS, hErr)
	}

	// Withdraw one IPv6 /128 route via MP_UNREACH_NLRI and keep the other two.
	ann, wdr, _, err := mgr.SyncPeer("peer-dual", dualRoutes[:2], false)
	if err != nil || ann != 0 || wdr != 1 {
		t.Fatalf("SyncPeer IPv6 withdrawal = (ann=%d wdr=%d err=%v), want (0, 1, nil)", ann, wdr, err)
	}
	wantAfter := []string{"192.0.2.210/32", "2001:db8:42::210/128"}
	for time.Now().Before(time.Now().Add(2 * time.Second)) {
		if slices.Equal(peer.activeRoutes(), wantAfter) {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !slices.Equal(peer.activeRoutes(), wantAfter) {
		t.Fatalf("peer RIB-In after MP_UNREACH_NLRI = %v, want %v", peer.activeRoutes(), wantAfter)
	}
}

func TestBGPMD5FailClosedWhenUnavailable(t *testing.T) {
	const md5Pass = "bgp-md5-fail-closed-key"
	var listenerMD5Enforced bool
	lc := net.ListenConfig{
		Control: func(_, _ string, rawConn syscall.RawConn) error {
			enforced, _ := ApplyListenerTCPMD5(rawConn, netip.MustParseAddr("127.0.0.1"), md5Pass)
			listenerMD5Enforced = enforced
			return nil
		},
	}
	ln, err := lc.Listen(context.Background(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var accepted atomic.Int32
	peer := &loopbackBGPPeer{
		t:        t,
		ln:       ln,
		asn:      64500,
		routerID: netip.MustParseAddr("192.0.2.254"),
		ribIn:    map[netip.Prefix]DecodedUpdate{},
	}
	go func() {
		for {
			conn, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			accepted.Add(1)
			go peer.serveConn(conn)
		}
	}()
	peerIP, peerPort := peer.addrPort()

	mgr := NewManager(nil)
	defer mgr.Close()

	mgr.UpsertPeer(PeerConfig{
		ID:               "peer-md5",
		Name:             "md5-rr-01",
		DomainID:         "dom-md5",
		Enabled:          true,
		PeerIP:           peerIP,
		PeerPort:         peerPort,
		PeerASN:          64500,
		LocalASN:         64501,
		RouterID:         netip.MustParseAddr("192.0.2.10"),
		HoldTimeSeconds:  30,
		KeepaliveSeconds: 5,
		MD5Password:      md5Pass,
	}, []HostRoute{{Prefix: netip.MustParsePrefix("192.0.2.210/32"), NextHop: netip.MustParseAddr("192.0.2.11")}})

	if runtime.GOOS == "linux" && listenerMD5Enforced {
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if st, ok := mgr.Status("peer-md5"); ok && st.SessionState == StateEstablished {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		st, ok := mgr.Status("peer-md5")
		if !ok || st.SessionState != StateEstablished || !st.MD5Enforced {
			t.Fatalf("expected Linux kernel TCP_MD5SIG session to establish with MD5Enforced=true, got %+v", st)
		}
		return
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if st, ok := mgr.Status("peer-md5"); ok && st.SessionState == StateError {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	st, ok := mgr.Status("peer-md5")
	if !ok || st.SessionState != StateError {
		t.Fatalf("expected fail-closed StateError when TCP_MD5SIG unavailable, got %+v", st)
	}
	if st.MD5Enforced || !strings.Contains(st.MD5UnsupportedReason, "TCP_MD5SIG") {
		t.Fatalf("expected MD5Enforced=false and TCP_MD5SIG reason, got %+v", st)
	}
	if !strings.Contains(st.LastError, ErrMD5Unavailable.Error()) {
		t.Fatalf("expected LastError to contain %q, got %q", ErrMD5Unavailable.Error(), st.LastError)
	}
	if got := accepted.Load(); got != 0 {
		t.Fatalf("plaintext BGP connection leaked to peer listener: accepted=%d, want 0", got)
	}
}
