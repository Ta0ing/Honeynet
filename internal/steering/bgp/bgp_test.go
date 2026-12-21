package bgp

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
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
	for _, bad := range []string{"192.0.2.0/24", "192.0.2.0/31", "0.0.0.0/32", "127.0.0.1/32", "224.0.0.1/32", "2001:db8::1/128"} {
		pfx := netip.MustParsePrefix(bad)
		if err := ValidateHostRoutePrefix(pfx); !errors.Is(err, ErrNonHostPrefix) {
			t.Fatalf("expected ErrNonHostPrefix for %s, got %v", bad, err)
		}
		if _, err := EncodeUpdate(UpdateSpec{Announced: []netip.Prefix{pfx}, NextHop: netip.MustParseAddr("192.0.2.10"), LocalASN: 64501}); !errors.Is(err, ErrNonHostPrefix) {
			t.Fatalf("EncodeUpdate accepted non-/32 prefix %s: %v", bad, err)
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
