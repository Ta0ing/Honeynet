package httpapi

import (
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
	steeringbgp "github.com/honeynet/honeynet/internal/steering/bgp"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/datatypes"
)

type testBGPPeerServer struct {
	ln       net.Listener
	asn      uint32
	routerID netip.Addr

	mu            sync.Mutex
	ribIn         map[netip.Prefix]steeringbgp.DecodedUpdate
	notifications []steeringbgp.NotificationMessage
}

func startTestBGPPeerServer(t *testing.T, asn uint32) *testBGPPeerServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &testBGPPeerServer{
		ln:       ln,
		asn:      asn,
		routerID: netip.MustParseAddr("192.0.2.254"),
		ribIn:    map[netip.Prefix]steeringbgp.DecodedUpdate{},
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go srv.handle(conn)
		}
	}()
	return srv
}

func (s *testBGPPeerServer) port() int {
	return s.ln.Addr().(*net.TCPAddr).Port
}

func (s *testBGPPeerServer) handle(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	mType, payload, err := steeringbgp.ReadMessage(conn)
	if err != nil || mType != steeringbgp.MsgOpen {
		return
	}
	peerOpen, err := steeringbgp.DecodeOpen(payload)
	if err != nil {
		return
	}
	openFrame, err := steeringbgp.EncodeOpen(s.asn, 90, s.routerID)
	if err != nil {
		return
	}
	if _, err := conn.Write(openFrame); err != nil {
		return
	}
	mType, _, err = steeringbgp.ReadMessage(conn)
	if err != nil || mType != steeringbgp.MsgKeepalive {
		return
	}
	if _, err := conn.Write(steeringbgp.EncodeKeepalive()); err != nil {
		return
	}
	for {
		tCode, pBytes, rErr := steeringbgp.ReadMessage(conn)
		if rErr != nil {
			return
		}
		switch tCode {
		case steeringbgp.MsgKeepalive:
			_, _ = conn.Write(steeringbgp.EncodeKeepalive())
		case steeringbgp.MsgUpdate:
			upd, uErr := steeringbgp.DecodeUpdate(pBytes, peerOpen.HasFourOctetASN)
			if uErr != nil {
				continue
			}
			s.mu.Lock()
			for _, w := range upd.Withdrawn {
				delete(s.ribIn, w)
			}
			for _, a := range upd.Announced {
				s.ribIn[a] = upd
			}
			s.mu.Unlock()
		case steeringbgp.MsgNotification:
			if notif, nErr := steeringbgp.DecodeNotification(pBytes); nErr == nil {
				s.mu.Lock()
				s.notifications = append(s.notifications, notif)
				s.mu.Unlock()
			}
			return
		}
	}
}

func (s *testBGPPeerServer) prefixes() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.ribIn))
	for pfx := range s.ribIn {
		out = append(out, pfx.String())
	}
	slices.Sort(out)
	return out
}

func TestBGPSinkholePeersCRUDAutoReconcileAndWithdrawAll(t *testing.T) {
	api, token := newAuthedConsoleTestEnv(t)
	t.Cleanup(func() {
		if api.bgp != nil {
			api.bgp.Close()
		}
	})
	router := api.consoleRouter()
	loopPeer := startTestBGPPeerServer(t, 64500)

	// Seed a Dark-IP capable node and an active Dark-IP lease in default domain.
	caps, _ := json.Marshal([]string{
		protocol.DarkIPReceiptCapability,
		protocol.DarkIPL3Capability,
		protocol.DarkIPFreebindCapability,
		protocol.DarkIPCatchAllCapability,
	})
	node := store.Node{
		Base:         store.NewBase(),
		Name:         "sinkhole-node-01",
		IP:           "192.0.2.15",
		Status:       "online",
		Capabilities: datatypes.JSON(caps),
	}
	if err := api.db.Create(&node).Error; err != nil {
		t.Fatal(err)
	}

	// Create Dark-IP lease with catch_all_ports enabled, then transition it to active.
	lCode, lResp := doAuthedJSON(t, router, token, http.MethodPost, "/api/v1/steering/dark-ip/leases", map[string]any{
		"dark_ips":         []string{"192.0.2.200"},
		"target_node_id":   node.ID,
		"mode":             protocol.DarkIPModeL3Sinkhole,
		"catch_all_ports":  true,
		"catch_all_banner": "SSH-2.0-OpenSSH_9.6p1\r\n",
	})
	if lCode != http.StatusCreated {
		t.Fatalf("create dark-ip lease status = %d, resp = %v", lCode, lResp)
	}
	leaseData := lResp["data"].(map[string]any)
	leaseID := leaseData["id"].(string)
	if leaseData["catch_all_ports"] != true {
		t.Fatalf("expected catch_all_ports=true on lease response, got %+v", leaseData)
	}
	if err := api.db.Model(&store.DarkIPLease{}).Where("id = ?", leaseID).Updates(map[string]any{
		"status": "active", "node_sync_status": "synced", "device_receipt_status": "applied",
	}).Error; err != nil {
		t.Fatal(err)
	}

	// 1. POST /api/v1/steering/bgp/peers pointing at loopback BGP-4 peer.
	pCode, pResp := doAuthedJSON(t, router, token, http.MethodPost, "/api/v1/steering/bgp/peers", map[string]any{
		"name":                   "loopback-rr-01",
		"enabled":                true,
		"peer_ip":                "127.0.0.1",
		"peer_port":              loopPeer.port(),
		"peer_asn":               64500,
		"local_asn":              64501,
		"router_id":              "192.0.2.10",
		"next_hop_mode":          "node_ip",
		"hold_time_seconds":      30,
		"keepalive_seconds":      5,
		"communities":            []string{"65000:666"},
		"md5_password":           "super-secret-bgp-md5",
		"auto_announce_dark_ips": true,
	})
	if pCode != http.StatusCreated {
		t.Fatalf("POST /api/v1/steering/bgp/peers status = %d, resp = %v", pCode, pResp)
	}
	peerView := pResp["data"].(map[string]any)
	peerID := peerView["id"].(string)
	if peerView["md5_password"] != "********" || peerView["has_md5_password"] != true {
		t.Fatalf("expected redacted md5_password on BGP peer view, got %+v", peerView)
	}

	// Wait for Established + automatic announcement of 192.0.2.200/32!
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if slices.Equal(loopPeer.prefixes(), []string{"192.0.2.200/32"}) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !slices.Equal(loopPeer.prefixes(), []string{"192.0.2.200/32"}) {
		t.Fatalf("expected loopback BGP peer to receive 192.0.2.200/32, got %v", loopPeer.prefixes())
	}

	// 2. Verify BGP peer router_id (192.0.2.10) is automatically protected against Dark-IP hijack!
	protectCode, _ := doAuthedJSON(t, router, token, http.MethodPost, "/api/v1/steering/dark-ip/leases", map[string]any{
		"dark_ips":       []string{"192.0.2.10"},
		"target_node_id": node.ID,
		"mode":           protocol.DarkIPModeL3Sinkhole,
	})
	if protectCode != http.StatusConflict {
		t.Fatalf("expected 409 PROTECTED_ADDRESS when attempting to dark-claim BGP router_id, got %d", protectCode)
	}

	// 3. Verify GET /api/v1/steering/summary includes bgp telemetry.
	sCode, sResp := doAuthedJSON(t, router, token, http.MethodGet, "/api/v1/steering/summary", nil)
	if sCode != http.StatusOK {
		t.Fatalf("steering summary status = %d", sCode)
	}
	bgpSum := sResp["data"].(map[string]any)["bgp"].(map[string]any)
	if int(bgpSum["established_peers"].(float64)) != 1 || int(bgpSum["announced_prefixes"].(float64)) != 1 {
		t.Fatalf("unexpected bgp summary: %+v", bgpSum)
	}

	// 4. POST /api/v1/steering/bgp/peers/:id/withdraw-all immediately withdraws 192.0.2.200/32.
	wCode, wResp := doAuthedJSON(t, router, token, http.MethodPost, "/api/v1/steering/bgp/peers/"+peerID+"/withdraw-all", map[string]any{
		"reason": "emergency drill",
	})
	if wCode != http.StatusOK || int(wResp["data"].(map[string]any)["withdrawn_count"].(float64)) != 1 {
		t.Fatalf("withdraw-all status=%d resp=%v", wCode, wResp)
	}
	for time.Now().Before(time.Now().Add(2 * time.Second)) {
		if len(loopPeer.prefixes()) == 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if len(loopPeer.prefixes()) != 0 {
		t.Fatalf("expected 0 prefixes after withdraw-all, got %v", loopPeer.prefixes())
	}

	// 5. POST /api/v1/steering/bgp/peers/:id/resync re-announces active 192.0.2.200/32!
	rCode, rResp := doAuthedJSON(t, router, token, http.MethodPost, "/api/v1/steering/bgp/peers/"+peerID+"/resync", nil)
	if rCode != http.StatusOK || int(rResp["data"].(map[string]any)["announced"].(float64)) != 1 {
		t.Fatalf("resync status=%d resp=%v", rCode, rResp)
	}
	for time.Now().Before(time.Now().Add(2 * time.Second)) {
		if slices.Equal(loopPeer.prefixes(), []string{"192.0.2.200/32"}) {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	// 6. Conflict yield on the Dark-IP lease must automatically withdraw 192.0.2.200/32 from BGP!
	api.agents.handleDarkIPConflictYield(node.ID, leaseID, "192.0.2.200", "ARP conflict detected")
	for time.Now().Before(time.Now().Add(2 * time.Second)) {
		if len(loopPeer.prefixes()) == 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if len(loopPeer.prefixes()) != 0 {
		t.Fatalf("expected conflict_yielded to auto-withdraw BGP /32 route, got %v", loopPeer.prefixes())
	}

	// 7. Optimistic concurrency check on PUT + clean DELETE.
	badPut, _ := doAuthedJSON(t, router, token, http.MethodPut, "/api/v1/steering/bgp/peers/"+peerID, map[string]any{
		"name":     "stale-update",
		"revision": 99,
	})
	if badPut != http.StatusConflict {
		t.Fatalf("expected 409 REVISION_CONFLICT on stale BGP peer update, got %d", badPut)
	}
	delCode, _ := doAuthedJSON(t, router, token, http.MethodDelete, "/api/v1/steering/bgp/peers/"+peerID+"?revision=1", nil)
	if delCode != http.StatusOK {
		t.Fatalf("DELETE BGP peer status = %d", delCode)
	}
}
