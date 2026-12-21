package httpapi

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/honeynet/honeynet/internal/agent/client"
	agentconfig "github.com/honeynet/honeynet/internal/agent/config"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/gorm"
)

// TestAgentSteeringFullStackRoundTrip exercises a live mTLS Agent (internal/agent/client +
// internal/agent/pots + internal/agent/darkip) against the real Server HTTP/WSS control plane:
//  1. --domain (network_domain_hint) auto-binding on /agent/v1/register + interfaces/transport_mode reporting.
//  2. Wire-only PotTarget.Config["traction"] sync -> live HTTP honeypot HMAC v1 verification,
//     X-Honeynet-Traction-Sig scrubbing, real attacker IP attribution, waf_traction provenance,
//     and anti-loop TractionLease HitCount increment.
//  3. cmd.darkip.apply -> live Agent darkip.Manager -> operation: "darkip" receipt +
//     heartbeat "darkip_revision" drift resync.
func TestAgentSteeringFullStackRoundTrip(t *testing.T) {
	env := newSteeringTestEnv(t)

	agentSrv := httptest.NewUnstartedServer(env.agent)
	agentSrv.TLS = env.authority.ServerTLSConfig()
	agentSrv.StartTLS()
	t.Cleanup(agentSrv.Close)

	env.api.cfg.PublicURL = agentSrv.URL
	env.api.cfg.AgentPublicURL = agentSrv.URL
	env.api.agents.SetUpdateTrust(env.api.updateSigner.PublicKey(), env.api.updateSigner.KeyID())

	// 1. Create a custom DMZ network domain.
	var dmz networkDomainView
	env.doJSON("admin", http.MethodPost, "/api/v1/network-domains", map[string]any{
		"slug":            "dmz-edge",
		"name":            "DMZ 边缘接入域",
		"kind":            "dmz",
		"cidrs":           []string{"198.51.100.0/24"},
		"protected_addrs": []string{"198.51.100.1"},
	}, http.StatusCreated, &dmz)

	// 2. Create a Node WITHOUT primary_domain_id so --domain (network_domain_hint) binds it on enrollment.
	var enrolled struct {
		Node              store.Node `json:"node"`
		RegistrationToken string     `json:"registration_token"`
		CASHA256          string     `json:"ca_sha256"`
	}
	env.doJSON("operator", http.MethodPost, "/api/v1/nodes", map[string]any{
		"name": "live-mtls-steering-node",
	}, http.StatusCreated, &enrolled)
	nodeID := enrolled.Node.ID

	// 3. Start a real internal/agent/client over TLS 1.3 + mTLS WebSocket.
	agentDir := t.TempDir()
	caPath := filepath.Join(agentDir, "server-ca.pem")
	if err := os.WriteFile(caPath, env.authority.CACertificatePEM(), 0600); err != nil {
		t.Fatal(err)
	}
	agentCfg := &agentconfig.Config{
		ServerURL:         agentSrv.URL,
		AgentURL:          agentSrv.URL,
		NodeID:            nodeID,
		RegistrationToken: enrolled.RegistrationToken,
		CAFingerprint:     enrolled.CASHA256,
		CACertPath:        caPath,
		NetworkDomainHint: "dmz-edge",
		StateDir:          agentDir,
		ConfigPath:        filepath.Join(agentDir, "agent.json"),
		TemplateRoot:      agentDir,
		DisableSelfUpdate: true,
	}
	if err := agentCfg.Normalize(); err != nil {
		t.Fatal(err)
	}

	liveAgent, err := client.New(agentCfg, "0.29.0-roundtrip")
	if err != nil {
		t.Fatal(err)
	}
	runCtx, stopAgent := context.WithCancel(t.Context())
	agentDone := make(chan error, 1)
	go func() { agentDone <- liveAgent.Run(runCtx) }()
	t.Cleanup(func() {
		stopAgent()
		select {
		case runErr := <-agentDone:
			if runErr != nil {
				t.Errorf("live agent exited with error: %v", runErr)
			}
		case <-time.After(5 * time.Second):
			t.Error("live agent did not shut down within 5s")
		}
	})

	awaitNode := func(desc string, pred func(nodeView) bool) nodeView {
		t.Helper()
		var last nodeView
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(25 * time.Millisecond) {
			var detail struct {
				Node nodeView `json:"node"`
			}
			env.doJSON("admin", http.MethodGet, "/api/v1/nodes/"+nodeID, nil, http.StatusOK, &detail)
			last = detail.Node
			if pred(last) {
				return last
			}
		}
		t.Fatalf("timed out waiting for %s; last node state: status=%s domain=%s transport=%s potRev=%d/%d darkRev=%d/%d (%s) ifaces=%d",
			desc, last.Status, last.PrimaryDomainID, last.TransportMode,
			last.PotAppliedRevision, last.PotRevision,
			last.DarkIPAppliedRevision, last.DarkIPRevision, last.DarkIPSyncStatus,
			len(last.ParsedInterfaces))
		return last
	}

	// Verify enrollment bound primary_domain_id="dmz-edge" and WSS reported interfaces, transport_mode, and initial darkip revision 1!
	onlineNode := awaitNode("online node bound to dmz-edge with interfaces and darkip rev 1", func(n nodeView) bool {
		return n.Status == "online" &&
			n.PrimaryDomainID == dmz.ID &&
			n.TransportMode == protocol.TransportDirect &&
			len(n.ParsedInterfaces) > 0 &&
			n.PotAppliedRevision == 1 &&
			n.DarkIPAppliedRevision == 1 &&
			n.DarkIPSyncStatus == "synced"
	})
	if _, ok := nodeSupportsCapability(onlineNode.Node, protocol.DarkIPReceiptCapability); !ok {
		t.Fatalf("live agent did not report %s capability: %s", protocol.DarkIPReceiptCapability, string(onlineNode.Capabilities))
	}

	// 4. Deploy a live HTTP honeypot on 127.0.0.1:<freePort>.
	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	potPort := probeLn.Addr().(*net.TCPAddr).Port
	_ = probeLn.Close()

	var pot store.PotInstance
	env.doJSON("operator", http.MethodPost, "/api/v1/pots", map[string]any{
		"node_id":        nodeID,
		"service_code":   "http",
		"name":           "dmz-traction-http",
		"port":           potPort,
		"config":         map[string]any{"bind": "127.0.0.1"},
		"desired_status": "running",
	}, http.StatusCreated, &pot)

	awaitNode("HTTP pot running at revision 2", func(n nodeView) bool {
		return n.PotAppliedRevision >= 2 && n.PotSyncStatus == "synced"
	})

	// 5. Create enabled WAF TractionConnector targeting this pot + active lease + internal_detection policy.
	var createdConn map[string]any
	env.doJSON("admin", http.MethodPost, "/api/v1/steering/traction/connectors", map[string]any{
		"name":                "openresty-dmz",
		"network_domain_id":   dmz.ID,
		"kind":                "openresty",
		"sync_mode":           "pull",
		"enabled":             true,
		"trusted_proxy_cidrs": []string{"127.0.0.1/32"},
		"require_signature":   true,
		"target_pot_id":       pot.ID,
		"target_upstream":     fmt.Sprintf("127.0.0.1:%d", potPort),
	}, http.StatusCreated, &createdConn)
	connID := createdConn["id"].(string)
	agentHMACSecret := createdConn["agent_hmac_secret"].(string)

	// Wait for wire-only traction config sync (pot_revision 3) to reach live HTTP pot.
	awaitNode("wire-only traction config synced at revision 3", func(n nodeView) bool {
		return n.PotAppliedRevision >= 3 && n.PotSyncStatus == "synced"
	})

	// Ensure GET /api/v1/pots/:id never persists or reveals wire-only traction secret.
	potRec := env.doJSON("admin", http.MethodGet, "/api/v1/pots/"+pot.ID, nil, http.StatusOK, nil)
	if strings.Contains(potRec.Body.String(), agentHMACSecret) || strings.Contains(potRec.Body.String(), `"traction"`) {
		t.Fatalf("wire-only traction config leaked in GET /pots/:id: %s", potRec.Body.String())
	}

	var activeLease tractionLeaseView
	env.doJSON("operator", http.MethodPost, "/api/v1/steering/traction/leases", map[string]any{
		"network_domain_id": dmz.ID,
		"attacker_ip":       "203.0.113.42",
		"connector_id":      connID,
		"target_pot_id":     pot.ID,
		"target_upstream":   fmt.Sprintf("127.0.0.1:%d", potPort),
		"ttl_seconds":       600,
		"reason":            "live roundtrip divert",
	}, http.StatusCreated, &activeLease)

	// Wildcard internal_detection policy in the same domain proves anti-loop won't create duplicate leases.
	env.doJSON("admin", http.MethodPost, "/api/v1/steering/traction/policies", map[string]any{
		"name":              "wildcard-anti-loop-check",
		"network_domain_id": dmz.ID,
		"enabled":           true,
		"trigger_source":    "internal_detection",
		"target_upstream":   fmt.Sprintf("127.0.0.1:%d", potPort),
		"ttl_seconds":       600,
		"match_conditions": map[string]any{
			"min_severity":   "info",
			"event_types":    []string{"*"},
			"threshold":      1,
			"window_seconds": 60,
		},
	}, http.StatusCreated, nil)

	// 6. Send a real signed HTTP request from trusted proxy 127.0.0.1 to the live HTTP honeypot!
	potURL := fmt.Sprintf("http://127.0.0.1:%d/portal/login?user=admin", potPort)
	req, err := http.NewRequest(http.MethodGet, potURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "portal.example.invalid"
	signedHeaders := protocol.SignTractionHeaders(
		agentHMACSecret,
		"203.0.113.42",
		"waf-sqli-900",
		activeLease.ID,
		"openresty-dmz",
		"portal.example.invalid",
		"/portal/login?user=admin",
		time.Now().UTC(),
	)
	for k, v := range signedHeaders {
		req.Header.Set(k, v)
	}
	httpClient := &http.Client{Timeout: 5 * time.Second}
	resp, err := httpClient.Do(req)
	if err != nil {
		t.Fatalf("request to live HTTP honeypot failed: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()

	// Wait for the Agent uploader to deliver the gzipped batch and Server to process provenance + HitCount!
	var capturedEvent *attackEventView
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(40 * time.Millisecond) {
		var evPage struct {
			Items []attackEventView `json:"items"`
		}
		env.doJSON("admin", http.MethodGet, "/api/v1/events?ingress_mode=waf_traction&network_domain_id="+dmz.ID+"&include_sensitive=1", nil, http.StatusOK, &evPage)
		if len(evPage.Items) > 0 {
			capturedEvent = &evPage.Items[0]
			break
		}
	}
	if capturedEvent == nil {
		t.Fatal("timed out waiting for waf_traction event from live HTTP honeypot")
	}
	if capturedEvent.SrcIP != "203.0.113.42" {
		t.Fatalf("expected attributed attacker SrcIP 203.0.113.42, got %q", capturedEvent.SrcIP)
	}
	if capturedEvent.IngressMode != protocol.IngressWAFTraction || capturedEvent.NetworkDomainID != dmz.ID || capturedEvent.Provenance == nil {
		t.Fatalf("unexpected event provenance metadata: %+v", capturedEvent)
	}
	if capturedEvent.Provenance.VerifiedBy != "hmac" || capturedEvent.Provenance.LeaseID != activeLease.ID || capturedEvent.Provenance.WAFID != "openresty-dmz" {
		t.Fatalf("unexpected provenance detail: %+v", capturedEvent.Provenance)
	}
	// Signature header MUST be scrubbed before forensic persistence!
	if strings.Contains(capturedEvent.RawPacket, signedHeaders[protocol.TractionHeaderSig]) ||
		strings.Contains(string(capturedEvent.Payload), signedHeaders[protocol.TractionHeaderSig]) {
		t.Fatal("X-Honeynet-Traction-Sig HMAC signature leaked into persisted forensic event")
	}

	var leasePage struct {
		Items []tractionLeaseView `json:"items"`
		Total int64               `json:"total"`
	}
	env.doJSON("viewer", http.MethodGet, "/api/v1/steering/traction/leases?network_domain_id="+dmz.ID+"&status=active", nil, http.StatusOK, &leasePage)
	if leasePage.Total != 1 || leasePage.Items[0].ID != activeLease.ID || leasePage.Items[0].HitCount < 1 || leasePage.Items[0].LastHitAt == nil {
		t.Fatalf("expected anti-loop HitCount>=1 on single active lease, got %+v", leasePage)
	}

	// 7. Exercise cmd.darkip.apply -> live Agent darkip.Manager -> operation: "darkip" receipt (rev 2)
	// AND verify heartbeat "darkip_revision" drift detection triggers automatic resync (rev 3)!
	if err := env.db.Transaction(func(tx *gorm.DB) error {
		return store.AdvanceDarkIPRevision(tx, nodeID)
	}); err != nil {
		t.Fatal(err)
	}
	if err := env.api.agents.SendDarkIPApply(nodeID); err != nil {
		t.Fatal(err)
	}
	awaitNode("darkip snapshot revision 2 synced", func(n nodeView) bool {
		return n.DarkIPAppliedRevision == 2 && n.DarkIPSyncStatus == "synced"
	})

	// Now advance dark_ip_revision in DB to 3 WITHOUT calling SendDarkIPApply,
	// and trigger a fresh Agent heartbeat so handleHeartbeat reads "darkip_revision"
	// and resyncs automatically!
	if err := env.db.Transaction(func(tx *gorm.DB) error {
		return store.AdvanceDarkIPRevision(tx, nodeID)
	}); err != nil {
		t.Fatal(err)
	}
	env.doJSON("operator", http.MethodPost, "/api/v1/pots/"+pot.ID+"/stop", nil, http.StatusOK, nil)
	awaitNode("heartbeat darkip_revision drift resynced to revision 3", func(n nodeView) bool {
		return n.DarkIPAppliedRevision == 3 && n.DarkIPSyncStatus == "synced"
	})
}
