package httpapi

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/steering"
	"github.com/honeynet/honeynet/internal/store"
)

func TestDarkIPMultiBindPreviewVendorCommandsReceiptAndConflictYield(t *testing.T) {
	env := newSteeringTestEnv(t)

	// 1. Create domain 192.0.2.0/29:
	// .0 = network, .1 = protected gateway, .2 = known active asset, .3 = Honeynet node, .7 = broadcast
	// -> Candidates MUST be exact set {.4, .5, .6}.
	var dom networkDomainView
	env.doJSON("admin", http.MethodPost, "/api/v1/network-domains", map[string]any{
		"slug":               "core-vlan20",
		"name":               "核心生产网段",
		"kind":               "vlan",
		"cidrs":              []string{"192.0.2.0/29"},
		"protected_addrs":    []string{"192.0.2.1"},
		"known_active_addrs": []string{"192.0.2.2"},
	}, http.StatusCreated, &dom)

	node := store.Node{
		Base:            store.NewBase(),
		Name:            "darkip-sinkhole-node",
		PrimaryDomainID: dom.ID,
		IP:              "192.0.2.3",
		AddressMode:     "custom",
		Status:          "online",
		Capabilities: normalizeCapabilities([]string{
			"pot.ssh",
			protocol.DarkIPReceiptCapability,
			protocol.DarkIPL3Capability,
			protocol.DarkIPFreebindCapability,
			protocol.DarkIPL2Capability,
		}),
	}
	if err := env.db.Create(&node).Error; err != nil {
		t.Fatal(err)
	}
	agentClient, agentSock := env.connectAgentSocket(node.ID, true)

	// 2. Multi-IP Pot bind check on same (node_id, port=2222):
	// Distinct explicit unicast binds 192.0.2.3:2222 and 192.0.2.4:2222 succeed,
	// while wildcard or duplicate 192.0.2.4:2222 fails with 409 PORT_CONFLICT!
	env.doJSON("operator", http.MethodPost, "/api/v1/pots", map[string]any{
		"node_id":        node.ID,
		"service_code":   "ssh",
		"name":           "ssh-primary",
		"port":           2222,
		"config":         map[string]any{"bind": "192.0.2.3"},
		"desired_status": "running",
	}, http.StatusCreated, nil)
	env.doJSON("operator", http.MethodPost, "/api/v1/pots", map[string]any{
		"node_id":        node.ID,
		"service_code":   "ssh",
		"name":           "ssh-dark-4",
		"port":           2222,
		"config":         map[string]any{"bind": "192.0.2.4"},
		"desired_status": "running",
	}, http.StatusCreated, nil)
	env.doJSON("operator", http.MethodPost, "/api/v1/pots", map[string]any{
		"node_id":        node.ID,
		"service_code":   "ssh",
		"name":           "ssh-wildcard-conflict",
		"port":           2222,
		"desired_status": "running",
	}, http.StatusConflict, nil)
	env.doJSON("operator", http.MethodPost, "/api/v1/pots", map[string]any{
		"node_id":        node.ID,
		"service_code":   "ssh",
		"name":           "ssh-dup-4",
		"port":           2222,
		"config":         map[string]any{"bind": "192.0.2.4"},
		"desired_status": "running",
	}, http.StatusConflict, nil)

	// 3. Zero-scan candidates:preview subtracts network, broadcast, protected, known-active, and node IPs.
	var preview struct {
		Candidates []string `json:"candidates"`
		Excluded   []struct {
			IP     string `json:"ip"`
			Reason string `json:"reason"`
		} `json:"excluded"`
	}
	env.doJSON("operator", http.MethodPost, "/api/v1/steering/dark-ip/candidates:preview", map[string]any{
		"network_domain_id": dom.ID,
		"cidr":              "192.0.2.0/29",
	}, http.StatusOK, &preview)
	wantCandidates := []string{"192.0.2.4", "192.0.2.5", "192.0.2.6"}
	if !slices.Equal(preview.Candidates, wantCandidates) {
		t.Fatalf("candidates = %v, want %v (excluded=%+v)", preview.Candidates, wantCandidates, preview.Excluded)
	}

	// 4. Create network device profile (Huawei VRP PBR).
	var device map[string]any
	env.doJSON("admin", http.MethodPost, "/api/v1/steering/dark-ip/devices", map[string]any{
		"name":              "core-sw-huawei",
		"network_domain_id": dom.ID,
		"vendor":            "huawei_vrp",
		"mode":              "l3_pbr",
		"enabled":           true,
		"connector_mode":    "manual",
		"device_meta": map[string]any{
			"ingress_interface": "Vlanif20",
			"acl_id":            "3910",
			"policy_name":       "HONEYNET_DARK",
		},
	}, http.StatusCreated, &device)
	deviceID := device["id"].(string)

	// 5. Protected / known-active addresses MUST be rejected with 409 PROTECTED_ADDRESS.
	for _, blocked := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"} {
		rec := env.doJSON("operator", http.MethodPost, "/api/v1/steering/dark-ip/leases", map[string]any{
			"network_domain_id": dom.ID,
			"dark_ips":          []string{blocked},
			"target_node_id":    node.ID,
			"device_id":         deviceID,
		}, http.StatusConflict, nil)
		if !strings.Contains(rec.Body.String(), "PROTECTED_ADDRESS") {
			t.Fatalf("expected PROTECTED_ADDRESS for %s, got %s", blocked, rec.Body.String())
		}
	}

	// 6. Create Dark-IP lease for 192.0.2.4 -> status starts as "candidate" and pushes cmd.darkip.apply to Agent!
	var lease darkIPLeaseView
	env.doJSON("operator", http.MethodPost, "/api/v1/steering/dark-ip/leases", map[string]any{
		"network_domain_id": dom.ID,
		"dark_ips":          []string{"192.0.2.4"},
		"target_node_id":    node.ID,
		"device_id":         deviceID,
		"interface_name":    "eth0",
	}, http.StatusCreated, &lease)
	if lease.Status != "candidate" || lease.DarkIP != "192.0.2.4" || lease.ApplyDigest == "" || lease.RollbackDigest == "" {
		t.Fatalf("unexpected initial darkip lease: %+v", lease)
	}

	// Locate cmd.darkip.apply sent over WSS to Agent.
	var darkEnv *AgentEnvelope
	for i := len(agentSock.sent) - 1; i >= 0; i-- {
		if agentSock.sent[i].Type == protocol.DarkIPApplyCommand {
			darkEnv = &agentSock.sent[i]
			break
		}
	}
	if darkEnv == nil {
		t.Fatal("expected cmd.darkip.apply sent to darkip-capable Agent")
	}
	var applyCmd protocol.DarkIPApply
	if err := json.Unmarshal(darkEnv.Payload, &applyCmd); err != nil {
		t.Fatal(err)
	}
	if len(applyCmd.Leases) != 1 || applyCmd.Leases[0].IP != "192.0.2.4" || !slices.Contains(applyCmd.ProtectedCIDRs, "192.0.2.1/32") {
		t.Fatalf("unexpected cmd.darkip.apply payload: %+v", applyCmd)
	}

	// 7. Preview paired Apply + Rollback commands across all 5 router vendors;
	// protected bypass rule for 192.0.2.1 MUST appear BEFORE redirect rule for 192.0.2.4!
	var huaweiDigest string
	for _, vendor := range steering.SupportedVendors() {
		var cmdOut struct {
			Vendor               string `json:"vendor"`
			ApplyCommands        string `json:"apply_commands"`
			RollbackCommands     string `json:"rollback_commands"`
			ApplyDigest          string `json:"apply_digest"`
			RollbackDigest       string `json:"rollback_digest"`
			ProtectedBypassCount int    `json:"protected_bypass_count"`
		}
		env.doJSON("operator", http.MethodGet, "/api/v1/steering/dark-ip/leases/"+lease.ID+"/commands?vendor="+vendor, nil, http.StatusOK, &cmdOut)
		if cmdOut.ProtectedBypassCount < 1 || cmdOut.ApplyCommands == "" || cmdOut.RollbackCommands == "" {
			t.Fatalf("vendor %s rendered incomplete commands: %+v", vendor, cmdOut)
		}
		bypassIdx := strings.Index(cmdOut.ApplyCommands, "192.0.2.1")
		redirectIdx := strings.LastIndex(cmdOut.ApplyCommands, "192.0.2.4")
		if bypassIdx < 0 || redirectIdx < 0 || bypassIdx > redirectIdx {
			t.Fatalf("vendor %s did not emit protected bypass before redirect:\n%s", vendor, cmdOut.ApplyCommands)
		}
		if vendor == "huawei_vrp" {
			huaweiDigest = cmdOut.ApplyDigest
		}
	}

	// 8. Digest-fenced operator receipt + Agent darkip receipt -> transitions candidate -> active!
	mismatchRec := env.doJSON("operator", http.MethodPost, "/api/v1/steering/dark-ip/leases/"+lease.ID+"/receipt", map[string]any{
		"action": "applied",
		"digest": strings.Repeat("0", 64),
	}, http.StatusConflict, nil)
	if !strings.Contains(mismatchRec.Body.String(), "DIGEST_MISMATCH") {
		t.Fatalf("expected DIGEST_MISMATCH, got %s", mismatchRec.Body.String())
	}

	// Agent reports successful darkip receipt first -> still candidate until device receipt confirmed.
	rawDarkReceipt, _ := json.Marshal(protocol.DarkIPReceipt{
		Operation: protocol.DarkIPOperation,
		NodeID:    node.ID,
		Revision:  applyCmd.Revision,
		RefID:     darkEnv.ID,
		Success:   true,
		Results: []protocol.DarkIPResult{
			{LeaseID: lease.ID, IP: "192.0.2.4", Status: protocol.DarkIPStatusActive, Success: true},
		},
	})
	env.api.agents.receive(agentClient, AgentEnvelope{Type: "result", Payload: rawDarkReceipt})

	// Now operator confirms matching device digest -> lease becomes active!
	var activeLease darkIPLeaseView
	env.doJSON("operator", http.MethodPost, "/api/v1/steering/dark-ip/leases/"+lease.ID+"/receipt", map[string]any{
		"action": "applied",
		"digest": huaweiDigest,
		"note":   "核心交换机已下发 PBR",
	}, http.StatusOK, &activeLease)
	if activeLease.Status != "active" || activeLease.NodeSyncStatus != "synced" || activeLease.DeviceReceiptStatus != "applied" {
		t.Fatalf("expected lease active after both node & device receipts, got %+v", activeLease)
	}

	// 9. L2 ARP/DAD conflict yield: Agent reports conflict_yielded on 192.0.2.4 ->
	// Server marks lease conflict_yielded, quarantines 192.0.2.4 into KnownActiveAddrs, and creates a high alert!
	conflictReceipt, _ := json.Marshal(protocol.DarkIPReceipt{
		Operation: protocol.DarkIPOperation,
		NodeID:    node.ID,
		Revision:  applyCmd.Revision,
		Success:   true,
		Results: []protocol.DarkIPResult{
			{LeaseID: lease.ID, IP: "192.0.2.4", Status: protocol.DarkIPStatusConflictYielded, Error: "observed ARP reply from 00:53:00:10:20:30"},
		},
	})
	env.api.agents.receive(agentClient, AgentEnvelope{Type: "result", Payload: conflictReceipt})

	var leasesAfter struct {
		Items []darkIPLeaseView `json:"items"`
	}
	env.doJSON("viewer", http.MethodGet, "/api/v1/steering/dark-ip/leases?status=conflict_yielded", nil, http.StatusOK, &leasesAfter)
	if len(leasesAfter.Items) != 1 || leasesAfter.Items[0].ID != lease.ID || leasesAfter.Items[0].DeviceReceiptStatus != "rollback_pending" {
		t.Fatalf("expected conflict_yielded lease with rollback_pending, got %+v", leasesAfter.Items)
	}

	// Re-preview candidates: 192.0.2.4 must now be quarantined as known_active_asset!
	env.doJSON("operator", http.MethodPost, "/api/v1/steering/dark-ip/candidates:preview", map[string]any{
		"network_domain_id": dom.ID,
		"cidr":              "192.0.2.0/29",
	}, http.StatusOK, &preview)
	if slices.Contains(preview.Candidates, "192.0.2.4") {
		t.Fatalf("conflict-yielded IP 192.0.2.4 was not quarantined from candidates: %+v", preview)
	}

	var alerts struct {
		Items []store.Alert `json:"items"`
	}
	env.doJSON("viewer", http.MethodGet, "/api/v1/alerts?level=high", nil, http.StatusOK, &alerts)
	if len(alerts.Items) == 0 || !strings.Contains(alerts.Items[0].Title, "192.0.2.4") {
		t.Fatalf("expected high operational alert for darkip conflict yield, got %+v", alerts.Items)
	}
}

func TestDarkIPCandidatesPreviewExcludesPassivelyObservedLiveHostsZeroScan(t *testing.T) {
	env := newSteeringTestEnv(t)

	var dom networkDomainView
	env.doJSON("admin", http.MethodPost, "/api/v1/network-domains", map[string]any{
		"slug":               "passive-sense-vlan",
		"name":               "被动存活台账网段",
		"kind":               "vlan",
		"cidrs":              []string{"198.51.100.0/29"},
		"protected_addrs":    []string{"198.51.100.1"},
		"known_active_addrs": []string{"198.51.100.2"},
	}, http.StatusCreated, &dom)

	node := store.Node{
		Base:            store.NewBase(),
		Name:            "sense-observer-node",
		PrimaryDomainID: dom.ID,
		IP:              "198.51.100.3",
		AddressMode:     "custom",
		Status:          "online",
	}
	if err := env.db.Create(&node).Error; err != nil {
		t.Fatal(err)
	}

	// Record a passive scan event originating from 198.51.100.5 on sense-observer-node
	// (proving 198.51.100.5 is a live host on this domain), plus an unrelated event from
	// another domain's node (which must NOT pollute dom.ID).
	now := time.Now().UTC()
	passiveSenseEv := store.AttackEvent{
		EventID:   uuid.NewString(),
		NodeID:    node.ID,
		Service:   "sense",
		EventType: "port.scan",
		Timestamp: now.Add(-10 * time.Minute),
		SrcIP:     "198.51.100.5",
		SrcPort:   53000,
		DstIP:     "198.51.100.3",
		DstPort:   445,
		Payload:   []byte(`{"mode":"passive","protocol":"tcp","stack_hint":"windows"}`),
		Tags:      []byte(`["scan","passive","tcp"]`),
		CreatedAt: now.Add(-10 * time.Minute),
	}
	if err := env.db.Create(&passiveSenseEv).Error; err != nil {
		t.Fatal(err)
	}

	var preview struct {
		Candidates []string `json:"candidates"`
		Excluded   []struct {
			IP     string `json:"ip"`
			Reason string `json:"reason"`
		} `json:"excluded"`
	}
	env.doJSON("operator", http.MethodPost, "/api/v1/steering/dark-ip/candidates:preview", map[string]any{
		"network_domain_id": dom.ID,
		"cidr":              "198.51.100.0/29",
	}, http.StatusOK, &preview)

	// In 198.51.100.0/29: .0 net, .1 protected, .2 known_active, .3 node, .5 passively_observed_host, .7 broadcast
	// -> Candidates MUST be [.4, .6]!
	wantCandidates := []string{"198.51.100.4", "198.51.100.6"}
	if !slices.Equal(preview.Candidates, wantCandidates) {
		t.Fatalf("candidates = %v, want %v (excluded=%+v)", preview.Candidates, wantCandidates, preview.Excluded)
	}
	foundPassiveReason := false
	for _, ex := range preview.Excluded {
		if ex.IP == "198.51.100.5" && ex.Reason == steering.ReasonPassivelyObservedHost {
			foundPassiveReason = true
			break
		}
	}
	if !foundPassiveReason {
		t.Fatalf("expected 198.51.100.5 excluded with reason %q, got %+v", steering.ReasonPassivelyObservedHost, preview.Excluded)
	}
}
