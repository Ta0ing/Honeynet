package httpapi

import (
	"encoding/json"
	"net/netip"
	"slices"
	"testing"

	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/store"
)

func TestWave12DarkIPCatchAllExcludedPorts(t *testing.T) {
	env := newSteeringTestEnv(t)

	// Pick a non-loopback node IP that is not assigned to this host to verify remote non-colocation.
	remoteIP := "198.51.100.77"
	if _, isLocal := serverLocalIPSet()[netip.MustParseAddr(remoteIP)]; isLocal {
		remoteIP = "203.0.113.77"
	}

	remoteNode := store.Node{
		Base:   store.NewBase(),
		Name:   "wave12-remote-darkip",
		IP:     remoteIP,
		Status: "online",
		Capabilities: normalizeCapabilities([]string{
			protocol.DarkIPReceiptCapability,
			protocol.DarkIPL3Capability,
			protocol.DarkIPCatchAllCapability,
		}),
	}
	otherNode := store.Node{
		Base:   store.NewBase(),
		Name:   "wave12-other-node",
		IP:     "198.51.100.88",
		Status: "online",
	}
	localNode := store.Node{
		Base:   store.NewBase(),
		Name:   "wave12-local-darkip",
		IP:     "127.0.0.1",
		Status: "online",
		Capabilities: normalizeCapabilities([]string{
			protocol.DarkIPReceiptCapability,
			protocol.DarkIPL3Capability,
			protocol.DarkIPCatchAllCapability,
		}),
	}
	for _, n := range []*store.Node{&remoteNode, &otherNode, &localNode} {
		if err := env.db.Create(n).Error; err != nil {
			t.Fatal(err)
		}
	}

	// Running + pending pots on remoteNode must be excluded; stopped pot and otherNode's pot must not.
	pots := []store.PotInstance{
		{Base: store.NewBase(), NodeID: remoteNode.ID, ServiceCode: "ssh", Name: "ssh-2222", Port: 2222, DesiredStatus: "running"},
		{Base: store.NewBase(), NodeID: remoteNode.ID, ServiceCode: "http", Name: "http-8080", Port: 8080, DesiredStatus: "running"},
		{Base: store.NewBase(), NodeID: remoteNode.ID, ServiceCode: "http", Name: "http-8080-dup", Port: 8080, DesiredStatus: "pending"},
		{Base: store.NewBase(), NodeID: remoteNode.ID, ServiceCode: "mysql", Name: "mysql-stopped", Port: 3306, DesiredStatus: "stopped"},
		{Base: store.NewBase(), NodeID: remoteNode.ID, ServiceCode: "bad", Name: "bad-port-zero", Port: 0, DesiredStatus: "running"},
		{Base: store.NewBase(), NodeID: remoteNode.ID, ServiceCode: "bad", Name: "bad-port-high", Port: 70000, DesiredStatus: "running"},
		{Base: store.NewBase(), NodeID: otherNode.ID, ServiceCode: "redis", Name: "other-redis", Port: 6379, DesiredStatus: "running"},
		{Base: store.NewBase(), NodeID: localNode.ID, ServiceCode: "ssh", Name: "local-ssh", Port: 2200, DesiredStatus: "running"},
	}
	for _, p := range pots {
		if err := env.db.Create(&p).Error; err != nil {
			t.Fatal(err)
		}
	}

	// ServerInstance rows: wildcard console addr :8099 (excluded only when co-located)
	// plus an explicit remoteIP:18443 management addr (excluded on remoteNode).
	env.api.agents.ha = NewHACoordinator(env.db, "srv-w12", ":8099", env.api.hub, env.api.agents)
	if err := env.db.Create(&store.ServerInstance{
		ID:   "srv-explicit",
		Addr: remoteIP + ":18443",
	}).Error; err != nil {
		t.Fatal(err)
	}

	for _, lease := range []store.DarkIPLease{
		{
			Base:           store.NewBase(),
			DomainID:       store.DefaultNetworkDomainID,
			DarkIP:         "192.0.2.210",
			TargetNodeID:   remoteNode.ID,
			Mode:           protocol.DarkIPModeL3Sinkhole,
			Status:         "candidate",
			ActiveSlot:     new(true),
			CatchAllPorts:  true,
			CatchAllBanner: "220 ready",
		},
		{
			Base:          store.NewBase(),
			DomainID:      store.DefaultNetworkDomainID,
			DarkIP:        "192.0.2.211",
			TargetNodeID:  localNode.ID,
			Mode:          protocol.DarkIPModeL3Sinkhole,
			Status:        "candidate",
			ActiveSlot:    new(true),
			CatchAllPorts: true,
		},
	} {
		if err := env.db.Create(&lease).Error; err != nil {
			t.Fatal(err)
		}
	}

	_, remoteSock := env.connectAgentSocket(remoteNode.ID, true)
	_, localSock := env.connectAgentSocket(localNode.ID, true)
	if err := env.api.agents.SendDarkIPApply(remoteNode.ID); err != nil {
		t.Fatal(err)
	}
	if err := env.api.agents.SendDarkIPApply(localNode.ID); err != nil {
		t.Fatal(err)
	}

	findDarkIPPayload := func(sock *potTestSocket) json.RawMessage {
		for i := len(sock.sent) - 1; i >= 0; i-- {
			if sock.sent[i].Type == protocol.DarkIPApplyCommand {
				return sock.sent[i].Payload
			}
		}
		t.Fatal("missing cmd.darkip.apply payload")
		return nil
	}

	var remoteWire struct {
		protocol.DarkIPApply
		CatchAllExcludedPorts []int `json:"catch_all_excluded_ports"`
	}
	if err := json.Unmarshal(findDarkIPPayload(remoteSock), &remoteWire); err != nil {
		t.Fatal(err)
	}
	wantRemote := []int{2222, 8080, 18443}
	if !slices.Equal(remoteWire.CatchAllExcludedPorts, wantRemote) {
		t.Fatalf("remote CatchAllExcludedPorts = %v, want %v", remoteWire.CatchAllExcludedPorts, wantRemote)
	}
	if !remoteWire.CatchAllPorts || len(remoteWire.Leases) != 1 || remoteWire.Leases[0].IP != "192.0.2.210" {
		t.Fatalf("unexpected DarkIPApply embedded fields: %+v", remoteWire.DarkIPApply)
	}

	var localWire struct {
		protocol.DarkIPApply
		CatchAllExcludedPorts []int `json:"catch_all_excluded_ports"`
	}
	if err := json.Unmarshal(findDarkIPPayload(localSock), &localWire); err != nil {
		t.Fatal(err)
	}
	wantLocal := []int{2200, 8099}
	if !slices.Equal(localWire.CatchAllExcludedPorts, wantLocal) {
		t.Fatalf("local CatchAllExcludedPorts = %v, want %v", localWire.CatchAllExcludedPorts, wantLocal)
	}
}
