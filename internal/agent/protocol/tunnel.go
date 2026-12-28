package protocol

// Edge L4 deception tunnel constants, ingress provenance tags, and capability names.
const (
	IngressEdgeForward        = "edge_forward"
	TagEdgeForward            = "edge-forward"
	EdgeForwardCapability     = "steering.edge_forward"
	SandboxReceiverCapability = "steering.sandbox_receiver"
	EdgeApplyCommand          = "cmd.edge.apply"
	EdgeReceiptType           = "edge.receipt"

	EdgeTunnelALPN = "honeynet-tunnel-v1"

	EdgeListenModePortBind     = "port_bind"
	EdgeListenModeDarkIPTProxy = "darkip_tproxy"

	AgentRoleFull     = "full"
	AgentRoleEdgeLite = "edge_lite"
	AgentRoleSandbox  = "sandbox"

	EdgeReceiptStatusSynced = "synced"
	EdgeReceiptStatusError  = "error"
)

// EdgeForwardApply is the revision-tracked control-plane desired state pushed
// to edge_lite nodes.
type EdgeForwardApply struct {
	NodeID         string            `json:"node_id"`
	Revision       int64             `json:"revision"`
	ProtectedCIDRs []string          `json:"protected_cidrs"`
	Tunnels        []EdgeTunnelRoute `json:"tunnels"`
}

// EdgeTunnelRoute defines one L4 projection rule from an edge_lite listener or
// Dark-IP TPROXY hook to a sandbox receiver node.
type EdgeTunnelRoute struct {
	RouteID         string `json:"route_id"`
	NetworkDomainID string `json:"network_domain_id"`
	ListenMode      string `json:"listen_mode"` // "port_bind" | "darkip_tproxy"
	BindIP          string `json:"bind_ip,omitempty"`
	Protocol        string `json:"protocol"`              // "tcp" | "udp"
	ListenPort      int    `json:"listen_port"`           // 0 means wildcard Dark-IP TPROXY
	SandboxNodeID   string `json:"sandbox_node_id"`
	SandboxAddr     string `json:"sandbox_addr,omitempty"` // empty -> broker via :8443
	TargetPotID     string `json:"target_pot_id"`
	TargetPort      int    `json:"target_port"`
	MaxConns        int    `json:"max_conns"`
	IdleTimeoutSec  int    `json:"idle_timeout_sec"`
}

// EdgeStreamOpen is the first frame payload on each multiplexed stream over
// SPIFFE mTLS 1.3. Raw L4 bytes follow immediately without application parsing.
type EdgeStreamOpen struct {
	Version           uint8  `json:"v"`
	StreamID          uint32 `json:"sid"`
	RouteID           string `json:"route_id"`
	EdgeNodeID        string `json:"edge_node_id"`
	NetworkDomainID   string `json:"network_domain_id"`
	DarkIPLeaseID     string `json:"darkip_lease_id,omitempty"`
	Protocol          string `json:"proto"`         // "tcp" | "udp"
	SrcIP             string `json:"src_ip"`        // real attacker IP
	SrcPort           uint16 `json:"src_port"`      // real attacker port
	OrigDstIP         string `json:"orig_dst_ip"`   // SO_ORIGINAL_DST / IPV6_ORIGDSTADDR
	OrigDstPort       uint16 `json:"orig_dst_port"` // original edge destination port
	TargetPotID       string `json:"target_pot_id"`
	OpenedAtUnixMilli int64  `json:"ts_ms"`
}

// EdgeReceipt acknowledges an EdgeForwardApply revision back to the Server.
type EdgeReceipt struct {
	NodeID          string   `json:"node_id"`
	AppliedRevision int64    `json:"applied_revision"`
	AppliedDigest   string   `json:"applied_digest"`
	ActiveRouteIDs  []string `json:"active_route_ids"`
	Status          string   `json:"status"` // "synced" | "error"
	Warnings        []string `json:"warnings,omitempty"`
	Error           string   `json:"error,omitempty"`
}
