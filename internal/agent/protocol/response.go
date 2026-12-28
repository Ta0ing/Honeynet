package protocol

// Receipt-driven guarded active response commands, capabilities, actions, and bounds.
const (
	ResponseApplyCommand      = "cmd.response.apply"
	ResponseReceiptType       = "response.receipt"
	ResponseBlockCapability   = "response.block_nft"
	ResponseBlockWFPCapability = "response.block_wfp"
	ResponseBlockPFCapability  = "response.block_pf"
	ResponseRateCapability    = "response.ratelimit"
	ResponsePCAPCapability    = "response.ring_pcap"

	ResponseActionBlock       = "block_ingress"
	ResponseActionRateLimit   = "rate_limit"
	ResponseActionCapturePCAP = "capture_pcap"

	ResponseStatusSynced            = "synced"
	ResponseStatusBypassedProtected = "bypassed_protected"
	ResponseStatusError             = "error"

	ResponseMinTTLSeconds  = 60
	ResponseMaxTTLSeconds  = 86400
	ResponsePCAPMinSeconds = 60
	ResponsePCAPMaxSeconds = 300
	ResponsePCAPMaxBytes   = 16 << 20 // 16777216 bytes (16 MiB)
)

// ResponseApply is the full desired active-response snapshot pushed in
// cmd.response.apply.
type ResponseApply struct {
	NodeID         string          `json:"node_id"`
	Revision       int64           `json:"revision"`
	KillSwitch     bool            `json:"kill_switch"`
	ProtectedCIDRs []string        `json:"protected_cidrs"` // Highest-priority kernel bypass set
	Leases         []ResponseLease `json:"leases"`
}

// ResponseLease authorizes one bounded host-level block, rate limit, or
// attacker-scoped ring-PCAP capture for a single canonical host IP.
type ResponseLease struct {
	LeaseID         string `json:"lease_id"`
	NetworkDomainID string `json:"network_domain_id"`
	EpisodeID       string `json:"episode_id,omitempty"`
	AttackerIP      string `json:"attacker_ip"`              // Strictly single canonical IPv4 or IPv6 host
	Action          string `json:"action"`                   // block_ingress | rate_limit | capture_pcap
	RatePerSec      int    `json:"rate_per_sec,omitempty"`   // e.g. 10 (for rate_limit)
	Burst           int    `json:"burst,omitempty"`          // e.g. 20 (for rate_limit)
	PCAPMaxBytes    int64  `json:"pcap_max_bytes,omitempty"` // <= 16777216 (16 MiB)
	ExpiresAtUnix   int64  `json:"expires_at"`               // Mandatory bounded TTL (60s..86400s)
}

// ResponseReceipt acknowledges a ResponseApply snapshot or reports an async
// PCAP capture completion digest.
type ResponseReceipt struct {
	NodeID          string   `json:"node_id"`
	AppliedRevision int64    `json:"applied_revision"`
	AppliedDigest   string   `json:"applied_digest"` // SHA-256 of canonical active lease set
	ActiveLeaseIDs  []string `json:"active_lease_ids"`
	PCAPArtifactSHA string   `json:"pcap_artifact_sha256,omitempty"`
	Status          string   `json:"status"` // "synced" | "bypassed_protected" | "error"
	Error           string   `json:"error,omitempty"`
}
