package protocol

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Dark-IP and steering capabilities advertised in Agent hello and heartbeat.
const (
	DarkIPReceiptCapability   = "control.darkip_receipt"
	DarkIPL3Capability        = "darkip.l3_sinkhole"
	DarkIPFreebindCapability  = "darkip.freebind"
	DarkIPL2Capability        = "darkip.l2_claim"
	DarkIPSecondaryCapability = "darkip.secondary_ip"
)

// Agent control/upload transport modes reported to the Server.
const (
	TransportDirect    = "direct"
	TransportHTTPProxy = "http_proxy"
	TransportSOCKS5    = "socks5"
	TransportRelay     = "relay"
)

// Event ingress provenance modes and canonical event tags.
const (
	IngressDirect          = "direct"
	IngressWAFTraction     = "waf_traction"
	IngressDarkIPMigration = "darkip_migration"

	TagWAFTraction     = "waf-traction"
	TagDarkIPMigration = "darkip-migration"
	DomainTagPrefix    = "domain:"
	ProvenanceKey      = "provenance"
)

// Signed HTTP headers injected by upstream WAFs/OpenResty for L7 traction.
const (
	TractionConfigKey      = "traction"
	TractionHeaderClientIP = "X-Honeynet-Traction-Client-IP"
	TractionHeaderRuleID   = "X-Honeynet-Traction-Rule-ID"
	TractionHeaderLeaseID  = "X-Honeynet-Traction-Lease-ID"
	TractionHeaderWAF      = "X-Honeynet-Traction-WAF"
	TractionHeaderHost     = "X-Honeynet-Traction-Host"
	TractionHeaderURI      = "X-Honeynet-Traction-URI"
	TractionHeaderTS       = "X-Honeynet-Traction-TS"
	TractionHeaderSig      = "X-Honeynet-Traction-Sig"

	DefaultTractionMaxSkewSeconds = 60

	ProxyProtocolOff      = "off"
	ProxyProtocolOptional = "optional"
	ProxyProtocolRequired = "required"
)

// Dark-IP control-plane command, operation, modes and statuses.
const (
	DarkIPApplyCommand  = "cmd.darkip.apply"
	DarkIPOperation     = "darkip"
	DarkIPConflictEvent = "darkip.conflict_yielded"

	DarkIPModeL3Sinkhole = "l3_sinkhole_route"
	DarkIPModeL3PBR      = "l3_pbr"
	DarkIPModeL2Claim    = "l2_guarded_claim"

	DarkIPStatusActive          = "active"
	DarkIPStatusConflictYielded = "conflict_yielded"
	DarkIPStatusError           = "error"
	DarkIPStatusStopped         = "stopped"
)

// NetworkInterface describes one host NIC reported in Agent hello/heartbeat.
type NetworkInterface struct {
	Name         string   `json:"name"`
	MAC          string   `json:"mac,omitempty"`
	MTU          int      `json:"mtu,omitempty"`
	Up           bool     `json:"up"`
	Flags        []string `json:"flags,omitempty"`
	IPv4CIDRs    []string `json:"ipv4_cidrs,omitempty"`
	IPv6CIDRs    []string `json:"ipv6_cidrs,omitempty"`
	DefaultRoute bool     `json:"default_route,omitempty"`
	Kind         string   `json:"kind,omitempty"`
}

// Provenance records verified traffic-steering attribution inside Event.Payload.
type Provenance struct {
	IngressMode    string `json:"ingress_mode"`
	DomainID       string `json:"domain_id,omitempty"`
	VerifiedBy     string `json:"verified_by,omitempty"`
	ProxyPeerIP    string `json:"proxy_peer_ip,omitempty"`
	WAFID          string `json:"waf_id,omitempty"`
	TractionRuleID string `json:"traction_rule_id,omitempty"`
	LeaseID        string `json:"lease_id,omitempty"`
	DarkIPMode     string `json:"darkip_mode,omitempty"`
	MigratedIP     string `json:"migrated_ip,omitempty"`
	OriginalHost   string `json:"original_host,omitempty"`
	OriginalURI    string `json:"original_uri,omitempty"`
	EdgeNodeID     string `json:"edge_node_id,omitempty"`
	EdgeRouteID    string `json:"edge_route_id,omitempty"`
	OrigDstPort    uint16 `json:"orig_dst_port,omitempty"`
}

// NormalizeIngressMode maps aliases or empty strings to canonical ingress modes.
func NormalizeIngressMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case IngressWAFTraction, TagWAFTraction:
		return IngressWAFTraction
	case IngressDarkIPMigration, TagDarkIPMigration, "dark_ip", "darkip":
		return IngressDarkIPMigration
	case IngressEdgeForward, TagEdgeForward:
		return IngressEdgeForward
	default:
		return IngressDirect
	}
}

// AttachProvenance writes normalized provenance into ev.Payload["provenance"]
// as a JSON-compatible map[string]any and synchronizes canonical ev.Tags.
func AttachProvenance(ev *Event, p Provenance) {
	if ev == nil {
		return
	}
	p = sanitizeProvenance(p)
	if ev.Payload == nil {
		ev.Payload = map[string]any{}
	}
	doc := map[string]any{"ingress_mode": p.IngressMode}
	putNonEmpty(doc, "domain_id", p.DomainID)
	putNonEmpty(doc, "verified_by", p.VerifiedBy)
	putNonEmpty(doc, "proxy_peer_ip", p.ProxyPeerIP)
	putNonEmpty(doc, "waf_id", p.WAFID)
	putNonEmpty(doc, "traction_rule_id", p.TractionRuleID)
	putNonEmpty(doc, "lease_id", p.LeaseID)
	putNonEmpty(doc, "darkip_mode", p.DarkIPMode)
	putNonEmpty(doc, "migrated_ip", p.MigratedIP)
	putNonEmpty(doc, "original_host", p.OriginalHost)
	putNonEmpty(doc, "original_uri", p.OriginalURI)
	putNonEmpty(doc, "edge_node_id", p.EdgeNodeID)
	putNonEmpty(doc, "edge_route_id", p.EdgeRouteID)
	if p.OrigDstPort > 0 {
		doc["orig_dst_port"] = p.OrigDstPort
	}
	ev.Payload[ProvenanceKey] = doc

	tags := make([]string, 0, len(ev.Tags)+2)
	for _, tag := range ev.Tags {
		tag = strings.TrimSpace(tag)
		if tag == "" || tag == TagWAFTraction || tag == TagDarkIPMigration || tag == TagEdgeForward {
			continue
		}
		if p.DomainID != "" && strings.HasPrefix(tag, DomainTagPrefix) {
			continue
		}
		if !slices.Contains(tags, tag) {
			tags = append(tags, tag)
		}
	}
	switch p.IngressMode {
	case IngressWAFTraction:
		tags = append(tags, TagWAFTraction)
	case IngressDarkIPMigration:
		tags = append(tags, TagDarkIPMigration)
	case IngressEdgeForward:
		tags = append(tags, TagEdgeForward)
	}
	if p.DomainID != "" {
		tags = append(tags, DomainTagPrefix+p.DomainID)
	}
	ev.Tags = tags
}

// ReadProvenance reconstructs Provenance from Event.Payload and Event.Tags
// across both in-memory maps and JSON-round-tripped payloads.
func ReadProvenance(payload map[string]any, tags []string) Provenance {
	out := Provenance{IngressMode: IngressDirect}
	for _, rawTag := range tags {
		tag := strings.TrimSpace(rawTag)
		switch {
		case tag == TagWAFTraction && out.IngressMode == IngressDirect:
			out.IngressMode = IngressWAFTraction
		case tag == TagDarkIPMigration && out.IngressMode == IngressDirect:
			out.IngressMode = IngressDarkIPMigration
		case tag == TagEdgeForward && out.IngressMode == IngressDirect:
			out.IngressMode = IngressEdgeForward
		case strings.HasPrefix(tag, DomainTagPrefix) && out.DomainID == "":
			out.DomainID = strings.TrimSpace(strings.TrimPrefix(tag, DomainTagPrefix))
		}
	}
	if len(payload) == 0 {
		return out
	}
	raw, exists := payload[ProvenanceKey]
	if !exists || raw == nil {
		return out
	}
	var parsed Provenance
	switch typed := raw.(type) {
	case Provenance:
		parsed = typed
	case *Provenance:
		if typed != nil {
			parsed = *typed
		}
	case map[string]any:
		parsed = provenanceFromMap(typed)
	case json.RawMessage:
		_ = json.Unmarshal(typed, &parsed)
	case []byte:
		_ = json.Unmarshal(typed, &parsed)
	default:
		if encoded, err := json.Marshal(typed); err == nil {
			_ = json.Unmarshal(encoded, &parsed)
		}
	}
	tagMode, tagDomain := out.IngressMode, out.DomainID
	hasExplicitMode := strings.TrimSpace(parsed.IngressMode) != ""
	out = sanitizeProvenance(parsed)
	if !hasExplicitMode && tagMode != IngressDirect {
		out.IngressMode = tagMode
	}
	if out.DomainID == "" {
		out.DomainID = tagDomain
	}
	return out
}

func sanitizeProvenance(p Provenance) Provenance {
	p.IngressMode = NormalizeIngressMode(p.IngressMode)
	p.DomainID = strings.TrimSpace(p.DomainID)
	p.VerifiedBy = strings.TrimSpace(p.VerifiedBy)
	p.ProxyPeerIP = strings.TrimSpace(p.ProxyPeerIP)
	p.WAFID = strings.TrimSpace(p.WAFID)
	p.TractionRuleID = strings.TrimSpace(p.TractionRuleID)
	p.LeaseID = strings.TrimSpace(p.LeaseID)
	p.DarkIPMode = strings.TrimSpace(p.DarkIPMode)
	p.MigratedIP = strings.TrimSpace(p.MigratedIP)
	p.OriginalHost = strings.TrimSpace(p.OriginalHost)
	p.OriginalURI = strings.TrimSpace(p.OriginalURI)
	p.EdgeNodeID = strings.TrimSpace(p.EdgeNodeID)
	p.EdgeRouteID = strings.TrimSpace(p.EdgeRouteID)
	return p
}

func provenanceFromMap(m map[string]any) Provenance {
	str := func(key string) string {
		value, _ := m[key].(string)
		return value
	}
	return Provenance{
		IngressMode:    str("ingress_mode"),
		DomainID:       str("domain_id"),
		VerifiedBy:     str("verified_by"),
		ProxyPeerIP:    str("proxy_peer_ip"),
		WAFID:          str("waf_id"),
		TractionRuleID: str("traction_rule_id"),
		LeaseID:        str("lease_id"),
		DarkIPMode:     str("darkip_mode"),
		MigratedIP:     str("migrated_ip"),
		OriginalHost:   str("original_host"),
		OriginalURI:    str("original_uri"),
		EdgeNodeID:     str("edge_node_id"),
		EdgeRouteID:    str("edge_route_id"),
		OrigDstPort:    uint16FromAny(m["orig_dst_port"]),
	}
}

func uint16FromAny(value any) uint16 {
	switch v := value.(type) {
	case uint16:
		return v
	case uint8:
		return uint16(v)
	case uint:
		if v <= 65535 {
			return uint16(v)
		}
	case uint32:
		if v <= 65535 {
			return uint16(v)
		}
	case uint64:
		if v <= 65535 {
			return uint16(v)
		}
	case int:
		if v >= 0 && v <= 65535 {
			return uint16(v)
		}
	case int32:
		if v >= 0 && v <= 65535 {
			return uint16(v)
		}
	case int64:
		if v >= 0 && v <= 65535 {
			return uint16(v)
		}
	case float64:
		if v >= 0 && v <= 65535 && v == float64(uint16(v)) {
			return uint16(v)
		}
	case float32:
		if v >= 0 && v <= 65535 && v == float32(uint16(v)) {
			return uint16(v)
		}
	case json.Number:
		if n, err := v.Int64(); err == nil && n >= 0 && n <= 65535 {
			return uint16(n)
		}
	}
	return 0
}

func putNonEmpty(target map[string]any, key, value string) {
	if value != "" {
		target[key] = value
	}
}

// TractionWireConfig is injected on the mTLS Agent control wire (never stored
// in pot_instances.config or returned by console pot endpoints).
type TractionWireConfig struct {
	Enabled          bool     `json:"enabled"`
	TrustedProxies   []string `json:"trusted_proxies,omitempty"`
	RequireSignature bool     `json:"require_signature"`
	HMACSecret       string   `json:"hmac_secret,omitempty"`
	MaxSkewSeconds   int      `json:"max_skew_seconds,omitempty"`
	ProxyProtocol    string   `json:"proxy_protocol,omitempty"`
}

// DecodeTractionWireConfig extracts and validates PotTarget.Config["traction"].
// It fails closed when missing, disabled, malformed, or missing a required secret.
func DecodeTractionWireConfig(cfg map[string]any) (TractionWireConfig, bool) {
	if len(cfg) == 0 {
		return TractionWireConfig{}, false
	}
	raw, exists := cfg[TractionConfigKey]
	if !exists || raw == nil {
		return TractionWireConfig{}, false
	}
	var out TractionWireConfig
	switch typed := raw.(type) {
	case TractionWireConfig:
		out = typed
	case *TractionWireConfig:
		if typed == nil {
			return TractionWireConfig{}, false
		}
		out = *typed
	default:
		encoded, err := json.Marshal(typed)
		if err != nil || json.Unmarshal(encoded, &out) != nil {
			return TractionWireConfig{}, false
		}
	}
	if !out.Enabled {
		return TractionWireConfig{}, false
	}
	proxies := make([]string, 0, len(out.TrustedProxies))
	for _, entry := range out.TrustedProxies {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if pfx, err := netip.ParsePrefix(entry); err == nil && !pfx.Addr().Is4In6() {
			proxies = append(proxies, pfx.Masked().String())
			continue
		}
		if addr, err := netip.ParseAddr(entry); err == nil && !addr.Is4In6() {
			bits := 128
			if addr.Is4() {
				bits = 32
			}
			proxies = append(proxies, netip.PrefixFrom(addr, bits).String())
			continue
		}
		return TractionWireConfig{}, false
	}
	if len(proxies) == 0 {
		return TractionWireConfig{}, false
	}
	out.TrustedProxies = proxies
	if out.RequireSignature && strings.TrimSpace(out.HMACSecret) == "" {
		return TractionWireConfig{}, false
	}
	if out.MaxSkewSeconds <= 0 {
		out.MaxSkewSeconds = DefaultTractionMaxSkewSeconds
	}
	switch strings.ToLower(strings.TrimSpace(out.ProxyProtocol)) {
	case "", ProxyProtocolOff:
		out.ProxyProtocol = ProxyProtocolOff
	case ProxyProtocolOptional:
		out.ProxyProtocol = ProxyProtocolOptional
	case ProxyProtocolRequired:
		out.ProxyProtocol = ProxyProtocolRequired
	default:
		return TractionWireConfig{}, false
	}
	return out, true
}

func tractionSignatureMAC(secret, ts, clientIP, ruleID, leaseID, host string) ([]byte, bool) {
	if secret == "" || hasLineBreak(ts, clientIP, ruleID, leaseID, host) {
		return nil, false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte("v1\n" + ts + "\n" + clientIP + "\n" + ruleID + "\n" + leaseID + "\n" + host))
	return mac.Sum(nil), true
}

// SignTractionHeaders builds the signed X-Honeynet-Traction-* header set using
// HMAC-SHA256("v1\n"+ts+"\n"+clientIP+"\n"+ruleID+"\n"+leaseID+"\n"+host).
func SignTractionHeaders(secret, clientIP, ruleID, leaseID, wafID, host, uri string, now time.Time) map[string]string {
	ts := strconv.FormatInt(now.UTC().Unix(), 10)
	sum, ok := tractionSignatureMAC(secret, ts, clientIP, ruleID, leaseID, host)
	if !ok {
		return nil
	}
	headers := map[string]string{
		TractionHeaderClientIP: clientIP,
		TractionHeaderTS:       ts,
		TractionHeaderSig:      hex.EncodeToString(sum),
	}
	if ruleID != "" {
		headers[TractionHeaderRuleID] = ruleID
	}
	if leaseID != "" {
		headers[TractionHeaderLeaseID] = leaseID
	}
	if wafID != "" {
		headers[TractionHeaderWAF] = wafID
	}
	if host != "" {
		headers[TractionHeaderHost] = host
	}
	if uri != "" {
		headers[TractionHeaderURI] = uri
	}
	return headers
}

// VerifyTractionSignature checks clock skew, canonical IP syntax, field framing
// and constant-time HMAC-SHA256 equality for diverted HTTP traffic.
func VerifyTractionSignature(secret, ts, clientIP, ruleID, leaseID, host, sig string, now time.Time, maxSkew time.Duration) bool {
	if secret == "" || ts == "" || sig == "" || !isASCIIUint(ts) {
		return false
	}
	unixSec, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return false
	}
	addr, err := netip.ParseAddr(clientIP)
	if err != nil || !addr.IsValid() || addr.Zone() != "" || addr.Is4In6() {
		return false
	}
	if maxSkew <= 0 {
		maxSkew = DefaultTractionMaxSkewSeconds * time.Second
	}
	delta := now.Sub(time.Unix(unixSec, 0))
	if delta < -maxSkew || delta > maxSkew {
		return false
	}
	expected, ok := tractionSignatureMAC(secret, ts, clientIP, ruleID, leaseID, host)
	if !ok {
		return false
	}
	trimmed := strings.TrimPrefix(strings.TrimSpace(sig), "sha256=")
	actual, err := hex.DecodeString(trimmed)
	if err != nil || len(actual) != sha256.Size {
		return false
	}
	return hmac.Equal(expected, actual)
}

func hasLineBreak(values ...string) bool {
	for _, value := range values {
		if strings.ContainsAny(value, "\r\n") {
			return true
		}
	}
	return false
}

func isASCIIUint(value string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return false
		}
	}
	return len(value) > 0
}

// DarkIPTarget is one desired Dark-IP sinkhole or guarded L2 claim on a node.
type DarkIPTarget struct {
	LeaseID   string `json:"lease_id"`
	DomainID  string `json:"domain_id,omitempty"`
	IP        string `json:"ip"`
	PrefixLen int    `json:"prefix_len"`
	Mode      string `json:"mode"`
	Interface string `json:"interface,omitempty"`
	ExpiresAt *int64 `json:"expires_at,omitempty"`
}

// DarkIPApply is the full snapshot sent in cmd.darkip.apply.
type DarkIPApply struct {
	NodeID         string         `json:"node_id"`
	Revision       int64          `json:"revision"`
	ProtectedCIDRs []string       `json:"protected_cidrs,omitempty"`
	Leases         []DarkIPTarget `json:"leases"`
	CatchAllPorts  bool           `json:"catch_all_ports,omitempty"`
	CatchAllBanner string         `json:"catch_all_banner,omitempty"`
}

// DarkIPResult reports per-lease execution or conflict-yield state from Agent.
type DarkIPResult struct {
	LeaseID string `json:"lease_id"`
	IP      string `json:"ip,omitempty"`
	Mode    string `json:"mode,omitempty"`
	Status  string `json:"status"`
	Success bool   `json:"success"`
	Error   string `json:"error,omitempty"`
}

// DarkIPReceipt acknowledges a DarkIPApply snapshot or reports an async yield.
type DarkIPReceipt struct {
	Operation string         `json:"operation"`
	RefID     string         `json:"ref_id"`
	NodeID    string         `json:"node_id"`
	Revision  int64          `json:"revision"`
	Success   bool           `json:"success"`
	Warnings  []string       `json:"warnings,omitempty"`
	Error     string         `json:"error,omitempty"`
	Results   []DarkIPResult `json:"results"`
}

// DarkIPObservation summarizes active Dark-IP leases in Agent heartbeats.
type DarkIPObservation struct {
	LeaseID string `json:"lease_id"`
	IP      string `json:"ip"`
	Mode    string `json:"mode"`
	Status  string `json:"status"`
	Error   string `json:"error,omitempty"`
}
