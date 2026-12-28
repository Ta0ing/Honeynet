package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/analytics"
	"github.com/honeynet/honeynet/internal/detection"
	"github.com/honeynet/honeynet/internal/geoip"
	"github.com/honeynet/honeynet/internal/steering"
	"github.com/honeynet/honeynet/internal/store"
	"github.com/honeynet/honeynet/internal/threatintel"
)

const (
	defaultIntelExportHours = 168
	maxIntelExportHours     = 24 * 365
	maxIntelExportMinEvents = 100000
	maxIntelScanEvents      = 10000
	stixSpecVersion         = "2.1"
	stixTimeLayout          = "2006-01-02T15:04:05.000Z"
)

var (
	sha256HexValidator = regexp.MustCompile(`^[0-9a-f]{64}$`)
	clientFPHashRegex  = regexp.MustCompile(`^[0-9a-fA-F]{16,128}$`)
)

func (a *API) threatIntelStatus(c *gin.Context) {
	status := threatintel.Status{Source: "免费社区威胁情报库", IPv4IPv6: true}
	if a.threatIntel != nil {
		status = a.threatIntel.Status()
	}
	var location geoip.Status
	if db, ok := a.geoIP.(interface{ Status() geoip.Status }); ok {
		location = db.Status()
	}
	ok(c, struct {
		threatintel.Status
		GeoIP geoip.Status `json:"geoip"`
	}{status, location})
}

func (a *API) queryThreatIntel(c *gin.Context) {
	address := strings.TrimSpace(c.Query("ip"))
	parsed, err := netip.ParseAddr(address)
	if err != nil {
		fail(c, http.StatusBadRequest, "INVALID_IP", "请输入有效的 IPv4 或 IPv6 地址")
		return
	}
	if parsed.Is4In6() {
		parsed = parsed.Unmap()
	}
	if a.threatIntel == nil || !a.threatIntel.Status().Loaded {
		fail(c, http.StatusServiceUnavailable, "INTELLIGENCE_DATABASE_UNAVAILABLE", "威胁情报数据库尚未就绪")
		return
	}
	result, found := a.threatIntel.Lookup(parsed.String())
	tags := []string{}
	if found {
		tags = threatintel.EventTags(result)
	}
	ok(c, gin.H{"ip": parsed.String(), "matched": found, "intelligence": result, "tags": tags})
}

func (a *API) updateThreatIntel(c *gin.Context) {
	if a.threatIntel == nil || !a.threatIntel.Status().Enabled {
		fail(c, http.StatusConflict, "INTELLIGENCE_DATABASE_DISABLED", "威胁情报数据库未启用")
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 55*time.Second)
	defer cancel()
	if err := a.threatIntel.Update(ctx); err != nil {
		if errors.Is(err, threatintel.ErrUpdateInProgress) {
			fail(c, http.StatusConflict, "INTELLIGENCE_UPDATE_RUNNING", "威胁情报数据库正在更新")
			return
		}
		fail(c, http.StatusBadGateway, "INTELLIGENCE_UPDATE_FAILED", "威胁情报数据库更新失败，请查看状态详情")
		return
	}
	a.threatIntelStatus(c)
}

type intelExportParams struct {
	hours      int
	minEvents  int
	domainID   string
	formatCIDR bool
}

func (a *API) parseIntelExportParams(c *gin.Context) (intelExportParams, bool) {
	params := intelExportParams{
		hours:     defaultIntelExportHours,
		minEvents: 1,
	}
	if rawHours := strings.TrimSpace(c.Query("hours")); rawHours != "" {
		v, err := strconv.Atoi(rawHours)
		if err != nil || v < 1 || v > maxIntelExportHours {
			fail(c, http.StatusBadRequest, "INVALID_ARGUMENT", "hours 参数必须在 1 到 8760 之间")
			return params, false
		}
		params.hours = v
	}
	if rawMin := strings.TrimSpace(c.Query("min_events")); rawMin != "" {
		v, err := strconv.Atoi(rawMin)
		if err != nil || v < 1 || v > maxIntelExportMinEvents {
			fail(c, http.StatusBadRequest, "INVALID_ARGUMENT", "min_events 参数必须为正整数")
			return params, false
		}
		params.minEvents = v
	}
	params.domainID = queryDomainFilter(c)
	if params.domainID != "" && params.domainID != store.DefaultNetworkDomainID {
		if a.db != nil && dbHasTable(a.db, &store.NetworkDomain{}) && !domainExists(a.db, params.domainID) {
			fail(c, http.StatusNotFound, "DOMAIN_NOT_FOUND", "所属网络域不存在")
			return params, false
		}
	}
	format := strings.ToLower(strings.TrimSpace(c.Query("format")))
	cidrFlag := strings.ToLower(strings.TrimSpace(c.Query("cidr")))
	params.formatCIDR = format == "cidr" || cidrFlag == "1" || cidrFlag == "true"
	return params, true
}

// buildGlobalIntelProtectedGuard compiles the FAIL-CLOSED global union of all
// NetworkDomain protected_addrs & known_active_addrs, all registered Node IPs
// (including private/public/interface addresses), all BGPPeer IPs, trusted WAF
// proxy CIDRs, coverage business scopes, active Dark-IP sinkhole addresses, and
// control-plane Server/Relay endpoints across ALL domains.
// Any database error on an existing guardrail table fails closed immediately.
func (a *API) buildGlobalIntelProtectedGuard(ctx context.Context) (*steering.ProtectedSet, error) {
	if a.db == nil {
		return nil, errors.New("database unavailable for protected IP guardrails")
	}
	db := a.db.WithContext(ctx)
	inputs := steering.ProtectedInputs{
		ServerURLs: []string{a.cfg.PublicURL, a.cfg.AgentPublicURL},
	}

	// 1. All NetworkDomains (Unscoped so even soft-deleted domain guardrails still protect production IPs).
	var domains []store.NetworkDomain
	if err := db.Unscoped().Find(&domains).Error; err != nil {
		if !isMissingTableError(err) {
			return nil, fmt.Errorf("load network domains guardrail: %w", err)
		}
	} else {
		for _, d := range domains {
			inputs.DomainProtected = append(inputs.DomainProtected, normalizeIntelGuardEntries(decodeStringArray(d.ProtectedAddrs))...)
			inputs.KnownActiveAddrs = append(inputs.KnownActiveAddrs, normalizeIntelGuardEntries(decodeStringArray(d.KnownActiveAddrs))...)
			relay := decodeRelayMeta(d.RelayMeta)
			if relay.AgentPublicURL != "" {
				inputs.ServerURLs = append(inputs.ServerURLs, relay.AgentPublicURL)
			}
			if relay.ProxyURL != "" {
				inputs.ServerURLs = append(inputs.ServerURLs, relay.ProxyURL)
			}
			inputs.DomainProtected = append(inputs.DomainProtected, normalizeIntelGuardEntries(relay.NATEgressIPs)...)
		}
	}

	// 2. All registered Nodes (Unscoped so active, quarantined, offline, and retired host IPs are never blocked).
	var nodes []store.Node
	if err := db.Unscoped().Select("id", "ip", "public_ip", "public_ips", "private_ips", "interfaces").Find(&nodes).Error; err != nil {
		if !isMissingTableError(err) {
			return nil, fmt.Errorf("load nodes guardrail: %w", err)
		}
	} else {
		for _, n := range nodes {
			inputs.NodeAddresses = append(inputs.NodeAddresses, normalizeIntelGuardHost(n.IP), normalizeIntelGuardHost(n.PublicIP))
			for _, ip := range decodeNodeIPs(n.PrivateIPs) {
				inputs.NodeAddresses = append(inputs.NodeAddresses, normalizeIntelGuardHost(ip))
			}
			for _, ip := range decodePublicNodeIPs(n.PublicIPs) {
				inputs.NodeAddresses = append(inputs.NodeAddresses, normalizeIntelGuardHost(ip))
			}
			for _, nic := range decodeNodeInterfaces(n.Interfaces) {
				for _, cidr := range nic.IPv4CIDRs {
					inputs.NodeAddresses = append(inputs.NodeAddresses, normalizeIntelGuardHost(cidr))
				}
				for _, cidr := range nic.IPv6CIDRs {
					inputs.NodeAddresses = append(inputs.NodeAddresses, normalizeIntelGuardHost(cidr))
				}
			}
		}
	}

	// 3. All NodeDomainBindings local bind IPs.
	var bindings []store.NodeDomainBinding
	if err := db.Unscoped().Select("bind_ips").Find(&bindings).Error; err != nil {
		if !isMissingTableError(err) {
			return nil, fmt.Errorf("load node domain bindings guardrail: %w", err)
		}
	} else {
		for _, b := range bindings {
			for _, ip := range decodeStringArray(b.BindIPs) {
				inputs.NodeAddresses = append(inputs.NodeAddresses, normalizeIntelGuardHost(ip))
			}
		}
	}

	// 4. All BGPPeer router / peer / explicit next-hop IPs.
	var bgpPeers []store.BGPPeer
	if err := db.Unscoped().Select("peer_ip", "router_id", "explicit_next_hop").Find(&bgpPeers).Error; err != nil {
		if !isMissingTableError(err) {
			return nil, fmt.Errorf("load bgp peers guardrail: %w", err)
		}
	} else {
		for _, bp := range bgpPeers {
			inputs.DomainProtected = append(inputs.DomainProtected,
				normalizeIntelGuardEntries([]string{bp.PeerIP, bp.RouterID, bp.ExplicitNextHop})...)
		}
	}

	// 5. All CoverageScope business asset addresses/CIDRs.
	var scopes []store.CoverageScope
	if err := db.Unscoped().Select("addresses").Find(&scopes).Error; err != nil {
		if !isMissingTableError(err) {
			return nil, fmt.Errorf("load coverage scopes guardrail: %w", err)
		}
	} else {
		for _, sc := range scopes {
			inputs.CoverageAddresses = append(inputs.CoverageAddresses, normalizeIntelGuardEntries(decodeStringArray(sc.Addresses))...)
		}
	}

	// 6. All TractionConnector trusted WAF / reverse-proxy CIDRs.
	var connectors []store.TractionConnector
	if err := db.Unscoped().Select("trusted_proxy_cidrs").Find(&connectors).Error; err != nil {
		if !isMissingTableError(err) {
			return nil, fmt.Errorf("load traction connectors guardrail: %w", err)
		}
	} else {
		for _, conn := range connectors {
			inputs.TrustedProxyCIDRs = append(inputs.TrustedProxyCIDRs, normalizeIntelGuardEntries(decodeStringArray(conn.TrustedProxyCIDRs))...)
		}
	}

	// 7. All active Dark-IP sinkhole addresses.
	var darkLeases []store.DarkIPLease
	if err := db.Select("dark_ip", "next_hop_ip").Where("active_slot IS NOT NULL").Find(&darkLeases).Error; err != nil {
		if !isMissingTableError(err) {
			return nil, fmt.Errorf("load darkip leases guardrail: %w", err)
		}
	} else {
		for _, dl := range darkLeases {
			inputs.ActiveDarkIPLeases = append(inputs.ActiveDarkIPLeases, normalizeIntelGuardEntries([]string{dl.DarkIP, dl.NextHopIP})...)
		}
	}

	return steering.BuildProtectedSet(inputs), nil
}

func normalizeIntelGuardEntries(entries []string) []string {
	if len(entries) == 0 {
		return nil
	}
	out := make([]string, 0, len(entries))
	for _, raw := range entries {
		text := strings.TrimSpace(raw)
		if text == "" {
			continue
		}
		if strings.Contains(text, "/") {
			if pfx, err := netip.ParsePrefix(text); err == nil {
				addr := pfx.Addr().WithZone("")
				bits := pfx.Bits()
				if addr.Is4In6() {
					addr = addr.Unmap()
					if bits >= 96 {
						bits -= 96
					} else {
						bits = 0
					}
				}
				if bits > 0 {
					out = append(out, netip.PrefixFrom(addr, bits).Masked().String())
					continue
				}
			}
		} else if addr, err := netip.ParseAddr(text); err == nil {
			addr = addr.WithZone("")
			if addr.Is4In6() {
				addr = addr.Unmap()
			}
			out = append(out, addr.String())
			continue
		}
		out = append(out, text)
	}
	return out
}

func normalizeIntelGuardHost(raw string) string {
	text := strings.TrimSpace(raw)
	if text == "" {
		return ""
	}
	if strings.Contains(text, "/") {
		if pfx, err := netip.ParsePrefix(text); err == nil {
			addr := pfx.Addr().WithZone("")
			if addr.Is4In6() {
				addr = addr.Unmap()
			}
			return addr.String()
		}
	}
	if addr, err := netip.ParseAddr(text); err == nil {
		addr = addr.WithZone("")
		if addr.Is4In6() {
			addr = addr.Unmap()
		}
		return addr.String()
	}
	return text
}

// isExportableAttackerIP enforces fail-closed Protected-IP exclusion and rejects
// loopback, unspecified, multicast, link-local, broadcast, reserved, or non-unicast IPs.
func isExportableAttackerIP(rawIP string, guard *steering.ProtectedSet) (netip.Addr, bool) {
	if guard == nil {
		return netip.Addr{}, false
	}
	trimmed := strings.TrimSpace(rawIP)
	if trimmed == "" {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(trimmed)
	if err != nil || !addr.IsValid() || addr.Zone() != "" {
		return netip.Addr{}, false
	}
	if addr.Is4In6() {
		addr = addr.Unmap()
	}
	if addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
		return netip.Addr{}, false
	}
	if !steering.IsUsableUnicastHost(addr) {
		return netip.Addr{}, false
	}
	if blocked, _ := guard.CheckDarkIP(addr); blocked {
		return netip.Addr{}, false
	}
	return addr, true
}

type intelAttackerRecord struct {
	addr             netip.Addr
	eventCount       int
	confidence       int
	firstSeen        time.Time
	lastSeen         time.Time
	reasons          []string
	services         []string
	mitreTechniques  []string
	engageActivities []string
	seenEventIDs     map[string]bool
}

type intelHashRecord struct {
	sha256    string
	name      string
	kind      string
	size      int
	hitCount  int
	firstSeen time.Time
	lastSeen  time.Time
	services  []string
}

type intelURLRecord struct {
	rawURL    string
	hitCount  int
	firstSeen time.Time
	lastSeen  time.Time
	services  []string
}

type intelClientFPRecord struct {
	kind      string // "ja3" or "hassh"
	hash      string
	raw       string
	hitCount  int
	firstSeen time.Time
	lastSeen  time.Time
	services  []string
}

type collectedThreatIntel struct {
	attackers []*intelAttackerRecord
	hashes    []*intelHashRecord
	urls      []*intelURLRecord
	clientFPs []*intelClientFPRecord
	from      time.Time
	to        time.Time
}

func (a *API) collectHighConfidenceThreatIntel(ctx context.Context, params intelExportParams, guard *steering.ProtectedSet) (collectedThreatIntel, error) {
	now := time.Now().UTC().Truncate(time.Millisecond)
	from := now.Add(-time.Duration(params.hours) * time.Hour)
	result := collectedThreatIntel{from: from, to: now}
	if guard == nil || a.db == nil {
		return result, errors.New("guardrails unavailable")
	}

	db := a.db.WithContext(ctx)
	nodeDomains := map[string]eventNodeView{}
	var nodes []eventNodeView
	if err := db.Unscoped().Model(&store.Node{}).Select("id", "name", "ip", "public_ip", "primary_domain_id").Scan(&nodes).Error; err != nil {
		if !isMissingTableError(err) {
			return result, err
		}
	} else {
		for _, n := range nodes {
			nodeDomains[n.ID] = n
		}
	}

	// Load high/critical alerts within [from, now] to cross-correlate by EventID and standalone alerts.
	var highAlerts []store.Alert
	alertByEventID := map[string]string{} // event_id -> highest alert level ("critical" or "high")
	if err := db.Where("level IN ? AND created_at >= ? AND created_at <= ?", []string{"high", "critical"}, from, now.Add(time.Minute)).
		Order("created_at DESC").
		Limit(maxIntelScanEvents).
		Find(&highAlerts).Error; err != nil {
		if !isMissingTableError(err) {
			return result, err
		}
	}
	filteredAlerts := make([]store.Alert, 0, len(highAlerts))
	for _, al := range highAlerts {
		if isInternalOperationalAlert(al) {
			continue
		}
		alTime := al.CreatedAt.UTC()
		if !alTime.IsZero() && (alTime.Before(from) || alTime.After(now.Add(time.Minute))) {
			continue
		}
		if al.EventID != "" {
			prev := alertByEventID[al.EventID]
			if prev != "critical" {
				alertByEventID[al.EventID] = strings.ToLower(strings.TrimSpace(al.Level))
			}
		}
		filteredAlerts = append(filteredAlerts, al)
	}

	events, err := a.loadIntelWindowEvents(ctx, from, now)
	if err != nil {
		return result, err
	}

	attackersByAddr := map[netip.Addr]*intelAttackerRecord{}
	hashesBySHA := map[string]*intelHashRecord{}
	urlsByVal := map[string]*intelURLRecord{}
	fpsByKey := map[string]*intelClientFPRecord{}

	type pendingEventForensics struct {
		srcAddr     netip.Addr
		hasValidSrc bool
		highConf    bool
		ts          time.Time
		service     string
		artifacts   []protocol.CapturedArtifact
		clientFP    *parsedClientFP
	}
	pendingForensics := make([]pendingEventForensics, 0, len(events))

	for _, ev := range events {
		if ev.EventType == protocol.DarkIPConflictEvent {
			continue
		}
		_, evDomainID, _, _ := extractEventProvenance(ev, nodeDomains[ev.NodeID], nil, false)
		if params.domainID != "" && evDomainID != params.domainID {
			continue
		}

		// FAIL-CLOSED: If SrcIP is present and is protected or non-unicast, drop the entire event.
		var srcAddr netip.Addr
		hasValidSrc := false
		if strings.TrimSpace(ev.SrcIP) != "" {
			addr, ok := isExportableAttackerIP(ev.SrcIP, guard)
			if !ok {
				continue
			}
			srcAddr = addr
			hasValidSrc = true
		}

		var payloadMap map[string]any
		if len(ev.Payload) > 0 {
			_ = json.Unmarshal(ev.Payload, &payloadMap)
		}
		tags := decodeStringArray(ev.Tags)
		prov := protocol.ReadProvenance(payloadMap, tags)
		canaryAttr, _ := protocol.ReadCanaryAttribution(payloadMap)

		reasons := make([]string, 0, 4)
		confidence := 0
		var mitreTechs, engageActs []string

		if slices.Contains(tags, protocol.TagCanaryPivot) || canaryAttr.BreadcrumbID != "" || canaryAttr.DecoyID != "" {
			reasons = appendUniqueStrings(reasons, protocol.TagCanaryPivot)
			confidence = max(confidence, 100)
		}
		if slices.Contains(tags, protocol.TagDarkIPMigration) || prov.IngressMode == protocol.IngressDarkIPMigration || ev.EventType == protocol.DarkIPCatchAllEventType {
			reasons = appendUniqueStrings(reasons, protocol.TagDarkIPMigration)
			confidence = max(confidence, 95)
		}
		if slices.Contains(tags, protocol.TagWAFTraction) || prov.IngressMode == protocol.IngressWAFTraction {
			reasons = appendUniqueStrings(reasons, protocol.TagWAFTraction)
			confidence = max(confidence, 95)
		}
		if strings.HasPrefix(ev.EventType, "decoy.") && strings.TrimSpace(ev.DecoyID) != "" {
			reasons = appendUniqueStrings(reasons, "decoy-hit")
			confidence = max(confidence, 95)
		}

		if len(ev.Detections) > 0 {
			var hits []detection.Hit
			if json.Unmarshal(ev.Detections, &hits) == nil {
				for _, hit := range hits {
					sev := strings.ToLower(strings.TrimSpace(hit.Severity))
					switch sev {
					case "critical":
						reasons = appendUniqueStrings(reasons, "critical-detection")
						confidence = max(confidence, 95)
					case "high":
						reasons = appendUniqueStrings(reasons, "high-detection")
						confidence = max(confidence, 85)
					}
					mitreTechs = appendUniqueStrings(mitreTechs, detection.NormalizeTaxonomyTags(hit.MITRETechniques)...)
					engageActs = appendUniqueStrings(engageActs, detection.NormalizeTaxonomyTags(hit.EngageActivities)...)
				}
			}
		}

		if alertLvl := alertByEventID[ev.EventID]; alertLvl != "" {
			if alertLvl == "critical" {
				reasons = appendUniqueStrings(reasons, "critical-alert")
				confidence = max(confidence, 90)
			} else {
				reasons = appendUniqueStrings(reasons, "high-alert")
				confidence = max(confidence, 85)
			}
		}

		evTime := ev.Timestamp.UTC()
		if evTime.IsZero() {
			evTime = now
		}

		highConf := len(reasons) > 0
		if highConf && hasValidSrc {
			rec := attackersByAddr[srcAddr]
			if rec == nil {
				rec = &intelAttackerRecord{
					addr:         srcAddr,
					firstSeen:    evTime,
					lastSeen:     evTime,
					seenEventIDs: map[string]bool{},
				}
				attackersByAddr[srcAddr] = rec
			}
			rec.eventCount++
			if ev.EventID != "" {
				rec.seenEventIDs[ev.EventID] = true
			}
			if confidence > rec.confidence {
				rec.confidence = confidence
			}
			if evTime.Before(rec.firstSeen) {
				rec.firstSeen = evTime
			}
			if evTime.After(rec.lastSeen) {
				rec.lastSeen = evTime
			}
			rec.reasons = appendUniqueStrings(rec.reasons, reasons...)
			if svc := strings.TrimSpace(ev.Service); svc != "" {
				rec.services = appendUniqueStrings(rec.services, svc)
			}
			rec.mitreTechniques = appendUniqueStrings(rec.mitreTechniques, mitreTechs...)
			rec.engageActivities = appendUniqueStrings(rec.engageActivities, engageActs...)
		}

		artifacts := protocol.ReadArtifacts(payloadMap)
		clientFP := extractEventClientFP(payloadMap)
		if len(artifacts) > 0 || clientFP != nil {
			pendingForensics = append(pendingForensics, pendingEventForensics{
				srcAddr:     srcAddr,
				hasValidSrc: hasValidSrc,
				highConf:    highConf,
				ts:          evTime,
				service:     strings.TrimSpace(ev.Service),
				artifacts:   artifacts,
				clientFP:    clientFP,
			})
		}
	}

	// Fold standalone high/critical alerts whose underlying event was not already counted.
	for _, al := range filteredAlerts {
		if params.domainID != "" {
			alDomain := store.EffectiveDomainID(nodeDomains[al.NodeID].PrimaryDomainID)
			if alDomain != params.domainID {
				continue
			}
		}
		addr, ok := isExportableAttackerIP(al.SourceIP, guard)
		if !ok {
			continue
		}
		rec := attackersByAddr[addr]
		if rec != nil && al.EventID != "" && rec.seenEventIDs[al.EventID] {
			continue
		}
		alTime := al.CreatedAt.UTC()
		if alTime.IsZero() {
			alTime = now
		}
		if rec == nil {
			rec = &intelAttackerRecord{
				addr:         addr,
				firstSeen:    alTime,
				lastSeen:     alTime,
				seenEventIDs: map[string]bool{},
			}
			attackersByAddr[addr] = rec
		}
		rec.eventCount++
		if al.EventID != "" {
			rec.seenEventIDs[al.EventID] = true
		}
		lvl := strings.ToLower(strings.TrimSpace(al.Level))
		if lvl == "critical" {
			rec.confidence = max(rec.confidence, 90)
			rec.reasons = appendUniqueStrings(rec.reasons, "critical-alert")
		} else {
			rec.confidence = max(rec.confidence, 85)
			rec.reasons = appendUniqueStrings(rec.reasons, "high-alert")
		}
		if svc := strings.TrimSpace(al.Service); svc != "" {
			rec.services = appendUniqueStrings(rec.services, svc)
		}
		if alTime.Before(rec.firstSeen) {
			rec.firstSeen = alTime
		}
		if alTime.After(rec.lastSeen) {
			rec.lastSeen = alTime
		}
	}

	confirmedAttackers := map[netip.Addr]bool{}
	for addr, rec := range attackersByAddr {
		if rec.eventCount < params.minEvents {
			continue
		}
		slices.Sort(rec.reasons)
		slices.Sort(rec.services)
		slices.Sort(rec.mitreTechniques)
		slices.Sort(rec.engageActivities)
		result.attackers = append(result.attackers, rec)
		confirmedAttackers[addr] = true
	}
	slices.SortFunc(result.attackers, func(a, b *intelAttackerRecord) int {
		return a.addr.Compare(b.addr)
	})

	// Aggregate second-stage malware SHA-256 hashes, C2 URLs, and JA3/HASSH fingerprints.
	// Deception honeypot artifact captures and confirmed attacker fingerprints are included
	// (passive 'sense' ambient observations require high-confidence attacker confirmation).
	for _, pf := range pendingForensics {
		fromConfirmedAttacker := pf.hasValidSrc && confirmedAttackers[pf.srcAddr]
		deceptionInteraction := pf.service != "sense"
		if !pf.highConf && !fromConfirmedAttacker && !deceptionInteraction {
			continue
		}

		for _, art := range pf.artifacts {
			sha := strings.ToLower(strings.TrimSpace(art.SHA256))
			if sha256HexValidator.MatchString(sha) {
				hr := hashesBySHA[sha]
				if hr == nil {
					hr = &intelHashRecord{
						sha256:    sha,
						name:      art.Name,
						kind:      art.Kind,
						size:      art.Size,
						firstSeen: pf.ts,
						lastSeen:  pf.ts,
					}
					hashesBySHA[sha] = hr
				}
				hr.hitCount++
				if hr.name == "" && art.Name != "" {
					hr.name = art.Name
				}
				if art.Size > hr.size {
					hr.size = art.Size
				}
				if pf.service != "" {
					hr.services = appendUniqueStrings(hr.services, pf.service)
				}
				if pf.ts.Before(hr.firstSeen) {
					hr.firstSeen = pf.ts
				}
				if pf.ts.After(hr.lastSeen) {
					hr.lastSeen = pf.ts
				}
			}

			for _, rawU := range art.URLs {
				cleanURL, ok := sanitizeExportableC2URL(rawU, guard)
				if !ok {
					continue
				}
				ur := urlsByVal[cleanURL]
				if ur == nil {
					ur = &intelURLRecord{
						rawURL:    cleanURL,
						firstSeen: pf.ts,
						lastSeen:  pf.ts,
					}
					urlsByVal[cleanURL] = ur
				}
				ur.hitCount++
				if pf.service != "" {
					ur.services = appendUniqueStrings(ur.services, pf.service)
				}
				if pf.ts.Before(ur.firstSeen) {
					ur.firstSeen = pf.ts
				}
				if pf.ts.After(ur.lastSeen) {
					ur.lastSeen = pf.ts
				}
			}
		}

		if pf.clientFP != nil {
			fpKey := pf.clientFP.kind + ":" + pf.clientFP.hash
			fr := fpsByKey[fpKey]
			if fr == nil {
				fr = &intelClientFPRecord{
					kind:      pf.clientFP.kind,
					hash:      pf.clientFP.hash,
					raw:       pf.clientFP.raw,
					firstSeen: pf.ts,
					lastSeen:  pf.ts,
				}
				fpsByKey[fpKey] = fr
			}
			fr.hitCount++
			if fr.raw == "" && pf.clientFP.raw != "" {
				fr.raw = pf.clientFP.raw
			}
			if pf.service != "" {
				fr.services = appendUniqueStrings(fr.services, pf.service)
			}
			if pf.ts.Before(fr.firstSeen) {
				fr.firstSeen = pf.ts
			}
			if pf.ts.After(fr.lastSeen) {
				fr.lastSeen = pf.ts
			}
		}
	}

	for _, hr := range hashesBySHA {
		if hr.hitCount >= params.minEvents {
			slices.Sort(hr.services)
			result.hashes = append(result.hashes, hr)
		}
	}
	sort.Slice(result.hashes, func(i, j int) bool { return result.hashes[i].sha256 < result.hashes[j].sha256 })

	for _, ur := range urlsByVal {
		if ur.hitCount >= params.minEvents {
			slices.Sort(ur.services)
			result.urls = append(result.urls, ur)
		}
	}
	sort.Slice(result.urls, func(i, j int) bool { return result.urls[i].rawURL < result.urls[j].rawURL })

	for _, fr := range fpsByKey {
		if fr.hitCount >= params.minEvents {
			slices.Sort(fr.services)
			result.clientFPs = append(result.clientFPs, fr)
		}
	}
	sort.Slice(result.clientFPs, func(i, j int) bool {
		if result.clientFPs[i].kind != result.clientFPs[j].kind {
			return result.clientFPs[i].kind < result.clientFPs[j].kind
		}
		return result.clientFPs[i].hash < result.clientFPs[j].hash
	})

	return result, nil
}

func isInternalOperationalAlert(al store.Alert) bool {
	svc := strings.ToLower(strings.TrimSpace(al.Service))
	if svc == "darkip" || svc == "ingest-guard" {
		return true
	}
	return strings.HasPrefix(al.Title, "空闲 IP 冲突自动让位")
}

func (a *API) loadIntelWindowEvents(ctx context.Context, from, to time.Time) ([]store.AttackEvent, error) {
	if a.analytics != nil {
		const chunk = 500
		var cur *analytics.Cursor
		items := make([]store.AttackEvent, 0, 256)
		for len(items) < maxIntelScanEvents {
			res, err := a.analytics.List(ctx, analytics.EventFilter{
				From:       from,
				To:         to,
				CursorMode: true,
				Cursor:     cur,
				SkipTotal:  true,
				Limit:      chunk,
			})
			if err != nil {
				return nil, err
			}
			for _, raw := range res.Items {
				ev := analytics.ToAttackEvent(raw)
				normalizeEventDetections(&ev)
				items = append(items, ev)
				if len(items) >= maxIntelScanEvents {
					break
				}
			}
			if !res.HasMore || res.NextCursor == nil || len(res.Items) == 0 {
				break
			}
			cur = res.NextCursor
		}
		return items, nil
	}
	if a.db == nil {
		return nil, errors.New("database unavailable")
	}
	q := a.db.WithContext(ctx).Model(&store.AttackEvent{})
	ts, bound := sqlClock(q, "ts")
	q = q.Where(ts+" >= "+bound+" AND "+ts+" <= "+bound, from, to)
	var items []store.AttackEvent
	if err := q.Order(ts + " DESC, event_id DESC").Limit(maxIntelScanEvents).Find(&items).Error; err != nil {
		if isMissingTableError(err) {
			return nil, nil
		}
		return nil, err
	}
	for i := range items {
		normalizeEventDetections(&items[i])
	}
	return items, nil
}

type parsedClientFP struct {
	kind string
	hash string
	raw  string
}

func extractEventClientFP(payload map[string]any) *parsedClientFP {
	if len(payload) == 0 {
		return nil
	}
	rawVal, exists := payload["client_fp"]
	if !exists || rawVal == nil {
		return nil
	}
	var m map[string]any
	switch typed := rawVal.(type) {
	case map[string]any:
		m = typed
	default:
		if encoded, err := json.Marshal(typed); err == nil {
			_ = json.Unmarshal(encoded, &m)
		}
	}
	if len(m) == 0 {
		return nil
	}
	kind := strings.ToLower(strings.TrimSpace(firstNonEmptyMapString(m, "kind", "type")))
	hash := strings.ToLower(strings.TrimSpace(firstNonEmptyMapString(m, "hash", "md5", "fingerprint")))
	rawStr := strings.TrimSpace(firstNonEmptyMapString(m, "raw", "string", "canonical"))
	if kind == "" {
		if j := strings.TrimSpace(firstNonEmptyMapString(m, "ja3")); j != "" {
			kind, hash = "ja3", strings.ToLower(j)
		} else if h := strings.TrimSpace(firstNonEmptyMapString(m, "hassh")); h != "" {
			kind, hash = "hassh", strings.ToLower(h)
		}
	}
	if (kind != "ja3" && kind != "hassh") || !clientFPHashRegex.MatchString(hash) {
		return nil
	}
	if len(rawStr) > 512 {
		rawStr = protocol.TruncateUTF8Safe(rawStr, 512)
	}
	return &parsedClientFP{kind: kind, hash: hash, raw: rawStr}
}

func firstNonEmptyMapString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if s, ok := m[k].(string); ok && strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}

func sanitizeExportableC2URL(rawURL string, guard *steering.ProtectedSet) (string, bool) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" || len(trimmed) > 1024 || strings.IndexFunc(trimmed, unicode.IsControl) >= 0 {
		return "", false
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" || u.Hostname() == "" {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "http", "https", "ftp", "tftp":
	default:
		return "", false
	}
	host := u.Hostname()
	if strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".localhost") {
		return "", false
	}
	// If the URL host is an IP literal, enforce the exact same Fail-Closed Protected-IP exclusion!
	if _, parseErr := netip.ParseAddr(host); parseErr == nil {
		if _, ok := isExportableAttackerIP(host, guard); !ok {
			return "", false
		}
	}
	return trimmed, true
}

// exportThreatIntelEDL serves GET /api/v1/intel/export/edl, producing a zero-false-positive
// newline-delimited IP/CIDR External Dynamic List for perimeter firewalls.
func (a *API) exportThreatIntelEDL(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	params, ok := a.parseIntelExportParams(c)
	if !ok {
		return
	}
	guard, err := a.buildGlobalIntelProtectedGuard(c.Request.Context())
	if err != nil {
		fail(c, http.StatusServiceUnavailable, "INTEL_GUARDRAIL_UNAVAILABLE", "受保护资产安全护栏不可用，已拒绝导出以防止误封业务地址")
		return
	}
	collected, err := a.collectHighConfidenceThreatIntel(c.Request.Context(), params, guard)
	if err != nil {
		fail(c, http.StatusServiceUnavailable, "INTEL_EXPORT_UNAVAILABLE", "高置信度威胁情报查询暂不可用")
		return
	}

	var b strings.Builder
	exportedCount := 0
	for _, rec := range collected.attackers {
		// Double-verify fail-closed guardrail at serialization boundary.
		addr, exportable := isExportableAttackerIP(rec.addr.String(), guard)
		if !exportable {
			continue
		}
		if params.formatCIDR {
			bits := 128
			if addr.Is4() {
				bits = 32
			}
			b.WriteString(netip.PrefixFrom(addr, bits).String())
		} else {
			b.WriteString(addr.String())
		}
		b.WriteByte('\n')
		exportedCount++
	}

	c.Header("X-Honeynet-EDL-Count", strconv.Itoa(exportedCount))
	c.Header("X-Honeynet-Window-Hours", strconv.Itoa(params.hours))
	u := currentUser(c)
	a.recordAudit(c, u.ID, u.Username, "EXPORT", "/api/v1/intel/export/edl", map[string]any{
		"status": http.StatusOK, "count": exportedCount, "window_hours": params.hours, "format_cidr": params.formatCIDR,
	}, false)
	c.Data(http.StatusOK, "text/plain; charset=utf-8", []byte(b.String()))
}

type stixExternalReference struct {
	SourceName string `json:"source_name"`
	ExternalID string `json:"external_id,omitempty"`
}

type stixIdentity struct {
	Type          string   `json:"type"`
	SpecVersion   string   `json:"spec_version"`
	ID            string   `json:"id"`
	Created       string   `json:"created"`
	Modified      string   `json:"modified"`
	Name          string   `json:"name"`
	Description   string   `json:"description,omitempty"`
	IdentityClass string   `json:"identity_class"`
	Sectors       []string `json:"sectors,omitempty"`
}

type stixClientFPMeta struct {
	Kind string `json:"kind"`
	Hash string `json:"hash"`
	Raw  string `json:"raw,omitempty"`
}

type stixIndicator struct {
	Type               string                  `json:"type"`
	SpecVersion        string                  `json:"spec_version"`
	ID                 string                  `json:"id"`
	CreatedByRef       string                  `json:"created_by_ref"`
	Created            string                  `json:"created"`
	Modified           string                  `json:"modified"`
	Name               string                  `json:"name"`
	Description        string                  `json:"description,omitempty"`
	IndicatorTypes     []string                `json:"indicator_types"`
	Pattern            string                  `json:"pattern"`
	PatternType        string                  `json:"pattern_type"`
	PatternVersion     string                  `json:"pattern_version"`
	ValidFrom          string                  `json:"valid_from"`
	Confidence         int                     `json:"confidence,omitempty"`
	Labels             []string                `json:"labels,omitempty"`
	ExternalReferences []stixExternalReference `json:"external_references,omitempty"`
	XHoneynetClientFP  *stixClientFPMeta       `json:"x_honeynet_client_fp,omitempty"`
}

type stixBundle struct {
	Type    string `json:"type"`
	ID      string `json:"id"`
	Objects []any  `json:"objects"`
}

func stixEscapeString(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `'`, `\'`)
	return s
}

func formatSTIXTime(t time.Time) string {
	if t.IsZero() {
		t = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	}
	return t.UTC().Format(stixTimeLayout)
}

// exportThreatIntelSTIX serves GET /api/v1/intel/export/stix, producing an OASIS STIX 2.1
// JSON bundle containing deterministic Honeynet sensor identity and zero-false-positive indicators.
func (a *API) exportThreatIntelSTIX(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	params, ok := a.parseIntelExportParams(c)
	if !ok {
		return
	}
	guard, err := a.buildGlobalIntelProtectedGuard(c.Request.Context())
	if err != nil {
		fail(c, http.StatusServiceUnavailable, "INTEL_GUARDRAIL_UNAVAILABLE", "受保护资产安全护栏不可用，已拒绝导出以防止误报业务地址")
		return
	}
	collected, err := a.collectHighConfidenceThreatIntel(c.Request.Context(), params, guard)
	if err != nil {
		fail(c, http.StatusServiceUnavailable, "INTEL_EXPORT_UNAVAILABLE", "高置信度威胁情报查询暂不可用")
		return
	}

	identityID := "identity--" + stableUUID("stix-identity", "honeynet-deception-sensor")
	sensorEpoch := "2026-01-01T00:00:00.000Z"
	identity := stixIdentity{
		Type:          "identity",
		SpecVersion:   stixSpecVersion,
		ID:            identityID,
		Created:       sensorEpoch,
		Modified:      sensorEpoch,
		Name:          "Honeynet Deception Sensor",
		Description:   "Zero-false-positive deception honeynet threat intelligence producer",
		IdentityClass: "system",
		Sectors:       []string{"technology"},
	}

	objects := make([]any, 0, 1+len(collected.attackers)+len(collected.hashes)+len(collected.urls)+len(collected.clientFPs))
	objects = append(objects, identity)

	var bundleDigestSeed strings.Builder
	bundleDigestSeed.WriteString(identityID)

	// 1. High-confidence Attacker IP Indicators
	for _, rec := range collected.attackers {
		addr, exportable := isExportableAttackerIP(rec.addr.String(), guard)
		if !exportable {
			continue
		}
		scoType := "ipv4-addr"
		if addr.Is6() {
			scoType = "ipv6-addr"
		}
		pattern := fmt.Sprintf("[%s:value = '%s']", scoType, stixEscapeString(addr.String()))
		indID := "indicator--" + stableUUID("stix-indicator-ip", addr.String())
		labels := append([]string{"honeynet", "confirmed-attacker"}, rec.reasons...)
		labels = appendUniqueStrings(labels, rec.engageActivities...)

		var extRefs []stixExternalReference
		for _, tech := range rec.mitreTechniques {
			extRefs = append(extRefs, stixExternalReference{SourceName: "mitre-attack", ExternalID: tech})
		}

		desc := fmt.Sprintf("Confirmed deception attacker IP (%d qualifying events; signals: %s)", rec.eventCount, strings.Join(rec.reasons, ", "))
		if len(rec.services) > 0 {
			desc += "; target services: " + strings.Join(rec.services, ", ")
		}

		objects = append(objects, stixIndicator{
			Type:               "indicator",
			SpecVersion:        stixSpecVersion,
			ID:                 indID,
			CreatedByRef:       identityID,
			Created:            formatSTIXTime(rec.firstSeen),
			Modified:           formatSTIXTime(rec.lastSeen),
			Name:               "Confirmed Attacker IP " + addr.String(),
			Description:        desc,
			IndicatorTypes:     []string{"malicious-activity"},
			Pattern:            pattern,
			PatternType:        "stix",
			PatternVersion:     stixSpecVersion,
			ValidFrom:          formatSTIXTime(rec.firstSeen),
			Confidence:         rec.confidence,
			Labels:             labels,
			ExternalReferences: extRefs,
		})
		bundleDigestSeed.WriteByte('|')
		bundleDigestSeed.WriteString(indID)
	}

	// 2. Captured Second-Stage Malware Hash Indicators
	for _, hr := range collected.hashes {
		pattern := fmt.Sprintf("[file:hashes.'SHA-256' = '%s']", stixEscapeString(hr.sha256))
		indID := "indicator--" + stableUUID("stix-indicator-sha256", hr.sha256)
		name := "Captured Second-Stage Artifact SHA-256 " + hr.sha256[:16]
		if hr.name != "" {
			name = fmt.Sprintf("Captured Malware Artifact %s (%s)", hr.name, hr.sha256[:12])
		}
		desc := fmt.Sprintf("Second-stage payload captured in-memory by Honeynet (%s, %d bytes, %d hits)", hr.kind, hr.size, hr.hitCount)
		labels := []string{"honeynet", "second-stage-artifact", hr.kind}
		objects = append(objects, stixIndicator{
			Type:           "indicator",
			SpecVersion:    stixSpecVersion,
			ID:             indID,
			CreatedByRef:   identityID,
			Created:        formatSTIXTime(hr.firstSeen),
			Modified:       formatSTIXTime(hr.lastSeen),
			Name:           name,
			Description:    desc,
			IndicatorTypes: []string{"malicious-activity"},
			Pattern:        pattern,
			PatternType:    "stix",
			PatternVersion: stixSpecVersion,
			ValidFrom:      formatSTIXTime(hr.firstSeen),
			Confidence:     95,
			Labels:         labels,
		})
		bundleDigestSeed.WriteByte('|')
		bundleDigestSeed.WriteString(indID)
	}

	// 3. Extracted C2 Download URL Indicators
	for _, ur := range collected.urls {
		pattern := fmt.Sprintf("[url:value = '%s']", stixEscapeString(ur.rawURL))
		indID := "indicator--" + stableUUID("stix-indicator-url", ur.rawURL)
		desc := fmt.Sprintf("Second-stage C2/payload download URL extracted from attacker payload (%d hits)", ur.hitCount)
		if len(ur.services) > 0 {
			desc += "; services: " + strings.Join(ur.services, ", ")
		}
		objects = append(objects, stixIndicator{
			Type:           "indicator",
			SpecVersion:    stixSpecVersion,
			ID:             indID,
			CreatedByRef:   identityID,
			Created:        formatSTIXTime(ur.firstSeen),
			Modified:       formatSTIXTime(ur.lastSeen),
			Name:           "Extracted C2 Download URL " + protocol.TruncateUTF8Safe(ur.rawURL, 96),
			Description:    desc,
			IndicatorTypes: []string{"malicious-activity", "compromised"},
			Pattern:        pattern,
			PatternType:    "stix",
			PatternVersion: stixSpecVersion,
			ValidFrom:      formatSTIXTime(ur.firstSeen),
			Confidence:     90,
			Labels:         []string{"honeynet", "c2-url"},
		})
		bundleDigestSeed.WriteByte('|')
		bundleDigestSeed.WriteString(indID)
	}

	// 4. Observed Client Tool Fingerprint (JA3 / HASSH) Indicators
	for _, fr := range collected.clientFPs {
		proto := "tls"
		if fr.kind == "hassh" {
			proto = "ssh"
		}
		pattern := fmt.Sprintf("[network-traffic:protocols[*] = '%s' AND network-traffic:extensions.'x-client-fp'.%s = '%s']",
			proto, fr.kind, stixEscapeString(fr.hash))
		indID := "indicator--" + stableUUID("stix-indicator-client-fp", fr.kind+":"+fr.hash)
		desc := fmt.Sprintf("Observed %s client tool fingerprint %s (%d hits)", strings.ToUpper(fr.kind), fr.hash, fr.hitCount)
		if fr.raw != "" {
			desc += "; canonical: " + fr.raw
		}
		objects = append(objects, stixIndicator{
			Type:           "indicator",
			SpecVersion:    stixSpecVersion,
			ID:             indID,
			CreatedByRef:   identityID,
			Created:        formatSTIXTime(fr.firstSeen),
			Modified:       formatSTIXTime(fr.lastSeen),
			Name:           fmt.Sprintf("Observed %s Client Fingerprint %s", strings.ToUpper(fr.kind), fr.hash),
			Description:    desc,
			IndicatorTypes: []string{"attribution", "malicious-activity"},
			Pattern:        pattern,
			PatternType:    "stix",
			PatternVersion: stixSpecVersion,
			ValidFrom:      formatSTIXTime(fr.firstSeen),
			Confidence:     80,
			Labels:         []string{"honeynet", "client-fingerprint", fr.kind},
			XHoneynetClientFP: &stixClientFPMeta{
				Kind: fr.kind,
				Hash: fr.hash,
				Raw:  fr.raw,
			},
		})
		bundleDigestSeed.WriteByte('|')
		bundleDigestSeed.WriteString(indID)
	}

	bundle := stixBundle{
		Type:    "bundle",
		ID:      "bundle--" + stableUUID("stix-bundle", bundleDigestSeed.String()),
		Objects: objects,
	}
	encoded, err := json.Marshal(bundle)
	if err != nil {
		fail(c, http.StatusInternalServerError, "STIX_ENCODE_FAILED", "STIX 2.1 情报包序列化失败")
		return
	}
	u := currentUser(c)
	a.recordAudit(c, u.ID, u.Username, "EXPORT", "/api/v1/intel/export/stix", map[string]any{
		"status": http.StatusOK, "object_count": len(objects), "window_hours": params.hours,
		"attackers": len(collected.attackers), "hashes": len(collected.hashes), "urls": len(collected.urls), "client_fps": len(collected.clientFPs),
	}, false)
	c.Data(http.StatusOK, "application/stix+json; charset=utf-8", encoded)
}
