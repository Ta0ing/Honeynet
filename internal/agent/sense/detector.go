package sense

import (
	"container/list"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

const (
	maxSessions           = 4096
	maxCooldowns          = 8192
	stackHintMaxPerSecond = 64
	stackHintDebounce     = 10 * time.Second
)

type Probe struct {
	Protocol   string
	SourceIP   string
	SourcePort int
	DestIP     string
	DestPort   int
	IPTTL      int
	TCPWindow  int
	MSS        int
	StackHint  string
}

type Detection struct {
	Probe
	FirstSeen     time.Time
	LastSeen      time.Time
	DistinctPorts int
	Attempts      int
	Ports         []int
}

type scanSession struct {
	key         string
	elem        *list.Element
	first, last time.Time
	ports       map[int]struct{}
	attempts    int
	probe       Probe
}

type cooldownEntry struct {
	key   string
	elem  *list.Element
	until time.Time
}

type Detector struct {
	config            protocol.SenseConfig
	excluded          map[int]struct{}
	ignored           []*net.IPNet
	controlPairs      map[string]map[int]struct{}
	sessions          map[string]*scanSession
	sessionOrder      *list.List
	cooldowns         map[string]*cooldownEntry
	cooldownOrder     *list.List
	lastCleanup       time.Time
	stackHintWindowAt time.Time
	stackHintCount    int
	stackHintSeen     map[string]time.Time
	recordStackHintFn func(ip, hint string)
}

func NewDetector(config protocol.SenseConfig) (*Detector, error) {
	normalized, err := NormalizeConfig(config)
	if err != nil {
		return nil, err
	}
	detector := &Detector{
		config:            normalized,
		excluded:          map[int]struct{}{},
		controlPairs:      map[string]map[int]struct{}{},
		sessions:          map[string]*scanSession{},
		sessionOrder:      list.New(),
		cooldowns:         map[string]*cooldownEntry{},
		cooldownOrder:     list.New(),
		stackHintSeen:     map[string]time.Time{},
		recordStackHintFn: protocol.RecordStackHint,
	}
	for _, port := range normalized.ExcludedPorts {
		detector.excluded[port] = struct{}{}
	}
	for _, raw := range normalized.IgnoredCIDRs {
		_, network, _ := net.ParseCIDR(raw)
		detector.ignored = append(detector.ignored, network)
	}
	return detector, nil
}

// NewDetectorWithControlEndpoints constructs a Detector that merges control
// endpoints into IgnoredCIDRs/ExcludedPorts and registers exact (IP, Port)
// pairs so control-plane heartbeats, relays, BGP sessions, and edge_lite
// tunnels never trigger port.scan false positives.
func NewDetectorWithControlEndpoints(config protocol.SenseConfig, endpoints PlatformControlEndpoints) (*Detector, error) {
	merged, err := MergeControlEndpoints(config, endpoints)
	if err != nil {
		return nil, err
	}
	detector, err := NewDetector(merged)
	if err != nil {
		return nil, err
	}
	addPair := func(raw string, defaultPort int) {
		host, port := parseControlEndpoint(raw)
		if port <= 0 || port > 65535 {
			port = defaultPort
		}
		if port <= 0 || port > 65535 {
			return
		}
		addr, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(host), "[]"))
		if err != nil || !addr.IsValid() || addr.Is4In6() {
			return
		}
		canonical := addr.Unmap().WithZone("").String()
		ports := detector.controlPairs[canonical]
		if ports == nil {
			ports = make(map[int]struct{})
			detector.controlPairs[canonical] = ports
		}
		ports[port] = struct{}{}
	}
	for _, rawURL := range endpoints.ServerURLs {
		trimmed := strings.TrimSpace(rawURL)
		if trimmed == "" {
			continue
		}
		if idx := strings.Index(trimmed, "://"); idx > 0 {
			rest := trimmed[idx+3:]
			if slash := strings.IndexByte(rest, '/'); slash >= 0 {
				rest = rest[:slash]
			}
			addPair(rest, 0)
		} else {
			addPair(trimmed, 0)
		}
	}
	for _, relay := range endpoints.RelayEndpoints {
		addPair(relay, 0)
	}
	for _, peer := range endpoints.BGPPeerIPs {
		if len(endpoints.BGPPorts) == 0 {
			addPair(peer, 179)
		} else {
			for _, p := range endpoints.BGPPorts {
				addPair(peer, p)
			}
		}
	}
	for _, tunnel := range endpoints.EdgeTunnelAddrs {
		addPair(tunnel, 0)
	}
	return detector, nil
}

func (d *Detector) Observe(now time.Time, probe Probe) *Detection {
	sourceIP := net.ParseIP(strings.TrimSpace(probe.SourceIP))
	if probe.DestPort < 1 || probe.DestPort > 65535 || sourceIP == nil {
		return nil
	}
	probe.SourceIP = sourceIP.String()
	if strings.TrimSpace(probe.DestIP) != "" {
		destIP := net.ParseIP(strings.TrimSpace(probe.DestIP))
		if destIP == nil {
			return nil
		}
		probe.DestIP = destIP.String()
	}
	if probe.Protocol == "tcp" && !d.config.TCPEnabled || probe.Protocol == "udp" && !d.config.UDPEnabled {
		return nil
	}
	if probe.Protocol != "tcp" && probe.Protocol != "udp" {
		return nil
	}
	if _, excluded := d.excluded[probe.DestPort]; excluded || d.ignoredSource(probe.SourceIP) || d.isControlPair(probe) {
		return nil
	}
	if probe.Protocol == "tcp" && probe.StackHint != "" && !sourceIP.IsUnspecified() && !sourceIP.IsMulticast() {
		d.recordStackHintGuarded(now, probe.SourceIP, probe.StackHint, false)
	}
	d.cleanup(now)
	key := probe.Protocol + "|" + probe.SourceIP + "|" + probe.DestIP
	if entry := d.cooldowns[key]; entry != nil {
		if now.Before(entry.until) {
			d.cooldownOrder.MoveToFront(entry.elem)
			return nil
		}
		d.deleteCooldown(entry)
	}
	session := d.sessions[key]
	window := time.Duration(d.config.WindowSeconds) * time.Second
	if session == nil || now.Sub(session.first) > window || now.Sub(session.last) > window {
		if session != nil {
			d.deleteSession(session)
		}
		if len(d.sessions) >= maxSessions {
			d.evictOldestSession()
		}
		session = &scanSession{key: key, first: now, ports: map[int]struct{}{}, probe: probe}
		session.elem = d.sessionOrder.PushFront(session)
		d.sessions[key] = session
	} else {
		d.sessionOrder.MoveToFront(session.elem)
	}
	session.last = now
	session.attempts++
	if probe.IPTTL == 0 {
		probe.IPTTL = session.probe.IPTTL
	}
	if probe.TCPWindow == 0 {
		probe.TCPWindow = session.probe.TCPWindow
	}
	if probe.MSS == 0 {
		probe.MSS = session.probe.MSS
	}
	if probe.StackHint == "" {
		probe.StackHint = session.probe.StackHint
	}
	session.probe = probe
	session.ports[probe.DestPort] = struct{}{}
	if len(session.ports) < d.config.DistinctPorts {
		return nil
	}
	ports := make([]int, 0, len(session.ports))
	for port := range session.ports {
		ports = append(ports, port)
	}
	sort.Ints(ports)
	detection := &Detection{
		Probe: session.probe, FirstSeen: session.first, LastSeen: session.last,
		DistinctPorts: len(ports), Attempts: session.attempts, Ports: ports,
	}
	if detection.Protocol == "tcp" && detection.StackHint != "" && !sourceIP.IsUnspecified() && !sourceIP.IsMulticast() {
		d.recordStackHintGuarded(now, detection.SourceIP, detection.StackHint, true)
	}
	d.deleteSession(session)
	d.setCooldown(key, now.Add(time.Duration(d.config.CooldownSeconds)*time.Second))
	return detection
}

// BuildDetectionPayload constructs the telemetry payload for a passive port.scan
// event, attaching passive L3/L4 TCP SYN stack fingerprint traits when observed.
func BuildDetectionPayload(detection Detection) map[string]any {
	payload := map[string]any{
		"mode":           "passive",
		"protocol":       detection.Protocol,
		"ports":          detection.Ports,
		"distinct_ports": detection.DistinctPorts,
		"attempts":       detection.Attempts,
		"first_seen":     detection.FirstSeen.Unix(),
		"last_seen":      detection.LastSeen.Unix(),
	}
	if detection.IPTTL > 0 {
		payload["ip_ttl"] = detection.IPTTL
	}
	if detection.Protocol == "tcp" {
		if detection.TCPWindow > 0 {
			payload["tcp_window"] = detection.TCPWindow
		}
		if detection.MSS > 0 {
			payload["mss"] = detection.MSS
		}
		if detection.StackHint != "" {
			payload["stack_hint"] = detection.StackHint
		}
	}
	return payload
}

func (d *Detector) isControlPair(probe Probe) bool {
	if len(d.controlPairs) == 0 {
		return false
	}
	if ports := d.controlPairs[probe.SourceIP]; ports != nil && probe.SourcePort > 0 {
		if _, ok := ports[probe.SourcePort]; ok {
			return true
		}
	}
	if probe.DestIP != "" {
		if ports := d.controlPairs[probe.DestIP]; ports != nil && probe.DestPort > 0 {
			if _, ok := ports[probe.DestPort]; ok {
				return true
			}
		}
	}
	return false
}

func (d *Detector) ignoredSource(value string) bool {
	ip := net.ParseIP(value)
	for _, network := range d.ignored {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

func (d *Detector) recordStackHintGuarded(now time.Time, ip, hint string, confirmed bool) {
	if d.recordStackHintFn == nil {
		return
	}
	if d.stackHintWindowAt.IsZero() || now.Sub(d.stackHintWindowAt) >= time.Second || now.Before(d.stackHintWindowAt) {
		d.stackHintWindowAt = now
		d.stackHintCount = 0
	}
	if !confirmed {
		if last, seen := d.stackHintSeen[ip]; seen && now.Sub(last) < stackHintDebounce {
			return
		}
		if d.stackHintCount >= stackHintMaxPerSecond {
			return
		}
	} else if d.stackHintCount >= stackHintMaxPerSecond*4 {
		return
	}
	if len(d.stackHintSeen) >= maxSessions {
		for k, ts := range d.stackHintSeen {
			if now.Sub(ts) >= stackHintDebounce {
				delete(d.stackHintSeen, k)
			}
		}
		if len(d.stackHintSeen) >= maxSessions {
			clear(d.stackHintSeen)
		}
	}
	d.stackHintSeen[ip] = now
	d.stackHintCount++
	d.recordStackHintFn(ip, hint)
}

func (d *Detector) deleteSession(session *scanSession) {
	if session == nil {
		return
	}
	if session.elem != nil {
		d.sessionOrder.Remove(session.elem)
		session.elem = nil
	}
	delete(d.sessions, session.key)
}

func (d *Detector) evictOldestSession() {
	back := d.sessionOrder.Back()
	if back == nil {
		return
	}
	d.deleteSession(back.Value.(*scanSession))
}

func (d *Detector) deleteCooldown(entry *cooldownEntry) {
	if entry == nil {
		return
	}
	if entry.elem != nil {
		d.cooldownOrder.Remove(entry.elem)
		entry.elem = nil
	}
	delete(d.cooldowns, entry.key)
}

func (d *Detector) setCooldown(key string, until time.Time) {
	if existing := d.cooldowns[key]; existing != nil {
		existing.until = until
		d.cooldownOrder.MoveToFront(existing.elem)
		return
	}
	if len(d.cooldowns) >= maxCooldowns {
		if back := d.cooldownOrder.Back(); back != nil {
			d.deleteCooldown(back.Value.(*cooldownEntry))
		}
	}
	entry := &cooldownEntry{key: key, until: until}
	entry.elem = d.cooldownOrder.PushFront(entry)
	d.cooldowns[key] = entry
}

func (d *Detector) cleanup(now time.Time) {
	if !d.lastCleanup.IsZero() && now.Sub(d.lastCleanup) < 30*time.Second {
		return
	}
	d.lastCleanup = now
	maxAge := time.Duration(d.config.WindowSeconds+d.config.CooldownSeconds) * time.Second
	for _, session := range d.sessions {
		if now.Sub(session.last) > maxAge {
			d.deleteSession(session)
		}
	}
	for _, entry := range d.cooldowns {
		if !now.Before(entry.until) {
			d.deleteCooldown(entry)
		}
	}
	for ip, ts := range d.stackHintSeen {
		if now.Sub(ts) >= stackHintDebounce {
			delete(d.stackHintSeen, ip)
		}
	}
}
