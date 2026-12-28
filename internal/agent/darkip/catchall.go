package darkip

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

const (
	// DarkIPCatchAllCapability advertises opt-in catch-all port probe responder support.
	DarkIPCatchAllCapability = "darkip.catchall"

	// DarkIPCatchAllEvent is emitted when an attacker probes an unconfigured Dark-IP port.
	DarkIPCatchAllEvent = "darkip_catchall_probe"

	// CatchAllNftTable is the isolated nftables inet table owned exclusively by Honeynet.
	CatchAllNftTable = "honeynet_darkip_catchall"

	defaultCatchAllReadTimeout   = 450 * time.Millisecond
	defaultCatchAllMaxProbeBytes = 2048
	maxCatchAllPreviewBytes      = 512
	maxTrackedUDPFlows           = 1024
	maxCatchAllConns             = 256
)

var (
	defaultCatchAllFallbackPorts    = []int{2222, 2323, 8080, 8443, 9443}
	defaultCatchAllUDPFallbackPorts = []int{53, 69, 123, 137, 161, 500, 1900, 5353, 11211, 47808}

	catchAllSSHBanners = []string{
		"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10\r\n",
		"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n",
		"SSH-2.0-OpenSSH_8.7\r\n",
		"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3\r\n",
	}
	catchAllFTPBanners = []string{
		"220 (vsFTPd 3.0.5)\r\n",
		"220 ProFTPD Server ready.\r\n",
		"220 FTP server ready\r\n",
	}
	catchAllSMTPBanners = []string{
		"220 mail ESMTP Postfix\r\n",
		"220 smtp.local ESMTP Exim 4.96\r\n",
		"220 mx-01 ESMTP Postfix (Ubuntu)\r\n",
	}
	catchAllPOP3Banners = []string{
		"+OK POP3 server ready\r\n",
		"+OK Dovecot ready.\r\n",
	}
	catchAllIMAPBanners = []string{
		"* OK [CAPABILITY IMAP4rev1] IMAP server ready\r\n",
		"* OK [CAPABILITY IMAP4rev1 SASL-IR LOGIN-REFERRALS ID ENABLE IDLE LITERAL+] Dovecot ready.\r\n",
	}
)

// CatchAllConfig controls the opt-in Dark-IP catch-all TCP + UDP probe responder.
type CatchAllConfig struct {
	Enabled          bool
	Banner           string
	BindAddress      string
	NodeSeed         string
	FallbackPorts    []int
	UDPFallbackPorts []int
	DisableUDP       bool
	ExcludedPorts    []int
	ReadTimeout      time.Duration
	MaxProbeBytes    int
}

func (c CatchAllConfig) normalizedForListen() CatchAllConfig {
	if c.MaxProbeBytes <= 0 {
		c.MaxProbeBytes = defaultCatchAllMaxProbeBytes
	}
	if c.MaxProbeBytes > 16<<10 {
		c.MaxProbeBytes = 16 << 10
	}
	if len(c.Banner) > 512 {
		c.Banner = c.Banner[:512]
	}
	return c
}

func (c CatchAllConfig) normalized() CatchAllConfig {
	c = c.normalizedForListen()
	if c.ReadTimeout <= 0 {
		c.ReadTimeout = defaultCatchAllReadTimeout
	}
	return c
}

func (c CatchAllConfig) effectiveFallbackPorts() []int {
	return filterCatchAllPorts(c.FallbackPorts, defaultCatchAllFallbackPorts, c.ExcludedPorts)
}

func (c CatchAllConfig) effectiveUDPFallbackPorts() []int {
	if c.DisableUDP {
		return nil
	}
	candidates := c.UDPFallbackPorts
	if len(candidates) == 0 && len(c.FallbackPorts) == 1 && c.FallbackPorts[0] == 0 {
		candidates = []int{0}
	}
	return filterCatchAllPorts(candidates, defaultCatchAllUDPFallbackPorts, c.ExcludedPorts)
}

func filterCatchAllPorts(explicit, defaults, excludedList []int) []int {
	excluded := make(map[int]struct{}, len(excludedList))
	for _, p := range excludedList {
		if p > 0 && p <= 65535 {
			excluded[p] = struct{}{}
		}
	}
	candidates := explicit
	if len(candidates) == 0 {
		candidates = defaults
	}
	out := make([]int, 0, len(candidates))
	seen := make(map[int]struct{}, len(candidates))
	for _, p := range candidates {
		if p < 0 || p > 65535 {
			continue
		}
		if p > 0 {
			if _, skip := excluded[p]; skip {
				continue
			}
			if _, dup := seen[p]; dup {
				continue
			}
			seen[p] = struct{}{}
		}
		out = append(out, p)
	}
	return out
}

type catchAllResponder interface {
	Reconcile(ctx context.Context, cfg CatchAllConfig, activePrefixes []netip.Prefix) ([]string, error)
	BoundPorts() []int
	BoundUDPPorts() []int
	Shutdown() error
}

// DefaultCatchAllUDPFallbackPorts returns a copy of the high-value UDP Dark-IP ports.
func DefaultCatchAllUDPFallbackPorts() []int {
	return append([]int(nil), defaultCatchAllUDPFallbackPorts...)
}

// buildCatchAllNftRuleset renders an isolated nftables ruleset strictly scoped
// to active leased Dark-IPs (`ip daddr @dark_ips` / `ip6 daddr @dark_ips6`)
// for both TCP and UDP probes. Unleased host IPs are never matched or redirected.
func buildCatchAllNftRuleset(activePrefixes []netip.Prefix, listenPort int, excludedPorts []int) string {
	return buildCatchAllNftRulesetDualStack(activePrefixes, listenPort, listenPort, listenPort, listenPort, excludedPorts)
}

func buildCatchAllNftRulesetDualStack(activePrefixes []netip.Prefix, tcp4Port, tcp6Port, udp4Port, udp6Port int, excludedPorts []int) string {
	var v4, v6 []string
	for _, pfx := range activePrefixes {
		if !pfx.IsValid() {
			continue
		}
		if pfx.Addr().Is4() {
			v4 = append(v4, pfx.Masked().String())
		} else if pfx.Addr().Is6() {
			v6 = append(v6, pfx.Masked().String())
		}
	}
	slices.Sort(v4)
	slices.Sort(v6)
	v4 = slices.Compact(v4)
	v6 = slices.Compact(v6)

	var excl []string
	seenPort := make(map[int]struct{}, len(excludedPorts))
	for _, p := range excludedPorts {
		if p > 0 && p <= 65535 {
			if _, dup := seenPort[p]; !dup {
				seenPort[p] = struct{}{}
				excl = append(excl, strconv.Itoa(p))
			}
		}
	}
	slices.Sort(excl)

	tcpPortFilter := ""
	udpPortFilter := ""
	if len(excl) > 0 {
		setExpr := "{ " + strings.Join(excl, ", ") + " } "
		tcpPortFilter = "tcp dport != " + setExpr
		udpPortFilter = "udp dport != " + setExpr
	}

	var b strings.Builder
	// Atomically replace only our isolated table inside a single `nft -f -`
	// netlink transaction so reconcile has zero packet blind gap and drops stale sets.
	fmt.Fprintf(&b, "table inet %s {}\n", CatchAllNftTable)
	fmt.Fprintf(&b, "flush table inet %s\n", CatchAllNftTable)
	fmt.Fprintf(&b, "delete table inet %s\n", CatchAllNftTable)
	fmt.Fprintf(&b, "table inet %s {\n", CatchAllNftTable)
	if len(v4) > 0 {
		fmt.Fprintf(&b, "    set dark_ips {\n")
		fmt.Fprintf(&b, "        type ipv4_addr\n")
		fmt.Fprintf(&b, "        flags interval\n")
		fmt.Fprintf(&b, "        elements = { %s }\n", strings.Join(v4, ", "))
		fmt.Fprintf(&b, "    }\n")
	}
	if len(v6) > 0 {
		fmt.Fprintf(&b, "    set dark_ips6 {\n")
		fmt.Fprintf(&b, "        type ipv6_addr\n")
		fmt.Fprintf(&b, "        flags interval\n")
		fmt.Fprintf(&b, "        elements = { %s }\n", strings.Join(v6, ", "))
		fmt.Fprintf(&b, "    }\n")
	}
	fmt.Fprintf(&b, "    chain prerouting {\n")
	fmt.Fprintf(&b, "        type filter hook prerouting priority mangle; policy accept;\n")
	if tcp4Port > 0 && len(v4) > 0 {
		fmt.Fprintf(&b, "        ip daddr @dark_ips %smeta l4proto tcp tproxy ip to 127.0.0.1:%d accept\n", tcpPortFilter, tcp4Port)
	}
	if tcp6Port > 0 && len(v6) > 0 {
		fmt.Fprintf(&b, "        ip6 daddr @dark_ips6 %smeta l4proto tcp tproxy ip6 to [::1]:%d accept\n", tcpPortFilter, tcp6Port)
	}
	if udp4Port > 0 && len(v4) > 0 {
		fmt.Fprintf(&b, "        ip daddr @dark_ips %smeta l4proto udp tproxy ip to 127.0.0.1:%d accept\n", udpPortFilter, udp4Port)
	}
	if udp6Port > 0 && len(v6) > 0 {
		fmt.Fprintf(&b, "        ip6 daddr @dark_ips6 %smeta l4proto udp tproxy ip6 to [::1]:%d accept\n", udpPortFilter, udp6Port)
	}
	fmt.Fprintf(&b, "    }\n")
	fmt.Fprintf(&b, "}\n")
	return b.String()
}

// resolveCatchAllBindHosts determines the exact socket bind host(s) for fallback
// TCP/UDP catch-all listeners without hijacking unrelated host business IPs.
func resolveCatchAllBindHosts(cfg CatchAllConfig, activePrefixes []netip.Prefix, allowFreebind bool) ([]string, []string) {
	if explicit := strings.TrimSpace(cfg.BindAddress); explicit != "" {
		return []string{explicit}, nil
	}
	var hosts []string
	var warnings []string
	hasSubnetV4 := false
	hasSubnetV6 := false
	for _, pfx := range activePrefixes {
		if !pfx.IsValid() {
			continue
		}
		if !pfx.IsSingleIP() {
			if pfx.Addr().Is4() {
				hasSubnetV4 = true
			} else {
				hasSubnetV6 = true
			}
			continue
		}
		addr := pfx.Addr().Unmap().WithZone("")
		ipStr := addr.String()
		if allowFreebind || isLocallyBoundAddr(addr) {
			if !slices.Contains(hosts, ipStr) {
				hosts = append(hosts, ipStr)
			}
		} else {
			warnings = append(warnings, fmt.Sprintf("dark-IP catch-all: leased IP %s is not bound/aliased on any local interface; bind %s/%d alias to capture probes", ipStr, ipStr, pfx.Bits()))
		}
	}
	if allowFreebind {
		if hasSubnetV4 && !slices.Contains(hosts, "0.0.0.0") {
			hosts = append(hosts, "0.0.0.0")
		}
		if hasSubnetV6 && !slices.Contains(hosts, "::") {
			hosts = append(hosts, "::")
		}
	}
	return hosts, warnings
}

func fallbackProvenanceIP(activePrefixes []netip.Prefix) string {
	if len(activePrefixes) == 1 && activePrefixes[0].IsValid() {
		return activePrefixes[0].Addr().Unmap().WithZone("").String()
	}
	return ""
}

// isLocallyBoundAddr reports whether addr is currently assigned on any up local interface.
func isLocallyBoundAddr(target netip.Addr) bool {
	target = target.Unmap().WithZone("")
	if !target.IsValid() {
		return false
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, _ := iface.Addrs()
		for _, raw := range addrs {
			if pfx, ok := netAddrToPrefix(raw); ok && pfx.Addr() == target {
				return true
			}
		}
	}
	return false
}

// hasPreboundHostAlias reports whether prefix is already configured on an up
// local interface as an exact /32 (IPv4) or /128 (IPv6) single-host alias.
func hasPreboundHostAlias(prefix netip.Prefix) bool {
	if !prefix.IsValid() || !prefix.IsSingleIP() || isReservedOrLocalAddr(prefix.Addr()) {
		return false
	}
	target := prefix.Masked()
	ifaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, _ := iface.Addrs()
		for _, raw := range addrs {
			if pfx, ok := netAddrToPrefix(raw); ok && pfx == target {
				return true
			}
		}
	}
	return false
}

// preboundLoopbackAliases returns global-unicast /32 or /128 single-host aliases
// bound on a loopback interface (e.g. macOS `ifconfig lo0 alias <dark-ip>/32`),
// excluding 127.0.0.0/8, ::1, and any non-loopback NIC address.
func preboundLoopbackAliases() map[netip.Addr]struct{} {
	out := make(map[netip.Addr]struct{})
	ifaces, err := net.Interfaces()
	if err != nil {
		return out
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback == 0 {
			continue
		}
		addrs, _ := iface.Addrs()
		for _, raw := range addrs {
			pfx, ok := netAddrToPrefix(raw)
			if !ok || !pfx.IsSingleIP() || isReservedOrLocalAddr(pfx.Addr()) {
				continue
			}
			out[pfx.Addr()] = struct{}{}
		}
	}
	return out
}

func netAddrToPrefix(raw net.Addr) (netip.Prefix, bool) {
	switch v := raw.(type) {
	case *net.IPNet:
		addr, ok := netip.AddrFromSlice(v.IP)
		if !ok {
			return netip.Prefix{}, false
		}
		addr = addr.Unmap().WithZone("")
		ones, bits := v.Mask.Size()
		if bits == 128 && addr.Is4() && ones >= 96 {
			ones -= 96
		}
		if ones <= 0 || ones > addr.BitLen() {
			return netip.Prefix{}, false
		}
		return netip.PrefixFrom(addr, ones), true
	case *net.IPAddr:
		addr, ok := netip.AddrFromSlice(v.IP)
		if !ok {
			return netip.Prefix{}, false
		}
		addr = addr.Unmap().WithZone("")
		return netip.PrefixFrom(addr, addr.BitLen()), true
	default:
		return netip.Prefix{}, false
	}
}

type udpFlowDedup struct {
	mu    sync.Mutex
	flows map[string]time.Time
}

func (d *udpFlowDedup) Reset() {
	d.mu.Lock()
	d.flows = nil
	d.mu.Unlock()
}

// AllowFirst returns true for the first UDP datagram of a 4-tuple flow within
// window, pruning expired entries so retransmissions do not flood telemetry.
func (d *udpFlowDedup) AllowFirst(src, dst protocol.Endpoint, window time.Duration) bool {
	if window <= 0 {
		window = defaultCatchAllReadTimeout
	}
	now := time.Now()
	key := fmt.Sprintf("%s:%d->%s:%d", src.IP, src.Port, dst.IP, dst.Port)

	d.mu.Lock()
	defer d.mu.Unlock()
	if d.flows == nil {
		d.flows = make(map[string]time.Time)
	}
	if until, exists := d.flows[key]; exists && now.Before(until) {
		return false
	}
	if len(d.flows) >= maxTrackedUDPFlows {
		for k, exp := range d.flows {
			if !now.Before(exp) {
				delete(d.flows, k)
			}
		}
		if len(d.flows) >= maxTrackedUDPFlows {
			clear(d.flows)
		}
	}
	d.flows[key] = now.Add(window)
	return true
}

func dispatchCatchAllConn(
	sem chan struct{},
	conn net.Conn,
	cfg CatchAllConfig,
	fallbackDarkIP string,
	lookup func(string) (protocol.Provenance, bool),
	emit func(protocol.Event),
) bool {
	if sem == nil {
		go handleCatchAllConn(conn, cfg, fallbackDarkIP, lookup, emit)
		return true
	}
	select {
	case sem <- struct{}{}:
		go func() {
			defer func() { <-sem }()
			handleCatchAllConn(conn, cfg, fallbackDarkIP, lookup, emit)
		}()
		return true
	default:
		_ = conn.Close()
		return false
	}
}

func catchAllReadTimeout(cfg CatchAllConfig) time.Duration {
	if cfg.ReadTimeout > 0 {
		return cfg.ReadTimeout
	}
	// Jitter default read timeout in [250ms, 600ms] so silent probes do not cluster on one exact delay.
	return 250*time.Millisecond + time.Duration(rand.IntN(351))*time.Millisecond
}

func pickSeededBanner(pool []string, seed string, dstPort int) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("catchall-banner-v1|%s|%d", seed, dstPort)))
	return pool[int(binary.BigEndian.Uint16(sum[0:2]))%len(pool)]
}

func defaultCatchAllReply(dstPort int, probe []byte) string {
	return defaultCatchAllReplyForSeed(dstPort, probe, "")
}

func defaultCatchAllReplyForSeed(dstPort int, probe []byte, seed string) string {
	if len(probe) == 0 {
		switch dstPort {
		case 22:
			return pickSeededBanner(catchAllSSHBanners, seed, dstPort)
		case 21:
			return pickSeededBanner(catchAllFTPBanners, seed, dstPort)
		case 25, 587:
			return pickSeededBanner(catchAllSMTPBanners, seed, dstPort)
		case 110:
			return pickSeededBanner(catchAllPOP3Banners, seed, dstPort)
		case 143:
			return pickSeededBanner(catchAllIMAPBanners, seed, dstPort)
		default:
			return ""
		}
	}
	upper := strings.ToUpper(string(probe))
	for _, verb := range []string{"GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH "} {
		if strings.HasPrefix(upper, verb) && strings.Contains(upper, "HTTP/") {
			return "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
		}
	}
	return ""
}

func handleCatchAllConn(
	conn net.Conn,
	cfg CatchAllConfig,
	fallbackDarkIP string,
	lookup func(string) (protocol.Provenance, bool),
	emit func(protocol.Event),
) {
	defer conn.Close()
	timeout := catchAllReadTimeout(cfg)
	cfg = cfg.normalized()

	src := endpointFromAddr(conn.RemoteAddr())
	dst := originalDstAddr(conn)

	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, cfg.MaxProbeBytes)
	n, _ := conn.Read(buf)
	probe := buf[:n]

	reply := cfg.Banner
	if reply == "" {
		reply = defaultCatchAllReplyForSeed(dst.Port, probe, cfg.NodeSeed)
	}
	bannerSent := false
	if reply != "" {
		_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
		if _, err := io.WriteString(conn, reply); err == nil {
			bannerSent = true
		}
	}

	emitCatchAllProbeEvent("tcp", src, dst, probe, len(probe), bannerSent, fallbackDarkIP, lookup, emit)
}

func handleCatchAllUDPProbe(
	src, dst protocol.Endpoint,
	datagram []byte,
	cfg CatchAllConfig,
	dedup *udpFlowDedup,
	fallbackDarkIP string,
	lookup func(string) (protocol.Provenance, bool),
	emit func(protocol.Event),
) {
	cfg = cfg.normalized()
	if dedup != nil && !dedup.AllowFirst(src, dst, cfg.ReadTimeout) {
		return
	}
	totalLen := len(datagram)
	captured := datagram
	if len(captured) > cfg.MaxProbeBytes {
		captured = captured[:cfg.MaxProbeBytes]
	}
	probeCopy := append([]byte(nil), captured...)
	// Never send unsolicited UDP banner responses to unverified UDP sources
	// (prevents spoofed-source UDP reflection/amplification).
	emitCatchAllProbeEvent("udp", src, dst, probeCopy, totalLen, false, fallbackDarkIP, lookup, emit)
}

func emitCatchAllProbeEvent(
	proto string,
	src, dst protocol.Endpoint,
	probe []byte,
	datagramBytes int,
	bannerSent bool,
	fallbackDarkIP string,
	lookup func(string) (protocol.Provenance, bool),
	emit func(protocol.Event),
) {
	if emit == nil {
		return
	}
	payload := map[string]any{
		"protocol":    proto,
		"dst_port":    dst.Port,
		"probe_bytes": len(probe),
		"banner_sent": bannerSent,
	}
	if datagramBytes > len(probe) {
		payload["datagram_bytes"] = datagramBytes
		payload["truncated"] = true
	}
	if len(probe) > 0 {
		payload["probe_hex"] = hex.EncodeToString(probe)
		payload["probe"] = safeCatchAllPreview(probe, maxCatchAllPreviewBytes)
		if arts := extractCatchAllArtifacts(probe); len(arts) > 0 {
			payload["artifacts"] = arts
		}
	}

	ev := protocol.NewEvent(DarkIPCatchAllEvent, src, dst, payload, "darkip", "catchall", proto)
	ev.Service = "darkip"
	if lookup != nil {
		attached := false
		if dst.IP != "" {
			if prov, ok := lookup(dst.IP); ok {
				protocol.AttachProvenance(&ev, prov)
				attached = true
			}
		}
		if !attached && fallbackDarkIP != "" {
			if prov, ok := lookup(fallbackDarkIP); ok {
				protocol.AttachProvenance(&ev, prov)
			}
		}
	}
	emit(ev)
}

func endpointFromAddr(addr net.Addr) protocol.Endpoint {
	if addr == nil {
		return protocol.Endpoint{}
	}
	host, portText, err := net.SplitHostPort(addr.String())
	if err != nil {
		return protocol.Endpoint{IP: addr.String()}
	}
	port, _ := strconv.Atoi(portText)
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if ip := net.ParseIP(host); ip != nil {
		host = ip.String()
	}
	return protocol.Endpoint{IP: host, Port: port}
}

var (
	catchAllURLRe  = regexp.MustCompile(`(?i)\b(?:https?|ftp|tftp)://[^\s"'<>` + "`" + `|;)\]]+`)
	catchAllHexRe  = regexp.MustCompile(`(?:\\x[0-9a-fA-F]{2}){8,}`)
	catchAllB64Re  = regexp.MustCompile(`(?i)(?:base64\s+(?:-d|--decode)|-(?:e|enc|encodedcommand)\s+)([A-Za-z0-9+/=_-]{16,})`)
	catchAllCronRe = regexp.MustCompile(`(?m)(?:^|\s)(?:\*(?:/\d+)?|\d+(?:-\d+)?(?:/\d+)?)\s+(?:\*(?:/\d+)?|\d+)\s+(?:\*(?:/\d+)?|\d+)\s+(?:\*(?:/\d+)?|\d+)\s+(?:\*(?:/\d+)?|\d+)\s+\S+`)
	catchAllWebRe  = regexp.MustCompile(`(?i)(?:<\?php[\s\S]{0,512}(?:eval|system|passthru|shell_exec|exec)\s*\(|<%@[\s\S]{0,256}Runtime\.getRuntime\(\)\.exec)`)
)

func extractCatchAllArtifacts(probe []byte) []map[string]any {
	text := string(probe)
	seen := make(map[string]struct{})
	var out []map[string]any

	add := func(kind, raw string, extra map[string]any) {
		if len(out) >= 16 {
			return
		}
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return
		}
		sum := sha256.Sum256([]byte(trimmed))
		digest := hex.EncodeToString(sum[:])
		key := kind + "|" + digest
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		item := map[string]any{
			"kind":     kind,
			"protocol": "darkip_catchall",
			"sha256":   digest,
			"size":     len(trimmed),
			"preview":  safeCatchAllPreview([]byte(trimmed), maxCatchAllPreviewBytes),
		}
		for k, v := range extra {
			if v != nil && v != "" {
				item[k] = v
			}
		}
		out = append(out, item)
	}

	for _, match := range catchAllURLRe.FindAllString(text, 8) {
		u := strings.TrimRight(match, ".,;:'\"")
		add("download_url", u, map[string]any{"url": u, "urls": []string{u}})
	}
	for _, sub := range catchAllB64Re.FindAllStringSubmatch(text, 8) {
		if len(sub) < 2 {
			continue
		}
		if decoded, err := base64.StdEncoding.DecodeString(sub[1]); err == nil && len(decoded) >= 8 {
			add("base64_stager", sub[1], map[string]any{
				"decoded_size":    len(decoded),
				"decoded_preview": safeCatchAllPreview(decoded, maxCatchAllPreviewBytes),
			})
		}
	}
	for _, match := range catchAllHexRe.FindAllString(text, 8) {
		add("hex_stager", match, nil)
	}
	lower := strings.ToLower(text)
	if strings.Contains(lower, "/var/spool/cron") || strings.Contains(lower, "/etc/cron") || catchAllCronRe.MatchString(text) {
		add("cron_persistence", text, nil)
	}
	if strings.Contains(lower, "authorized_keys") || strings.Contains(lower, "ssh-rsa ") || strings.Contains(lower, "ssh-ed25519 ") {
		add("authorized_keys", text, nil)
	}
	if match := catchAllWebRe.FindString(text); match != "" {
		add("webshell", match, nil)
	}
	return out
}

func safeCatchAllPreview(data []byte, maxBytes int) string {
	if !utf8.Valid(data) {
		encoded := hex.EncodeToString(data)
		if len(encoded) > maxBytes {
			return encoded[:maxBytes]
		}
		return encoded
	}
	var b strings.Builder
	b.Grow(min(len(data), maxBytes))
	for _, r := range string(data) {
		var chunk string
		switch {
		case r == '\n':
			chunk = `\n`
		case r == '\r':
			chunk = `\r`
		case r == '\t':
			chunk = `\t`
		case r < 0x20 || r == 0x7f:
			chunk = "."
		default:
			chunk = string(r)
		}
		if b.Len()+len(chunk) > maxBytes {
			break
		}
		b.WriteString(chunk)
	}
	return b.String()
}
