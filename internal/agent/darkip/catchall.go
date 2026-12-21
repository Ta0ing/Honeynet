package darkip

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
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

	defaultCatchAllReadTimeout   = 2 * time.Second
	defaultCatchAllMaxProbeBytes = 2048
	maxCatchAllPreviewBytes      = 512
)

var defaultCatchAllFallbackPorts = []int{2222, 2323, 8080, 8443, 9443, 31337}

// CatchAllConfig controls the opt-in Dark-IP catch-all TCP probe responder.
type CatchAllConfig struct {
	Enabled       bool
	Banner        string
	BindAddress   string
	FallbackPorts []int
	ExcludedPorts []int
	ReadTimeout   time.Duration
	MaxProbeBytes int
}

func (c CatchAllConfig) normalized() CatchAllConfig {
	if c.ReadTimeout <= 0 {
		c.ReadTimeout = defaultCatchAllReadTimeout
	}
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

func (c CatchAllConfig) effectiveFallbackPorts() []int {
	excluded := make(map[int]struct{}, len(c.ExcludedPorts))
	for _, p := range c.ExcludedPorts {
		if p > 0 && p <= 65535 {
			excluded[p] = struct{}{}
		}
	}
	candidates := c.FallbackPorts
	if len(candidates) == 0 {
		candidates = defaultCatchAllFallbackPorts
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
	Shutdown() error
}

// buildCatchAllNftRuleset renders an isolated nftables ruleset strictly scoped
// to active leased Dark-IPs (`ip daddr @dark_ips` / `ip6 daddr @dark_ips6`).
// Unleased host IPs are never matched or redirected.
func buildCatchAllNftRuleset(activePrefixes []netip.Prefix, listenPort int, excludedPorts []int) string {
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

	portFilter := ""
	if len(excl) > 0 {
		portFilter = "tcp dport != { " + strings.Join(excl, ", ") + " } "
	}

	var b strings.Builder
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
	if len(v4) > 0 {
		fmt.Fprintf(&b, "        ip daddr @dark_ips %smeta l4proto tcp tproxy ip to 127.0.0.1:%d accept\n", portFilter, listenPort)
	}
	if len(v6) > 0 {
		fmt.Fprintf(&b, "        ip6 daddr @dark_ips6 %smeta l4proto tcp tproxy ip6 to [::1]:%d accept\n", portFilter, listenPort)
	}
	fmt.Fprintf(&b, "    }\n")
	fmt.Fprintf(&b, "}\n")
	return b.String()
}

func handleCatchAllConn(
	conn net.Conn,
	cfg CatchAllConfig,
	lookup func(string) (protocol.Provenance, bool),
	emit func(protocol.Event),
) {
	defer conn.Close()
	cfg = cfg.normalized()

	src := endpointFromAddr(conn.RemoteAddr())
	dst := originalDstAddr(conn)

	_ = conn.SetReadDeadline(time.Now().Add(cfg.ReadTimeout))
	buf := make([]byte, cfg.MaxProbeBytes)
	n, _ := io.ReadFull(conn, buf)
	probe := buf[:n]

	bannerSent := false
	if cfg.Banner != "" {
		_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
		if _, err := io.WriteString(conn, cfg.Banner); err == nil {
			bannerSent = true
		}
	}

	if emit == nil {
		return
	}

	payload := map[string]any{
		"dst_port":    dst.Port,
		"probe_bytes": len(probe),
		"banner_sent": bannerSent,
	}
	if len(probe) > 0 {
		payload["probe_hex"] = hex.EncodeToString(probe)
		payload["probe"] = safeCatchAllPreview(probe, maxCatchAllPreviewBytes)
		if arts := extractCatchAllArtifacts(probe); len(arts) > 0 {
			payload["artifacts"] = arts
		}
	}

	ev := protocol.NewEvent(DarkIPCatchAllEvent, src, dst, payload, "darkip", "catchall")
	ev.Service = "darkip"
	if lookup != nil && dst.IP != "" {
		if prov, ok := lookup(dst.IP); ok {
			protocol.AttachProvenance(&ev, prov)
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
