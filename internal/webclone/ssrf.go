package webclone

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

const (
	// DefaultMaxRedirects bounds same-origin redirect following.
	DefaultMaxRedirects = 3
)

var (
	// ErrSSRFBlocked indicates a target IP, scheme, or redirect violated SSRF policy.
	ErrSSRFBlocked = errors.New("webclone: target blocked by SSRF policy")

	alwaysBlockedPrefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),          // unspecified / "this" network
		netip.MustParsePrefix("127.0.0.0/8"),        // IPv4 loopback
		netip.MustParsePrefix("169.254.0.0/16"),     // IPv4 link-local & cloud metadata
		netip.MustParsePrefix("100.100.100.200/32"), // Alibaba Cloud ECS IMDS
		netip.MustParsePrefix("192.0.0.192/32"),     // Oracle Cloud / legacy metadata
		netip.MustParsePrefix("224.0.0.0/4"),        // IPv4 multicast
		netip.MustParsePrefix("::/128"),             // IPv6 unspecified
		netip.MustParsePrefix("::1/128"),            // IPv6 loopback
		netip.MustParsePrefix("fd00:ec2::254/128"),  // AWS EC2 IPv6 IMDS
		netip.MustParsePrefix("fe80::/10"),          // IPv6 link-local
		netip.MustParsePrefix("ff00::/8"),           // IPv6 multicast
	}
)

// SSRFConfig defines the allowlist and denylist enforced post-DNS inside net.Dialer.Control.
type SSRFConfig struct {
	AllowedCIDRs    []netip.Prefix
	AllowSpecificIP *netip.Addr
	BlockedCIDRs    []netip.Prefix
	Timeout         time.Duration
	MaxRedirects    int
}

// ValidateTargetURL checks that rawURL uses http or https, carries no userinfo,
// and contains no control characters.
func ValidateTargetURL(rawURL string) (*url.URL, error) {
	if strings.ContainsAny(rawURL, "\x00\r\n") {
		return nil, fmt.Errorf("%w: control character in URL", ErrSSRFBlocked)
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, fmt.Errorf("%w: invalid URL: %v", ErrSSRFBlocked, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("%w: unsupported scheme %q", ErrSSRFBlocked, u.Scheme)
	}
	if u.Host == "" || u.Hostname() == "" {
		return nil, fmt.Errorf("%w: missing host", ErrSSRFBlocked)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%w: userinfo in URL is disallowed", ErrSSRFBlocked)
	}
	return u, nil
}

// ValidateTargetIP enforces hard SSRF denylists (loopback, metadata, link-local,
// multicast, unspecified, caller BlockedCIDRs) and requires the resolved IP to
// match either AllowSpecificIP or one of AllowedCIDRs.
func ValidateTargetIP(addr netip.Addr, cfg SSRFConfig) error {
	if !addr.IsValid() {
		return fmt.Errorf("%w: invalid target IP", ErrSSRFBlocked)
	}
	addr = addr.Unmap().WithZone("")

	for _, p := range alwaysBlockedPrefixes {
		if p.Contains(addr) {
			return fmt.Errorf("%w: reserved/metadata IP %s", ErrSSRFBlocked, addr)
		}
	}
	if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return fmt.Errorf("%w: disallowed IP class %s", ErrSSRFBlocked, addr)
	}
	for _, p := range cfg.BlockedCIDRs {
		if p.Masked().Contains(addr) {
			return fmt.Errorf("%w: caller-blocked management CIDR %s contains %s", ErrSSRFBlocked, p, addr)
		}
	}

	if cfg.AllowSpecificIP != nil && cfg.AllowSpecificIP.IsValid() {
		if cfg.AllowSpecificIP.Unmap() == addr {
			return nil
		}
	}
	for _, p := range cfg.AllowedCIDRs {
		if p.Masked().Contains(addr) {
			return nil
		}
	}
	return fmt.Errorf("%w: target IP %s is not inside authorized AllowedCIDRs", ErrSSRFBlocked, addr)
}

// SameOrigin returns true when both URLs share identical scheme, lowercased
// hostname, and effective TCP port.
func SameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	sa := strings.ToLower(a.Scheme)
	sb := strings.ToLower(b.Scheme)
	if sa != sb {
		return false
	}
	if !strings.EqualFold(a.Hostname(), b.Hostname()) {
		return false
	}
	return effectivePort(a) == effectivePort(b)
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	return "80"
}

// NewHardenedHTTPClient constructs an *http.Client that enforces post-DNS IP
// validation inside net.Dialer.Control (blocking DNS rebinding, loopback, cloud
// metadata, link-local, multicast, unspecified, and caller management CIDRs) and
// prohibits cross-origin redirects. Environment proxies are disabled.
func NewHardenedHTTPClient(cfg SSRFConfig) *http.Client {
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	maxRedirects := cfg.MaxRedirects
	if maxRedirects <= 0 {
		maxRedirects = DefaultMaxRedirects
	}

	dialer := &net.Dialer{
		Timeout:   min(cfg.Timeout, 10*time.Second),
		KeepAlive: 0,
		Control: func(network, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return fmt.Errorf("%w: invalid dial address %q", ErrSSRFBlocked, address)
			}
			addr, err := netip.ParseAddr(host)
			if err != nil {
				return fmt.Errorf("%w: unparseable resolved IP %q", ErrSSRFBlocked, host)
			}
			return ValidateTargetIP(addr, cfg)
		},
	}

	transport := &http.Transport{
		Proxy:                 nil, // Never allow HTTP_PROXY / ALL_PROXY bypass.
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     false,
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   min(cfg.Timeout, 10*time.Second),
		ResponseHeaderTimeout: cfg.Timeout,
		MaxIdleConns:          0,
	}

	return &http.Client{
		Timeout:   cfg.Timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > maxRedirects {
				return fmt.Errorf("%w: exceeded max %d redirects", ErrSSRFBlocked, maxRedirects)
			}
			if _, err := ValidateTargetURL(req.URL.String()); err != nil {
				return err
			}
			if !SameOrigin(via[0].URL, req.URL) {
				return fmt.Errorf("%w: cross-origin redirect from %s to %s denied", ErrSSRFBlocked, via[0].URL.Host, req.URL.Host)
			}
			return nil
		},
	}
}
