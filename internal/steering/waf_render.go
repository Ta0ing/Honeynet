package steering

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

const (
	FeedFormatJSON         = "json"
	FeedFormatNginxGeo     = "nginx_geo"
	FeedFormatNginxMap     = "nginx_map"
	FeedFormatOpenRestyLua = "openresty_lua"
	FeedFormatEnvoy        = "envoy"
	FeedFormatSafeLine     = "safeline"
)

// FeedLease is one candidate active lease passed to the Pull Feed renderer.
type FeedLease struct {
	LeaseID        string    `json:"lease_id"`
	AttackerIP     string    `json:"attacker_ip"`
	TargetUpstream string    `json:"target_upstream"`
	RuleID         string    `json:"rule_id,omitempty"`
	SourceWAF      string    `json:"source_waf,omitempty"`
	ExpiresAt      time.Time `json:"expires_at"`
}

// FeedInput supplies connector state and candidate leases for deterministic rendering.
type FeedInput struct {
	ConnectorID   string
	ConnectorName string
	DomainID      string
	FeedRevision  int64
	KillSwitch    bool
	GeneratedAt   time.Time
	Leases        []FeedLease
	Guard         *ProtectedSet
}

// FeedOutput contains the rendered HTTP response payload, Content-Type and ETag.
type FeedOutput struct {
	ContentType string
	ETag        string
	Body        []byte
	ActiveCount int
}

type activeFeedItem struct {
	addr  netip.Addr
	lease FeedLease
}

// RenderFeed filters expired/protected/invalid leases (and empties the set
// immediately when KillSwitch is active), then renders the requested format.
func RenderFeed(in FeedInput, format string) (FeedOutput, error) {
	format = strings.ToLower(strings.TrimSpace(format))
	if format == "" {
		format = FeedFormatJSON
	}
	now := in.GeneratedAt.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}

	valid := make([]activeFeedItem, 0, len(in.Leases))
	if !in.KillSwitch {
		seen := make(map[netip.Addr]bool, len(in.Leases))
		for _, item := range in.Leases {
			if !item.ExpiresAt.After(now) {
				continue
			}
			addr, err := ParseCanonicalHostIP(item.AttackerIP)
			if err != nil || seen[addr] {
				continue
			}
			if in.Guard != nil {
				if blocked, _ := in.Guard.CheckTraction(addr); blocked {
					continue
				}
			}
			upstream, err := ValidateUpstream(item.TargetUpstream)
			if err != nil {
				continue
			}
			seen[addr] = true
			item.AttackerIP = addr.String()
			item.TargetUpstream = upstream
			item.ExpiresAt = item.ExpiresAt.UTC().Truncate(time.Second)
			valid = append(valid, activeFeedItem{addr: addr, lease: item})
		}
	}
	slices.SortFunc(valid, func(a, b activeFeedItem) int {
		if c := a.addr.Compare(b.addr); c != 0 {
			return c
		}
		return strings.Compare(a.lease.LeaseID, b.lease.LeaseID)
	})

	// ETag incorporates revision, kill_switch, and active non-expired entries so
	// natural TTL expiration invalidates 304 caches even without a DB write.
	etagHash := sha256.New()
	fmt.Fprintf(etagHash, "v1|rev=%d|ks=%t|domain=%s\n", in.FeedRevision, in.KillSwitch, in.DomainID)
	var nextExpires *time.Time
	leasesOut := make([]FeedLease, len(valid))
	for i, entry := range valid {
		leasesOut[i] = entry.lease
		exp := entry.lease.ExpiresAt
		if nextExpires == nil || exp.Before(*nextExpires) {
			expCopy := exp
			nextExpires = &expCopy
		}
		fmt.Fprintf(etagHash, "%s|%s|%s|%d\n", entry.lease.LeaseID, entry.lease.AttackerIP, entry.lease.TargetUpstream, exp.Unix())
	}
	etag := fmt.Sprintf(`"hn-feed-%d-%s"`, in.FeedRevision, hex.EncodeToString(etagHash.Sum(nil))[:16])

	switch format {
	case FeedFormatJSON:
		doc := map[string]any{
			"version":           1,
			"connector_id":      in.ConnectorID,
			"network_domain_id": in.DomainID,
			"feed_revision":     in.FeedRevision,
			"kill_switch":       in.KillSwitch,
			"generated_at":      now,
			"next_expires_at":   nextExpires,
			"leases":            leasesOut,
		}
		body, err := json.Marshal(doc)
		return FeedOutput{ContentType: "application/json; charset=utf-8", ETag: etag, Body: body, ActiveCount: len(leasesOut)}, err

	case FeedFormatNginxGeo, FeedFormatNginxMap:
		var b strings.Builder
		fmt.Fprintf(&b, "# Honeynet WAF Traction (%s) rev=%d kill_switch=%t\n", format, in.FeedRevision, in.KillSwitch)
		b.WriteString("default \"\";\n")
		for _, item := range leasesOut {
			fmt.Fprintf(&b, "%s %q; # lease=%s exp=%s\n", item.AttackerIP, item.TargetUpstream, sanitizeToken(item.LeaseID), item.ExpiresAt.Format(time.RFC3339))
		}
		return FeedOutput{ContentType: "text/plain; charset=utf-8", ETag: etag, Body: []byte(b.String()), ActiveCount: len(leasesOut)}, nil

	case FeedFormatOpenRestyLua:
		var b strings.Builder
		fmt.Fprintf(&b, "-- Honeynet OpenResty Traction Table rev=%d\n", in.FeedRevision)
		fmt.Fprintf(&b, "return {\n  version = 1,\n  feed_revision = %d,\n  kill_switch = %t,\n  leases = {\n", in.FeedRevision, in.KillSwitch)
		for _, item := range leasesOut {
			fmt.Fprintf(&b, "    [%q] = { upstream = %q, lease_id = %q, rule_id = %q, expires_at = %d },\n",
				item.AttackerIP, item.TargetUpstream, sanitizeToken(item.LeaseID), sanitizeToken(item.RuleID), item.ExpiresAt.Unix())
		}
		b.WriteString("  }\n}\n")
		return FeedOutput{ContentType: "text/plain; charset=utf-8", ETag: etag, Body: []byte(b.String()), ActiveCount: len(leasesOut)}, nil

	case FeedFormatEnvoy:
		routes := make([]map[string]any, 0, len(leasesOut))
		for _, item := range leasesOut {
			routes = append(routes, map[string]any{
				"source_ip":       item.AttackerIP,
				"target_upstream": item.TargetUpstream,
				"lease_id":        item.LeaseID,
				"expires_at":      item.ExpiresAt,
			})
		}
		body, err := json.Marshal(map[string]any{
			"version":       1,
			"provider":      "envoy",
			"feed_revision": in.FeedRevision,
			"kill_switch":   in.KillSwitch,
			"divert_rules":  routes,
		})
		return FeedOutput{ContentType: "application/json; charset=utf-8", ETag: etag, Body: body, ActiveCount: len(leasesOut)}, err

	case FeedFormatSafeLine:
		ips := make([]string, 0, len(leasesOut))
		upstreams := make(map[string]string, len(leasesOut))
		for _, item := range leasesOut {
			ips = append(ips, item.AttackerIP)
			upstreams[item.AttackerIP] = item.TargetUpstream
		}
		body, err := json.Marshal(map[string]any{
			"version":       1,
			"provider":      "safeline",
			"feed_revision": in.FeedRevision,
			"kill_switch":   in.KillSwitch,
			"attacker_ips":  ips,
			"upstreams":     upstreams,
		})
		return FeedOutput{ContentType: "application/json; charset=utf-8", ETag: etag, Body: body, ActiveCount: len(leasesOut)}, err

	default:
		return FeedOutput{}, errors.New("不支持的牵引订阅格式")
	}
}

// SnippetInput holds non-secret connector metadata for rendering operator copy-paste snippets.
type SnippetInput struct {
	PublicURL        string
	ConnectorID      string
	ConnectorName    string
	TargetUpstream   string
	RequireSignature bool
}

// IntegrationSnippets contains ready-to-paste gateway configs with secret placeholders.
type IntegrationSnippets struct {
	OpenRestyLua string `json:"openresty_lua"`
	NginxMap     string `json:"nginx_map"`
	SafeLine     string `json:"safeline"`
	Envoy        string `json:"envoy"`
	FeedURL      string `json:"feed_url"`
	TriggerURL   string `json:"trigger_url"`
}

// RenderIntegrationSnippets generates copy-ready WAF integration templates without
// exposing persisted secrets (operators substitute their one-time revealed tokens).
func RenderIntegrationSnippets(in SnippetInput) IntegrationSnippets {
	base := strings.TrimRight(strings.TrimSpace(in.PublicURL), "/")
	if base == "" {
		base = "https://honeynet.example.invalid"
	}
	feedURL := fmt.Sprintf("%s/api/v1/integrations/waf/%s/feed", base, sanitizeToken(in.ConnectorID))
	triggerURL := fmt.Sprintf("%s/api/v1/integrations/waf/%s/trigger", base, sanitizeToken(in.ConnectorID))
	upstream := strings.TrimSpace(in.TargetUpstream)
	if upstream == "" {
		upstream = "192.0.2.10:18080"
	}
	wafName := sanitizeToken(in.ConnectorName)
	if wafName == "" {
		wafName = "openresty-waf"
	}

	openresty := fmt.Sprintf(`-- 1. http 块声明共享字典与动态上游变量 (请替换 <PULL_TOKEN> 与 <AGENT_HMAC_SECRET>)
-- lua_shared_dict honeynet_traction 10m;
-- init_worker_by_lua_block { ... 定时拉取 %s?format=json ... }

-- 2. access_by_lua_block 命中牵引租约时注入 Honeynet v1 HMAC-SHA256 签名头并切换上游
local dict = ngx.shared.honeynet_traction
local client_ip = ngx.var.remote_addr
local entry_raw = dict and dict:get(client_ip)
if entry_raw then
  local cjson = require("cjson.safe")
  local str = require("resty.string")
  local entry = cjson.decode(entry_raw)
  if entry and entry.expires_unix > ngx.time() then
    local ts = tostring(ngx.time())
    local rule_id = entry.rule_id or "waf-divert"
    local lease_id = entry.lease_id or ""
    local host = ngx.var.http_host or ngx.var.host or ""
    local payload = "v1\n" .. ts .. "\n" .. client_ip .. "\n" .. rule_id .. "\n" .. lease_id .. "\n" .. host
    local sig = str.to_hex(ngx.hmac_sha256("<AGENT_HMAC_SECRET>", payload))
    ngx.req.set_header("X-Honeynet-Traction-Client-IP", client_ip)
    ngx.req.set_header("X-Honeynet-Traction-Rule-ID", rule_id)
    ngx.req.set_header("X-Honeynet-Traction-Lease-ID", lease_id)
    ngx.req.set_header("X-Honeynet-Traction-WAF", %q)
    ngx.req.set_header("X-Honeynet-Traction-Host", host)
    ngx.req.set_header("X-Honeynet-Traction-URI", ngx.var.request_uri or "/")
    ngx.req.set_header("X-Honeynet-Traction-TS", ts)
    ngx.req.set_header("X-Honeynet-Traction-Sig", sig)
    ngx.var.honeynet_upstream = entry.upstream or %q
  end
end`, feedURL, wafName, upstream)

	nginxMap := fmt.Sprintf(`# 1. 定时拉取牵引映射表并平滑重载 Nginx (请替换 <PULL_TOKEN>)
# curl -fsSL -H "Authorization: Bearer <PULL_TOKEN>" "%s?format=nginx_map" -o /etc/nginx/honeynet_traction.map && nginx -s reload

map $remote_addr $honeynet_divert_upstream {
    include /etc/nginx/honeynet_traction.map;
}

server {
    set $backend_pool "real_business_upstream";
    if ($honeynet_divert_upstream != "") {
        set $backend_pool $honeynet_divert_upstream;
    }
    location / {
        proxy_set_header X-Honeynet-Traction-Client-IP $remote_addr;
        proxy_set_header X-Honeynet-Traction-Host $http_host;
        proxy_set_header X-Honeynet-Traction-URI $request_uri;
        proxy_pass http://$backend_pool;
    }
}`, feedURL)

	safeline := fmt.Sprintf(`# SafeLine (雷池) 联动接入指引
# 1. 告警触发牵引 Webhook (HMAC-SHA256: timestamp + "\n" + idempotency_key + "\n" + raw_body)
#    POST %s
#    Headers: Idempotency-Key, X-Honeynet-Timestamp, X-Honeynet-Signature (sha256=<hex>)
# 2. 动态牵引源订阅 (Authorization: Bearer <PULL_TOKEN>)
#    GET %s?format=safeline
# 3. 牵引目标蜜罐上游: %s`, triggerURL, feedURL, upstream)

	envoy := fmt.Sprintf(`# Envoy 动态牵引订阅与 Lua Header 签名指引
# 订阅端点: GET %s?format=envoy (Authorization: Bearer <PULL_TOKEN>)
# 命中 divert_rules 时路由至 cluster honeynet_deception_pot (%s)，并附加 X-Honeynet-Traction-* 请求头。`, feedURL, upstream)

	return IntegrationSnippets{
		OpenRestyLua: openresty,
		NginxMap:     nginxMap,
		SafeLine:     safeline,
		Envoy:        envoy,
		FeedURL:      feedURL,
		TriggerURL:   triggerURL,
	}
}

func sanitizeToken(value string) string {
	return strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			return r
		}
		return -1
	}, value)
}
