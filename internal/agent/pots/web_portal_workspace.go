package pots

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"html"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"
)

const (
	defaultWebTemplateCSP = "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'none'; form-action 'self'; frame-ancestors 'self'"

	webTemplateAuthNoticeMarker = "<!--HONEYNET_AUTH_NOTICE-->"
	webTemplateAuthNoticeZH     = `<div role="alert" style="margin:0 0 14px;padding:10px 12px;border-radius:6px;border:1px solid #fca5a5;background:#fef2f2;color:#b91c1c;font-size:13px;line-height:1.45">账号或密码错误，请核对后重新输入。</div>`
	webTemplateAuthNoticeEN     = `<div role="alert" style="margin:0 0 14px;padding:10px 12px;border-radius:6px;border:1px solid #fca5a5;background:#fef2f2;color:#b91c1c;font-size:13px;line-height:1.45">Invalid username or password. Please try again.</div>`

	portalSessionCookieName = "hn_portal_sid"
	portalSessionMaxEntries = 256
	portalSessionTTL        = 15 * time.Minute
	canarySecretHashesKey   = "canary_secret_hashes"
)

func applyWebTemplateSecurityHeaders(h http.Header) {
	if h.Get("Content-Security-Policy") == "" {
		h.Set("Content-Security-Policy", defaultWebTemplateCSP)
	}
	if h.Get("X-Content-Type-Options") == "" {
		h.Set("X-Content-Type-Options", "nosniff")
	}
}

func webAuthNoticeForHTML(raw []byte) string {
	if isChinesePortalHTML(raw) {
		return webTemplateAuthNoticeZH
	}
	return webTemplateAuthNoticeEN
}

func injectInlineAuthNotice(raw []byte) ([]byte, bool) {
	marker := []byte(webTemplateAuthNoticeMarker)
	if !bytes.Contains(raw, marker) {
		return raw, false
	}
	notice := []byte(webAuthNoticeForHTML(raw))
	return bytes.Replace(raw, marker, notice, 1), true
}

func isChinesePortalHTML(raw []byte) bool {
	head := string(raw)
	if len(head) > 1024 {
		head = head[:1024]
	}
	lower := strings.ToLower(head)
	if strings.Contains(lower, `lang="zh`) || strings.Contains(lower, `lang='zh`) || strings.Contains(lower, "lang=zh") {
		return true
	}
	for _, r := range extractHTMLTitle(string(raw)) {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

func sha256HexLower(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func parseCanarySecretHashes(config map[string]any) map[string]struct{} {
	if len(config) == 0 {
		return nil
	}
	raw, exists := config[canarySecretHashesKey]
	if !exists || raw == nil {
		return nil
	}
	hashes := make(map[string]struct{})
	add := func(s string) {
		h := strings.ToLower(strings.TrimSpace(s))
		if len(h) == 64 {
			hashes[h] = struct{}{}
		}
	}
	switch items := raw.(type) {
	case []string:
		for _, item := range items {
			add(item)
		}
	case []any:
		for _, item := range items {
			if s, ok := item.(string); ok {
				add(s)
			}
		}
	}
	if len(hashes) == 0 {
		return nil
	}
	return hashes
}

type portalSession struct {
	username  string
	createdAt time.Time
	expiresAt time.Time
}

type portalSessionStore struct {
	mu       sync.Mutex
	sessions map[string]portalSession
	now      func() time.Time
}

func newPortalSessionStore() *portalSessionStore {
	return &portalSessionStore{
		sessions: make(map[string]portalSession),
		now:      time.Now,
	}
}

func (st *portalSessionStore) create(username string) string {
	if st == nil {
		return ""
	}
	var buf [16]byte
	_, _ = rand.Read(buf[:])
	token := hex.EncodeToString(buf[:])
	now := st.now()
	user := strings.TrimSpace(username)
	if user == "" {
		user = "operator"
	}

	st.mu.Lock()
	defer st.mu.Unlock()
	for k, v := range st.sessions {
		if !now.Before(v.expiresAt) {
			delete(st.sessions, k)
		}
	}
	for len(st.sessions) >= portalSessionMaxEntries {
		var oldestKey string
		var oldestTime time.Time
		for k, v := range st.sessions {
			if oldestKey == "" || v.createdAt.Before(oldestTime) {
				oldestKey, oldestTime = k, v.createdAt
			}
		}
		if oldestKey == "" {
			break
		}
		delete(st.sessions, oldestKey)
	}
	st.sessions[token] = portalSession{
		username:  user,
		createdAt: now,
		expiresAt: now.Add(portalSessionTTL),
	}
	return token
}

func (st *portalSessionStore) lookup(token string) (portalSession, bool) {
	if st == nil || token == "" {
		return portalSession{}, false
	}
	now := st.now()
	st.mu.Lock()
	defer st.mu.Unlock()
	sess, ok := st.sessions[token]
	if !ok {
		return portalSession{}, false
	}
	if !now.Before(sess.expiresAt) {
		delete(st.sessions, token)
		return portalSession{}, false
	}
	return sess, true
}

func (st *portalSessionStore) revoke(token string) {
	if st == nil || token == "" {
		return
	}
	st.mu.Lock()
	delete(st.sessions, token)
	st.mu.Unlock()
}

func setPortalSessionCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     portalSessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(portalSessionTTL / time.Second),
	})
}

func clearPortalSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     portalSessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

type portalBrandMeta struct {
	Title      string
	Chinese    bool
	BrandColor string
}

var (
	reHTMLTitle   = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	reStyleBlock  = regexp.MustCompile(`(?is)<style[^>]*>(.*?)</style>`)
	reHexColor    = regexp.MustCompile(`#([0-9a-fA-F]{6})\b`)
	reBrandVar    = regexp.MustCompile(`(?i)(?:--(?:brand|primary|accent)[^:]*|background(?:-color)?)\s*:\s*(#[0-9a-fA-F]{6})\b`)
)

func extractHTMLTitle(doc string) string {
	m := reHTMLTitle.FindStringSubmatch(doc)
	if len(m) < 2 {
		return ""
	}
	return strings.TrimSpace(html.UnescapeString(m[1]))
}

func extractPortalBrandMeta(code string, raw []byte) portalBrandMeta {
	doc := string(raw)
	title := extractHTMLTitle(doc)
	if title == "" {
		title = code + " Console"
	}
	chinese := isChinesePortalHTML(raw)
	color := extractBrandColor(doc)
	return portalBrandMeta{
		Title:      title,
		Chinese:    chinese,
		BrandColor: color,
	}
}

func extractBrandColor(doc string) string {
	styles := reStyleBlock.FindAllStringSubmatch(doc, -1)
	var styleText strings.Builder
	for _, m := range styles {
		if len(m) > 1 {
			styleText.WriteString(m[1])
			styleText.WriteByte('\n')
		}
	}
	css := styleText.String()
	if css == "" {
		css = doc
	}
	for _, m := range reBrandVar.FindAllStringSubmatch(css, -1) {
		if len(m) > 1 && isSaturatedBrandHex(m[1]) {
			return strings.ToLower(m[1])
		}
	}
	for _, m := range reHexColor.FindAllStringSubmatch(css, -1) {
		if len(m) > 1 && isSaturatedBrandHex("#"+m[1]) {
			return "#" + strings.ToLower(m[1])
		}
	}
	return "#165dff"
}

func isSaturatedBrandHex(hexColor string) bool {
	h := strings.TrimPrefix(strings.ToLower(hexColor), "#")
	if len(h) != 6 {
		return false
	}
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != 3 {
		return false
	}
	r, g, bl := int(b[0]), int(b[1]), int(b[2])
	mx := max(r, max(g, bl))
	mn := min(r, min(g, bl))
	// Exclude near-white, near-black, and low-chroma neutral greys.
	if mx < 45 || mn > 220 || (mx-mn) < 35 {
		return false
	}
	// Avoid alert red shades used only for error banners.
	if r > 210 && g < 70 && bl < 70 {
		return false
	}
	return true
}

type workspaceTab struct {
	Key   string
	Label string
}

type workspaceRow struct {
	Col1   string
	Col2   string
	Col3   string
	Status string
}

type workspaceProfile struct {
	Tabs    []workspaceTab
	KPIs    [][2]string
	Headers [4]string
	Rows    map[string][]workspaceRow
}

func portalWorkspaceCategory(code string) string {
	switch {
	case strings.HasPrefix(code, "fw-"), strings.HasPrefix(code, "sangfor-"),
		code == "ac-sangfor", code == "cisco-vpn", code == "edr-sangfor",
		code == "gophish", code == "huorong-zd", code == "jspspy",
		code == "kelai-qll", code == "qzsec", code == "uniaccess-lr":
		return "security"
	case strings.HasPrefix(code, "oa"), code == "confluence", code == "isport", code == "jira", code == "ruoyi":
		return "oa"
	case code == "coremail", code == "exchange", code == "mailu", code == "poste", code == "zimbra":
		return "mail"
	case code == "cloudreve", code == "filebrowser", code == "nas-qnap", code == "synology-nas":
		return "storage"
	case strings.HasPrefix(code, "router-"), code == "routos":
		return "network"
	case code == "electric", code == "iot-hikcam", code == "printer-dell", code == "zhongke-kongzhi":
		return "iot"
	case code == "baota", code == "cpanel", code == "esxi", code == "gitlab",
		code == "intel-am", code == "jenkins", code == "jumpserver", code == "kibana",
		code == "nagios", code == "portainer", code == "tdp", code == "webmin", code == "zabbix":
		return "ops"
	default:
		return "web"
	}
}

func buildWorkspaceProfile(category string, zh bool) workspaceProfile {
	switch category {
	case "security":
		if zh {
			return workspaceProfile{
				Tabs:    []workspaceTab{{"overview", "安全策略"}, {"nodes", "接入会话"}, {"audit", "审计日志"}},
				KPIs:    [][2]string{{"生效策略", "48"}, {"在线隧道", "19"}, {"拦截事件 (24h)", "312"}},
				Headers: [4]string{"对象名称", "作用域 / 网段", "更新时间", "状态"},
				Rows: map[string][]workspaceRow{
					"overview": {
						{"DMZ-Ingress-Allow", "10.20.4.0/24 -> 10.20.8.0/24", "10 分钟前", "已启用"},
						{"SSL-VPN-Corp-Group", "办公终端接入组 (TLS 1.3)", "32 分钟前", "已启用"},
						{"EDR-Baseline-Guard", "核心应用集群 24 节点", "1 小时前", "正常"},
						{"East-West-Audit", "内部业务区默认观测策略", "3 小时前", "只读"},
					},
					"nodes": {
						{"vpn-gw-east-01", "10.20.4.12 · 14 活跃会话", "刚刚", "在线"},
						{"vpn-gw-west-02", "10.20.4.18 · 5 活跃会话", "2 分钟前", "在线"},
						{"edr-sensor-core", "10.20.9.30 · 心跳同步", "5 分钟前", "在线"},
					},
					"audit": {
						{"策略基线校验", "系统定时任务 · 校验通过", "15 分钟前", "成功"},
						{"证书链巡检", "网关主证书剩余 128 天", "2 小时前", "正常"},
						{"配置快照归档", "自动备份 rev-20261222", "6 小时前", "已归档"},
					},
				},
			}
		}
		return workspaceProfile{
			Tabs:    []workspaceTab{{"overview", "Policies"}, {"nodes", "Active Tunnels"}, {"audit", "Audit Log"}},
			KPIs:    [][2]string{{"Active Policies", "48"}, {"Online Tunnels", "19"}, {"Events (24h)", "312"}},
			Headers: [4]string{"Resource", "Scope / Target", "Updated", "Status"},
			Rows: map[string][]workspaceRow{
				"overview": {
					{"DMZ-Ingress-Allow", "10.20.4.0/24 -> 10.20.8.0/24", "10m ago", "Active"},
					{"SSL-VPN-Corp-Group", "Corporate Access (TLS 1.3)", "32m ago", "Active"},
					{"Endpoint-Baseline", "Core Cluster (24 nodes)", "1h ago", "Healthy"},
				},
				"nodes": {
					{"vpn-gw-east-01", "10.20.4.12 · 14 sessions", "Just now", "Online"},
					{"vpn-gw-west-02", "10.20.4.18 · 5 sessions", "2m ago", "Online"},
				},
				"audit": {
					{"Policy baseline check", "Scheduled verification", "15m ago", "Passed"},
					{"Certificate health", "Gateway cert valid 128d", "2h ago", "OK"},
				},
			},
		}
	case "oa":
		if zh {
			return workspaceProfile{
				Tabs:    []workspaceTab{{"overview", "待办审批"}, {"nodes", "公文文档"}, {"audit", "登录记录"}},
				KPIs:    [][2]string{{"待办流程", "12"}, {"本周公文", "37"}, {"在线成员", "164"}},
				Headers: [4]string{"事项 / 文档", "所属部门", "更新日期", "状态"},
				Rows: map[string][]workspaceRow{
					"overview": {
						{"2026 Q4 信息化运维预算复核", "信息中心", "今天 09:40", "待审阅"},
						{"内部系统权限季度核查清单", "安全合规部", "昨天 17:15", "流转中"},
						{"数据中心例行维护窗口通告", "基础架构部", "2 天前", "已发布"},
						{"年度供应商档案归档确认", "综合管理部", "3 天前", "已办结"},
					},
					"nodes": {
						{"信息安全管理制度汇编 v3.2.pdf", "安全合规部", "2026-12-18", "只读"},
						{"办公网变更审批流程指引.docx", "信息中心", "2026-12-12", "只读"},
						{"值班通讯录与应急响应手册.xlsx", "运维支持部", "2026-12-05", "只读"},
					},
					"audit": {
						{"门户会话建立", "Web 统一认证通道", "刚刚", "成功"},
						{"目录定时同步", "LDAP 组织架构增量同步", "1 小时前", "正常"},
					},
				},
			}
		}
		return workspaceProfile{
			Tabs:    []workspaceTab{{"overview", "Workspace"}, {"nodes", "Documents"}, {"audit", "Activity"}},
			KPIs:    [][2]string{{"Open Approvals", "12"}, {"Published Docs", "37"}, {"Active Users", "164"}},
			Headers: [4]string{"Item", "Department", "Updated", "Status"},
			Rows: map[string][]workspaceRow{
				"overview": {
					{"Q4 Infrastructure Maintenance Review", "IT Operations", "Today 09:40", "In Review"},
					{"Quarterly Access Compliance Checklist", "Security", "Yesterday", "Active"},
					{"Release Window Change Advisory", "Platform Team", "2d ago", "Published"},
				},
				"nodes": {
					{"Security-Baseline-Guide-v3.2.pdf", "Security", "2026-12-18", "Read-only"},
					{"Change-Control-Runbook.docx", "IT Operations", "2026-12-12", "Read-only"},
				},
				"audit": {
					{"Portal session initialized", "SSO Gateway", "Just now", "OK"},
					{"Directory incremental sync", "Corporate LDAP", "1h ago", "Synced"},
				},
			},
		}
	case "mail":
		if zh {
			return workspaceProfile{
				Tabs:    []workspaceTab{{"overview", "邮件队列"}, {"nodes", "域与邮箱"}, {"audit", "投递审计"}},
				KPIs:    [][2]string{{"活跃邮箱", "420"}, {"今日收发", "2,814"}, {"队列积压", "0"}},
				Headers: [4]string{"对象 / 主题", "发件域 / 节点", "时间", "状态"},
				Rows: map[string][]workspaceRow{
					"overview": {
						{"系统巡检日报 · 邮件网关运行正常", "ops-notify@corp.local", "今天 08:00", "已送达"},
						{"域内证书自动续期状态通知", "pki-bot@corp.local", "昨天 21:30", "已送达"},
						{"反垃圾规则库同步完成", "mx-relay-01.corp.local", "昨天 14:10", "已同步"},
					},
					"nodes": {
						{"corp.local", "主域 · DKIM / SPF 已启用", "正常", "活跃"},
						{"mx-relay-01.corp.local", "10.30.1.11 · TLS 1.3", "2 分钟前", "在线"},
					},
					"audit": {
						{"SMTP 投递审计", "过去 24 小时无异常退信", "10 分钟前", "正常"},
						{"IMAP 会话巡检", "连接池使用率 18%", "1 小时前", "正常"},
					},
				},
			}
		}
		return workspaceProfile{
			Tabs:    []workspaceTab{{"overview", "Mail Queue"}, {"nodes", "Domains"}, {"audit", "Relay Log"}},
			KPIs:    [][2]string{{"Mailboxes", "420"}, {"Messages (24h)", "2,814"}, {"Deferred", "0"}},
			Headers: [4]string{"Subject / Object", "Origin", "Updated", "Status"},
			Rows: map[string][]workspaceRow{
				"overview": {
					{"Daily gateway health digest", "ops-notify@corp.local", "Today 08:00", "Delivered"},
					{"TLS certificate renewal summary", "pki-bot@corp.local", "Yesterday", "Delivered"},
				},
				"nodes": {
					{"corp.local", "Primary domain · SPF/DKIM", "Verified", "Active"},
					{"mx-relay-01.corp.local", "10.30.1.11 · TLS 1.3", "2m ago", "Online"},
				},
				"audit": {
					{"Relay delivery audit", "0 bounced in 24h", "10m ago", "Healthy"},
				},
			},
		}
	case "storage":
		if zh {
			return workspaceProfile{
				Tabs:    []workspaceTab{{"overview", "共享目录"}, {"nodes", "存储池"}, {"audit", "访问日志"}},
				KPIs:    [][2]string{{"已用容量", "6.4 TB"}, {"共享卷", "8"}, {"健康磁盘", "12 / 12"}},
				Headers: [4]string{"共享卷 / 路径", "配额 / 文件数", "最后变更", "状态"},
				Rows: map[string][]workspaceRow{
					"overview": {
						{"/volume1/corp-archive", "2.1 TB · 4,120 文件", "今天 09:12", "只读"},
						{"/volume1/ops-backups", "3.2 TB · 892 文件", "今天 03:00", "已同步"},
						{"/volume2/public-docs", "480 GB · 1,540 文件", "昨天", "只读"},
					},
					"nodes": {
						{"Pool-RAID6-Main", "12 TB 总容量 · 53% 已用", "SMART 正常", "健康"},
						{"Pool-NVMe-Cache", "1.6 TB 读写缓存", "温度 34°C", "健康"},
					},
					"audit": {
						{"夜间快照创建", "snap-20261222-0300", "今天 03:00", "完成"},
						{"SMB / WebDAV 巡检", "只读策略已锁定", "2 小时前", "正常"},
					},
				},
			}
		}
		return workspaceProfile{
			Tabs:    []workspaceTab{{"overview", "Shared Volumes"}, {"nodes", "Storage Pools"}, {"audit", "Access Log"}},
			KPIs:    [][2]string{{"Used Space", "6.4 TB"}, {"Shares", "8"}, {"Healthy Disks", "12 / 12"}},
			Headers: [4]string{"Volume / Path", "Usage", "Updated", "Status"},
			Rows: map[string][]workspaceRow{
				"overview": {
					{"/volume1/corp-archive", "2.1 TB · 4,120 files", "Today 09:12", "Read-only"},
					{"/volume1/ops-backups", "3.2 TB · 892 files", "Today 03:00", "Synced"},
				},
				"nodes": {
					{"Pool-RAID6-Main", "12 TB total · 53% used", "SMART OK", "Healthy"},
				},
				"audit": {
					{"Nightly snapshot", "snap-20261222-0300", "Today 03:00", "Complete"},
				},
			},
		}
	case "network":
		if zh {
			return workspaceProfile{
				Tabs:    []workspaceTab{{"overview", "接口状态"}, {"nodes", "路由表"}, {"audit", "系统日志"}},
				KPIs:    [][2]string{{"在线接口", "6 / 8"}, {"活跃路由", "24"}, {"运行时间", "46 天"}},
				Headers: [4]string{"接口 / 前缀", "地址 / 下一跳", "速率 / 跃点", "状态"},
				Rows: map[string][]workspaceRow{
					"overview": {
						{"WAN-0 (ge0/0)", "198.51.100.2/30", "1000M 全双工", "UP"},
						{"LAN-Corp (vlan10)", "10.10.10.1/24", "1000M 全双工", "UP"},
						{"DMZ-Edge (vlan20)", "10.10.20.1/24", "1000M 全双工", "UP"},
					},
					"nodes": {
						{"0.0.0.0/0", "via 198.51.100.1 (WAN-0)", "metric 10", "生效"},
						{"10.10.0.0/16", "via 10.10.10.254 (vlan10)", "metric 20", "生效"},
					},
					"audit": {
						{"BGP / OSPF 邻居保持", "邻接关系稳定", "5 分钟前", "正常"},
						{"配置只读锁定", "当前为只读管理视图", "刚刚", "启用"},
					},
				},
			}
		}
		return workspaceProfile{
			Tabs:    []workspaceTab{{"overview", "Interfaces"}, {"nodes", "Routing Table"}, {"audit", "System Log"}},
			KPIs:    [][2]string{{"Active Ports", "6 / 8"}, {"Routes", "24"}, {"Uptime", "46d"}},
			Headers: [4]string{"Interface / Prefix", "Address / Next-Hop", "Link", "Status"},
			Rows: map[string][]workspaceRow{
				"overview": {
					{"WAN-0 (ge0/0)", "198.51.100.2/30", "1000M Full", "UP"},
					{"LAN-Corp (vlan10)", "10.10.10.1/24", "1000M Full", "UP"},
				},
				"nodes": {
					{"0.0.0.0/0", "via 198.51.100.1", "metric 10", "Active"},
				},
				"audit": {
					{"Neighbor keepalive", "Stable session", "5m ago", "OK"},
				},
			},
		}
	case "iot":
		if zh {
			return workspaceProfile{
				Tabs:    []workspaceTab{{"overview", "设备通道"}, {"nodes", "遥测点位"}, {"audit", "告警日志"}},
				KPIs:    [][2]string{{"在线终端", "16"}, {"采集通道", "32"}, {"异常告警", "0"}},
				Headers: [4]string{"通道 / 设备", "采集地址", "最近采样", "状态"},
				Rows: map[string][]workspaceRow{
					"overview": {
						{"CH-01 主入口监控单元", "10.40.2.11 · RTSP", "刚刚", "在线"},
						{"CH-02 配电室遥测节点", "10.40.2.24 · Modbus", "10 秒前", "在线"},
						{"CH-03 机房环境传感", "10.40.2.31 · 23.4°C", "15 秒前", "正常"},
					},
					"nodes": {
						{"Bus-Voltage-A", "220.4 V · 额定范围", "刚刚", "正常"},
						{"Rack-Temp-Avg", "23.4 °C · 湿度 45%", "1 分钟前", "正常"},
					},
					"audit": {
						{"固件签名校验", "固件基线完整", "1 小时前", "通过"},
					},
				},
			}
		}
		return workspaceProfile{
			Tabs:    []workspaceTab{{"overview", "Device Channels"}, {"nodes", "Telemetry"}, {"audit", "Events"}},
			KPIs:    [][2]string{{"Online Units", "16"}, {"Channels", "32"}, {"Alerts", "0"}},
			Headers: [4]string{"Channel / Unit", "Endpoint", "Last Sample", "Status"},
			Rows: map[string][]workspaceRow{
				"overview": {
					{"CH-01 Main Gate Unit", "10.40.2.11 · RTSP", "Just now", "Online"},
					{"CH-02 Telemetry Node", "10.40.2.24 · Modbus", "10s ago", "Online"},
				},
				"nodes": {
					{"Bus-Voltage-A", "220.4 V nominal", "Just now", "Normal"},
				},
				"audit": {
					{"Firmware integrity check", "Verified baseline", "1h ago", "Passed"},
				},
			},
		}
	case "ops":
		if zh {
			return workspaceProfile{
				Tabs:    []workspaceTab{{"overview", "受管节点"}, {"nodes", "运行服务"}, {"audit", "变更审计"}},
				KPIs:    [][2]string{{"在线主机", "18"}, {"运行容器", "64"}, {"CPU 均值", "21%"}},
				Headers: [4]string{"节点 / 服务", "地址 / 规格", "最近心跳", "状态"},
				Rows: map[string][]workspaceRow{
					"overview": {
						{"prod-app-01", "10.50.1.10 · 8C 32G", "5 秒前", "健康"},
						{"prod-app-02", "10.50.1.11 · 8C 32G", "6 秒前", "健康"},
						{"ci-runner-01", "10.50.3.20 · 16C 64G", "12 秒前", "空闲"},
						{"db-replica-01", "10.50.2.15 · 16C 64G", "8 秒前", "同步中"},
					},
					"nodes": {
						{"api-gateway", "v2.14.0 · 4 副本", "运行 19 天", "运行中"},
						{"worker-scheduler", "v2.14.0 · 2 副本", "运行 19 天", "运行中"},
					},
					"audit": {
						{"只读巡检快照", "监控指标采集正常", "10 分钟前", "完成"},
						{"定时备份任务", "全量配置归档完成", "今天 02:30", "成功"},
					},
				},
			}
		}
		return workspaceProfile{
			Tabs:    []workspaceTab{{"overview", "Managed Nodes"}, {"nodes", "Workloads"}, {"audit", "Audit Log"}},
			KPIs:    [][2]string{{"Online Hosts", "18"}, {"Containers", "64"}, {"Avg CPU", "21%"}},
			Headers: [4]string{"Host / Workload", "Address / Spec", "Heartbeat", "Status"},
			Rows: map[string][]workspaceRow{
				"overview": {
					{"prod-app-01", "10.50.1.10 · 8 vCPU / 32 GB", "5s ago", "Healthy"},
					{"prod-app-02", "10.50.1.11 · 8 vCPU / 32 GB", "6s ago", "Healthy"},
					{"ci-runner-01", "10.50.3.20 · 16 vCPU / 64 GB", "12s ago", "Idle"},
				},
				"nodes": {
					{"api-gateway", "v2.14.0 · 4 replicas", "Up 19d", "Running"},
					{"worker-scheduler", "v2.14.0 · 2 replicas", "Up 19d", "Running"},
				},
				"audit": {
					{"Scheduled config snapshot", "Verified backup", "Today 02:30", "Success"},
				},
			},
		}
	default:
		if zh {
			return workspaceProfile{
				Tabs:    []workspaceTab{{"overview", "应用概览"}, {"nodes", "实例与数据源"}, {"audit", "访问日志"}},
				KPIs:    [][2]string{{"已部署应用", "9"}, {"连接池活跃", "14"}, {"服务可用率", "99.98%"}},
				Headers: [4]string{"应用 / 实例", "上下文 / 端口", "更新时间", "状态"},
				Rows: map[string][]workspaceRow{
					"overview": {
						{"ROOT-Portal", "/ · 主站入口", "运行 31 天", "运行中"},
						{"corp-api-service", "/api/v2 · 业务接口", "运行 14 天", "运行中"},
						{"report-exporter", "/reports · 报表导出", "运行 14 天", "只读"},
					},
					"nodes": {
						{"jdbc/PrimaryDS", "主库只读池 · 14/64 连接", "正常", "活跃"},
						{"cache/SessionStore", "内存会话存储 · 12% 使用", "正常", "活跃"},
					},
					"audit": {
						{"管理控制台会话", "只读维护模式已启用", "刚刚", "正常"},
					},
				},
			}
		}
		return workspaceProfile{
			Tabs:    []workspaceTab{{"overview", "Applications"}, {"nodes", "Instances"}, {"audit", "Access Log"}},
			KPIs:    [][2]string{{"Deployed Apps", "9"}, {"Active Pools", "14"}, {"Availability", "99.98%"}},
			Headers: [4]string{"Application / Pool", "Context / Target", "Uptime", "Status"},
			Rows: map[string][]workspaceRow{
				"overview": {
					{"ROOT-Portal", "/ · Primary entrypoint", "Up 31d", "Running"},
					{"corp-api-service", "/api/v2 · Service tier", "Up 14d", "Running"},
					{"report-exporter", "/reports · Export worker", "Up 14d", "Read-only"},
				},
				"nodes": {
					{"jdbc/PrimaryDS", "Read-only pool · 14/64", "Healthy", "Active"},
				},
				"audit": {
					{"Admin console session", "Read-only maintenance mode", "Just now", "OK"},
				},
			},
		}
	}
}

func renderCanaryPortalWorkspace(code string, meta portalBrandMeta, username, activeTab string) string {
	category := portalWorkspaceCategory(code)
	profile := buildWorkspaceProfile(category, meta.Chinese)
	tabKey := "overview"
	for _, t := range profile.Tabs {
		if t.Key == activeTab {
			tabKey = t.Key
			break
		}
	}
	rows := profile.Rows[tabKey]
	if len(rows) == 0 {
		rows = profile.Rows["overview"]
	}

	langAttr := "en"
	badgeText := "Authenticated · Read-Only"
	logoutLabel := "Sign out"
	footerNote := "Read-only administrative console · Session expires after 15 minutes of inactivity"
	sectionHeading := "Overview"
	for _, t := range profile.Tabs {
		if t.Key == tabKey {
			sectionHeading = t.Label
			break
		}
	}
	if meta.Chinese {
		langAttr = "zh-CN"
		badgeText = "已认证 · 只读运维视图"
		logoutLabel = "退出登录"
		footerNote = "当前会话处于只读审计模式，无操作 15 分钟后自动失效"
	}

	titleEsc := html.EscapeString(meta.Title)
	userEsc := html.EscapeString(strings.TrimSpace(username))
	if userEsc == "" {
		userEsc = "operator"
	}
	brand := meta.BrandColor
	if brand == "" {
		brand = "#165dff"
	}

	var navBuf strings.Builder
	for _, t := range profile.Tabs {
		cls := "tab"
		if t.Key == tabKey {
			cls = "tab active"
		}
		fmt.Fprintf(&navBuf, `<a class="%s" href="/?tab=%s">%s</a>`, cls, html.EscapeString(t.Key), html.EscapeString(t.Label))
	}

	var kpiBuf strings.Builder
	for _, kpi := range profile.KPIs {
		fmt.Fprintf(&kpiBuf, `<div class="kpi"><span>%s</span><strong>%s</strong></div>`, html.EscapeString(kpi[0]), html.EscapeString(kpi[1]))
	}

	var rowBuf strings.Builder
	for _, row := range rows {
		fmt.Fprintf(&rowBuf, `<tr><td><strong>%s</strong></td><td>%s</td><td>%s</td><td><span class="pill">%s</span></td></tr>`,
			html.EscapeString(row.Col1),
			html.EscapeString(row.Col2),
			html.EscapeString(row.Col3),
			html.EscapeString(row.Status),
		)
	}

	return fmt.Sprintf(`<!doctype html>
<html lang="%s">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>%s</title>
<style>
*{box-sizing:border-box}
body{margin:0;background:#f3f5f8;color:#1d2129;font:14px/1.55 -apple-system,BlinkMacSystemFont,"PingFang SC","Microsoft YaHei",system-ui,sans-serif}
.topbar{background:%s;color:#fff;padding:14px 24px;display:flex;align-items:center;justify-content:space-between;gap:16px;flex-wrap:wrap;box-shadow:0 2px 10px rgba(15,23,42,.12)}
.brand{display:flex;align-items:center;gap:10px;font-size:16px;font-weight:600;letter-spacing:.2px}
.badge{font-size:12px;font-weight:500;padding:3px 9px;border-radius:999px;background:rgba(255,255,255,.18);color:#fff}
.userbar{display:flex;align-items:center;gap:12px;font-size:13px}
.logout{display:inline-block;padding:5px 12px;border-radius:6px;background:rgba(255,255,255,.16);color:#fff;text-decoration:none;border:1px solid rgba(255,255,255,.28);font-weight:500}
.logout:hover{background:rgba(255,255,255,.26)}
.shell{max-width:1040px;margin:24px auto;padding:0 20px}
.tabs{display:flex;gap:8px;margin-bottom:18px;border-bottom:1px solid #dfe5ec;padding-bottom:10px;flex-wrap:wrap}
.tab{padding:7px 14px;border-radius:6px;color:#4e5969;text-decoration:none;font-weight:500;background:#fff;border:1px solid #e5e6eb}
.tab.active{background:%s;color:#fff;border-color:%s}
.kpis{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:14px;margin-bottom:18px}
.kpi{background:#fff;border:1px solid #e5e6eb;border-radius:8px;padding:16px 18px}
.kpi span{display:block;color:#6b7280;font-size:12px;margin-bottom:6px}
.kpi strong{font-size:24px;color:%s;font-weight:650}
.panel{background:#fff;border:1px solid #e5e6eb;border-radius:8px;overflow:hidden}
.panel-head{padding:14px 18px;border-bottom:1px solid #eef0f4;display:flex;align-items:center;justify-content:space-between}
.panel-head h2{margin:0;font-size:15px;font-weight:600}
table{width:100%%;border-collapse:collapse}
th,td{padding:11px 18px;text-align:left;border-bottom:1px solid #f0f2f5;font-size:13px}
th{background:#f8fafc;color:#4e5969;font-weight:600}
tr:last-child td{border-bottom:0}
.pill{display:inline-block;padding:2px 9px;border-radius:999px;font-size:12px;background:#ecfdf3;color:#027a48;border:1px solid #abefc6}
footer{margin-top:16px;color:#6b7280;font-size:12px;text-align:right}
@media(max-width:680px){.kpis{grid-template-columns:1fr}}
</style>
</head>
<body>
<header class="topbar">
  <div class="brand"><span>%s</span><span class="badge">%s</span></div>
  <div class="userbar"><span>%s</span><a class="logout" href="/logout">%s</a></div>
</header>
<main class="shell">
  <nav class="tabs">%s</nav>
  <section class="kpis">%s</section>
  <section class="panel">
    <div class="panel-head"><h2>%s</h2></div>
    <table>
      <thead><tr><th>%s</th><th>%s</th><th>%s</th><th>%s</th></tr></thead>
      <tbody>%s</tbody>
    </table>
  </section>
  <footer>%s</footer>
</main>
</body>
</html>`,
		langAttr,
		titleEsc,
		brand,
		brand, brand,
		brand,
		titleEsc, html.EscapeString(badgeText),
		userEsc, html.EscapeString(logoutLabel),
		navBuf.String(),
		kpiBuf.String(),
		html.EscapeString(sectionHeading),
		html.EscapeString(profile.Headers[0]),
		html.EscapeString(profile.Headers[1]),
		html.EscapeString(profile.Headers[2]),
		html.EscapeString(profile.Headers[3]),
		rowBuf.String(),
		html.EscapeString(footerNote),
	)
}
