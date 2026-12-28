package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	aimodule "github.com/honeynet/honeynet/internal/ai"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/analytics"
	"github.com/honeynet/honeynet/internal/store"
	"github.com/honeynet/honeynet/internal/vault"
)

type aiRecentEventsTool struct{ analytics analytics.Store }

func (aiRecentEventsTool) Name() string { return "recent_security_events" }
func (aiRecentEventsTool) Description() string {
	return "按时间范围、节点和攻击来源查询最近安全事件；返回归一化元数据，不返回原始请求包或凭据"
}
func (t aiRecentEventsTool) Execute(ctx context.Context, raw json.RawMessage) (any, error) {
	if t.analytics == nil {
		return nil, errors.New("安全事件分析存储尚未启用")
	}
	input := struct {
		SourceIP string `json:"source_ip"`
		NodeID   string `json:"node_id"`
		Hours    int    `json:"hours"`
		Limit    int    `json:"limit"`
	}{Hours: 24, Limit: 25}
	if len(raw) > 0 && string(raw) != "null" {
		if err := json.Unmarshal(raw, &input); err != nil {
			return nil, errors.New("invalid recent events tool input")
		}
	}
	input.SourceIP, input.NodeID = strings.TrimSpace(input.SourceIP), strings.TrimSpace(input.NodeID)
	if input.SourceIP != "" && net.ParseIP(input.SourceIP) == nil {
		return nil, errors.New("source_ip must be a valid IPv4 or IPv6 address")
	}
	if len(input.NodeID) > 64 {
		return nil, errors.New("node_id is too long")
	}
	if input.Hours < 1 || input.Hours > 24*30 {
		return nil, errors.New("hours must be between 1 and 720")
	}
	if input.Limit < 1 || input.Limit > 100 {
		return nil, errors.New("limit must be between 1 and 100")
	}
	page, err := t.analytics.List(ctx, analytics.EventFilter{
		ExactSourceIP: input.SourceIP, NodeID: input.NodeID, From: time.Now().Add(-time.Duration(input.Hours) * time.Hour),
		To: time.Now(), Limit: input.Limit, CursorMode: true,
	})
	if err != nil {
		return nil, err
	}
	items := make([]map[string]any, 0, len(page.Items))
	for _, event := range page.Items {
		items = append(items, map[string]any{
			"event_id": event.EventID, "time": event.EventTime, "node_id": event.NodeID, "service": event.Service,
			"event_type": event.EventType, "source_ip": event.SourceIP, "target_ip": event.TargetIP,
			"target_port": event.TargetPort, "geo": event.Geo, "asn": event.ASN, "detections": event.Detections,
		})
	}
	return map[string]any{"items": items, "returned": len(items), "has_more": page.HasMore}, nil
}

type aiAttackerEvidenceTool struct{ analytics analytics.Store }

func (aiAttackerEvidenceTool) Name() string { return "attacker_timeline" }
func (aiAttackerEvidenceTool) Description() string {
	return "按IPv4或IPv6攻击来源聚合首次/最近活动、服务偏好和事件类型，不返回凭据或原始报文"
}
func (t aiAttackerEvidenceTool) Execute(ctx context.Context, raw json.RawMessage) (any, error) {
	if t.analytics == nil {
		return nil, errors.New("安全事件分析存储尚未启用")
	}
	var input struct {
		SourceIP string `json:"source_ip"`
		Days     int    `json:"days"`
	}
	input.Days = 30
	if err := json.Unmarshal(raw, &input); err != nil {
		return nil, errors.New("invalid attacker timeline tool input")
	}
	input.SourceIP = strings.TrimSpace(input.SourceIP)
	if net.ParseIP(input.SourceIP) == nil {
		return nil, errors.New("source_ip must be a valid IPv4 or IPv6 address")
	}
	if input.Days < 1 || input.Days > 365 {
		return nil, errors.New("days must be between 1 and 365")
	}
	evidence, err := t.analytics.AttackerEvidence(ctx, input.SourceIP, time.Now().AddDate(0, 0, -input.Days), time.Now(), 50)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"source_ip": evidence.SourceIP, "geo": evidence.Geo, "asn": evidence.ASN, "count": evidence.Count,
		"first_seen": evidence.FirstSeen, "last_seen": evidence.LastSeen, "services": evidence.Services,
		"event_types": evidence.EventTypes,
	}, nil
}

type aiRuleSummaryTool struct{ api *API }

func (aiRuleSummaryTool) Name() string { return "detection_rule_summary" }
func (aiRuleSummaryTool) Description() string {
	return "读取当前启用检测规则的名称、级别、来源和版本摘要，用于解释规则命中"
}
func (t aiRuleSummaryTool) Execute(ctx context.Context, raw json.RawMessage) (any, error) {
	var input struct {
		RuleKey string `json:"rule_key"`
	}
	if len(raw) > 0 && string(raw) != "null" {
		if err := json.Unmarshal(raw, &input); err != nil {
			return nil, errors.New("invalid rule summary tool input")
		}
	}
	input.RuleKey = strings.TrimSpace(input.RuleKey)
	if len(input.RuleKey) > 160 {
		return nil, errors.New("rule_key is too long")
	}
	query := t.api.db.WithContext(ctx).Model(&store.DetectionRule{}).Where("enabled = ?", true)
	if input.RuleKey != "" {
		query = query.Where("rule_key = ?", input.RuleKey)
	}
	var rules []store.DetectionRule
	if err := query.Order("revision DESC").Limit(100).Find(&rules).Error; err != nil {
		return nil, fmt.Errorf("query detection rules: %w", err)
	}
	items := make([]map[string]any, 0, len(rules))
	for _, rule := range rules {
		items = append(items, map[string]any{"rule_key": rule.RuleKey, "name": rule.Name, "severity": rule.Severity, "source": rule.Source, "revision_text": fmt.Sprint(rule.Revision)})
	}
	return map[string]any{"items": items, "count": len(items)}, nil
}

type aiCanaryCausalChainTool struct{ api *API }

func (aiCanaryCausalChainTool) Name() string { return "get_canary_causal_chain" }
func (aiCanaryCausalChainTool) Description() string {
	return "读取追踪令牌的脱敏因果链（泄露源节点 -> 诱饵路径 -> 横向攻击 IP -> 目标蜜罐），不包含任何凭据或哈希原文"
}
func (t aiCanaryCausalChainTool) Execute(ctx context.Context, raw json.RawMessage) (any, error) {
	return t.api.queryCanaryCausalChain(ctx, "", raw)
}

func (a *API) queryCanaryCausalChain(ctx context.Context, forcedDomain string, raw json.RawMessage) (any, error) {
	var in struct {
		BreadcrumbID string `json:"breadcrumb_id"`
		DomainID     string `json:"domain_id"`
	}
	if len(raw) > 0 && string(raw) != "null" {
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, errors.New("invalid canary causal chain input")
		}
	}
	db := a.db.WithContext(ctx)
	if !dbHasTable(db, &store.CanaryBreadcrumb{}) {
		return map[string]any{"breadcrumbs": []any{}, "count": 0}, nil
	}
	domID := strings.TrimSpace(forcedDomain)
	if domID == "" && strings.TrimSpace(in.DomainID) != "" {
		domID = store.EffectiveDomainID(in.DomainID)
	}
	q := db.Model(&store.CanaryBreadcrumb{})
	if domID != "" {
		q = q.Where("domain_id = ?", domID)
	}
	if bcID := strings.TrimSpace(in.BreadcrumbID); bcID != "" {
		q = q.Where("id = ?", bcID)
	}
	var rows []store.CanaryBreadcrumb
	if err := q.Order("last_triggered_at DESC, created_at DESC").Limit(50).Find(&rows).Error; err != nil {
		return nil, err
	}
	items := make([]map[string]any, 0, len(rows))
	for _, bc := range rows {
		// Strictly redact any secret hashes, NTLM/MySQL hashes, or private key material.
		items = append(items, map[string]any{
			"breadcrumb_id":     bc.ID,
			"name":              bc.Name,
			"token_kind":        bc.TokenKind,
			"status":            bc.Status,
			"network_domain_id": store.EffectiveDomainID(bc.DomainID),
			"source_node_id":    bc.SourceNodeID,
			"source_node_name":  bc.SourceNodeName,
			"source_ip":         bc.SourceIP,
			"decoy_id":          bc.DecoyID,
			"deployed_path":     bc.DeployedPath,
			"target_pot_id":     bc.TargetPotID,
			"target_service":    bc.TargetService,
			"hit_count":         bc.HitCount,
			"last_attacker_ip":  bc.LastAttackerIP,
			"last_triggered_at": bc.LastTriggeredAt,
			"last_event_id":     bc.LastEventID,
		})
	}
	return map[string]any{"breadcrumbs": items, "count": len(items)}, nil
}

type aiArtifactSummaryTool struct{ api *API }

func (aiArtifactSummaryTool) Name() string { return "inspect_artifact_summary" }
func (aiArtifactSummaryTool) Description() string {
	return "按 SHA-256、类型或关键词查询二阶段载荷与 HNVAULT1 样本/PCAP 的脱敏摘要元数据（不返回样本字节）"
}
func (t aiArtifactSummaryTool) Execute(ctx context.Context, raw json.RawMessage) (any, error) {
	return t.api.queryArtifactSummary(ctx, "", raw)
}

func (a *API) queryArtifactSummary(ctx context.Context, forcedDomain string, raw json.RawMessage) (any, error) {
	in := struct {
		SHA256 string `json:"sha256"`
		Kind   string `json:"kind"`
		Query  string `json:"q"`
		Limit  int    `json:"limit"`
	}{Limit: 25}
	if len(raw) > 0 && string(raw) != "null" {
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, errors.New("invalid artifact summary input")
		}
	}
	if in.Limit < 1 || in.Limit > 100 {
		in.Limit = 25
	}
	shaFilter := strings.ToLower(strings.TrimSpace(in.SHA256))
	kindFilter := strings.ToLower(strings.TrimSpace(in.Kind))
	kw := strings.ToLower(strings.TrimSpace(in.Query))

	nodeDomain := map[string]string{}
	if forcedDomain != "" && a.db != nil && dbHasTable(a.db, &store.Node{}) {
		var nodes []store.Node
		_ = a.db.WithContext(ctx).Unscoped().Select("id", "primary_domain_id").Find(&nodes).Error
		for _, n := range nodes {
			nodeDomain[n.ID] = store.EffectiveDomainID(n.PrimaryDomainID)
		}
	}
	items := make([]map[string]any, 0)
	seen := map[string]bool{}
	if a.vault != nil {
		if listed, err := a.vault.List(ctx); err == nil {
			for _, obj := range listed {
				hdr, hErr := a.vault.InspectHeader(ctx, obj.SHA256)
				if hErr != nil {
					continue
				}
				sha := strings.ToLower(firstNonEmptyString(hdr.OriginalSHA256, obj.SHA256))
				if forcedDomain != "" && hdr.FirstNodeID != "" && nodeDomain[hdr.FirstNodeID] != "" && nodeDomain[hdr.FirstNodeID] != forcedDomain {
					continue
				}
				kind := "malware_sample"
				if hdr.ArtifactKind == vault.ArtifactKindPCAP {
					kind = "pcap_slice"
				}
				if shaFilter != "" && sha != shaFilter {
					continue
				}
				if kindFilter != "" && !artifactMatchesKindFilter(kind, kindFilter) {
					continue
				}
				if kw != "" && !strings.Contains(strings.ToLower(sha+" "+kind+" "+hdr.DetectedMIME), kw) {
					continue
				}
				seen[sha] = true
				items = append(items, map[string]any{
					"sha256":          sha,
					"kind":            kind,
					"size":            hdr.OriginalSize,
					"content_type":    hdr.DetectedMIME,
					"first_node_id":   hdr.FirstNodeID,
					"first_event_id":  hdr.FirstEventID,
					"captured_at":     time.Unix(hdr.CapturedAtUnix, 0).UTC(),
					"vault_stored":    true,
					"download_access": "admin_only_confirm_inert",
				})
				if len(items) >= in.Limit {
					break
				}
			}
		}
	}
	if len(items) < in.Limit {
		events, _ := a.loadRecentEventsForInspection(ctx, time.Time{}, time.Time{}, 300)
		for _, ev := range events {
			if forcedDomain != "" {
				_, dID, _, _ := extractEventProvenance(ev, eventNodeView{PrimaryDomainID: nodeDomain[ev.NodeID]}, nil, true)
				if dID != forcedDomain {
					continue
				}
			}
			var pm map[string]any
			if len(ev.Payload) == 0 || json.Unmarshal(ev.Payload, &pm) != nil {
				continue
			}
			for _, art := range protocol.ReadArtifacts(pm) {
				if shaFilter != "" && strings.ToLower(art.SHA256) != shaFilter {
					continue
				}
				if kindFilter != "" && !artifactMatchesKindFilter(art.Kind, kindFilter) {
					continue
				}
				if kw != "" && !strings.Contains(strings.ToLower(art.Name+" "+art.SHA256+" "+strings.Join(art.URLs, " ")), kw) {
					continue
				}
				if art.SHA256 != "" && seen[strings.ToLower(art.SHA256)] {
					continue
				}
				if art.SHA256 != "" {
					seen[strings.ToLower(art.SHA256)] = true
				}
				items = append(items, map[string]any{
					"sha256":          art.SHA256,
					"kind":            art.Kind,
					"name":            art.Name,
					"size":            art.Size,
					"content_type":    art.ContentType,
					"sample_event_id": ev.EventID,
					"service":         ev.Service,
					"vault_stored":    false,
				})
				if len(items) >= in.Limit {
					break
				}
			}
			if len(items) >= in.Limit {
				break
			}
		}
	}
	return map[string]any{"items": items, "count": len(items)}, nil
}

type aiSteeringPostureTool struct{ api *API }

func (aiSteeringPostureTool) Name() string { return "get_steering_and_response_posture" }
func (aiSteeringPostureTool) Description() string {
	return "读取当前网络域的流量牵引、Dark-IP、BGP 对等体状态及主动响应租约/策略摘要（不含密钥与密码）"
}
func (t aiSteeringPostureTool) Execute(ctx context.Context, raw json.RawMessage) (any, error) {
	return t.api.querySteeringAndResponsePosture(ctx, "", raw)
}

func (a *API) querySteeringAndResponsePosture(ctx context.Context, forcedDomain string, raw json.RawMessage) (any, error) {
	var in struct {
		DomainID string `json:"domain_id"`
	}
	if len(raw) > 0 && string(raw) != "null" {
		_ = json.Unmarshal(raw, &in)
	}
	domID := strings.TrimSpace(forcedDomain)
	if domID == "" && strings.TrimSpace(in.DomainID) != "" {
		domID = store.EffectiveDomainID(in.DomainID)
	}
	db := a.db.WithContext(ctx)
	var darkActive, tractionActive, responseActive, policyEnabled int64
	responseByAction := map[string]int64{}
	if dbHasTable(db, &store.DarkIPLease{}) {
		q := db.Model(&store.DarkIPLease{}).Where("active_slot IS NOT NULL")
		if domID != "" {
			q = q.Where("domain_id = ?", domID)
		}
		_ = q.Count(&darkActive).Error
	}
	if dbHasTable(db, &store.TractionLease{}) {
		q := db.Model(&store.TractionLease{}).Where("active_slot IS NOT NULL")
		if domID != "" {
			q = q.Where("domain_id = ?", domID)
		}
		_ = q.Count(&tractionActive).Error
	}
	if dbHasTable(db, &store.ResponseLease{}) {
		expireDueResponseLeases(db, time.Now().UTC())
		q := db.Model(&store.ResponseLease{}).Where("active_slot IS NOT NULL")
		if domID != "" {
			q = q.Where("network_domain_id = ?", domID)
		}
		_ = q.Count(&responseActive).Error
		var rows []struct {
			Action string
			Cnt    int64
		}
		_ = q.Select("action, COUNT(*) AS cnt").Group("action").Scan(&rows).Error
		for _, r := range rows {
			responseByAction[r.Action] = r.Cnt
		}
	}
	if dbHasTable(db, &store.ResponsePolicy{}) {
		q := db.Model(&store.ResponsePolicy{}).Where("enabled = ?", true)
		if domID != "" {
			q = q.Where("network_domain_id = '' OR network_domain_id = ?", domID)
		}
		_ = q.Count(&policyEnabled).Error
	}
	bgpPeers := make([]map[string]any, 0)
	if dbHasTable(db, &store.BGPPeer{}) {
		q := db.Model(&store.BGPPeer{})
		if domID != "" {
			q = q.Where("domain_id = ?", domID)
		}
		var peers []store.BGPPeer
		_ = q.Order("created_at DESC").Limit(50).Find(&peers).Error
		for _, p := range peers {
			state := "idle"
			announced := 0
			if a.bgp != nil {
				if snap, ok := a.bgp.Status(p.ID); ok {
					state = snap.SessionState
					announced = snap.AnnouncedCount
				}
			}
			// Never include MD5Password.
			bgpPeers = append(bgpPeers, map[string]any{
				"peer_id":           p.ID,
				"name":              p.Name,
				"network_domain_id": store.EffectiveDomainID(p.DomainID),
				"peer_ip":           p.PeerIP,
				"peer_asn":          p.PeerASN,
				"enabled":           p.Enabled,
				"session_state":     state,
				"announced_count":   announced,
			})
		}
	}
	var edgeNodeCount int64
	if dbHasTable(db, &store.Node{}) && dbHasColumn(db, &store.Node{}, "role") {
		q := db.Model(&store.Node{}).Where("role IN ?", []string{protocol.AgentRoleEdgeLite, protocol.AgentRoleSandbox})
		if domID != "" {
			q = q.Where("primary_domain_id = ?", domID)
		}
		_ = q.Count(&edgeNodeCount).Error
	}
	_ = slices.Sort[[]string]
	return map[string]any{
		"network_domain_id":        domID,
		"active_darkip_leases":     darkActive,
		"active_traction_leases":   tractionActive,
		"active_response_leases":   responseActive,
		"response_by_action":       responseByAction,
		"enabled_response_policies": policyEnabled,
		"bgp_peers":                bgpPeers,
		"edge_and_sandbox_nodes":   edgeNodeCount,
		"observed_at":              time.Now().UTC(),
	}, nil
}

func (a *API) newAIAgent() (*aimodule.Agent, error) {
	tools := []aimodule.Tool{
		aiRuleSummaryTool{api: a},
		aiCanaryCausalChainTool{api: a},
		aiArtifactSummaryTool{api: a},
		aiSteeringPostureTool{api: a},
	}
	if a.analytics != nil {
		tools = append(tools, aiRecentEventsTool{analytics: a.analytics}, aiAttackerEvidenceTool{analytics: a.analytics})
	}
	return aimodule.NewAgent(a.ai, tools...)
}
