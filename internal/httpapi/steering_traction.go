package httpapi

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/alerting"
	"github.com/honeynet/honeynet/internal/analytics"
	"github.com/honeynet/honeynet/internal/cryptoenv"
	"github.com/honeynet/honeynet/internal/detection"
	"github.com/honeynet/honeynet/internal/steering"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/datatypes"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"gorm.io/gorm/logger"
)

var (
	tractionConnectorKinds = []string{"openresty", "nginx", "safeline", "envoy", "generic_waf"}
	tractionSyncModes      = []string{"pull", "push", "dual"}
	tractionTriggerSources = []string{"waf_webhook", "internal_detection", "both"}

	errSteeringConflict = errors.New("steering resource revision conflict")
	errProtectedAddress = errors.New("address is protected by guardrails")
	errKillSwitchActive = errors.New("traction kill switch is active")
	errDigestMismatch   = errors.New("command digest mismatch")
)

const (
	minTractionTTLSeconds = 60
	maxTractionTTLSeconds = 7 * 24 * 3600
)

type tractionConnectorSecrets struct {
	PushURL         string `json:"push_url,omitempty"`
	PullTokenHash   string `json:"pull_token_hash,omitempty"`
	InboundSecret   string `json:"inbound_secret,omitempty"`
	AgentHMACSecret string `json:"agent_hmac_secret,omitempty"`
}

type tractionMatchConditions struct {
	MinSeverity    string   `json:"min_severity,omitempty"`
	EventTypes     []string `json:"event_types,omitempty"`
	RuleKeys       []string `json:"rule_keys,omitempty"`
	Threshold      int      `json:"threshold"`
	WindowSeconds  int      `json:"window_seconds"`
	WAFAttackTypes []string `json:"waf_attack_types,omitempty"`
}

func (a *API) steeringRoutes(authed *gin.RouterGroup) {
	st := authed.Group("/steering")
	st.GET("/summary", a.steeringSummary)
	st.GET("/deliveries", a.listSteeringDeliveries)
	st.POST("/deliveries/:id/retry", requireRoles("admin", "operator"), a.retrySteeringDelivery)

	tr := st.Group("/traction")
	tr.GET("/connectors", a.listTractionConnectors)
	tr.POST("/connectors", requireRoles("admin"), limitRequestBody(32<<10), a.createTractionConnector)
	tr.PUT("/connectors/:id", requireRoles("admin"), limitRequestBody(32<<10), a.updateTractionConnector)
	tr.DELETE("/connectors/:id", requireRoles("admin"), a.deleteTractionConnector)
	tr.POST("/connectors/:id/rotate-secrets", requireRoles("admin"), a.rotateTractionConnectorSecrets)
	tr.POST("/connectors/:id/rotate-token", requireRoles("admin"), a.rotateTractionConnectorSecrets)
	tr.POST("/connectors/:id/test", requireRoles("admin"), a.testTractionConnector)
	tr.GET("/connectors/:id/snippets", requireRoles("admin", "operator"), a.getTractionConnectorSnippets)

	tr.GET("/policies", a.listTractionPolicies)
	tr.POST("/policies", requireRoles("admin"), limitRequestBody(32<<10), a.createTractionPolicy)
	tr.PUT("/policies/:id", requireRoles("admin"), limitRequestBody(32<<10), a.updateTractionPolicy)
	tr.DELETE("/policies/:id", requireRoles("admin"), a.deleteTractionPolicy)

	tr.GET("/leases", a.listTractionLeases)
	tr.POST("/leases", requireRoles("admin", "operator"), limitRequestBody(16<<10), a.createManualTractionLease)
	tr.POST("/leases/:id/revoke", requireRoles("admin", "operator"), limitRequestBody(8<<10), a.revokeTractionLease)
	tr.POST("/kill-switch", requireRoles("admin", "operator"), limitRequestBody(8<<10), a.toggleTractionKillSwitch)

	a.darkIPRoutes(st)
	a.bgpRoutes(st)
}

func (a *API) resolveSteeringEndpoint(connectorType, connectorID string) (bool, string, string, error) {
	switch connectorType {
	case steering.ConnectorTypeTraction:
		var item store.TractionConnector
		if err := a.db.First(&item, "id = ?", connectorID).Error; err != nil {
			return false, "", "", err
		}
		secrets, decErr := a.decodeTractionSecrets(item.Config)
		if decErr != nil {
			return false, "", "", decErr
		}
		enabled := item.Enabled && (item.SyncMode == "push" || item.SyncMode == "dual") && secrets.PushURL != ""
		return enabled, secrets.PushURL, secrets.InboundSecret, nil
	case steering.ConnectorTypeNetDevice:
		var item store.NetworkDevice
		if err := a.db.First(&item, "id = ?", connectorID).Error; err != nil {
			return false, "", "", err
		}
		secrets, decErr := a.decodeNetDeviceSecrets(item.Config)
		if decErr != nil {
			return false, "", "", decErr
		}
		enabled := item.Enabled && item.ConnectorMode == "webhook" && secrets.URL != ""
		return enabled, secrets.URL, secrets.Secret, nil
	default:
		return false, "", "", gorm.ErrRecordNotFound
	}
}

func decodeTractionSecrets(raw datatypes.JSON) tractionConnectorSecrets {
	var out tractionConnectorSecrets
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}

func (a *API) encodeTractionSecrets(s tractionConnectorSecrets) (datatypes.JSON, error) {
	raw, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	key, hasKey := a.envelopeKey()
	if !hasKey {
		return datatypes.JSON(raw), nil
	}
	enc, err := cryptoenv.EncryptJSONFields(key, raw, "push_url", "inbound_secret", "agent_hmac_secret")
	if err != nil {
		return nil, err
	}
	return datatypes.JSON(enc), nil
}

func (a *API) decryptTractionConfigBytes(raw []byte) ([]byte, error) {
	key, hasKey := a.envelopeKey()
	if !hasKey || len(raw) == 0 {
		return raw, nil
	}
	return cryptoenv.DecryptJSONFields(key, raw, "push_url", "inbound_secret", "agent_hmac_secret")
}

func (a *API) decodeTractionSecrets(raw datatypes.JSON) (tractionConnectorSecrets, error) {
	plain, err := a.decryptTractionConfigBytes(raw)
	if err != nil {
		return tractionConnectorSecrets{}, err
	}
	return decodeTractionSecrets(datatypes.JSON(plain)), nil
}

func generateSteeringSecret() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func hashBearerToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func queryDomainFilter(c *gin.Context) string {
	if v := strings.TrimSpace(c.Query("network_domain_id")); v != "" {
		return store.EffectiveDomainID(v)
	}
	if v := strings.TrimSpace(c.Query("domain_id")); v != "" {
		return store.EffectiveDomainID(v)
	}
	return ""
}

func expireDueTractionLeases(db *gorm.DB, now time.Time) {
	if db == nil || !dbHasTable(db, &store.TractionLease{}) {
		return
	}
	expCol, expBound := sqlClock(db, "expires_at")
	_ = db.Model(&store.TractionLease{}).
		Where("status = ? AND active_slot IS NOT NULL AND "+expCol+" <= "+expBound, "active", now.UTC()).
		Updates(map[string]any{"status": "expired", "active_slot": nil}).Error
}

func expireDueDarkIPLeasesAffected(db *gorm.DB, now time.Time) (nodeIDs, domainIDs []string) {
	if db == nil || !dbHasTable(db, &store.DarkIPLease{}) {
		return nil, nil
	}
	now = now.UTC()
	expCol, expBound := sqlClock(db, "expires_at")
	var due []struct {
		TargetNodeID string
		DomainID     string
	}
	_ = db.Model(&store.DarkIPLease{}).
		Select("target_node_id, domain_id").
		Where("active_slot IS NOT NULL AND expires_at IS NOT NULL AND "+expCol+" <= "+expBound, now).
		Scan(&due).Error
	if len(due) == 0 {
		return nil, nil
	}
	res := db.Model(&store.DarkIPLease{}).
		Where("active_slot IS NOT NULL AND expires_at IS NOT NULL AND "+expCol+" <= "+expBound, now).
		Updates(map[string]any{"status": "expired", "active_slot": nil})
	if res.Error != nil || res.RowsAffected == 0 {
		return nil, nil
	}
	seenNodes := make(map[string]struct{}, len(due))
	seenDomains := make(map[string]struct{}, len(due))
	for _, r := range due {
		if nid := strings.TrimSpace(r.TargetNodeID); nid != "" {
			if _, ok := seenNodes[nid]; !ok {
				seenNodes[nid] = struct{}{}
				nodeIDs = append(nodeIDs, nid)
			}
		}
		dID := store.EffectiveDomainID(r.DomainID)
		if _, ok := seenDomains[dID]; !ok {
			seenDomains[dID] = struct{}{}
			domainIDs = append(domainIDs, dID)
		}
	}
	return nodeIDs, domainIDs
}

func expireDueDarkIPLeases(db *gorm.DB, now time.Time) {
	_, _ = expireDueDarkIPLeasesAffected(db, now)
}

func (a *API) sweepExpiredLeases(ctx context.Context, now time.Time) {
	if a == nil || a.db == nil {
		return
	}
	db := a.db.WithContext(ctx)
	respNodes := expireDueResponseLeasesAffected(db, now)
	darkNodes, darkDomains := expireDueDarkIPLeasesAffected(db, now)
	expireDueTractionLeases(db, now)
	expireDueCanaryBreadcrumbs(db, now)
	if a.agents != nil {
		for _, nodeID := range respNodes {
			_ = a.agents.SendResponseApply(nodeID)
		}
		for _, nodeID := range darkNodes {
			_ = a.agents.SendDarkIPApply(nodeID)
		}
	}
	for _, domainID := range darkDomains {
		a.reconcileDomainBGPPeers(domainID)
	}
}

func (a *API) steeringSummary(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	now := time.Now().UTC().Truncate(time.Millisecond)
	db := a.db.WithContext(c.Request.Context())
	_ = store.EnsureDefaultNetworkDomain(db)
	expireDueTractionLeases(db, now)
	expireDueDarkIPLeases(db, now)

	count := func(model any, where string, args ...any) int64 {
		var n int64
		q := db.Model(model)
		if where != "" {
			q = q.Where(where, args...)
		}
		if err := q.Count(&n).Error; err != nil && !isMissingTableError(err) {
			return 0
		}
		return n
	}

	domains := count(&store.NetworkDomain{}, "")
	if domains == 0 {
		domains = 1
	}
	ok(c, gin.H{
		"network_domains": domains,
		"traction": gin.H{
			"enabled_connectors":     count(&store.TractionConnector{}, "enabled = ?", true),
			"kill_switch_connectors": count(&store.TractionConnector{}, "kill_switch = ?", true),
			"enabled_policies":       count(&store.TractionPolicy{}, "enabled = ?", true),
			"active_leases":          count(&store.TractionLease{}, "status = ? AND active_slot IS NOT NULL", "active"),
		},
		"dark_ip": gin.H{
			"enabled_devices":         count(&store.NetworkDevice{}, "enabled = ?", true),
			"candidate_leases":        count(&store.DarkIPLease{}, "status = ? AND active_slot IS NOT NULL", "candidate"),
			"active_leases":           count(&store.DarkIPLease{}, "status = ? AND active_slot IS NOT NULL", "active"),
			"conflict_yielded_leases": count(&store.DarkIPLease{}, "status = ?", "conflict_yielded"),
		},
		"bgp": a.bgpSummaryCounts(db),
		"deliveries": gin.H{
			"pending": count(&store.SteeringDelivery{}, "status IN ?", []string{"pending", "sending", "retrying"}),
			"failed":  count(&store.SteeringDelivery{}, "status = ?", "failed"),
		},
		"observed_at": now,
	})
}

func (a *API) listSteeringDeliveries(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	p, s := page(c)
	q := a.db.WithContext(c.Request.Context()).Model(&store.SteeringDelivery{})
	if ct := strings.TrimSpace(c.Query("connector_type")); ct != "" {
		q = q.Where("connector_type = ?", ct)
	}
	if cid := strings.TrimSpace(c.Query("connector_id")); cid != "" {
		q = q.Where("connector_id = ?", cid)
	}
	if st := strings.TrimSpace(c.Query("status")); st != "" {
		q = q.Where("status = ?", st)
	}
	if lid := strings.TrimSpace(c.Query("lease_id")); lid != "" {
		q = q.Where("lease_id = ?", lid)
	}
	var total int64
	if err := q.Count(&total).Error; err != nil {
		fail(c, http.StatusServiceUnavailable, "STEERING_UNAVAILABLE", "联动投递队列暂不可用")
		return
	}
	var items []store.SteeringDelivery
	if int64(p-1) <= total/int64(s) {
		_ = q.Order("created_at DESC, id DESC").Offset((p - 1) * s).Limit(s).Find(&items).Error
	}
	ok(c, pageResult(items, total, p, s))
}

func (a *API) retrySteeringDelivery(c *gin.Context) {
	if a.steering == nil {
		fail(c, http.StatusServiceUnavailable, "STEERING_UNAVAILABLE", "联动投递调度器未启用")
		return
	}
	if err := a.steering.Retry(c.Param("id")); err != nil {
		fail(c, http.StatusNotFound, "DELIVERY_NOT_FOUND", "未找到可重试的失败或跳过投递记录")
		return
	}
	setAuditChange(c, "steering_delivery", c.Param("id"), nil, gin.H{"retry": true})
	okEmpty(c)
}

func presentTractionConnector(item store.TractionConnector, domainName string) gin.H {
	secrets := decodeTractionSecrets(item.Config)
	maskedCfg := gin.H{
		"push_url":          "",
		"inbound_secret":    "",
		"agent_hmac_secret": "",
	}
	if secrets.PushURL != "" {
		maskedCfg["push_url"] = alerting.Mask
	}
	if secrets.InboundSecret != "" {
		maskedCfg["inbound_secret"] = alerting.Mask
	}
	if secrets.AgentHMACSecret != "" {
		maskedCfg["agent_hmac_secret"] = alerting.Mask
	}
	dID := store.EffectiveDomainID(item.DomainID)
	if domainName == "" {
		domainName = store.DefaultNetworkDomainName
	}
	return gin.H{
		"id":                  item.ID,
		"name":                item.Name,
		"network_domain_id":   dID,
		"network_domain_name": domainName,
		"kind":                item.Kind,
		"sync_mode":           item.SyncMode,
		"enabled":             item.Enabled,
		"trusted_proxy_cidrs": decodeStringArray(item.TrustedProxyCIDRs),
		"require_signature":   item.RequireSignature,
		"target_pot_id":       item.TargetPotID,
		"target_upstream":     item.TargetUpstream,
		"config":              maskedCfg,
		"feed_revision":       item.FeedRevision,
		"kill_switch":         item.KillSwitch,
		"last_pull_at":        item.LastPullAt,
		"last_pull_ip":        item.LastPullIP,
		"revision":            item.Revision,
		"created_at":          item.CreatedAt,
		"updated_at":          item.UpdatedAt,
	}
}

type optionalStringField struct {
	Set   bool
	Value *string
}

func (f *optionalStringField) UnmarshalJSON(data []byte) error {
	f.Set = true
	if string(data) == "null" {
		f.Value = nil
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	s = strings.TrimSpace(s)
	if s == "" {
		f.Value = nil
		return nil
	}
	f.Value = &s
	return nil
}

type tractionConnectorInput struct {
	Name              string              `json:"name"`
	NetworkDomainID   string              `json:"network_domain_id"`
	DomainID          string              `json:"domain_id"`
	Kind              string              `json:"kind"`
	SyncMode          string              `json:"sync_mode"`
	Enabled           *bool               `json:"enabled"`
	TrustedProxyCIDRs []string            `json:"trusted_proxy_cidrs"`
	RequireSignature  *bool               `json:"require_signature"`
	TargetPotID       optionalStringField `json:"target_pot_id"`
	TargetUpstream    string              `json:"target_upstream"`
	Config            *struct {
		PushURL         string `json:"push_url"`
		InboundSecret   string `json:"inbound_secret"`
		AgentHMACSecret string `json:"agent_hmac_secret"`
	} `json:"config"`
	Revision int64 `json:"revision"`
}

func (a *API) resolvePotOrUpstream(db *gorm.DB, domainID string, potID *string, rawUpstream string) (*string, string, string, error) {
	var cleanPotID *string
	var targetNodeID string
	upstream := strings.TrimSpace(rawUpstream)
	if potID != nil && strings.TrimSpace(*potID) != "" {
		pid := strings.TrimSpace(*potID)
		var pot store.PotInstance
		if err := db.First(&pot, "id = ?", pid).Error; err != nil {
			return nil, "", "", errors.New("目标蜜罐实例不存在")
		}
		var node store.Node
		if err := db.First(&node, "id = ?", pot.NodeID).Error; err != nil || node.Status == "revoked" {
			return nil, "", "", errors.New("目标蜜罐所属节点不存在或已吊销")
		}
		if !nodeBelongsToDomain(db, node, domainID) {
			return nil, "", "", errors.New("目标蜜罐所属节点未绑定至当前网络域")
		}
		cleanPotID = &pid
		targetNodeID = node.ID
		if upstream == "" {
			host := a.selectNodeDomainIP(db, node, domainID)
			if host == "" {
				return nil, "", "", errors.New("目标蜜罐节点尚未确定可用 IP，请显式填写 target_upstream")
			}
			upstream = net.JoinHostPort(host, strconv.Itoa(pot.Port))
		}
	}
	validUpstream, err := steering.ValidateUpstream(upstream)
	if err != nil {
		return nil, "", "", err
	}
	return cleanPotID, validUpstream, targetNodeID, nil
}

func (a *API) selectNodeDomainIP(db *gorm.DB, node store.Node, domainID string) string {
	domainID = store.EffectiveDomainID(domainID)
	var bindings []store.NodeDomainBinding
	if db != nil && db.Where("node_id = ? AND domain_id = ?", node.ID, domainID).Find(&bindings).Error == nil {
		for _, b := range bindings {
			for _, ip := range decodeStringArray(b.BindIPs) {
				if addr, err := steering.ParseCanonicalHostIP(ip); err == nil {
					return addr.String()
				}
			}
		}
	}
	for _, candidate := range append([]string{node.IP}, append(decodeNodeIPs(node.PrivateIPs), decodePublicNodeIPs(node.PublicIPs)...)...) {
		if addr, err := steering.ParseCanonicalHostIP(candidate); err == nil {
			return addr.String()
		}
	}
	for _, nic := range decodeNodeInterfaces(node.Interfaces) {
		for _, cidr := range append(nic.IPv4CIDRs, nic.IPv6CIDRs...) {
			if pfx, err := netip.ParsePrefix(cidr); err == nil && steering.IsUsableUnicastHost(pfx.Addr()) {
				return pfx.Addr().String()
			}
		}
	}
	return ""
}

func (a *API) listTractionConnectors(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	db := a.db.WithContext(c.Request.Context())
	q := db.Model(&store.TractionConnector{})
	if dID := queryDomainFilter(c); dID != "" {
		q = q.Where("domain_id = ?", dID)
	}
	var items []store.TractionConnector
	if err := q.Order("created_at DESC, id DESC").Find(&items).Error; err != nil {
		fail(c, http.StatusServiceUnavailable, "STEERING_UNAVAILABLE", "WAF 连接器列表暂不可用")
		return
	}
	domainNames := loadDomainNames(db)
	views := make([]gin.H, len(items))
	for i, item := range items {
		views[i] = presentTractionConnector(item, domainNames[store.EffectiveDomainID(item.DomainID)])
	}
	ok(c, views)
}

func (a *API) createTractionConnector(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	var in tractionConnectorInput
	if !decodeStrictJSON(c.Request.Body, &in) {
		fail(c, http.StatusBadRequest, "INVALID_CONNECTOR", "连接器请求格式有误或包含未知字段")
		return
	}
	name := strings.TrimSpace(in.Name)
	if name == "" || utf8.RuneCountInString(name) > 128 || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		fail(c, http.StatusBadRequest, "INVALID_CONNECTOR", "请输入 1-128 个字符的连接器名称")
		return
	}
	dID := in.NetworkDomainID
	if dID == "" {
		dID = in.DomainID
	}
	dID = store.EffectiveDomainID(dID)
	db := a.db.WithContext(c.Request.Context()).Session(&gorm.Session{Logger: logger.Discard})
	_ = store.EnsureDefaultNetworkDomain(db)
	if !domainExists(db, dID) {
		fail(c, http.StatusNotFound, "DOMAIN_NOT_FOUND", "所属网络域不存在")
		return
	}
	kind := strings.ToLower(strings.TrimSpace(in.Kind))
	if kind == "" {
		kind = "openresty"
	}
	if !slices.Contains(tractionConnectorKinds, kind) {
		fail(c, http.StatusBadRequest, "INVALID_CONNECTOR", "不支持的 WAF 连接器类型")
		return
	}
	syncMode := strings.ToLower(strings.TrimSpace(in.SyncMode))
	if syncMode == "" {
		syncMode = "pull"
	}
	if !slices.Contains(tractionSyncModes, syncMode) {
		fail(c, http.StatusBadRequest, "INVALID_CONNECTOR", "同步模式仅支持 pull、push 或 dual")
		return
	}
	_, proxyStrings, err := steering.ParseAddrOrPrefixList(in.TrustedProxyCIDRs, 64)
	if err != nil {
		fail(c, http.StatusBadRequest, "INVALID_CONNECTOR", "可信 WAF 代理网段无效："+err.Error())
		return
	}
	potID, upstream, targetNodeID, err := a.resolvePotOrUpstream(db, dID, in.TargetPotID.Value, in.TargetUpstream)
	if err != nil {
		fail(c, http.StatusBadRequest, "INVALID_CONNECTOR", err.Error())
		return
	}

	pullToken, err := generateSteeringSecret()
	if err != nil {
		fail(c, http.StatusInternalServerError, "SECRET_ERROR", "生成连接器凭据失败")
		return
	}
	inboundSecret, _ := generateSteeringSecret()
	agentHMACSecret, _ := generateSteeringSecret()
	pushURL := ""
	if in.Config != nil {
		pushURL = strings.TrimSpace(in.Config.PushURL)
		if v := strings.TrimSpace(in.Config.InboundSecret); v != "" && v != alerting.Mask {
			inboundSecret = v
		}
		if v := strings.TrimSpace(in.Config.AgentHMACSecret); v != "" && v != alerting.Mask {
			agentHMACSecret = v
		}
	}
	if syncMode == "push" || syncMode == "dual" || pushURL != "" {
		if err := steering.ValidatePushURL(pushURL); err != nil {
			fail(c, http.StatusBadRequest, "INVALID_CONNECTOR", err.Error())
			return
		}
	}
	if err := steering.ValidateSharedSecret(inboundSecret); err != nil {
		fail(c, http.StatusBadRequest, "INVALID_CONNECTOR", "入站/推送密钥："+err.Error())
		return
	}
	if err := steering.ValidateSharedSecret(agentHMACSecret); err != nil {
		fail(c, http.StatusBadRequest, "INVALID_CONNECTOR", "Agent 验签密钥："+err.Error())
		return
	}

	enabled := false
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	requireSig := true
	if in.RequireSignature != nil {
		requireSig = *in.RequireSignature
	}
	proxiesJSON, _ := json.Marshal(proxyStrings)
	cfgJSON, encErr := a.encodeTractionSecrets(tractionConnectorSecrets{
		PushURL:         pushURL,
		PullTokenHash:   hashBearerToken(pullToken),
		InboundSecret:   inboundSecret,
		AgentHMACSecret: agentHMACSecret,
	})
	if encErr != nil {
		fail(c, http.StatusInternalServerError, "ENCRYPT_FAILED", "加密连接器凭据失败")
		return
	}
	item := store.TractionConnector{
		Base:              store.NewBase(),
		Name:              name,
		DomainID:          dID,
		Kind:              kind,
		SyncMode:          syncMode,
		Enabled:           enabled,
		TrustedProxyCIDRs: datatypes.JSON(proxiesJSON),
		RequireSignature:  requireSig,
		TargetPotID:       potID,
		TargetUpstream:    upstream,
		Config:            datatypes.JSON(cfgJSON),
		FeedRevision:      1,
		Revision:          1,
	}
	err = db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(&item).Error; err != nil {
			return err
		}
		// Ensure explicit false bools are preserved regardless of GORM defaults.
		if !enabled || !requireSig {
			if err := tx.Model(&item).Updates(map[string]any{"enabled": enabled, "require_signature": requireSig}).Error; err != nil {
				return err
			}
		}
		if enabled && targetNodeID != "" {
			_ = store.AdvancePotRevision(tx, targetNodeID)
		}
		return nil
	})
	if err != nil {
		fail(c, http.StatusInternalServerError, "CREATE_FAILED", "创建 WAF 连接器失败")
		return
	}
	if enabled && targetNodeID != "" && a.agents != nil {
		_ = a.agents.SendPotApply(targetNodeID)
	}
	setAuditChange(c, "traction_connector", item.ID, nil, gin.H{"domain_id": dID, "kind": kind, "sync_mode": syncMode, "enabled": enabled})
	if a.hub != nil {
		a.hub.Broadcast("steering.status", gin.H{"kind": "traction", "id": item.ID, "kill_switch": item.KillSwitch})
	}
	view := presentTractionConnector(item, loadDomainNames(db)[dID])
	view["pull_token"] = pullToken
	view["inbound_secret"] = inboundSecret
	view["agent_hmac_secret"] = agentHMACSecret
	view["issued_secrets"] = gin.H{
		"pull_token":        pullToken,
		"inbound_secret":    inboundSecret,
		"agent_hmac_secret": agentHMACSecret,
	}
	created(c, view)
}

func (a *API) updateTractionConnector(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	id := c.Param("id")
	var in tractionConnectorInput
	if !decodeStrictJSON(c.Request.Body, &in) || in.Revision < 1 {
		fail(c, http.StatusBadRequest, "INVALID_CONNECTOR", "请核对连接器字段及版本号 (revision)")
		return
	}
	db := a.db.WithContext(c.Request.Context()).Session(&gorm.Session{Logger: logger.Discard})
	var before store.TractionConnector
	if err := db.First(&before, "id = ?", id).Error; err != nil {
		fail(c, http.StatusNotFound, "CONNECTOR_NOT_FOUND", "连接器不存在")
		return
	}
	if before.Revision != in.Revision {
		fail(c, http.StatusConflict, "CONNECTOR_CONFLICT", "连接器配置已变更，请刷新后重试")
		return
	}

	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = before.Name
	}
	if utf8.RuneCountInString(name) > 128 || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		fail(c, http.StatusBadRequest, "INVALID_CONNECTOR", "连接器名称无效")
		return
	}
	dID := in.NetworkDomainID
	if dID == "" {
		dID = in.DomainID
	}
	if dID == "" {
		dID = before.DomainID
	}
	dID = store.EffectiveDomainID(dID)
	if !domainExists(db, dID) {
		fail(c, http.StatusNotFound, "DOMAIN_NOT_FOUND", "所属网络域不存在")
		return
	}
	kind := strings.ToLower(strings.TrimSpace(in.Kind))
	if kind == "" {
		kind = before.Kind
	}
	if !slices.Contains(tractionConnectorKinds, kind) {
		fail(c, http.StatusBadRequest, "INVALID_CONNECTOR", "不支持的 WAF 连接器类型")
		return
	}
	syncMode := strings.ToLower(strings.TrimSpace(in.SyncMode))
	if syncMode == "" {
		syncMode = before.SyncMode
	}
	if !slices.Contains(tractionSyncModes, syncMode) {
		fail(c, http.StatusBadRequest, "INVALID_CONNECTOR", "同步模式无效")
		return
	}
	proxyInput := in.TrustedProxyCIDRs
	if proxyInput == nil {
		proxyInput = decodeStringArray(before.TrustedProxyCIDRs)
	}
	_, proxyStrings, err := steering.ParseAddrOrPrefixList(proxyInput, 64)
	if err != nil {
		fail(c, http.StatusBadRequest, "INVALID_CONNECTOR", err.Error())
		return
	}
	targetPotIn := before.TargetPotID
	if in.TargetPotID.Set {
		targetPotIn = in.TargetPotID.Value
	}
	targetUpIn := in.TargetUpstream
	if strings.TrimSpace(targetUpIn) == "" {
		targetUpIn = before.TargetUpstream
	}
	potID, upstream, targetNodeID, err := a.resolvePotOrUpstream(db, dID, targetPotIn, targetUpIn)
	if err != nil {
		fail(c, http.StatusBadRequest, "INVALID_CONNECTOR", err.Error())
		return
	}

	secrets, decErr := a.decodeTractionSecrets(before.Config)
	if decErr != nil {
		fail(c, http.StatusInternalServerError, "DECRYPT_FAILED", "解密现有连接器凭据失败")
		return
	}
	if in.Config != nil {
		if v := strings.TrimSpace(in.Config.PushURL); v != "" && v != alerting.Mask {
			secrets.PushURL = v
		}
		if v := strings.TrimSpace(in.Config.InboundSecret); v != "" && v != alerting.Mask {
			if err := steering.ValidateSharedSecret(v); err != nil {
				fail(c, http.StatusBadRequest, "INVALID_CONNECTOR", err.Error())
				return
			}
			secrets.InboundSecret = v
		}
		if v := strings.TrimSpace(in.Config.AgentHMACSecret); v != "" && v != alerting.Mask {
			if err := steering.ValidateSharedSecret(v); err != nil {
				fail(c, http.StatusBadRequest, "INVALID_CONNECTOR", err.Error())
				return
			}
			secrets.AgentHMACSecret = v
		}
	}
	if syncMode == "push" || syncMode == "dual" {
		if err := steering.ValidatePushURL(secrets.PushURL); err != nil {
			fail(c, http.StatusBadRequest, "INVALID_CONNECTOR", err.Error())
			return
		}
	}

	enabled := before.Enabled
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	requireSig := before.RequireSignature
	if in.RequireSignature != nil {
		requireSig = *in.RequireSignature
	}
	proxiesJSON, _ := json.Marshal(proxyStrings)
	cfgJSON, encErr := a.encodeTractionSecrets(secrets)
	if encErr != nil {
		fail(c, http.StatusInternalServerError, "ENCRYPT_FAILED", "加密连接器凭据失败")
		return
	}
	nextRev := in.Revision + 1

	var prevNodeID string
	if before.TargetPotID != nil {
		var oldPot store.PotInstance
		if db.Select("node_id").First(&oldPot, "id = ?", *before.TargetPotID).Error == nil {
			prevNodeID = oldPot.NodeID
		}
	}

	err = db.Transaction(func(tx *gorm.DB) error {
		res := tx.Model(&store.TractionConnector{}).Where("id = ? AND revision = ?", id, in.Revision).Updates(map[string]any{
			"name":                name,
			"domain_id":           dID,
			"kind":                kind,
			"sync_mode":           syncMode,
			"enabled":             enabled,
			"trusted_proxy_cidrs": datatypes.JSON(proxiesJSON),
			"require_signature":   requireSig,
			"target_pot_id":       potID,
			"target_upstream":     upstream,
			"config":              datatypes.JSON(cfgJSON),
			"feed_revision":       gorm.Expr("feed_revision + 1"),
			"revision":            nextRev,
		})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected != 1 {
			return errSteeringConflict
		}
		for _, nid := range uniqueNonEmpty(prevNodeID, targetNodeID) {
			_ = store.AdvancePotRevision(tx, nid)
		}
		return nil
	})
	if errors.Is(err, errSteeringConflict) {
		fail(c, http.StatusConflict, "CONNECTOR_CONFLICT", "连接器配置已变更，请刷新后重试")
		return
	}
	if err != nil {
		fail(c, http.StatusInternalServerError, "UPDATE_FAILED", "更新 WAF 连接器失败")
		return
	}
	if a.agents != nil {
		for _, nid := range uniqueNonEmpty(prevNodeID, targetNodeID) {
			_ = a.agents.SendPotApply(nid)
		}
	}
	var saved store.TractionConnector
	_ = db.First(&saved, "id = ?", id).Error
	setAuditChange(c, "traction_connector", id, gin.H{"revision": before.Revision, "enabled": before.Enabled}, gin.H{"revision": saved.Revision, "enabled": saved.Enabled})
	if a.hub != nil {
		a.hub.Broadcast("steering.status", gin.H{"kind": "traction", "id": id, "kill_switch": saved.KillSwitch})
	}
	ok(c, presentTractionConnector(saved, loadDomainNames(db)[dID]))
}

func (a *API) deleteTractionConnector(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	id := c.Param("id")
	rev, err := strconv.ParseInt(c.Query("revision"), 10, 64)
	if err != nil || rev < 1 {
		fail(c, http.StatusBadRequest, "INVALID_REVISION", "删除连接器须传入 ?revision=N")
		return
	}
	db := a.db.WithContext(c.Request.Context()).Session(&gorm.Session{Logger: logger.Discard})
	var item store.TractionConnector
	if err := db.First(&item, "id = ?", id).Error; err != nil {
		fail(c, http.StatusNotFound, "CONNECTOR_NOT_FOUND", "连接器不存在")
		return
	}
	if item.Revision != rev {
		fail(c, http.StatusConflict, "CONNECTOR_CONFLICT", "连接器已变更，请刷新后重试")
		return
	}
	var policyCount int64
	db.Model(&store.TractionPolicy{}).Where("connector_id = ?", id).Count(&policyCount)
	if policyCount > 0 {
		fail(c, http.StatusConflict, "CONNECTOR_IN_USE", "请先移除引用该连接器的牵引策略")
		return
	}
	var targetNodeID string
	if item.TargetPotID != nil {
		var pot store.PotInstance
		if db.Select("node_id").First(&pot, "id = ?", *item.TargetPotID).Error == nil {
			targetNodeID = pot.NodeID
		}
	}
	err = db.Transaction(func(tx *gorm.DB) error {
		res := tx.Where("id = ? AND revision = ?", id, rev).Delete(&store.TractionConnector{})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected != 1 {
			return errSteeringConflict
		}
		if targetNodeID != "" {
			_ = store.AdvancePotRevision(tx, targetNodeID)
		}
		return nil
	})
	if err != nil {
		fail(c, http.StatusConflict, "CONNECTOR_CONFLICT", "删除连接器失败或版本冲突")
		return
	}
	if targetNodeID != "" && a.agents != nil {
		_ = a.agents.SendPotApply(targetNodeID)
	}
	setAuditChange(c, "traction_connector", id, gin.H{"revision": item.Revision}, nil)
	if a.hub != nil {
		a.hub.Broadcast("steering.status", gin.H{"kind": "traction", "id": id, "deleted": true})
	}
	okEmpty(c)
}

func (a *API) rotateTractionConnectorSecrets(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	id := c.Param("id")
	db := a.db.WithContext(c.Request.Context()).Session(&gorm.Session{Logger: logger.Discard})
	var item store.TractionConnector
	if err := db.First(&item, "id = ?", id).Error; err != nil {
		fail(c, http.StatusNotFound, "CONNECTOR_NOT_FOUND", "连接器不存在")
		return
	}
	pullToken, err := generateSteeringSecret()
	if err != nil {
		fail(c, http.StatusInternalServerError, "SECRET_ERROR", "生成凭据失败")
		return
	}
	inboundSecret, _ := generateSteeringSecret()
	agentHMACSecret, _ := generateSteeringSecret()
	secrets, decErr := a.decodeTractionSecrets(item.Config)
	if decErr != nil {
		fail(c, http.StatusInternalServerError, "DECRYPT_FAILED", "解密现有连接器凭据失败")
		return
	}
	secrets.PullTokenHash = hashBearerToken(pullToken)
	secrets.InboundSecret = inboundSecret
	secrets.AgentHMACSecret = agentHMACSecret
	cfgJSON, encErr := a.encodeTractionSecrets(secrets)
	if encErr != nil {
		fail(c, http.StatusInternalServerError, "ENCRYPT_FAILED", "加密连接器凭据失败")
		return
	}

	var targetNodeID string
	if item.TargetPotID != nil {
		var pot store.PotInstance
		if db.Select("node_id").First(&pot, "id = ?", *item.TargetPotID).Error == nil {
			targetNodeID = pot.NodeID
		}
	}
	err = db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&item).Updates(map[string]any{
			"config":        datatypes.JSON(cfgJSON),
			"feed_revision": gorm.Expr("feed_revision + 1"),
			"revision":      gorm.Expr("revision + 1"),
		}).Error; err != nil {
			return err
		}
		if targetNodeID != "" {
			_ = store.AdvancePotRevision(tx, targetNodeID)
		}
		return nil
	})
	if err != nil {
		fail(c, http.StatusInternalServerError, "ROTATE_FAILED", "轮换连接器密钥失败")
		return
	}
	if targetNodeID != "" && a.agents != nil {
		_ = a.agents.SendPotApply(targetNodeID)
	}
	_ = db.First(&item, "id = ?", id).Error
	setAuditChange(c, "traction_connector_secrets", id, nil, gin.H{"revision": item.Revision, "rotated": true})
	view := presentTractionConnector(item, loadDomainNames(db)[store.EffectiveDomainID(item.DomainID)])
	view["pull_token"] = pullToken
	view["inbound_secret"] = inboundSecret
	view["agent_hmac_secret"] = agentHMACSecret
	view["issued_secrets"] = gin.H{
		"pull_token":        pullToken,
		"inbound_secret":    inboundSecret,
		"agent_hmac_secret": agentHMACSecret,
	}
	ok(c, view)
}

func (a *API) testTractionConnector(c *gin.Context) {
	var item store.TractionConnector
	if err := a.db.WithContext(c.Request.Context()).First(&item, "id = ?", c.Param("id")).Error; err != nil {
		fail(c, http.StatusNotFound, "CONNECTOR_NOT_FOUND", "连接器不存在")
		return
	}
	if !item.Enabled {
		fail(c, http.StatusConflict, "CONNECTOR_DISABLED", "请先启用连接器再测试推送")
		return
	}
	secrets, decErr := a.decodeTractionSecrets(item.Config)
	if decErr != nil {
		fail(c, http.StatusInternalServerError, "DECRYPT_FAILED", "解密连接器凭据失败")
		return
	}
	if secrets.PushURL == "" {
		fail(c, http.StatusBadRequest, "PUSH_URL_MISSING", "当前连接器未配置 HTTPS 推送地址")
		return
	}
	if a.steering == nil {
		fail(c, http.StatusServiceUnavailable, "STEERING_UNAVAILABLE", "联动投递服务未就绪")
		return
	}
	if err := a.steering.SendTest(c.Request.Context(), secrets.PushURL, secrets.InboundSecret, steering.ConnectorTypeTraction, item.ID); err != nil {
		fail(c, http.StatusBadGateway, "CONNECTOR_TEST_FAILED", "推送测试失败："+err.Error())
		return
	}
	setAuditChange(c, "traction_connector", item.ID, nil, gin.H{"test": true})
	ok(c, gin.H{"success": true, "message": "WAF 签名通知测试已送达"})
}

func (a *API) getTractionConnectorSnippets(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	var item store.TractionConnector
	if err := a.db.WithContext(c.Request.Context()).First(&item, "id = ?", c.Param("id")).Error; err != nil {
		fail(c, http.StatusNotFound, "CONNECTOR_NOT_FOUND", "连接器不存在")
		return
	}
	snippets := steering.RenderIntegrationSnippets(steering.SnippetInput{
		PublicURL:        a.cfg.PublicURL,
		ConnectorID:      item.ID,
		ConnectorName:    item.Name,
		TargetUpstream:   item.TargetUpstream,
		RequireSignature: item.RequireSignature,
	})
	ok(c, snippets)
}

func normalizeTractionConditions(raw json.RawMessage) (datatypes.JSON, error) {
	cond := tractionMatchConditions{MinSeverity: "high", Threshold: 1, WindowSeconds: 60}
	if len(raw) > 0 && string(raw) != "null" {
		if !decodeStrictJSON(strings.NewReader(string(raw)), &cond) {
			return nil, errors.New("match_conditions 包含未知或非法字段")
		}
	}
	if cond.MinSeverity == "" {
		cond.MinSeverity = "high"
	}
	switch cond.MinSeverity {
	case "info", "low", "medium", "high", "critical":
	default:
		return nil, errors.New("min_severity 须为 info、low、medium、high 或 critical")
	}
	if cond.Threshold < 1 {
		cond.Threshold = 1
	}
	if cond.WindowSeconds < 1 || cond.WindowSeconds > 86400 {
		return nil, errors.New("window_seconds 必须在 1 至 86400 秒之间")
	}
	for _, pat := range cond.EventTypes {
		if _, err := path.Match(pat, "web.request"); err != nil {
			return nil, errors.New("event_types 包含无效的匹配模式")
		}
	}
	encoded, err := json.Marshal(cond)
	return datatypes.JSON(encoded), err
}

func presentTractionPolicy(item store.TractionPolicy, domainName string) gin.H {
	var cond any = map[string]any{}
	_ = json.Unmarshal(item.MatchConditions, &cond)
	dID := store.EffectiveDomainID(item.DomainID)
	if domainName == "" {
		domainName = store.DefaultNetworkDomainName
	}
	return gin.H{
		"id":                  item.ID,
		"name":                item.Name,
		"enabled":             item.Enabled,
		"network_domain_id":   dID,
		"network_domain_name": domainName,
		"connector_id":        item.ConnectorID,
		"trigger_source":      item.TriggerSource,
		"match_conditions":    cond,
		"target_pot_id":       item.TargetPotID,
		"target_upstream":     item.TargetUpstream,
		"ttl_seconds":         item.TTLSeconds,
		"revision":            item.Revision,
		"created_at":          item.CreatedAt,
		"updated_at":          item.UpdatedAt,
	}
}

type tractionPolicyInput struct {
	Name            string              `json:"name"`
	Enabled         *bool               `json:"enabled"`
	NetworkDomainID string              `json:"network_domain_id"`
	DomainID        string              `json:"domain_id"`
	ConnectorID     optionalStringField `json:"connector_id"`
	TriggerSource   string              `json:"trigger_source"`
	MatchConditions json.RawMessage     `json:"match_conditions"`
	TargetPotID     optionalStringField `json:"target_pot_id"`
	TargetUpstream  string              `json:"target_upstream"`
	TTLSeconds      int                 `json:"ttl_seconds"`
	Revision        int64               `json:"revision"`
}

func (a *API) listTractionPolicies(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	db := a.db.WithContext(c.Request.Context())
	q := db.Model(&store.TractionPolicy{})
	if dID := queryDomainFilter(c); dID != "" {
		q = q.Where("domain_id = ?", dID)
	}
	var items []store.TractionPolicy
	if err := q.Order("created_at DESC, id DESC").Find(&items).Error; err != nil {
		fail(c, http.StatusServiceUnavailable, "STEERING_UNAVAILABLE", "牵引策略列表暂不可用")
		return
	}
	domainNames := loadDomainNames(db)
	views := make([]gin.H, len(items))
	for i, item := range items {
		views[i] = presentTractionPolicy(item, domainNames[store.EffectiveDomainID(item.DomainID)])
	}
	ok(c, views)
}

func (a *API) createTractionPolicy(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	var in tractionPolicyInput
	if !decodeStrictJSON(c.Request.Body, &in) {
		fail(c, http.StatusBadRequest, "INVALID_POLICY", "策略请求格式有误或包含未知字段")
		return
	}
	name := strings.TrimSpace(in.Name)
	if name == "" || utf8.RuneCountInString(name) > 128 {
		fail(c, http.StatusBadRequest, "INVALID_POLICY", "请输入 1-128 个字符的策略名称")
		return
	}
	dID := in.NetworkDomainID
	if dID == "" {
		dID = in.DomainID
	}
	dID = store.EffectiveDomainID(dID)
	db := a.db.WithContext(c.Request.Context())
	_ = store.EnsureDefaultNetworkDomain(db)
	if !domainExists(db, dID) {
		fail(c, http.StatusNotFound, "DOMAIN_NOT_FOUND", "所属网络域不存在")
		return
	}
	trigger := strings.ToLower(strings.TrimSpace(in.TriggerSource))
	if trigger == "" {
		trigger = "both"
	}
	if !slices.Contains(tractionTriggerSources, trigger) {
		fail(c, http.StatusBadRequest, "INVALID_POLICY", "触发来源须为 waf_webhook、internal_detection 或 both")
		return
	}
	condJSON, err := normalizeTractionConditions(in.MatchConditions)
	if err != nil {
		fail(c, http.StatusBadRequest, "INVALID_POLICY", err.Error())
		return
	}
	var connID *string
	fallbackUpstream := in.TargetUpstream
	if in.ConnectorID.Value != nil && strings.TrimSpace(*in.ConnectorID.Value) != "" {
		cid := strings.TrimSpace(*in.ConnectorID.Value)
		var conn store.TractionConnector
		if err := db.First(&conn, "id = ?", cid).Error; err != nil || store.EffectiveDomainID(conn.DomainID) != dID {
			fail(c, http.StatusBadRequest, "INVALID_POLICY", "所选 WAF 连接器不存在或不属于当前网络域")
			return
		}
		connID = &cid
		if strings.TrimSpace(fallbackUpstream) == "" && in.TargetPotID.Value == nil {
			fallbackUpstream = conn.TargetUpstream
		}
	}
	potID, upstream, _, err := a.resolvePotOrUpstream(db, dID, in.TargetPotID.Value, fallbackUpstream)
	if err != nil {
		fail(c, http.StatusBadRequest, "INVALID_POLICY", err.Error())
		return
	}
	ttl := in.TTLSeconds
	if ttl == 0 {
		ttl = 3600
	}
	if ttl < minTractionTTLSeconds || ttl > maxTractionTTLSeconds {
		fail(c, http.StatusBadRequest, "INVALID_POLICY", "租约 TTL 须在 60 至 604800 秒之间")
		return
	}
	enabled := false
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	item := store.TractionPolicy{
		Base:            store.NewBase(),
		Name:            name,
		Enabled:         enabled,
		DomainID:        dID,
		ConnectorID:     connID,
		TriggerSource:   trigger,
		MatchConditions: condJSON,
		TargetPotID:     potID,
		TargetUpstream:  upstream,
		TTLSeconds:      ttl,
		Revision:        1,
	}
	if err := db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(&item).Error; err != nil {
			return err
		}
		if !enabled {
			return tx.Model(&item).Update("enabled", false).Error
		}
		return nil
	}); err != nil {
		fail(c, http.StatusInternalServerError, "CREATE_FAILED", "创建牵引策略失败")
		return
	}
	setAuditChange(c, "traction_policy", item.ID, nil, gin.H{"domain_id": dID, "trigger_source": trigger, "enabled": enabled})
	created(c, presentTractionPolicy(item, loadDomainNames(db)[dID]))
}

func (a *API) updateTractionPolicy(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	id := c.Param("id")
	var in tractionPolicyInput
	if !decodeStrictJSON(c.Request.Body, &in) || in.Revision < 1 {
		fail(c, http.StatusBadRequest, "INVALID_POLICY", "请核对策略字段与版本号 (revision)")
		return
	}
	db := a.db.WithContext(c.Request.Context())
	var before store.TractionPolicy
	if err := db.First(&before, "id = ?", id).Error; err != nil {
		fail(c, http.StatusNotFound, "POLICY_NOT_FOUND", "牵引策略不存在")
		return
	}
	if before.Revision != in.Revision {
		fail(c, http.StatusConflict, "POLICY_CONFLICT", "牵引策略已变更，请刷新后重试")
		return
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = before.Name
	}
	dID := in.NetworkDomainID
	if dID == "" {
		dID = in.DomainID
	}
	if dID == "" {
		dID = before.DomainID
	}
	dID = store.EffectiveDomainID(dID)
	if !domainExists(db, dID) {
		fail(c, http.StatusNotFound, "DOMAIN_NOT_FOUND", "所属网络域不存在")
		return
	}
	trigger := strings.ToLower(strings.TrimSpace(in.TriggerSource))
	if trigger == "" {
		trigger = before.TriggerSource
	}
	if !slices.Contains(tractionTriggerSources, trigger) {
		fail(c, http.StatusBadRequest, "INVALID_POLICY", "触发来源无效")
		return
	}
	condRaw := in.MatchConditions
	if len(condRaw) == 0 {
		condRaw = json.RawMessage(before.MatchConditions)
	}
	condJSON, err := normalizeTractionConditions(condRaw)
	if err != nil {
		fail(c, http.StatusBadRequest, "INVALID_POLICY", err.Error())
		return
	}
	connIn := before.ConnectorID
	if in.ConnectorID.Set {
		connIn = in.ConnectorID.Value
	}
	var connID *string
	if connIn != nil && strings.TrimSpace(*connIn) != "" {
		cid := strings.TrimSpace(*connIn)
		var conn store.TractionConnector
		if err := db.First(&conn, "id = ?", cid).Error; err != nil || store.EffectiveDomainID(conn.DomainID) != dID {
			fail(c, http.StatusBadRequest, "INVALID_POLICY", "所选 WAF 连接器不存在或不属于当前网络域")
			return
		}
		connID = &cid
	}
	potIn := before.TargetPotID
	if in.TargetPotID.Set {
		potIn = in.TargetPotID.Value
	}
	upIn := in.TargetUpstream
	if strings.TrimSpace(upIn) == "" {
		upIn = before.TargetUpstream
	}
	potID, upstream, _, err := a.resolvePotOrUpstream(db, dID, potIn, upIn)
	if err != nil {
		fail(c, http.StatusBadRequest, "INVALID_POLICY", err.Error())
		return
	}
	ttl := in.TTLSeconds
	if ttl == 0 {
		ttl = before.TTLSeconds
	}
	if ttl < minTractionTTLSeconds || ttl > maxTractionTTLSeconds {
		fail(c, http.StatusBadRequest, "INVALID_POLICY", "租约 TTL 须在 60 至 604800 秒之间")
		return
	}
	enabled := before.Enabled
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	nextRev := in.Revision + 1
	res := db.Model(&store.TractionPolicy{}).Where("id = ? AND revision = ?", id, in.Revision).Updates(map[string]any{
		"name":             name,
		"enabled":          enabled,
		"domain_id":        dID,
		"connector_id":     connID,
		"trigger_source":   trigger,
		"match_conditions": condJSON,
		"target_pot_id":    potID,
		"target_upstream":  upstream,
		"ttl_seconds":      ttl,
		"revision":         nextRev,
	})
	if res.Error != nil || res.RowsAffected != 1 {
		fail(c, http.StatusConflict, "POLICY_CONFLICT", "牵引策略更新冲突，请刷新后重试")
		return
	}
	var saved store.TractionPolicy
	_ = db.First(&saved, "id = ?", id).Error
	setAuditChange(c, "traction_policy", id, gin.H{"revision": before.Revision, "enabled": before.Enabled}, gin.H{"revision": saved.Revision, "enabled": saved.Enabled})
	ok(c, presentTractionPolicy(saved, loadDomainNames(db)[dID]))
}

func (a *API) deleteTractionPolicy(c *gin.Context) {
	id := c.Param("id")
	rev, err := strconv.ParseInt(c.Query("revision"), 10, 64)
	if err != nil || rev < 1 {
		fail(c, http.StatusBadRequest, "INVALID_REVISION", "删除策略须传入 ?revision=N")
		return
	}
	db := a.db.WithContext(c.Request.Context())
	res := db.Where("id = ? AND revision = ?", id, rev).Delete(&store.TractionPolicy{})
	if res.Error != nil {
		fail(c, http.StatusInternalServerError, "DELETE_FAILED", "删除牵引策略失败")
		return
	}
	if res.RowsAffected == 0 {
		var exists int64
		db.Model(&store.TractionPolicy{}).Where("id = ?", id).Count(&exists)
		if exists > 0 {
			fail(c, http.StatusConflict, "POLICY_CONFLICT", "策略版本已变更，请刷新后重试")
			return
		}
		fail(c, http.StatusNotFound, "POLICY_NOT_FOUND", "牵引策略不存在")
		return
	}
	setAuditChange(c, "traction_policy", id, gin.H{"revision": rev}, nil)
	okEmpty(c)
}

type tractionLeaseView struct {
	store.TractionLease
	NetworkDomainName string `json:"network_domain_name"`
}

func presentTractionLease(item store.TractionLease, domainName string) tractionLeaseView {
	item.DomainID = store.EffectiveDomainID(item.DomainID)
	if domainName == "" {
		domainName = store.DefaultNetworkDomainName
	}
	return tractionLeaseView{TractionLease: item, NetworkDomainName: domainName}
}

func (a *API) listTractionLeases(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	now := time.Now().UTC()
	db := a.db.WithContext(c.Request.Context())
	expireDueTractionLeases(db, now)

	p, s := page(c)
	q := db.Model(&store.TractionLease{})
	if dID := queryDomainFilter(c); dID != "" {
		q = q.Where("domain_id = ?", dID)
	}
	if st := strings.TrimSpace(c.Query("status")); st != "" {
		q = q.Where("status = ?", st)
	}
	if ip := strings.TrimSpace(c.Query("attacker_ip")); ip != "" {
		q = q.Where("attacker_ip = ?", ip)
	}
	var total int64
	if err := q.Count(&total).Error; err != nil {
		fail(c, http.StatusServiceUnavailable, "STEERING_UNAVAILABLE", "牵引租约列表暂不可用")
		return
	}
	var items []store.TractionLease
	if int64(p-1) <= total/int64(s) {
		_ = q.Order("CASE WHEN status = 'active' THEN 0 ELSE 1 END ASC, updated_at DESC, id DESC").
			Offset((p - 1) * s).Limit(s).Find(&items).Error
	}
	domainNames := loadDomainNames(db)
	views := make([]tractionLeaseView, len(items))
	for i, item := range items {
		views[i] = presentTractionLease(item, domainNames[store.EffectiveDomainID(item.DomainID)])
	}
	res := pageResult(views, total, p, s)
	res["server_time"] = now
	ok(c, res)
}

type upsertTractionLeaseParams struct {
	DomainID       string
	AttackerIP     string
	PolicyID       *string
	ConnectorID    *string
	TargetPotID    *string
	TargetUpstream string
	SourceWAF      string
	TriggerEventID string
	Reason         string
	TTLSeconds     int
	Now            time.Time
}

// upsertActiveTractionLease validates ProtectedSet guardrails, creates or extends
// the single active TractionLease for (domainID, attackerIP), bumps feed_revision,
// and enqueues signed Push Webhook deliveries within tx.
func (a *API) upsertActiveTractionLease(tx *gorm.DB, params upsertTractionLeaseParams) (store.TractionLease, bool, error) {
	now := params.Now.UTC().Truncate(time.Millisecond)
	if now.IsZero() {
		now = time.Now().UTC().Truncate(time.Millisecond)
	}
	dID := store.EffectiveDomainID(params.DomainID)
	addr, err := steering.ParseCanonicalHostIP(params.AttackerIP)
	if err != nil {
		return store.TractionLease{}, false, err
	}
	guard, _, err := a.buildDomainProtectedSet(tx, dID, "")
	if err != nil {
		return store.TractionLease{}, false, err
	}
	if blocked, _ := guard.CheckTraction(addr); blocked {
		return store.TractionLease{}, false, errProtectedAddress
	}

	expireDueTractionLeases(tx, now)

	ttl := params.TTLSeconds
	if ttl == 0 {
		ttl = 3600
	}
	if ttl < minTractionTTLSeconds || ttl > maxTractionTTLSeconds {
		return store.TractionLease{}, false, errors.New("租约 TTL 须在 60 至 604800 秒之间")
	}
	expiresAt := now.Add(time.Duration(ttl) * time.Second)
	reason := strings.TrimSpace(params.Reason)
	if reason == "" {
		reason = "WAF 流量牵引策略命中"
	}
	if len([]rune(reason)) > 512 {
		r := []rune(reason)
		reason = string(r[:512])
	}

	var existing store.TractionLease
	findErr := tx.Clauses(clause.Locking{Strength: "UPDATE"}).
		Where("domain_id = ? AND attacker_ip = ? AND active_slot IS NOT NULL", dID, addr.String()).
		First(&existing).Error
	createdNew := false
	if findErr == nil {
		if expiresAt.Before(existing.ExpiresAt) {
			expiresAt = existing.ExpiresAt
		}
		nextRev := existing.Revision + 1
		updates := map[string]any{
			"expires_at":      expiresAt,
			"ttl_seconds":     ttl,
			"target_upstream": params.TargetUpstream,
			"target_pot_id":   params.TargetPotID,
			"reason":          reason,
			"revision":        nextRev,
		}
		if params.TriggerEventID != "" {
			updates["trigger_event_id"] = params.TriggerEventID
		}
		if err := tx.Model(&existing).Updates(updates).Error; err != nil {
			return store.TractionLease{}, false, err
		}
		_ = tx.First(&existing, "id = ?", existing.ID).Error
	} else if errors.Is(findErr, gorm.ErrRecordNotFound) {
		active := true
		existing = store.TractionLease{
			Base:           store.NewBase(),
			DomainID:       dID,
			AttackerIP:     addr.String(),
			ActiveSlot:     &active,
			PolicyID:       params.PolicyID,
			ConnectorID:    params.ConnectorID,
			TargetPotID:    params.TargetPotID,
			TargetUpstream: params.TargetUpstream,
			SourceWAF:      params.SourceWAF,
			TriggerEventID: params.TriggerEventID,
			Reason:         reason,
			Status:         "active",
			TTLSeconds:     ttl,
			ExpiresAt:      expiresAt,
			Revision:       1,
		}
		if err := tx.Create(&existing).Error; err != nil {
			return store.TractionLease{}, false, err
		}
		createdNew = true
	} else {
		return store.TractionLease{}, false, findErr
	}

	if err := a.bumpAndEnqueueTractionConnectors(tx, dID, existing.ConnectorID, steering.DeliveryTractionApply, &existing, now); err != nil {
		return store.TractionLease{}, false, err
	}
	return existing, createdNew, nil
}

func (a *API) bumpAndEnqueueTractionConnectors(tx *gorm.DB, domainID string, connectorID *string, deliveryKind string, lease *store.TractionLease, now time.Time) error {
	q := tx.Model(&store.TractionConnector{}).Where("domain_id = ?", domainID)
	if connectorID != nil && *connectorID != "" {
		q = q.Where("id = ?", *connectorID)
	}
	var connectors []store.TractionConnector
	if err := q.Find(&connectors).Error; err != nil {
		if isMissingTableError(err) {
			return nil
		}
		return err
	}
	for _, conn := range connectors {
		if err := tx.Model(&store.TractionConnector{}).Where("id = ?", conn.ID).
			Update("feed_revision", gorm.Expr("feed_revision + 1")).Error; err != nil {
			return err
		}
		if !conn.Enabled || (conn.SyncMode != "push" && conn.SyncMode != "dual") {
			continue
		}
		if conn.KillSwitch && deliveryKind == steering.DeliveryTractionApply {
			continue
		}
		leaseID := ""
		leaseRev := conn.FeedRevision + 1
		noticeType := "honeynet.traction.flush"
		fields := map[string]any{
			"connector_id":      conn.ID,
			"network_domain_id": domainID,
			"feed_revision":     conn.FeedRevision + 1,
			"kill_switch":       conn.KillSwitch,
		}
		if lease != nil {
			leaseID = lease.ID
			leaseRev = lease.Revision
			_ = steering.SupersedePending(tx, steering.ConnectorTypeTraction, conn.ID, lease.ID)
			fields["lease_id"] = lease.ID
			fields["attacker_ip"] = lease.AttackerIP
			fields["target_upstream"] = lease.TargetUpstream
			fields["expires_at"] = lease.ExpiresAt
			fields["status"] = lease.Status
			if deliveryKind == steering.DeliveryTractionApply {
				noticeType = "honeynet.traction.apply"
			} else {
				noticeType = "honeynet.traction.revoke"
			}
		} else {
			_ = steering.SupersedePending(tx, steering.ConnectorTypeTraction, conn.ID, "")
		}
		key := fmt.Sprintf("%s|%s|%s|%d", deliveryKind, conn.ID, leaseID, leaseRev)
		idem := stableUUID("steering-delivery", key)
		payload := steering.BuildNoticePayload(noticeType, idem, now, fields)
		if err := steering.Enqueue(tx, store.SteeringDelivery{
			Kind:           deliveryKind,
			ConnectorType:  steering.ConnectorTypeTraction,
			ConnectorID:    conn.ID,
			ConnectorName:  conn.Name,
			LeaseID:        leaseID,
			LeaseRevision:  leaseRev,
			IdempotencyKey: idem,
			Payload:        payload,
			NextAttempt:    now,
		}); err != nil {
			return err
		}
	}
	return nil
}

func (a *API) createManualTractionLease(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	var in struct {
		NetworkDomainID string  `json:"network_domain_id"`
		DomainID        string  `json:"domain_id"`
		AttackerIP      string  `json:"attacker_ip"`
		ConnectorID     *string `json:"connector_id"`
		TargetPotID     *string `json:"target_pot_id"`
		TargetUpstream  string  `json:"target_upstream"`
		TTLSeconds      int     `json:"ttl_seconds"`
		Reason          string  `json:"reason"`
	}
	if !decodeStrictJSON(c.Request.Body, &in) || strings.TrimSpace(in.AttackerIP) == "" {
		fail(c, http.StatusBadRequest, "INVALID_LEASE", "请提供攻击源主机 IP 及目标蜜罐上游")
		return
	}
	dID := in.NetworkDomainID
	if dID == "" {
		dID = in.DomainID
	}
	dID = store.EffectiveDomainID(dID)
	db := a.db.WithContext(c.Request.Context())
	_ = store.EnsureDefaultNetworkDomain(db)
	if !domainExists(db, dID) {
		fail(c, http.StatusNotFound, "DOMAIN_NOT_FOUND", "所属网络域不存在")
		return
	}
	var connID *string
	fallbackUpstream := in.TargetUpstream
	if in.ConnectorID != nil && strings.TrimSpace(*in.ConnectorID) != "" {
		cid := strings.TrimSpace(*in.ConnectorID)
		var conn store.TractionConnector
		if err := db.First(&conn, "id = ?", cid).Error; err != nil || store.EffectiveDomainID(conn.DomainID) != dID {
			fail(c, http.StatusBadRequest, "INVALID_LEASE", "指定连接器不存在或不属于当前网络域")
			return
		}
		if conn.KillSwitch {
			fail(c, http.StatusConflict, "KILL_SWITCH_ACTIVE", "该连接器处于紧急熔断状态，请解除熔断后再下发牵引")
			return
		}
		connID = &cid
		if strings.TrimSpace(fallbackUpstream) == "" && in.TargetPotID == nil {
			fallbackUpstream = conn.TargetUpstream
		}
	}
	potID, upstream, _, err := a.resolvePotOrUpstream(db, dID, in.TargetPotID, fallbackUpstream)
	if err != nil {
		fail(c, http.StatusBadRequest, "INVALID_LEASE", err.Error())
		return
	}

	var lease store.TractionLease
	var isNew bool
	err = db.Transaction(func(tx *gorm.DB) error {
		var txErr error
		lease, isNew, txErr = a.upsertActiveTractionLease(tx, upsertTractionLeaseParams{
			DomainID:       dID,
			AttackerIP:     in.AttackerIP,
			ConnectorID:    connID,
			TargetPotID:    potID,
			TargetUpstream: upstream,
			SourceWAF:      "manual",
			Reason:         in.Reason,
			TTLSeconds:     in.TTLSeconds,
			Now:            time.Now().UTC(),
		})
		return txErr
	})
	if errors.Is(err, errProtectedAddress) {
		fail(c, http.StatusConflict, "PROTECTED_ADDRESS", "目标 IP 命中受保护地址护栏（网关、管理端、节点或可信代理），严禁牵引")
		return
	}
	if err != nil {
		fail(c, http.StatusBadRequest, "INVALID_LEASE", err.Error())
		return
	}
	if a.steering != nil {
		a.steering.Notify()
	}
	setAuditChange(c, "traction_lease", lease.ID, nil, gin.H{"domain_id": dID, "status": lease.Status, "expires_at": lease.ExpiresAt})
	if a.hub != nil {
		a.hub.Broadcast("steering.lease", gin.H{"kind": "traction", "id": lease.ID, "network_domain_id": dID, "status": lease.Status})
	}
	view := presentTractionLease(lease, loadDomainNames(db)[dID])
	if isNew {
		created(c, view)
		return
	}
	ok(c, view)
}

func (a *API) revokeTractionLease(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	id := c.Param("id")
	var in struct {
		Reason string `json:"reason"`
	}
	if c.Request.ContentLength > 0 && !decodeStrictJSON(c.Request.Body, &in) {
		fail(c, http.StatusBadRequest, "INVALID_ARGUMENT", "吊销请求格式错误")
		return
	}
	reason := strings.TrimSpace(in.Reason)
	if reason == "" {
		reason = "人工立即吊销"
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	db := a.db.WithContext(c.Request.Context())
	var lease store.TractionLease
	err := db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&lease, "id = ?", id).Error; err != nil {
			return err
		}
		if lease.Status == "revoked" {
			return nil
		}
		nextRev := lease.Revision + 1
		if err := tx.Model(&lease).Updates(map[string]any{
			"status":        "revoked",
			"active_slot":   nil,
			"revoked_by":    currentUser(c).ID,
			"revoked_at":    now,
			"revoke_reason": reason,
			"revision":      nextRev,
		}).Error; err != nil {
			return err
		}
		_ = tx.First(&lease, "id = ?", id).Error
		return a.bumpAndEnqueueTractionConnectors(tx, store.EffectiveDomainID(lease.DomainID), lease.ConnectorID, steering.DeliveryTractionRevoke, &lease, now)
	})
	if errors.Is(err, gorm.ErrRecordNotFound) {
		fail(c, http.StatusNotFound, "LEASE_NOT_FOUND", "牵引租约不存在")
		return
	}
	if err != nil {
		fail(c, http.StatusInternalServerError, "REVOKE_FAILED", "吊销牵引租约失败")
		return
	}
	if a.steering != nil {
		a.steering.Notify()
	}
	dID := store.EffectiveDomainID(lease.DomainID)
	setAuditChange(c, "traction_lease", id, nil, gin.H{"status": "revoked", "reason": reason})
	if a.hub != nil {
		a.hub.Broadcast("steering.lease", gin.H{"kind": "traction", "id": id, "network_domain_id": dID, "status": "revoked"})
	}
	ok(c, presentTractionLease(lease, loadDomainNames(db)[dID]))
}

func (a *API) toggleTractionKillSwitch(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	var in struct {
		ConnectorID     string `json:"connector_id"`
		NetworkDomainID string `json:"network_domain_id"`
		DomainID        string `json:"domain_id"`
		KillSwitch      *bool  `json:"kill_switch"`
		RevokeActive    bool   `json:"revoke_active"`
		Reason          string `json:"reason"`
	}
	if !decodeStrictJSON(c.Request.Body, &in) || in.KillSwitch == nil {
		fail(c, http.StatusBadRequest, "INVALID_ARGUMENT", "请指定 kill_switch 状态")
		return
	}
	dID := in.NetworkDomainID
	if dID == "" {
		dID = in.DomainID
	}
	connID := strings.TrimSpace(in.ConnectorID)
	if connID == "" && strings.TrimSpace(dID) == "" {
		dID = store.DefaultNetworkDomainID
	} else if dID != "" {
		dID = store.EffectiveDomainID(dID)
	}
	reason := strings.TrimSpace(in.Reason)
	if reason == "" {
		reason = "紧急熔断操作"
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	db := a.db.WithContext(c.Request.Context())
	var affectedConnectors []store.TractionConnector
	var revokedCount int64

	err := db.Transaction(func(tx *gorm.DB) error {
		cq := tx.Model(&store.TractionConnector{})
		if connID != "" {
			cq = cq.Where("id = ?", connID)
		} else {
			cq = cq.Where("domain_id = ?", dID)
		}
		if err := cq.Find(&affectedConnectors).Error; err != nil {
			return err
		}
		if connID != "" && len(affectedConnectors) == 0 {
			return gorm.ErrRecordNotFound
		}
		for i := range affectedConnectors {
			conn := &affectedConnectors[i]
			if err := tx.Model(&store.TractionConnector{}).Where("id = ?", conn.ID).Updates(map[string]any{
				"kill_switch":   *in.KillSwitch,
				"feed_revision": gorm.Expr("feed_revision + 1"),
				"revision":      gorm.Expr("revision + 1"),
			}).Error; err != nil {
				return err
			}
			conn.KillSwitch = *in.KillSwitch
		}

		if *in.KillSwitch && in.RevokeActive {
			lq := tx.Model(&store.TractionLease{}).Where("active_slot IS NOT NULL AND status = ?", "active")
			if connID != "" {
				lq = lq.Where("connector_id = ?", connID)
			} else if dID != "" {
				lq = lq.Where("domain_id = ?", dID)
			}
			res := lq.Updates(map[string]any{
				"status":        "revoked",
				"active_slot":   nil,
				"revoked_by":    currentUser(c).ID,
				"revoked_at":    now,
				"revoke_reason": reason,
				"revision":      gorm.Expr("revision + 1"),
			})
			if res.Error != nil {
				return res.Error
			}
			revokedCount = res.RowsAffected
		}

		if *in.KillSwitch {
			for _, conn := range affectedConnectors {
				cid := conn.ID
				if err := a.bumpAndEnqueueTractionConnectors(tx, store.EffectiveDomainID(conn.DomainID), &cid, steering.DeliveryTractionFlush, nil, now); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if errors.Is(err, gorm.ErrRecordNotFound) {
		fail(c, http.StatusNotFound, "CONNECTOR_NOT_FOUND", "连接器不存在")
		return
	}
	if err != nil {
		fail(c, http.StatusInternalServerError, "KILL_SWITCH_FAILED", "切换紧急熔断状态失败")
		return
	}
	if a.steering != nil {
		a.steering.Notify()
	}
	setAuditChange(c, "traction_kill_switch", connID, nil, gin.H{"domain_id": dID, "kill_switch": *in.KillSwitch, "revoked_leases": revokedCount})
	if a.hub != nil {
		a.hub.Broadcast("steering.status", gin.H{"kind": "traction", "id": connID, "network_domain_id": dID, "kill_switch": *in.KillSwitch})
	}
	ok(c, gin.H{"kill_switch": *in.KillSwitch, "updated_connectors": len(affectedConnectors), "revoked_leases": revokedCount})
}

// evaluateTractionOnEvent runs inside processEventBusinessEffects.
// Anti-loop invariant: events arriving via waf_traction only bump HitCount/LastHitAt
// and never trigger new diversion leases.
func (a *API) evaluateTractionOnEvent(ctx context.Context, tx *gorm.DB, event store.AttackEvent, alerts []store.Alert) []store.TractionLease {
	if strings.TrimSpace(event.SrcIP) == "" {
		return nil
	}
	payloadMap := map[string]any{}
	if len(event.Payload) > 0 {
		_ = json.Unmarshal(event.Payload, &payloadMap)
	}
	var tags []string
	if len(event.Tags) > 0 {
		_ = json.Unmarshal(event.Tags, &tags)
	}
	prov := protocol.ReadProvenance(payloadMap, tags)
	dID := store.EffectiveDomainID(prov.DomainID)

	if prov.IngressMode == protocol.IngressWAFTraction {
		q := tx.Model(&store.TractionLease{}).Where("active_slot IS NOT NULL AND status = ?", "active")
		if prov.LeaseID != "" {
			q = q.Where("id = ?", prov.LeaseID)
		} else {
			q = q.Where("domain_id = ? AND attacker_ip = ?", dID, event.SrcIP)
		}
		_ = q.Updates(map[string]any{
			"hit_count":   gorm.Expr("hit_count + 1"),
			"last_hit_at": event.Timestamp.UTC(),
		}).Error
		return nil
	}

	var policies []store.TractionPolicy
	if err := tx.Where("enabled = ? AND domain_id = ? AND trigger_source IN ?", true, dID, []string{"internal_detection", "both"}).
		Order("created_at ASC").Find(&policies).Error; err != nil || len(policies) == 0 {
		return nil
	}

	var hits []detection.Hit
	if len(event.Detections) > 0 {
		_ = json.Unmarshal(event.Detections, &hits)
	}
	maxRank := maxEventSeverityRank(hits, alerts)

	var triggered []store.TractionLease
	for _, pol := range policies {
		var cond tractionMatchConditions
		if json.Unmarshal(pol.MatchConditions, &cond) != nil {
			continue
		}
		if !matchesInternalTractionPolicy(event, hits, maxRank, cond) {
			continue
		}
		if cond.Threshold > 1 {
			win := cond.WindowSeconds
			if win < 1 {
				win = 60
			}
			var count int64
			from := event.Timestamp.Add(-time.Duration(win) * time.Second)
			if a.analytics != nil {
				val, err := a.analytics.CountAlertWindow(ctx, analytics.AlertWindowFilter{
					From: from, To: event.Timestamp, EventTypePattern: "*", Service: event.Service, SourceIP: event.SrcIP, NodeID: event.NodeID,
				})
				if err == nil {
					count = int64(val)
				}
			} else {
				tsCol, tsBound := sqlClock(tx, "ts")
				_ = tx.Model(&store.AttackEvent{}).
					Where(tsCol+" >= "+tsBound+" AND "+tsCol+" <= "+tsBound+" AND src_ip = ?", from, event.Timestamp, event.SrcIP).
					Count(&count).Error
			}
			if count < int64(cond.Threshold) {
				continue
			}
		}
		if pol.ConnectorID != nil && *pol.ConnectorID != "" {
			var conn store.TractionConnector
			if tx.Select("kill_switch").First(&conn, "id = ?", *pol.ConnectorID).Error == nil && conn.KillSwitch {
				continue
			}
		}
		polID := pol.ID
		lease, _, err := a.upsertActiveTractionLease(tx, upsertTractionLeaseParams{
			DomainID:       dID,
			AttackerIP:     event.SrcIP,
			PolicyID:       &polID,
			ConnectorID:    pol.ConnectorID,
			TargetPotID:    pol.TargetPotID,
			TargetUpstream: pol.TargetUpstream,
			SourceWAF:      "honeynet.detection",
			TriggerEventID: event.EventID,
			Reason:         fmt.Sprintf("自动检测触发：%s (%s)", pol.Name, event.EventType),
			TTLSeconds:     pol.TTLSeconds,
			Now:            time.Now().UTC(),
		})
		if err == nil {
			triggered = append(triggered, lease)
		}
	}
	return triggered
}

func severityRank(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	case "info":
		return 1
	default:
		return 0
	}
}

func maxEventSeverityRank(hits []detection.Hit, alerts []store.Alert) int {
	best := 0
	for _, h := range hits {
		best = max(best, severityRank(h.Severity))
	}
	for _, al := range alerts {
		best = max(best, severityRank(al.Level))
	}
	return best
}

func matchesInternalTractionPolicy(event store.AttackEvent, hits []detection.Hit, maxRank int, cond tractionMatchConditions) bool {
	if len(cond.EventTypes) > 0 {
		matchedType := false
		for _, pat := range cond.EventTypes {
			if ok, err := path.Match(pat, event.EventType); err == nil && ok {
				matchedType = true
				break
			}
		}
		if !matchedType {
			return false
		}
	}
	if len(cond.RuleKeys) > 0 {
		matchedKey := false
		for _, h := range hits {
			if slices.Contains(cond.RuleKeys, h.RuleKey) {
				matchedKey = true
				break
			}
		}
		if !matchedKey {
			return false
		}
	}
	wantRank := severityRank(cond.MinSeverity)
	if wantRank > 0 && maxRank < wantRank {
		// Allow explicit event_type policies (e.g. decoy.* or *.credential) when min_severity is info.
		return false
	}
	return true
}

// injectWireTractionConfig attaches transient PotTarget.Config["traction"] on
// the mTLS Agent wire snapshot without persisting secrets in pot_instances.config.
func injectWireTractionConfig(tx *gorm.DB, pot store.PotInstance, target *protocol.PotTarget) {
	injectWireTractionConfigWithDecrypt(tx, pot, target, nil)
}

func injectWireTractionConfigWithDecrypt(tx *gorm.DB, pot store.PotInstance, target *protocol.PotTarget, decrypt func([]byte) ([]byte, error)) {
	if tx == nil || target == nil {
		return
	}
	var connectors []store.TractionConnector
	if err := tx.Where("enabled = ? AND target_pot_id = ?", true, pot.ID).Order("created_at ASC").Find(&connectors).Error; err != nil || len(connectors) == 0 {
		return
	}
	proxies := []string{}
	requireSig := false
	secret := ""
	for _, conn := range connectors {
		for _, p := range decodeStringArray(conn.TrustedProxyCIDRs) {
			if !slices.Contains(proxies, p) {
				proxies = append(proxies, p)
			}
		}
		rawCfg := []byte(conn.Config)
		if decrypt != nil && len(rawCfg) > 0 {
			plain, decErr := decrypt(rawCfg)
			if decErr != nil {
				// Fail closed: never transmit raw enc:v1:... ciphertext to Agents.
				continue
			}
			rawCfg = plain
		}
		s := decodeTractionSecrets(datatypes.JSON(rawCfg))
		if conn.RequireSignature && s.AgentHMACSecret != "" {
			requireSig = true
			if secret == "" {
				secret = s.AgentHMACSecret
			}
		} else if secret == "" && s.AgentHMACSecret != "" {
			secret = s.AgentHMACSecret
		}
	}
	if len(proxies) == 0 {
		return
	}
	if target.Config == nil {
		target.Config = map[string]any{}
	} else {
		cloned := make(map[string]any, len(target.Config)+1)
		for k, v := range target.Config {
			cloned[k] = v
		}
		target.Config = cloned
	}
	proxyProto := protocol.ProxyProtocolOff
	if !store.IsWebPotService(pot.ServiceCode) {
		proxyProto = protocol.ProxyProtocolOptional
	}
	target.Config[protocol.TractionConfigKey] = protocol.TractionWireConfig{
		Enabled:          true,
		TrustedProxies:   proxies,
		RequireSignature: requireSig,
		HMACSecret:       secret,
		MaxSkewSeconds:   protocol.DefaultTractionMaxSkewSeconds,
		ProxyProtocol:    proxyProto,
	}
}

func uniqueNonEmpty(values ...string) []string {
	out := make([]string, 0, len(values))
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v != "" && !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}
