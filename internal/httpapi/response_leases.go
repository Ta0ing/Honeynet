package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/steering"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/gorm"
)

type responseDelivery struct {
	revision int64
	refID    string
	digest   string
	received bool
}

type createResponseLeaseInput struct {
	NodeID          string `json:"node_id"`
	NetworkDomainID string `json:"network_domain_id"`
	EpisodeID       string `json:"episode_id"`
	AttackerIP      string `json:"attacker_ip"`
	Action          string `json:"action"`
	TTLSeconds      int    `json:"ttl_seconds"`
	RatePerSec      int    `json:"rate_per_sec"`
	Burst           int    `json:"burst"`
	PCAPMaxBytes    int64  `json:"pcap_max_bytes"`
}

func normalizeResponseAction(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case protocol.ResponseActionBlock, protocol.ResponseActionRateLimit, protocol.ResponseActionCapturePCAP:
		return strings.ToLower(strings.TrimSpace(raw)), true
	default:
		return "", false
	}
}

func validateResponseLeaseInput(in *createResponseLeaseInput) (netip.Addr, error) {
	in.NodeID = strings.TrimSpace(in.NodeID)
	in.NetworkDomainID = store.EffectiveDomainID(in.NetworkDomainID)
	in.EpisodeID = strings.TrimSpace(in.EpisodeID)
	if in.NodeID == "" {
		return netip.Addr{}, errors.New("node_id 不能为空")
	}
	action, ok := normalizeResponseAction(in.Action)
	if !ok {
		return netip.Addr{}, errors.New("action 仅支持 block_ingress、rate_limit 或 capture_pcap")
	}
	in.Action = action
	// Strictly single canonical host IPv4 (/32) or IPv6 (/128).
	rawIP := strings.TrimSpace(in.AttackerIP)
	if strings.Contains(rawIP, "/") {
		pfx, err := netip.ParsePrefix(rawIP)
		if err != nil || (pfx.Addr().Is4() && pfx.Bits() != 32) || (pfx.Addr().Is6() && pfx.Bits() != 128) {
			return netip.Addr{}, errors.New("attacker_ip 仅允许单个主机地址（/32 或 /128），禁止网段封禁")
		}
	}
	addr, err := steering.ParseCanonicalHostIP(rawIP)
	if err != nil {
		return netip.Addr{}, err
	}
	in.AttackerIP = addr.String()

	if in.TTLSeconds == 0 {
		in.TTLSeconds = 900
	}
	if in.TTLSeconds < protocol.ResponseMinTTLSeconds || in.TTLSeconds > protocol.ResponseMaxTTLSeconds {
		return netip.Addr{}, errors.New("ttl_seconds 必须在 60 到 86400 秒之间")
	}
	switch in.Action {
	case protocol.ResponseActionRateLimit:
		if in.RatePerSec <= 0 {
			in.RatePerSec = 10
		}
		if in.Burst <= 0 {
			in.Burst = max(20, in.RatePerSec*2)
		}
	case protocol.ResponseActionCapturePCAP:
		if in.TTLSeconds > protocol.ResponsePCAPMaxSeconds {
			in.TTLSeconds = protocol.ResponsePCAPMaxSeconds
		}
		if in.PCAPMaxBytes <= 0 || in.PCAPMaxBytes > protocol.ResponsePCAPMaxBytes {
			in.PCAPMaxBytes = protocol.ResponsePCAPMaxBytes
		}
	}
	return addr, nil
}

func (a *API) checkResponseIPProtected(tx *gorm.DB, domainID string, addr netip.Addr) (bool, string, error) {
	guard, _, err := a.buildDomainProtectedSet(tx, store.EffectiveDomainID(domainID), "")
	if err != nil {
		return true, "protected_set_error", err
	}
	if guard == nil {
		return false, "", nil
	}
	if blocked, reason := guard.CheckDarkIP(addr); blocked {
		return true, reason, nil
	}
	return false, "", nil
}

func (a *API) checkResponseIPProtectedCached(tx *gorm.DB, domainID string, addr netip.Addr) (bool, string, error) {
	guard, _, err := a.buildDomainProtectedSetCached(tx, store.EffectiveDomainID(domainID))
	if err != nil {
		return true, "protected_set_error", err
	}
	if guard == nil {
		return false, "", nil
	}
	if blocked, reason := guard.CheckDarkIP(addr); blocked {
		return true, reason, nil
	}
	return false, "", nil
}

func (a *API) createResponseLeaseRecord(ctx context.Context, in createResponseLeaseInput) (store.ResponseLease, int, string, error) {
	addr, err := validateResponseLeaseInput(&in)
	if err != nil {
		return store.ResponseLease{}, http.StatusBadRequest, "INVALID_ARGUMENT", err
	}
	db := a.db.WithContext(ctx)
	var node store.Node
	if dbHasTable(db, &store.Node{}) {
		if err := db.Select("id", "status", "primary_domain_id").First(&node, "id = ?", in.NodeID).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return store.ResponseLease{}, http.StatusNotFound, "NODE_NOT_FOUND", errors.New("目标节点不存在")
			}
			return store.ResponseLease{}, http.StatusInternalServerError, "NODE_QUERY_FAILED", err
		}
		if node.Status == nodeStatusQuarantined {
			return store.ResponseLease{}, http.StatusConflict, "NODE_QUARANTINED", errors.New("目标节点处于安全隔离状态")
		}
	}

	now := time.Now().UTC()
	var lease store.ResponseLease
	var protectedReason string
	err = db.Transaction(func(tx *gorm.DB) error {
		expireDueResponseLeases(tx, now)
		blocked, reason, pErr := a.checkResponseIPProtected(tx, in.NetworkDomainID, addr)
		if pErr != nil {
			return pErr
		}
		if blocked {
			protectedReason = reason
			return errProtectedAddress
		}
		active := true
		lease = store.ResponseLease{
			Base:            store.NewBase(),
			NodeID:          in.NodeID,
			NetworkDomainID: in.NetworkDomainID,
			EpisodeID:       in.EpisodeID,
			AttackerIP:      addr.String(),
			Action:          in.Action,
			ActiveSlot:      &active,
			Status:          "active",
			RatePerSec:      in.RatePerSec,
			Burst:           in.Burst,
			PCAPMaxBytes:    in.PCAPMaxBytes,
			ExpiresAt:       now.Add(time.Duration(in.TTLSeconds) * time.Second),
			Revision:        now.UnixNano(),
		}
		if err := tx.Create(&lease).Error; err != nil {
			if isUniqueConstraintError(err) {
				return errors.New("active response lease already exists for node/ip/action")
			}
			return err
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, errProtectedAddress) {
			return store.ResponseLease{}, http.StatusConflict, "PROTECTED_ADDRESS", errors.New("目标 IP 命中受保护地址集合，已拒绝主动响应 (" + protectedReason + ")")
		}
		if strings.Contains(err.Error(), "already exists") {
			return store.ResponseLease{}, http.StatusConflict, "RESPONSE_LEASE_EXISTS", errors.New("该节点对同一 IP 与动作已存在有效租约")
		}
		return store.ResponseLease{}, http.StatusInternalServerError, "RESPONSE_LEASE_CREATE_FAILED", err
	}
	if a.agents != nil {
		_ = a.agents.SendResponseApply(lease.NodeID)
	}
	if a.hub != nil {
		a.hub.Broadcast("steering.lease", gin.H{
			"kind":              "response",
			"id":                lease.ID,
			"node_id":           lease.NodeID,
			"network_domain_id": lease.NetworkDomainID,
			"action":            lease.Action,
			"status":            lease.Status,
		})
	}
	return lease, http.StatusCreated, "", nil
}

func expireDueResponseLeasesAffected(tx *gorm.DB, now time.Time) []string {
	if tx == nil || !dbHasTable(tx, &store.ResponseLease{}) {
		return nil
	}
	now = now.UTC()
	expCol, expBound := sqlClock(tx, "expires_at")
	var dueNodeIDs []string
	_ = tx.Model(&store.ResponseLease{}).
		Distinct("node_id").
		Where("active_slot IS NOT NULL AND "+expCol+" <= "+expBound, now).
		Pluck("node_id", &dueNodeIDs).Error
	if len(dueNodeIDs) == 0 {
		return nil
	}
	res := tx.Model(&store.ResponseLease{}).
		Where("active_slot IS NOT NULL AND "+expCol+" <= "+expBound, now).
		Updates(map[string]any{"status": "expired", "active_slot": nil, "updated_at": now})
	if res.Error != nil || res.RowsAffected == 0 {
		return nil
	}
	return dueNodeIDs
}

func expireDueResponseLeases(tx *gorm.DB, now time.Time) {
	_ = expireDueResponseLeasesAffected(tx, now)
}

func (a *API) listResponseLeases(c *gin.Context) {
	p, s := page(c)
	db := a.db.WithContext(c.Request.Context())
	if !dbHasTable(db, &store.ResponseLease{}) {
		ok(c, pageResult([]store.ResponseLease{}, 0, p, s))
		return
	}
	expireDueResponseLeases(db, time.Now().UTC())
	q := db.Model(&store.ResponseLease{})
	if dID := queryDomainFilter(c); dID != "" {
		q = q.Where("network_domain_id = ?", dID)
	}
	if nid := strings.TrimSpace(c.Query("node_id")); nid != "" {
		q = q.Where("node_id = ?", nid)
	}
	if status := strings.TrimSpace(c.Query("status")); status != "" {
		q = q.Where("status = ?", status)
	}
	if act := strings.TrimSpace(c.Query("action")); act != "" {
		q = q.Where("action = ?", act)
	}
	if attackerIP := strings.TrimSpace(c.Query("attacker_ip")); attackerIP != "" {
		if addr, err := steering.ParseCanonicalHostIP(attackerIP); err == nil {
			q = q.Where("attacker_ip = ?", addr.String())
		} else {
			q = q.Where("attacker_ip = ?", attackerIP)
		}
	}
	var total int64
	if err := q.Count(&total).Error; err != nil {
		fail(c, http.StatusInternalServerError, "RESPONSE_LEASE_QUERY_FAILED", "查询主动响应租约失败")
		return
	}
	var items []store.ResponseLease
	if int64(p-1) <= total/int64(s) {
		if err := q.Order("created_at DESC, id DESC").Offset((p - 1) * s).Limit(s).Find(&items).Error; err != nil {
			fail(c, http.StatusInternalServerError, "RESPONSE_LEASE_QUERY_FAILED", "查询主动响应租约失败")
			return
		}
	} else {
		items = []store.ResponseLease{}
	}
	ok(c, pageResult(items, total, p, s))
}

func (a *API) createResponseLease(c *gin.Context) {
	var in createResponseLeaseInput
	if err := c.ShouldBindJSON(&in); err != nil {
		fail(c, http.StatusBadRequest, "INVALID_ARGUMENT", "主动响应租约参数格式无效")
		return
	}
	lease, status, code, err := a.createResponseLeaseRecord(c.Request.Context(), in)
	if err != nil {
		fail(c, status, code, err.Error())
		return
	}
	setAuditChange(c, "response_lease", lease.ID, nil, lease)
	created(c, lease)
}

func (a *API) revokeResponseLease(c *gin.Context) {
	id := c.Param("id")
	db := a.db.WithContext(c.Request.Context())
	if !dbHasTable(db, &store.ResponseLease{}) {
		fail(c, http.StatusNotFound, "RESPONSE_LEASE_NOT_FOUND", "主动响应租约不存在")
		return
	}
	var lease store.ResponseLease
	if err := db.First(&lease, "id = ?", id).Error; err != nil {
		fail(c, http.StatusNotFound, "RESPONSE_LEASE_NOT_FOUND", "主动响应租约不存在")
		return
	}
	now := time.Now().UTC()
	if err := db.Model(&store.ResponseLease{}).Where("id = ?", lease.ID).Updates(map[string]any{
		"status":      "revoked",
		"active_slot": nil,
		"revision":    gorm.Expr("revision + 1"),
		"updated_at":  now,
	}).Error; err != nil {
		fail(c, http.StatusInternalServerError, "RESPONSE_LEASE_REVOKE_FAILED", "撤销主动响应租约失败")
		return
	}
	lease.Status = "revoked"
	lease.ActiveSlot = nil
	if a.agents != nil {
		_ = a.agents.SendResponseApply(lease.NodeID)
	}
	setAuditChange(c, "response_lease", lease.ID, gin.H{"status": "active"}, gin.H{"status": "revoked"})
	ok(c, lease)
}

func (a *API) triggerResponseKillSwitch(c *gin.Context) {
	var req struct {
		NodeID          string `json:"node_id"`
		NetworkDomainID string `json:"network_domain_id"`
		Reason          string `json:"reason"`
	}
	if c.Request.ContentLength > 0 {
		if err := c.ShouldBindJSON(&req); err != nil {
			fail(c, http.StatusBadRequest, "INVALID_ARGUMENT", "请求格式无效")
			return
		}
	}
	db := a.db.WithContext(c.Request.Context())
	if !dbHasTable(db, &store.ResponseLease{}) {
		ok(c, gin.H{"revoked_count": 0, "kill_switch": true})
		return
	}
	scope := func() *gorm.DB {
		q := db.Model(&store.ResponseLease{}).Where("active_slot IS NOT NULL")
		if nid := strings.TrimSpace(req.NodeID); nid != "" {
			q = q.Where("node_id = ?", nid)
		}
		if did := strings.TrimSpace(req.NetworkDomainID); did != "" {
			q = q.Where("network_domain_id = ?", store.EffectiveDomainID(did))
		}
		return q
	}
	var nodeIDs []string
	_ = scope().Distinct().Pluck("node_id", &nodeIDs).Error
	now := time.Now().UTC()
	res := scope().Updates(map[string]any{
		"status":      "killed",
		"active_slot": nil,
		"revision":    gorm.Expr("revision + 1"),
		"updated_at":  now,
	})
	if res.Error != nil {
		fail(c, http.StatusInternalServerError, "KILL_SWITCH_FAILED", "全局急停执行失败")
		return
	}
	// Push explicit kill_switch=true snapshot to affected nodes (plus targeted node_id if specified).
	if nid := strings.TrimSpace(req.NodeID); nid != "" && !slices.Contains(nodeIDs, nid) {
		nodeIDs = append(nodeIDs, nid)
	}
	if a.agents != nil {
		for _, nid := range nodeIDs {
			_ = a.agents.SendResponseKillSwitch(nid)
		}
	}
	setAuditChange(c, "response_kill_switch", firstNonEmptyString(req.NodeID, "global"), nil, gin.H{"revoked_count": res.RowsAffected, "reason": req.Reason, "nodes": nodeIDs})
	ok(c, gin.H{"revoked_count": res.RowsAffected, "kill_switch": true, "nodes": nodeIDs})
}

func computeResponseApplyDigest(leases []protocol.ResponseLease) string {
	lines := make([]string, 0, len(leases))
	for _, l := range leases {
		lines = append(lines, l.LeaseID+"|"+l.AttackerIP+"|"+l.Action+"|"+strconv.Itoa(l.RatePerSec)+"|"+strconv.Itoa(l.Burst))
	}
	sort.Strings(lines)
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return hex.EncodeToString(sum[:])
}

type responsePolicyInput struct {
	Name            string `json:"name"`
	Enabled         *bool  `json:"enabled"`
	NetworkDomainID string `json:"network_domain_id"`
	TriggerStage    string `json:"trigger_stage"`
	MinRiskScore    *int   `json:"min_risk_score"`
	Action          string `json:"action"`
	DurationSec     int    `json:"duration_sec"`
	RatePerSec      int    `json:"rate_per_sec"`
	Burst           int    `json:"burst"`
	NodeID          string `json:"node_id"`
	PCAPMaxBytes    int64  `json:"pcap_max_bytes"`
}

func (a *API) validateResponsePolicy(ctx context.Context, in responsePolicyInput, out *store.ResponsePolicy) (int, string, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" || utf8.RuneCountInString(name) > 128 {
		return http.StatusBadRequest, "INVALID_ARGUMENT", errors.New("策略名称须为 1-128 个字符")
	}
	stage := strings.ToLower(strings.TrimSpace(in.TriggerStage))
	if store.EpisodeStageRank(stage) < 1 {
		return http.StatusBadRequest, "INVALID_TRIGGER_STAGE", errors.New("trigger_stage 仅支持 recon、probing、credential_access、lateral_pivot 或 payload_staging")
	}
	action, okAction := normalizeResponseAction(in.Action)
	if !okAction {
		return http.StatusBadRequest, "INVALID_ACTION", errors.New("action 仅支持 block_ingress、rate_limit 或 capture_pcap")
	}
	minRisk := 85
	if in.MinRiskScore != nil {
		minRisk = *in.MinRiskScore
	}
	if minRisk < 0 || minRisk > 100 {
		return http.StatusBadRequest, "INVALID_RISK_SCORE", errors.New("min_risk_score 必须在 0 到 100 之间")
	}
	dur := in.DurationSec
	if dur == 0 {
		dur = 600
	}
	if dur < store.MinResponsePolicyDurationSec || dur > store.MaxResponsePolicyDurationSec {
		return http.StatusBadRequest, "INVALID_DURATION", errors.New("duration_sec 必须在 60 到 86400 秒之间")
	}
	ratePerSec, burst, pcapBytes := in.RatePerSec, in.Burst, in.PCAPMaxBytes
	switch action {
	case protocol.ResponseActionRateLimit:
		if ratePerSec <= 0 {
			ratePerSec = 10
		}
		if burst <= 0 {
			burst = max(20, ratePerSec*2)
		}
	case protocol.ResponseActionCapturePCAP:
		if dur > protocol.ResponsePCAPMaxSeconds {
			dur = protocol.ResponsePCAPMaxSeconds
		}
		if pcapBytes <= 0 || pcapBytes > protocol.ResponsePCAPMaxBytes {
			pcapBytes = protocol.ResponsePCAPMaxBytes
		}
	}
	db := a.db.WithContext(ctx)
	domID := strings.TrimSpace(in.NetworkDomainID)
	if domID != "" {
		domID = store.EffectiveDomainID(domID)
		if !domainExists(db, domID) {
			return http.StatusNotFound, "DOMAIN_NOT_FOUND", errors.New("所属网络域不存在")
		}
	}
	// Fail closed: confirm BuildProtectedSet loads cleanly for the policy domain.
	checkDom := domID
	if checkDom == "" {
		checkDom = store.DefaultNetworkDomainID
	}
	if _, _, pErr := a.buildDomainProtectedSet(db, checkDom, ""); pErr != nil {
		return http.StatusInternalServerError, "PROTECTED_SET_ERROR", errors.New("受保护地址集合校验失败")
	}
	nodeID := strings.TrimSpace(in.NodeID)
	if nodeID != "" && dbHasTable(db, &store.Node{}) {
		var node store.Node
		if err := db.Select("id", "status").First(&node, "id = ?", nodeID).Error; err != nil || node.Status == "revoked" {
			return http.StatusNotFound, "NODE_NOT_FOUND", errors.New("指定的目标节点不存在或已吊销")
		}
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	out.Name = name
	out.Enabled = enabled
	out.NetworkDomainID = domID
	out.TriggerStage = stage
	out.MinRiskScore = minRisk
	out.Action = action
	out.DurationSec = dur
	out.RatePerSec = ratePerSec
	out.Burst = burst
	out.NodeID = nodeID
	out.PCAPMaxBytes = pcapBytes
	return 0, "", nil
}

func (a *API) listResponsePolicies(c *gin.Context) {
	db := a.db.WithContext(c.Request.Context())
	if !dbHasTable(db, &store.ResponsePolicy{}) {
		ok(c, gin.H{"items": []store.ResponsePolicy{}, "total": 0})
		return
	}
	q := db.Model(&store.ResponsePolicy{})
	if dID := queryDomainFilter(c); dID != "" {
		q = q.Where("network_domain_id = '' OR network_domain_id = ?", dID)
	}
	var items []store.ResponsePolicy
	if err := q.Order("created_at DESC, id DESC").Find(&items).Error; err != nil {
		fail(c, http.StatusInternalServerError, "RESPONSE_POLICY_QUERY_FAILED", "查询自动响应策略失败")
		return
	}
	ok(c, gin.H{"items": items, "total": len(items)})
}

func (a *API) createResponsePolicy(c *gin.Context) {
	var in responsePolicyInput
	if err := c.ShouldBindJSON(&in); err != nil {
		fail(c, http.StatusBadRequest, "INVALID_ARGUMENT", "自动响应策略参数格式无效")
		return
	}
	pol := store.ResponsePolicy{Base: store.NewBase()}
	if st, code, err := a.validateResponsePolicy(c.Request.Context(), in, &pol); err != nil {
		fail(c, st, code, err.Error())
		return
	}
	if err := a.db.WithContext(c.Request.Context()).Create(&pol).Error; err != nil {
		fail(c, http.StatusInternalServerError, "RESPONSE_POLICY_CREATE_FAILED", "创建自动响应策略失败")
		return
	}
	setAuditChange(c, "response_policy", pol.ID, nil, pol)
	created(c, pol)
}

func (a *API) updateResponsePolicy(c *gin.Context) {
	db := a.db.WithContext(c.Request.Context())
	var pol store.ResponsePolicy
	if err := db.First(&pol, "id = ?", c.Param("id")).Error; err != nil {
		fail(c, http.StatusNotFound, "RESPONSE_POLICY_NOT_FOUND", "自动响应策略不存在")
		return
	}
	var in responsePolicyInput
	if err := c.ShouldBindJSON(&in); err != nil {
		fail(c, http.StatusBadRequest, "INVALID_ARGUMENT", "自动响应策略参数格式无效")
		return
	}
	before := pol
	if st, code, err := a.validateResponsePolicy(c.Request.Context(), in, &pol); err != nil {
		fail(c, st, code, err.Error())
		return
	}
	if err := db.Model(&store.ResponsePolicy{}).Where("id = ?", pol.ID).Select(
		"name", "enabled", "network_domain_id", "trigger_stage", "min_risk_score",
		"action", "duration_sec", "rate_per_sec", "burst", "node_id", "pcap_max_bytes", "updated_at",
	).Updates(&pol).Error; err != nil {
		fail(c, http.StatusInternalServerError, "RESPONSE_POLICY_UPDATE_FAILED", "更新自动响应策略失败")
		return
	}
	setAuditChange(c, "response_policy", pol.ID, before, pol)
	ok(c, pol)
}

func (a *API) deleteResponsePolicy(c *gin.Context) {
	db := a.db.WithContext(c.Request.Context())
	var pol store.ResponsePolicy
	if err := db.First(&pol, "id = ?", c.Param("id")).Error; err != nil {
		fail(c, http.StatusNotFound, "RESPONSE_POLICY_NOT_FOUND", "自动响应策略不存在")
		return
	}
	if err := db.Delete(&pol).Error; err != nil {
		fail(c, http.StatusInternalServerError, "RESPONSE_POLICY_DELETE_FAILED", "删除自动响应策略失败")
		return
	}
	setAuditChange(c, "response_policy", pol.ID, pol, nil)
	okEmpty(c)
}

// evaluateResponsePoliciesOnEpisode auto-escalates qualifying AttackEpisodes
// into finite-TTL ResponseLeases inside the ingest transaction, failing closed
// on BuildProtectedSet collisions or errors.
func (a *API) evaluateResponsePoliciesOnEpisode(_ context.Context, tx *gorm.DB, ep store.AttackEpisode, fallbackNodeID string) []store.ResponseLease {
	if tx == nil || !dbHasTable(tx, &store.ResponsePolicy{}) || !dbHasTable(tx, &store.ResponseLease{}) {
		return nil
	}
	if ep.Status != "active" || strings.TrimSpace(ep.SourceIP) == "" {
		return nil
	}
	addr, err := steering.ParseCanonicalHostIP(ep.SourceIP)
	if err != nil {
		return nil
	}
	epDom := store.EffectiveDomainID(ep.NetworkDomainID)
	epRank := store.EpisodeStageRank(ep.Stage)
	var policies []store.ResponsePolicy
	if err := tx.Where("enabled = ? AND (network_domain_id = '' OR network_domain_id = ?) AND min_risk_score <= ?", true, epDom, ep.RiskScore).
		Find(&policies).Error; err != nil || len(policies) == 0 {
		return nil
	}
	blocked, _, pErr := a.checkResponseIPProtectedCached(tx, epDom, addr)
	if pErr != nil || blocked {
		// Fail closed: never auto-escalate against protected infrastructure.
		return nil
	}
	now := time.Now().UTC()
	var created []store.ResponseLease
	for _, pol := range policies {
		if epRank < store.EpisodeStageRank(pol.TriggerStage) {
			continue
		}
		targetNodeID := firstNonEmptyString(pol.NodeID, fallbackNodeID)
		if targetNodeID == "" {
			continue
		}
		var existing int64
		if tx.Model(&store.ResponseLease{}).
			Where("node_id = ? AND attacker_ip = ? AND action = ? AND active_slot IS NOT NULL", targetNodeID, addr.String(), pol.Action).
			Count(&existing).Error == nil && existing > 0 {
			continue
		}
		active := true
		dur := pol.DurationSec
		if dur < store.MinResponsePolicyDurationSec {
			dur = 600
		}
		lease := store.ResponseLease{
			Base:            store.NewBase(),
			NodeID:          targetNodeID,
			NetworkDomainID: epDom,
			EpisodeID:       ep.ID,
			AttackerIP:      addr.String(),
			Action:          pol.Action,
			ActiveSlot:      &active,
			Status:          "active",
			RatePerSec:      pol.RatePerSec,
			Burst:           pol.Burst,
			PCAPMaxBytes:    pol.PCAPMaxBytes,
			ExpiresAt:       now.Add(time.Duration(dur) * time.Second),
			Revision:        now.UnixNano(),
		}
		if err := tx.Create(&lease).Error; err != nil {
			continue
		}
		_ = tx.Model(&store.ResponsePolicy{}).Where("id = ?", pol.ID).Update("last_triggered_at", now).Error
		created = append(created, lease)
	}
	return created
}

func (a *API) dispatchEscalatedResponseLeases(leases []store.ResponseLease) {
	for _, lease := range leases {
		if a.agents != nil {
			_ = a.agents.SendResponseApply(lease.NodeID)
		}
		if a.hub != nil {
			a.hub.Broadcast("steering.lease", gin.H{
				"kind":              "response",
				"id":                lease.ID,
				"node_id":           lease.NodeID,
				"network_domain_id": lease.NetworkDomainID,
				"action":            lease.Action,
				"status":            lease.Status,
				"auto_escalated":    true,
			})
		}
	}
}

func (g *AgentGateway) SendResponseKillSwitch(nodeID string) error {
	unlock := g.lockNode(nodeID)
	defer unlock()
	g.mu.RLock()
	client := g.connections[nodeID]
	g.mu.RUnlock()
	if client == nil {
		if g.enqueueRemoteCommand(nodeID, "response.kill_switch", 0) {
			return nil
		}
		return errNodeOffline
	}
	refID := uuid.NewString()
	cmd := protocol.ResponseApply{
		NodeID:         nodeID,
		Revision:       time.Now().UnixNano(),
		KillSwitch:     true,
		ProtectedCIDRs: g.collectNodeProtectedCIDRs(nodeID),
		Leases:         []protocol.ResponseLease{},
	}
	return client.writeWithID(refID, protocol.ResponseApplyCommand, cmd)
}

func (g *AgentGateway) collectNodeProtectedCIDRs(nodeID string) []string {
	if g.db == nil || g.protectedResolver == nil {
		return []string{}
	}
	domainID := store.DefaultNetworkDomainID
	var node store.Node
	if err := g.db.Select("primary_domain_id").First(&node, "id = ?", nodeID).Error; err == nil {
		domainID = store.EffectiveDomainID(node.PrimaryDomainID)
	}
	return g.protectedResolver(g.db, domainID)
}

func (g *AgentGateway) SendResponseApply(nodeID string) error {
	unlock := g.lockNode(nodeID)
	defer unlock()
	g.mu.RLock()
	client := g.connections[nodeID]
	g.mu.RUnlock()
	if client == nil {
		if g.enqueueRemoteCommand(nodeID, "response.apply", 0) {
			return nil
		}
		return errNodeOffline
	}
	return g.sendResponseApplyLocked(client)
}

func (g *AgentGateway) sendResponseApplyLocked(client *agentConnection) error {
	if g.db == nil || !dbHasTable(g.db, &store.ResponseLease{}) {
		return nil
	}
	nodeID := client.nodeID
	now := time.Now().UTC()
	var rows []store.ResponseLease
	err := g.db.Transaction(func(tx *gorm.DB) error {
		expireDueResponseLeases(tx, now)
		return tx.Where("node_id = ? AND active_slot IS NOT NULL", nodeID).
			Order("created_at ASC, id ASC").Find(&rows).Error
	})
	if err != nil {
		return err
	}
	domainSet := []string{}
	leases := make([]protocol.ResponseLease, 0, len(rows))
	var maxRev int64
	for _, r := range rows {
		dID := store.EffectiveDomainID(r.NetworkDomainID)
		if !slices.Contains(domainSet, dID) {
			domainSet = append(domainSet, dID)
		}
		if r.Revision > maxRev {
			maxRev = r.Revision
		}
		leases = append(leases, protocol.ResponseLease{
			LeaseID:         r.ID,
			NetworkDomainID: dID,
			EpisodeID:       r.EpisodeID,
			AttackerIP:      r.AttackerIP,
			Action:          r.Action,
			RatePerSec:      r.RatePerSec,
			Burst:           r.Burst,
			PCAPMaxBytes:    r.PCAPMaxBytes,
			ExpiresAtUnix:   r.ExpiresAt.UTC().Unix(),
		})
	}
	if maxRev == 0 {
		maxRev = now.UnixNano()
	}
	protected := []string{}
	if g.protectedResolver != nil {
		if len(domainSet) == 0 {
			domainSet = append(domainSet, store.DefaultNetworkDomainID)
		}
		for _, dID := range domainSet {
			for _, cidr := range g.protectedResolver(g.db, dID) {
				if !slices.Contains(protected, cidr) {
					protected = append(protected, cidr)
				}
			}
		}
	}
	cmd := protocol.ResponseApply{
		NodeID:         nodeID,
		Revision:       maxRev,
		ProtectedCIDRs: protected,
		Leases:         leases,
	}
	refID := uuid.NewString()
	client.response = responseDelivery{
		revision: maxRev,
		refID:    refID,
		digest:   computeResponseApplyDigest(leases),
	}
	return client.writeWithID(refID, protocol.ResponseApplyCommand, cmd)
}

func (g *AgentGateway) acceptResponseReceipt(client *agentConnection, r protocol.ResponseReceipt) {
	if g.db == nil || !dbHasTable(g.db, &store.ResponseLease{}) {
		return
	}
	if r.NodeID != "" && r.NodeID != client.nodeID {
		return
	}
	status := "active"
	switch r.Status {
	case protocol.ResponseStatusBypassedProtected:
		status = "bypassed_protected"
	case protocol.ResponseStatusError:
		status = "error"
	}
	for _, leaseID := range r.ActiveLeaseIDs {
		updates := map[string]any{
			"applied_digest": clampVARCHAR(r.AppliedDigest, 64),
			"updated_at":     time.Now().UTC(),
		}
		if r.Status != "" {
			updates["status"] = status
		}
		_ = g.db.Model(&store.ResponseLease{}).
			Where("id = ? AND node_id = ?", leaseID, client.nodeID).
			Updates(updates).Error
		if r.PCAPArtifactSHA != "" {
			_ = g.db.Model(&store.ResponseLease{}).
				Where("id = ? AND node_id = ? AND action = ?", leaseID, client.nodeID, protocol.ResponseActionCapturePCAP).
				Update("pcap_artifact_sha", clampVARCHAR(strings.ToLower(r.PCAPArtifactSHA), 64)).Error
		}
	}
	if r.AppliedDigest != "" {
		client.response.received = true
	}
	if g.console != nil {
		g.console.Broadcast("steering.receipt", gin.H{
			"kind":             "response",
			"node_id":          client.nodeID,
			"applied_revision": r.AppliedRevision,
			"applied_digest":   r.AppliedDigest,
			"status":           r.Status,
			"error":            r.Error,
		})
	}
}
