package httpapi

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/analytics"
	"github.com/honeynet/honeynet/internal/steering"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/datatypes"
	"gorm.io/gorm"
)

const (
	delegationTokenPrefix  = "hn_dt_"
	delegationMaxTTLSec    = 3600
	scopeInvestigationRead = "investigation:read"
	scopeResponsePropose   = "response:propose"
	delegatedContextKey    = "auth.delegated"
	delegationIDContextKey = "auth.delegation_id"
	delegationScopesKey    = "auth.delegation_scopes"
	delegationDomainKey    = "auth.delegation_domain_id"
	proposalTTL            = 10 * time.Minute

	actionKindResponseLease  = "response.lease"
	actionKindTractionLease  = "traction.lease"
	actionKindNodeQuarantine = "node.quarantine"
	actionKindPersonaApply   = "persona.apply"
)

func generateDelegationToken() (plaintext, tokenHash, prefix string, err error) {
	raw := make([]byte, 32)
	if _, err = rand.Read(raw); err != nil {
		return "", "", "", err
	}
	plaintext = delegationTokenPrefix + base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(plaintext))
	tokenHash = hex.EncodeToString(sum[:])
	prefix = plaintext
	if len(prefix) > 12 {
		prefix = prefix[:12]
	}
	return plaintext, tokenHash, prefix, nil
}

func roleRank(role string) int {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "admin":
		return 3
	case "operator":
		return 2
	case "viewer":
		return 1
	default:
		return 0
	}
}

const (
	mcpRateLimitWindow = time.Minute
	mcpRateLimitMax    = 60
)

type mcpRateBucket struct {
	windowStart time.Time
	count       int
}

const (
	mcpRateLimitSweepThresh   = 4096
	mcpRateLimitMaxEntries    = 16384
	mcpRateLimitSweepInterval = time.Second
)

type mcpRateLimiter struct {
	mu         sync.Mutex
	now        func() time.Time
	buckets    map[string]mcpRateBucket
	lastSweep  time.Time
	sweepCount int64
}

func newMCPRateLimiter() *mcpRateLimiter {
	return &mcpRateLimiter{now: time.Now, buckets: make(map[string]mcpRateBucket)}
}

func (l *mcpRateLimiter) allow(key string) bool {
	if l == nil {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	b, exists := l.buckets[key]
	if b.windowStart.IsZero() || now.Sub(b.windowStart) >= mcpRateLimitWindow {
		b = mcpRateBucket{windowStart: now}
	}
	b.count++
	if !exists && len(l.buckets) >= mcpRateLimitMaxEntries {
		l.sweepExpiredLocked(now)
		for len(l.buckets) >= mcpRateLimitMaxEntries {
			for k := range l.buckets {
				delete(l.buckets, k)
				break
			}
		}
	} else if len(l.buckets) > mcpRateLimitSweepThresh {
		l.sweepExpiredLocked(now)
	}
	l.buckets[key] = b
	return b.count <= mcpRateLimitMax
}

func (l *mcpRateLimiter) sweepExpiredLocked(now time.Time) {
	if !l.lastSweep.IsZero() && now.Sub(l.lastSweep) < mcpRateLimitSweepInterval {
		return
	}
	l.lastSweep = now
	l.sweepCount++
	for k, v := range l.buckets {
		if now.Sub(v.windowStart) >= mcpRateLimitWindow {
			delete(l.buckets, k)
		}
	}
}

func (a *API) lookupDelegationToken(raw string) (*store.DelegationToken, error) {
	if a.db == nil || !dbHasTable(a.db, &store.DelegationToken{}) {
		return nil, gorm.ErrRecordNotFound
	}
	h := hashBearerToken(raw)
	var tok store.DelegationToken
	if err := a.db.Where("token_hash = ?", h).First(&tok).Error; err != nil {
		return nil, err
	}
	return &tok, nil
}

// rejectDelegationTokens ensures POST /api/v1/proposals/:id/execute strictly
// returns 403 FORBIDDEN for any delegation token (never allowing automated execution).
func (a *API) rejectDelegationTokens() gin.HandlerFunc {
	return func(c *gin.Context) {
		if raw, ok := bearerToken(c.GetHeader("Authorization")); ok {
			if strings.HasPrefix(raw, delegationTokenPrefix) {
				a.recordAudit(c, "", "", "AUTH_DENIED", auditRouteObject(c), map[string]any{"method": c.Request.Method, "status": http.StatusForbidden, "code": "DELEGATION_TOKEN_FORBIDDEN"}, true)
				fail(c, http.StatusForbidden, "DELEGATION_TOKEN_FORBIDDEN", "MCP 访问令牌禁止执行变更请求，请使用控制台人工会话")
				c.Abort()
				return
			}
			if _, err := a.lookupDelegationToken(raw); err == nil {
				a.recordAudit(c, "", "", "AUTH_DENIED", auditRouteObject(c), map[string]any{"method": c.Request.Method, "status": http.StatusForbidden, "code": "DELEGATION_TOKEN_FORBIDDEN"}, true)
				fail(c, http.StatusForbidden, "DELEGATION_TOKEN_FORBIDDEN", "MCP 访问令牌禁止执行变更请求，请使用控制台人工会话")
				c.Abort()
				return
			}
		}
		c.Next()
	}
}

func (a *API) listDelegationTokens(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	db := a.db.WithContext(c.Request.Context())
	if !dbHasTable(db, &store.DelegationToken{}) {
		ok(c, []store.DelegationToken{})
		return
	}
	var items []store.DelegationToken
	q := db.Order("created_at DESC")
	user := currentUser(c)
	if user.Role != "admin" {
		q = q.Where("user_id = ?", user.ID)
	}
	if err := q.Find(&items).Error; err != nil {
		fail(c, http.StatusInternalServerError, "DELEGATION_QUERY_FAILED", "查询 MCP 访问令牌失败")
		return
	}
	ok(c, items)
}

func (a *API) createDelegationToken(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	var req struct {
		TTLSeconds      int      `json:"ttl_seconds"`
		NetworkDomainID string   `json:"network_domain_id"`
		Scopes          []string `json:"scopes"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "INVALID_ARGUMENT", "MCP 访问令牌请求格式无效")
		return
	}
	if req.TTLSeconds <= 0 {
		req.TTLSeconds = delegationMaxTTLSec
	}
	if req.TTLSeconds > delegationMaxTTLSec {
		fail(c, http.StatusBadRequest, "TTL_TOO_LONG", "MCP 访问令牌有效期不能超过 3600 秒")
		return
	}
	if len(req.Scopes) == 0 {
		req.Scopes = []string{scopeInvestigationRead, scopeResponsePropose}
	}
	cleanScopes := make([]string, 0, len(req.Scopes))
	for _, s := range req.Scopes {
		sc := strings.TrimSpace(s)
		if sc != scopeInvestigationRead && sc != scopeResponsePropose {
			fail(c, http.StatusBadRequest, "INVALID_SCOPE", "仅支持 investigation:read 与 response:propose 权限范围")
			return
		}
		if !slices.Contains(cleanScopes, sc) {
			cleanScopes = append(cleanScopes, sc)
		}
	}
	user := currentUser(c)
	plaintext, tokenHash, prefix, err := generateDelegationToken()
	if err != nil {
		fail(c, http.StatusInternalServerError, "TOKEN_GEN_FAILED", "生成 MCP 访问令牌失败")
		return
	}
	scopesJSON, _ := json.Marshal(cleanScopes)
	now := time.Now().UTC()
	rec := store.DelegationToken{
		Base:             store.NewBase(),
		UserID:           user.ID,
		UserTokenVersion: user.TokenVersion,
		MaxRole:          user.Role,
		NetworkDomainID:  store.EffectiveDomainID(req.NetworkDomainID),
		Scopes:           datatypes.JSON(scopesJSON),
		TokenHash:        tokenHash,
		TokenPrefix:      prefix,
		ExpiresAt:        now.Add(time.Duration(req.TTLSeconds) * time.Second),
	}
	if err := a.db.WithContext(c.Request.Context()).Create(&rec).Error; err != nil {
		fail(c, http.StatusInternalServerError, "DELEGATION_CREATE_FAILED", "保存 MCP 访问令牌失败")
		return
	}
	setAuditChange(c, "delegation_token", rec.ID, nil, gin.H{"prefix": prefix, "scopes": cleanScopes, "expires_at": rec.ExpiresAt})
	created(c, gin.H{
		"token":             plaintext, // One-time plaintext disclosure; only SHA-256 is stored.
		"delegation_token":  rec,
		"token_prefix":      rec.TokenPrefix,
		"scopes":            cleanScopes,
		"network_domain_id": rec.NetworkDomainID,
		"expires_at":        rec.ExpiresAt,
		"id":                rec.ID,
	})
}

func (a *API) revokeDelegationToken(c *gin.Context) {
	id := c.Param("id")
	db := a.db.WithContext(c.Request.Context())
	var rec store.DelegationToken
	if err := db.First(&rec, "id = ?", id).Error; err != nil {
		fail(c, http.StatusNotFound, "DELEGATION_NOT_FOUND", "MCP 访问令牌不存在")
		return
	}
	user := currentUser(c)
	if user.Role != "admin" && rec.UserID != user.ID {
		fail(c, http.StatusForbidden, "FORBIDDEN", "只能吊销本人签发的 MCP 访问令牌")
		return
	}
	now := time.Now().UTC()
	if err := db.Model(&store.DelegationToken{}).Where("id = ?", rec.ID).Update("revoked_at", now).Error; err != nil {
		fail(c, http.StatusInternalServerError, "DELEGATION_REVOKE_FAILED", "吊销 MCP 访问令牌失败")
		return
	}
	setAuditChange(c, "delegation_token", rec.ID, gin.H{"revoked": false}, gin.H{"revoked": true})
	okEmpty(c)
}

func isPendingProposalStatus(status string) bool {
	return status == store.ProposalStatusPendingConfirm || status == "pending"
}

func (a *API) listProposals(c *gin.Context) {
	p, s := page(c)
	db := a.db.WithContext(c.Request.Context())
	if !dbHasTable(db, &store.ActionProposal{}) {
		ok(c, pageResult([]store.ActionProposal{}, 0, p, s))
		return
	}
	q := db.Model(&store.ActionProposal{})
	if status := strings.TrimSpace(c.Query("status")); status != "" {
		if isPendingProposalStatus(status) {
			q = q.Where("status IN ?", []string{store.ProposalStatusPendingConfirm, "pending"})
		} else {
			q = q.Where("status = ?", status)
		}
	}
	if dID := queryDomainFilter(c); dID != "" {
		q = q.Where("network_domain_id = ?", dID)
	}
	var total int64
	if err := q.Count(&total).Error; err != nil {
		fail(c, http.StatusInternalServerError, "PROPOSAL_QUERY_FAILED", "查询变更提案失败")
		return
	}
	var items []store.ActionProposal
	if int64(p-1) <= total/int64(s) {
		if err := q.Order("created_at DESC, id DESC").Offset((p - 1) * s).Limit(s).Find(&items).Error; err != nil {
			fail(c, http.StatusInternalServerError, "PROPOSAL_QUERY_FAILED", "查询变更提案失败")
			return
		}
	} else {
		items = []store.ActionProposal{}
	}
	ok(c, pageResult(items, total, p, s))
}

func canonicalProposalDigest(actionKind, domainID string, params map[string]any) (json.RawMessage, string) {
	canonical := map[string]any{
		"action_kind":       actionKind,
		"network_domain_id": store.EffectiveDomainID(domainID),
		"params":            params,
	}
	raw, _ := json.Marshal(canonical)
	sum := sha256.Sum256(raw)
	paramsJSON, _ := json.Marshal(params)
	return paramsJSON, hex.EncodeToString(sum[:])
}

func (a *API) mcpStatus(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	ok(c, gin.H{
		"enabled":          a.cfg.AIMcpEnabled,
		"endpoint":         "/api/v1/mcp",
		"proposal_ttl_sec": int(proposalTTL.Seconds()),
		"tools":            mcpToolDefinitions(),
	})
}

func (a *API) rejectActionProposal(c *gin.Context) {
	if c.GetBool(delegatedContextKey) {
		fail(c, http.StatusForbidden, "DELEGATION_TOKEN_FORBIDDEN", "MCP 访问令牌禁止拒绝待审批操作请求")
		return
	}
	var req struct {
		Reason string `json:"reason"`
	}
	if c.Request.ContentLength > 0 {
		if err := c.ShouldBindJSON(&req); err != nil {
			fail(c, http.StatusBadRequest, "INVALID_ARGUMENT", "拒绝参数格式无效")
			return
		}
	}
	reason := clampVARCHAR(strings.TrimSpace(req.Reason), 255)
	db := a.db.WithContext(c.Request.Context())
	var proposal store.ActionProposal
	if err := db.First(&proposal, "id = ?", c.Param("id")).Error; err != nil {
		fail(c, http.StatusNotFound, "PROPOSAL_NOT_FOUND", "变更提案不存在")
		return
	}
	if !isPendingProposalStatus(proposal.Status) {
		fail(c, http.StatusConflict, "PROPOSAL_NOT_PENDING", "仅待确认提案可被拒绝")
		return
	}
	now := time.Now().UTC()
	user := currentUser(c)
	updates := map[string]any{
		"status":        store.ProposalStatusRejected,
		"reject_reason": reason,
		"confirmed_by":  user.ID,
		"confirmed_at":  now,
		"updated_at":    now,
	}
	rejectRes := db.Model(&store.ActionProposal{}).
		Where("id = ? AND status IN ?", proposal.ID, []string{store.ProposalStatusPendingConfirm, "pending"}).
		Updates(updates)
	if rejectRes.Error != nil {
		fail(c, http.StatusInternalServerError, "PROPOSAL_REJECT_FAILED", "拒绝提案失败")
		return
	}
	if rejectRes.RowsAffected != 1 {
		fail(c, http.StatusConflict, "PROPOSAL_NOT_PENDING", "仅待确认提案可被拒绝")
		return
	}
	proposal.Status = store.ProposalStatusRejected
	proposal.RejectReason = reason
	proposal.ConfirmedBy = user.ID
	proposal.ConfirmedAt = &now
	setAuditChange(c, "action_proposal_reject", proposal.ID, gin.H{"status": store.ProposalStatusPendingConfirm}, gin.H{"status": store.ProposalStatusRejected, "reason": reason})
	ok(c, gin.H{"proposal": proposal})
}

func (a *API) executeActionProposal(c *gin.Context) {
	if c.GetBool(delegatedContextKey) {
		fail(c, http.StatusForbidden, "DELEGATION_TOKEN_FORBIDDEN", "MCP 访问令牌禁止执行变更请求")
		return
	}
	var req struct {
		Confirm        bool   `json:"confirm"`
		ProposalSHA256 string `json:"proposal_sha256"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "INVALID_ARGUMENT", "确认参数格式无效")
		return
	}
	if !req.Confirm {
		fail(c, http.StatusBadRequest, "CONFIRM_REQUIRED", "执行提案必须显式传递 confirm: true")
		return
	}
	providedDigest := strings.ToLower(strings.TrimSpace(req.ProposalSHA256))
	if len(providedDigest) != 64 {
		fail(c, http.StatusBadRequest, "PROPOSAL_SHA256_REQUIRED", "必须提供 64 位十六进制 proposal_sha256")
		return
	}
	db := a.db.WithContext(c.Request.Context())
	var proposal store.ActionProposal
	if err := db.First(&proposal, "id = ?", c.Param("id")).Error; err != nil {
		fail(c, http.StatusNotFound, "PROPOSAL_NOT_FOUND", "变更提案不存在")
		return
	}
	if !isPendingProposalStatus(proposal.Status) {
		fail(c, http.StatusConflict, "PROPOSAL_NOT_PENDING", "提案已执行、已拒绝、已过期或已取消")
		return
	}
	if time.Now().UTC().After(proposal.ExpiresAt) {
		_ = db.Model(&proposal).Update("status", store.ProposalStatusExpired).Error
		fail(c, http.StatusConflict, "PROPOSAL_EXPIRED", "变更提案已过期，请重新生成")
		return
	}
	if subtle.ConstantTimeCompare([]byte(providedDigest), []byte(strings.ToLower(proposal.ProposalSHA256))) != 1 {
		fail(c, http.StatusConflict, "PROPOSAL_DIGEST_MISMATCH", "proposal_sha256 与提案快照不一致")
		return
	}

	var params map[string]any
	if err := json.Unmarshal(proposal.CanonicalParams, &params); err != nil {
		fail(c, http.StatusInternalServerError, "PROPOSAL_CORRUPT", "提案快照损坏")
		return
	}
	_, recomputed := canonicalProposalDigest(proposal.ActionKind, proposal.NetworkDomainID, params)
	if subtle.ConstantTimeCompare([]byte(recomputed), []byte(strings.ToLower(proposal.ProposalSHA256))) != 1 {
		fail(c, http.StatusConflict, "PROPOSAL_INTEGRITY_FAILED", "提案内容完整性校验失败")
		return
	}

	ctx := c.Request.Context()
	claimNow := time.Now().UTC()
	expCol, expBound := sqlClock(db, "expires_at")
	claim := db.Model(&store.ActionProposal{}).
		Where("id = ? AND status IN ? AND "+expCol+" > "+expBound,
			proposal.ID, []string{store.ProposalStatusPendingConfirm, "pending"}, claimNow).
		Updates(map[string]any{
			"status":     store.ProposalStatusExecuting,
			"updated_at": claimNow,
		})
	if claim.Error != nil {
		fail(c, http.StatusInternalServerError, "PROPOSAL_CLAIM_FAILED", "锁定变更提案失败")
		return
	}
	if claim.RowsAffected != 1 {
		fail(c, http.StatusConflict, "PROPOSAL_NOT_PENDING", "提案正在执行、已执行、已拒绝、已过期或已取消")
		return
	}
	user := currentUser(c)
	markFailed := func(reason string) {
		failNow := time.Now().UTC()
		res := db.Model(&store.ActionProposal{}).
			Where("id = ? AND status = ?", proposal.ID, store.ProposalStatusExecuting).
			Updates(map[string]any{
				"status":        store.ProposalStatusFailed,
				"reject_reason": clampVARCHAR(strings.TrimSpace(reason), 255),
				"confirmed_by":  user.ID,
				"confirmed_at":  failNow,
				"updated_at":    failNow,
			})
		if res.Error != nil || res.RowsAffected != 1 {
			log.Printf("proposal %s failed transition to failed: rows=%d err=%v", proposal.ID, res.RowsAffected, res.Error)
		}
	}

	execResp := gin.H{}
	auditExtra := gin.H{"status": store.ProposalStatusExecuted, "proposal_sha256": proposal.ProposalSHA256, "action_kind": proposal.ActionKind}

	switch proposal.ActionKind {
	case actionKindResponseLease, protocol.ResponseActionBlock, protocol.ResponseActionRateLimit, protocol.ResponseActionCapturePCAP:
		var leaseIn createResponseLeaseInput
		if err := json.Unmarshal(proposal.CanonicalParams, &leaseIn); err != nil {
			markFailed("提案参数无法解析")
			fail(c, http.StatusBadRequest, "INVALID_PROPOSAL_PARAMS", "提案参数无法解析")
			return
		}
		if leaseIn.Action == "" && proposal.ActionKind != actionKindResponseLease {
			leaseIn.Action = proposal.ActionKind
		}
		leaseIn.NetworkDomainID = proposal.NetworkDomainID
		lease, status, code, err := a.createResponseLeaseRecord(ctx, leaseIn)
		if err != nil {
			markFailed(err.Error())
			fail(c, status, code, err.Error())
			return
		}
		execResp["lease"] = lease
		auditExtra["lease_id"] = lease.ID

	case actionKindTractionLease:
		var trIn struct {
			NetworkDomainID string  `json:"network_domain_id"`
			AttackerIP      string  `json:"attacker_ip"`
			ConnectorID     *string `json:"connector_id"`
			TargetPotID     *string `json:"target_pot_id"`
			TargetUpstream  string  `json:"target_upstream"`
			TTLSeconds      int     `json:"ttl_seconds"`
			Reason          string  `json:"reason"`
		}
		if err := json.Unmarshal(proposal.CanonicalParams, &trIn); err != nil {
			markFailed("牵引提案参数无法解析")
			fail(c, http.StatusBadRequest, "INVALID_PROPOSAL_PARAMS", "牵引提案参数无法解析")
			return
		}
		dID := store.EffectiveDomainID(proposal.NetworkDomainID)
		potID, upstream, _, err := a.resolvePotOrUpstream(db, dID, trIn.TargetPotID, trIn.TargetUpstream)
		if err != nil {
			markFailed(err.Error())
			fail(c, http.StatusBadRequest, "INVALID_LEASE", err.Error())
			return
		}
		var lease store.TractionLease
		err = db.Transaction(func(tx *gorm.DB) error {
			var txErr error
			lease, _, txErr = a.upsertActiveTractionLease(tx, upsertTractionLeaseParams{
				DomainID:       dID,
				AttackerIP:     trIn.AttackerIP,
				ConnectorID:    trIn.ConnectorID,
				TargetPotID:    potID,
				TargetUpstream: upstream,
				SourceWAF:      "mcp-proposal",
				Reason:         trIn.Reason,
				TTLSeconds:     trIn.TTLSeconds,
				Now:            time.Now().UTC(),
			})
			return txErr
		})
		if errors.Is(err, errProtectedAddress) {
			markFailed("attacker_ip 命中受保护地址护栏，拒绝牵引")
			fail(c, http.StatusConflict, "PROTECTED_ADDRESS", "attacker_ip 命中受保护地址护栏，拒绝牵引")
			return
		}
		if err != nil {
			markFailed(err.Error())
			fail(c, http.StatusBadRequest, "INVALID_LEASE", err.Error())
			return
		}
		if a.steering != nil {
			a.steering.Notify()
		}
		if a.hub != nil {
			a.hub.Broadcast("steering.lease", gin.H{"kind": "traction", "id": lease.ID, "network_domain_id": dID, "status": lease.Status})
		}
		execResp["lease"] = presentTractionLease(lease, loadDomainNames(db)[dID])
		auditExtra["lease_id"] = lease.ID

	case actionKindNodeQuarantine:
		var qIn struct {
			NodeID string `json:"node_id"`
			Reason string `json:"reason"`
		}
		if err := json.Unmarshal(proposal.CanonicalParams, &qIn); err != nil {
			markFailed("隔离提案参数无法解析")
			fail(c, http.StatusBadRequest, "INVALID_PROPOSAL_PARAMS", "隔离提案参数无法解析")
			return
		}
		nodeRes, _, st, code, err := a.applyNodeQuarantine(ctx, qIn.NodeID, qIn.Reason)
		if err != nil {
			markFailed(err.Error())
			fail(c, st, code, err.Error())
			return
		}
		execResp["node"] = nodeRes
		auditExtra["node_id"] = qIn.NodeID

	case actionKindPersonaApply:
		var pIn personaApplyInput
		if err := json.Unmarshal(proposal.CanonicalParams, &pIn); err != nil {
			markFailed("主机指纹配置请求参数无法解析")
			fail(c, http.StatusBadRequest, "INVALID_PROPOSAL_PARAMS", "主机指纹配置请求参数无法解析")
			return
		}
		pIn.DryRun = false
		if strings.TrimSpace(pIn.BindIP) != "" && pIn.BindIP != "*" {
			if addr, err := steering.ParseCanonicalHostIP(pIn.BindIP); err == nil {
				if blocked, reason, pErr := a.checkResponseIPProtected(db, proposal.NetworkDomainID, addr); pErr != nil {
					markFailed("受保护地址集合校验失败")
					fail(c, http.StatusInternalServerError, "PROTECTED_SET_ERROR", "受保护地址集合校验失败")
					return
				} else if blocked {
					markFailed("bind_ip 命中受保护地址集合 (" + reason + ")")
					fail(c, http.StatusConflict, "PROTECTED_ADDRESS", "bind_ip 命中受保护地址集合 ("+reason+")")
					return
				}
			}
		}
		pRes, st, code, msg := a.executePersonaApply(ctx, pIn)
		if st != http.StatusOK {
			markFailed(msg)
			fail(c, st, code, msg)
			return
		}
		execResp["persona_result"] = pRes
		auditExtra["node_id"] = pIn.NodeID
		auditExtra["persona_id"] = pIn.PersonaID

	default:
		markFailed("不支持的提案动作类型: " + proposal.ActionKind)
		fail(c, http.StatusBadRequest, "UNSUPPORTED_ACTION_KIND", "不支持的提案动作类型: "+proposal.ActionKind)
		return
	}

	now := time.Now().UTC()
	fin := db.Model(&store.ActionProposal{}).
		Where("id = ? AND status = ?", proposal.ID, store.ProposalStatusExecuting).
		Updates(map[string]any{
			"status":       store.ProposalStatusExecuted,
			"confirmed_by": user.ID,
			"confirmed_at": now,
			"updated_at":   now,
		})
	if fin.Error != nil || fin.RowsAffected != 1 {
		log.Printf("proposal %s executed side effect but failed to persist executed status: rows=%d err=%v", proposal.ID, fin.RowsAffected, fin.Error)
		fail(c, http.StatusInternalServerError, "PROPOSAL_FINALIZE_FAILED", "提案动作已执行，但状态落库失败，请核查租约与审计日志")
		return
	}
	proposal.Status = store.ProposalStatusExecuted
	proposal.ConfirmedBy = user.ID
	proposal.ConfirmedAt = &now
	execResp["proposal"] = proposal
	setAuditChange(c, "action_proposal_execute", proposal.ID, gin.H{"status": store.ProposalStatusPendingConfirm}, auditExtra)
	ok(c, execResp)
}

type mcpRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

func mcpResult(c *gin.Context, id any, result any) {
	c.JSON(http.StatusOK, gin.H{"jsonrpc": "2.0", "id": id, "result": result})
}

func mcpError(c *gin.Context, id any, code int, msg string) {
	c.JSON(http.StatusOK, gin.H{"jsonrpc": "2.0", "id": id, "error": gin.H{"code": code, "message": msg}})
}

func (a *API) authenticateMCP(c *gin.Context) bool {
	raw, ok := bearerToken(c.GetHeader("Authorization"))
	if !ok {
		fail(c, http.StatusUnauthorized, "UNAUTHORIZED", "需要控制台 JWT 或 MCP 访问令牌")
		return false
	}
	// Check delegation token first (hashed lookup only).
	if strings.HasPrefix(raw, delegationTokenPrefix) {
		tok, err := a.lookupDelegationToken(raw)
		if err != nil {
			fail(c, http.StatusUnauthorized, "TOKEN_INVALID", "MCP 访问令牌无效")
			return false
		}
		now := time.Now().UTC()
		if tok.RevokedAt != nil || now.After(tok.ExpiresAt) {
			fail(c, http.StatusUnauthorized, "TOKEN_REVOKED", "MCP 访问令牌已过期或已吊销")
			return false
		}
		var u store.User
		if err := a.db.Select("id", "username", "role", "enabled", "token_version").First(&u, "id = ?", tok.UserID).Error; err != nil {
			fail(c, http.StatusUnauthorized, "TOKEN_REVOKED", "MCP 访问令牌关联用户不存在")
			return false
		}
		if !u.Enabled {
			fail(c, http.StatusUnauthorized, "TOKEN_REVOKED", "MCP 访问令牌关联用户已被禁用")
			return false
		}
		if tok.UserTokenVersion != 0 && u.TokenVersion != tok.UserTokenVersion {
			fail(c, http.StatusUnauthorized, "TOKEN_REVOKED", "MCP 访问令牌已随账号凭据变更而失效，请重新签发")
			return false
		}
		if roleRank(tok.MaxRole) == 0 || roleRank(u.Role) < roleRank(tok.MaxRole) {
			fail(c, http.StatusUnauthorized, "TOKEN_REVOKED", "MCP 访问令牌关联用户权限已变更，请重新签发")
			return false
		}
		var scopes []string
		_ = json.Unmarshal(tok.Scopes, &scopes)
		_ = a.db.Model(&store.DelegationToken{}).Where("id = ?", tok.ID).Update("last_used_at", now).Error
		c.Set(userContextKey, AuthUser{ID: u.ID, Username: u.Username, Role: tok.MaxRole})
		c.Set(delegatedContextKey, true)
		c.Set(delegationIDContextKey, tok.ID)
		c.Set(delegationScopesKey, scopes)
		c.Set(delegationDomainKey, store.EffectiveDomainID(tok.NetworkDomainID))
		return true
	}
	user, err := a.tokens.Parse(raw)
	if err != nil {
		fail(c, http.StatusUnauthorized, "TOKEN_INVALID", "登录状态已失效")
		return false
	}
	c.Set(userContextKey, user)
	c.Set(delegatedContextKey, false)
	return true
}

func hasMCPScope(c *gin.Context, required string) bool {
	if !c.GetBool(delegatedContextKey) {
		return true
	}
	raw, _ := c.Get(delegationScopesKey)
	scopes, _ := raw.([]string)
	return slices.Contains(scopes, required)
}

func (a *API) handleMCP(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	if !a.cfg.AIMcpEnabled {
		fail(c, http.StatusForbidden, "MCP_DISABLED", "MCP 接口默认关闭，需在配置中显式启用 ai.mcp_enabled")
		return
	}
	rateKey := c.ClientIP()
	if raw, ok := bearerToken(c.GetHeader("Authorization")); ok && len(raw) >= 12 {
		rateKey += "|" + hashBearerToken(raw)[:16]
	}
	if a.mcpLimiter != nil && !a.mcpLimiter.allow(rateKey) {
		c.Header("Retry-After", "60")
		fail(c, http.StatusTooManyRequests, "RATE_LIMITED", "MCP 请求过于频繁，请稍后重试")
		return
	}
	if !a.authenticateMCP(c) {
		return
	}
	var req mcpRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		mcpError(c, nil, -32700, "invalid JSON-RPC payload")
		return
	}
	switch req.Method {
	case "initialize":
		mcpResult(c, req.ID, gin.H{
			"protocolVersion": "2024-11-05",
			"capabilities":    gin.H{"tools": gin.H{}},
			"serverInfo":      gin.H{"name": "honeynet-mcp", "version": a.cfg.Version},
		})
	case "ping":
		mcpResult(c, req.ID, gin.H{})
	case "tools/list":
		mcpResult(c, req.ID, gin.H{"tools": mcpToolDefinitions()})
	case "tools/call":
		var call struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &call); err != nil || strings.TrimSpace(call.Name) == "" {
			mcpError(c, req.ID, -32602, "invalid tools/call params")
			return
		}
		out, err := a.executeMCPTool(c, strings.TrimSpace(call.Name), call.Arguments)
		if err != nil {
			mcpError(c, req.ID, -32000, err.Error())
			return
		}
		text, _ := json.Marshal(out)
		mcpResult(c, req.ID, gin.H{
			"content": []gin.H{{"type": "text", "text": string(text)}},
		})
	default:
		mcpError(c, req.ID, -32601, "method not found")
	}
}

func mcpToolDefinitions() []gin.H {
	return []gin.H{
		{"name": "list_episodes", "description": "查询攻击事件（脱敏只读）"},
		{"name": "get_episode", "description": "获取攻击事件详情（脱敏只读）"},
		{"name": "list_dossiers", "description": "查询攻击者画像（脱敏只读）"},
		{"name": "get_dossier", "description": "获取攻击者画像与关联事件（脱敏只读）"},
		{"name": "recent_security_events", "description": "查询最近原始日志摘要（不含原始报文或凭据）"},
		{"name": "attacker_timeline", "description": "按 IP 聚合攻击活动时间线（脱敏只读）"},
		{"name": "detection_rule_summary", "description": "读取当前启用检测规则摘要（脱敏只读）"},
		{"name": "list_response_leases", "description": "查看当前生效的封禁与响应记录（脱敏只读）"},
		{"name": "get_canary_causal_chain", "description": "读取追踪令牌横向移动记录（脱敏只读）"},
		{"name": "inspect_artifact_summary", "description": "查询捕获样本与 PCAP 摘要元数据（不含样本字节）"},
		{"name": "get_steering_and_response_posture", "description": "读取流量牵引、空闲 IP 引流、BGP 与封禁响应状态摘要（脱敏只读）"},
		{"name": "propose_response_lease", "description": "仅提交待批请求：封禁与响应（需人工确认后执行）"},
		{"name": "propose_block_ingress", "description": "仅提交待批请求：单主机入站封禁（需人工确认后执行）"},
		{"name": "propose_rate_limit", "description": "仅提交待批请求：单主机连接限速（需人工确认后执行）"},
		{"name": "propose_capture_pcap", "description": "仅提交待批请求：按需自动抓包（需人工确认后执行）"},
		{"name": "propose_traction_lease", "description": "仅提交待批请求：WAF 单主机牵引（需人工确认后执行）"},
		{"name": "propose_node_quarantine", "description": "仅提交待批请求：节点安全隔离（需人工确认后执行）"},
		{"name": "propose_persona_apply", "description": "仅提交待批请求：应用主机指纹配置（需人工确认后执行）"},
	}
}

func (a *API) executeMCPTool(c *gin.Context, name string, args json.RawMessage) (any, error) {
	switch name {
	case "list_episodes", "get_episode", "list_dossiers", "get_dossier",
		"recent_security_events", "attacker_timeline", "detection_rule_summary", "list_response_leases",
		"get_canary_causal_chain", "inspect_artifact_summary", "get_steering_and_response_posture":
		if !hasMCPScope(c, scopeInvestigationRead) {
			return nil, errors.New("missing required scope: investigation:read")
		}
		return a.runMCPReadTool(c, name, args)
	case "propose_response_lease":
		return a.createMCPProposal(c, "", args)
	case "propose_block_ingress":
		return a.createMCPProposal(c, protocol.ResponseActionBlock, args)
	case "propose_rate_limit":
		return a.createMCPProposal(c, protocol.ResponseActionRateLimit, args)
	case "propose_capture_pcap":
		return a.createMCPProposal(c, protocol.ResponseActionCapturePCAP, args)
	case "propose_traction_lease":
		return a.createMCPTractionProposal(c, args)
	case "propose_node_quarantine":
		return a.createMCPNodeQuarantineProposal(c, args)
	case "propose_persona_apply":
		return a.createMCPPersonaApplyProposal(c, args)
	default:
		return nil, errors.New("unknown tool: " + name)
	}
}

func (a *API) runMCPReadTool(c *gin.Context, name string, args json.RawMessage) (any, error) {
	db := a.db.WithContext(c.Request.Context())
	domScope := ""
	if c.GetBool(delegatedContextKey) {
		domScope = strings.TrimSpace(c.GetString(delegationDomainKey))
	}
	switch name {
	case "list_episodes":
		var items []store.AttackEpisode
		q := db.Model(&store.AttackEpisode{})
		if domScope != "" {
			q = q.Where("network_domain_id = ?", domScope)
		}
		_ = q.Order("risk_score DESC, last_seen_at DESC").Limit(50).Find(&items).Error
		return gin.H{"items": items, "count": len(items)}, nil
	case "get_episode":
		var in struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(args, &in); err != nil || in.ID == "" {
			return nil, errors.New("id is required")
		}
		var item store.AttackEpisode
		q := db.Model(&store.AttackEpisode{}).Where("id = ?", in.ID)
		if domScope != "" {
			q = q.Where("network_domain_id = ?", domScope)
		}
		if err := q.First(&item).Error; err != nil {
			return nil, errors.New("episode not found")
		}
		return item, nil
	case "list_dossiers":
		var items []store.AttackerDossier
		q := db.Model(&store.AttackerDossier{})
		if domScope != "" {
			sub := db.Model(&store.AttackEpisode{}).Select("dossier_id").Where("network_domain_id = ?", domScope)
			q = q.Where("id IN (?)", sub)
		}
		_ = q.Order("max_risk_score DESC, last_seen_at DESC").Limit(50).Find(&items).Error
		return gin.H{"items": items, "count": len(items)}, nil
	case "get_dossier":
		var in struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(args, &in); err != nil || in.ID == "" {
			return nil, errors.New("id is required")
		}
		var item store.AttackerDossier
		if err := db.First(&item, "id = ?", in.ID).Error; err != nil {
			return nil, errors.New("dossier not found")
		}
		var eps []store.AttackEpisode
		epQ := db.Model(&store.AttackEpisode{}).Where("dossier_id = ?", item.ID)
		if domScope != "" {
			epQ = epQ.Where("network_domain_id = ?", domScope)
		}
		_ = epQ.Order("last_seen_at DESC").Limit(50).Find(&eps).Error
		if domScope != "" && len(eps) == 0 {
			return nil, errors.New("dossier not found")
		}
		return gin.H{"dossier": item, "episodes": eps}, nil
	case "recent_security_events":
		if a.analytics != nil {
			in := struct {
				SourceIP string `json:"source_ip"`
				NodeID   string `json:"node_id"`
				Hours    int    `json:"hours"`
				Limit    int    `json:"limit"`
			}{Hours: 24, Limit: 25}
			if len(args) > 0 && string(args) != "null" {
				if err := json.Unmarshal(args, &in); err != nil {
					return nil, errors.New("invalid recent events tool input")
				}
			}
			if in.Hours < 1 || in.Hours > 24*30 {
				in.Hours = 24
			}
			if in.Limit < 1 || in.Limit > 100 {
				in.Limit = 25
			}
			page, err := a.analytics.List(c.Request.Context(), analytics.EventFilter{
				ExactSourceIP:   strings.TrimSpace(in.SourceIP),
				NodeID:          strings.TrimSpace(in.NodeID),
				NetworkDomainID: domScope,
				From:            time.Now().Add(-time.Duration(in.Hours) * time.Hour),
				To:              time.Now(),
				Limit:           in.Limit,
				CursorMode:      true,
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
		var rows []store.AttackEvent
		if dbHasTable(db, &store.AttackEvent{}) {
			q := db.Model(&store.AttackEvent{}).Select("event_id, node_id, service, event_type, ts, src_ip, dst_ip, dst_port, geo, asn, detections")
			if domScope != "" {
				q = filterEventProvenanceSQL(q, db, "", domScope)
			}
			_ = q.Order("ts DESC").Limit(25).Find(&rows).Error
		}
		return gin.H{"items": rows, "count": len(rows)}, nil
	case "attacker_timeline":
		var in struct {
			SourceIP string `json:"source_ip"`
			Days     int    `json:"days"`
		}
		in.Days = 30
		if err := json.Unmarshal(args, &in); err != nil || strings.TrimSpace(in.SourceIP) == "" {
			return nil, errors.New("source_ip is required")
		}
		srcIP := strings.TrimSpace(in.SourceIP)
		if in.Days < 1 || in.Days > 365 {
			in.Days = 30
		}
		if a.analytics != nil {
			if domScope == "" {
				return aiAttackerEvidenceTool{analytics: a.analytics}.Execute(c.Request.Context(), args)
			}
			page, err := a.analytics.List(c.Request.Context(), analytics.EventFilter{
				ExactSourceIP:   srcIP,
				NetworkDomainID: domScope,
				From:            time.Now().AddDate(0, 0, -in.Days),
				To:              time.Now(),
				Limit:           100,
				CursorMode:      true,
			})
			if err != nil {
				return nil, err
			}
			svcCounts := map[string]uint64{}
			typeCounts := map[string]uint64{}
			var firstSeen, lastSeen time.Time
			for _, ev := range page.Items {
				svcCounts[ev.Service]++
				typeCounts[ev.EventType]++
				if firstSeen.IsZero() || ev.EventTime.Before(firstSeen) {
					firstSeen = ev.EventTime
				}
				if lastSeen.IsZero() || ev.EventTime.After(lastSeen) {
					lastSeen = ev.EventTime
				}
			}
			return gin.H{"source_ip": srcIP, "network_domain_id": domScope, "count": len(page.Items), "first_seen": firstSeen, "last_seen": lastSeen, "services": svcCounts, "event_types": typeCounts}, nil
		}
		var count int64
		if dbHasTable(db, &store.AttackEvent{}) {
			q := db.Model(&store.AttackEvent{}).Where("src_ip = ?", srcIP)
			if domScope != "" {
				q = filterEventProvenanceSQL(q, db, "", domScope)
			}
			_ = q.Count(&count).Error
		}
		return gin.H{"source_ip": srcIP, "count": count}, nil
	case "detection_rule_summary":
		return aiRuleSummaryTool{api: a}.Execute(c.Request.Context(), args)
	case "list_response_leases":
		var rows []store.ResponseLease
		if dbHasTable(db, &store.ResponseLease{}) {
			expireDueResponseLeases(db, time.Now().UTC())
			q := db.Model(&store.ResponseLease{})
			if domScope != "" {
				q = q.Where("network_domain_id = ?", domScope)
			}
			_ = q.Order("created_at DESC").Limit(50).Find(&rows).Error
		}
		return gin.H{"items": rows, "count": len(rows)}, nil
	case "get_canary_causal_chain":
		return a.queryCanaryCausalChain(c.Request.Context(), domScope, args)
	case "inspect_artifact_summary":
		return a.queryArtifactSummary(c.Request.Context(), domScope, args)
	case "get_steering_and_response_posture":
		return a.querySteeringAndResponsePosture(c.Request.Context(), domScope, args)
	default:
		return nil, errors.New("unsupported read tool")
	}
}

func (a *API) saveMCPProposal(c *gin.Context, actionKind, domainID string, paramsMap map[string]any, protectedCheck string, blast map[string]any, rollback string) (store.ActionProposal, error) {
	db := a.db.WithContext(c.Request.Context())
	domainID = store.EffectiveDomainID(domainID)
	paramsJSON, digest := canonicalProposalDigest(actionKind, domainID, paramsMap)
	var existing store.ActionProposal
	if err := db.Where("proposal_sha256 = ?", digest).First(&existing).Error; err == nil {
		return existing, nil
	}
	blastJSON, _ := json.Marshal(blast)
	user := currentUser(c)
	proposal := store.ActionProposal{
		Base:            store.Base{ID: uuid.NewString()},
		ProposerUserID:  user.ID,
		DelegationID:    c.GetString(delegationIDContextKey),
		ActionKind:      actionKind,
		NetworkDomainID: domainID,
		CanonicalParams: datatypes.JSON(paramsJSON),
		ProposalSHA256:  digest,
		ProtectedCheck:  clampVARCHAR(protectedCheck, 32),
		BlastRadius:     datatypes.JSON(blastJSON),
		RollbackPreview: clampVARCHAR(rollback, 512),
		Status:          store.ProposalStatusPendingConfirm,
		ExpiresAt:       time.Now().UTC().Add(proposalTTL),
	}
	if err := db.Create(&proposal).Error; err != nil {
		return store.ActionProposal{}, err
	}
	return proposal, nil
}

func (a *API) enforceProposalDomainScope(c *gin.Context, domainID string) (string, error) {
	resolved := store.EffectiveDomainID(domainID)
	if c.GetBool(delegatedContextKey) {
		domScope := strings.TrimSpace(c.GetString(delegationDomainKey))
		if domScope != "" && resolved != domScope {
			return "", errors.New("cross-domain proposal forbidden")
		}
	}
	return resolved, nil
}

func (a *API) createMCPProposal(c *gin.Context, subAction string, args json.RawMessage) (any, error) {
	if !hasMCPScope(c, scopeResponsePropose) {
		return nil, errors.New("missing required scope: response:propose")
	}
	var in createResponseLeaseInput
	if err := json.Unmarshal(args, &in); err != nil {
		return nil, errors.New("invalid proposal arguments")
	}
	if subAction != "" {
		in.Action = subAction
	}
	domID, err := a.enforceProposalDomainScope(c, in.NetworkDomainID)
	if err != nil {
		return nil, err
	}
	in.NetworkDomainID = domID
	addr, err := validateResponseLeaseInput(&in)
	if err != nil {
		return nil, err
	}
	db := a.db.WithContext(c.Request.Context())
	blocked, reason, pErr := a.checkResponseIPProtected(db, in.NetworkDomainID, addr)
	protectedCheck := "passed"
	if pErr != nil {
		protectedCheck = "error"
	} else if blocked {
		protectedCheck = "blocked:" + reason
	}
	paramsMap := map[string]any{
		"node_id":           in.NodeID,
		"network_domain_id": in.NetworkDomainID,
		"episode_id":        in.EpisodeID,
		"attacker_ip":       in.AttackerIP,
		"action":            in.Action,
		"ttl_seconds":       in.TTLSeconds,
		"rate_per_sec":      in.RatePerSec,
		"burst":             in.Burst,
		"pcap_max_bytes":    in.PCAPMaxBytes,
	}
	blast := map[string]any{
		"scope":       "single_host",
		"node_id":     in.NodeID,
		"attacker_ip": in.AttackerIP,
		"action":      in.Action,
		"ttl_seconds": in.TTLSeconds,
	}
	return a.saveMCPProposal(c, actionKindResponseLease, in.NetworkDomainID, paramsMap, protectedCheck, blast,
		"到期自动释放或调用 POST /api/v1/response/leases/:id/revoke 立即回滚")
}

func (a *API) createMCPTractionProposal(c *gin.Context, args json.RawMessage) (any, error) {
	if !hasMCPScope(c, scopeResponsePropose) {
		return nil, errors.New("missing required scope: response:propose")
	}
	var in struct {
		NetworkDomainID string  `json:"network_domain_id"`
		AttackerIP      string  `json:"attacker_ip"`
		ConnectorID     *string `json:"connector_id"`
		TargetPotID     *string `json:"target_pot_id"`
		TargetUpstream  string  `json:"target_upstream"`
		TTLSeconds      int     `json:"ttl_seconds"`
		Reason          string  `json:"reason"`
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return nil, errors.New("invalid traction proposal arguments")
	}
	domID, err := a.enforceProposalDomainScope(c, in.NetworkDomainID)
	if err != nil {
		return nil, err
	}
	addr, err := steering.ParseCanonicalHostIP(in.AttackerIP)
	if err != nil {
		return nil, err
	}
	if in.TTLSeconds == 0 {
		in.TTLSeconds = 900
	}
	if in.TTLSeconds < 60 || in.TTLSeconds > 86400 {
		return nil, errors.New("ttl_seconds must be between 60 and 86400")
	}
	db := a.db.WithContext(c.Request.Context())
	if !domainExists(db, domID) {
		return nil, errors.New("network domain not found")
	}
	potID, upstream, _, err := a.resolvePotOrUpstream(db, domID, in.TargetPotID, in.TargetUpstream)
	if err != nil {
		return nil, err
	}
	blocked, reason, pErr := a.checkResponseIPProtected(db, domID, addr)
	protectedCheck := "passed"
	if pErr != nil {
		protectedCheck = "error"
	} else if blocked {
		protectedCheck = "blocked:" + reason
	}
	paramsMap := map[string]any{
		"network_domain_id": domID,
		"attacker_ip":       addr.String(),
		"connector_id":      in.ConnectorID,
		"target_pot_id":     potID,
		"target_upstream":   upstream,
		"ttl_seconds":       in.TTLSeconds,
		"reason":            strings.TrimSpace(in.Reason),
	}
	blast := map[string]any{
		"scope":             "single_host_traction",
		"network_domain_id": domID,
		"attacker_ip":       addr.String(),
		"target_upstream":   upstream,
		"ttl_seconds":       in.TTLSeconds,
	}
	return a.saveMCPProposal(c, actionKindTractionLease, domID, paramsMap, protectedCheck, blast,
		"到期自动释放或调用 POST /api/v1/steering/traction/leases/:id/revoke 立即回滚")
}

func (a *API) createMCPNodeQuarantineProposal(c *gin.Context, args json.RawMessage) (any, error) {
	if !hasMCPScope(c, scopeResponsePropose) {
		return nil, errors.New("missing required scope: response:propose")
	}
	var in struct {
		NodeID          string `json:"node_id"`
		NetworkDomainID string `json:"network_domain_id"`
		Reason          string `json:"reason"`
	}
	if err := json.Unmarshal(args, &in); err != nil || strings.TrimSpace(in.NodeID) == "" {
		return nil, errors.New("node_id is required")
	}
	db := a.db.WithContext(c.Request.Context())
	var node store.Node
	if err := db.Select("id", "name", "status", "primary_domain_id").First(&node, "id = ?", strings.TrimSpace(in.NodeID)).Error; err != nil || node.Status == "revoked" {
		return nil, errors.New("node not found")
	}
	domRaw := firstNonEmptyString(in.NetworkDomainID, node.PrimaryDomainID)
	domID, err := a.enforceProposalDomainScope(c, domRaw)
	if err != nil {
		return nil, err
	}
	reason := strings.TrimSpace(in.Reason)
	if reason == "" {
		reason = "MCP 预演建议：疑似失陷节点隔离"
	}
	protectedCheck := "passed"
	if node.Status == nodeStatusQuarantined {
		protectedCheck = "already_quarantined"
	}
	paramsMap := map[string]any{
		"node_id":           node.ID,
		"network_domain_id": domID,
		"reason":            reason,
	}
	blast := map[string]any{
		"scope":          "single_node",
		"node_id":        node.ID,
		"node_name":      node.Name,
		"current_status": node.Status,
	}
	return a.saveMCPProposal(c, actionKindNodeQuarantine, domID, paramsMap, protectedCheck, blast,
		"调用 DELETE /api/v1/nodes/"+node.ID+"/quarantine 解除隔离")
}

func (a *API) createMCPPersonaApplyProposal(c *gin.Context, args json.RawMessage) (any, error) {
	if !hasMCPScope(c, scopeResponsePropose) {
		return nil, errors.New("missing required scope: response:propose")
	}
	var in personaApplyInput
	if err := json.Unmarshal(args, &in); err != nil || strings.TrimSpace(in.NodeID) == "" || strings.TrimSpace(in.PersonaID) == "" {
		return nil, errors.New("node_id and persona_id are required")
	}
	persona, okPersona := findHostPersona(in.PersonaID)
	if !okPersona {
		return nil, errors.New("unknown persona_id")
	}
	db := a.db.WithContext(c.Request.Context())
	var node store.Node
	if err := db.Select("id", "name", "primary_domain_id", "capabilities").First(&node, "id = ?", strings.TrimSpace(in.NodeID)).Error; err != nil {
		return nil, errors.New("node not found")
	}
	domID, err := a.enforceProposalDomainScope(c, node.PrimaryDomainID)
	if err != nil {
		return nil, err
	}
	protectedCheck := "passed"
	rawBind := strings.TrimSpace(firstNonEmptyString(in.BindIP, in.Bind))
	if rawBind != "" && rawBind != "*" {
		addr, err := netip.ParseAddr(strings.Trim(rawBind, "[]"))
		if err != nil || !addr.IsValid() || addr.Is4In6() {
			return nil, errors.New("invalid bind_ip")
		}
		if !addr.IsUnspecified() {
			blocked, reason, pErr := a.checkResponseIPProtected(db, domID, addr.WithZone(""))
			if pErr != nil {
				protectedCheck = "error"
			} else if blocked {
				protectedCheck = "blocked:" + reason
			}
			in.BindIP = addr.WithZone("").String()
		}
	}
	paramsMap := map[string]any{
		"node_id":              node.ID,
		"persona_id":           persona.ID,
		"bind_ip":              in.BindIP,
		"replace_existing":     in.ReplaceExisting,
		"auto_start":           in.AutoStart,
		"deploy_decoys":        in.DeployDecoys,
		"canary_target_pot_id": strings.TrimSpace(in.CanaryTargetPotID),
		"port_overrides":       in.PortOverrides,
	}
	blast := map[string]any{
		"scope":            "node_persona",
		"node_id":          node.ID,
		"persona_id":       persona.ID,
		"bind_ip":          in.BindIP,
		"pot_count":        len(persona.RecommendedPots),
		"decoy_count":      len(persona.RecommendedDecoys),
		"replace_existing": in.ReplaceExisting,
	}
	return a.saveMCPProposal(c, actionKindPersonaApply, domID, paramsMap, protectedCheck, blast,
		"调用 POST /api/v1/personas/apply 切换回原配置或停用新建蜜罐实例")
}
