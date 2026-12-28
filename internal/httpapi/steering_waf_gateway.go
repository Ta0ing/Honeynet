package httpapi

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/honeynet/honeynet/internal/steering"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/gorm"
)

func (a *API) wafIntegrationRoutes(v1 *gin.RouterGroup) {
	waf := v1.Group("/integrations/waf/:connector_id")
	waf.POST("/trigger", limitRequestBody(16<<10), a.handleWAFTrigger)
	waf.GET("/feed", a.handleWAFFeed)
}

var errReplayedTrigger = errors.New("replayed trigger event id")

func isIPInProxyList(remoteIP string, rawCIDRs []string) bool {
	if len(rawCIDRs) == 0 {
		return false
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(remoteIP))
	if err != nil {
		return false
	}
	prefixes, _, err := steering.ParseAddrOrPrefixList(rawCIDRs, 64)
	if err != nil {
		return false
	}
	for _, pfx := range prefixes {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

func (a *API) handleWAFTrigger(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	connectorID := strings.TrimSpace(c.Param("connector_id"))
	db := a.db.WithContext(c.Request.Context())

	var conn store.TractionConnector
	if err := db.First(&conn, "id = ?", connectorID).Error; err != nil {
		fail(c, http.StatusNotFound, "CONNECTOR_NOT_FOUND", "WAF 连接器不存在")
		return
	}
	if !conn.Enabled {
		fail(c, http.StatusForbidden, "CONNECTOR_DISABLED", "WAF 连接器未启用")
		return
	}
	if conn.KillSwitch {
		fail(c, http.StatusConflict, "KILL_SWITCH_ACTIVE", "当前连接器处于紧急熔断状态")
		return
	}

	trustedCIDRs := decodeStringArray(conn.TrustedProxyCIDRs)
	remoteIP := requestRemoteIP(c.Request)
	if !isIPInProxyList(remoteIP, trustedCIDRs) {
		fail(c, http.StatusForbidden, "UNTRUSTED_WAF_SOURCE", "请求来源不在连接器可信代理网段内")
		return
	}

	rawBody, err := io.ReadAll(c.Request.Body)
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		fail(c, http.StatusRequestEntityTooLarge, "PAYLOAD_TOO_LARGE", "触发报文超过 16 KiB 上限")
		return
	}
	if err != nil {
		fail(c, http.StatusBadRequest, "INVALID_PAYLOAD", "读取触发报文失败")
		return
	}

	idemKey := strings.TrimSpace(c.GetHeader("Idempotency-Key"))
	if parsedUUID, parseErr := uuid.Parse(idemKey); parseErr != nil || parsedUUID.String() != idemKey {
		fail(c, http.StatusBadRequest, "INVALID_IDEMPOTENCY_KEY", "Idempotency-Key 须为规范的 UUID")
		return
	}
	secrets, decErr := a.decodeTractionSecrets(conn.Config)
	if decErr != nil {
		fail(c, http.StatusInternalServerError, "DECRYPT_FAILED", "连接器凭据解密失败")
		return
	}
	if err := steering.VerifyWebhookNotice(
		secrets.InboundSecret,
		strings.TrimSpace(c.GetHeader("X-Honeynet-Timestamp")),
		idemKey,
		strings.TrimSpace(c.GetHeader("X-Honeynet-Signature")),
		rawBody,
		time.Now().UTC(),
		5*time.Minute,
	); err != nil {
		fail(c, http.StatusUnauthorized, "INVALID_SIGNATURE", err.Error())
		return
	}

	var req struct {
		AttackerIP   string `json:"attacker_ip"`
		AttackType   string `json:"attack_type"`
		RuleID       string `json:"rule_id"`
		OriginalHost string `json:"original_host"`
		OriginalURI  string `json:"original_uri"`
		TTLSeconds   int    `json:"ttl_seconds"`
		Reason       string `json:"reason"`
	}
	if !decodeStrictJSON(strings.NewReader(string(rawBody)), &req) || strings.TrimSpace(req.AttackerIP) == "" {
		fail(c, http.StatusBadRequest, "INVALID_PAYLOAD", "报文格式有误或缺少 attacker_ip")
		return
	}

	dID := store.EffectiveDomainID(conn.DomainID)
	targetPot := conn.TargetPotID
	targetUpstream := conn.TargetUpstream
	ttl := req.TTLSeconds
	var matchedPolicyID *string

	var policies []store.TractionPolicy
	if db.Where("enabled = ? AND domain_id = ? AND (connector_id IS NULL OR connector_id = ?) AND trigger_source IN ?",
		true, dID, conn.ID, []string{"waf_webhook", "both"}).Order("created_at ASC").Find(&policies).Error == nil {
		for _, pol := range policies {
			var cond tractionMatchConditions
			if json.Unmarshal(pol.MatchConditions, &cond) != nil {
				continue
			}
			if len(cond.WAFAttackTypes) > 0 && !slices.ContainsFunc(cond.WAFAttackTypes, func(v string) bool {
				return strings.EqualFold(strings.TrimSpace(v), strings.TrimSpace(req.AttackType))
			}) {
				continue
			}
			if len(cond.RuleKeys) > 0 && !slices.Contains(cond.RuleKeys, strings.TrimSpace(req.RuleID)) {
				continue
			}
			pid := pol.ID
			matchedPolicyID = &pid
			targetPot = pol.TargetPotID
			targetUpstream = pol.TargetUpstream
			if ttl == 0 {
				ttl = pol.TTLSeconds
			}
			break
		}
	}
	if ttl == 0 {
		ttl = 3600
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = fmt.Sprintf("WAF 触发牵引 (%s %s)", strings.TrimSpace(req.AttackType), strings.TrimSpace(req.RuleID))
	}

	var lease store.TractionLease
	var isNew bool
	cid := conn.ID
	now := time.Now().UTC()
	err = db.Transaction(func(tx *gorm.DB) error {
		var replayed int64
		replaySince := now.Add(-5 * time.Minute)
		if err := tx.Model(&store.TractionLease{}).
			Where("connector_id = ? AND trigger_event_id = ? AND (created_at >= ? OR (active_slot IS NOT NULL AND expires_at > ?))",
				conn.ID, idemKey, replaySince, now).
			Count(&replayed).Error; err != nil {
			return err
		}
		if replayed > 0 {
			return errReplayedTrigger
		}
		var txErr error
		lease, isNew, txErr = a.upsertActiveTractionLease(tx, upsertTractionLeaseParams{
			DomainID:       dID,
			AttackerIP:     req.AttackerIP,
			PolicyID:       matchedPolicyID,
			ConnectorID:    &cid,
			TargetPotID:    targetPot,
			TargetUpstream: targetUpstream,
			SourceWAF:      conn.Name,
			TriggerEventID: idemKey,
			Reason:         reason,
			TTLSeconds:     ttl,
			Now:            now,
		})
		return txErr
	})
	if errors.Is(err, errReplayedTrigger) {
		fail(c, http.StatusConflict, "REPLAYED_EVENT_ID", "重复或重放的 Idempotency-Key 触发事件已被拒绝")
		return
	}
	if errors.Is(err, errProtectedAddress) {
		fail(c, http.StatusConflict, "PROTECTED_ADDRESS", "attacker_ip 命中受保护地址护栏，拒绝牵引")
		return
	}
	if err != nil {
		fail(c, http.StatusBadRequest, "INVALID_LEASE", err.Error())
		return
	}
	if a.steering != nil {
		a.steering.Notify()
	}
	_ = db.Select("feed_revision").First(&conn, "id = ?", conn.ID).Error
	if a.hub != nil {
		a.hub.Broadcast("steering.lease", gin.H{"kind": "traction", "id": lease.ID, "network_domain_id": dID, "status": lease.Status})
	}
	payload := gin.H{
		"lease_id":          lease.ID,
		"status":            lease.Status,
		"network_domain_id": dID,
		"attacker_ip":       lease.AttackerIP,
		"target_upstream":   lease.TargetUpstream,
		"expires_at":        lease.ExpiresAt,
		"feed_revision":     conn.FeedRevision,
	}
	if isNew {
		created(c, payload)
		return
	}
	ok(c, payload)
}

func (a *API) handleWAFFeed(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	connectorID := strings.TrimSpace(c.Param("connector_id"))
	db := a.db.WithContext(c.Request.Context())

	var conn store.TractionConnector
	if err := db.First(&conn, "id = ?", connectorID).Error; err != nil {
		fail(c, http.StatusNotFound, "CONNECTOR_NOT_FOUND", "WAF 连接器不存在")
		return
	}
	authHeader := strings.TrimSpace(c.GetHeader("Authorization"))
	token, hasBearer := strings.CutPrefix(authHeader, "Bearer ")
	if !hasBearer || strings.TrimSpace(token) == "" {
		fail(c, http.StatusUnauthorized, "TOKEN_REQUIRED", "缺少 Bearer 订阅令牌")
		return
	}
	secrets, decErr := a.decodeTractionSecrets(conn.Config)
	if decErr != nil {
		fail(c, http.StatusInternalServerError, "DECRYPT_FAILED", "连接器凭据解密失败")
		return
	}
	presentedHash := hashBearerToken(strings.TrimSpace(token))
	if secrets.PullTokenHash == "" || subtle.ConstantTimeCompare([]byte(presentedHash), []byte(secrets.PullTokenHash)) != 1 {
		fail(c, http.StatusUnauthorized, "INVALID_TOKEN", "订阅令牌无效或已轮换")
		return
	}
	if !conn.Enabled {
		fail(c, http.StatusForbidden, "CONNECTOR_DISABLED", "连接器尚未启用")
		return
	}

	now := time.Now().UTC()
	dID := store.EffectiveDomainID(conn.DomainID)
	expireDueTractionLeases(db, now)

	var leases []store.TractionLease
	if !conn.KillSwitch {
		_ = db.Where("domain_id = ? AND active_slot IS NOT NULL AND status = ? AND (connector_id IS NULL OR connector_id = ?)",
			dID, "active", conn.ID).Find(&leases).Error
	}
	feedLeases := make([]steering.FeedLease, 0, len(leases))
	for _, item := range leases {
		feedLeases = append(feedLeases, steering.FeedLease{
			LeaseID:        item.ID,
			AttackerIP:     item.AttackerIP,
			TargetUpstream: item.TargetUpstream,
			SourceWAF:      item.SourceWAF,
			ExpiresAt:      item.ExpiresAt,
		})
	}
	guard, _, err := a.buildDomainProtectedSet(db, dID, "")
	if err != nil {
		fail(c, http.StatusServiceUnavailable, "GUARDRAIL_UNAVAILABLE", "受保护地址护栏暂时无法读取")
		return
	}

	out, err := steering.RenderFeed(steering.FeedInput{
		ConnectorID:   conn.ID,
		ConnectorName: conn.Name,
		DomainID:      dID,
		FeedRevision:  conn.FeedRevision,
		KillSwitch:    conn.KillSwitch,
		GeneratedAt:   now,
		Leases:        feedLeases,
		Guard:         guard,
	}, c.DefaultQuery("format", steering.FeedFormatJSON))
	if err != nil {
		fail(c, http.StatusBadRequest, "INVALID_FORMAT", err.Error())
		return
	}

	remoteIP := requestRemoteIP(c.Request)
	_ = db.Model(&store.TractionConnector{}).Where("id = ?", conn.ID).
		Updates(map[string]any{"last_pull_at": now, "last_pull_ip": remoteIP}).Error

	ksHeader := "0"
	if conn.KillSwitch {
		ksHeader = "1"
	}
	c.Header("ETag", out.ETag)
	c.Header("X-Honeynet-Feed-Revision", strconv.FormatInt(conn.FeedRevision, 10))
	c.Header("X-Honeynet-Kill-Switch", ksHeader)
	if strings.TrimSpace(c.GetHeader("If-None-Match")) == out.ETag {
		c.Status(http.StatusNotModified)
		return
	}
	c.Data(http.StatusOK, out.ContentType, out.Body)
}
