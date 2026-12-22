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
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/analytics"
	"github.com/honeynet/honeynet/internal/decoyconfig"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"gorm.io/gorm/logger"
)

var genericUsernames = map[string]struct{}{
	"root": {}, "admin": {}, "administrator": {}, "user": {}, "guest": {},
	"test": {}, "postgres": {}, "mysql": {}, "redis": {}, "git": {},
	"ubuntu": {}, "centos": {}, "debian": {}, "oracle": {}, "sa": {},
	"ftp": {}, "anonymous": {}, "operator": {}, "support": {}, "backup": {},
}

type canaryRuntime struct {
	mu           sync.RWMutex
	loaded       bool
	bySecretHash map[string][]store.CanaryBreadcrumb
	bySSHKeyFP   map[string][]store.CanaryBreadcrumb
	byURLPath    map[string][]store.CanaryBreadcrumb
	byUsername   map[string][]store.CanaryBreadcrumb
}

func (a *API) ensureCanaryRuntime() *canaryRuntime {
	a.canaryInit.Do(func() {
		if a.canary == nil {
			a.canary = &canaryRuntime{}
		}
	})
	return a.canary
}

func (a *API) invalidateCanaryCache() {
	rt := a.ensureCanaryRuntime()
	rt.mu.Lock()
	rt.loaded = false
	rt.mu.Unlock()
}

func (a *API) loadCanarySnapshot() *canaryRuntime {
	rt := a.ensureCanaryRuntime()
	rt.mu.RLock()
	if rt.loaded {
		rt.mu.RUnlock()
		return rt
	}
	rt.mu.RUnlock()

	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.loaded {
		return rt
	}
	rt.bySecretHash = map[string][]store.CanaryBreadcrumb{}
	rt.bySSHKeyFP = map[string][]store.CanaryBreadcrumb{}
	rt.byURLPath = map[string][]store.CanaryBreadcrumb{}
	rt.byUsername = map[string][]store.CanaryBreadcrumb{}
	if a.db == nil {
		rt.loaded = true
		return rt
	}
	var items []store.CanaryBreadcrumb
	if err := a.db.Where("status IN ?", []string{"active", "triggered"}).Order("created_at DESC").Find(&items).Error; err != nil {
		if isMissingTableError(err) {
			rt.loaded = true
		}
		return rt
	}
	for _, bc := range items {
		if bc.SecretHash != "" {
			h := strings.ToLower(strings.TrimSpace(bc.SecretHash))
			rt.bySecretHash[h] = append(rt.bySecretHash[h], bc)
		}
		if fp := strings.TrimSpace(bc.SSHKeyFingerprint); fp != "" {
			rt.bySSHKeyFP[fp] = append(rt.bySSHKeyFP[fp], bc)
		}
		if up := strings.TrimSpace(bc.URLPath); up != "" {
			rt.byURLPath[up] = append(rt.byURLPath[up], bc)
		}
		if u := strings.TrimSpace(bc.Username); u != "" {
			if _, generic := genericUsernames[strings.ToLower(u)]; !generic {
				rt.byUsername[u] = append(rt.byUsername[u], bc)
			}
		}
	}
	rt.loaded = true
	return rt
}

func sha256Hex(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func pickActiveBreadcrumb(candidates []store.CanaryBreadcrumb, eventTime time.Time) (store.CanaryBreadcrumb, bool) {
	for _, bc := range candidates {
		if bc.Status == "revoked" || bc.Status == "expired" {
			continue
		}
		if bc.ExpiresAt != nil && !eventTime.Before(*bc.ExpiresAt) {
			continue
		}
		return bc, true
	}
	return store.CanaryBreadcrumb{}, false
}

// attributeCanaryOnIngest performs O(1) hash-map lookup against active Canary
// breadcrumbs and attaches protocol.CanaryAttribution + TagCanaryPivot on hit.
func (a *API) attributeCanaryOnIngest(payloadMap map[string]any, eventTags *[]string, eventType string, eventTime time.Time) bool {
	if strings.HasPrefix(eventType, "decoy.") || len(payloadMap) == 0 {
		return false
	}
	rt := a.loadCanarySnapshot()
	rt.mu.RLock()
	empty := len(rt.bySecretHash) == 0 && len(rt.bySSHKeyFP) == 0 && len(rt.byURLPath) == 0 && len(rt.byUsername) == 0
	if empty {
		rt.mu.RUnlock()
		return false
	}

	auth, hasAuth := protocol.ReadAuthAttempt(payloadMap)
	rawURI, _ := payloadMap["uri"].(string)
	if rawURI == "" {
		rawURI, _ = payloadMap["path"].(string)
	}
	if rawURI == "" {
		rawURI = auth.URI
	}

	var matched store.CanaryBreadcrumb
	matchedField := ""
	found := false

	tryHash := func(secret, fieldName string) bool {
		if secret == "" {
			return false
		}
		if bc, ok := pickActiveBreadcrumb(rt.bySecretHash[sha256Hex(secret)], eventTime); ok {
			matched, matchedField, found = bc, fieldName, true
			return true
		}
		return false
	}

	if hasAuth {
		if !found && tryHash(auth.Password, "password") {
		}
		if !found && tryHash(auth.Token, "token") {
		}
		if !found && auth.SSHKeyFingerprint != "" {
			if bc, ok := pickActiveBreadcrumb(rt.bySSHKeyFP[strings.TrimSpace(auth.SSHKeyFingerprint)], eventTime); ok {
				matched, matchedField, found = bc, "ssh_key_fp", true
			}
		}
		if !found && tryHash(auth.Username, "username") {
		}
	}

	// Inspect HTTP Authorization / X-API-Key headers & URL path/query tokens.
	if !found {
		if headers, ok := payloadMap["headers"].(map[string]any); ok {
			for k, v := range headers {
				vs, _ := v.(string)
				if vs == "" {
					continue
				}
				kl := strings.ToLower(strings.TrimSpace(k))
				switch kl {
				case "authorization":
					if scheme, rest, cut := strings.Cut(strings.TrimSpace(vs), " "); cut {
						rest = strings.TrimSpace(rest)
						if strings.EqualFold(scheme, "Bearer") && tryHash(rest, "token") {
							break
						}
						if strings.EqualFold(scheme, "Basic") {
							if decoded, err := base64.StdEncoding.DecodeString(rest); err == nil {
								u, p, hasColon := strings.Cut(string(decoded), ":")
								if hasColon && (tryHash(p, "password") || tryHash(u, "username")) {
									break
								}
							}
						}
					}
				case "x-api-key", "x-auth-token":
					_ = tryHash(strings.TrimSpace(vs), "token")
				}
				if found {
					break
				}
			}
		}
	}
	if !found && rawURI != "" {
		parsedURL, err := url.Parse(rawURI)
		cleanPath := rawURI
		if err == nil && parsedURL != nil {
			cleanPath = parsedURL.Path
			for _, qKey := range []string{"token", "api_key", "key", "secret", "password"} {
				if qVal := parsedURL.Query().Get(qKey); qVal != "" && tryHash(qVal, "uri_query") {
					break
				}
			}
		}
		if !found && cleanPath != "" {
			if bc, ok := pickActiveBreadcrumb(rt.byURLPath[cleanPath], eventTime); ok {
				matched, matchedField, found = bc, "uri", true
			}
		}
	}
	if !found && hasAuth && auth.Username != "" {
		if bc, ok := pickActiveBreadcrumb(rt.byUsername[auth.Username], eventTime); ok {
			matched, matchedField, found = bc, "username", true
		}
	}
	rt.mu.RUnlock()

	if !found {
		return false
	}

	var decoyName string
	var decoyHitAt *time.Time
	deployedPath := matched.DeployedPath
	if matched.DecoyID != "" && a.db != nil {
		var decoy store.Decoy
		if a.db.Unscoped().Select("id", "name", "managed_path", "config", "last_hit_at").First(&decoy, "id = ?", matched.DecoyID).Error == nil {
			decoyName = decoy.Name
			decoyHitAt = decoy.LastHitAt
			if deployedPath == "" {
				deployedPath = decoy.ManagedPath
			}
			if deployedPath == "" && len(decoy.Config) > 0 {
				var cfg map[string]any
				if json.Unmarshal(decoy.Config, &cfg) == nil {
					deployedPath, _ = cfg["path"].(string)
				}
			}
		}
	}

	ev := protocol.Event{Payload: payloadMap, Tags: *eventTags}
	protocol.AttachCanaryAttribution(&ev, protocol.CanaryAttribution{
		BreadcrumbID:   matched.ID,
		TokenKind:      matched.TokenKind,
		MatchedField:   matchedField,
		DecoyID:        matched.DecoyID,
		DecoyName:      decoyName,
		SourceNodeID:   matched.SourceNodeID,
		SourceNodeName: matched.SourceNodeName,
		SourceIP:       matched.SourceIP,
		DomainID:       store.EffectiveDomainID(matched.DomainID),
		DeployedPath:   deployedPath,
		DecoyLastHitAt: decoyHitAt,
	})
	*eventTags = ev.Tags
	return true
}

func (a *API) processCanaryPivotEffects(tx *gorm.DB, event store.AttackEvent) (*store.Alert, gin.H, error) {
	if len(event.Payload) == 0 {
		return nil, nil, nil
	}
	var payloadMap map[string]any
	if json.Unmarshal(event.Payload, &payloadMap) != nil {
		return nil, nil, nil
	}
	attr, ok := protocol.ReadCanaryAttribution(payloadMap)
	if !ok || attr.BreadcrumbID == "" {
		return nil, nil, nil
	}

	var bc store.CanaryBreadcrumb
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&bc, "id = ?", attr.BreadcrumbID).Error; err == nil {
		updates := map[string]any{
			"status":            "triggered",
			"hit_count":         gorm.Expr("hit_count + 1"),
			"last_triggered_at": event.Timestamp,
			"last_attacker_ip":  event.SrcIP,
			"last_event_id":     event.EventID,
			"revision":          bc.Revision + 1,
		}
		if bc.FirstTriggeredAt == nil {
			ts := event.Timestamp
			updates["first_triggered_at"] = &ts
		}
		if err := tx.Model(&bc).Updates(updates).Error; err != nil {
			return nil, nil, err
		}
		a.invalidateCanaryCache()
	} else if !errors.Is(err, gorm.ErrRecordNotFound) && !isMissingTableError(err) {
		return nil, nil, err
	}

	patientZero := attr.SourceNodeName
	if patientZero == "" {
		patientZero = attr.SourceNodeID
	}
	if patientZero == "" {
		patientZero = "未知源主机"
	}
	if attr.SourceIP != "" {
		patientZero += " (" + attr.SourceIP + ")"
	}
	pathLabel := attr.DeployedPath
	if pathLabel == "" {
		pathLabel = attr.DecoyName
	}
	if pathLabel == "" {
		pathLabel = attr.BreadcrumbID
	}

	fpSum := sha256.Sum256([]byte("canary-pivot|" + event.EventID + "|" + attr.BreadcrumbID))
	fingerprint := hex.EncodeToString(fpSum[:])
	svcLabel := strings.ToUpper(strings.TrimSpace(event.Service))
	if svcLabel == "" {
		svcLabel = "HONEYPOT"
	}
	alert := store.Alert{
		Base:        store.Base{ID: stableUUID("canary-alert", fingerprint)},
		EventID:     event.EventID,
		RuleID:      "canary_pivot",
		Fingerprint: fingerprint,
		Title:       fmt.Sprintf("染色蜜饵横向移动告警：失陷源 %s -> %s", patientZero, svcLabel),
		Level:       "critical",
		Status:      "new",
		SourceIP:    event.SrcIP,
		NodeID:      event.NodeID,
		Service:     event.Service,
		Description: fmt.Sprintf("攻击跳板 %s 使用植入于失陷源节点 %s 蜜饵路径 %s 的染色凭据（匹配字段 %s / %s）横向访问蜜罐 %s:%d", event.SrcIP, patientZero, pathLabel, attr.MatchedField, attr.TokenKind, event.DstIP, event.DstPort),
	}
	res := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&alert)
	if res.Error != nil {
		return nil, nil, res.Error
	}
	var createdAlert *store.Alert
	if res.RowsAffected > 0 {
		if a.alerts != nil {
			if err := a.alerts.EnqueueWithDB(tx, alert, nil); err != nil {
				return nil, nil, err
			}
		}
		createdAlert = &alert
	}

	wsPayload := gin.H{
		"breadcrumb_id":     attr.BreadcrumbID,
		"event_id":          event.EventID,
		"token_kind":        attr.TokenKind,
		"matched_field":     attr.MatchedField,
		"decoy_id":          attr.DecoyID,
		"decoy_name":        attr.DecoyName,
		"source_node_id":    attr.SourceNodeID,
		"source_node_name":  attr.SourceNodeName,
		"target_node_id":    event.NodeID,
		"target_pot_id":     event.PotID,
		"attacker_ip":       event.SrcIP,
		"service":           event.Service,
		"network_domain_id": store.EffectiveDomainID(attr.DomainID),
		"triggered_at":      event.Timestamp.UTC(),
	}
	return createdAlert, wsPayload, nil
}

func (a *API) canaryRoutes(authed *gin.RouterGroup) {
	cg := authed.Group("/canary")
	cg.GET("/breadcrumbs", a.listCanaryBreadcrumbs)
	cg.POST("/breadcrumbs", requireRoles("admin", "operator"), limitRequestBody(64<<10), a.createCanaryBreadcrumb)
	cg.POST("/breadcrumbs/:id/revoke", requireRoles("admin", "operator"), limitRequestBody(8<<10), a.revokeCanaryBreadcrumb)
	cg.DELETE("/breadcrumbs/:id", requireRoles("admin", "operator"), a.deleteCanaryBreadcrumb)
	cg.GET("/graph", a.getCanaryGraph)
}

func normalizeCanaryKindAndFormat(rawKind, rawFormat string) (tokenKind string, templateFormat string, ok bool) {
	k := strings.ToLower(strings.TrimSpace(rawKind))
	f := strings.ToLower(strings.TrimSpace(rawFormat))

	switch k {
	case "password":
		tokenKind, templateFormat = "password", "env"
	case "api_token":
		tokenKind, templateFormat = "api_token", "env"
	case "ssh_key":
		tokenKind, templateFormat = "ssh_key", "ssh_config"
	case "kube_token":
		tokenKind, templateFormat = "kube_token", "kubeconfig"
	case "db_password":
		tokenKind, templateFormat = "db_password", "db_profile"
	case "git_pat":
		tokenKind, templateFormat = "git_pat", "git_credentials"
	case "env":
		tokenKind, templateFormat = "api_token", "env"
	case "ssh_config":
		tokenKind, templateFormat = "ssh_key", "ssh_config"
	case "kubeconfig":
		tokenKind, templateFormat = "kube_token", "kubeconfig"
	case "git_credentials":
		tokenKind, templateFormat = "git_pat", "git_credentials"
	case "db_profile":
		tokenKind, templateFormat = "db_password", "db_profile"
	case "rdp_profile":
		tokenKind, templateFormat = "password", "rdp_profile"
	case "file", "credential":
		tokenKind, templateFormat = "password", k
	case "":
		if f != "" {
			return normalizeCanaryKindAndFormat(f, f)
		}
		return "api_token", "env", true
	default:
		return "", "", false
	}

	if f != "" {
		if decoyconfig.ValidKind(f) && f != "network" {
			templateFormat = f
		} else {
			return "", "", false
		}
	}
	return tokenKind, templateFormat, true
}

func generateCanaryToken(tokenKind string) (secret string, sshFP string, defaultUser string, err error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", "", "", err
	}
	hexPart := hex.EncodeToString(buf)
	shortSuffix := hexPart[:8]

	switch tokenKind {
	case "ssh_key":
		fpRaw := sha256.Sum256(buf)
		sshFP = "SHA256:" + strings.TrimRight(base64.StdEncoding.EncodeToString(fpRaw[:]), "=")
		return "cny_ssh_" + hexPart[:20], sshFP, "svc_bastion_" + shortSuffix, nil
	case "kube_token":
		return "cny_k8s_" + hexPart[:24], "", "system:serviceaccount:prod:deploy-" + shortSuffix, nil
	case "git_pat":
		return "cny_pat_" + hexPart[:24], "", "ci_release_" + shortSuffix, nil
	case "db_password":
		return "cny_db_" + hexPart[:20], "", "app_ro_" + shortSuffix, nil
	case "api_token":
		return "cny_api_" + hexPart[:22], "", "svc_api_" + shortSuffix, nil
	default:
		return "cny_pw_" + hexPart[:20], "", "svc_ops_" + shortSuffix, nil
	}
}

func defaultCanaryPath(templateFormat, shortID string) string {
	switch templateFormat {
	case "ssh_config":
		return "/tmp/honeynet-decoy/ssh_config_" + shortID
	case "kubeconfig":
		return "/tmp/honeynet-decoy/kubeconfig_" + shortID
	case "git_credentials":
		return "/tmp/honeynet-decoy/.git-credentials-" + shortID
	case "db_profile":
		return "/tmp/honeynet-decoy/database_" + shortID + ".ini"
	case "rdp_profile":
		return "/tmp/honeynet-decoy/jumpserver_" + shortID + ".rdp"
	default:
		return "/tmp/honeynet-decoy/.env." + shortID
	}
}

func expireDueCanaryBreadcrumbs(db *gorm.DB, now time.Time) {
	if db == nil {
		return
	}
	expCol, expBound := sqlClock(db, "expires_at")
	_ = db.Model(&store.CanaryBreadcrumb{}).
		Where("status = ? AND expires_at IS NOT NULL AND "+expCol+" <= "+expBound, "active", now.UTC()).
		Update("status", "expired").Error
}

func (a *API) presentCanaryBreadcrumbs(db *gorm.DB, items []store.CanaryBreadcrumb) []gin.H {
	domainNames := loadDomainNames(db)
	decoyIDs := make([]string, 0, len(items))
	potIDs := make([]string, 0, len(items))
	for _, it := range items {
		if it.DecoyID != "" && !slices.Contains(decoyIDs, it.DecoyID) {
			decoyIDs = append(decoyIDs, it.DecoyID)
		}
		if it.TargetPotID != "" && !slices.Contains(potIDs, it.TargetPotID) {
			potIDs = append(potIDs, it.TargetPotID)
		}
	}
	decoyNames := map[string]string{}
	if db != nil && len(decoyIDs) > 0 {
		var rows []struct{ ID, Name string }
		if db.Unscoped().Model(&store.Decoy{}).Select("id", "name").Where("id IN ?", decoyIDs).Scan(&rows).Error == nil {
			for _, r := range rows {
				decoyNames[r.ID] = r.Name
			}
		}
	}
	potNames := map[string]string{}
	if db != nil && len(potIDs) > 0 {
		var rows []struct{ ID, Name string }
		if db.Unscoped().Model(&store.PotInstance{}).Select("id", "name").Where("id IN ?", potIDs).Scan(&rows).Error == nil {
			for _, r := range rows {
				potNames[r.ID] = r.Name
			}
		}
	}

	views := make([]gin.H, len(items))
	for i, it := range items {
		dID := store.EffectiveDomainID(it.DomainID)
		dName := domainNames[dID]
		if dName == "" {
			dName = store.DefaultNetworkDomainName
		}
		views[i] = gin.H{
			"id":                  it.ID,
			"name":                it.Name,
			"network_domain_id":   dID,
			"network_domain_name": dName,
			"token_kind":          it.TokenKind,
			"template_format":     it.TemplateFormat,
			"username":            it.Username,
			"token_value":         "********",
			"token_prefix":        it.TokenPrefix,
			"token_sha256":        it.SecretHash,
			"ssh_key_fp":          it.SSHKeyFingerprint,
			"url_path":            it.URLPath,
			"source_node_id":      it.SourceNodeID,
			"source_node_name":    it.SourceNodeName,
			"source_ip":           it.SourceIP,
			"decoy_id":            it.DecoyID,
			"decoy_name":          decoyNames[it.DecoyID],
			"deployed_path":       it.DeployedPath,
			"target_pot_id":       it.TargetPotID,
			"target_pot_name":     potNames[it.TargetPotID],
			"target_host":         it.TargetHost,
			"target_port":         it.TargetPort,
			"target_service":      it.TargetService,
			"status":              it.Status,
			"hit_count":           it.HitCount,
			"first_triggered_at":  it.FirstTriggeredAt,
			"last_triggered_at":   it.LastTriggeredAt,
			"last_attacker_ip":    it.LastAttackerIP,
			"last_event_id":       it.LastEventID,
			"expires_at":          it.ExpiresAt,
			"revoked_at":          it.RevokedAt,
			"revoke_reason":       it.RevokeReason,
			"notes":               it.Notes,
			"revision":            it.Revision,
			"created_at":          it.CreatedAt,
			"updated_at":          it.UpdatedAt,
		}
	}
	return views
}

func (a *API) listCanaryBreadcrumbs(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	now := time.Now().UTC()
	db := a.db.WithContext(c.Request.Context())
	expireDueCanaryBreadcrumbs(db, now)

	p, s := page(c)
	q := db.Model(&store.CanaryBreadcrumb{})
	if dID := queryDomainFilter(c); dID != "" {
		q = q.Where("domain_id = ?", dID)
	}
	if v := strings.TrimSpace(c.Query("source_node_id")); v != "" {
		q = q.Where("source_node_id = ?", v)
	}
	if v := strings.TrimSpace(c.Query("decoy_id")); v != "" {
		q = q.Where("decoy_id = ?", v)
	}
	if v := strings.TrimSpace(c.Query("target_pot_id")); v != "" {
		q = q.Where("target_pot_id = ?", v)
	}
	if v := strings.TrimSpace(c.Query("token_kind")); v != "" {
		q = q.Where("token_kind = ? OR template_format = ?", v, v)
	}
	if v := strings.TrimSpace(c.Query("status")); v != "" {
		q = q.Where("status = ?", v)
	}
	if kw := strings.TrimSpace(c.Query("q")); kw != "" {
		like := store.LikePattern(kw)
		q = q.Where("name LIKE ? OR username LIKE ? OR deployed_path LIKE ? OR token_prefix LIKE ? OR source_node_name LIKE ?", like, like, like, like, like)
	}
	var total int64
	if err := q.Count(&total).Error; err != nil {
		fail(c, http.StatusServiceUnavailable, "CANARY_UNAVAILABLE", "诱捕信标列表暂不可用")
		return
	}
	var items []store.CanaryBreadcrumb
	if int64(p-1) <= total/int64(s) {
		_ = q.Order("CASE WHEN status = 'triggered' THEN 0 WHEN status = 'active' THEN 1 ELSE 2 END ASC, updated_at DESC, id DESC").
			Offset((p - 1) * s).Limit(s).Find(&items).Error
	}
	ok(c, pageResult(a.presentCanaryBreadcrumbs(db, items), total, p, s))
}

type createCanaryInput struct {
	Name            string `json:"name"`
	NetworkDomainID string `json:"network_domain_id"`
	DomainID        string `json:"domain_id"`
	TokenKind       string `json:"token_kind"`
	TemplateFormat  string `json:"template_format"`
	Type            string `json:"type"`
	Username        string `json:"username"`
	TokenValue      string `json:"token_value"`
	SSHKeyFP        string `json:"ssh_key_fp"`
	URLPath         string `json:"url_path"`
	SourceNodeID    string `json:"source_node_id"`
	DecoyID         string `json:"decoy_id"`
	DeployedPath    string `json:"deployed_path"`
	CreateDecoy     *bool  `json:"create_decoy"`
	TargetPotID     string `json:"target_pot_id"`
	TargetHost      string `json:"target_host"`
	TargetPort      int    `json:"target_port"`
	TTLSeconds      int    `json:"ttl_seconds"`
	Notes           string `json:"notes"`
}

func (a *API) mintCanaryBreadcrumb(tx *gorm.DB, in createCanaryInput) (store.CanaryBreadcrumb, string, string, *store.Decoy, int, string, string) {
	name := strings.TrimSpace(in.Name)
	if name == "" || len(name) > 128 {
		return store.CanaryBreadcrumb{}, "", "", nil, http.StatusBadRequest, "INVALID_ARGUMENT", "信标名称须为 1-128 个字符"
	}
	rawKind := in.TokenKind
	if rawKind == "" {
		rawKind = in.Type
	}
	rawFormat := in.TemplateFormat
	if rawFormat == "" && decoyconfig.ValidKind(strings.ToLower(strings.TrimSpace(in.Type))) {
		rawFormat = in.Type
	}
	tokenKind, templateFormat, validKind := normalizeCanaryKindAndFormat(rawKind, rawFormat)
	if !validKind {
		return store.CanaryBreadcrumb{}, "", "", nil, http.StatusBadRequest, "INVALID_TOKEN_KIND", "不支持的染色凭据或蜜饵模板类型"
	}
	if in.TTLSeconds < 0 || in.TTLSeconds > 365*24*3600 {
		return store.CanaryBreadcrumb{}, "", "", nil, http.StatusBadRequest, "INVALID_ARGUMENT", "TTL 超出允许范围"
	}

	dID := in.NetworkDomainID
	if dID == "" {
		dID = in.DomainID
	}
	var sourceNode store.Node
	if strings.TrimSpace(in.SourceNodeID) != "" {
		if err := tx.First(&sourceNode, "id = ?", strings.TrimSpace(in.SourceNodeID)).Error; err != nil {
			return store.CanaryBreadcrumb{}, "", "", nil, http.StatusNotFound, "NODE_NOT_FOUND", "失陷源节点不存在"
		}
		if dID == "" {
			dID = store.EffectiveDomainID(sourceNode.PrimaryDomainID)
		}
	}
	dID = store.EffectiveDomainID(dID)
	_ = store.EnsureDefaultNetworkDomain(tx)
	if !domainExists(tx, dID) {
		return store.CanaryBreadcrumb{}, "", "", nil, http.StatusNotFound, "DOMAIN_NOT_FOUND", "所属网络域不存在"
	}

	var existingDecoy *store.Decoy
	if strings.TrimSpace(in.DecoyID) != "" {
		var d store.Decoy
		if err := tx.First(&d, "id = ?", strings.TrimSpace(in.DecoyID)).Error; err != nil {
			return store.CanaryBreadcrumb{}, "", "", nil, http.StatusNotFound, "DECOY_NOT_FOUND", "关联蜜饵不存在"
		}
		existingDecoy = &d
		if sourceNode.ID == "" && d.NodeID != "" {
			_ = tx.First(&sourceNode, "id = ?", d.NodeID).Error
		}
	}

	targetHost := strings.TrimSpace(in.TargetHost)
	targetPort := in.TargetPort
	targetService := ""
	targetPotID := strings.TrimSpace(in.TargetPotID)
	if targetPotID != "" {
		var pot store.PotInstance
		if err := tx.First(&pot, "id = ?", targetPotID).Error; err != nil {
			return store.CanaryBreadcrumb{}, "", "", nil, http.StatusNotFound, "POT_NOT_FOUND", "目标诱捕蜜罐不存在"
		}
		targetService = pot.ServiceCode
		if targetPort <= 0 {
			targetPort = pot.Port
		}
		if targetHost == "" {
			if addr, explicit := potExplicitBindAddr(pot.Config); explicit {
				targetHost = addr.String()
			} else {
				var potNode store.Node
				if tx.First(&potNode, "id = ?", pot.NodeID).Error == nil {
					targetHost = firstNonEmptyString(potNode.IP, potNode.PublicIP, "192.0.2.40")
				}
			}
		}
	}
	if targetHost == "" {
		targetHost = "192.0.2.40"
	}
	if targetPort < 0 || targetPort > 65535 {
		return store.CanaryBreadcrumb{}, "", "", nil, http.StatusBadRequest, "INVALID_ARGUMENT", "目标端口无效"
	}

	genSecret, genFP, genUser, err := generateCanaryToken(tokenKind)
	if err != nil {
		return store.CanaryBreadcrumb{}, "", "", nil, http.StatusInternalServerError, "TOKEN_ERROR", "生成染色凭据失败"
	}
	plainSecret := strings.TrimSpace(in.TokenValue)
	if plainSecret == "" {
		plainSecret = genSecret
	}
	username := strings.TrimSpace(in.Username)
	if username == "" {
		username = genUser
	}
	sshFP := strings.TrimSpace(in.SSHKeyFP)
	if sshFP == "" && tokenKind == "ssh_key" {
		sshFP = genFP
	}
	secretHash := sha256Hex(plainSecret)
	var dupCount int64
	if err := tx.Model(&store.CanaryBreadcrumb{}).Where("secret_hash = ? AND status IN ?", secretHash, []string{"active", "triggered"}).Count(&dupCount).Error; err == nil && dupCount > 0 {
		return store.CanaryBreadcrumb{}, "", "", nil, http.StatusConflict, "TOKEN_COLLISION", "该染色令牌已存在于活跃信标台账中"
	}

	prefix := plainSecret
	if len(prefix) > 6 {
		prefix = prefix[:6]
	}

	bc := store.CanaryBreadcrumb{
		Base:              store.NewBase(),
		Name:              name,
		DomainID:          dID,
		TokenKind:         tokenKind,
		TemplateFormat:    templateFormat,
		Username:          username,
		SecretHash:        secretHash,
		TokenPrefix:       prefix,
		SSHKeyFingerprint: sshFP,
		URLPath:           strings.TrimSpace(in.URLPath),
		SourceNodeID:      sourceNode.ID,
		SourceNodeName:    sourceNode.Name,
		SourceIP:          firstNonEmptyString(sourceNode.IP, sourceNode.PublicIP),
		TargetPotID:       targetPotID,
		TargetHost:        targetHost,
		TargetPort:        targetPort,
		TargetService:     targetService,
		DeployedPath:      strings.TrimSpace(in.DeployedPath),
		Status:            "active",
		Notes:             strings.TrimSpace(in.Notes),
		Revision:          1,
	}
	if in.TTLSeconds > 0 {
		exp := time.Now().UTC().Add(time.Duration(in.TTLSeconds) * time.Second)
		bc.ExpiresAt = &exp
	}

	portStr := ""
	if targetPort > 0 {
		portStr = strconv.Itoa(targetPort)
	}
	renderSpec := decoyconfig.Spec{
		Path:           bc.DeployedPath,
		CanaryUsername: username,
		CanarySecret:   plainSecret,
		CanaryHost:     targetHost,
		CanaryPort:     portStr,
		CanaryToken:    plainSecret,
		CreateParent:   true,
	}
	snippet := string(decoyconfig.RenderCanary(templateFormat, bc.ID, bc.Name, renderSpec))

	var autoDecoy *store.Decoy
	if existingDecoy != nil {
		bc.DecoyID = existingDecoy.ID
		if bc.DeployedPath == "" {
			bc.DeployedPath = existingDecoy.ManagedPath
		}
	} else if sourceNode.ID != "" && (bc.DeployedPath != "" || (in.CreateDecoy != nil && *in.CreateDecoy)) {
		if bc.DeployedPath == "" {
			bc.DeployedPath = defaultCanaryPath(templateFormat, bc.ID[:8])
		}
		renderSpec.Path = bc.DeployedPath
		decoyKind := templateFormat
		if decoyKind == "credential" {
			renderSpec.Username = username
			renderSpec.Password = plainSecret
		}
		rawSpec, _ := json.Marshal(renderSpec)
		normalizedCfg, cfgErr := normalizeDecoyConfig(decoyKind, rawSpec)
		if cfgErr != nil {
			return store.CanaryBreadcrumb{}, "", "", nil, http.StatusBadRequest, "INVALID_DECOY_CONFIG", cfgErr.Error()
		}
		createdDecoy := store.Decoy{
			Base:         store.NewBase(),
			NodeID:       sourceNode.ID,
			Name:         name,
			Type:         decoyKind,
			Config:       normalizedCfg,
			Status:       "enabled",
			ActualStatus: "pending",
		}
		if err := tx.Create(&createdDecoy).Error; err != nil {
			return store.CanaryBreadcrumb{}, "", "", nil, http.StatusInternalServerError, "CREATE_FAILED", "创建关联蜜饵失败"
		}
		bc.DecoyID = createdDecoy.ID
		autoDecoy = &createdDecoy
	}

	if err := tx.Create(&bc).Error; err != nil {
		return store.CanaryBreadcrumb{}, "", "", nil, http.StatusInternalServerError, "CREATE_FAILED", "创建诱捕信标失败"
	}
	return bc, plainSecret, snippet, autoDecoy, 0, "", ""
}

func (a *API) createCanaryBreadcrumb(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	var in createCanaryInput
	if c.ShouldBindJSON(&in) != nil {
		fail(c, http.StatusBadRequest, "INVALID_ARGUMENT", "诱捕信标请求格式无效")
		return
	}
	db := a.db.WithContext(c.Request.Context()).Session(&gorm.Session{Logger: logger.Discard})
	var (
		bc          store.CanaryBreadcrumb
		plainSecret string
		snippet     string
		autoDecoy   *store.Decoy
		errStatus   int
		errCode     string
		errMsg      string
	)
	txErr := db.Transaction(func(tx *gorm.DB) error {
		bc, plainSecret, snippet, autoDecoy, errStatus, errCode, errMsg = a.mintCanaryBreadcrumb(tx, in)
		if errStatus != 0 {
			return errors.New(errCode)
		}
		return nil
	})
	if errStatus != 0 {
		fail(c, errStatus, errCode, errMsg)
		return
	}
	if txErr != nil {
		fail(c, http.StatusInternalServerError, "CREATE_FAILED", "创建诱捕信标失败")
		return
	}
	a.invalidateCanaryCache()
	if autoDecoy != nil && a.agents != nil {
		_ = a.agents.SendDecoyApply(autoDecoy.NodeID)
	}
	a.syncCanaryPotsForBreadcrumb(bc)
	views := a.presentCanaryBreadcrumbs(db, []store.CanaryBreadcrumb{bc})
	setAuditChange(c, "canary_breadcrumb", bc.ID, nil, gin.H{"token_kind": bc.TokenKind, "source_node_id": bc.SourceNodeID, "decoy_id": bc.DecoyID})
	created(c, gin.H{
		"breadcrumb":       views[0],
		"plaintext_token":  plainSecret,
		"rendered_snippet": snippet,
	})
}

func (a *API) revokeCanaryBreadcrumb(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	id := c.Param("id")
	var in struct {
		Reason   string `json:"reason"`
		Revision int64  `json:"revision"`
	}
	if c.Request.ContentLength > 0 && c.ShouldBindJSON(&in) != nil {
		fail(c, http.StatusBadRequest, "INVALID_ARGUMENT", "吊销请求格式无效")
		return
	}
	reason := strings.TrimSpace(in.Reason)
	if reason == "" {
		reason = "控制台手动吊销染色信标"
	}
	db := a.db.WithContext(c.Request.Context())
	var bc store.CanaryBreadcrumb
	if err := db.First(&bc, "id = ?", id).Error; err != nil {
		fail(c, http.StatusNotFound, "BREADCRUMB_NOT_FOUND", "诱捕信标不存在")
		return
	}
	if in.Revision > 0 && bc.Revision != in.Revision {
		fail(c, http.StatusConflict, "REVISION_CONFLICT", "诱捕信标版本已变更，请刷新后重试")
		return
	}
	if bc.Status == "revoked" {
		fail(c, http.StatusConflict, "BREADCRUMB_ALREADY_REVOKED", "该诱捕信标已处于吊销状态")
		return
	}
	now := time.Now().UTC()
	if err := db.Model(&bc).Updates(map[string]any{
		"status":        "revoked",
		"revoked_at":    now,
		"revoked_by":    currentUser(c).ID,
		"revoke_reason": reason,
		"revision":      bc.Revision + 1,
	}).Error; err != nil {
		fail(c, http.StatusInternalServerError, "UPDATE_FAILED", "吊销诱捕信标失败")
		return
	}
	_ = db.First(&bc, "id = ?", id).Error
	a.invalidateCanaryCache()
	a.syncCanaryPotsForBreadcrumb(bc)
	setAuditChange(c, "canary_breadcrumb", id, gin.H{"status": "active"}, gin.H{"status": "revoked", "reason": reason})
	views := a.presentCanaryBreadcrumbs(db, []store.CanaryBreadcrumb{bc})
	ok(c, views[0])
}

func (a *API) deleteCanaryBreadcrumb(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	id := c.Param("id")
	db := a.db.WithContext(c.Request.Context())
	var bc store.CanaryBreadcrumb
	if err := db.First(&bc, "id = ?", id).Error; err != nil {
		fail(c, http.StatusNotFound, "BREADCRUMB_NOT_FOUND", "诱捕信标不存在")
		return
	}
	if revStr := strings.TrimSpace(c.Query("revision")); revStr != "" {
		rev, err := strconv.ParseInt(revStr, 10, 64)
		if err != nil || rev != bc.Revision {
			fail(c, http.StatusConflict, "REVISION_CONFLICT", "诱捕信标版本已变更，请刷新后重试")
			return
		}
	}
	force := c.Query("force") == "1" || strings.EqualFold(c.Query("force"), "true")
	if !force && bc.Status != "revoked" && bc.DecoyID != "" {
		var decoy store.Decoy
		if db.First(&decoy, "id = ?", bc.DecoyID).Error == nil && decoy.Status == "enabled" {
			fail(c, http.StatusConflict, "BREADCRUMB_IN_USE", "信标仍绑定于启用中的蜜饵，请先吊销信标或停用蜜饵")
			return
		}
	}
	if err := db.Delete(&bc).Error; err != nil {
		fail(c, http.StatusInternalServerError, "DELETE_FAILED", "删除诱捕信标失败")
		return
	}
	a.invalidateCanaryCache()
	a.syncCanaryPotsForBreadcrumb(bc)
	setAuditChange(c, "canary_breadcrumb", id, gin.H{"name": bc.Name, "status": bc.Status}, nil)
	okEmpty(c)
}

func (a *API) getCanaryGraph(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	now := time.Now().UTC()
	db := a.db.WithContext(c.Request.Context())
	expireDueCanaryBreadcrumbs(db, now)

	from, to, err := parseEventTimeRange(c.Query("from"), c.Query("to"))
	if err != nil {
		fail(c, http.StatusBadRequest, "INVALID_TIME_RANGE", "时间范围必须使用 RFC3339 格式")
		return
	}
	dFilter := queryDomainFilter(c)
	onlyTriggered := c.Query("only_triggered") == "1" || strings.EqualFold(c.Query("only_triggered"), "true")

	q := db.Model(&store.CanaryBreadcrumb{})
	if dFilter != "" {
		q = q.Where("domain_id = ?", dFilter)
	}
	var allBreadcrumbs []store.CanaryBreadcrumb
	if err := q.Order("created_at DESC").Find(&allBreadcrumbs).Error; err != nil && !isMissingTableError(err) {
		fail(c, http.StatusServiceUnavailable, "CANARY_UNAVAILABLE", "因果溯源图谱暂不可用")
		return
	}

	var totalBC, activeBC, triggeredBC int64
	bcByID := make(map[string]store.CanaryBreadcrumb, len(allBreadcrumbs))
	for _, bc := range allBreadcrumbs {
		totalBC++
		switch bc.Status {
		case "active":
			activeBC++
		case "triggered":
			triggeredBC++
		}
		bcByID[bc.ID] = bc
	}

	nodesMap := map[string]gin.H{}
	edges := make([]gin.H, 0, len(allBreadcrumbs)*2)
	addNode := func(id string, doc gin.H) {
		if _, exists := nodesMap[id]; !exists {
			nodesMap[id] = doc
		}
	}

	// Preload referenced source nodes, decoys, and target pots.
	sourceNodeMap := map[string]store.Node{}
	decoyMap := map[string]store.Decoy{}
	potMap := map[string]store.PotInstance{}
	if len(allBreadcrumbs) > 0 {
		var nIDs, dIDs, pIDs []string
		for _, bc := range allBreadcrumbs {
			if bc.SourceNodeID != "" && !slices.Contains(nIDs, bc.SourceNodeID) {
				nIDs = append(nIDs, bc.SourceNodeID)
			}
			if bc.DecoyID != "" && !slices.Contains(dIDs, bc.DecoyID) {
				dIDs = append(dIDs, bc.DecoyID)
			}
			if bc.TargetPotID != "" && !slices.Contains(pIDs, bc.TargetPotID) {
				pIDs = append(pIDs, bc.TargetPotID)
			}
		}
		if len(nIDs) > 0 {
			var rows []store.Node
			_ = db.Unscoped().Where("id IN ?", nIDs).Find(&rows).Error
			for _, r := range rows {
				sourceNodeMap[r.ID] = r
			}
		}
		if len(dIDs) > 0 {
			var rows []store.Decoy
			_ = db.Unscoped().Where("id IN ?", dIDs).Find(&rows).Error
			for _, r := range rows {
				decoyMap[r.ID] = r
			}
		}
		if len(pIDs) > 0 {
			var rows []store.PotInstance
			_ = db.Unscoped().Where("id IN ?", pIDs).Find(&rows).Error
			for _, r := range rows {
				potMap[r.ID] = r
			}
		}
	}

	for _, bc := range allBreadcrumbs {
		if onlyTriggered && bc.Status != "triggered" {
			continue
		}
		decoyNodeKey := ""
		if bc.DecoyID != "" {
			decoyNodeKey = "decoy:" + bc.DecoyID
			d := decoyMap[bc.DecoyID]
			label := firstNonEmptyString(bc.DeployedPath, d.ManagedPath, d.Name, bc.Name)
			addNode(decoyNodeKey, gin.H{
				"id":          decoyNodeKey,
				"kind":        "decoy",
				"ref_id":      bc.DecoyID,
				"label":       label,
				"hit_count":   d.HitCount,
				"last_hit_at": d.LastHitAt,
			})
		} else if bc.DeployedPath != "" {
			decoyNodeKey = "decoy:" + bc.ID
			addNode(decoyNodeKey, gin.H{
				"id":     decoyNodeKey,
				"kind":   "decoy",
				"ref_id": bc.ID,
				"label":  bc.DeployedPath,
			})
		}

		if bc.SourceNodeID != "" {
			srcKey := "node:" + bc.SourceNodeID
			sn := sourceNodeMap[bc.SourceNodeID]
			addNode(srcKey, gin.H{
				"id":                srcKey,
				"kind":              "source_node",
				"ref_id":            bc.SourceNodeID,
				"label":             firstNonEmptyString(sn.Name, bc.SourceNodeName, bc.SourceNodeID),
				"ip":                firstNonEmptyString(sn.IP, bc.SourceIP),
				"network_domain_id": store.EffectiveDomainID(bc.DomainID),
				"status":            firstNonEmptyString(sn.Status, "offline"),
			})
			if decoyNodeKey != "" {
				edges = append(edges, gin.H{
					"id":            "deployed:" + bc.ID,
					"kind":          "deployed_on",
					"from":          srcKey,
					"to":            decoyNodeKey,
					"breadcrumb_id": bc.ID,
				})
			}
		}

		if bc.TargetPotID != "" {
			potKey := "pot:" + bc.TargetPotID
			p := potMap[bc.TargetPotID]
			host := firstNonEmptyString(bc.TargetHost, "127.0.0.1")
			port := bc.TargetPort
			if port == 0 {
				port = p.Port
			}
			svc := firstNonEmptyString(p.ServiceCode, bc.TargetService)
			label := firstNonEmptyString(p.Name, svc)
			if port > 0 {
				label = fmt.Sprintf("%s (%s:%d)", label, host, port)
			}
			addNode(potKey, gin.H{
				"id":      potKey,
				"kind":    "target_pot",
				"ref_id":  bc.TargetPotID,
				"label":   label,
				"ip":      host,
				"service": svc,
			})
			if decoyNodeKey != "" {
				edges = append(edges, gin.H{
					"id":            "lures:" + bc.ID,
					"kind":          "lures_to",
					"from":          decoyNodeKey,
					"to":            potKey,
					"breadcrumb_id": bc.ID,
					"token_kind":    bc.TokenKind,
				})
			}
		}
	}

	// Scan recent Canary pivot events to build live attacker pivot edges.
	recentEvents, _ := a.loadRecentEventsForInspection(c.Request.Context(), from, to, 1000)
	type pivotAgg struct {
		breadcrumbID string
		attackerIP   string
		targetKey    string
		decoyID      string
		sourceNodeID string
		matchedField string
		hitCount     int64
		firstSeen    time.Time
		lastSeen     time.Time
		timeToPivot  *int64
		sampleEvent  string
	}
	pivots := map[string]*pivotAgg{}
	distinctAttackers := map[string]struct{}{}
	var pivotEventCount int64

	for _, ev := range recentEvents {
		var pm map[string]any
		if len(ev.Payload) == 0 || json.Unmarshal(ev.Payload, &pm) != nil {
			continue
		}
		attr, ok := protocol.ReadCanaryAttribution(pm)
		if !ok || attr.BreadcrumbID == "" {
			continue
		}
		if dFilter != "" && store.EffectiveDomainID(attr.DomainID) != dFilter {
			continue
		}
		pivotEventCount++
		attackerIP := firstNonEmptyString(ev.SrcIP, "unknown")
		distinctAttackers[attackerIP] = struct{}{}
		attackerKey := "attacker:" + attackerIP
		addNode(attackerKey, gin.H{
			"id":     attackerKey,
			"kind":   "attacker",
			"ref_id": attackerIP,
			"label":  attackerIP,
			"ip":     attackerIP,
		})

		targetKey := ""
		if ev.PotID != "" {
			targetKey = "pot:" + ev.PotID
			p := potMap[ev.PotID]
			if p.ID == "" {
				_ = db.Unscoped().First(&p, "id = ?", ev.PotID).Error
			}
			addNode(targetKey, gin.H{
				"id":      targetKey,
				"kind":    "target_pot",
				"ref_id":  ev.PotID,
				"label":   fmt.Sprintf("%s (%s:%d)", firstNonEmptyString(p.Name, ev.Service, ev.PotID), ev.DstIP, ev.DstPort),
				"ip":      ev.DstIP,
				"service": firstNonEmptyString(ev.Service, p.ServiceCode),
			})
		} else {
			targetKey = fmt.Sprintf("pot:%s:%d", ev.DstIP, ev.DstPort)
			addNode(targetKey, gin.H{
				"id":      targetKey,
				"kind":    "target_pot",
				"ref_id":  ev.NodeID,
				"label":   fmt.Sprintf("%s (%s:%d)", firstNonEmptyString(ev.Service, "honeypot"), ev.DstIP, ev.DstPort),
				"ip":      ev.DstIP,
				"service": ev.Service,
			})
		}

		aggKey := attr.BreadcrumbID + "|" + attackerIP + "|" + targetKey
		agg := pivots[aggKey]
		if agg == nil {
			agg = &pivotAgg{
				breadcrumbID: attr.BreadcrumbID,
				attackerIP:   attackerIP,
				targetKey:    targetKey,
				decoyID:      attr.DecoyID,
				sourceNodeID: attr.SourceNodeID,
				matchedField: attr.MatchedField,
				firstSeen:    ev.Timestamp.UTC(),
				lastSeen:     ev.Timestamp.UTC(),
				sampleEvent:  ev.EventID,
			}
			if attr.DecoyLastHitAt != nil && !ev.Timestamp.Before(*attr.DecoyLastHitAt) {
				sec := int64(ev.Timestamp.Sub(*attr.DecoyLastHitAt).Seconds())
				agg.timeToPivot = &sec
			}
			pivots[aggKey] = agg
		}
		agg.hitCount++
		if ev.Timestamp.Before(agg.firstSeen) {
			agg.firstSeen = ev.Timestamp.UTC()
		}
		if ev.Timestamp.After(agg.lastSeen) {
			agg.lastSeen = ev.Timestamp.UTC()
			agg.sampleEvent = ev.EventID
		}
	}

	// Ensure triggered breadcrumbs without retained event rows still render their last attacker edge.
	for _, bc := range allBreadcrumbs {
		if bc.Status != "triggered" || bc.LastAttackerIP == "" {
			continue
		}
		hasEdge := false
		for _, agg := range pivots {
			if agg.breadcrumbID == bc.ID {
				hasEdge = true
				break
			}
		}
		if hasEdge {
			continue
		}
		distinctAttackers[bc.LastAttackerIP] = struct{}{}
		if pivotEventCount < bc.HitCount {
			pivotEventCount += bc.HitCount
		}
		attackerKey := "attacker:" + bc.LastAttackerIP
		addNode(attackerKey, gin.H{
			"id":     attackerKey,
			"kind":   "attacker",
			"ref_id": bc.LastAttackerIP,
			"label":  bc.LastAttackerIP,
			"ip":     bc.LastAttackerIP,
		})
		targetKey := "pot:" + firstNonEmptyString(bc.TargetPotID, bc.ID)
		addNode(targetKey, gin.H{
			"id":      targetKey,
			"kind":    "target_pot",
			"ref_id":  firstNonEmptyString(bc.TargetPotID, bc.ID),
			"label":   fmt.Sprintf("%s (%s:%d)", firstNonEmptyString(bc.TargetService, "honeypot"), firstNonEmptyString(bc.TargetHost, "127.0.0.1"), bc.TargetPort),
			"ip":      bc.TargetHost,
			"service": bc.TargetService,
		})
		seenAt := now
		if bc.LastTriggeredAt != nil {
			seenAt = bc.LastTriggeredAt.UTC()
		}
		firstAt := seenAt
		if bc.FirstTriggeredAt != nil {
			firstAt = bc.FirstTriggeredAt.UTC()
		}
		pivots[bc.ID+"|"+bc.LastAttackerIP+"|"+targetKey] = &pivotAgg{
			breadcrumbID: bc.ID,
			attackerIP:   bc.LastAttackerIP,
			targetKey:    targetKey,
			decoyID:      bc.DecoyID,
			sourceNodeID: bc.SourceNodeID,
			matchedField: bc.TokenKind,
			hitCount:     max(1, bc.HitCount),
			firstSeen:    firstAt,
			lastSeen:     seenAt,
			sampleEvent:  bc.LastEventID,
		}
	}

	pivotKeys := make([]string, 0, len(pivots))
	for k := range pivots {
		pivotKeys = append(pivotKeys, k)
	}
	sort.Strings(pivotKeys)
	for idx, k := range pivotKeys {
		agg := pivots[k]
		edge := gin.H{
			"id":              fmt.Sprintf("pivot:%d:%s", idx+1, agg.breadcrumbID),
			"kind":            "pivoted_to",
			"from":            "attacker:" + agg.attackerIP,
			"to":              agg.targetKey,
			"breadcrumb_id":   agg.breadcrumbID,
			"decoy_id":        agg.decoyID,
			"source_node_id":  agg.sourceNodeID,
			"matched_field":   agg.matchedField,
			"hit_count":       agg.hitCount,
			"first_seen_at":   agg.firstSeen,
			"last_seen_at":    agg.lastSeen,
			"sample_event_id": agg.sampleEvent,
		}
		if agg.timeToPivot != nil {
			edge["time_to_pivot_seconds"] = *agg.timeToPivot
		}
		edges = append(edges, edge)
	}

	nodeKeys := make([]string, 0, len(nodesMap))
	for k := range nodesMap {
		nodeKeys = append(nodeKeys, k)
	}
	sort.Strings(nodeKeys)
	nodes := make([]gin.H, 0, len(nodeKeys))
	for _, k := range nodeKeys {
		nodes = append(nodes, nodesMap[k])
	}

	ok(c, gin.H{
		"summary": gin.H{
			"total_breadcrumbs":     totalBC,
			"active_breadcrumbs":    activeBC,
			"triggered_breadcrumbs": triggeredBC,
			"pivot_events":          pivotEventCount,
			"distinct_attackers":    len(distinctAttackers),
		},
		"nodes":       nodes,
		"edges":       edges,
		"observed_at": now,
	})
}

func (a *API) loadRecentEventsForInspection(ctx context.Context, from, to time.Time, limit int) ([]store.AttackEvent, error) {
	if limit <= 0 {
		limit = 500
	}
	if a.analytics != nil {
		res, err := a.analytics.List(ctx, analytics.EventFilter{
			From:      from,
			To:        to,
			SkipTotal: true,
			Limit:     limit,
		})
		if err != nil {
			return nil, err
		}
		items := make([]store.AttackEvent, 0, len(res.Items))
		for _, e := range res.Items {
			items = append(items, analytics.ToAttackEvent(e))
		}
		return items, nil
	}
	if a.db == nil {
		return nil, nil
	}
	q := a.db.WithContext(ctx).Model(&store.AttackEvent{})
	ts, bound := sqlClock(q, "ts")
	if !from.IsZero() {
		q = q.Where(ts+" >= "+bound, from)
	}
	if !to.IsZero() {
		q = q.Where(ts+" <= "+bound, to)
	}
	var items []store.AttackEvent
	if err := q.Order(ts + " DESC, event_id DESC").Limit(limit).Find(&items).Error; err != nil {
		return nil, err
	}
	return items, nil
}

// listEventArtifacts serves GET /api/v1/events/artifacts, deduplicating extracted
// second-stage artifacts by SHA-256 / URL across recent events.
func (a *API) listEventArtifacts(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	p, s := page(c)
	from, to, err := parseEventTimeRange(c.Query("from"), c.Query("to"))
	if err != nil {
		fail(c, http.StatusBadRequest, "INVALID_TIME_RANGE", "事件时间范围必须使用 RFC3339 格式")
		return
	}
	kindFilter := strings.ToLower(strings.TrimSpace(c.Query("kind")))
	shaFilter := strings.ToLower(strings.TrimSpace(c.Query("sha256")))
	serviceFilter := strings.ToLower(strings.TrimSpace(c.Query("service")))
	nodeFilter := strings.TrimSpace(c.Query("node_id"))
	srcFilter := strings.TrimSpace(c.Query("src_ip"))
	kw := strings.ToLower(strings.TrimSpace(c.Query("q")))

	events, err := a.loadRecentEventsForInspection(c.Request.Context(), from, to, 1500)
	if err != nil && !isMissingTableError(err) {
		fail(c, http.StatusServiceUnavailable, "EVENT_QUERY_FAILED", "二阶段载荷摘要查询暂不可用")
		return
	}

	type artifactRow struct {
		Key           string    `json:"key"`
		Kind          string    `json:"kind"`
		Name          string    `json:"name,omitempty"`
		SHA256        string    `json:"sha256,omitempty"`
		Size          int       `json:"size"`
		ContentType   string    `json:"content_type,omitempty"`
		Preview       string    `json:"preview,omitempty"`
		URLs          []string  `json:"urls,omitempty"`
		HitCount      int64     `json:"hit_count"`
		Services      []string  `json:"services"`
		FirstSeenAt   time.Time `json:"first_seen_at"`
		LastSeenAt    time.Time `json:"last_seen_at"`
		SampleEventID string    `json:"sample_event_id"`
		sources       map[string]struct{}
	}
	byKey := map[string]*artifactRow{}

	for _, ev := range events {
		if nodeFilter != "" && ev.NodeID != nodeFilter {
			continue
		}
		if serviceFilter != "" && strings.ToLower(ev.Service) != serviceFilter {
			continue
		}
		if srcFilter != "" && !strings.Contains(ev.SrcIP, srcFilter) {
			continue
		}
		if len(ev.Payload) == 0 {
			continue
		}
		var pm map[string]any
		if json.Unmarshal(ev.Payload, &pm) != nil {
			continue
		}
		artifacts := protocol.ReadArtifacts(pm)
		for _, art := range artifacts {
			if kindFilter != "" && !artifactMatchesKindFilter(art.Kind, kindFilter) {
				continue
			}
			if shaFilter != "" && art.SHA256 != shaFilter {
				continue
			}
			if kw != "" {
				haystack := strings.ToLower(art.Name + "\n" + art.SHA256 + "\n" + art.Preview + "\n" + strings.Join(art.URLs, "\n"))
				if !strings.Contains(haystack, kw) {
					continue
				}
			}
			key := ""
			if art.SHA256 != "" {
				key = "sha256:" + art.SHA256
			} else if len(art.URLs) > 0 {
				key = "url:" + art.URLs[0]
			} else {
				key = "preview:" + sha256Hex(art.Kind+"|"+art.Preview)
			}
			row := byKey[key]
			if row == nil {
				row = &artifactRow{
					Key:           key,
					Kind:          art.Kind,
					Name:          art.Name,
					SHA256:        art.SHA256,
					Size:          art.Size,
					ContentType:   art.ContentType,
					Preview:       art.Preview,
					URLs:          append([]string(nil), art.URLs...),
					FirstSeenAt:   ev.Timestamp.UTC(),
					LastSeenAt:    ev.Timestamp.UTC(),
					SampleEventID: ev.EventID,
					sources:       map[string]struct{}{},
				}
				byKey[key] = row
			}
			row.HitCount++
			if ev.SrcIP != "" {
				row.sources[ev.SrcIP] = struct{}{}
			}
			if ev.Service != "" && !slices.Contains(row.Services, ev.Service) {
				row.Services = append(row.Services, ev.Service)
			}
			for _, u := range art.URLs {
				if !slices.Contains(row.URLs, u) && len(row.URLs) < protocol.MaxArtifactURLs {
					row.URLs = append(row.URLs, u)
				}
			}
			if ev.Timestamp.Before(row.FirstSeenAt) {
				row.FirstSeenAt = ev.Timestamp.UTC()
			}
			if ev.Timestamp.After(row.LastSeenAt) {
				row.LastSeenAt = ev.Timestamp.UTC()
				row.SampleEventID = ev.EventID
			}
		}
	}

	list := make([]*artifactRow, 0, len(byKey))
	for _, r := range byKey {
		slices.Sort(r.Services)
		list = append(list, r)
	}
	sort.Slice(list, func(i, j int) bool {
		if !list[i].LastSeenAt.Equal(list[j].LastSeenAt) {
			return list[i].LastSeenAt.After(list[j].LastSeenAt)
		}
		return list[i].Key < list[j].Key
	})

	total := int64(len(list))
	start := (p - 1) * s
	var items []gin.H
	if start < len(list) {
		end := min(len(list), start+s)
		items = make([]gin.H, 0, end-start)
		for _, r := range list[start:end] {
			items = append(items, gin.H{
				"key":              r.Key,
				"kind":             r.Kind,
				"name":             r.Name,
				"sha256":           r.SHA256,
				"size":             r.Size,
				"content_type":     r.ContentType,
				"preview":          r.Preview,
				"urls":             r.URLs,
				"hit_count":        r.HitCount,
				"distinct_sources": len(r.sources),
				"services":         r.Services,
				"first_seen_at":    r.FirstSeenAt,
				"last_seen_at":     r.LastSeenAt,
				"sample_event_id":  r.SampleEventID,
			})
		}
	} else {
		items = []gin.H{}
	}
	ok(c, pageResult(items, total, p, s))
}

func artifactMatchesKindFilter(artKind, filter string) bool {
	if artKind == filter {
		return true
	}
	switch filter {
	case protocol.ArtifactKindURL, "download_url":
		return artKind == protocol.ArtifactKindURL
	case protocol.ArtifactKindCommand:
		return artKind == protocol.ArtifactKindBase64Stager ||
			artKind == protocol.ArtifactKindHexStager ||
			artKind == protocol.ArtifactKindCronPersistence
	case protocol.ArtifactKindFile:
		return artKind == protocol.ArtifactKindAuthorizedKeys ||
			artKind == protocol.ArtifactKindWebshell
	default:
		return false
	}
}

func firstNonEmptyString(values ...string) string {
	for _, v := range values {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}
