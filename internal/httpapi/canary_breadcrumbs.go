package httpapi

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/analytics"
	"github.com/honeynet/honeynet/internal/decoyconfig"
	"github.com/honeynet/honeynet/internal/store"
	"github.com/honeynet/honeynet/internal/vault"
	gossh "golang.org/x/crypto/ssh"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"gorm.io/gorm/logger"
)

var genericUsernames = map[string]struct{}{
	"root": {}, "admin": {}, "administrator": {}, "administr": {}, "user": {}, "guest": {},
	"test": {}, "postgres": {}, "mysql": {}, "redis": {}, "git": {},
	"ubuntu": {}, "centos": {}, "debian": {}, "oracle": {}, "sa": {},
	"ftp": {}, "anonymous": {}, "operator": {}, "support": {}, "backup": {},
}

type canaryRuntime struct {
	mu                sync.RWMutex
	loaded            bool
	bySecretHash      map[string][]store.CanaryBreadcrumb
	bySSHKeyFP        map[string][]store.CanaryBreadcrumb
	byURLPath         map[string][]store.CanaryBreadcrumb
	byUsername        map[string][]store.CanaryBreadcrumb
	byUsernameLower   map[string][]store.CanaryBreadcrumb
	byUsernamePrefix9 map[string][]store.CanaryBreadcrumb
	mysqlCandidates   []store.CanaryBreadcrumb
	ntlmCandidates    []store.CanaryBreadcrumb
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
	rt.byUsernameLower = map[string][]store.CanaryBreadcrumb{}
	rt.byUsernamePrefix9 = map[string][]store.CanaryBreadcrumb{}
	rt.mysqlCandidates = nil
	rt.ntlmCandidates = nil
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
		if strings.TrimSpace(bc.MySQLNativeHash) != "" {
			rt.mysqlCandidates = append(rt.mysqlCandidates, bc)
		}
		if strings.TrimSpace(bc.NTHash) != "" {
			rt.ntlmCandidates = append(rt.ntlmCandidates, bc)
		}
		if fp := strings.TrimSpace(bc.SSHKeyFingerprint); fp != "" {
			rt.bySSHKeyFP[fp] = append(rt.bySSHKeyFP[fp], bc)
		}
		if up := strings.TrimSpace(bc.URLPath); up != "" {
			rt.byURLPath[up] = append(rt.byURLPath[up], bc)
		}
		if u := strings.TrimSpace(bc.Username); u != "" {
			uLow := strings.ToLower(u)
			if _, generic := genericUsernames[uLow]; !generic {
				rt.byUsername[u] = append(rt.byUsername[u], bc)
				rt.byUsernameLower[uLow] = append(rt.byUsernameLower[uLow], bc)
				if len(uLow) >= 9 {
					p9 := uLow[:9]
					if _, gen9 := genericUsernames[p9]; !gen9 {
						rt.byUsernamePrefix9[p9] = append(rt.byUsernamePrefix9[p9], bc)
					}
				}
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

func clampVARCHAR(s string, maxChars int) string {
	if maxChars <= 0 {
		return ""
	}
	if utf8.RuneCountInString(s) <= maxChars {
		return s
	}
	count := 0
	for idx := range s {
		if count == maxChars {
			return s[:idx]
		}
		count++
	}
	return s
}

func md4Sum(msg []byte) [16]byte {
	return store.MD4Sum(msg)
}

func encodeUTF16LE(s string) []byte {
	return store.EncodeUTF16LE(s)
}

func ntlmHashHex(secret string) string {
	if secret == "" {
		sum := store.MD4Sum(nil)
		return hex.EncodeToString(sum[:])
	}
	return store.NTLMHashHex(secret)
}

func mysqlNativePasswordHashHex(secret string) string {
	return store.MySQLNativePasswordHashHex(secret)
}

func verifyMySQLNativeChallenge(stage2Hex string, salt, authResponse []byte) bool {
	trimmed := strings.TrimSpace(stage2Hex)
	if len(trimmed) != 40 || strings.EqualFold(trimmed, store.EmptyMySQLNativeHashHex) {
		return false
	}
	if len(salt) != 20 || len(authResponse) != 20 {
		return false
	}
	stage2, err := hex.DecodeString(trimmed)
	if err != nil || len(stage2) != 20 {
		return false
	}
	h := sha1.New()
	_, _ = h.Write(salt)
	_, _ = h.Write(stage2)
	scramble := h.Sum(nil)
	var candidateStage1 [20]byte
	for i := 0; i < 20; i++ {
		candidateStage1[i] = authResponse[i] ^ scramble[i]
	}
	computedStage2 := sha1.Sum(candidateStage1[:])
	return subtle.ConstantTimeCompare(computedStage2[:], stage2) == 1
}

func hmacMD5Sum(key, data []byte) []byte {
	mac := hmac.New(md5.New, key)
	_, _ = mac.Write(data)
	return mac.Sum(nil)
}

func verifyNTLMv2Challenge(ntHashHex, username, domain string, serverChallenge, ntResponse []byte) bool {
	trimmed := strings.TrimSpace(ntHashHex)
	if len(trimmed) != 32 || strings.EqualFold(trimmed, store.EmptyNTHashHex) {
		return false
	}
	if len(serverChallenge) != 8 || len(ntResponse) < 17 {
		return false
	}
	ntHash, err := hex.DecodeString(trimmed)
	if err != nil || len(ntHash) != 16 {
		return false
	}
	ntProofStr := ntResponse[:16]
	clientBlob := ntResponse[16:]
	challengeAndBlob := make([]byte, 8+len(clientBlob))
	copy(challengeAndBlob[:8], serverChallenge)
	copy(challengeAndBlob[8:], clientBlob)

	checkPair := func(u, d string) bool {
		respKey := hmacMD5Sum(ntHash, encodeUTF16LE(strings.ToUpper(u)+d))
		proof := hmacMD5Sum(respKey, challengeAndBlob)
		return subtle.ConstantTimeCompare(proof, ntProofStr) == 1
	}

	if checkPair(username, domain) {
		return true
	}
	if domain != "" {
		if checkPair(username, "") || checkPair(username, strings.ToUpper(domain)) {
			return true
		}
	}
	if domPart, userPart, cut := strings.Cut(username, `\`); cut && userPart != "" {
		if checkPair(userPart, domPart) || checkPair(userPart, "") {
			return true
		}
	}
	if userPart, domPart, cut := strings.Cut(username, "@"); cut && userPart != "" {
		if checkPair(userPart, domPart) || checkPair(userPart, "") {
			return true
		}
	}
	return false
}

func payloadAuthString(payloadMap map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := payloadMap[k].(string); ok {
			if trimmed := strings.TrimSpace(v); trimmed != "" {
				return trimmed
			}
		}
	}
	if rawAuth, exists := payloadMap[protocol.AuthAttemptKey]; exists && rawAuth != nil {
		var authMap map[string]any
		switch typed := rawAuth.(type) {
		case map[string]any:
			authMap = typed
		case json.RawMessage:
			_ = json.Unmarshal(typed, &authMap)
		case []byte:
			_ = json.Unmarshal(typed, &authMap)
		}
		for _, k := range keys {
			if v, ok := authMap[k].(string); ok {
				if trimmed := strings.TrimSpace(v); trimmed != "" {
					return trimmed
				}
			}
		}
	}
	return ""
}

func isBreadcrumbActiveAt(bc store.CanaryBreadcrumb, eventTime time.Time) bool {
	if bc.Status == "revoked" || bc.Status == "expired" {
		return false
	}
	if bc.ExpiresAt != nil && !eventTime.Before(*bc.ExpiresAt) {
		return false
	}
	return true
}

func pickActiveBreadcrumb(candidates []store.CanaryBreadcrumb, eventTime time.Time) (store.CanaryBreadcrumb, bool) {
	for _, bc := range candidates {
		if isBreadcrumbActiveAt(bc, eventTime) {
			return bc, true
		}
	}
	return store.CanaryBreadcrumb{}, false
}

func pickUnambiguousActiveBreadcrumb(candidates []store.CanaryBreadcrumb, eventTime time.Time) (store.CanaryBreadcrumb, bool) {
	var chosen store.CanaryBreadcrumb
	matchedCount := 0
	for _, bc := range candidates {
		if !isBreadcrumbActiveAt(bc, eventTime) {
			continue
		}
		if matchedCount > 0 && bc.ID != chosen.ID {
			return store.CanaryBreadcrumb{}, false
		}
		if matchedCount == 0 {
			chosen = bc
			matchedCount = 1
		}
	}
	if matchedCount == 1 {
		return chosen, true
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
	empty := len(rt.bySecretHash) == 0 && len(rt.bySSHKeyFP) == 0 && len(rt.byURLPath) == 0 &&
		len(rt.byUsername) == 0 && len(rt.mysqlCandidates) == 0 && len(rt.ntlmCandidates) == 0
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

	// Cryptographic challenge-response attribution for MySQL mysql_native_password.
	if !found && len(rt.mysqlCandidates) > 0 {
		saltHex := payloadAuthString(payloadMap, "salt")
		authRespHex := payloadAuthString(payloadMap, "auth_response")
		if len(saltHex) == 40 && len(authRespHex) == 40 {
			saltBytes, saltErr := hex.DecodeString(saltHex)
			respBytes, respErr := hex.DecodeString(authRespHex)
			if saltErr == nil && respErr == nil {
				checkedID := map[string]struct{}{}
				if auth.Username != "" {
					for _, bc := range rt.byUsernameLower[strings.ToLower(auth.Username)] {
						checkedID[bc.ID] = struct{}{}
						if isBreadcrumbActiveAt(bc, eventTime) && verifyMySQLNativeChallenge(bc.MySQLNativeHash, saltBytes, respBytes) {
							matched, matchedField, found = bc, "mysql_challenge", true
							break
						}
					}
				}
				if !found {
					for _, bc := range rt.mysqlCandidates {
						if _, seen := checkedID[bc.ID]; seen || !isBreadcrumbActiveAt(bc, eventTime) {
							continue
						}
						if verifyMySQLNativeChallenge(bc.MySQLNativeHash, saltBytes, respBytes) {
							matched, matchedField, found = bc, "mysql_challenge", true
							break
						}
					}
				}
			}
		}
	}

	// Cryptographic challenge-response attribution for SMB NTLMv2.
	if !found && len(rt.ntlmCandidates) > 0 {
		chalHex := payloadAuthString(payloadMap, "server_challenge")
		ntRespHex := payloadAuthString(payloadMap, "nt_response")
		if len(chalHex) == 16 && len(ntRespHex) >= 34 && len(ntRespHex)%2 == 0 {
			chalBytes, chalErr := hex.DecodeString(chalHex)
			ntRespBytes, respErr := hex.DecodeString(ntRespHex)
			if chalErr == nil && respErr == nil {
				ntUser := auth.Username
				if ntUser == "" {
					ntUser = payloadAuthString(payloadMap, "username", "user")
				}
				ntDomain := payloadAuthString(payloadMap, "domain")
				if ntDomain == "" {
					ntDomain = auth.Domain
				}
				checkedID := map[string]struct{}{}
				if ntUser != "" {
					for _, bc := range rt.byUsernameLower[strings.ToLower(ntUser)] {
						checkedID[bc.ID] = struct{}{}
						if isBreadcrumbActiveAt(bc, eventTime) && verifyNTLMv2Challenge(bc.NTHash, ntUser, ntDomain, chalBytes, ntRespBytes) {
							matched, matchedField, found = bc, "ntlmv2_challenge", true
							break
						}
					}
				}
				if !found {
					for _, bc := range rt.ntlmCandidates {
						if _, seen := checkedID[bc.ID]; seen || !isBreadcrumbActiveAt(bc, eventTime) {
							continue
						}
						if verifyNTLMv2Challenge(bc.NTHash, ntUser, ntDomain, chalBytes, ntRespBytes) {
							matched, matchedField, found = bc, "ntlmv2_challenge", true
							break
						}
					}
				}
			}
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
		} else {
			source := payloadAuthString(payloadMap, "source")
			isRDP := auth.Protocol == "rdp" || strings.EqualFold(source, "mstshash-cookie") || strings.HasPrefix(strings.ToLower(eventType), "rdp.")
			if isRDP && len(auth.Username) == 9 {
				uLow := strings.ToLower(auth.Username)
				if _, generic := genericUsernames[uLow]; !generic {
					if bc, ok := pickUnambiguousActiveBreadcrumb(rt.byUsernamePrefix9[uLow], eventTime); ok {
						matched, matchedField, found = bc, "username", true
					}
				}
			}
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
			"last_attacker_ip":  clampVARCHAR(event.SrcIP, 64),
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
		Title:       clampVARCHAR(fmt.Sprintf("追踪令牌横向移动告警：泄露源节点 %s -> %s", patientZero, svcLabel), 255),
		Level:       "critical",
		Status:      "new",
		SourceIP:    clampVARCHAR(event.SrcIP, 64),
		NodeID:      event.NodeID,
		Service:     clampVARCHAR(event.Service, 64),
		Description: clampVARCHAR(fmt.Sprintf("攻击跳板 %s 使用植入于泄露源节点 %s 诱饵路径 %s 的追踪令牌（匹配字段 %s / %s）横向访问蜜罐 %s:%d", event.SrcIP, patientZero, pathLabel, attr.MatchedField, attr.TokenKind, event.DstIP, event.DstPort), 1024),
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
	case "aws_credentials":
		tokenKind, templateFormat = "api_token", "aws_credentials"
	case "docker_config":
		tokenKind, templateFormat = "api_token", "docker_config"
	case "spring_application_yml":
		tokenKind, templateFormat = "db_password", "spring_application_yml"
	case "shell_history":
		tokenKind, templateFormat = "password", "shell_history"
	case "npmrc":
		tokenKind, templateFormat = "api_token", "npmrc"
	case "terraform_tfstate":
		tokenKind, templateFormat = "db_password", "terraform_tfstate"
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

const (
	canaryUpperChars   = "ABCDEFGHJKLMNPQRSTUVWXYZ"
	canaryLowerChars   = "abcdefghijkmnopqrstuvwxyz"
	canaryDigitChars   = "23456789"
	canarySpecialChars = "!$%*-_+"
	canaryBase62Chars  = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
)

func generateEnterprisePassword(length int) (string, error) {
	if length < 16 {
		length = 24
	}
	all := canaryUpperChars + canaryLowerChars + canaryDigitChars + canarySpecialChars
	raw := make([]byte, length)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	out := make([]byte, length)
	// Guarantee mixed-case + digit + safe enterprise punctuation with zero "cny_" watermark.
	out[0] = canaryUpperChars[int(raw[0])%len(canaryUpperChars)]
	out[1] = canaryLowerChars[int(raw[1])%len(canaryLowerChars)]
	out[2] = canaryDigitChars[int(raw[2])%len(canaryDigitChars)]
	out[3] = canarySpecialChars[int(raw[3])%len(canarySpecialChars)]
	for i := 4; i < length; i++ {
		out[i] = all[int(raw[i])%len(all)]
	}
	// Deterministic Fisher-Yates shuffle using additional random bytes.
	shuf := make([]byte, length)
	if _, err := rand.Read(shuf); err != nil {
		return "", err
	}
	for i := length - 1; i > 0; i-- {
		j := int(shuf[i]) % (i + 1)
		out[i], out[j] = out[j], out[i]
	}
	s := string(out)
	if strings.Contains(strings.ToLower(s), "cny_") {
		s = strings.ReplaceAll(strings.ReplaceAll(s, "cny_", "prd_"), "CNY_", "PRD_")
	}
	return s, nil
}

func randomCharsetString(charset string, length int) (string, error) {
	raw := make([]byte, length)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	out := make([]byte, length)
	for i := range raw {
		out[i] = charset[int(raw[i])%len(charset)]
	}
	return string(out), nil
}

func generateCanaryToken(tokenKind string) (secret string, sshFP string, sshPrivPEM string, defaultUser string, err error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", "", "", "", err
	}
	hexPart := hex.EncodeToString(buf)
	shortSuffix := hexPart[:8]

	switch tokenKind {
	case "ssh_key":
		defaultUser = "ops_" + shortSuffix
		pub, priv, genErr := ed25519.GenerateKey(rand.Reader)
		if genErr != nil {
			return "", "", "", "", genErr
		}
		sshPub, pubErr := gossh.NewPublicKey(pub)
		if pubErr != nil {
			return "", "", "", "", pubErr
		}
		sshFP = gossh.FingerprintSHA256(sshPub)
		pemBlock, pemErr := gossh.MarshalPrivateKey(priv, defaultUser+"@prod-bastion")
		if pemErr != nil {
			return "", "", "", "", pemErr
		}
		sshPrivPEM = string(pem.EncodeToMemory(pemBlock))
		return sshPrivPEM, sshFP, sshPrivPEM, defaultUser, nil

	case "kube_token":
		defaultUser = "system:serviceaccount:prod:deploy-" + shortSuffix
		headerJSON := `{"alg":"RS256","kid":"k8s-sa-` + shortSuffix + `"}`
		claimsJSON := fmt.Sprintf(
			`{"iss":"kubernetes/serviceaccount","kubernetes.io/serviceaccount/namespace":"prod","kubernetes.io/serviceaccount/service-account.name":"deploy-%s","sub":%q,"jti":%q}`,
			shortSuffix, defaultUser, hexPart,
		)
		sigBytes := make([]byte, 48)
		if _, err := rand.Read(sigBytes); err != nil {
			return "", "", "", "", err
		}
		jwtTok := base64.RawURLEncoding.EncodeToString([]byte(headerJSON)) + "." +
			base64.RawURLEncoding.EncodeToString([]byte(claimsJSON)) + "." +
			base64.RawURLEncoding.EncodeToString(sigBytes)
		return jwtTok, "", "", defaultUser, nil

	case "git_pat":
		patBody, patErr := randomCharsetString(canaryBase62Chars+"_-", 26)
		if patErr != nil {
			return "", "", "", "", patErr
		}
		return "glpat-" + patBody, "", "", "ci_" + shortSuffix, nil

	case "db_password":
		pw, pwErr := generateEnterprisePassword(24)
		if pwErr != nil {
			return "", "", "", "", pwErr
		}
		return pw, "", "", "db_" + shortSuffix, nil

	case "api_token":
		apiBody, apiErr := randomCharsetString(canaryBase62Chars, 32)
		if apiErr != nil {
			return "", "", "", "", apiErr
		}
		return "sk_live_" + apiBody, "", "", "api_" + shortSuffix, nil

	default:
		pw, pwErr := generateEnterprisePassword(24)
		if pwErr != nil {
			return "", "", "", "", pwErr
		}
		return pw, "", "", "svc_" + shortSuffix, nil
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
	case "aws_credentials":
		return "/tmp/honeynet-decoy/aws_credentials_" + shortID
	case "docker_config":
		return "/tmp/honeynet-decoy/docker_config_" + shortID + ".json"
	case "spring_application_yml":
		return "/tmp/honeynet-decoy/application-prod_" + shortID + ".yml"
	case "shell_history":
		return "/tmp/honeynet-decoy/.bash_history_" + shortID
	case "npmrc":
		return "/tmp/honeynet-decoy/.npmrc_" + shortID
	case "terraform_tfstate":
		return "/tmp/honeynet-decoy/terraform_" + shortID + ".tfstate"
	default:
		return "/tmp/honeynet-decoy/.env." + shortID
	}
}

func expireDueCanaryBreadcrumbs(db *gorm.DB, now time.Time) {
	if db == nil || !dbHasTable(db, &store.CanaryBreadcrumb{}) {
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
		fail(c, http.StatusServiceUnavailable, "CANARY_UNAVAILABLE", "追踪令牌列表暂不可用")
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
	if name == "" || utf8.RuneCountInString(name) > 128 {
		return store.CanaryBreadcrumb{}, "", "", nil, http.StatusBadRequest, "INVALID_ARGUMENT", "追踪令牌名称须为 1-128 个字符"
	}
	if utf8.RuneCountInString(strings.TrimSpace(in.Username)) > 256 ||
		utf8.RuneCountInString(strings.TrimSpace(in.URLPath)) > 256 ||
		utf8.RuneCountInString(strings.TrimSpace(in.TargetHost)) > 128 ||
		utf8.RuneCountInString(strings.TrimSpace(in.DeployedPath)) > 1024 ||
		utf8.RuneCountInString(strings.TrimSpace(in.Notes)) > 512 {
		return store.CanaryBreadcrumb{}, "", "", nil, http.StatusBadRequest, "INVALID_ARGUMENT", "追踪令牌字段长度超出允许范围"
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
		return store.CanaryBreadcrumb{}, "", "", nil, http.StatusBadRequest, "INVALID_TOKEN_KIND", "不支持的追踪令牌或诱饵模板类型"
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
			return store.CanaryBreadcrumb{}, "", "", nil, http.StatusNotFound, "NODE_NOT_FOUND", "泄露源节点不存在"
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
			return store.CanaryBreadcrumb{}, "", "", nil, http.StatusNotFound, "DECOY_NOT_FOUND", "关联诱饵不存在"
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
			return store.CanaryBreadcrumb{}, "", "", nil, http.StatusNotFound, "POT_NOT_FOUND", "目标蜜罐不存在"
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

	genSecret, genFP, genSSHPrivPEM, genUser, err := generateCanaryToken(tokenKind)
	if err != nil {
		return store.CanaryBreadcrumb{}, "", "", nil, http.StatusInternalServerError, "TOKEN_ERROR", "生成追踪令牌失败"
	}
	plainSecret := strings.TrimSpace(in.TokenValue)
	sshPrivPEM := genSSHPrivPEM
	if plainSecret == "" {
		plainSecret = genSecret
	} else if strings.Contains(plainSecret, "PRIVATE KEY-----") {
		if !strings.HasSuffix(plainSecret, "\n") {
			plainSecret += "\n"
		}
		sshPrivPEM = plainSecret
		if signer, parseErr := gossh.ParsePrivateKey([]byte(plainSecret)); parseErr == nil && strings.TrimSpace(in.SSHKeyFP) == "" {
			genFP = gossh.FingerprintSHA256(signer.PublicKey())
		}
	}
	username := strings.TrimSpace(in.Username)
	if username == "" {
		username = genUser
	}
	sshFP := strings.TrimSpace(in.SSHKeyFP)
	if sshFP == "" && (tokenKind == "ssh_key" || strings.Contains(plainSecret, "PRIVATE KEY-----")) {
		sshFP = genFP
	}
	secretHash := sha256Hex(plainSecret)
	var dupCount int64
	if err := tx.Model(&store.CanaryBreadcrumb{}).Where("secret_hash = ? AND status IN ?", secretHash, []string{"active", "triggered"}).Count(&dupCount).Error; err == nil && dupCount > 0 {
		return store.CanaryBreadcrumb{}, "", "", nil, http.StatusConflict, "TOKEN_COLLISION", "该追踪令牌已存在"
	}

	prefix := plainSecret
	if strings.HasPrefix(prefix, "-----") && sshFP != "" {
		prefix = sshFP
	}
	if len(prefix) > 15 {
		prefix = prefix[:15]
	}

	mysqlNativeHash := store.MySQLNativePasswordHashHex(plainSecret)
	ntHash := store.NTLMHashHex(plainSecret)

	bc := store.CanaryBreadcrumb{
		Base:              store.NewBase(),
		Name:              name,
		DomainID:          dID,
		TokenKind:         tokenKind,
		TemplateFormat:    templateFormat,
		Username:          username,
		SecretHash:        secretHash,
		MySQLNativeHash:   mysqlNativeHash,
		NTHash:            ntHash,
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
	singleLineSecret := plainSecret
	if strings.ContainsAny(singleLineSecret, "\r\n") {
		singleLineSecret = ""
	}
	renderSpec := decoyconfig.Spec{
		Path:                bc.DeployedPath,
		CanaryUsername:      username,
		CanarySecret:        singleLineSecret,
		CanaryHost:          targetHost,
		CanaryPort:          portStr,
		CanaryToken:         singleLineSecret,
		CanarySSHPrivateKey: sshPrivPEM,
		CreateParent:        true,
	}

	var autoDecoy *store.Decoy
	if existingDecoy != nil {
		bc.DecoyID = existingDecoy.ID
		if bc.DeployedPath == "" {
			bc.DeployedPath = existingDecoy.ManagedPath
		}
		renderSpec.Path = bc.DeployedPath
	} else if sourceNode.ID != "" && (bc.DeployedPath != "" || (in.CreateDecoy != nil && *in.CreateDecoy)) {
		if bc.DeployedPath == "" {
			bc.DeployedPath = defaultCanaryPath(templateFormat, bc.ID[:8])
		}
		renderSpec.Path = bc.DeployedPath
		decoyKind := templateFormat
		if decoyKind == "credential" {
			renderSpec.Username = username
			renderSpec.Password = firstNonEmptyString(singleLineSecret, "Prod#"+bc.ID[:8]+"!9xQv")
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
			return store.CanaryBreadcrumb{}, "", "", nil, http.StatusInternalServerError, "CREATE_FAILED", "创建关联诱饵失败"
		}
		bc.DecoyID = createdDecoy.ID
		autoDecoy = &createdDecoy
	}

	snippet := string(decoyconfig.RenderCanary(templateFormat, bc.ID, bc.Name, renderSpec))
	if sshPrivPEM != "" && !strings.Contains(snippet, sshPrivPEM) {
		keyPath := decoyconfig.CompanionSSHKeyPath(renderSpec.Path)
		snippet = strings.TrimRight(snippet, "\n") + "\n\n# Companion IdentityFile: " + keyPath + " (mode 0600)\n" + sshPrivPEM
	}

	if err := tx.Create(&bc).Error; err != nil {
		return store.CanaryBreadcrumb{}, "", "", nil, http.StatusInternalServerError, "CREATE_FAILED", "创建追踪令牌失败"
	}
	return bc, plainSecret, snippet, autoDecoy, 0, "", ""
}

func (a *API) createCanaryBreadcrumb(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	var in createCanaryInput
	if c.ShouldBindJSON(&in) != nil {
		fail(c, http.StatusBadRequest, "INVALID_ARGUMENT", "追踪令牌请求格式无效")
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
		fail(c, http.StatusInternalServerError, "CREATE_FAILED", "创建追踪令牌失败")
		return
	}
	a.invalidateCanaryCache()
	if autoDecoy != nil && a.agents != nil {
		_ = a.agents.SendDecoyApply(autoDecoy.NodeID)
	}
	views := a.presentCanaryBreadcrumbs(db, []store.CanaryBreadcrumb{bc})
	setAuditChange(c, "canary_breadcrumb", bc.ID, nil, gin.H{"token_kind": bc.TokenKind, "source_node_id": bc.SourceNodeID, "decoy_id": bc.DecoyID})
	respDoc := gin.H{
		"breadcrumb":       views[0],
		"plaintext_token":  plainSecret,
		"rendered_snippet": snippet,
	}
	if strings.Contains(plainSecret, "PRIVATE KEY-----") {
		respDoc["ssh_private_key"] = plainSecret
	}
	created(c, respDoc)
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
		reason = "控制台手动吊销追踪令牌"
	}
	db := a.db.WithContext(c.Request.Context())
	var bc store.CanaryBreadcrumb
	if err := db.First(&bc, "id = ?", id).Error; err != nil {
		fail(c, http.StatusNotFound, "BREADCRUMB_NOT_FOUND", "追踪令牌不存在")
		return
	}
	if in.Revision > 0 && bc.Revision != in.Revision {
		fail(c, http.StatusConflict, "REVISION_CONFLICT", "追踪令牌版本已变更，请刷新后重试")
		return
	}
	if bc.Status == "revoked" {
		fail(c, http.StatusConflict, "BREADCRUMB_ALREADY_REVOKED", "该追踪令牌已处于吊销状态")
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
		fail(c, http.StatusInternalServerError, "UPDATE_FAILED", "吊销追踪令牌失败")
		return
	}
	_ = db.First(&bc, "id = ?", id).Error
	a.invalidateCanaryCache()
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
		fail(c, http.StatusNotFound, "BREADCRUMB_NOT_FOUND", "追踪令牌不存在")
		return
	}
	if revStr := strings.TrimSpace(c.Query("revision")); revStr != "" {
		rev, err := strconv.ParseInt(revStr, 10, 64)
		if err != nil || rev != bc.Revision {
			fail(c, http.StatusConflict, "REVISION_CONFLICT", "追踪令牌版本已变更，请刷新后重试")
			return
		}
	}
	force := c.Query("force") == "1" || strings.EqualFold(c.Query("force"), "true")
	if !force && bc.Status != "revoked" && bc.DecoyID != "" {
		var decoy store.Decoy
		if db.First(&decoy, "id = ?", bc.DecoyID).Error == nil && decoy.Status == "enabled" {
			fail(c, http.StatusConflict, "BREADCRUMB_IN_USE", "追踪令牌仍绑定于启用中的诱饵，请先吊销令牌或停用诱饵")
			return
		}
	}
	if err := db.Delete(&bc).Error; err != nil {
		fail(c, http.StatusInternalServerError, "DELETE_FAILED", "删除追踪令牌失败")
		return
	}
	a.invalidateCanaryCache()
	setAuditChange(c, "canary_breadcrumb", id, gin.H{"name": bc.Name, "status": bc.Status}, nil)
	okEmpty(c)
}

func buildCanaryDOCXReferenceURL(bc store.CanaryBreadcrumb) string {
	host := strings.TrimSpace(bc.TargetHost)
	if host == "" {
		host = "192.0.2.40"
	}
	scheme := "http"
	if bc.TargetPort == 443 || bc.TargetPort == 8443 {
		scheme = "https"
	}
	authority := host
	if bc.TargetPort > 0 && !((scheme == "http" && bc.TargetPort == 80) || (scheme == "https" && bc.TargetPort == 443)) {
		authority = net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(bc.TargetPort))
	} else if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		authority = "[" + host + "]"
	}
	pathPart := strings.TrimSpace(bc.URLPath)
	if pathPart != "" && !strings.HasPrefix(pathPart, "/") {
		pathPart = "/" + pathPart
	}
	return scheme + "://" + authority + pathPart
}

func safeDOCXDownloadFilename(name, id string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(name) {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else if r == ' ' || r == '.' {
			b.WriteByte('-')
		}
		if b.Len() >= 64 {
			break
		}
	}
	base := strings.Trim(b.String(), "-_")
	if base == "" {
		short := id
		if len(short) > 8 {
			short = short[:8]
		}
		base = "canary-" + short
	}
	return base + ".docx"
}

func (a *API) downloadCanaryBreadcrumbDOCX(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	id := c.Param("id")
	db := a.db.WithContext(c.Request.Context())
	var bc store.CanaryBreadcrumb
	if err := db.First(&bc, "id = ?", id).Error; err != nil {
		fail(c, http.StatusNotFound, "BREADCRUMB_NOT_FOUND", "追踪令牌不存在")
		return
	}
	title := strings.TrimSpace(bc.Name)
	if title == "" {
		title = "Internal Operations Reference"
	}
	hintParts := []string{}
	if bc.TargetService != "" {
		hintParts = append(hintParts, "Service: "+bc.TargetService)
	}
	if bc.Username != "" {
		hintParts = append(hintParts, "Account: "+bc.Username)
	}
	if bc.DeployedPath != "" {
		hintParts = append(hintParts, "Reference path: "+bc.DeployedPath)
	}
	referenceURL := buildCanaryDOCXReferenceURL(bc)
	raw, err := decoyconfig.RenderCanaryDOCX(title, referenceURL, strings.Join(hintParts, "\n"))
	if err != nil {
		fail(c, http.StatusBadRequest, "INVALID_DOCX_INPUT", "信标字段无法安全生成 DOCX 文档")
		return
	}
	user := currentUser(c)
	if user.ID != "" {
		detail, _ := json.Marshal(map[string]any{
			"request_id": c.GetString("request_id"),
			"status":     http.StatusOK,
			"change": map[string]any{
				"object_type": "canary_breadcrumb_docx",
				"object_id":   bc.ID,
				"after":       map[string]any{"token_kind": bc.TokenKind, "template_format": bc.TemplateFormat},
			},
		})
		_ = db.Create(&store.AuditLog{
			Base: store.NewBase(), UserID: user.ID, Username: user.Username,
			Action: http.MethodGet, Object: c.FullPath(), IP: c.ClientIP(), Detail: detail,
		}).Error
	}
	filename := safeDOCXDownloadFilename(bc.Name, bc.ID)
	c.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	c.Header("X-Content-Type-Options", "nosniff")
	c.Header("Content-Security-Policy", "sandbox")
	c.Data(http.StatusOK, "application/vnd.openxmlformats-officedocument.wordprocessingml.document", raw)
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
	const maxCanaryGraphBreadcrumbs = 2000
	var allBreadcrumbs []store.CanaryBreadcrumb
	if err := q.Order("created_at DESC").Limit(maxCanaryGraphBreadcrumbs).Find(&allBreadcrumbs).Error; err != nil && !isMissingTableError(err) {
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
		VaultStored   bool      `json:"vault_stored"`
		VaultKind     string    `json:"vault_kind,omitempty"`
		sources       map[string]struct{}
	}
	byKey := map[string]*artifactRow{}
	vaultBySHA := map[string]vault.ObjectHeader{}
	var vaultObjs []vault.ObjectHeader
	if a.vault != nil {
		if listed, lErr := a.vault.List(c.Request.Context()); lErr == nil {
			for _, obj := range listed {
				if hdr, hErr := a.vault.InspectHeader(c.Request.Context(), obj.SHA256); hErr == nil {
					sha := strings.ToLower(hdr.OriginalSHA256)
					if sha == "" {
						sha = strings.ToLower(obj.SHA256)
						hdr.OriginalSHA256 = sha
					}
					vaultBySHA[sha] = hdr
					vaultObjs = append(vaultObjs, hdr)
				}
			}
		}
	}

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

	for _, hdr := range vaultObjs {
		sha := strings.ToLower(hdr.OriginalSHA256)
		if sha == "" {
			continue
		}
		canonKind := "malware_sample"
		if hdr.ArtifactKind == vault.ArtifactKindPCAP {
			canonKind = "pcap_slice"
		}
		key := "sha256:" + sha
		if existing, ok := byKey[key]; ok {
			existing.VaultStored = true
			existing.VaultKind = canonKind
			if existing.ContentType == "" {
				existing.ContentType = hdr.DetectedMIME
			}
			if existing.Size == 0 {
				existing.Size = int(hdr.OriginalSize)
			}
			continue
		}
		if serviceFilter != "" {
			continue
		}
		if nodeFilter != "" && hdr.FirstNodeID != nodeFilter {
			continue
		}
		if srcFilter != "" {
			continue
		}
		if kindFilter != "" && !artifactMatchesKindFilter(canonKind, kindFilter) {
			continue
		}
		if shaFilter != "" && sha != shaFilter {
			continue
		}
		if kw != "" {
			haystack := strings.ToLower(sha + "\n" + canonKind + "\n" + hdr.DetectedMIME)
			if !strings.Contains(haystack, kw) {
				continue
			}
		}
		ts := time.Unix(hdr.CapturedAtUnix, 0).UTC()
		if !from.IsZero() && ts.Before(from) {
			continue
		}
		if !to.IsZero() && ts.After(to) {
			continue
		}
		byKey[key] = &artifactRow{
			Key:           key,
			Kind:          canonKind,
			Name:          canonKind + "-" + sha[:12],
			SHA256:        sha,
			Size:          int(hdr.OriginalSize),
			ContentType:   hdr.DetectedMIME,
			HitCount:      1,
			Services:      []string{},
			FirstSeenAt:   ts,
			LastSeenAt:    ts,
			SampleEventID: hdr.FirstEventID,
			VaultStored:   true,
			VaultKind:     canonKind,
			sources:       map[string]struct{}{},
		}
	}

	list := make([]*artifactRow, 0, len(byKey))
	for _, r := range byKey {
		if r.SHA256 != "" {
			if hdr, ok := vaultBySHA[strings.ToLower(r.SHA256)]; ok {
				r.VaultStored = true
				if r.VaultKind == "" {
					if hdr.ArtifactKind == vault.ArtifactKindPCAP {
						r.VaultKind = "pcap_slice"
					} else {
						r.VaultKind = "malware_sample"
					}
				}
			}
		}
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
				"vault_stored":     r.VaultStored,
				"vault_kind":       r.VaultKind,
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
	case "pcap_slice", vault.ArtifactKindPCAP:
		return artKind == "pcap_slice" || artKind == vault.ArtifactKindPCAP
	case "malware_sample", vault.ArtifactKindSample:
		return artKind == "malware_sample" || artKind == vault.ArtifactKindSample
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
