package httpapi

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/datatypes"
	"gorm.io/gorm"
)

const userContextKey = "auth.user"

type AuthUser struct {
	ID           string `json:"id"`
	Username     string `json:"username"`
	Role         string `json:"role"`
	TokenVersion uint64 `json:"-"`
}

type Claims struct {
	AuthUser
	Version uint64 `json:"ver"`
	jwt.RegisteredClaims
}

type TokenManager struct {
	secret  []byte
	expires time.Duration
	db      *gorm.DB
}

func NewTokenManager(secret string, expires time.Duration) *TokenManager {
	return &TokenManager{secret: []byte(secret), expires: expires}
}

// WithUserStore makes every authenticated request validate the account's live
// state. This is deliberately opt-in so TokenManager remains usable by small
// signing tests, while production always wires the business database.
func (m *TokenManager) WithUserStore(db *gorm.DB) *TokenManager {
	m.db = db
	return m
}

func (m *TokenManager) Issue(user AuthUser) (string, time.Time, error) {
	now := time.Now()
	expiresAt := now.Add(m.expires)
	claims := Claims{AuthUser: user, Version: user.TokenVersion, RegisteredClaims: jwt.RegisteredClaims{
		Issuer: "honeynet-server", Subject: user.ID,
		IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(expiresAt),
	}}
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(m.secret)
	return token, expiresAt, err
}

func (m *TokenManager) Parse(raw string) (AuthUser, error) {
	claims := &Claims{}
	token, err := jwt.ParseWithClaims(raw, claims, func(token *jwt.Token) (any, error) {
		if token.Method != jwt.SigningMethodHS256 {
			return nil, errors.New("unexpected signing method")
		}
		return m.secret, nil
	}, jwt.WithIssuer("honeynet-server"))
	if err != nil || !token.Valid {
		return AuthUser{}, errors.New("invalid token")
	}
	if claims.AuthUser.ID == "" || claims.Subject != claims.AuthUser.ID {
		return AuthUser{}, errors.New("invalid token subject")
	}
	user := claims.AuthUser
	user.TokenVersion = claims.Version
	if m.db == nil {
		return user, nil
	}
	var stored store.User
	if err := m.db.Select("id", "username", "role", "enabled", "token_version").First(&stored, "id = ?", user.ID).Error; err != nil {
		return AuthUser{}, errors.New("account no longer exists")
	}
	if !stored.Enabled || stored.TokenVersion != claims.Version || stored.Username != user.Username || stored.Role != user.Role {
		return AuthUser{}, errors.New("token has been revoked")
	}
	return AuthUser{ID: stored.ID, Username: stored.Username, Role: stored.Role, TokenVersion: stored.TokenVersion}, nil
}

func (m *TokenManager) Middleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		raw, ok := bearerToken(c.GetHeader("Authorization"))
		if !ok {
			fail(c, 401, "UNAUTHORIZED", "请先登录")
			c.Abort()
			return
		}
		user, err := m.Parse(raw)
		if err != nil {
			fail(c, 401, "TOKEN_INVALID", "登录状态已失效")
			c.Abort()
			return
		}
		c.Set(userContextKey, user)
		c.Next()
	}
}

func bearerToken(header string) (string, bool) {
	scheme, raw, ok := strings.Cut(strings.TrimSpace(header), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	raw = strings.TrimSpace(raw)
	return raw, raw != "" && !strings.ContainsAny(raw, " \t\r\n")
}

const (
	loginIPFailureLimit       = 12
	loginFailureWindow        = 15 * time.Minute
	loginIPLockDuration       = 15 * time.Minute
	accountFailureLimit       = 6
	accountLockDuration       = 15 * time.Minute
	loginAttemptSweepThresh   = 4096
	loginAttemptMaxEntries    = 16384
	loginAttemptSweepInterval = time.Second
)

type loginAttempt struct {
	Failures    int
	WindowStart time.Time
	LockedUntil time.Time
}

// loginAttemptLimiter bounds password attempts even for unknown usernames.
// Per-account locks are persisted on store.User; this in-memory IP guard is an
// additional DoS-resistant first line and does not contain credentials.
type loginAttemptLimiter struct {
	mu         sync.Mutex
	attempts   map[string]loginAttempt
	now        func() time.Time
	lastSweep  time.Time
	sweepCount int64
}

func newLoginAttemptLimiter() *loginAttemptLimiter {
	return &loginAttemptLimiter{attempts: map[string]loginAttempt{}, now: time.Now}
}

func (l *loginAttemptLimiter) allow(key string) bool {
	if l == nil {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	attempt, exists := l.attempts[key]
	if !exists {
		return true
	}
	if !attempt.LockedUntil.IsZero() && now.Before(attempt.LockedUntil) {
		return false
	}
	if now.Sub(attempt.WindowStart) >= loginFailureWindow {
		delete(l.attempts, key)
	}
	return true
}

func (a *API) authMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		raw, ok := bearerToken(c.GetHeader("Authorization"))
		if !ok {
			a.recordAudit(c, "", "", "AUTH_DENIED", auditRouteObject(c), map[string]any{
				"method": c.Request.Method, "status": http.StatusUnauthorized, "code": "UNAUTHORIZED",
			}, true)
			fail(c, 401, "UNAUTHORIZED", "请先登录")
			c.Abort()
			return
		}
		user, err := a.tokens.Parse(raw)
		if err != nil {
			a.recordAudit(c, "", "", "AUTH_DENIED", auditRouteObject(c), map[string]any{
				"method": c.Request.Method, "status": http.StatusUnauthorized, "code": "TOKEN_INVALID",
			}, true)
			fail(c, 401, "TOKEN_INVALID", "登录状态已失效")
			c.Abort()
			return
		}
		c.Set(userContextKey, user)
		c.Next()
	}
}

const (
	authAuditWindow     = time.Minute
	authAuditLimit      = 10
	authAuditMaxEntries = 4096
)

type authAuditBucket struct {
	windowStart time.Time
	count       int
}

type authAuditRateLimiter struct {
	mu      sync.Mutex
	now     func() time.Time
	buckets map[string]authAuditBucket
}

func newAuthAuditRateLimiter() *authAuditRateLimiter {
	return &authAuditRateLimiter{now: time.Now, buckets: map[string]authAuditBucket{}}
}

func (l *authAuditRateLimiter) allow(key string) bool {
	if l == nil {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	b, exists := l.buckets[key]
	if b.windowStart.IsZero() || now.Sub(b.windowStart) >= authAuditWindow {
		b = authAuditBucket{windowStart: now}
	}
	b.count++
	if !exists && len(l.buckets) >= authAuditMaxEntries {
		for k, v := range l.buckets {
			if now.Sub(v.windowStart) >= authAuditWindow {
				delete(l.buckets, k)
			}
		}
		for len(l.buckets) >= authAuditMaxEntries {
			for k := range l.buckets {
				delete(l.buckets, k)
				break
			}
		}
	}
	l.buckets[key] = b
	return b.count <= authAuditLimit
}

func auditRouteObject(c *gin.Context) string {
	if p := c.FullPath(); p != "" {
		return p
	}
	return clampVARCHAR(c.Request.URL.Path, 255)
}

func (a *API) recordAudit(c *gin.Context, userID, username, action, object string, detail map[string]any, rateLimit bool) {
	if a == nil || a.db == nil || !dbHasTable(a.db, &store.AuditLog{}) {
		return
	}
	ip := ""
	reqID := ""
	if c != nil {
		ip = c.ClientIP()
		reqID = c.GetString("request_id")
		if reqID == "" {
			reqID = sanitizeRequestID(c.GetHeader("X-Request-ID"))
		}
	}
	if rateLimit && a.authAuditLimiter != nil {
		if !a.authAuditLimiter.allow(action + "|" + ip + "|" + object) {
			return
		}
	}
	payload := map[string]any{}
	for k, v := range detail {
		payload[k] = v
	}
	if reqID != "" {
		payload["request_id"] = reqID
	}
	encoded, _ := json.Marshal(payload)
	entry := store.AuditLog{
		Base:     store.NewBase(),
		UserID:   userID,
		Username: clampVARCHAR(username, 64),
		Action:   clampVARCHAR(action, 16),
		Object:   clampVARCHAR(object, 255),
		IP:       clampVARCHAR(ip, 64),
		Detail:   datatypes.JSON(encoded),
	}
	_ = a.db.Create(&entry).Error
}

func (l *loginAttemptLimiter) hasFailures(key string) bool {
	if l == nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	attempt, exists := l.attempts[key]
	if !exists {
		return false
	}
	if now.Sub(attempt.WindowStart) >= loginFailureWindow && (attempt.LockedUntil.IsZero() || !now.Before(attempt.LockedUntil)) {
		delete(l.attempts, key)
		return false
	}
	return attempt.Failures > 0 || (!attempt.LockedUntil.IsZero() && now.Before(attempt.LockedUntil))
}

func (l *loginAttemptLimiter) failure(key string) bool {
	return l.failureWithLimit(key, loginIPFailureLimit)
}

func (l *loginAttemptLimiter) failureWithLimit(key string, limit int) bool {
	if l == nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	attempt, exists := l.attempts[key]
	if attempt.WindowStart.IsZero() || now.Sub(attempt.WindowStart) >= loginFailureWindow {
		attempt = loginAttempt{WindowStart: now}
	}
	attempt.Failures++
	if limit > 0 && attempt.Failures >= limit {
		attempt.LockedUntil = now.Add(loginIPLockDuration)
	}
	if !exists && len(l.attempts) >= loginAttemptMaxEntries {
		l.sweepExpiredLocked(now)
		for len(l.attempts) >= loginAttemptMaxEntries {
			for candidate := range l.attempts {
				delete(l.attempts, candidate)
				break
			}
		}
	} else if len(l.attempts) > loginAttemptSweepThresh {
		l.sweepExpiredLocked(now)
	}
	l.attempts[key] = attempt
	return !attempt.LockedUntil.IsZero() && now.Before(attempt.LockedUntil)
}

func (l *loginAttemptLimiter) sweepExpiredLocked(now time.Time) {
	if !l.lastSweep.IsZero() && now.Sub(l.lastSweep) < loginAttemptSweepInterval {
		return
	}
	l.lastSweep = now
	l.sweepCount++
	for candidate, value := range l.attempts {
		if now.Sub(value.WindowStart) >= loginFailureWindow && now.After(value.LockedUntil) {
			delete(l.attempts, candidate)
		}
	}
}

func (l *loginAttemptLimiter) success(key string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	delete(l.attempts, key)
	l.mu.Unlock()
}

func currentUser(c *gin.Context) AuthUser {
	value, _ := c.Get(userContextKey)
	user, _ := value.(AuthUser)
	return user
}

func requireRoles(roles ...string) gin.HandlerFunc {
	allowed := map[string]bool{}
	for _, role := range roles {
		allowed[role] = true
	}
	return func(c *gin.Context) {
		if !allowed[currentUser(c).Role] {
			fail(c, 403, "FORBIDDEN", "当前账号无权执行此操作")
			c.Abort()
			return
		}
		c.Next()
	}
}

func randomToken() (string, string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", "", err
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(token))
	return token, hex.EncodeToString(sum[:]), nil
}
