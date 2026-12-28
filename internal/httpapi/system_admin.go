package httpapi

import (
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/store"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

func auditUserView(item store.User) map[string]any {
	return map[string]any{"username": item.Username, "display_name": item.DisplayName, "role": item.Role, "enabled": item.Enabled}
}

func (a *API) removingLastEnabledAdmin(item store.User, nextRole string, nextEnabled bool) bool {
	if item.Role != "admin" || !item.Enabled || (nextRole == "admin" && nextEnabled) {
		return false
	}
	if a == nil || a.db == nil {
		return true
	}
	var others int64
	if err := a.db.Model(&store.User{}).Where("id <> ? AND role = ? AND enabled = ?", item.ID, "admin", true).Count(&others).Error; err != nil {
		return true
	}
	return others == 0
}

func (a *API) login(c *gin.Context) {
	var req struct {
		Username string `json:"username" binding:"required"`
		Password string `json:"password" binding:"required"`
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 8<<10)
	if c.ShouldBindJSON(&req) != nil {
		fail(c, 400, "INVALID_ARGUMENT", "请输入用户名和密码")
		return
	}
	clientIP := c.ClientIP()
	username := strings.TrimSpace(req.Username)
	pairKey := strings.ToLower(username) + "\x00" + clientIP
	if !a.loginLimiter.allow(clientIP) {
		a.recordAudit(c, "", username, "LOGIN_LOCKED", "/api/v1/auth/login", map[string]any{"status": http.StatusTooManyRequests, "reason": "ip_rate_limited"}, true)
		fail(c, http.StatusTooManyRequests, "LOGIN_RATE_LIMITED", "登录尝试次数过多，请稍后重试")
		return
	}
	if !a.loginLimiter.allow(pairKey) {
		a.recordAudit(c, "", username, "LOGIN_LOCKED", "/api/v1/auth/login", map[string]any{"status": http.StatusTooManyRequests, "reason": "pair_locked"}, true)
		fail(c, http.StatusTooManyRequests, "LOGIN_LOCKED", "登录尝试次数过多，请稍后重试")
		return
	}
	var user store.User
	lookupErr := a.db.Where("username = ?", username).First(&user).Error
	now := time.Now()
	if lookupErr == nil && user.Enabled && user.LockedUntil != nil && now.Before(*user.LockedUntil) && a.loginLimiter.hasFailures(pairKey) {
		a.loginLimiter.failureWithLimit(pairKey, accountFailureLimit)
		a.loginLimiter.failureWithLimit(clientIP, loginIPFailureLimit)
		time.Sleep(250 * time.Millisecond)
		a.recordAudit(c, user.ID, user.Username, "LOGIN_LOCKED", "/api/v1/auth/login", map[string]any{"status": http.StatusTooManyRequests, "reason": "account_ip_locked"}, true)
		fail(c, http.StatusTooManyRequests, "LOGIN_LOCKED", "登录尝试次数过多，请稍后重试")
		return
	}
	passwordHash := dummyPasswordHash
	if lookupErr == nil {
		passwordHash = []byte(user.PasswordHash)
	}
	passwordMatches := bcrypt.CompareHashAndPassword(passwordHash, []byte(req.Password)) == nil
	passwordValid := lookupErr == nil && user.Enabled && passwordMatches
	if !passwordValid {
		accountLocked := false
		if lookupErr == nil && user.Enabled {
			accountLocked = a.recordFailedLogin(user.ID, now)
		}
		// Always lock on the exact same (username, IP) threshold for existing
		// and unknown usernames so remote attackers cannot globally lock out
		// admin or enumerate usernames via asymmetric lockout thresholds.
		pairLocked := a.loginLimiter.failureWithLimit(pairKey, accountFailureLimit)
		ipLocked := a.loginLimiter.failureWithLimit(clientIP, loginIPFailureLimit)
		time.Sleep(250 * time.Millisecond)
		if accountLocked || pairLocked || ipLocked {
			auditUID := ""
			if lookupErr == nil {
				auditUID = user.ID
			}
			a.recordAudit(c, auditUID, username, "LOGIN_LOCKED", "/api/v1/auth/login", map[string]any{"status": http.StatusTooManyRequests, "reason": "threshold_reached"}, true)
			fail(c, http.StatusTooManyRequests, "LOGIN_LOCKED", "登录尝试次数过多，请稍后重试")
			return
		}
		auditUID := ""
		if lookupErr == nil {
			auditUID = user.ID
		}
		a.recordAudit(c, auditUID, username, "LOGIN_FAILED", "/api/v1/auth/login", map[string]any{"status": http.StatusUnauthorized, "reason": "invalid_credentials"}, true)
		fail(c, 401, "LOGIN_FAILED", "用户名或密码错误")
		return
	}
	if err := a.db.Model(&user).Updates(map[string]any{"last_login_at": now, "failed_login_count": 0, "last_failed_login_at": nil, "locked_until": nil}).Error; err != nil {
		fail(c, 500, "LOGIN_STATE_ERROR", "登录失败")
		return
	}
	a.loginLimiter.success(pairKey)
	a.loginLimiter.success(clientIP)
	authUser := AuthUser{ID: user.ID, Username: user.Username, Role: user.Role, TokenVersion: user.TokenVersion}
	token, expiresAt, err := a.tokens.Issue(authUser)
	if err != nil {
		fail(c, 500, "TOKEN_ERROR", "登录失败")
		return
	}
	a.recordAudit(c, user.ID, user.Username, "LOGIN", "/api/v1/auth/login", map[string]any{"status": http.StatusOK, "role": user.Role}, false)
	ok(c, gin.H{"token": token, "expires_at": expiresAt, "user": authUser, "display_name": user.DisplayName})
}

var dummyPasswordHash = func() []byte {
	hash, _ := bcrypt.GenerateFromPassword([]byte("honeynet-invalid-login-placeholder"), 12)
	return hash
}()

func (a *API) recordFailedLogin(userID string, now time.Time) bool {
	locked := false
	_ = a.db.Transaction(func(tx *gorm.DB) error {
		var user store.User
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&user, "id = ?", userID).Error; err != nil {
			return err
		}
		failures := user.FailedLoginCount
		if user.LastFailedLoginAt == nil || now.Sub(*user.LastFailedLoginAt) >= loginFailureWindow {
			failures = 0
		}
		if user.LockedUntil != nil {
			if now.Before(*user.LockedUntil) {
				locked = true
				return nil
			}
			failures = 0
		}
		failures++
		updates := map[string]any{"failed_login_count": failures, "last_failed_login_at": now, "locked_until": nil}
		if failures >= accountFailureLimit {
			until := now.Add(accountLockDuration)
			updates["locked_until"] = until
			locked = true
		}
		return tx.Model(&user).Updates(updates).Error
	})
	return locked
}

func (a *API) logout(c *gin.Context) {
	user := currentUser(c)
	result := a.db.Model(&store.User{}).Where("id = ?", user.ID).UpdateColumn("token_version", gorm.Expr("token_version + 1"))
	if result.Error != nil || result.RowsAffected != 1 {
		fail(c, 500, "LOGOUT_FAILED", "退出登录失败")
		return
	}
	a.hub.RevokeUser(user.ID)
	okEmpty(c)
}

func (a *API) profile(c *gin.Context) {
	var user store.User
	if a.db.First(&user, "id = ?", currentUser(c).ID).Error != nil {
		fail(c, 404, "USER_NOT_FOUND", "用户不存在")
		return
	}
	ok(c, user)
}

func (a *API) listUsers(c *gin.Context) {
	var items []store.User
	a.db.Order("created_at DESC").Find(&items)
	ok(c, items)
}

func (a *API) createUser(c *gin.Context) {
	var req struct {
		Username    string `json:"username"`
		Password    string `json:"password"`
		DisplayName string `json:"display_name"`
		Role        string `json:"role"`
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 16<<10)
	if c.ShouldBindJSON(&req) != nil {
		fail(c, 400, "INVALID_ARGUMENT", "用户名为 1-64 个字符，密码为 8-72 字节")
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" || len(req.Username) > 64 || len(req.Password) < 8 || len(req.Password) > 72 {
		fail(c, 400, "INVALID_ARGUMENT", "用户名为 1-64 个字符，密码为 8-72 字节")
		return
	}
	if req.Role != "admin" && req.Role != "operator" && req.Role != "viewer" {
		fail(c, 400, "INVALID_ROLE", "角色无效")
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), 12)
	if err != nil {
		fail(c, 500, "PASSWORD_HASH_FAILED", "密码处理失败")
		return
	}
	item := store.User{Base: store.NewBase(), Username: req.Username, DisplayName: req.DisplayName, Role: req.Role, PasswordHash: string(hash), Enabled: true, TokenVersion: 1}
	if err := a.db.Create(&item).Error; err != nil {
		fail(c, 409, "USERNAME_EXISTS", "用户名已存在")
		return
	}
	setAuditChange(c, "user", item.ID, nil, auditUserView(item))
	created(c, item)
}

func (a *API) updateUser(c *gin.Context) {
	var item store.User
	if a.db.First(&item, "id = ?", c.Param("id")).Error != nil {
		fail(c, 404, "USER_NOT_FOUND", "用户不存在")
		return
	}
	var req struct {
		DisplayName *string `json:"display_name"`
		Role        *string `json:"role"`
		Enabled     *bool   `json:"enabled"`
		Password    string  `json:"password"`
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 16<<10)
	if c.ShouldBindJSON(&req) != nil {
		fail(c, 400, "INVALID_ARGUMENT", "请求格式错误")
		return
	}
	before := auditUserView(item)
	updates := map[string]any{}
	revokeTokens := false
	nextRole, nextEnabled := item.Role, item.Enabled
	if req.DisplayName != nil {
		updates["display_name"] = *req.DisplayName
	}
	if req.Role != nil {
		if *req.Role != "admin" && *req.Role != "operator" && *req.Role != "viewer" {
			fail(c, 400, "INVALID_ROLE", "角色无效")
			return
		}
		updates["role"] = *req.Role
		nextRole = *req.Role
		revokeTokens = revokeTokens || *req.Role != item.Role
	}
	if req.Enabled != nil {
		updates["enabled"] = *req.Enabled
		nextEnabled = *req.Enabled
		revokeTokens = revokeTokens || *req.Enabled != item.Enabled
	}
	if req.Password != "" {
		if len(req.Password) < 8 || len(req.Password) > 72 {
			fail(c, 400, "INVALID_PASSWORD", "密码必须为 8-72 字节")
			return
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), 12)
		if err != nil {
			fail(c, 500, "PASSWORD_HASH_FAILED", "密码处理失败")
			return
		}
		updates["password_hash"] = string(hash)
		revokeTokens = true
	}
	if a.removingLastEnabledAdmin(item, nextRole, nextEnabled) {
		fail(c, 409, "LAST_ADMIN_REQUIRED", "系统必须至少保留一个启用的管理员账号")
		return
	}
	if revokeTokens {
		updates["token_version"] = gorm.Expr("token_version + 1")
	}
	result := a.db.Model(&item).Updates(updates)
	if result.Error != nil {
		fail(c, 500, "UPDATE_FAILED", "更新用户失败")
		return
	}
	if revokeTokens {
		a.hub.RevokeUser(item.ID)
	}
	a.db.First(&item, "id = ?", item.ID)
	after := auditUserView(item)
	if req.Password != "" && result.RowsAffected == 1 {
		after["password_changed"] = true
	}
	setAuditChange(c, "user", item.ID, before, after)
	ok(c, item)
}

func (a *API) deleteUser(c *gin.Context) {
	if c.Param("id") == currentUser(c).ID {
		fail(c, 409, "CANNOT_DELETE_SELF", "不能删除当前登录账号")
		return
	}
	var item store.User
	if a.db.First(&item, "id = ?", c.Param("id")).Error != nil {
		fail(c, 404, "USER_NOT_FOUND", "用户不存在")
		return
	}
	if a.removingLastEnabledAdmin(item, "", false) {
		fail(c, 409, "LAST_ADMIN_REQUIRED", "系统必须至少保留一个启用的管理员账号")
		return
	}
	result := a.db.Delete(&item)
	if result.RowsAffected == 0 {
		fail(c, 404, "USER_NOT_FOUND", "用户不存在")
		return
	}
	a.hub.RevokeUser(c.Param("id"))
	setAuditChange(c, "user", item.ID, auditUserView(item), nil)
	okEmpty(c)
}

func (a *API) listAuditLogs(c *gin.Context) {
	p, s := page(c)
	var total int64
	a.db.Model(&store.AuditLog{}).Count(&total)
	var items []store.AuditLog
	a.db.Order("created_at DESC").Offset((p - 1) * s).Limit(s).Find(&items)
	ok(c, pageResult(items, total, p, s))
}
