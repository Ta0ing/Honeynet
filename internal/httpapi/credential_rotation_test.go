package httpapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"
	"github.com/honeynet/honeynet/internal/store"
	"golang.org/x/crypto/bcrypt"
)

// Exercise the production routes against a disposable database and loopback
// sockets. No host, account, password or signing key comes from the environment.
func TestCredentialRotation(t *testing.T) {
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	db := authTestDB(t)
	pool, err := db.DB()
	check(err)
	pool.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = pool.Close() })
	api := &API{db: db, hub: NewHub(), loginLimiter: newLoginAttemptLimiter(),
		tokens: NewTokenManager(uuid.NewString(), time.Hour).WithUserStore(db)}
	api.cfg.CORSOrigins = []string{"http://localhost"}
	api.cfg.WebDist = t.TempDir()
	router := api.consoleRouter()
	server := httptest.NewServer(router)
	defer server.Close()

	oldPassword, newPassword, backupPassword := uuid.NewString(), uuid.NewString(), uuid.NewString()
	seed := func(role, password string) store.User {
		t.Helper()
		hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
		check(err)
		user := store.User{Base: store.NewBase(), Username: uuid.NewString(), Role: role, Enabled: true, PasswordHash: string(hash), TokenVersion: 1}
		check(db.Create(&user).Error)
		return user
	}
	owner := seed("admin", oldPassword)
	viewer := seed("viewer", uuid.NewString())
	target := "/users/" + owner.ID
	send := func(method, path, token string, body map[string]string, want int, code string) (string, string) {
		t.Helper()
		data, err := json.Marshal(body)
		check(err)
		req := httptest.NewRequest(method, "/api/v1"+path, bytes.NewReader(data))
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		var result struct {
			Code string
			Data struct{ Token string }
		}
		check(json.Unmarshal(rec.Body.Bytes(), &result))
		if rec.Code != want || result.Code != code {
			t.Fatalf("%s %s: got %d %s, want %d %s", method, path, rec.Code, result.Code, want, code)
		}
		for _, marker := range []string{oldPassword, newPassword, backupPassword, owner.PasswordHash, "password_hash", "token_version", "password_changed"} {
			if strings.Contains(rec.Body.String(), marker) {
				t.Fatal("sensitive or audit-only field in response")
			}
		}
		if (path == "/auth/login" && rec.Code == 200) != (result.Data.Token != "") {
			t.Fatal("unexpected session issuance")
		}
		return result.Data.Token, rec.Header().Get("X-Request-ID")
	}
	login := func(user store.User, password string, want int, code string) string {
		t.Helper()
		token, _ := send("POST", "/auth/login", "", map[string]string{"username": user.Username, "password": password}, want, code)
		return token
	}
	original := login(owner, oldPassword, 200, "")
	// A rejected edit must not apply even a valid password or produce the
	// audit marker. A second administrator is added only to this fixture.
	send("PUT", target, original, map[string]string{"role": "viewer", "password": newPassword}, 409, "LAST_ADMIN_REQUIRED")
	send("GET", "/auth/profile", original, nil, 200, "")
	backup := seed("admin", backupPassword)
	other := login(backup, backupPassword, 200, "")
	readonly, _, err := api.tokens.Issue(AuthUser{ID: viewer.ID, Role: viewer.Role, Username: viewer.Username, TokenVersion: viewer.TokenVersion})
	check(err)
	send("PUT", target, readonly, map[string]string{"password": newPassword}, 403, "FORBIDDEN")
	for _, invalid := range []string{"short", strings.Repeat("密", 25)} {
		send("PUT", target, other, map[string]string{"password": invalid}, 400, "INVALID_PASSWORD")
	}
	_, metadataID := send("PUT", target, other, map[string]string{"display_name": "rotation fixture", "password": ""}, 200, "")
	send("GET", "/auth/profile", original, nil, 200, "")
	var unchanged store.User
	check(db.First(&unchanged, "id = ?", owner.ID).Error)
	if unchanged.PasswordHash != owner.PasswordHash || unchanged.TokenVersion != owner.TokenVersion || unchanged.Role != owner.Role {
		t.Fatal("rejected or metadata-only edit modified login state")
	}

	connect := func(token string, want int) *websocket.Conn {
		t.Helper()
		dialer := websocket.Dialer{HandshakeTimeout: 3 * time.Second, Subprotocols: []string{token}}
		conn, resp, err := dialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+"/api/v1/ws", nil)
		if resp != nil {
			defer resp.Body.Close()
		}
		if resp == nil || resp.StatusCode != want || (err == nil) != (want == http.StatusSwitchingProtocols) {
			t.Fatal("unexpected WebSocket authorization result")
		}
		return conn
	}
	first := connect(original, 101)
	defer first.Close()
	second := connect(other, 101)
	defer second.Close()
	for deadline := time.Now().Add(3 * time.Second); ; {
		api.hub.mu.RLock()
		count := len(api.hub.clients)
		api.hub.mu.RUnlock()
		if count == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("WebSocket registration timed out")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Seed the failure counter near its limit and exercise one synthetic
	// failure. A password reset must not clear a live account lock.
	now := time.Now()
	check(db.Model(&store.User{}).Where("id = ?", owner.ID).Updates(map[string]any{
		"failed_login_count": accountFailureLimit - 1, "last_failed_login_at": now,
	}).Error)
	login(owner, uuid.NewString(), 429, "LOGIN_LOCKED")
	var locked store.User
	check(db.First(&locked, "id = ?", owner.ID).Error)
	if locked.LockedUntil == nil || !locked.LockedUntil.After(now) {
		t.Fatal("missing account lock")
	}
	_, rotationID := send("PUT", target, other, map[string]string{"password": newPassword}, 200, "")
	var changed store.User
	check(db.First(&changed, "id = ?", owner.ID).Error)
	if changed.TokenVersion != owner.TokenVersion+1 || changed.PasswordHash == owner.PasswordHash ||
		changed.LockedUntil == nil || !changed.LockedUntil.Equal(*locked.LockedUntil) ||
		changed.FailedLoginCount != accountFailureLimit || !changed.Enabled || changed.Role != owner.Role {
		t.Fatal("reset failed to preserve account protections or revoke exactly one token generation")
	}
	send("GET", "/auth/profile", original, nil, 401, "TOKEN_INVALID")
	connect(original, 401)
	check(first.SetReadDeadline(time.Now().Add(3 * time.Second)))
	_, _, err = first.ReadMessage()
	var timeout net.Error
	if err == nil || errors.As(err, &timeout) && timeout.Timeout() {
		t.Fatal("old WebSocket was not closed by server")
	}
	send("GET", "/auth/profile", other, nil, 200, "")
	api.hub.Broadcast("rotation_check", true)
	check(second.SetReadDeadline(time.Now().Add(3 * time.Second)))
	var probe WSMessage
	check(second.ReadJSON(&probe))
	if probe.Type != "rotation_check" {
		t.Fatal("unrelated WebSocket did not remain usable")
	}

	login(owner, newPassword, 429, "LOGIN_LOCKED")
	// Advance only the disposable lock deadline, without sleeping 15 minutes.
	check(db.Model(&store.User{}).Where("id = ?", owner.ID).Update("locked_until", now.Add(-time.Second)).Error)
	login(owner, oldPassword, 401, "LOGIN_FAILED")
	fresh := login(owner, newPassword, 200, "")
	send("GET", "/auth/profile", fresh, nil, 200, "")
	send("GET", "/auth/profile", original, nil, 401, "TOKEN_INVALID")
	reconnected := connect(fresh, 101)
	defer reconnected.Close()
	var recovered store.User
	check(db.First(&recovered, "id = ?", owner.ID).Error)
	if recovered.LockedUntil != nil || recovered.LastFailedLoginAt != nil || recovered.FailedLoginCount != 0 || recovered.LastLoginAt == nil {
		t.Fatal("successful reauthentication failed to clear expired failure state")
	}

	var audits []store.AuditLog
	check(db.Where("action IN ?", []string{"POST", "PUT", "DELETE"}).Find(&audits).Error)
	if len(audits) != 2 || rotationID == "" || rotationID == metadataID {
		t.Fatal("expected one metadata update and one reset")
	}
	var loginAudits, failedAudits, lockedAudits, deniedAudits int64
	check(db.Model(&store.AuditLog{}).Where("action = ?", "LOGIN").Count(&loginAudits).Error)
	check(db.Model(&store.AuditLog{}).Where("action = ?", "LOGIN_FAILED").Count(&failedAudits).Error)
	check(db.Model(&store.AuditLog{}).Where("action = ?", "LOGIN_LOCKED").Count(&lockedAudits).Error)
	check(db.Model(&store.AuditLog{}).Where("action = ?", "AUTH_DENIED").Count(&deniedAudits).Error)
	if loginAudits == 0 || failedAudits == 0 || lockedAudits == 0 || deniedAudits == 0 {
		t.Fatalf("expected auth audit entries, got login=%d failed=%d locked=%d denied=%d", loginAudits, failedAudits, lockedAudits, deniedAudits)
	}
	seen := map[string]bool{}
	for _, row := range audits {
		var detail struct {
			RequestID string `json:"request_id"`
			Status    int
			Change    struct {
				ObjectID      string `json:"object_id"`
				Before, After map[string]any
			}
		}
		check(json.Unmarshal(row.Detail, &detail))
		if row.UserID != backup.ID || row.Action != "PUT" || row.Object != "/api/v1/users/:id" || detail.Status != 200 || detail.Change.ObjectID != owner.ID {
			t.Fatal("wrong audit subject or actor")
		}
		if _, ok := detail.Change.Before["password_changed"]; ok {
			t.Fatal("reset marker on prior state")
		}
		flag, marked := detail.Change.After["password_changed"]
		if marked != (detail.RequestID == rotationID) || marked && flag != true {
			t.Fatal("false or missing password audit marker")
		}
		raw, err := json.Marshal(row)
		check(err)
		for _, private := range []string{oldPassword, newPassword, backupPassword, owner.PasswordHash, changed.PasswordHash, backup.PasswordHash, original, other, fresh, readonly, "password_hash", "token_version"} {
			if bytes.Contains(raw, []byte(private)) {
				t.Fatal("credential material in audit")
			}
		}
		seen[detail.RequestID] = true
	}
	if !seen[rotationID] || !seen[metadataID] {
		t.Fatal("missing audit correlation")
	}
}
