package pots

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

func webRequestValues(r *http.Request, raw []byte) map[string][]string {
	values := make(map[string][]string)
	for key, entries := range r.URL.Query() {
		values[key] = append([]string(nil), entries...)
	}
	contentType := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.Contains(contentType, "application/x-www-form-urlencoded") {
		if parsed, err := url.ParseQuery(string(raw)); err == nil {
			for key, entries := range parsed {
				values[key] = append(values[key], entries...)
			}
		}
	}
	if strings.Contains(contentType, "application/json") && len(raw) > 0 {
		var document any
		if json.Unmarshal(raw, &document) == nil {
			collectWebJSONValues(values, document)
		}
	}
	return values
}

func collectWebJSONValues(values map[string][]string, value any) {
	switch item := value.(type) {
	case map[string]any:
		for key, child := range item {
			switch scalar := child.(type) {
			case string:
				values[key] = append(values[key], scalar)
			case float64, bool:
				values[key] = append(values[key], fmt.Sprint(scalar))
			default:
				collectWebJSONValues(values, child)
			}
		}
	case []any:
		for _, child := range item {
			collectWebJSONValues(values, child)
		}
	}
}

func webCredentials(r *http.Request, values map[string][]string) (string, string, string) {
	u, p, _, m := extractHTTPAuth(r, values)
	return u, p, m
}

var (
	// Explicit password fields must precede generic secret/OTP token aliases so
	// multi-factor forms (for example svpn_password + token or password + token)
	// always capture and match the actual password rather than a 6-digit OTP code.
	httpPasswordFields = []string{
		"password", "pass", "passwd", "pwd", "passWord",
		"j_password", "pma_password", "luci_password", "svpn_password",
		"userPassword", "userpassword", "login_password", "admin_password",
		"txtPassword", "user[password]", "user_password", "PASSWORD",
		"pw", "UNAME_PASSWORD",
		"secret", "secretKey", "SecretID", "token",
	}
	httpUsernameFields = []string{
		"username", "user", "login", "email", "account", "userName",
		"j_username", "pma_username", "luci_username", "log", "uid", "operator",
		"userid", "user_id", "loginName", "loginid", "login_username", "user_name",
		"principal", "accessKey", "admin_name", "svpn_name", "txtUserName",
		"user[login]", "user_login", "UNAME", "un",
	}
)

func hasAnyWebField(values map[string][]string, keys ...string) bool {
	for _, key := range keys {
		if _, exists := values[key]; exists {
			return true
		}
	}
	return false
}

// extractHTTPAuth extracts normalized credentials from HTTP Basic Auth,
// form/query/JSON fields, Authorization: Bearer tokens, and X-API-Key headers.
func extractHTTPAuth(r *http.Request, values map[string][]string) (username, password, token, mechanism string) {
	if u, p, ok := r.BasicAuth(); ok {
		return u, p, "", "basic"
	}
	var headerToken, headerMech string
	if authHeader := strings.TrimSpace(r.Header.Get("Authorization")); len(authHeader) > 7 && strings.EqualFold(authHeader[:7], "Bearer ") {
		if tok := strings.TrimSpace(authHeader[7:]); tok != "" {
			headerToken, headerMech = tok, "bearer"
		}
	}
	if headerToken == "" {
		if apiKey := strings.TrimSpace(r.Header.Get("X-API-Key")); apiKey != "" {
			headerToken, headerMech = apiKey, "api_key"
		}
	}
	password = first(values, httpPasswordFields...)
	username = first(values, httpUsernameFields...)
	if username == "" && (password != "" || hasAnyWebField(values, httpPasswordFields...)) {
		username = first(values, "name")
	}
	if username != "" || password != "" {
		return username, password, headerToken, "form"
	}
	if headerToken != "" {
		return "", "", headerToken, headerMech
	}
	return "", "", "", ""
}
