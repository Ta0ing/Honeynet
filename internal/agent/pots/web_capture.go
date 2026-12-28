package pots

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"
)

const (
	maxMultipartFormParts      = 64
	maxMultipartFieldValueSize = 4 << 10
)

func webRequestValues(r *http.Request, raw []byte) map[string][]string {
	values := make(map[string][]string)
	for key, entries := range r.URL.Query() {
		values[key] = append([]string(nil), entries...)
	}
	rawContentType := r.Header.Get("Content-Type")
	contentType := strings.ToLower(rawContentType)
	if strings.Contains(contentType, "application/x-www-form-urlencoded") {
		if parsed, err := url.ParseQuery(string(raw)); err == nil {
			for key, entries := range parsed {
				values[key] = append(values[key], entries...)
			}
		}
	}
	if strings.Contains(contentType, "multipart/form-data") && len(raw) > 0 {
		if mediaType, params, err := mime.ParseMediaType(rawContentType); err == nil && strings.EqualFold(mediaType, "multipart/form-data") {
			if boundary := params["boundary"]; boundary != "" {
				reader := multipart.NewReader(bytes.NewReader(raw), boundary)
				for range maxMultipartFormParts {
					part, partErr := reader.NextPart()
					if partErr != nil {
						break
					}
					name := part.FormName()
					isFile := part.FileName() != ""
					if isFile {
						if handler := currentUploadHandler(); handler != nil {
							captureMultipartPart(part, r.URL.Path, handler)
						}
						_ = part.Close()
						continue
					}
					if name == "" {
						_ = part.Close()
						continue
					}
					fieldBytes, _ := io.ReadAll(io.LimitReader(part, maxMultipartFieldValueSize))
					_ = part.Close()
					values[name] = append(values[name], string(fieldBytes))
				}
			}
		}
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && (strings.Contains(contentType, "application/json") || trimmed[0] == '{') {
		var document any
		if json.Unmarshal(trimmed, &document) == nil {
			collectWebJSONValues(values, document)
		}
	}
	return values
}

// captureMultipartUploads parses multipart/form-data file parts from raw and
// streams each file through a bounded uploadSpool (256 KiB RAM -> 16 MiB 0600
// temp file, always unlinked on return) into handler.
func captureMultipartUploads(rawContentType, remotePath string, raw []byte, handler UploadHandler) int {
	if handler == nil || len(raw) == 0 {
		return 0
	}
	mediaType, params, err := mime.ParseMediaType(rawContentType)
	if err != nil || !strings.EqualFold(mediaType, "multipart/form-data") {
		return 0
	}
	boundary := params["boundary"]
	if boundary == "" {
		return 0
	}
	captured := 0
	reader := multipart.NewReader(bytes.NewReader(raw), boundary)
	for range maxMultipartFormParts {
		part, partErr := reader.NextPart()
		if partErr != nil {
			break
		}
		if part.FileName() != "" {
			captureMultipartPart(part, remotePath, handler)
			captured++
		}
		_ = part.Close()
	}
	return captured
}

func captureMultipartPart(part *multipart.Part, remotePath string, handler UploadHandler) {
	spool := newUploadSpool("sample", "http", "multipart", remotePath, part.FileName(), maxInMemoryUploadBytes, MaxSpoolFileBytes, true)
	if _, err := io.Copy(spool, io.LimitReader(part, MaxSpoolFileBytes+1)); err != nil {
		spool.truncated = true
	}
	dispatchUploadStream(handler, spool.Finalize(remotePath, ""))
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
		"os_password", "changePwd", "login_pwd",
		"userPassword", "userpassword", "login_password", "admin_password",
		"txtPassword", "user[password]", "user_password", "PASSWORD",
		"pw", "UNAME_PASSWORD",
		"secret", "secretKey", "SecretID", "token",
	}
	httpUsernameFields = []string{
		"username", "user", "login", "email", "account", "userName",
		"j_username", "pma_username", "luci_username", "log", "uid", "operator",
		"os_username", "changeUserName", "login_name",
		"userid", "user_id", "loginName", "loginid", "login_username", "user_name",
		"principal", "accessKey", "admin_name", "svpn_name", "txtUserName",
		"user[login]", "user_login", "UNAME", "un", "phone", "mobile",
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
// form/query/multipart/JSON fields, Authorization: Bearer tokens, X-API-Key,
// and X-Auth-Token headers.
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
	if headerToken == "" {
		if authTok := strings.TrimSpace(r.Header.Get("X-Auth-Token")); authTok != "" {
			headerToken, headerMech = authTok, "auth_token"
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
