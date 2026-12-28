package httpapi

import (
	"archive/tar"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/honeynet/honeynet/internal/store"
	"github.com/honeynet/honeynet/internal/vault"
	"github.com/honeynet/honeynet/internal/webclone"
	"github.com/klauspost/compress/zstd"
	"gorm.io/datatypes"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	maxWebBundleUploadBytes = 32 << 20
	webBundlePreviewTTL     = 10 * time.Minute
	webBundlePreviewCSP     = "sandbox allow-scripts allow-forms; default-src 'self' data: blob: 'unsafe-inline'; connect-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; font-src 'self' data:; frame-ancestors 'self'; form-action 'self'; object-src 'none'"
)

func (a *API) resolveWebBundleDir() string {
	if strings.TrimSpace(a.webBundleDir) != "" {
		return a.webBundleDir
	}
	if strings.TrimSpace(a.cfg.WebBundleDir) != "" {
		return a.cfg.WebBundleDir
	}
	if strings.TrimSpace(a.cfg.VaultDir) != "" {
		return filepath.Join(filepath.Dir(a.cfg.VaultDir), "web-bundles")
	}
	return filepath.Join("data", "web-bundles")
}

func (a *API) webBundlePath(sha256Hex string) (string, error) {
	norm, err := vault.ValidateSHA256(sha256Hex)
	if err != nil {
		return "", err
	}
	root := a.resolveWebBundleDir()
	return filepath.Join(root, norm[0:2], norm+".tar.zst"), nil
}

func (a *API) writeWebBundleBlob(sha256Hex string, raw []byte) error {
	target, err := a.webBundlePath(sha256Hex)
	if err != nil {
		return err
	}
	if _, statErr := os.Stat(target); statErr == nil {
		return nil
	}
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".bundle-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, target); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func (a *API) persistWebBundleResult(c *gin.Context, res *webclone.CloneResult) (store.WebBundle, bool, error) {
	if err := webclone.ValidateBundle(res.BundleBytes); err != nil {
		return store.WebBundle{}, false, err
	}
	if err := a.writeWebBundleBlob(res.SHA256, res.BundleBytes); err != nil {
		return store.WebBundle{}, false, err
	}
	db := a.db.WithContext(c.Request.Context())
	var existing store.WebBundle
	if err := db.Where("sha256 = ?", res.SHA256).First(&existing).Error; err == nil {
		return existing, true, nil
	}
	model := res.ToStoreModel(uuid.NewString())
	if err := db.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "sha256"}},
		DoNothing: true,
	}).Create(&model).Error; err != nil {
		return store.WebBundle{}, false, err
	}
	if err := db.Where("sha256 = ?", res.SHA256).First(&model).Error; err != nil {
		return store.WebBundle{}, false, err
	}
	return model, false, nil
}

// dispatchWebBundleAction serves both POST /api/v1/web-bundles:clone-url (admin)
// and POST /api/v1/web-bundles:import-archive (admin|operator), avoiding Gin's
// mid-segment colon wildcard conflict while preserving the exact locked URL contract.
func (a *API) dispatchWebBundleAction(c *gin.Context) {
	action := strings.TrimPrefix(c.Param("action"), ":")
	role := currentUser(c).Role
	switch action {
	case "clone-url":
		if role != "admin" {
			fail(c, http.StatusForbidden, "FORBIDDEN", "当前账号无权执行此操作")
			return
		}
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 16<<10)
		a.cloneWebBundleURL(c)
	case "import-archive":
		if role != "admin" && role != "operator" {
			fail(c, http.StatusForbidden, "FORBIDDEN", "当前账号无权执行此操作")
			return
		}
		a.importWebBundleArchive(c)
	default:
		fail(c, http.StatusNotFound, "NOT_FOUND", "接口不存在")
	}
}

func (a *API) listWebBundles(c *gin.Context) {
	p, s := page(c)
	db := a.db.WithContext(c.Request.Context())
	if !dbHasTable(db, &store.WebBundle{}) {
		ok(c, pageResult([]store.WebBundle{}, 0, p, s))
		return
	}
	q := db.Model(&store.WebBundle{})
	if kw := strings.TrimSpace(c.Query("q")); kw != "" {
		like := store.LikePattern(kw)
		q = q.Where("name LIKE ? OR source_url LIKE ? OR sha256 LIKE ?", like, like, like)
	}
	var items []store.WebBundle
	total, err := loadAssetPage(q, &items, p, s)
	if err != nil {
		fail(c, http.StatusInternalServerError, "WEB_BUNDLE_QUERY_FAILED", "查询 Web 资产包失败")
		return
	}
	ok(c, pageResult(items, total, p, s))
}

func (a *API) cloneWebBundleURL(c *gin.Context) {
	var req struct {
		Name                   string   `json:"name"`
		URL                    string   `json:"url"`
		AllowedCIDRs           []string `json:"allowed_cidrs"`
		AllowSameOriginScripts bool     `json:"allow_same_origin_scripts"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "INVALID_ARGUMENT", "请求格式无效")
		return
	}
	req.URL = strings.TrimSpace(req.URL)
	if req.URL == "" {
		fail(c, http.StatusBadRequest, "URL_REQUIRED", "请提供授权克隆目标 URL")
		return
	}
	allowed := make([]netip.Prefix, 0, len(req.AllowedCIDRs))
	for _, raw := range req.AllowedCIDRs {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			fail(c, http.StatusBadRequest, "INVALID_CIDR", "allowed_cidrs 包含无效网段: "+raw)
			return
		}
		allowed = append(allowed, pfx)
	}
	if len(allowed) == 0 && a.db != nil && dbHasTable(a.db, &store.NetworkDomain{}) {
		var domains []store.NetworkDomain
		if err := a.db.WithContext(c.Request.Context()).Select("cidrs").Find(&domains).Error; err == nil {
			for _, dom := range domains {
				var rawCIDRs []string
				if json.Unmarshal(dom.CIDRs, &rawCIDRs) == nil {
					for _, raw := range rawCIDRs {
						if pfx, err := netip.ParsePrefix(strings.TrimSpace(raw)); err == nil {
							allowed = append(allowed, pfx)
						}
					}
				}
			}
		}
	}
	// Build full ProtectedSet across all domains + self-management addresses.
	blockedCIDRs := a.selfManagementBlockedPrefixes()
	if a.db != nil {
		domIDs := []string{store.DefaultNetworkDomainID}
		if dbHasTable(a.db, &store.NetworkDomain{}) {
			var extraIDs []string
			_ = a.db.WithContext(c.Request.Context()).Model(&store.NetworkDomain{}).Pluck("id", &extraIDs).Error
			for _, id := range extraIDs {
				eff := store.EffectiveDomainID(id)
				found := false
				for _, seen := range domIDs {
					if seen == eff {
						found = true
						break
					}
				}
				if !found {
					domIDs = append(domIDs, eff)
				}
			}
		}
		for _, domID := range domIDs {
			guard, _, gErr := a.buildDomainProtectedSet(a.db.WithContext(c.Request.Context()), domID, "")
			if gErr == nil && guard != nil {
				for _, raw := range guard.ProtectedCIDRStrings() {
					if pfx, pErr := netip.ParsePrefix(strings.TrimSpace(raw)); pErr == nil {
						blockedCIDRs = append(blockedCIDRs, pfx)
					}
				}
			}
		}
	}
	if parsed, pErr := url.Parse(req.URL); pErr == nil && parsed.Hostname() != "" {
		host := strings.Trim(strings.TrimSpace(parsed.Hostname()), "[]")
		if addr, addrErr := netip.ParseAddr(host); addrErr == nil {
			addr = addr.Unmap()
			for _, pfx := range blockedCIDRs {
				if pfx.Contains(addr) {
					fail(c, http.StatusConflict, "PROTECTED_ADDRESS", "目标 URL 命中受保护地址集合，已拒绝克隆")
					return
				}
			}
		}
	}

	res, err := webclone.CloneURL(c.Request.Context(), webclone.CloneOptions{
		Name:                   req.Name,
		TargetURL:              req.URL,
		AllowedCIDRs:           allowed,
		BlockedCIDRs:           blockedCIDRs,
		AllowSameOriginScripts: req.AllowSameOriginScripts,
	})
	if err != nil {
		lowerErr := strings.ToLower(err.Error())
		if strings.Contains(lowerErr, "blocked") || strings.Contains(lowerErr, "protected") || strings.Contains(lowerErr, "loopback") || strings.Contains(lowerErr, "private") || strings.Contains(lowerErr, "metadata") || strings.Contains(lowerErr, "not allowed") {
			fail(c, http.StatusConflict, "PROTECTED_ADDRESS", "目标 URL 命中受保护地址或不在允许网段内: "+err.Error())
			return
		}
		fail(c, http.StatusBadRequest, "WEB_CLONE_FAILED", err.Error())
		return
	}
	model, deduped, err := a.persistWebBundleResult(c, res)
	if err != nil {
		fail(c, http.StatusInternalServerError, "WEB_BUNDLE_SAVE_FAILED", err.Error())
		return
	}
	setAuditChange(c, "web_bundle", model.ID, nil, gin.H{"sha256": model.SHA256, "name": model.Name, "source_url": model.SourceURL, "deduped": deduped})
	if deduped {
		ok(c, model)
		return
	}
	created(c, model)
}

func (a *API) selfManagementBlockedPrefixes() []netip.Prefix {
	var out []netip.Prefix
	seen := map[netip.Prefix]bool{}
	addHost := func(host string) {
		host = strings.Trim(strings.TrimSpace(host), "[]")
		if host == "" {
			return
		}
		addr, err := netip.ParseAddr(host)
		if err != nil || addr.IsUnspecified() {
			return
		}
		addr = addr.Unmap()
		bits := 128
		if addr.Is4() {
			bits = 32
		}
		pfx := netip.PrefixFrom(addr, bits)
		if !seen[pfx] {
			seen[pfx] = true
			out = append(out, pfx)
		}
	}
	for _, rawURL := range []string{a.cfg.PublicURL, a.cfg.AgentPublicURL} {
		if u, err := url.Parse(strings.TrimSpace(rawURL)); err == nil {
			addHost(u.Hostname())
		}
	}
	for _, listen := range []string{a.cfg.Addr, a.cfg.AgentAddr} {
		if host, _, err := net.SplitHostPort(strings.TrimSpace(listen)); err == nil {
			addHost(host)
		}
	}
	return out
}

func (a *API) importWebBundleArchive(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxWebBundleUploadBytes)
	var name string
	var reader io.Reader
	ct := strings.ToLower(c.GetHeader("Content-Type"))
	if strings.HasPrefix(ct, "multipart/form-data") {
		file, header, err := c.Request.FormFile("file")
		if err != nil {
			fail(c, http.StatusBadRequest, "FILE_REQUIRED", "请上传 .zip 或 .har 归档文件")
			return
		}
		defer file.Close()
		raw, err := io.ReadAll(io.LimitReader(file, maxWebBundleUploadBytes+1))
		if err != nil {
			fail(c, http.StatusBadRequest, "FILE_READ_FAILED", "读取上传文件失败")
			return
		}
		if len(raw) > maxWebBundleUploadBytes {
			fail(c, http.StatusRequestEntityTooLarge, "FILE_TOO_LARGE", "归档文件超过 32 MiB 上限")
			return
		}
		reader = bytes.NewReader(raw)
		name = strings.TrimSpace(c.PostForm("name"))
		if name == "" && header != nil {
			name = strings.TrimSuffix(filepath.Base(header.Filename), filepath.Ext(header.Filename))
		}
	} else if strings.Contains(ct, "application/json") {
		var body struct {
			Name    string          `json:"name"`
			Archive json.RawMessage `json:"archive"`
		}
		if err := c.ShouldBindJSON(&body); err != nil || len(body.Archive) == 0 {
			fail(c, http.StatusBadRequest, "INVALID_ARGUMENT", "请提供有效 HAR JSON 归档内容")
			return
		}
		name = body.Name
		reader = bytes.NewReader(body.Archive)
	} else {
		raw, err := io.ReadAll(io.LimitReader(c.Request.Body, maxWebBundleUploadBytes+1))
		if err != nil {
			fail(c, http.StatusBadRequest, "FILE_READ_FAILED", "读取归档请求体失败")
			return
		}
		if len(raw) > maxWebBundleUploadBytes {
			fail(c, http.StatusRequestEntityTooLarge, "FILE_TOO_LARGE", "归档文件超过 32 MiB 上限")
			return
		}
		reader = bytes.NewReader(raw)
		name = strings.TrimSpace(c.Query("name"))
	}
	if strings.TrimSpace(name) == "" {
		name = "imported-portal"
	}
	res, err := webclone.ImportArchive(c.Request.Context(), name, reader)
	if err != nil {
		fail(c, http.StatusBadRequest, "WEB_BUNDLE_IMPORT_FAILED", err.Error())
		return
	}
	model, deduped, err := a.persistWebBundleResult(c, res)
	if err != nil {
		fail(c, http.StatusInternalServerError, "WEB_BUNDLE_SAVE_FAILED", err.Error())
		return
	}
	setAuditChange(c, "web_bundle", model.ID, nil, gin.H{"sha256": model.SHA256, "name": model.Name, "deduped": deduped})
	if deduped {
		ok(c, model)
		return
	}
	created(c, model)
}

func (a *API) deleteWebBundle(c *gin.Context) {
	id := c.Param("id")
	db := a.db.WithContext(c.Request.Context())
	var item store.WebBundle
	if err := db.First(&item, "id = ?", id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			fail(c, http.StatusNotFound, "WEB_BUNDLE_NOT_FOUND", "Web 资产包不存在")
			return
		}
		fail(c, http.StatusInternalServerError, "WEB_BUNDLE_QUERY_FAILED", "查询 Web 资产包失败")
		return
	}
	if err := db.Unscoped().Delete(&item).Error; err != nil {
		fail(c, http.StatusInternalServerError, "WEB_BUNDLE_DELETE_FAILED", "删除 Web 资产包失败")
		return
	}
	var remaining int64
	if err := db.Model(&store.WebBundle{}).Where("sha256 = ?", item.SHA256).Count(&remaining).Error; err == nil && remaining == 0 {
		if p, pErr := a.webBundlePath(item.SHA256); pErr == nil {
			_ = os.Remove(p)
		}
	}
	setAuditChange(c, "web_bundle", item.ID, gin.H{"sha256": item.SHA256, "name": item.Name}, nil)
	okEmpty(c)
}

func normalizeWebBundleCaptureFields(raw json.RawMessage) ([]byte, error) {
	trimmed := bytes.TrimSpace(raw)
	validateSlice := func(items []string, label string) ([]string, error) {
		if len(items) > 32 {
			return nil, fmt.Errorf("%s 最多 32 项", label)
		}
		clean := make([]string, 0, len(items))
		seen := make(map[string]struct{}, len(items))
		for _, f := range items {
			f = strings.TrimSpace(f)
			if f == "" || utf8.RuneCountInString(f) > 64 {
				return nil, fmt.Errorf("%s 字段须为 1-64 个字符", label)
			}
			if _, dup := seen[f]; !dup {
				seen[f] = struct{}{}
				clean = append(clean, f)
			}
		}
		return clean, nil
	}
	if len(trimmed) > 0 && trimmed[0] == '[' {
		var list []string
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return nil, errors.New("capture_fields 数组格式无效")
		}
		clean, err := validateSlice(list, "capture_fields")
		if err != nil {
			return nil, err
		}
		return json.Marshal(clean)
	}
	if len(trimmed) > 0 && trimmed[0] == '{' {
		var prof webclone.FormCaptureProfile
		if err := json.Unmarshal(trimmed, &prof); err != nil {
			return nil, errors.New("capture_fields 对象格式无效")
		}
		if utf8.RuneCountInString(strings.TrimSpace(prof.ActionPath)) > 256 {
			return nil, errors.New("capture_fields.action_path 长度不能超过 256 个字符")
		}
		prof.ActionPath = strings.TrimSpace(prof.ActionPath)
		prof.Method = strings.ToUpper(strings.TrimSpace(prof.Method))
		if prof.Method != "" && prof.Method != http.MethodPost && prof.Method != http.MethodGet && prof.Method != http.MethodPut {
			return nil, errors.New("capture_fields.method 仅支持 GET、POST 或 PUT")
		}
		var err error
		if prof.UsernameFields, err = validateSlice(prof.UsernameFields, "username_fields"); err != nil {
			return nil, err
		}
		if prof.PasswordFields, err = validateSlice(prof.PasswordFields, "password_fields"); err != nil {
			return nil, err
		}
		if prof.TokenFields, err = validateSlice(prof.TokenFields, "token_fields"); err != nil {
			return nil, err
		}
		if prof.CaptureFields, err = validateSlice(prof.CaptureFields, "capture_fields"); err != nil {
			return nil, err
		}
		if prof.JSONLoginEndpoints, err = validateSlice(prof.JSONLoginEndpoints, "json_login_endpoints"); err != nil {
			return nil, err
		}
		if len(prof.CaptureFields) == 0 {
			union := append([]string{}, prof.UsernameFields...)
			union = append(union, prof.PasswordFields...)
			union = append(union, prof.TokenFields...)
			if prof.CaptureFields, err = validateSlice(union, "capture_fields"); err != nil {
				return nil, err
			}
		}
		return json.Marshal(prof)
	}
	return nil, errors.New("capture_fields 须为字符串数组或 FormCaptureProfile 对象")
}

func (a *API) updateWebBundle(c *gin.Context) {
	id := c.Param("id")
	db := a.db.WithContext(c.Request.Context())
	var item store.WebBundle
	if err := db.First(&item, "id = ?", id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			fail(c, http.StatusNotFound, "WEB_BUNDLE_NOT_FOUND", "Web 资产包不存在")
			return
		}
		fail(c, http.StatusInternalServerError, "WEB_BUNDLE_QUERY_FAILED", "查询 Web 资产包失败")
		return
	}
	var req struct {
		CaptureFields json.RawMessage `json:"capture_fields"`
		ErrorProfile  json.RawMessage `json:"error_profile"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "INVALID_ARGUMENT", "请求格式无效")
		return
	}
	updates := map[string]any{}
	if len(bytes.TrimSpace(req.CaptureFields)) > 0 && string(bytes.TrimSpace(req.CaptureFields)) != "null" {
		if len(req.CaptureFields) > 16<<10 || !json.Valid(req.CaptureFields) {
			fail(c, http.StatusBadRequest, "INVALID_ARGUMENT", "capture_fields 须为 16 KiB 以内的有效 JSON 数组或对象")
			return
		}
		encoded, err := normalizeWebBundleCaptureFields(req.CaptureFields)
		if err != nil {
			fail(c, http.StatusBadRequest, "INVALID_ARGUMENT", err.Error())
			return
		}
		updates["capture_fields"] = datatypes.JSON(encoded)
	}
	if len(req.ErrorProfile) > 0 {
		if len(req.ErrorProfile) > 8<<10 || !json.Valid(req.ErrorProfile) {
			fail(c, http.StatusBadRequest, "INVALID_ARGUMENT", "error_profile 须为 8 KiB 以内的有效 JSON 对象")
			return
		}
		var obj map[string]any
		if err := json.Unmarshal(req.ErrorProfile, &obj); err != nil || obj == nil {
			fail(c, http.StatusBadRequest, "INVALID_ARGUMENT", "error_profile 必须为 JSON 对象")
			return
		}
		updates["error_profile"] = datatypes.JSON(req.ErrorProfile)
	}
	if len(updates) == 0 {
		ok(c, item)
		return
	}
	updates["revision"] = item.Revision + 1
	updates["updated_at"] = time.Now().UTC()
	if err := db.Model(&store.WebBundle{}).Where("id = ?", item.ID).Updates(updates).Error; err != nil {
		fail(c, http.StatusInternalServerError, "WEB_BUNDLE_UPDATE_FAILED", "更新 Web 资产包失败")
		return
	}
	_ = db.First(&item, "id = ?", item.ID).Error
	setAuditChange(c, "web_bundle_update", item.ID, nil, updates)
	ok(c, item)
}

func isWebBundlePreviewPath(urlPath string) bool {
	return strings.HasPrefix(urlPath, "/api/v1/web-bundles/preview/")
}

func applyWebBundlePreviewHeaders(h http.Header) {
	h.Set("X-Frame-Options", "SAMEORIGIN")
	h.Set("Content-Security-Policy", webBundlePreviewCSP)
	h.Del("Access-Control-Allow-Origin")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "private, no-store")
	h.Set("X-Content-Type-Options", "nosniff")
}

func (a *API) signWebBundlePreviewTicket(bundleID, expStr string) string {
	var key []byte
	if a != nil && a.tokens != nil {
		key = a.tokens.secret
	}
	mac := hmac.New(sha256.New, key)
	_, _ = io.WriteString(mac, "web-bundle-preview-v1|")
	_, _ = io.WriteString(mac, bundleID)
	_, _ = io.WriteString(mac, "|")
	_, _ = io.WriteString(mac, expStr)
	sum := mac.Sum(nil)
	return hex.EncodeToString(sum[:16])
}

func (a *API) mintWebBundlePreviewTicket(bundleID string, now time.Time) (string, time.Time) {
	exp := now.UTC().Add(webBundlePreviewTTL).Truncate(time.Second)
	expStr := strconv.FormatInt(exp.Unix(), 10)
	sig := a.signWebBundlePreviewTicket(bundleID, expStr)
	return bundleID + "." + expStr + "." + sig, exp
}

func (a *API) verifyWebBundlePreviewTicket(ticket string, now time.Time) (string, bool) {
	if a == nil || a.tokens == nil || len(a.tokens.secret) == 0 {
		return "", false
	}
	parts := strings.Split(strings.TrimSpace(ticket), ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || len(parts[2]) != 32 {
		return "", false
	}
	bundleID, expStr, sigHex := parts[0], parts[1], parts[2]
	expUnix, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil || now.UTC().Unix() > expUnix {
		return "", false
	}
	wantHex := a.signWebBundlePreviewTicket(bundleID, expStr)
	gotBytes, err1 := hex.DecodeString(sigHex)
	wantBytes, err2 := hex.DecodeString(wantHex)
	if err1 != nil || err2 != nil || len(gotBytes) != len(wantBytes) {
		return "", false
	}
	if !hmac.Equal(gotBytes, wantBytes) {
		return "", false
	}
	return bundleID, true
}

func (a *API) createWebBundlePreviewTicket(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	db := a.db.WithContext(c.Request.Context())
	var item store.WebBundle
	if err := db.First(&item, "id = ?", c.Param("id")).Error; err != nil {
		fail(c, http.StatusNotFound, "WEB_BUNDLE_NOT_FOUND", "Web 资产包不存在")
		return
	}
	p, err := a.webBundlePath(item.SHA256)
	if err != nil {
		fail(c, http.StatusInternalServerError, "WEB_BUNDLE_PATH_INVALID", "Web 资产包路径无效")
		return
	}
	if _, statErr := os.Stat(p); statErr != nil {
		fail(c, http.StatusNotFound, "WEB_BUNDLE_BLOB_MISSING", "Web 资产包文件不存在")
		return
	}
	ticket, expiresAt := a.mintWebBundlePreviewTicket(item.ID, time.Now())
	ok(c, gin.H{
		"preview_url": fmt.Sprintf("/api/v1/web-bundles/preview/%s/", url.PathEscape(ticket)),
		"expires_at":  expiresAt,
	})
}

func (a *API) serveWebBundlePreviewPreflight(c *gin.Context) {
	applyWebBundlePreviewHeaders(c.Writer.Header())
	if _, valid := a.verifyWebBundlePreviewTicket(c.Param("ticket"), time.Now()); !valid {
		c.Status(http.StatusForbidden)
		return
	}
	allowOpaquePreviewOrigin(c)
	h := c.Writer.Header()
	h.Set("Access-Control-Allow-Methods", "GET, HEAD, POST")
	if requested := strings.TrimSpace(c.GetHeader("Access-Control-Request-Headers")); requested != "" && len(requested) <= 1024 {
		h.Set("Access-Control-Allow-Headers", requested)
	}
	h.Set("Access-Control-Max-Age", "600")
	c.Status(http.StatusNoContent)
}

func (a *API) serveWebBundlePreview(c *gin.Context) {
	applyWebBundlePreviewHeaders(c.Writer.Header())
	ticket := strings.TrimSpace(c.Param("ticket"))
	bundleID, valid := a.verifyWebBundlePreviewTicket(ticket, time.Now())
	if !valid {
		c.String(http.StatusForbidden, "preview ticket invalid or expired")
		return
	}
	allowOpaquePreviewOrigin(c)
	var item store.WebBundle
	if err := a.db.WithContext(c.Request.Context()).First(&item, "id = ?", bundleID).Error; err != nil {
		c.Status(http.StatusNotFound)
		return
	}
	bundlePath, err := a.webBundlePath(item.SHA256)
	if err != nil {
		c.Status(http.StatusNotFound)
		return
	}
	raw, err := os.ReadFile(bundlePath)
	if err != nil {
		c.Status(http.StatusNotFound)
		return
	}
	if c.Request.Method == http.MethodPost {
		var profile map[string]any
		if len(item.ErrorProfile) > 0 {
			_ = json.Unmarshal(item.ErrorProfile, &profile)
		}
		statusCode := http.StatusOK
		if sc, ok := profile["status_code"].(float64); ok && sc >= 200 && sc <= 599 {
			statusCode = int(sc)
		}
		if body, ok := profile["body"].(string); ok && strings.TrimSpace(body) != "" {
			ct, _ := profile["content_type"].(string)
			ct = strings.TrimSpace(ct)
			if ct == "" {
				ct = "text/plain; charset=utf-8"
			}
			c.Data(statusCode, ct, []byte(body))
			return
		}
		msg, _ := profile["message"].(string)
		if msg == "" {
			msg = "Invalid username or password"
		}
		c.JSON(statusCode, gin.H{"ok": false, "success": false, "message": msg})
		return
	}

	reqPath := c.Param("filepath")
	if unescaped, uErr := url.PathUnescape(reqPath); uErr == nil {
		reqPath = unescaped
	}
	reqPath = strings.ReplaceAll(reqPath, "\\", "/")
	if studioIsBlockedPath(reqPath) {
		c.Status(http.StatusNotFound)
		return
	}
	files, svcRoot, indexRel, err := readWebBundleEntries(raw)
	if err != nil {
		c.Status(http.StatusInternalServerError)
		return
	}
	rel := strings.TrimPrefix(path.Clean("/"+reqPath), "/")
	if rel == "" || rel == "." {
		rel = indexRel
	}
	if !studioSafeRelative(rel) {
		c.Status(http.StatusNotFound)
		return
	}
	content, found := files[svcRoot+"/"+rel]
	if !found {
		content, found = files[svcRoot+"/"+path.Join(rel, "index.html")]
		if found {
			rel = path.Join(rel, "index.html")
		}
	}
	if !found {
		c.Status(http.StatusNotFound)
		return
	}
	ct := mime.TypeByExtension(strings.ToLower(path.Ext(rel)))
	if ct == "" {
		ct = http.DetectContentType(content)
	}
	if strings.HasPrefix(strings.ToLower(ct), "text/html") {
		prefix := "/api/v1/web-bundles/preview/" + url.PathEscape(ticket)
		content = studioTransformPreviewHTML(content, prefix, "/")
		ct = "text/html; charset=utf-8"
	}
	c.Header("Content-Type", ct)
	c.Header("Content-Length", strconv.Itoa(len(content)))
	c.Writer.WriteHeader(http.StatusOK)
	if c.Request.Method != http.MethodHead {
		_, _ = c.Writer.Write(content)
	}
}

func readWebBundleEntries(tarZst []byte) (map[string][]byte, string, string, error) {
	dec, err := zstd.NewReader(bytes.NewReader(tarZst), zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(webclone.MaxBundleDecoderMemoryBytes))
	if err != nil {
		return nil, "", "", err
	}
	defer dec.Close()
	tr := tar.NewReader(io.LimitReader(dec, webclone.MaxValidatedBundleBytes+1))
	files := map[string][]byte{}
	var (
		total   int64
		entries int
	)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, "", "", err
		}
		entries++
		if entries > webclone.MaxArchiveEntries {
			return nil, "", "", errors.New("bundle exceeds max entry count")
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		clean := strings.TrimPrefix(path.Clean("/"+strings.ReplaceAll(hdr.Name, "\\", "/")), "/")
		if !studioSafeRelative(clean) {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(tr, webclone.MaxValidatedFileBytes+1))
		if err != nil || int64(len(data)) > webclone.MaxValidatedFileBytes {
			return nil, "", "", errors.New("bundle entry exceeds limit")
		}
		total += int64(len(data))
		if total > webclone.MaxValidatedBundleBytes {
			return nil, "", "", errors.New("bundle exceeds limit")
		}
		files[clean] = data
	}
	manifestRaw, ok := files["config.json"]
	if !ok {
		return nil, "", "", errors.New("bundle missing config.json")
	}
	manifest := map[string]struct {
		Root  string `json:"root"`
		Index string `json:"index"`
	}{}
	if err := json.Unmarshal(manifestRaw, &manifest); err != nil || len(manifest) == 0 {
		return nil, "", "", errors.New("invalid bundle config.json")
	}
	for svcName, entry := range manifest {
		return files, path.Join(svcName, entry.Root), entry.Index, nil
	}
	return nil, "", "", errors.New("empty bundle manifest")
}

// getAgentWebBundle serves GET /agent/v1/web-bundles/:sha256 (mTLS authed).
func (a *API) getAgentWebBundle(c *gin.Context) {
	if nodeVal, ok := c.Get("agent.node"); ok {
		if node, isNode := nodeVal.(store.Node); isNode && a.isNodeQuarantined(node) {
			fail(c, http.StatusForbidden, "NODE_QUARANTINED", "节点处于安全隔离状态")
			return
		}
	}
	sha, err := vault.ValidateSHA256(c.Param("sha256"))
	if err != nil {
		fail(c, http.StatusBadRequest, "INVALID_SHA256", "bundle sha256 必须为 64 位十六进制摘要")
		return
	}
	if a.db != nil && dbHasTable(a.db, &store.WebBundle{}) {
		var row store.WebBundle
		if err := a.db.WithContext(c.Request.Context()).Select("id", "sha256").First(&row, "sha256 = ?", sha).Error; err != nil {
			fail(c, http.StatusNotFound, "WEB_BUNDLE_NOT_FOUND", "Web 资产包不存在")
			return
		}
	}
	p, err := a.webBundlePath(sha)
	if err != nil {
		fail(c, http.StatusBadRequest, "INVALID_SHA256", "bundle sha256 摘要无效")
		return
	}
	f, err := os.Open(p)
	if err != nil {
		fail(c, http.StatusNotFound, "WEB_BUNDLE_NOT_FOUND", "Web 资产包文件不存在")
		return
	}
	defer f.Close()
	c.Header("Content-Type", "application/zstd")
	c.Header("X-Bundle-SHA256", sha)
	c.Header("X-Content-Type-Options", "nosniff")
	c.Header("Cache-Control", "private, max-age=3600")
	c.Status(http.StatusOK)
	_, _ = io.Copy(c.Writer, f)
}
