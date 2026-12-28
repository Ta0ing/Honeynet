package httpapi

import (
	"bytes"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/go-sql-driver/mysql"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/steering"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/datatypes"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

var (
	domainSlugPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	domainKinds       = []string{"flat", "vlan", "vrf", "vpc", "dmz", "ot"}

	errDomainConflict = errors.New("network domain revision conflict")
	errDomainInUse    = errors.New("network domain is still referenced")
)

const (
	maxDomainCIDRs          = 64
	maxDomainProtectedAddrs = 512
	maxDomainKnownActive    = 4096
)

func isMissingTableError(err error) bool {
	if err == nil {
		return false
	}
	var my *mysql.MySQLError
	if errors.As(err, &my) && my.Number == 1146 {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "no such table") || strings.Contains(msg, "doesn't exist")
}

func (a *API) networkDomainRoutes(authed *gin.RouterGroup) {
	domains := authed.Group("/network-domains")
	domains.GET("", a.listNetworkDomains)
	domains.GET("/:id", a.getNetworkDomain)

	admin := domains.Group("", requireRoles("admin"), limitRequestBody(64<<10))
	admin.POST("", a.createNetworkDomain)
	admin.PUT("/:id", a.updateNetworkDomain)
	admin.DELETE("/:id", a.deleteNetworkDomain)

	staff := domains.Group("", requireRoles("admin", "operator"), limitRequestBody(128<<10))
	staff.POST("/:id/known-assets:import", a.importDomainKnownAssets)

	authed.PUT("/nodes/:id/domains", requireRoles("admin", "operator"), limitRequestBody(32<<10), a.updateNodeDomains)
}

type networkDomainView struct {
	ID               string                `json:"id"`
	Slug             string                `json:"slug"`
	Name             string                `json:"name"`
	Kind             string                `json:"kind"`
	VLAN             *int                  `json:"vlan,omitempty"`
	VRF              string                `json:"vrf,omitempty"`
	CIDRs            []string              `json:"cidrs"`
	ProtectedAddrs   []string              `json:"protected_addrs,omitempty"`
	KnownActiveAddrs []string              `json:"known_active_addrs,omitempty"`
	ProtectedCount   int                   `json:"protected_count"`
	KnownActiveCount int                   `json:"known_active_count"`
	RelayMeta        store.DomainRelayMeta `json:"relay_meta"`
	NodeCount        int64                 `json:"node_count"`
	Revision         int64                 `json:"revision"`
	CreatedAt        time.Time             `json:"created_at"`
	UpdatedAt        time.Time             `json:"updated_at"`
}

func decodeStringArray(raw datatypes.JSON) []string {
	var out []string
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	if out == nil {
		out = []string{}
	}
	return out
}

func decodeRelayMeta(raw datatypes.JSON) store.DomainRelayMeta {
	var out store.DomainRelayMeta
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}

func presentNetworkDomain(item store.NetworkDomain, nodeCount int64, includeProtected bool) networkDomainView {
	protected := decodeStringArray(item.ProtectedAddrs)
	known := decodeStringArray(item.KnownActiveAddrs)
	v := networkDomainView{
		ID:               item.ID,
		Slug:             item.Slug,
		Name:             item.Name,
		Kind:             item.Kind,
		VLAN:             item.VLAN,
		VRF:              item.VRF,
		CIDRs:            decodeStringArray(item.CIDRs),
		ProtectedCount:   len(protected),
		KnownActiveCount: len(known),
		RelayMeta:        decodeRelayMeta(item.RelayMeta),
		NodeCount:        nodeCount,
		Revision:         item.Revision,
		CreatedAt:        item.CreatedAt,
		UpdatedAt:        item.UpdatedAt,
	}
	if includeProtected {
		v.ProtectedAddrs = protected
		v.KnownActiveAddrs = known
	}
	return v
}

type networkDomainInput struct {
	Slug             string                 `json:"slug"`
	Name             string                 `json:"name"`
	Kind             string                 `json:"kind"`
	VLAN             *int                   `json:"vlan"`
	VRF              string                 `json:"vrf"`
	CIDRs            []string               `json:"cidrs"`
	ProtectedAddrs   []string               `json:"protected_addrs"`
	KnownActiveAddrs []string               `json:"known_active_addrs"`
	RelayMeta        *store.DomainRelayMeta `json:"relay_meta"`
	Revision         int64                  `json:"revision"`
}

func validateRelayMeta(meta *store.DomainRelayMeta) (datatypes.JSON, error) {
	if meta == nil {
		return datatypes.JSON("{}"), nil
	}
	clean := store.DomainRelayMeta{
		AgentPublicURL: strings.TrimRight(strings.TrimSpace(meta.AgentPublicURL), "/"),
		ProxyURL:       strings.TrimSpace(meta.ProxyURL),
		Notes:          strings.TrimSpace(meta.Notes),
	}
	if len([]rune(clean.Notes)) > 256 || strings.IndexFunc(clean.Notes, unicode.IsControl) >= 0 {
		return nil, errors.New("中继备注不能超过 256 个字符或包含控制字符")
	}
	if clean.AgentPublicURL != "" {
		u, err := url.Parse(clean.AgentPublicURL)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return nil, errors.New("relay_meta.agent_public_url 必须为不带凭据和查询参数的 HTTPS 地址")
		}
	}
	if clean.ProxyURL != "" {
		u, err := url.Parse(clean.ProxyURL)
		if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "socks5") || u.RawQuery != "" || u.Fragment != "" {
			return nil, errors.New("relay_meta.proxy_url 仅支持 http://、https:// 或 socks5:// 代理地址")
		}
	}
	if len(meta.NATEgressIPs) > 32 {
		return nil, errors.New("relay_meta.nat_egress_ips 最多支持 32 个地址")
	}
	egress := make([]string, 0, len(meta.NATEgressIPs))
	for _, raw := range meta.NATEgressIPs {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		addr, err := steering.ParseCanonicalHostIP(raw)
		if err != nil {
			return nil, errors.New("relay_meta.nat_egress_ips 包含无效主机 IP")
		}
		if !slices.Contains(egress, addr.String()) {
			egress = append(egress, addr.String())
		}
	}
	clean.NATEgressIPs = egress
	raw, err := json.Marshal(clean)
	return datatypes.JSON(raw), err
}

func (in networkDomainInput) normalize(isDefault bool) (store.NetworkDomain, error) {
	var out store.NetworkDomain
	slug := strings.ToLower(strings.TrimSpace(in.Slug))
	if isDefault && slug == "" {
		slug = store.DefaultNetworkDomainSlug
	}
	if isDefault && slug != store.DefaultNetworkDomainSlug {
		return out, errors.New("默认网络域标识固定为 default，不可更改")
	}
	if !domainSlugPattern.MatchString(slug) {
		return out, errors.New("网络域标识 (slug) 须为 1-63 位小写字母、数字、下划线或短横线")
	}
	name := strings.TrimSpace(in.Name)
	if name == "" || utf8.RuneCountInString(name) > 128 || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return out, errors.New("请输入 1 至 128 个字符的网络域名称")
	}
	kind := strings.ToLower(strings.TrimSpace(in.Kind))
	if kind == "" {
		if isDefault {
			kind = "flat"
		} else {
			kind = "vlan"
		}
	}
	if !slices.Contains(domainKinds, kind) {
		return out, errors.New("网络域类型须为 flat、vlan、vrf、vpc、dmz 或 ot")
	}
	if in.VLAN != nil && (*in.VLAN < 1 || *in.VLAN > 4094) {
		return out, errors.New("VLAN 须在 1 至 4094 之间，或留空")
	}
	vrf := strings.TrimSpace(in.VRF)
	if len(vrf) > 64 || strings.IndexFunc(vrf, unicode.IsControl) >= 0 {
		return out, errors.New("VRF/VPC 标识不能超过 64 个字符")
	}
	if len(in.CIDRs) > maxDomainCIDRs {
		return out, errors.New("每个网络域最多配置 64 个 CIDR 网段")
	}
	cidrPrefixes := make([]netip.Prefix, 0, len(in.CIDRs))
	for _, raw := range in.CIDRs {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		pfx, err := steering.ParseCanonicalPrefix(raw)
		if err != nil {
			return out, err
		}
		cidrPrefixes = append(cidrPrefixes, pfx)
	}
	slices.SortFunc(cidrPrefixes, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	cidrPrefixes = slices.Compact(cidrPrefixes)
	cidrStrings := make([]string, len(cidrPrefixes))
	for i, pfx := range cidrPrefixes {
		cidrStrings[i] = pfx.String()
	}

	_, protectedFormatted, err := steering.ParseAddrOrPrefixList(in.ProtectedAddrs, maxDomainProtectedAddrs)
	if err != nil {
		return out, err
	}
	_, knownStrings, err := steering.ParseUnicastAddrOrPrefixList(in.KnownActiveAddrs, maxDomainKnownActive)
	if err != nil {
		return out, err
	}

	relayRaw, err := validateRelayMeta(in.RelayMeta)
	if err != nil {
		return out, err
	}
	cidrsRaw, _ := json.Marshal(cidrStrings)
	protectedRaw, _ := json.Marshal(protectedFormatted)
	knownRaw, _ := json.Marshal(knownStrings)
	slugKey := slug
	return store.NetworkDomain{
		Slug:             slug,
		SlugKey:          &slugKey,
		Name:             name,
		Kind:             kind,
		VLAN:             in.VLAN,
		VRF:              vrf,
		CIDRs:            datatypes.JSON(cidrsRaw),
		ProtectedAddrs:   datatypes.JSON(protectedRaw),
		KnownActiveAddrs: datatypes.JSON(knownRaw),
		RelayMeta:        relayRaw,
	}, nil
}

func decodeStrictJSON(r io.Reader, dst any) bool {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	return dec.Decode(dst) == nil && dec.Decode(new(any)) == io.EOF
}

func domainFailure(c *gin.Context, err error) {
	switch {
	case errors.Is(err, gorm.ErrRecordNotFound):
		fail(c, http.StatusNotFound, "DOMAIN_NOT_FOUND", "网络域不存在或已移除")
	case errors.Is(err, errDomainInUse):
		fail(c, http.StatusConflict, "DOMAIN_IN_USE", "默认网络域或仍有关联节点、清单、设备、租约的网络域不可删除")
	case errors.Is(err, errDomainConflict):
		fail(c, http.StatusConflict, "DOMAIN_CONFLICT", "网络域配置已变更，请刷新后重试")
	case errors.Is(err, gorm.ErrDuplicatedKey), strings.Contains(err.Error(), "Duplicate entry"), strings.Contains(err.Error(), "UNIQUE constraint"):
		fail(c, http.StatusConflict, "DOMAIN_SLUG_CONFLICT", "网络域标识 (slug) 已被使用")
	default:
		fail(c, http.StatusServiceUnavailable, "DOMAIN_UNAVAILABLE", "网络域服务暂不可用")
	}
}

func auditNetworkDomain(d store.NetworkDomain) any {
	if d.ID == "" {
		return nil
	}
	return gin.H{
		"slug":               d.Slug,
		"kind":               d.Kind,
		"vlan":               d.VLAN,
		"vrf":                d.VRF,
		"cidr_count":         len(decodeStringArray(d.CIDRs)),
		"protected_count":    len(decodeStringArray(d.ProtectedAddrs)),
		"known_active_count": len(decodeStringArray(d.KnownActiveAddrs)),
		"revision":           d.Revision,
	}
}

func (a *API) countDomainNodes(db *gorm.DB) map[string]int64 {
	counts := map[string]int64{}
	type row struct {
		DomainID string
		Total    int64
	}
	var primaryRows []row
	if err := db.Model(&store.Node{}).
		Select("primary_domain_id AS domain_id, COUNT(*) AS total").
		Where("status <> ?", "revoked").
		Group("primary_domain_id").
		Scan(&primaryRows).Error; err != nil {
		log.Printf("countDomainNodes primary query failed: %v", err)
	} else {
		for _, r := range primaryRows {
			counts[store.EffectiveDomainID(r.DomainID)] += r.Total
		}
	}
	if dbHasTable(db, &store.NodeDomainBinding{}) {
		var extraRows []row
		if err := db.Table("node_domain_bindings b").
			Select("b.domain_id AS domain_id, COUNT(DISTINCT b.node_id) AS total").
			Joins("JOIN nodes n ON n.id = b.node_id AND n.deleted_at IS NULL AND n.status <> 'revoked'").
			Where("b.deleted_at IS NULL AND (CASE WHEN n.primary_domain_id = '' THEN ? ELSE n.primary_domain_id END) <> b.domain_id", store.DefaultNetworkDomainID).
			Group("b.domain_id").Scan(&extraRows).Error; err != nil {
			log.Printf("countDomainNodes bindings query failed: %v", err)
		} else {
			for _, r := range extraRows {
				counts[store.EffectiveDomainID(r.DomainID)] += r.Total
			}
		}
	}
	return counts
}

func (a *API) listNetworkDomains(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	db := a.db.WithContext(c.Request.Context())
	_ = store.EnsureDefaultNetworkDomain(db)

	p, s := page(c)
	q := db.Model(&store.NetworkDomain{})
	if keyword := strings.TrimSpace(c.Query("q")); keyword != "" {
		like := store.LikePattern(keyword)
		q = q.Where("name LIKE ? OR slug LIKE ? OR vrf LIKE ?", like, like, like)
	}
	if kind := strings.TrimSpace(c.Query("kind")); kind != "" {
		q = q.Where("kind = ?", kind)
	}
	var total int64
	if err := q.Count(&total).Error; err != nil {
		domainFailure(c, err)
		return
	}
	var items []store.NetworkDomain
	if int64(p-1) <= total/int64(s) {
		if err := q.Order("CASE WHEN id = '" + store.DefaultNetworkDomainID + "' THEN 0 ELSE 1 END ASC, created_at ASC, id ASC").
			Offset((p - 1) * s).Limit(s).Find(&items).Error; err != nil {
			domainFailure(c, err)
			return
		}
	}
	nodeCounts := a.countDomainNodes(db)
	isAdmin := currentUser(c).Role == "admin"
	views := make([]networkDomainView, len(items))
	for i, item := range items {
		views[i] = presentNetworkDomain(item, nodeCounts[item.ID], isAdmin)
	}
	ok(c, pageResult(views, total, p, s))
}

func (a *API) getNetworkDomain(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	db := a.db.WithContext(c.Request.Context())
	_ = store.EnsureDefaultNetworkDomain(db)
	id := store.EffectiveDomainID(c.Param("id"))
	var item store.NetworkDomain
	if err := db.First(&item, "id = ?", id).Error; err != nil {
		domainFailure(c, err)
		return
	}
	counts := a.countDomainNodes(db)
	ok(c, presentNetworkDomain(item, counts[item.ID], currentUser(c).Role == "admin"))
}

func (a *API) createNetworkDomain(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	var in networkDomainInput
	if !decodeStrictJSON(c.Request.Body, &in) {
		fail(c, http.StatusBadRequest, "INVALID_DOMAIN", "网络域请求格式有误或包含未知字段")
		return
	}
	if in.Revision != 0 {
		fail(c, http.StatusBadRequest, "INVALID_REVISION", "新建网络域时请勿传入 revision")
		return
	}
	item, err := in.normalize(false)
	if err != nil {
		fail(c, http.StatusBadRequest, "INVALID_DOMAIN", err.Error())
		return
	}
	item.Base, item.Revision = store.NewBase(), 1
	db := a.db.WithContext(c.Request.Context()).Session(&gorm.Session{Logger: logger.Discard})
	_ = store.EnsureDefaultNetworkDomain(db)
	if err := db.Create(&item).Error; err != nil {
		domainFailure(c, err)
		return
	}
	invalidateDomainProtectedSetCache(db, item.ID)
	setAuditChange(c, "network_domain", item.ID, nil, auditNetworkDomain(item))
	if a.hub != nil {
		a.hub.Broadcast("domain.updated", gin.H{"id": item.ID, "revision": item.Revision})
	}
	created(c, presentNetworkDomain(item, 0, true))
}

func (a *API) updateNetworkDomain(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	id := c.Param("id")
	var in networkDomainInput
	if !decodeStrictJSON(c.Request.Body, &in) {
		fail(c, http.StatusBadRequest, "INVALID_DOMAIN", "网络域请求格式有误或包含未知字段")
		return
	}
	if in.Revision < 1 {
		fail(c, http.StatusBadRequest, "INVALID_REVISION", "请提供当前网络域版本号 (revision)")
		return
	}
	db := a.db.WithContext(c.Request.Context()).Session(&gorm.Session{Logger: logger.Discard})
	_ = store.EnsureDefaultNetworkDomain(db)
	var before store.NetworkDomain
	if err := db.First(&before, "id = ?", id).Error; err != nil {
		domainFailure(c, err)
		return
	}
	if before.Revision != in.Revision {
		domainFailure(c, errDomainConflict)
		return
	}
	if in.KnownActiveAddrs == nil {
		in.KnownActiveAddrs = decodeStringArray(before.KnownActiveAddrs)
	}
	if in.ProtectedAddrs == nil {
		in.ProtectedAddrs = decodeStringArray(before.ProtectedAddrs)
	}
	if in.CIDRs == nil {
		in.CIDRs = decodeStringArray(before.CIDRs)
	}
	if in.RelayMeta == nil {
		existingRelay := decodeRelayMeta(before.RelayMeta)
		in.RelayMeta = &existingRelay
	}
	after, err := in.normalize(id == store.DefaultNetworkDomainID)
	if err != nil {
		fail(c, http.StatusBadRequest, "INVALID_DOMAIN", err.Error())
		return
	}
	after.ID, after.Revision = id, in.Revision+1
	updates := map[string]any{
		"slug":               after.Slug,
		"slug_key":           after.SlugKey,
		"name":               after.Name,
		"kind":               after.Kind,
		"vlan":               after.VLAN,
		"vrf":                after.VRF,
		"cidrs":              after.CIDRs,
		"protected_addrs":    after.ProtectedAddrs,
		"known_active_addrs": after.KnownActiveAddrs,
		"relay_meta":         after.RelayMeta,
		"revision":           after.Revision,
	}
	res := db.Model(&store.NetworkDomain{}).Where("id = ? AND revision = ?", id, in.Revision).Updates(updates)
	if res.Error != nil {
		domainFailure(c, res.Error)
		return
	}
	if res.RowsAffected != 1 {
		domainFailure(c, errDomainConflict)
		return
	}
	var saved store.NetworkDomain
	_ = db.First(&saved, "id = ?", id).Error
	invalidateDomainProtectedSetCache(db, id)
	setAuditChange(c, "network_domain", id, auditNetworkDomain(before), auditNetworkDomain(saved))
	a.refreshDomainDarkIPNodes(id)
	if a.hub != nil {
		a.hub.Broadcast("domain.updated", gin.H{"id": id, "revision": saved.Revision})
	}
	counts := a.countDomainNodes(db)
	ok(c, presentNetworkDomain(saved, counts[id], true))
}

func (a *API) deleteNetworkDomain(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	id := c.Param("id")
	if id == store.DefaultNetworkDomainID {
		domainFailure(c, errDomainInUse)
		return
	}
	rev, err := strconv.ParseInt(c.Query("revision"), 10, 64)
	if err != nil || rev < 1 {
		fail(c, http.StatusBadRequest, "INVALID_REVISION", "删除网络域须传入有效的 ?revision=N")
		return
	}
	db := a.db.WithContext(c.Request.Context()).Session(&gorm.Session{Logger: logger.Discard})
	var before store.NetworkDomain
	err = db.Transaction(func(tx *gorm.DB) error {
		if err := tx.First(&before, "id = ?", id).Error; err != nil {
			return err
		}
		if before.Revision != rev {
			return errDomainConflict
		}
		inUseChecks := []struct {
			model any
			query string
		}{
			{&store.Node{}, "primary_domain_id = ?"},
			{&store.NodeDomainBinding{}, "domain_id = ?"},
			{&store.CoverageScope{}, "domain_id = ?"},
			{&store.TractionConnector{}, "domain_id = ?"},
			{&store.TractionPolicy{}, "domain_id = ?"},
			{&store.TractionLease{}, "domain_id = ? AND active_slot IS NOT NULL"},
			{&store.NetworkDevice{}, "domain_id = ?"},
			{&store.DarkIPLease{}, "domain_id = ? AND active_slot IS NOT NULL"},
		}
		for _, chk := range inUseChecks {
			var n int64
			if err := tx.Model(chk.model).Where(chk.query, id).Count(&n).Error; err != nil && !isMissingTableError(err) {
				return err
			}
			if n > 0 {
				return errDomainInUse
			}
		}
		res := tx.Model(&store.NetworkDomain{}).Where("id = ? AND revision = ?", id, rev).
			Updates(map[string]any{"deleted_at": time.Now().UTC(), "slug_key": nil})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected != 1 {
			return errDomainConflict
		}
		return nil
	})
	if err != nil {
		domainFailure(c, err)
		return
	}
	invalidateDomainProtectedSetCache(db, id)
	setAuditChange(c, "network_domain", id, auditNetworkDomain(before), nil)
	if a.hub != nil {
		a.hub.Broadcast("domain.updated", gin.H{"id": id, "deleted": true})
	}
	okEmpty(c)
}

func (a *API) importDomainKnownAssets(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	id := store.EffectiveDomainID(c.Param("id"))
	var in struct {
		Addresses []string `json:"addresses"`
		CSV       string   `json:"csv"`
		Text      string   `json:"text"`
		Mode      string   `json:"mode"`
		Revision  int64    `json:"revision"`
	}
	contentType := strings.ToLower(strings.TrimSpace(c.GetHeader("Content-Type")))
	if strings.HasPrefix(contentType, "text/csv") || strings.HasPrefix(contentType, "text/plain") {
		rawBytes, readErr := io.ReadAll(c.Request.Body)
		if readErr != nil {
			fail(c, http.StatusBadRequest, "INVALID_IMPORT", "读取导入文本失败")
			return
		}
		rev, _ := strconv.ParseInt(c.Query("revision"), 10, 64)
		in.CSV = string(rawBytes)
		in.Mode = c.Query("mode")
		in.Revision = rev
		if in.Revision < 1 {
			fail(c, http.StatusBadRequest, "INVALID_IMPORT", "文本导入须传入 ?revision=N")
			return
		}
	} else if !decodeStrictJSON(c.Request.Body, &in) || in.Revision < 1 {
		fail(c, http.StatusBadRequest, "INVALID_IMPORT", "请提供有效的主机地址列表、导入模式 (merge|replace) 及网络域版本")
		return
	}
	if strings.TrimSpace(in.CSV) == "" && strings.TrimSpace(in.Text) != "" {
		in.CSV = in.Text
	}
	mode := strings.ToLower(strings.TrimSpace(in.Mode))
	if mode == "" {
		mode = "merge"
	}
	if mode != "merge" && mode != "replace" {
		fail(c, http.StatusBadRequest, "INVALID_IMPORT", "导入模式仅支持 merge 或 replace")
		return
	}
	rawEntries := append([]string(nil), in.Addresses...)
	if strings.TrimSpace(in.CSV) != "" {
		reader := csv.NewReader(strings.NewReader(in.CSV))
		reader.FieldsPerRecord = -1
		records, err := reader.ReadAll()
		if err != nil {
			fail(c, http.StatusBadRequest, "INVALID_IMPORT", "CSV/文本地址解析失败")
			return
		}
		for rowIdx, rec := range records {
			if len(rec) == 0 {
				continue
			}
			cell := strings.TrimSpace(rec[0])
			if cell == "" || strings.HasPrefix(cell, "#") {
				continue
			}
			if rowIdx == 0 && strings.EqualFold(cell, "ip") {
				continue
			}
			rawEntries = append(rawEntries, cell)
		}
	}
	_, parsedFormatted, parseErr := steering.ParseUnicastAddrOrPrefixList(rawEntries, maxDomainKnownActive)
	if parseErr != nil {
		fail(c, http.StatusBadRequest, "INVALID_IMPORT", parseErr.Error())
		return
	}

	db := a.db.WithContext(c.Request.Context()).Session(&gorm.Session{Logger: logger.Discard})
	_ = store.EnsureDefaultNetworkDomain(db)
	var before store.NetworkDomain
	if err := db.First(&before, "id = ?", id).Error; err != nil {
		domainFailure(c, err)
		return
	}
	if before.Revision != in.Revision {
		domainFailure(c, errDomainConflict)
		return
	}

	existingSet := map[string]bool{}
	combinedRaw := make([]string, 0, len(parsedFormatted))
	if mode == "merge" {
		_, existingCanonical, _ := steering.ParseUnicastAddrOrPrefixList(decodeStringArray(before.KnownActiveAddrs), 0)
		for _, item := range existingCanonical {
			existingSet[item] = true
			combinedRaw = append(combinedRaw, item)
		}
	}
	added := 0
	for _, item := range parsedFormatted {
		if !existingSet[item] {
			existingSet[item] = true
			combinedRaw = append(combinedRaw, item)
			added++
		}
	}
	_, formatted, normErr := steering.ParseUnicastAddrOrPrefixList(combinedRaw, maxDomainKnownActive)
	if normErr != nil {
		fail(c, http.StatusBadRequest, "INVALID_IMPORT", "导入后活跃资产总数超过 4096 项上限")
		return
	}
	encoded, _ := json.Marshal(formatted)
	nextRev := in.Revision + 1
	res := db.Model(&store.NetworkDomain{}).Where("id = ? AND revision = ?", id, in.Revision).
		Updates(map[string]any{"known_active_addrs": datatypes.JSON(encoded), "revision": nextRev})
	if res.Error != nil {
		domainFailure(c, res.Error)
		return
	}
	if res.RowsAffected != 1 {
		domainFailure(c, errDomainConflict)
		return
	}
	invalidateDomainProtectedSetCache(db, id)
	setAuditChange(c, "network_domain_known_assets", id, gin.H{"revision": before.Revision}, gin.H{"revision": nextRev, "mode": mode, "added": added, "total": len(formatted)})
	if a.hub != nil {
		a.hub.Broadcast("domain.updated", gin.H{"id": id, "revision": nextRev})
	}
	ok(c, gin.H{"id": id, "revision": nextRev, "added": added, "total": len(formatted)})
}

type nodeDomainBindingView struct {
	ID            string   `json:"id"`
	DomainID      string   `json:"domain_id"`
	DomainName    string   `json:"domain_name"`
	InterfaceName string   `json:"interface_name"`
	BindIPs       []string `json:"bind_ips"`
}

func (a *API) updateNodeDomains(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	nodeID := c.Param("id")
	var in struct {
		PrimaryDomainID string `json:"primary_domain_id"`
		Bindings        []struct {
			DomainID      string   `json:"domain_id"`
			InterfaceName string   `json:"interface_name"`
			BindIPs       []string `json:"bind_ips"`
		} `json:"bindings"`
	}
	if !decodeStrictJSON(c.Request.Body, &in) {
		fail(c, http.StatusBadRequest, "INVALID_ARGUMENT", "节点网络域绑定格式错误")
		return
	}
	if len(in.Bindings) > 32 {
		fail(c, http.StatusBadRequest, "INVALID_ARGUMENT", "单节点最多配置 32 条网卡网络域绑定")
		return
	}
	db := a.db.WithContext(c.Request.Context())
	_ = store.EnsureDefaultNetworkDomain(db)

	var node store.Node
	if err := db.First(&node, "id = ?", nodeID).Error; err != nil {
		fail(c, http.StatusNotFound, "NODE_NOT_FOUND", "节点不存在")
		return
	}
	primaryID := store.EffectiveDomainID(in.PrimaryDomainID)
	if !domainExists(db, primaryID) {
		fail(c, http.StatusNotFound, "DOMAIN_NOT_FOUND", "主网络域不存在")
		return
	}

	seenKey := map[string]bool{}
	rows := make([]store.NodeDomainBinding, 0, len(in.Bindings))
	for _, b := range in.Bindings {
		dID := store.EffectiveDomainID(b.DomainID)
		if !domainExists(db, dID) {
			fail(c, http.StatusNotFound, "DOMAIN_NOT_FOUND", "绑定中包含不存在的网络域")
			return
		}
		iface := strings.TrimSpace(b.InterfaceName)
		if len(iface) > 64 || strings.IndexFunc(iface, unicode.IsControl) >= 0 {
			fail(c, http.StatusBadRequest, "INVALID_ARGUMENT", "网卡名称格式无效")
			return
		}
		key := dID + "|" + iface
		if seenKey[key] {
			fail(c, http.StatusBadRequest, "INVALID_ARGUMENT", "存在重复的 (domain_id, interface_name) 绑定")
			return
		}
		seenKey[key] = true
		ips := make([]string, 0, len(b.BindIPs))
		for _, rawIP := range b.BindIPs {
			addr, err := steering.ParseCanonicalHostIP(rawIP)
			if err != nil {
				fail(c, http.StatusBadRequest, "INVALID_ARGUMENT", "绑定 IP 无效："+err.Error())
				return
			}
			if !slices.Contains(ips, addr.String()) {
				ips = append(ips, addr.String())
			}
		}
		ipsJSON, _ := json.Marshal(ips)
		rows = append(rows, store.NodeDomainBinding{
			Base:          store.NewBase(),
			NodeID:        nodeID,
			DomainID:      dID,
			InterfaceName: iface,
			BindIPs:       datatypes.JSON(ipsJSON),
		})
	}

	storedPrimary := primaryID
	if storedPrimary == store.DefaultNetworkDomainID {
		storedPrimary = ""
	}
	err := db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&store.Node{}).Where("id = ?", nodeID).Update("primary_domain_id", storedPrimary).Error; err != nil {
			return err
		}
		if err := tx.Unscoped().Where("node_id = ?", nodeID).Delete(&store.NodeDomainBinding{}).Error; err != nil {
			return err
		}
		for i := range rows {
			if err := tx.Create(&rows[i]).Error; err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		fail(c, http.StatusInternalServerError, "UPDATE_FAILED", "保存节点网络域绑定失败")
		return
	}
	invalidateAllDomainProtectedSetCaches(db)
	setAuditChange(c, "node_domains", nodeID, gin.H{"primary_domain_id": store.EffectiveDomainID(node.PrimaryDomainID)}, gin.H{"primary_domain_id": primaryID, "binding_count": len(rows)})
	_ = db.Preload("Sense").First(&node, "id = ?", nodeID).Error
	views := a.enrichNodeViews(db, []nodeView{a.agents.nodeView(node, time.Now())})
	ok(c, views[0])
}

func domainExists(db *gorm.DB, domainID string) bool {
	if domainID == store.DefaultNetworkDomainID {
		_ = store.EnsureDefaultNetworkDomain(db)
		return true
	}
	var count int64
	if err := db.Model(&store.NetworkDomain{}).Where("id = ?", domainID).Count(&count).Error; err != nil {
		return false
	}
	return count > 0
}

// resolveNetworkDomainHint resolves a domain UUID or slug supplied by an Agent's
// --domain / network_domain_hint flag into a non-default NetworkDomain ID.
func resolveNetworkDomainHint(db *gorm.DB, rawHint string) string {
	hint := strings.TrimSpace(rawHint)
	if db == nil || hint == "" {
		return ""
	}
	var dom store.NetworkDomain
	if err := db.Where("id = ? OR slug = ?", hint, strings.ToLower(hint)).First(&dom).Error; err != nil {
		return ""
	}
	if dom.ID == "" || dom.ID == store.DefaultNetworkDomainID {
		return ""
	}
	return dom.ID
}

func loadDomainNames(db *gorm.DB) map[string]string {
	names := map[string]string{store.DefaultNetworkDomainID: store.DefaultNetworkDomainName}
	if db == nil {
		return names
	}
	var rows []struct {
		ID   string
		Name string
	}
	if err := db.Model(&store.NetworkDomain{}).Select("id", "name").Scan(&rows).Error; err == nil {
		for _, r := range rows {
			if strings.TrimSpace(r.Name) != "" {
				names[r.ID] = r.Name
			}
		}
	}
	return names
}

func (a *API) enrichNodeViews(db *gorm.DB, views []nodeView) []nodeView {
	if len(views) == 0 {
		return views
	}
	domainNames := loadDomainNames(db)
	nodeIDs := make([]string, len(views))
	for i := range views {
		nodeIDs[i] = views[i].ID
		dID := store.EffectiveDomainID(views[i].PrimaryDomainID)
		views[i].PrimaryDomainID = dID
		views[i].PrimaryDomainName = domainNames[dID]
		if views[i].PrimaryDomainName == "" {
			views[i].PrimaryDomainName = store.DefaultNetworkDomainName
		}
		views[i].ParsedInterfaces = decodeNodeInterfaces(views[i].Node.Interfaces)
		views[i].DomainBindings = []nodeDomainBindingView{}
	}
	if db == nil {
		return views
	}
	var bindings []store.NodeDomainBinding
	if err := db.Where("node_id IN ?", nodeIDs).Order("created_at ASC, id ASC").Find(&bindings).Error; err == nil {
		byNode := make(map[string][]nodeDomainBindingView, len(views))
		for _, b := range bindings {
			dID := store.EffectiveDomainID(b.DomainID)
			dName := domainNames[dID]
			if dName == "" {
				dName = store.DefaultNetworkDomainName
			}
			byNode[b.NodeID] = append(byNode[b.NodeID], nodeDomainBindingView{
				ID:            b.ID,
				DomainID:      dID,
				DomainName:    dName,
				InterfaceName: b.InterfaceName,
				BindIPs:       decodeStringArray(b.BindIPs),
			})
		}
		for i := range views {
			if list := byNode[views[i].ID]; len(list) > 0 {
				views[i].DomainBindings = list
			}
		}
	}
	return views
}

// nodeBelongsToDomain reports whether node is bound to domainID via primary_domain_id or NodeDomainBinding.
func nodeBelongsToDomain(db *gorm.DB, node store.Node, domainID string) bool {
	target := store.EffectiveDomainID(domainID)
	if store.EffectiveDomainID(node.PrimaryDomainID) == target {
		return true
	}
	if db == nil {
		return false
	}
	var count int64
	if err := db.Model(&store.NodeDomainBinding{}).Where("node_id = ? AND domain_id = ?", node.ID, target).Count(&count).Error; err != nil {
		return false
	}
	return count > 0
}

// resolveEventDomainID determines the authoritative network domain for an ingested event.
func resolveEventDomainID(db *gorm.DB, node store.Node, dstIP string, prov protocol.Provenance) string {
	if strings.TrimSpace(prov.DomainID) != "" {
		return store.EffectiveDomainID(prov.DomainID)
	}
	dstAddr, dstErr := netip.ParseAddr(strings.TrimSpace(dstIP))
	if db != nil && dstErr == nil {
		var bindings []store.NodeDomainBinding
		if err := db.Where("node_id = ?", node.ID).Find(&bindings).Error; err == nil {
			for _, b := range bindings {
				for _, rawIP := range decodeStringArray(b.BindIPs) {
					if a, err := netip.ParseAddr(rawIP); err == nil && a == dstAddr {
						return store.EffectiveDomainID(b.DomainID)
					}
				}
			}
			// Check active Dark-IP lease on (node, dstIP).
			// Limit(1).Find keeps the common no-lease case out of GORM's
			// "record not found" log, which First would emit on every event.
			var darkLeases []store.DarkIPLease
			if result := db.Select("domain_id").Where("target_node_id = ? AND dark_ip = ? AND active_slot IS NOT NULL", node.ID, dstAddr.String()).Limit(1).Find(&darkLeases); result.Error == nil && result.RowsAffected > 0 && darkLeases[0].DomainID != "" {
				return store.EffectiveDomainID(darkLeases[0].DomainID)
			}
		}
	}
	return store.EffectiveDomainID(node.PrimaryDomainID)
}

const (
	domainProtectedSetCacheTTL        = 3 * time.Second
	domainProtectedSetCacheMaxEntries = 512
)

type domainProtectedSetCacheKey struct {
	sqlDB          *sql.DB
	domainID       string
	publicURL      string
	agentPublicURL string
}

type domainProtectedSetCacheEntry struct {
	guard     *steering.ProtectedSet
	cidrs     []netip.Prefix
	expiresAt time.Time
}

var domainProtectedSetCache = struct {
	mu      sync.RWMutex
	gen     uint64
	now     func() time.Time
	entries map[domainProtectedSetCacheKey]domainProtectedSetCacheEntry
}{
	now:     time.Now,
	entries: make(map[domainProtectedSetCacheKey]domainProtectedSetCacheEntry, 16),
}

// invalidateDomainProtectedSetCache drops cached protected sets for domainID
// on the underlying *sql.DB handle and advances the generation counter so any
// concurrent in-flight rebuild cannot repopulate stale data.
func invalidateDomainProtectedSetCache(db *gorm.DB, domainID string) {
	if db == nil {
		return
	}
	sqlDB, err := db.DB()
	if err != nil || sqlDB == nil {
		return
	}
	target := store.EffectiveDomainID(domainID)
	domainProtectedSetCache.mu.Lock()
	domainProtectedSetCache.gen++
	for k := range domainProtectedSetCache.entries {
		if k.sqlDB == sqlDB && k.domainID == target {
			delete(domainProtectedSetCache.entries, k)
		}
	}
	domainProtectedSetCache.mu.Unlock()
}

// invalidateAllDomainProtectedSetCaches drops all cached protected sets for
// the underlying *sql.DB handle (used for global inputs such as node IPs or
// BGP peers that apply across network domains).
func invalidateAllDomainProtectedSetCaches(db *gorm.DB) {
	if db == nil {
		return
	}
	sqlDB, err := db.DB()
	if err != nil || sqlDB == nil {
		return
	}
	domainProtectedSetCache.mu.Lock()
	domainProtectedSetCache.gen++
	for k := range domainProtectedSetCache.entries {
		if k.sqlDB == sqlDB {
			delete(domainProtectedSetCache.entries, k)
		}
	}
	domainProtectedSetCache.mu.Unlock()
}

// buildDomainProtectedSetCached returns a 3s-TTL, mutation-invalidated cached
// ProtectedSet for read-only live-ingest guard checks. Callers MUST treat the
// returned *steering.ProtectedSet as immutable (never call AddPassivelyObservedHosts).
// Database errors fail closed and are NEVER cached. Control-plane mutations
// (Dark-IP, BGP, Traction, ResponseLease creation) continue calling
// buildDomainProtectedSet directly so they always observe fresh state.
func (a *API) buildDomainProtectedSetCached(tx *gorm.DB, domainID string) (*steering.ProtectedSet, []netip.Prefix, error) {
	domainID = store.EffectiveDomainID(domainID)
	if tx == nil {
		return a.buildDomainProtectedSet(tx, domainID, "")
	}
	sqlDB, err := tx.DB()
	if err != nil || sqlDB == nil {
		return a.buildDomainProtectedSet(tx, domainID, "")
	}
	key := domainProtectedSetCacheKey{
		sqlDB:          sqlDB,
		domainID:       domainID,
		publicURL:      a.cfg.PublicURL,
		agentPublicURL: a.cfg.AgentPublicURL,
	}

	domainProtectedSetCache.mu.RLock()
	now := domainProtectedSetCache.now()
	gen := domainProtectedSetCache.gen
	entry, hit := domainProtectedSetCache.entries[key]
	domainProtectedSetCache.mu.RUnlock()
	if hit && now.Before(entry.expiresAt) {
		return entry.guard, slices.Clone(entry.cidrs), nil
	}

	guard, cidrs, buildErr := a.buildDomainProtectedSet(tx, domainID, "")
	if buildErr != nil {
		// Fail closed and never cache errors.
		return nil, nil, buildErr
	}

	domainProtectedSetCache.mu.Lock()
	if domainProtectedSetCache.gen == gen {
		storeNow := domainProtectedSetCache.now()
		if len(domainProtectedSetCache.entries) >= domainProtectedSetCacheMaxEntries {
			for k, v := range domainProtectedSetCache.entries {
				if !storeNow.Before(v.expiresAt) {
					delete(domainProtectedSetCache.entries, k)
				}
			}
			for len(domainProtectedSetCache.entries) >= domainProtectedSetCacheMaxEntries {
				for k := range domainProtectedSetCache.entries {
					delete(domainProtectedSetCache.entries, k)
					break
				}
			}
		}
		domainProtectedSetCache.entries[key] = domainProtectedSetCacheEntry{
			guard:     guard,
			cidrs:     slices.Clone(cidrs),
			expiresAt: storeNow.Add(domainProtectedSetCacheTTL),
		}
	}
	domainProtectedSetCache.mu.Unlock()
	return guard, slices.Clone(cidrs), nil
}

// buildDomainProtectedSet compiles the fail-closed ProtectedSet and authorized
// CIDRs for domainID from all control-plane tables.
func (a *API) buildDomainProtectedSet(tx *gorm.DB, domainID, excludeDarkIPLeaseID string) (*steering.ProtectedSet, []netip.Prefix, error) {
	domainID = store.EffectiveDomainID(domainID)
	inputs := steering.ProtectedInputs{
		ServerURLs: []string{a.cfg.PublicURL, a.cfg.AgentPublicURL},
	}
	var domainCIDRs []netip.Prefix
	if tx != nil {
		hasDomainTable := dbHasTable(tx, &store.NetworkDomain{})
		if !hasDomainTable {
			// Guard against closed/unreachable DBs where Migrator().HasTable swallows the error.
			if pingErr := tx.Exec("SELECT 1").Error; pingErr != nil {
				return nil, nil, pingErr
			}
		}
		if hasDomainTable {
			var domain store.NetworkDomain
			if err := tx.First(&domain, "id = ?", domainID).Error; err == nil {
				inputs.DomainProtected = decodeStringArray(domain.ProtectedAddrs)
				inputs.KnownActiveAddrs = decodeStringArray(domain.KnownActiveAddrs)
				relay := decodeRelayMeta(domain.RelayMeta)
				if relay.AgentPublicURL != "" {
					inputs.ServerURLs = append(inputs.ServerURLs, relay.AgentPublicURL)
				}
				if relay.ProxyURL != "" {
					inputs.ServerURLs = append(inputs.ServerURLs, relay.ProxyURL)
				}
				inputs.DomainProtected = append(inputs.DomainProtected, relay.NATEgressIPs...)
				for _, rawCIDR := range decodeStringArray(domain.CIDRs) {
					if pfx, parseErr := steering.ParseCanonicalPrefix(rawCIDR); parseErr == nil {
						domainCIDRs = append(domainCIDRs, pfx)
					}
				}
			} else if !errors.Is(err, gorm.ErrRecordNotFound) && !isMissingTableError(err) {
				return nil, nil, err
			}
		}

		// Trusted WAF proxy CIDRs in this domain (or default domain).
		if dbHasTable(tx, &store.TractionConnector{}) {
			var connectors []store.TractionConnector
			if err := tx.Select("trusted_proxy_cidrs").Where("domain_id = ?", domainID).Find(&connectors).Error; err == nil {
				for _, conn := range connectors {
					inputs.TrustedProxyCIDRs = append(inputs.TrustedProxyCIDRs, decodeStringArray(conn.TrustedProxyCIDRs)...)
				}
			} else if !isMissingTableError(err) {
				return nil, nil, err
			}
		}

		// Managed Node addresses (never divert or dark-claim a Honeynet node's own primary/NIC IPs!).
		if dbHasTable(tx, &store.Node{}) {
			var nodes []store.Node
			if err := tx.Select("id", "ip", "public_ip", "public_ips", "private_ips", "interfaces", "primary_domain_id").
				Where("status <> ?", "revoked").Find(&nodes).Error; err == nil {
				for _, n := range nodes {
					inputs.NodeAddresses = append(inputs.NodeAddresses, n.IP, n.PublicIP)
					inputs.NodeAddresses = append(inputs.NodeAddresses, decodeNodeIPs(n.PrivateIPs)...)
					inputs.NodeAddresses = append(inputs.NodeAddresses, decodePublicNodeIPs(n.PublicIPs)...)
					for _, nic := range decodeNodeInterfaces(n.Interfaces) {
						inputs.NodeAddresses = append(inputs.NodeAddresses, nic.IPv4CIDRs...)
						inputs.NodeAddresses = append(inputs.NodeAddresses, nic.IPv6CIDRs...)
					}
				}
			} else if !isMissingTableError(err) {
				return nil, nil, err
			}
		}

		// CoverageScope authorized business IPs in this domain.
		if dbHasTable(tx, &store.CoverageScope{}) {
			var scopes []store.CoverageScope
			scopeQuery := tx.Select("addresses", "domain_id")
			if domainID == store.DefaultNetworkDomainID {
				scopeQuery = scopeQuery.Where("domain_id = '' OR domain_id = ?", domainID)
			} else {
				scopeQuery = scopeQuery.Where("domain_id = ?", domainID)
			}
			if err := scopeQuery.Find(&scopes).Error; err == nil {
				for _, sc := range scopes {
					inputs.CoverageAddresses = append(inputs.CoverageAddresses, decodeStringArray(sc.Addresses)...)
				}
			} else if !isMissingTableError(err) {
				return nil, nil, err
			}
		}

		// Configured BGP peer router IPs (never hijack or sinkhole a BGP peer!).
		if dbHasTable(tx, &store.BGPPeer{}) {
			var bgpPeers []store.BGPPeer
			if err := tx.Select("peer_ip", "router_id").Find(&bgpPeers).Error; err == nil {
				for _, bp := range bgpPeers {
					inputs.DomainProtected = append(inputs.DomainProtected, bp.PeerIP, bp.RouterID)
				}
			} else if !isMissingTableError(err) {
				return nil, nil, err
			}
		}

		// Active / candidate Dark-IP leases in this domain.
		if dbHasTable(tx, &store.DarkIPLease{}) {
			var darkLeases []store.DarkIPLease
			dq := tx.Select("id", "dark_ip").Where("domain_id = ? AND active_slot IS NOT NULL", domainID)
			if excludeDarkIPLeaseID != "" {
				dq = dq.Where("id <> ?", excludeDarkIPLeaseID)
			}
			if err := dq.Find(&darkLeases).Error; err == nil {
				for _, dl := range darkLeases {
					inputs.ActiveDarkIPLeases = append(inputs.ActiveDarkIPLeases, dl.DarkIP)
				}
			} else if !isMissingTableError(err) {
				return nil, nil, err
			}
		}
	}
	return steering.BuildProtectedSet(inputs), domainCIDRs, nil
}

func decodeNodeInterfaces(raw datatypes.JSON) []protocol.NetworkInterface {
	var list []protocol.NetworkInterface
	if len(raw) > 0 && !bytes.Equal(raw, []byte("null")) {
		_ = json.Unmarshal(raw, &list)
	}
	if list == nil {
		list = []protocol.NetworkInterface{}
	}
	return list
}

func normalizeNodeInterfaces(list []protocol.NetworkInterface) datatypes.JSON {
	if len(list) == 0 {
		return datatypes.JSON("[]")
	}
	if len(list) > 32 {
		list = list[:32]
	}
	clean := make([]protocol.NetworkInterface, 0, len(list))
	for _, item := range list {
		name := strings.TrimSpace(item.Name)
		if name == "" || len(name) > 64 {
			continue
		}
		if len(item.IPv4CIDRs) > 32 {
			item.IPv4CIDRs = item.IPv4CIDRs[:32]
		}
		if len(item.IPv6CIDRs) > 32 {
			item.IPv6CIDRs = item.IPv6CIDRs[:32]
		}
		if len(item.Flags) > 16 {
			item.Flags = item.Flags[:16]
		}
		item.Name = name
		clean = append(clean, item)
	}
	raw, _ := json.Marshal(clean)
	return datatypes.JSON(raw)
}

func normalizeTransportMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case protocol.TransportHTTPProxy:
		return protocol.TransportHTTPProxy
	case protocol.TransportSOCKS5:
		return protocol.TransportSOCKS5
	case protocol.TransportRelay:
		return protocol.TransportRelay
	default:
		return protocol.TransportDirect
	}
}
