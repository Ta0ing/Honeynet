package httpapi

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/alerting"
	"github.com/honeynet/honeynet/internal/analytics"
	"github.com/honeynet/honeynet/internal/cryptoenv"
	"github.com/honeynet/honeynet/internal/steering"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/datatypes"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"gorm.io/gorm/logger"
)

const passiveLiveHostLookback = 7 * 24 * time.Hour

type netDeviceSecrets struct {
	URL    string `json:"url,omitempty"`
	Secret string `json:"secret,omitempty"`
}

func decodeNetDeviceSecrets(raw datatypes.JSON) netDeviceSecrets {
	var out netDeviceSecrets
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}

func (a *API) encodeNetDeviceSecrets(s netDeviceSecrets) (datatypes.JSON, error) {
	raw, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	key, hasKey := a.envelopeKey()
	if !hasKey {
		return datatypes.JSON(raw), nil
	}
	enc, err := cryptoenv.EncryptJSONFields(key, raw, "url", "secret")
	if err != nil {
		return nil, err
	}
	return datatypes.JSON(enc), nil
}

func (a *API) decodeNetDeviceSecrets(raw datatypes.JSON) (netDeviceSecrets, error) {
	key, hasKey := a.envelopeKey()
	if !hasKey || len(raw) == 0 {
		return decodeNetDeviceSecrets(raw), nil
	}
	plain, err := cryptoenv.DecryptJSONFields(key, raw, "url", "secret")
	if err != nil {
		return netDeviceSecrets{}, err
	}
	return decodeNetDeviceSecrets(datatypes.JSON(plain)), nil
}

func decodeDeviceMeta(raw datatypes.JSON) steering.DeviceMeta {
	var out steering.DeviceMeta
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}

func (a *API) darkIPRoutes(st *gin.RouterGroup) {
	dk := st.Group("/dark-ip")
	dk.GET("/devices", a.listNetworkDevices)
	dk.POST("/devices", requireRoles("admin"), limitRequestBody(32<<10), a.createNetworkDevice)
	dk.PUT("/devices/:id", requireRoles("admin"), limitRequestBody(32<<10), a.updateNetworkDevice)
	dk.DELETE("/devices/:id", requireRoles("admin"), a.deleteNetworkDevice)
	dk.POST("/devices/:id/test", requireRoles("admin"), a.testNetworkDevice)

	dk.POST("/candidates:preview", requireRoles("admin", "operator"), limitRequestBody(16<<10), a.previewDarkIPCandidates)

	dk.GET("/leases", a.listDarkIPLeases)
	dk.POST("/leases", requireRoles("admin", "operator"), limitRequestBody(32<<10), a.createDarkIPLeases)
	dk.GET("/leases/:id/commands", requireRoles("admin", "operator"), a.getDarkIPLeaseCommands)
	dk.POST("/leases/:id/receipt", requireRoles("admin", "operator"), limitRequestBody(8<<10), a.recordDarkIPDeviceReceipt)
	dk.POST("/leases/:id/revoke", requireRoles("admin", "operator"), limitRequestBody(8<<10), a.revokeDarkIPLease)
}

func presentNetworkDevice(item store.NetworkDevice, domainName string) gin.H {
	secrets := decodeNetDeviceSecrets(item.Config)
	maskedCfg := gin.H{"url": "", "secret": ""}
	if secrets.URL != "" {
		maskedCfg["url"] = alerting.Mask
	}
	if secrets.Secret != "" {
		maskedCfg["secret"] = alerting.Mask
	}
	dID := store.EffectiveDomainID(item.DomainID)
	if domainName == "" {
		domainName = store.DefaultNetworkDomainName
	}
	return gin.H{
		"id":                  item.ID,
		"name":                item.Name,
		"network_domain_id":   dID,
		"network_domain_name": domainName,
		"vendor":              item.Vendor,
		"mode":                item.Mode,
		"enabled":             item.Enabled,
		"device_meta":         decodeDeviceMeta(item.DeviceMeta),
		"connector_mode":      item.ConnectorMode,
		"config":              maskedCfg,
		"revision":            item.Revision,
		"created_at":          item.CreatedAt,
		"updated_at":          item.UpdatedAt,
	}
}

type networkDeviceInput struct {
	Name            string               `json:"name"`
	NetworkDomainID string               `json:"network_domain_id"`
	DomainID        string               `json:"domain_id"`
	Vendor          string               `json:"vendor"`
	Mode            string               `json:"mode"`
	Enabled         *bool                `json:"enabled"`
	DeviceMeta      *steering.DeviceMeta `json:"device_meta"`
	ConnectorMode   string               `json:"connector_mode"`
	Config          *struct {
		URL    string `json:"url"`
		Secret string `json:"secret"`
	} `json:"config"`
	Revision int64 `json:"revision"`
}

func (a *API) listNetworkDevices(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	db := a.db.WithContext(c.Request.Context())
	q := db.Model(&store.NetworkDevice{})
	if dID := queryDomainFilter(c); dID != "" {
		q = q.Where("domain_id = ?", dID)
	}
	var items []store.NetworkDevice
	if err := q.Order("created_at DESC, id DESC").Find(&items).Error; err != nil {
		fail(c, http.StatusServiceUnavailable, "STEERING_UNAVAILABLE", "网络设备列表暂不可用")
		return
	}
	domainNames := loadDomainNames(db)
	views := make([]gin.H, len(items))
	for i, item := range items {
		views[i] = presentNetworkDevice(item, domainNames[store.EffectiveDomainID(item.DomainID)])
	}
	ok(c, views)
}

func (a *API) createNetworkDevice(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	var in networkDeviceInput
	if !decodeStrictJSON(c.Request.Body, &in) {
		fail(c, http.StatusBadRequest, "INVALID_DEVICE", "网络设备请求格式有误或包含未知字段")
		return
	}
	name := strings.TrimSpace(in.Name)
	if name == "" || utf8.RuneCountInString(name) > 128 || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		fail(c, http.StatusBadRequest, "INVALID_DEVICE", "请输入 1-128 个字符的网络设备名称")
		return
	}
	dID := in.NetworkDomainID
	if dID == "" {
		dID = in.DomainID
	}
	dID = store.EffectiveDomainID(dID)
	db := a.db.WithContext(c.Request.Context()).Session(&gorm.Session{Logger: logger.Discard})
	_ = store.EnsureDefaultNetworkDomain(db)
	if !domainExists(db, dID) {
		fail(c, http.StatusNotFound, "DOMAIN_NOT_FOUND", "所属网络域不存在")
		return
	}

	vendor := strings.ToLower(strings.TrimSpace(in.Vendor))
	mode := strings.ToLower(strings.TrimSpace(in.Mode))
	if mode == "" {
		mode = protocol.DarkIPModeL3Sinkhole
	}
	var metaIn steering.DeviceMeta
	if in.DeviceMeta != nil {
		metaIn = *in.DeviceMeta
	}
	validMeta, err := steering.ValidateDeviceMeta(vendor, mode, metaIn)
	if err != nil {
		fail(c, http.StatusBadRequest, "INVALID_DEVICE", err.Error())
		return
	}
	connMode := strings.ToLower(strings.TrimSpace(in.ConnectorMode))
	if connMode == "" {
		connMode = "manual"
	}
	if connMode != "manual" && connMode != "webhook" {
		fail(c, http.StatusBadRequest, "INVALID_DEVICE", "联动执行方式仅支持 manual 或 webhook")
		return
	}
	secrets := netDeviceSecrets{}
	if in.Config != nil {
		secrets.URL = strings.TrimSpace(in.Config.URL)
		secrets.Secret = strings.TrimSpace(in.Config.Secret)
	}
	if connMode == "webhook" {
		if err := steering.ValidatePushURL(secrets.URL); err != nil {
			fail(c, http.StatusBadRequest, "INVALID_DEVICE", err.Error())
			return
		}
		if secrets.Secret == "" {
			secrets.Secret, _ = generateSteeringSecret()
		}
		if err := steering.ValidateSharedSecret(secrets.Secret); err != nil {
			fail(c, http.StatusBadRequest, "INVALID_DEVICE", err.Error())
			return
		}
	}

	enabled := false
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	metaJSON, _ := json.Marshal(validMeta)
	cfgJSON, encErr := a.encodeNetDeviceSecrets(secrets)
	if encErr != nil {
		fail(c, http.StatusInternalServerError, "ENCRYPT_FAILED", "加密网络设备凭据失败")
		return
	}
	item := store.NetworkDevice{
		Base:          store.NewBase(),
		Name:          name,
		DomainID:      dID,
		Vendor:        vendor,
		Mode:          mode,
		Enabled:       enabled,
		DeviceMeta:    datatypes.JSON(metaJSON),
		ConnectorMode: connMode,
		Config:        datatypes.JSON(cfgJSON),
		Revision:      1,
	}
	if err := db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(&item).Error; err != nil {
			return err
		}
		if !enabled {
			return tx.Model(&item).Update("enabled", false).Error
		}
		return nil
	}); err != nil {
		fail(c, http.StatusInternalServerError, "CREATE_FAILED", "创建网络设备配置失败")
		return
	}
	setAuditChange(c, "network_device", item.ID, nil, gin.H{"domain_id": dID, "vendor": vendor, "mode": mode, "connector_mode": connMode})
	created(c, presentNetworkDevice(item, loadDomainNames(db)[dID]))
}

func (a *API) updateNetworkDevice(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	id := c.Param("id")
	var in networkDeviceInput
	if !decodeStrictJSON(c.Request.Body, &in) || in.Revision < 1 {
		fail(c, http.StatusBadRequest, "INVALID_DEVICE", "请核对设备配置字段及版本号 (revision)")
		return
	}
	db := a.db.WithContext(c.Request.Context()).Session(&gorm.Session{Logger: logger.Discard})
	var before store.NetworkDevice
	if err := db.First(&before, "id = ?", id).Error; err != nil {
		fail(c, http.StatusNotFound, "DEVICE_NOT_FOUND", "网络设备不存在")
		return
	}
	if before.Revision != in.Revision {
		fail(c, http.StatusConflict, "DEVICE_CONFLICT", "网络设备配置已变更，请刷新后重试")
		return
	}

	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = before.Name
	}
	dID := in.NetworkDomainID
	if dID == "" {
		dID = in.DomainID
	}
	if dID == "" {
		dID = before.DomainID
	}
	dID = store.EffectiveDomainID(dID)
	if !domainExists(db, dID) {
		fail(c, http.StatusNotFound, "DOMAIN_NOT_FOUND", "所属网络域不存在")
		return
	}
	vendor := strings.ToLower(strings.TrimSpace(in.Vendor))
	if vendor == "" {
		vendor = before.Vendor
	}
	mode := strings.ToLower(strings.TrimSpace(in.Mode))
	if mode == "" {
		mode = before.Mode
	}
	metaIn := decodeDeviceMeta(before.DeviceMeta)
	if in.DeviceMeta != nil {
		metaIn = *in.DeviceMeta
	}
	validMeta, err := steering.ValidateDeviceMeta(vendor, mode, metaIn)
	if err != nil {
		fail(c, http.StatusBadRequest, "INVALID_DEVICE", err.Error())
		return
	}
	connMode := strings.ToLower(strings.TrimSpace(in.ConnectorMode))
	if connMode == "" {
		connMode = before.ConnectorMode
	}
	if connMode != "manual" && connMode != "webhook" {
		fail(c, http.StatusBadRequest, "INVALID_DEVICE", "联动执行方式无效")
		return
	}
	secrets, decErr := a.decodeNetDeviceSecrets(before.Config)
	if decErr != nil {
		fail(c, http.StatusInternalServerError, "DECRYPT_FAILED", "解密现有网络设备凭据失败")
		return
	}
	if in.Config != nil {
		if v := strings.TrimSpace(in.Config.URL); v != "" && v != alerting.Mask {
			secrets.URL = v
		}
		if v := strings.TrimSpace(in.Config.Secret); v != "" && v != alerting.Mask {
			secrets.Secret = v
		}
	}
	if connMode == "webhook" {
		if err := steering.ValidatePushURL(secrets.URL); err != nil {
			fail(c, http.StatusBadRequest, "INVALID_DEVICE", err.Error())
			return
		}
		if err := steering.ValidateSharedSecret(secrets.Secret); err != nil {
			fail(c, http.StatusBadRequest, "INVALID_DEVICE", err.Error())
			return
		}
	}
	enabled := before.Enabled
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	metaJSON, _ := json.Marshal(validMeta)
	cfgJSON, encErr := a.encodeNetDeviceSecrets(secrets)
	if encErr != nil {
		fail(c, http.StatusInternalServerError, "ENCRYPT_FAILED", "加密网络设备凭据失败")
		return
	}
	nextRev := in.Revision + 1

	res := db.Model(&store.NetworkDevice{}).Where("id = ? AND revision = ?", id, in.Revision).Updates(map[string]any{
		"name":           name,
		"domain_id":      dID,
		"vendor":         vendor,
		"mode":           mode,
		"enabled":        enabled,
		"device_meta":    datatypes.JSON(metaJSON),
		"connector_mode": connMode,
		"config":         datatypes.JSON(cfgJSON),
		"revision":       nextRev,
	})
	if res.Error != nil || res.RowsAffected != 1 {
		fail(c, http.StatusConflict, "DEVICE_CONFLICT", "网络设备配置更新冲突，请刷新后重试")
		return
	}
	var saved store.NetworkDevice
	_ = db.First(&saved, "id = ?", id).Error
	setAuditChange(c, "network_device", id, gin.H{"revision": before.Revision}, gin.H{"revision": saved.Revision, "enabled": saved.Enabled})
	ok(c, presentNetworkDevice(saved, loadDomainNames(db)[dID]))
}

func (a *API) deleteNetworkDevice(c *gin.Context) {
	id := c.Param("id")
	rev, err := strconv.ParseInt(c.Query("revision"), 10, 64)
	if err != nil || rev < 1 {
		fail(c, http.StatusBadRequest, "INVALID_REVISION", "删除设备配置须传入 ?revision=N")
		return
	}
	db := a.db.WithContext(c.Request.Context())
	var activeLeases int64
	db.Model(&store.DarkIPLease{}).Where("device_id = ? AND active_slot IS NOT NULL", id).Count(&activeLeases)
	if activeLeases > 0 {
		fail(c, http.StatusConflict, "DEVICE_IN_USE", "请先撤销该设备关联的活跃空闲 IP 迁移租约")
		return
	}
	res := db.Where("id = ? AND revision = ?", id, rev).Delete(&store.NetworkDevice{})
	if res.Error != nil {
		fail(c, http.StatusInternalServerError, "DELETE_FAILED", "删除网络设备失败")
		return
	}
	if res.RowsAffected == 0 {
		fail(c, http.StatusNotFound, "DEVICE_NOT_FOUND", "网络设备不存在或版本已变更")
		return
	}
	setAuditChange(c, "network_device", id, gin.H{"revision": rev}, nil)
	okEmpty(c)
}

func (a *API) testNetworkDevice(c *gin.Context) {
	var item store.NetworkDevice
	if err := a.db.WithContext(c.Request.Context()).First(&item, "id = ?", c.Param("id")).Error; err != nil {
		fail(c, http.StatusNotFound, "DEVICE_NOT_FOUND", "网络设备不存在")
		return
	}
	if item.ConnectorMode != "webhook" {
		fail(c, http.StatusBadRequest, "MANUAL_CONNECTOR", "手工模式设备无需测试 Webhook")
		return
	}
	if !item.Enabled {
		fail(c, http.StatusConflict, "DEVICE_DISABLED", "请先启用设备联动配置再测试")
		return
	}
	secrets, decErr := a.decodeNetDeviceSecrets(item.Config)
	if decErr != nil {
		fail(c, http.StatusInternalServerError, "DECRYPT_FAILED", "解密网络设备凭据失败")
		return
	}
	if a.steering == nil {
		fail(c, http.StatusServiceUnavailable, "STEERING_UNAVAILABLE", "联动投递服务未就绪")
		return
	}
	if err := a.steering.SendTest(c.Request.Context(), secrets.URL, secrets.Secret, steering.ConnectorTypeNetDevice, item.ID); err != nil {
		fail(c, http.StatusBadGateway, "DEVICE_TEST_FAILED", "网络设备 Webhook 测试失败："+err.Error())
		return
	}
	setAuditChange(c, "network_device", item.ID, nil, gin.H{"test": true})
	ok(c, gin.H{"success": true, "message": "网络设备签名 Webhook 测试已送达"})
}

func (a *API) previewDarkIPCandidates(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	var in struct {
		NetworkDomainID string `json:"network_domain_id"`
		DomainID        string `json:"domain_id"`
		CIDR            string `json:"cidr"`
	}
	if !decodeStrictJSON(c.Request.Body, &in) || strings.TrimSpace(in.CIDR) == "" {
		fail(c, http.StatusBadRequest, "INVALID_PREVIEW", "请提供网络域与待计算空闲地址的 CIDR 网段")
		return
	}
	dID := in.NetworkDomainID
	if dID == "" {
		dID = in.DomainID
	}
	dID = store.EffectiveDomainID(dID)
	db := a.db.WithContext(c.Request.Context())
	_ = store.EnsureDefaultNetworkDomain(db)
	if !domainExists(db, dID) {
		fail(c, http.StatusNotFound, "DOMAIN_NOT_FOUND", "所属网络域不存在")
		return
	}
	now := time.Now().UTC()
	expireDueDarkIPLeases(db, now)
	guard, domainCIDRs, err := a.buildDomainProtectedSet(db, dID, "")
	if err != nil {
		fail(c, http.StatusServiceUnavailable, "GUARDRAIL_UNAVAILABLE", "受保护地址台账暂不可用")
		return
	}
	if targetPfx, pfxErr := steering.ParseCanonicalPrefix(in.CIDR); pfxErr == nil {
		observed := a.collectPassivelyObservedDomainHosts(c.Request.Context(), db, dID, targetPfx, now)
		guard.AddPassivelyObservedHosts(observed)
	}
	preview, err := steering.PreviewDarkIPCandidates(in.CIDR, domainCIDRs, guard)
	if err != nil {
		fail(c, http.StatusBadRequest, "INVALID_PREVIEW", err.Error())
		return
	}
	ok(c, gin.H{
		"network_domain_id": dID,
		"cidr":              preview.CIDR,
		"candidates":        preview.Candidates,
		"excluded":          preview.Excluded,
	})
}

// collectPassivelyObservedDomainHosts queries recent passive sense/event ledgers
// (zero active network scanning!) for live source IPs observed inside targetCIDR
// on nodes belonging to domainID.
func (a *API) collectPassivelyObservedDomainHosts(ctx context.Context, db *gorm.DB, domainID string, targetCIDR netip.Prefix, now time.Time) []string {
	domainID = store.EffectiveDomainID(domainID)
	domainNodes := map[string]bool{}
	if db != nil {
		var nodes []store.Node
		if err := db.Select("id", "primary_domain_id").Where("status <> ?", "revoked").Find(&nodes).Error; err == nil {
			for _, n := range nodes {
				if nodeBelongsToDomain(db, n, domainID) {
					domainNodes[n.ID] = true
				}
			}
		}
	}

	since := now.Add(-passiveLiveHostLookback)
	seen := map[netip.Addr]bool{}
	var out []string
	recordHost := func(nodeID, rawIP string) {
		nodeID = strings.TrimSpace(nodeID)
		if nodeID != "" {
			if !domainNodes[nodeID] {
				return
			}
		} else if domainID != store.DefaultNetworkDomainID {
			return
		}
		addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
		if err != nil || !addr.IsValid() || addr.Is4In6() || !targetCIDR.Contains(addr) || seen[addr] {
			return
		}
		seen[addr] = true
		out = append(out, addr.String())
	}

	if db != nil {
		var rows []struct {
			NodeID string
			SrcIP  string
		}
		tsCol, tsBound := sqlClock(db, "ts")
		if err := db.Model(&store.AttackEvent{}).
			Select("node_id", "src_ip").
			Where("src_ip <> '' AND "+tsCol+" >= "+tsBound, since).
			Order(tsCol + " DESC").
			Limit(2048).
			Scan(&rows).Error; err == nil {
			for _, r := range rows {
				recordHost(r.NodeID, r.SrcIP)
			}
		}
	}

	if a.analytics != nil {
		if res, err := a.analytics.List(ctx, analytics.EventFilter{
			From:      since,
			To:        now,
			SkipTotal: true,
			Limit:     2048,
		}); err == nil {
			for _, ev := range res.Items {
				ae := analytics.ToAttackEvent(ev)
				recordHost(ae.NodeID, ae.SrcIP)
			}
		}
	}

	slices.Sort(out)
	return out
}

type darkIPLeaseView struct {
	store.DarkIPLease
	NetworkDomainName string `json:"network_domain_name"`
	TargetNodeName    string `json:"target_node_name"`
}

func (a *API) presentDarkIPLeases(db *gorm.DB, items []store.DarkIPLease) []darkIPLeaseView {
	domainNames := loadDomainNames(db)
	nodeIDs := make([]string, 0, len(items))
	for _, it := range items {
		if !slices.Contains(nodeIDs, it.TargetNodeID) {
			nodeIDs = append(nodeIDs, it.TargetNodeID)
		}
	}
	nodeNames := map[string]string{}
	if db != nil && len(nodeIDs) > 0 {
		var nodes []struct {
			ID   string
			Name string
		}
		if db.Unscoped().Model(&store.Node{}).Select("id", "name").Where("id IN ?", nodeIDs).Scan(&nodes).Error == nil {
			for _, n := range nodes {
				nodeNames[n.ID] = n.Name
			}
		}
	}
	views := make([]darkIPLeaseView, len(items))
	for i, it := range items {
		it.DomainID = store.EffectiveDomainID(it.DomainID)
		dName := domainNames[it.DomainID]
		if dName == "" {
			dName = store.DefaultNetworkDomainName
		}
		views[i] = darkIPLeaseView{
			DarkIPLease:       it,
			NetworkDomainName: dName,
			TargetNodeName:    nodeNames[it.TargetNodeID],
		}
	}
	return views
}

func (a *API) listDarkIPLeases(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	now := time.Now().UTC()
	db := a.db.WithContext(c.Request.Context())
	expireDueDarkIPLeases(db, now)

	p, s := page(c)
	q := db.Model(&store.DarkIPLease{})
	if dID := queryDomainFilter(c); dID != "" {
		q = q.Where("domain_id = ?", dID)
	}
	if st := strings.TrimSpace(c.Query("status")); st != "" {
		q = q.Where("status = ?", st)
	}
	if nid := strings.TrimSpace(c.Query("target_node_id")); nid != "" {
		q = q.Where("target_node_id = ?", nid)
	}
	var total int64
	if err := q.Count(&total).Error; err != nil {
		fail(c, http.StatusServiceUnavailable, "STEERING_UNAVAILABLE", "空闲 IP 迁移租约列表暂不可用")
		return
	}
	var items []store.DarkIPLease
	if int64(p-1) <= total/int64(s) {
		_ = q.Order("CASE WHEN active_slot IS NOT NULL THEN 0 ELSE 1 END ASC, updated_at DESC, id DESC").
			Offset((p - 1) * s).Limit(s).Find(&items).Error
	}
	res := pageResult(a.presentDarkIPLeases(db, items), total, p, s)
	res["server_time"] = now
	ok(c, res)
}

func requireNodeDarkIPCapability(node store.Node, mode string, catchAllPorts bool) error {
	if len(node.Capabilities) == 0 {
		// Allow creating candidate leases on newly registered/offline nodes that
		// have not sent their first hello yet; Agent will verify on connect.
		return nil
	}
	switch mode {
	case protocol.DarkIPModeL2Claim:
		if _, ok := nodeSupportsCapability(node, protocol.DarkIPL2Capability); !ok {
			return errors.New("目标节点不支持二层空闲 IP 守护声明 (darkip.l2_claim)")
		}
	default:
		_, l3 := nodeSupportsCapability(node, protocol.DarkIPL3Capability)
		_, fb := nodeSupportsCapability(node, protocol.DarkIPFreebindCapability)
		_, sec := nodeSupportsCapability(node, protocol.DarkIPSecondaryCapability)
		_, ca := nodeSupportsCapability(node, protocol.DarkIPCatchAllCapability)
		if !l3 && !fb && !sec && !(catchAllPorts && ca) {
			return errors.New("目标节点未上报三层空闲 IP 牵引终结能力 (darkip.l3_sinkhole / darkip.freebind)")
		}
	}
	return nil
}

func (a *API) createDarkIPLeases(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	var in struct {
		NetworkDomainID string   `json:"network_domain_id"`
		DomainID        string   `json:"domain_id"`
		DarkIP          string   `json:"dark_ip"`
		DarkIPs         []string `json:"dark_ips"`
		TargetNodeID    string   `json:"target_node_id"`
		NextHopIP       string   `json:"next_hop_ip"`
		DeviceID        *string  `json:"device_id"`
		Mode            string   `json:"mode"`
		InterfaceName   string   `json:"interface_name"`
		TTLSeconds      int      `json:"ttl_seconds"`
		CatchAllPorts   bool     `json:"catch_all_ports"`
		CatchAllBanner  string   `json:"catch_all_banner"`
	}
	if !decodeStrictJSON(c.Request.Body, &in) || strings.TrimSpace(in.TargetNodeID) == "" {
		fail(c, http.StatusBadRequest, "INVALID_LEASE", "请指定目标节点与待迁移的空闲 IP")
		return
	}
	if len(in.CatchAllBanner) > 256 || strings.ContainsRune(in.CatchAllBanner, 0) {
		fail(c, http.StatusBadRequest, "INVALID_LEASE", "catch_all_banner 长度不能超过 256 字节")
		return
	}
	rawIPs := append([]string(nil), in.DarkIPs...)
	if strings.TrimSpace(in.DarkIP) != "" {
		rawIPs = append(rawIPs, in.DarkIP)
	}
	if len(rawIPs) == 0 || len(rawIPs) > 64 {
		fail(c, http.StatusBadRequest, "INVALID_LEASE", "单次请提交 1 至 64 个空闲主机 IP")
		return
	}
	if in.TTLSeconds < 0 || in.TTLSeconds > 30*24*3600 {
		fail(c, http.StatusBadRequest, "INVALID_LEASE", "TTL 须在 0（长期有效）至 2592000 秒之间")
		return
	}

	dID := in.NetworkDomainID
	if dID == "" {
		dID = in.DomainID
	}
	dID = store.EffectiveDomainID(dID)
	db := a.db.WithContext(c.Request.Context())
	_ = store.EnsureDefaultNetworkDomain(db)
	if !domainExists(db, dID) {
		fail(c, http.StatusNotFound, "DOMAIN_NOT_FOUND", "所属网络域不存在")
		return
	}

	var node store.Node
	if err := db.First(&node, "id = ?", strings.TrimSpace(in.TargetNodeID)).Error; err != nil || node.Status == "revoked" {
		fail(c, http.StatusNotFound, "NODE_NOT_FOUND", "目标节点不存在或已吊销")
		return
	}
	if !nodeBelongsToDomain(db, node, dID) {
		fail(c, http.StatusBadRequest, "DOMAIN_MISMATCH", "目标节点未绑定至当前网络域")
		return
	}

	var device *store.NetworkDevice
	var deviceID *string
	vendor := steering.VendorLinuxPBR
	deviceMeta := steering.DeviceMeta{}
	mode := strings.ToLower(strings.TrimSpace(in.Mode))
	if in.DeviceID != nil && strings.TrimSpace(*in.DeviceID) != "" {
		did := strings.TrimSpace(*in.DeviceID)
		var dev store.NetworkDevice
		if err := db.First(&dev, "id = ?", did).Error; err != nil || store.EffectiveDomainID(dev.DomainID) != dID {
			fail(c, http.StatusBadRequest, "DEVICE_NOT_FOUND", "关联网络设备不存在或不属于当前网络域")
			return
		}
		device = &dev
		deviceID = &did
		vendor = dev.Vendor
		deviceMeta = decodeDeviceMeta(dev.DeviceMeta)
		if mode == "" {
			mode = dev.Mode
		}
	}
	if mode == "" {
		mode = protocol.DarkIPModeL3Sinkhole
	}
	if !slices.Contains(steering.SupportedDarkIPModes(), mode) {
		fail(c, http.StatusBadRequest, "INVALID_MODE", "不支持的空闲 IP 迁移模式")
		return
	}
	if err := requireNodeDarkIPCapability(node, mode, in.CatchAllPorts); err != nil {
		fail(c, http.StatusConflict, "DARKIP_CAPABILITY_MISSING", err.Error())
		return
	}

	nextHopStr := strings.TrimSpace(in.NextHopIP)
	if nextHopStr == "" {
		nextHopStr = a.selectNodeDomainIP(db, node, dID)
	}
	nextHopAddr, err := steering.ParseCanonicalHostIP(nextHopStr)
	if err != nil {
		fail(c, http.StatusBadRequest, "NEXT_HOP_REQUIRED", "无法确定目标节点在当前网络域的下一跳单播 IP，请核对节点地址")
		return
	}

	now := time.Now().UTC().Truncate(time.Millisecond)
	expireDueDarkIPLeases(db, now)

	var createdLeases []store.DarkIPLease
	err = db.Transaction(func(tx *gorm.DB) error {
		guard, domainCIDRs, gErr := a.buildDomainProtectedSet(tx, dID, "")
		if gErr != nil {
			return gErr
		}
		seen := map[string]bool{}
		for _, rawIP := range rawIPs {
			addr, parseErr := steering.ParseCanonicalHostIP(rawIP)
			if parseErr != nil {
				return parseErr
			}
			if seen[addr.String()] {
				continue
			}
			seen[addr.String()] = true
			if len(domainCIDRs) > 0 {
				inDomain := false
				for _, pfx := range domainCIDRs {
					if pfx.Contains(addr) {
						inDomain = true
						break
					}
				}
				if !inDomain {
					return fmt.Errorf("地址 %s 不在当前网络域的授权 CIDR 范围内", addr)
				}
			}
			if blocked, _ := guard.CheckDarkIP(addr); blocked {
				return errProtectedAddress
			}
			active := true
			lease := store.DarkIPLease{
				Base:                store.NewBase(),
				DomainID:            dID,
				DarkIP:              addr.String(),
				ActiveSlot:          &active,
				DeviceID:            deviceID,
				TargetNodeID:        node.ID,
				NextHopIP:           nextHopAddr.String(),
				InterfaceName:       strings.TrimSpace(in.InterfaceName),
				Mode:                mode,
				Status:              "candidate",
				NodeSyncStatus:      "pending",
				DeviceReceiptStatus: "pending",
				CatchAllPorts:       in.CatchAllPorts,
				CatchAllBanner:      in.CatchAllBanner,
				Revision:            1,
			}
			if mode == protocol.DarkIPModeL2Claim && deviceID == nil {
				lease.DeviceReceiptStatus = "applied"
			}
			if in.TTLSeconds > 0 {
				exp := now.Add(time.Duration(in.TTLSeconds) * time.Second)
				lease.ExpiresAt = &exp
			}
			pair, renderErr := steering.RenderDeviceCommands(steering.DeviceRenderInput{
				LeaseID:   lease.ID,
				Vendor:    vendor,
				Mode:      mode,
				DarkIP:    lease.DarkIP,
				NextHopIP: lease.NextHopIP,
				Meta:      deviceMeta,
				Guard:     guard,
			})
			if renderErr != nil {
				return renderErr
			}
			lease.ApplyDigest = pair.ApplyDigest
			lease.RollbackDigest = pair.RollbackDigest

			if createErr := tx.Create(&lease).Error; createErr != nil {
				if strings.Contains(createErr.Error(), "UNIQUE") || strings.Contains(createErr.Error(), "Duplicate") || errors.Is(createErr, gorm.ErrDuplicatedKey) {
					return errProtectedAddress
				}
				return createErr
			}
			if device != nil && device.Enabled && device.ConnectorMode == "webhook" {
				if qErr := enqueueDarkIPDeviceWebhook(tx, *device, lease, pair, steering.DeliveryDarkIPApply, now); qErr != nil {
					return qErr
				}
			}
			createdLeases = append(createdLeases, lease)
		}
		return store.AdvanceDarkIPRevision(tx, node.ID)
	})
	if errors.Is(err, errProtectedAddress) {
		fail(c, http.StatusConflict, "PROTECTED_ADDRESS", "所选 IP 命中受保护地址、活跃资产或已有迁移租约，拒绝占用")
		return
	}
	if err != nil {
		fail(c, http.StatusBadRequest, "INVALID_LEASE", err.Error())
		return
	}
	if a.agents != nil {
		_ = a.agents.SendDarkIPApply(node.ID)
	}
	if a.steering != nil {
		a.steering.Notify()
	}
	a.reconcileDomainBGPPeers(dID)
	views := a.presentDarkIPLeases(db, createdLeases)
	setAuditChange(c, "dark_ip_leases", node.ID, nil, gin.H{"domain_id": dID, "count": len(views), "mode": mode})
	if a.hub != nil {
		for _, v := range views {
			a.hub.Broadcast("steering.lease", gin.H{"kind": "dark_ip", "id": v.ID, "network_domain_id": dID, "status": v.Status})
		}
	}
	if len(views) == 1 {
		created(c, views[0])
		return
	}
	created(c, gin.H{"items": views, "count": len(views)})
}

func enqueueDarkIPDeviceWebhook(tx *gorm.DB, dev store.NetworkDevice, lease store.DarkIPLease, pair steering.DeviceCommandPair, kind string, now time.Time) error {
	_ = steering.SupersedePending(tx, steering.ConnectorTypeNetDevice, dev.ID, lease.ID)
	noticeType := "honeynet.darkip.apply"
	cmds := pair.ApplyCommands
	digest := pair.ApplyDigest
	if kind == steering.DeliveryDarkIPRollback {
		noticeType = "honeynet.darkip.rollback"
		cmds = pair.RollbackCommands
		digest = pair.RollbackDigest
	}
	key := fmt.Sprintf("%s|%s|%s|%d", kind, dev.ID, lease.ID, lease.Revision)
	idem := stableUUID("steering-delivery", key)
	payload := steering.BuildNoticePayload(noticeType, idem, now, map[string]any{
		"device_id":         dev.ID,
		"lease_id":          lease.ID,
		"network_domain_id": store.EffectiveDomainID(lease.DomainID),
		"vendor":            dev.Vendor,
		"mode":              lease.Mode,
		"dark_ip":           lease.DarkIP,
		"next_hop_ip":       lease.NextHopIP,
		"commands":          cmds,
		"command_digest":    digest,
	})
	return steering.Enqueue(tx, store.SteeringDelivery{
		Kind:           kind,
		ConnectorType:  steering.ConnectorTypeNetDevice,
		ConnectorID:    dev.ID,
		ConnectorName:  dev.Name,
		LeaseID:        lease.ID,
		LeaseRevision:  lease.Revision,
		IdempotencyKey: idem,
		Payload:        payload,
		NextAttempt:    now,
	})
}

func (a *API) renderLeaseCommandPair(tx *gorm.DB, lease store.DarkIPLease, vendorOverride string) (steering.DeviceCommandPair, *store.NetworkDevice, error) {
	vendor := strings.ToLower(strings.TrimSpace(vendorOverride))
	var devPtr *store.NetworkDevice
	meta := steering.DeviceMeta{}
	if lease.DeviceID != nil && *lease.DeviceID != "" {
		var dev store.NetworkDevice
		if err := tx.First(&dev, "id = ?", *lease.DeviceID).Error; err == nil {
			devPtr = &dev
			meta = decodeDeviceMeta(dev.DeviceMeta)
			if vendor == "" {
				vendor = dev.Vendor
			}
		}
	}
	if vendor == "" {
		vendor = steering.VendorLinuxPBR
	}
	// Reset vendor-specific default ACL ID when previewing across vendors!
	if devPtr != nil && vendor != devPtr.Vendor {
		meta.ACLID = ""
	}
	guard, _, err := a.buildDomainProtectedSet(tx, store.EffectiveDomainID(lease.DomainID), lease.ID)
	if err != nil {
		return steering.DeviceCommandPair{}, devPtr, err
	}
	pair, err := steering.RenderDeviceCommands(steering.DeviceRenderInput{
		LeaseID:   lease.ID,
		Vendor:    vendor,
		Mode:      lease.Mode,
		DarkIP:    lease.DarkIP,
		NextHopIP: lease.NextHopIP,
		Meta:      meta,
		Guard:     guard,
	})
	return pair, devPtr, err
}

func (a *API) getDarkIPLeaseCommands(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	db := a.db.WithContext(c.Request.Context())
	var lease store.DarkIPLease
	if err := db.First(&lease, "id = ?", c.Param("id")).Error; err != nil {
		fail(c, http.StatusNotFound, "LEASE_NOT_FOUND", "空闲 IP 迁移租约不存在")
		return
	}
	pair, _, err := a.renderLeaseCommandPair(db, lease, c.Query("vendor"))
	if err != nil {
		fail(c, http.StatusConflict, "RENDER_BLOCKED", err.Error())
		return
	}
	ok(c, gin.H{
		"lease_id":               lease.ID,
		"vendor":                 pair.Vendor,
		"mode":                   pair.Mode,
		"apply_commands":         pair.ApplyCommands,
		"rollback_commands":      pair.RollbackCommands,
		"apply_digest":           pair.ApplyDigest,
		"rollback_digest":        pair.RollbackDigest,
		"protected_bypass_count": pair.ProtectedBypassCount,
	})
}

func (a *API) recordDarkIPDeviceReceipt(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	id := c.Param("id")
	var in struct {
		Action string `json:"action"`
		Digest string `json:"digest"`
		Vendor string `json:"vendor"`
		Note   string `json:"note"`
	}
	if !decodeStrictJSON(c.Request.Body, &in) {
		fail(c, http.StatusBadRequest, "INVALID_RECEIPT", "执行回执格式有误")
		return
	}
	action := strings.ToLower(strings.TrimSpace(in.Action))
	if action != "applied" && action != "rolled_back" {
		fail(c, http.StatusBadRequest, "INVALID_RECEIPT", "回执动作仅支持 applied 或 rolled_back")
		return
	}
	note := strings.TrimSpace(in.Note)
	if len([]rune(note)) > 512 {
		fail(c, http.StatusBadRequest, "INVALID_RECEIPT", "回执备注不能超过 512 个字符")
		return
	}

	now := time.Now().UTC().Truncate(time.Millisecond)
	db := a.db.WithContext(c.Request.Context())
	var lease store.DarkIPLease
	err := db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&lease, "id = ?", id).Error; err != nil {
			return err
		}
		pair, _, renderErr := a.renderLeaseCommandPair(tx, lease, in.Vendor)
		if renderErr != nil {
			return renderErr
		}
		wantDigest := pair.ApplyDigest
		nextDeviceStatus := "applied"
		if action == "rolled_back" {
			wantDigest = pair.RollbackDigest
			nextDeviceStatus = "rolled_back"
		}
		presented := strings.ToLower(strings.TrimSpace(in.Digest))
		if len(presented) != 64 || subtle.ConstantTimeCompare([]byte(presented), []byte(wantDigest)) != 1 {
			return errDigestMismatch
		}

		updates := map[string]any{
			"apply_digest":          pair.ApplyDigest,
			"rollback_digest":       pair.RollbackDigest,
			"device_receipt_status": nextDeviceStatus,
			"device_receipt_at":     now,
			"device_receipt_by":     currentUser(c).ID,
			"device_receipt_note":   note,
			"revision":              lease.Revision + 1,
		}
		if action == "applied" && lease.Status == "candidate" && lease.NodeSyncStatus == "synced" {
			updates["status"] = "active"
		}
		if err := tx.Model(&lease).Updates(updates).Error; err != nil {
			return err
		}
		return tx.First(&lease, "id = ?", id).Error
	})
	if errors.Is(err, gorm.ErrRecordNotFound) {
		fail(c, http.StatusNotFound, "LEASE_NOT_FOUND", "空闲 IP 迁移租约不存在")
		return
	}
	if errors.Is(err, errDigestMismatch) {
		fail(c, http.StatusConflict, "DIGEST_MISMATCH", "命令摘要与当前受保护策略生成的最新配置不匹配，请重新获取命令后核对")
		return
	}
	if err != nil {
		fail(c, http.StatusConflict, "RECEIPT_REJECTED", err.Error())
		return
	}
	views := a.presentDarkIPLeases(db, []store.DarkIPLease{lease})
	a.reconcileDomainBGPPeers(views[0].DomainID)
	setAuditChange(c, "dark_ip_receipt", id, nil, gin.H{"action": action, "digest": in.Digest, "status": lease.Status})
	if a.hub != nil {
		a.hub.Broadcast("steering.lease", gin.H{"kind": "dark_ip", "id": id, "network_domain_id": views[0].DomainID, "status": lease.Status})
	}
	ok(c, views[0])
}

func (a *API) revokeDarkIPLease(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	id := c.Param("id")
	var in struct {
		Reason string `json:"reason"`
	}
	if c.Request.ContentLength > 0 && !decodeStrictJSON(c.Request.Body, &in) {
		fail(c, http.StatusBadRequest, "INVALID_ARGUMENT", "撤销请求格式错误")
		return
	}
	reason := strings.TrimSpace(in.Reason)
	if reason == "" {
		reason = "人工撤销迁移租约"
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	db := a.db.WithContext(c.Request.Context())
	var lease store.DarkIPLease
	err := db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&lease, "id = ?", id).Error; err != nil {
			return err
		}
		if lease.Status == "revoked" || lease.Status == "conflict_yielded" {
			return nil
		}
		pair, dev, _ := a.renderLeaseCommandPair(tx, lease, "")
		devReceipt := lease.DeviceReceiptStatus
		if devReceipt == "applied" {
			devReceipt = "rollback_pending"
		}
		if err := tx.Model(&lease).Updates(map[string]any{
			"status":                "revoked",
			"active_slot":           nil,
			"device_receipt_status": devReceipt,
			"yield_reason":          reason,
			"revision":              lease.Revision + 1,
		}).Error; err != nil {
			return err
		}
		_ = tx.First(&lease, "id = ?", id).Error
		if dev != nil && dev.Enabled && dev.ConnectorMode == "webhook" && pair.RollbackCommands != "" {
			if qErr := enqueueDarkIPDeviceWebhook(tx, *dev, lease, pair, steering.DeliveryDarkIPRollback, now); qErr != nil {
				return qErr
			}
		}
		return store.AdvanceDarkIPRevision(tx, lease.TargetNodeID)
	})
	if errors.Is(err, gorm.ErrRecordNotFound) {
		fail(c, http.StatusNotFound, "LEASE_NOT_FOUND", "空闲 IP 迁移租约不存在")
		return
	}
	if err != nil {
		fail(c, http.StatusInternalServerError, "REVOKE_FAILED", "撤销空闲 IP 租约失败")
		return
	}
	if a.agents != nil {
		_ = a.agents.SendDarkIPApply(lease.TargetNodeID)
	}
	if a.steering != nil {
		a.steering.Notify()
	}
	a.reconcileDomainBGPPeers(store.EffectiveDomainID(lease.DomainID))
	views := a.presentDarkIPLeases(db, []store.DarkIPLease{lease})
	setAuditChange(c, "dark_ip_lease", id, nil, gin.H{"status": lease.Status, "reason": reason})
	if a.hub != nil {
		a.hub.Broadcast("steering.lease", gin.H{"kind": "dark_ip", "id": id, "network_domain_id": views[0].DomainID, "status": lease.Status})
	}
	ok(c, views[0])
}

func (a *API) onSteeringDeliveryUpdated(delivery store.SteeringDelivery) {
	if delivery.ConnectorType == steering.ConnectorTypeNetDevice && delivery.LeaseID != "" && delivery.Status == "sent" {
		now := time.Now().UTC().Truncate(time.Millisecond)
		_ = a.db.Transaction(func(tx *gorm.DB) error {
			var lease store.DarkIPLease
			if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&lease, "id = ?", delivery.LeaseID).Error; err != nil {
				return nil
			}
			updates := map[string]any{"device_receipt_at": now}
			switch delivery.Kind {
			case steering.DeliveryDarkIPApply:
				if lease.ActiveSlot != nil {
					updates["device_receipt_status"] = "applied"
					if lease.Status == "candidate" && lease.NodeSyncStatus == "synced" {
						updates["status"] = "active"
					}
				}
			case steering.DeliveryDarkIPRollback:
				updates["device_receipt_status"] = "rolled_back"
			}
			return tx.Model(&lease).Updates(updates).Error
		})
	}
	if a.hub != nil {
		a.hub.Broadcast("steering.status", gin.H{"kind": "delivery", "id": delivery.ID, "status": delivery.Status})
	}
}
