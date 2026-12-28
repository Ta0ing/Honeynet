package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/alerting"
	"github.com/honeynet/honeynet/internal/cryptoenv"
	"github.com/honeynet/honeynet/internal/steering"
	steeringbgp "github.com/honeynet/honeynet/internal/steering/bgp"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/datatypes"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func (a *API) ensureBGPManager() *steeringbgp.Manager {
	a.bgpInit.Do(func() {
		if a.bgp == nil {
			a.bgp = steeringbgp.NewManager(func(snap steeringbgp.StatusSnapshot) {
				if a.hub != nil {
					a.hub.Broadcast("bgp.status", gin.H{
						"peer_id":                snap.PeerID,
						"name":                   snap.Name,
						"network_domain_id":      store.EffectiveDomainID(snap.DomainID),
						"peer_ip":                snap.PeerIP,
						"peer_asn":               snap.PeerASN,
						"ebgp_multihop_ttl":      snap.EBGPMultihopTTL,
						"md5_enforced":           snap.MD5Enforced,
						"md5_unsupported_reason": snap.MD5UnsupportedReason,
						"session_state":          snap.SessionState,
						"announced_count":        snap.AnnouncedCount,
						"last_error":             snap.LastError,
						"observed_at":            snap.ObservedAt,
					})
				}
			})
		}
	})
	return a.bgp
}

func (a *API) encryptBGPPassword(plain string) (string, error) {
	if plain == "" || cryptoenv.IsEncrypted(plain) {
		return plain, nil
	}
	key, hasKey := a.envelopeKey()
	if !hasKey {
		return plain, nil
	}
	return cryptoenv.Encrypt(key, plain)
}

func (a *API) decryptBGPPassword(stored string) (string, error) {
	if stored == "" || !cryptoenv.IsEncrypted(stored) {
		return stored, nil
	}
	key, hasKey := a.envelopeKey()
	if !hasKey {
		return "", errors.New("missing envelope key for encrypted BGP MD5 password")
	}
	return cryptoenv.Decrypt(key, stored)
}

func (a *API) startBGP(ctx context.Context) {
	mgr := a.ensureBGPManager()
	mgr.Start(ctx)
	if a.db == nil {
		return
	}
	var peers []store.BGPPeer
	if err := a.db.Order("created_at ASC").Find(&peers).Error; err != nil {
		return
	}
	for _, peer := range peers {
		cfg, ok := a.parseStoredBGPPeerConfig(peer)
		if !ok {
			continue
		}
		var routes []steeringbgp.HostRoute
		if peer.Enabled && peer.AutoAnnounceDarkIPs {
			routes = a.computePeerDesiredRoutes(a.db, peer)
		}
		mgr.UpsertPeer(cfg, routes)
	}
}

func (a *API) parseStoredBGPPeerConfig(peer store.BGPPeer) (steeringbgp.PeerConfig, bool) {
	peerIP, err1 := netip.ParseAddr(strings.TrimSpace(peer.PeerIP))
	routerID, err2 := netip.ParseAddr(strings.TrimSpace(peer.RouterID))
	if err1 != nil || err2 != nil || peerIP.Is4In6() || (!peerIP.Is4() && !peerIP.Is6()) || !routerID.Is4() || routerID.Is4In6() {
		return steeringbgp.PeerConfig{}, false
	}
	md5Plain, decErr := a.decryptBGPPassword(peer.MD5Password)
	if decErr != nil {
		// Fail closed: never feed raw enc:v1:... ciphertext into TCP-MD5 sockopts.
		return steeringbgp.PeerConfig{}, false
	}
	var commStrings []string
	if len(peer.Communities) > 0 {
		_ = json.Unmarshal(peer.Communities, &commStrings)
	}
	comms := make([]uint32, 0, len(commStrings))
	for _, s := range commStrings {
		if c, err := steeringbgp.ParseCommunity(s); err == nil {
			comms = append(comms, c)
		}
	}
	return steeringbgp.PeerConfig{
		ID:               peer.ID,
		Name:             peer.Name,
		DomainID:         store.EffectiveDomainID(peer.DomainID),
		Enabled:          peer.Enabled,
		PeerIP:           peerIP,
		PeerPort:         peer.PeerPort,
		PeerASN:          peer.PeerASN,
		LocalASN:         peer.LocalASN,
		RouterID:         routerID,
		HoldTimeSeconds:  peer.HoldTimeSeconds,
		KeepaliveSeconds: peer.KeepaliveSeconds,
		EBGPMultihopTTL:  peer.EBGPMultihopTTL,
		Communities:      comms,
		LocalPref:        peer.LocalPref,
		MD5Password:      md5Plain,
	}, true
}

// computePeerDesiredRoutes derives fail-safe single-host (/32 IPv4 and /128 IPv6)
// routes from active Dark-IP leases in the peer's network domain, double-checking
// domain guardrails.
func (a *API) computePeerDesiredRoutes(db *gorm.DB, peer store.BGPPeer) []steeringbgp.HostRoute {
	if db == nil {
		return nil
	}
	dID := store.EffectiveDomainID(peer.DomainID)
	guard, _, gErr := a.buildDomainProtectedSet(db, dID, "")
	var leases []store.DarkIPLease
	if err := db.Where("domain_id = ? AND status = ? AND active_slot IS NOT NULL", dID, "active").
		Order("created_at ASC, id ASC").Find(&leases).Error; err != nil {
		return nil
	}
	peerAddr, _ := netip.ParseAddr(strings.TrimSpace(peer.PeerIP))
	explicitNH, hasExplicitNH := netip.ParseAddr(strings.TrimSpace(peer.ExplicitNextHop))
	routerID, hasRouterID := netip.ParseAddr(strings.TrimSpace(peer.RouterID))

	routes := make([]steeringbgp.HostRoute, 0, len(leases))
	seen := map[netip.Prefix]bool{}
	for _, lease := range leases {
		addr, err := netip.ParseAddr(strings.TrimSpace(lease.DarkIP))
		if err != nil || addr.Is4In6() || (!addr.Is4() && !addr.Is6()) || addr == peerAddr {
			continue
		}
		// Guardrail check excluding this lease's own active slot.
		if gErr == nil && guard != nil {
			leaseGuard, _, lgErr := a.buildDomainProtectedSet(db, dID, lease.ID)
			if lgErr == nil && leaseGuard != nil {
				if blocked, _ := leaseGuard.CheckDarkIP(addr); blocked {
					continue
				}
			}
		}
		bits := 32
		if addr.Is6() {
			bits = 128
		}
		pfx := netip.PrefixFrom(addr, bits)
		if steeringbgp.ValidateHostRoutePrefix(pfx) != nil || seen[pfx] {
			continue
		}
		var nh netip.Addr
		if addr.Is4() {
			switch peer.NextHopMode {
			case "explicit":
				if hasExplicitNH == nil && explicitNH.Is4() && !explicitNH.Is4In6() {
					nh = explicitNH
				}
			case "self":
				if hasRouterID == nil && routerID.Is4() {
					nh = routerID
				}
			default: // "node_ip"
				if parsedNH, nhErr := netip.ParseAddr(strings.TrimSpace(lease.NextHopIP)); nhErr == nil && parsedNH.Is4() && !parsedNH.Is4In6() {
					nh = parsedNH
				} else if hasRouterID == nil && routerID.Is4() {
					nh = routerID
				}
			}
		} else {
			switch peer.NextHopMode {
			case "explicit":
				if hasExplicitNH == nil && explicitNH.Is6() && !explicitNH.Is4In6() {
					nh = explicitNH
				}
			case "self":
				if hasExplicitNH == nil && explicitNH.Is6() && !explicitNH.Is4In6() {
					nh = explicitNH
				} else if parsedNH, nhErr := netip.ParseAddr(strings.TrimSpace(lease.NextHopIP)); nhErr == nil && parsedNH.Is6() && !parsedNH.Is4In6() {
					nh = parsedNH
				}
			default: // "node_ip"
				if parsedNH, nhErr := netip.ParseAddr(strings.TrimSpace(lease.NextHopIP)); nhErr == nil && parsedNH.Is6() && !parsedNH.Is4In6() {
					nh = parsedNH
				} else if hasExplicitNH == nil && explicitNH.Is6() && !explicitNH.Is4In6() {
					nh = explicitNH
				}
			}
		}
		if !nh.IsValid() || nh.Is4In6() || nh.IsUnspecified() || nh.IsMulticast() || nh.Is4() != addr.Is4() {
			continue
		}
		seen[pfx] = true
		routes = append(routes, steeringbgp.HostRoute{Prefix: pfx, NextHop: nh})
	}
	return routes
}

// reconcileDomainBGPPeers synchronizes all auto-announcing BGP peers in domainID
// whenever a Dark-IP lease becomes active, expires, yields on conflict, or revokes.
func (a *API) reconcileDomainBGPPeers(domainID string) {
	if a.db == nil {
		return
	}
	if a.ha != nil && !a.ha.IsLeader(haLeaseKeyBGP) {
		return
	}
	dID := store.EffectiveDomainID(domainID)
	var peers []store.BGPPeer
	if err := a.db.Where("domain_id = ? AND enabled = ? AND auto_announce_dark_ips = ?", dID, true, true).Find(&peers).Error; err != nil {
		return
	}
	if len(peers) == 0 {
		return
	}
	mgr := a.ensureBGPManager()
	for _, peer := range peers {
		routes := a.computePeerDesiredRoutes(a.db, peer)
		if _, exists := mgr.Status(peer.ID); !exists {
			if cfg, ok := a.parseStoredBGPPeerConfig(peer); ok {
				mgr.UpsertPeer(cfg, routes)
			}
			continue
		}
		_, _, _, _ = mgr.SyncPeer(peer.ID, routes, false)
	}
}

func (a *API) bgpRoutes(st *gin.RouterGroup) {
	bg := st.Group("/bgp")
	bg.GET("/peers", a.listBGPPeers)
	bg.POST("/peers", requireRoles("admin"), limitRequestBody(32<<10), a.createBGPPeer)
	bg.PUT("/peers/:id", requireRoles("admin"), limitRequestBody(32<<10), a.updateBGPPeer)
	bg.DELETE("/peers/:id", requireRoles("admin"), a.deleteBGPPeer)
	bg.POST("/peers/:id/resync", requireRoles("admin", "operator"), a.resyncBGPPeer)
	bg.POST("/peers/:id/withdraw-all", requireRoles("admin", "operator"), limitRequestBody(8<<10), a.withdrawAllBGPPeer)
}

func (a *API) presentBGPPeer(item store.BGPPeer, domainName string) gin.H {
	dID := store.EffectiveDomainID(item.DomainID)
	if domainName == "" {
		domainName = store.DefaultNetworkDomainName
	}
	var comms []string
	if len(item.Communities) > 0 {
		_ = json.Unmarshal(item.Communities, &comms)
	}
	if comms == nil {
		comms = []string{}
	}
	hasMD5 := item.MD5Password != ""
	maskedMD5 := ""
	if hasMD5 {
		maskedMD5 = alerting.Mask
	}

	sessionState := steeringbgp.StateDisabled
	if item.Enabled {
		sessionState = steeringbgp.StateIdle
	}
	announcedCount := 0
	announcedPrefixes := []string{}
	var uptime int64
	var lastKA any
	lastErr := ""
	md5Enforced := false
	md5UnsupportedReason := ""
	if md5Plain, decErr := a.decryptBGPPassword(item.MD5Password); decErr != nil {
		md5UnsupportedReason = "BGP MD5 密钥解密失败"
	} else {
		md5UnsupportedReason = steeringbgp.MD5UnsupportedReason(md5Plain)
	}
	warnings := []string{}

	if a.bgp != nil {
		if snap, ok := a.bgp.Status(item.ID); ok {
			sessionState = snap.SessionState
			announcedCount = snap.AnnouncedCount
			if snap.AnnouncedPrefixes != nil {
				announcedPrefixes = snap.AnnouncedPrefixes
			}
			uptime = snap.UptimeSeconds
			if snap.LastKeepaliveAt != nil {
				lastKA = snap.LastKeepaliveAt
			}
			lastErr = snap.LastError
			md5Enforced = snap.MD5Enforced
			if snap.MD5UnsupportedReason != "" {
				md5UnsupportedReason = snap.MD5UnsupportedReason
			} else if md5Enforced {
				md5UnsupportedReason = ""
			}
			if len(snap.Warnings) > 0 {
				warnings = append(warnings, snap.Warnings...)
			}
		}
	}
	if md5UnsupportedReason != "" && !slices.Contains(warnings, md5UnsupportedReason) {
		warnings = append(warnings, md5UnsupportedReason)
	}

	return gin.H{
		"id":                     item.ID,
		"name":                   item.Name,
		"network_domain_id":      dID,
		"network_domain_name":    domainName,
		"enabled":                item.Enabled,
		"peer_ip":                item.PeerIP,
		"peer_port":              item.PeerPort,
		"peer_asn":               item.PeerASN,
		"local_asn":              item.LocalASN,
		"router_id":              item.RouterID,
		"next_hop_mode":          item.NextHopMode,
		"explicit_next_hop":      item.ExplicitNextHop,
		"hold_time_seconds":      item.HoldTimeSeconds,
		"keepalive_seconds":      item.KeepaliveSeconds,
		"ebgp_multihop_ttl":      item.EBGPMultihopTTL,
		"communities":            comms,
		"local_pref":             item.LocalPref,
		"has_md5_password":       hasMD5,
		"md5_password":           maskedMD5,
		"md5_enforced":           md5Enforced,
		"md5_unsupported_reason": md5UnsupportedReason,
		"warnings":               warnings,
		"auto_announce_dark_ips": item.AutoAnnounceDarkIPs,
		"session_state":          sessionState,
		"announced_count":        announcedCount,
		"announced_prefixes":     announcedPrefixes,
		"uptime_seconds":         uptime,
		"last_keepalive_at":      lastKA,
		"last_error":             lastErr,
		"revision":               item.Revision,
		"created_at":             item.CreatedAt,
		"updated_at":             item.UpdatedAt,
	}
}

type bgpPeerInput struct {
	Name                string   `json:"name"`
	NetworkDomainID     string   `json:"network_domain_id"`
	DomainID            string   `json:"domain_id"`
	Enabled             *bool    `json:"enabled"`
	PeerIP              string   `json:"peer_ip"`
	PeerPort            *int     `json:"peer_port"`
	PeerASN             uint32   `json:"peer_asn"`
	LocalASN            uint32   `json:"local_asn"`
	RouterID            string   `json:"router_id"`
	NextHopMode         string   `json:"next_hop_mode"`
	ExplicitNextHop     *string  `json:"explicit_next_hop"`
	HoldTimeSeconds     *int     `json:"hold_time_seconds"`
	KeepaliveSeconds    *int     `json:"keepalive_seconds"`
	EBGPMultihopTTL     *int     `json:"ebgp_multihop_ttl"`
	Communities         []string `json:"communities"`
	LocalPref           *uint32  `json:"local_pref"`
	MD5Password         *string  `json:"md5_password"`
	AutoAnnounceDarkIPs *bool    `json:"auto_announce_dark_ips"`
	Revision            int64    `json:"revision"`
}

func validateBGPPeerFields(peer *store.BGPPeer, rawCommunities []string, hasCommunities bool) error {
	peer.Name = strings.TrimSpace(peer.Name)
	if peer.Name == "" || utf8.RuneCountInString(peer.Name) > 128 || strings.IndexFunc(peer.Name, unicode.IsControl) >= 0 {
		return errors.New("BGP 对等体名称须为 1-128 个有效字符")
	}
	peerAddr, err := netip.ParseAddr(strings.TrimSpace(peer.PeerIP))
	if err != nil || (!peerAddr.Is4() && !peerAddr.Is6()) || peerAddr.Is4In6() || peerAddr.IsUnspecified() || peerAddr.IsMulticast() || peerAddr.Zone() != "" {
		return errors.New("peer_ip 须为有效的 IPv4 或 IPv6 单播地址")
	}
	peer.PeerIP = peerAddr.String()
	if peer.PeerPort <= 0 {
		peer.PeerPort = 179
	}
	if peer.PeerPort < 1 || peer.PeerPort > 65535 {
		return errors.New("peer_port 须在 1-65535 之间")
	}
	if peer.PeerASN == 0 || peer.LocalASN == 0 {
		return errors.New("local_asn 与 peer_asn 必须大于 0")
	}
	routerAddr, err := netip.ParseAddr(strings.TrimSpace(peer.RouterID))
	if err != nil || !routerAddr.Is4() || routerAddr.Is4In6() || routerAddr.IsUnspecified() || routerAddr.IsMulticast() {
		return errors.New("router_id 须为有效的 4 字节 IPv4 标识")
	}
	peer.RouterID = routerAddr.String()

	peer.NextHopMode = strings.ToLower(strings.TrimSpace(peer.NextHopMode))
	if peer.NextHopMode == "" {
		peer.NextHopMode = "node_ip"
	}
	switch peer.NextHopMode {
	case "node_ip", "self":
	case "explicit":
		nh, nhErr := netip.ParseAddr(strings.TrimSpace(peer.ExplicitNextHop))
		if nhErr != nil || (!nh.Is4() && !nh.Is6()) || nh.Is4In6() || nh.IsUnspecified() || nh.IsMulticast() || nh.Zone() != "" {
			return errors.New("explicit 模式下必须提供有效的 IPv4 或 IPv6 explicit_next_hop")
		}
		peer.ExplicitNextHop = nh.String()
	default:
		return errors.New("next_hop_mode 仅支持 node_ip、explicit 或 self")
	}

	if peer.HoldTimeSeconds == 0 {
		peer.HoldTimeSeconds = 90
	}
	if peer.HoldTimeSeconds < 3 || peer.HoldTimeSeconds > 3600 {
		return errors.New("hold_time_seconds 须在 3 至 3600 秒之间")
	}
	if peer.KeepaliveSeconds <= 0 {
		peer.KeepaliveSeconds = max(1, peer.HoldTimeSeconds/3)
	}
	if peer.KeepaliveSeconds >= peer.HoldTimeSeconds {
		return errors.New("keepalive_seconds 必须小于 hold_time_seconds")
	}
	if peer.EBGPMultihopTTL <= 0 {
		peer.EBGPMultihopTTL = 1
	}
	if peer.EBGPMultihopTTL > 255 {
		return errors.New("ebgp_multihop_ttl 不能超过 255")
	}
	if peer.LocalPref == 0 {
		peer.LocalPref = 200
	}
	if len(peer.MD5Password) > 256 {
		return errors.New("md5_password 长度不能超过 256 字节")
	}
	if hasCommunities {
		normalized := make([]string, 0, len(rawCommunities))
		for _, c := range rawCommunities {
			c = strings.TrimSpace(c)
			if c == "" {
				continue
			}
			parsed, cErr := steeringbgp.ParseCommunity(c)
			if cErr != nil {
				return cErr
			}
			formatted := steeringbgp.FormatCommunity(parsed)
			if !slices.Contains(normalized, formatted) {
				normalized = append(normalized, formatted)
			}
		}
		if len(normalized) > 32 {
			return errors.New("communities 最多允许配置 32 项")
		}
		encoded, _ := json.Marshal(normalized)
		peer.Communities = datatypes.JSON(encoded)
	} else if len(peer.Communities) == 0 {
		peer.Communities = datatypes.JSON(`[]`)
	}
	return nil
}

func (a *API) listBGPPeers(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	db := a.db.WithContext(c.Request.Context())
	q := db.Model(&store.BGPPeer{})
	if dID := queryDomainFilter(c); dID != "" {
		q = q.Where("domain_id = ?", dID)
	}
	if en := strings.TrimSpace(c.Query("enabled")); en == "true" || en == "false" {
		q = q.Where("enabled = ?", en == "true")
	}
	var items []store.BGPPeer
	if err := q.Order("created_at DESC, id DESC").Find(&items).Error; err != nil {
		fail(c, http.StatusServiceUnavailable, "STEERING_UNAVAILABLE", "BGP 对等体列表暂不可用")
		return
	}
	domainNames := loadDomainNames(db)
	views := make([]gin.H, len(items))
	for i, it := range items {
		views[i] = a.presentBGPPeer(it, domainNames[store.EffectiveDomainID(it.DomainID)])
	}
	ok(c, gin.H{"items": views, "total": len(views)})
}

func (a *API) createBGPPeer(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	var in bgpPeerInput
	if !decodeStrictJSON(c.Request.Body, &in) {
		fail(c, http.StatusBadRequest, "INVALID_BGP_CONFIG", "BGP 对等体请求格式无效或包含未知字段")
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

	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	autoAnnounce := true
	if in.AutoAnnounceDarkIPs != nil {
		autoAnnounce = *in.AutoAnnounceDarkIPs
	}
	peerPort := 179
	if in.PeerPort != nil {
		peerPort = *in.PeerPort
	}
	holdSec := 90
	if in.HoldTimeSeconds != nil {
		holdSec = *in.HoldTimeSeconds
	}
	kaSec := 0
	if in.KeepaliveSeconds != nil {
		kaSec = *in.KeepaliveSeconds
	}
	ttl := 1
	if in.EBGPMultihopTTL != nil {
		ttl = *in.EBGPMultihopTTL
	}
	localPref := uint32(200)
	if in.LocalPref != nil {
		localPref = *in.LocalPref
	}
	explicitNH := ""
	if in.ExplicitNextHop != nil {
		explicitNH = *in.ExplicitNextHop
	}
	md5 := ""
	if in.MD5Password != nil && *in.MD5Password != alerting.Mask {
		md5 = *in.MD5Password
	}
	routerID := strings.TrimSpace(in.RouterID)
	if routerID == "" {
		routerID = "192.0.2.1"
	}

	item := store.BGPPeer{
		Base:                store.NewBase(),
		Name:                in.Name,
		DomainID:            dID,
		Enabled:             enabled,
		PeerIP:              in.PeerIP,
		PeerPort:            peerPort,
		PeerASN:             in.PeerASN,
		LocalASN:            in.LocalASN,
		RouterID:            routerID,
		NextHopMode:         in.NextHopMode,
		ExplicitNextHop:     explicitNH,
		HoldTimeSeconds:     holdSec,
		KeepaliveSeconds:    kaSec,
		EBGPMultihopTTL:     ttl,
		LocalPref:           localPref,
		MD5Password:         md5,
		AutoAnnounceDarkIPs: autoAnnounce,
		Revision:            1,
	}
	if err := validateBGPPeerFields(&item, in.Communities, true); err != nil {
		fail(c, http.StatusBadRequest, "INVALID_BGP_CONFIG", err.Error())
		return
	}

	// Ensure peer_ip is not currently leased as an active Dark-IP!
	var conflictDark int64
	if db.Model(&store.DarkIPLease{}).Where("dark_ip = ? AND active_slot IS NOT NULL", item.PeerIP).Count(&conflictDark).Error == nil && conflictDark > 0 {
		fail(c, http.StatusConflict, "PROTECTED_ADDRESS", "BGP 对等体地址不能与活跃空闲 IP 迁移租约重叠")
		return
	}
	var dupPeer int64
	if db.Model(&store.BGPPeer{}).Where("domain_id = ? AND peer_ip = ? AND peer_port = ?", dID, item.PeerIP, item.PeerPort).Count(&dupPeer).Error == nil && dupPeer > 0 {
		fail(c, http.StatusConflict, "BGP_PEER_EXISTS", "当前网络域已存在相同地址与端口的 BGP 对等体")
		return
	}

	encMD5, encErr := a.encryptBGPPassword(item.MD5Password)
	if encErr != nil {
		fail(c, http.StatusInternalServerError, "ENCRYPT_FAILED", "加密 BGP MD5 密钥失败")
		return
	}
	item.MD5Password = encMD5

	if err := db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(&item).Error; err != nil {
			return err
		}
		if !enabled {
			if err := tx.Model(&item).Update("enabled", false).Error; err != nil {
				return err
			}
		}
		if !autoAnnounce {
			if err := tx.Model(&item).Update("auto_announce_dark_ips", false).Error; err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		fail(c, http.StatusInternalServerError, "CREATE_FAILED", "创建 BGP 对等体失败")
		return
	}

	mgr := a.ensureBGPManager()
	if cfg, ok := a.parseStoredBGPPeerConfig(item); ok {
		var routes []steeringbgp.HostRoute
		if item.Enabled && item.AutoAnnounceDarkIPs {
			routes = a.computePeerDesiredRoutes(db, item)
		}
		mgr.UpsertPeer(cfg, routes)
	}

	setAuditChange(c, "bgp_peer", item.ID, nil, gin.H{"domain_id": dID, "peer_ip": item.PeerIP, "peer_asn": item.PeerASN, "enabled": item.Enabled})
	created(c, a.presentBGPPeer(item, loadDomainNames(db)[dID]))
}

func (a *API) updateBGPPeer(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	id := c.Param("id")
	var in bgpPeerInput
	if !decodeStrictJSON(c.Request.Body, &in) || in.Revision < 1 {
		fail(c, http.StatusBadRequest, "INVALID_BGP_CONFIG", "请核对 BGP 对等体字段及版本号 (revision)")
		return
	}
	db := a.db.WithContext(c.Request.Context()).Session(&gorm.Session{Logger: logger.Discard})
	var item store.BGPPeer
	if err := db.First(&item, "id = ?", id).Error; err != nil {
		fail(c, http.StatusNotFound, "BGP_PEER_NOT_FOUND", "BGP 对等体不存在")
		return
	}
	if item.Revision != in.Revision {
		fail(c, http.StatusConflict, "REVISION_CONFLICT", "BGP 对等体配置已变更，请刷新后重试")
		return
	}
	plainMD5, decErr := a.decryptBGPPassword(item.MD5Password)
	if decErr != nil {
		fail(c, http.StatusInternalServerError, "DECRYPT_FAILED", "解密现有 BGP MD5 密钥失败")
		return
	}
	item.MD5Password = plainMD5

	candidate := item
	if strings.TrimSpace(in.Name) != "" {
		candidate.Name = in.Name
	}
	dID := in.NetworkDomainID
	if dID == "" {
		dID = in.DomainID
	}
	if dID != "" {
		dID = store.EffectiveDomainID(dID)
		if !domainExists(db, dID) {
			fail(c, http.StatusNotFound, "DOMAIN_NOT_FOUND", "所属网络域不存在")
			return
		}
		candidate.DomainID = dID
	}
	if in.Enabled != nil {
		candidate.Enabled = *in.Enabled
	}
	if strings.TrimSpace(in.PeerIP) != "" {
		candidate.PeerIP = in.PeerIP
	}
	if in.PeerPort != nil {
		candidate.PeerPort = *in.PeerPort
	}
	if in.PeerASN > 0 {
		candidate.PeerASN = in.PeerASN
	}
	if in.LocalASN > 0 {
		candidate.LocalASN = in.LocalASN
	}
	if strings.TrimSpace(in.RouterID) != "" {
		candidate.RouterID = in.RouterID
	}
	if strings.TrimSpace(in.NextHopMode) != "" {
		candidate.NextHopMode = in.NextHopMode
	}
	if in.ExplicitNextHop != nil {
		candidate.ExplicitNextHop = *in.ExplicitNextHop
	}
	if in.HoldTimeSeconds != nil {
		candidate.HoldTimeSeconds = *in.HoldTimeSeconds
	}
	if in.KeepaliveSeconds != nil {
		candidate.KeepaliveSeconds = *in.KeepaliveSeconds
	}
	if in.EBGPMultihopTTL != nil {
		candidate.EBGPMultihopTTL = *in.EBGPMultihopTTL
	}
	if in.LocalPref != nil {
		candidate.LocalPref = *in.LocalPref
	}
	if in.MD5Password != nil && *in.MD5Password != alerting.Mask {
		candidate.MD5Password = *in.MD5Password
	}
	if in.AutoAnnounceDarkIPs != nil {
		candidate.AutoAnnounceDarkIPs = *in.AutoAnnounceDarkIPs
	}

	if err := validateBGPPeerFields(&candidate, in.Communities, in.Communities != nil); err != nil {
		fail(c, http.StatusBadRequest, "INVALID_BGP_CONFIG", err.Error())
		return
	}

	var conflictDark int64
	if db.Model(&store.DarkIPLease{}).Where("dark_ip = ? AND active_slot IS NOT NULL", candidate.PeerIP).Count(&conflictDark).Error == nil && conflictDark > 0 {
		fail(c, http.StatusConflict, "PROTECTED_ADDRESS", "BGP 对等体地址不能与活跃空闲 IP 迁移租约重叠")
		return
	}

	encMD5, encErr := a.encryptBGPPassword(candidate.MD5Password)
	if encErr != nil {
		fail(c, http.StatusInternalServerError, "ENCRYPT_FAILED", "加密 BGP MD5 密钥失败")
		return
	}
	candidate.Revision = item.Revision + 1
	res := db.Model(&store.BGPPeer{}).Where("id = ? AND revision = ?", item.ID, item.Revision).Updates(map[string]any{
		"name":                   candidate.Name,
		"domain_id":              candidate.DomainID,
		"enabled":                candidate.Enabled,
		"peer_ip":                candidate.PeerIP,
		"peer_port":              candidate.PeerPort,
		"peer_asn":               candidate.PeerASN,
		"local_asn":              candidate.LocalASN,
		"router_id":              candidate.RouterID,
		"next_hop_mode":          candidate.NextHopMode,
		"explicit_next_hop":      candidate.ExplicitNextHop,
		"hold_time_seconds":      candidate.HoldTimeSeconds,
		"keepalive_seconds":      candidate.KeepaliveSeconds,
		"ebgp_multihop_ttl":      candidate.EBGPMultihopTTL,
		"communities":            candidate.Communities,
		"local_pref":             candidate.LocalPref,
		"md5_password":           encMD5,
		"auto_announce_dark_ips": candidate.AutoAnnounceDarkIPs,
		"revision":               candidate.Revision,
	})
	if res.Error != nil {
		fail(c, http.StatusInternalServerError, "UPDATE_FAILED", "更新 BGP 对等体失败")
		return
	}
	if res.RowsAffected == 0 {
		fail(c, http.StatusConflict, "REVISION_CONFLICT", "BGP 对等体配置已变更，请刷新后重试")
		return
	}
	_ = db.First(&candidate, "id = ?", item.ID).Error

	mgr := a.ensureBGPManager()
	if cfg, ok := a.parseStoredBGPPeerConfig(candidate); ok {
		var routes []steeringbgp.HostRoute
		if candidate.Enabled && candidate.AutoAnnounceDarkIPs {
			routes = a.computePeerDesiredRoutes(db, candidate)
		}
		mgr.UpsertPeer(cfg, routes)
	}

	setAuditChange(c, "bgp_peer", candidate.ID, gin.H{"revision": item.Revision, "enabled": item.Enabled}, gin.H{"revision": candidate.Revision, "enabled": candidate.Enabled})
	ok(c, a.presentBGPPeer(candidate, loadDomainNames(db)[store.EffectiveDomainID(candidate.DomainID)]))
}

func (a *API) deleteBGPPeer(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	id := c.Param("id")
	db := a.db.WithContext(c.Request.Context())
	var item store.BGPPeer
	if err := db.First(&item, "id = ?", id).Error; err != nil {
		fail(c, http.StatusNotFound, "BGP_PEER_NOT_FOUND", "BGP 对等体不存在")
		return
	}
	if revStr := strings.TrimSpace(c.Query("revision")); revStr != "" {
		rev, err := strconv.ParseInt(revStr, 10, 64)
		if err != nil || rev != item.Revision {
			fail(c, http.StatusConflict, "REVISION_CONFLICT", "BGP 对等体版本已变更，请刷新后重试")
			return
		}
	}
	// Withdraw all routes and send RFC 4271 NOTIFICATION Cease before deleting DB row!
	if a.bgp != nil {
		a.bgp.RemovePeer(item.ID)
	}
	if err := db.Delete(&item).Error; err != nil {
		fail(c, http.StatusInternalServerError, "DELETE_FAILED", "删除 BGP 对等体失败")
		return
	}
	setAuditChange(c, "bgp_peer", item.ID, gin.H{"peer_ip": item.PeerIP, "peer_asn": item.PeerASN}, nil)
	okEmpty(c)
}

func (a *API) resyncBGPPeer(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	id := c.Param("id")
	db := a.db.WithContext(c.Request.Context())
	var item store.BGPPeer
	if err := db.First(&item, "id = ?", id).Error; err != nil {
		fail(c, http.StatusNotFound, "BGP_PEER_NOT_FOUND", "BGP 对等体不存在")
		return
	}
	if !item.Enabled {
		fail(c, http.StatusConflict, "BGP_PEER_DISABLED", "BGP 对等体已停用，请先启用后再执行重同步")
		return
	}
	mgr := a.ensureBGPManager()
	routes := a.computePeerDesiredRoutes(db, item)
	if _, exists := mgr.Status(item.ID); !exists {
		if cfg, ok := a.parseStoredBGPPeerConfig(item); ok {
			mgr.UpsertPeer(cfg, routes)
		}
	}
	ann, wdr, snap, err := mgr.SyncPeer(item.ID, routes, true)
	if err != nil {
		fail(c, http.StatusBadGateway, "BGP_SYNC_FAILED", "BGP 路由重同步失败："+err.Error())
		return
	}
	setAuditChange(c, "bgp_peer_resync", item.ID, nil, gin.H{"announced": ann, "withdrawn": wdr, "session_state": snap.SessionState})
	ok(c, gin.H{
		"peer_id":            item.ID,
		"session_state":      snap.SessionState,
		"announced":          ann,
		"withdrawn":          wdr,
		"announced_prefixes": snap.AnnouncedPrefixes,
	})
}

func (a *API) withdrawAllBGPPeer(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	id := c.Param("id")
	var in struct {
		Reason      string `json:"reason"`
		DisablePeer bool   `json:"disable_peer"`
	}
	if c.Request.ContentLength > 0 && !decodeStrictJSON(c.Request.Body, &in) {
		fail(c, http.StatusBadRequest, "INVALID_ARGUMENT", "撤回请求格式无效")
		return
	}
	db := a.db.WithContext(c.Request.Context()).Session(&gorm.Session{Logger: logger.Discard})
	var item store.BGPPeer
	if err := db.First(&item, "id = ?", id).Error; err != nil {
		fail(c, http.StatusNotFound, "BGP_PEER_NOT_FOUND", "BGP 对等体不存在")
		return
	}
	mgr := a.ensureBGPManager()
	withdrawnCount := 0
	sessionState := steeringbgp.StateDisabled
	if item.Enabled {
		sessionState = steeringbgp.StateIdle
	}
	if _, exists := mgr.Status(item.ID); exists {
		cnt, snap, _ := mgr.WithdrawAll(item.ID, in.DisablePeer)
		withdrawnCount = cnt
		sessionState = snap.SessionState
	}
	if in.DisablePeer && item.Enabled {
		_ = db.Model(&item).Updates(map[string]any{
			"enabled":  false,
			"revision": item.Revision + 1,
		}).Error
		sessionState = steeringbgp.StateDisabled
	}
	setAuditChange(c, "bgp_peer_withdraw_all", item.ID, nil, gin.H{"withdrawn_count": withdrawnCount, "disable_peer": in.DisablePeer, "reason": strings.TrimSpace(in.Reason)})
	ok(c, gin.H{
		"peer_id":         item.ID,
		"withdrawn_count": withdrawnCount,
		"session_state":   sessionState,
		"disabled":        in.DisablePeer,
	})
}

func (a *API) bgpSummaryCounts(db *gorm.DB) gin.H {
	var total int64
	if db != nil {
		if err := db.Model(&store.BGPPeer{}).Count(&total).Error; err != nil && !isMissingTableError(err) {
			total = 0
		}
	}
	established := 0
	errored := 0
	announced := 0
	if a.bgp != nil {
		for _, snap := range a.bgp.AllStatuses() {
			switch snap.SessionState {
			case steeringbgp.StateEstablished:
				established++
			case steeringbgp.StateError:
				errored++
			}
			announced += snap.AnnouncedCount
		}
	}
	return gin.H{
		"total_peers":        total,
		"established_peers":  established,
		"error_peers":        errored,
		"announced_prefixes": announced,
	}
}

var _ = steering.ParseCanonicalHostIP
