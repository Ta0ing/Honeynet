package httpapi

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/nodepki"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/datatypes"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

func (a *API) issueNodeToken(node *store.Node) (string, error) {
	token, hash, err := randomToken()
	if err != nil {
		return "", err
	}
	expires := time.Now().Add(30 * time.Minute)
	needsEnrollment := false
	err = a.db.Transaction(func(tx *gorm.DB) error {
		var current store.Node
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&current, "id = ?", node.ID).Error; err != nil {
			return err
		}
		now := time.Now()
		hasCurrentCertificate := current.CertificateSerial != "" && current.CertificateExpiresAt != nil && current.CertificateExpiresAt.After(now)
		updates := map[string]any{
			"registration_token_hash": hash,
			"agent_token_hash":        "",
			"token_expires_at":        expires,
		}
		if !hasCurrentCertificate {
			needsEnrollment = true
			updates["certificate_serial"] = ""
			updates["certificate_issued_at"] = nil
			updates["certificate_expires_at"] = nil
			updates["pending_certificate_serial"] = ""
			updates["pending_certificate_not_after"] = nil
			updates["pending_certificate_activation_at"] = nil
			updates["status"] = "registering"
		}
		if err := tx.Model(&current).Updates(updates).Error; err != nil {
			return err
		}
		if err := tx.First(&current, "id = ?", current.ID).Error; err != nil {
			return err
		}
		*node = current
		return nil
	})
	if err != nil {
		return "", err
	}
	// Merely viewing a fresh installer or rotating the one-time token must not
	// revoke a healthy Agent. Only a node without a usable certificate is in a
	// true enrollment state.
	if needsEnrollment && a.agents != nil {
		a.agents.Revoke(node.ID)
	}
	return token, nil
}

func (a *API) listNodes(c *gin.Context) {
	p, s := page(c)
	q := a.db.WithContext(c.Request.Context()).Model(&store.Node{})
	if id := c.Query("node_id"); id != "" {
		q = q.Where("id = ?", id)
	}
	if status := c.Query("status"); status != "" {
		q = q.Where("status = ?", status)
	}
	if keyword := strings.TrimSpace(c.Query("q")); keyword != "" {
		like := store.LikePattern(keyword)
		q = q.Where("name LIKE ? OR ip LIKE ?", like, like)
	}
	if dID := queryDomainFilter(c); dID != "" {
		hasBindingsTable := dbHasTable(a.db, &store.NodeDomainBinding{})
		if dID == store.DefaultNetworkDomainID {
			if hasBindingsTable {
				q = q.Where("(primary_domain_id = '' OR primary_domain_id = ? OR id IN (?))", dID,
					a.db.Model(&store.NodeDomainBinding{}).Select("node_id").Where("domain_id = ?", dID))
			} else {
				q = q.Where("(primary_domain_id = '' OR primary_domain_id = ?)", dID)
			}
		} else {
			if hasBindingsTable {
				q = q.Where("(primary_domain_id = ? OR id IN (?))", dID,
					a.db.Model(&store.NodeDomainBinding{}).Select("node_id").Where("domain_id = ?", dID))
			} else {
				q = q.Where("primary_domain_id = ?", dID)
			}
		}
	}
	var items []store.Node
	total, err := loadAssetPage(q.Preload("Sense"), &items, p, s)
	if err != nil {
		fail(c, 503, "ASSET_UNAVAILABLE", "节点列表暂不可用")
		return
	}
	now := time.Now()
	nodes := make([]nodeView, len(items))
	for i, item := range items {
		nodes[i] = a.agents.nodeView(item, now)
	}
	nodes = a.enrichNodeViews(a.db.WithContext(c.Request.Context()), nodes)
	result := pageResult(nodes, total, p, s)
	result["server_time"] = now
	result["local_enrollment"] = a.cfg.LocalEnrollment()
	if a.consoleStatus != nil {
		result["public_tls"] = a.consoleStatus()
	}
	ok(c, result)
}

func (a *API) getNode(c *gin.Context) {
	var item store.Node
	if a.db.Preload("Sense").First(&item, "id = ?", c.Param("id")).Error != nil {
		fail(c, 404, "NODE_NOT_FOUND", "节点不存在")
		return
	}
	var potCount, eventCount int64
	a.db.Model(&store.PotInstance{}).Where("node_id = ?", item.ID).Count(&potCount)
	if a.analytics != nil {
		if counts, err := a.analytics.CountByNodes(c.Request.Context(), []string{item.ID}); err == nil {
			eventCount = int64(counts[item.ID])
		}
	} else {
		a.db.Model(&store.AttackEvent{}).Where("node_id = ?", item.ID).Count(&eventCount)
	}
	now := time.Now()
	enriched := a.enrichNodeViews(a.db.WithContext(c.Request.Context()), []nodeView{a.agents.nodeView(item, now)})
	ok(c, gin.H{"node": enriched[0], "server_time": now, "pot_count": potCount, "event_count": eventCount})
}

func normalizeNodeRole(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", protocol.AgentRoleFull:
		return protocol.AgentRoleFull, true
	case protocol.AgentRoleEdgeLite:
		return protocol.AgentRoleEdgeLite, true
	case protocol.AgentRoleSandbox:
		return protocol.AgentRoleSandbox, true
	default:
		return "", false
	}
}

func collectSandboxSANs(node store.Node, extraIPs []string, ifaces []protocol.NetworkInterface, existingCert *x509.Certificate) []string {
	var out []string
	add := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		if ip := net.ParseIP(raw); ip != nil {
			if ip.IsUnspecified() || ip.IsMulticast() {
				return
			}
			canon := ip.String()
			if !slices.Contains(out, canon) {
				out = append(out, canon)
			}
			return
		}
		if !slices.Contains(out, raw) {
			out = append(out, raw)
		}
	}
	if existingCert != nil {
		for _, ip := range existingCert.IPAddresses {
			add(ip.String())
		}
		for _, dns := range existingCert.DNSNames {
			add(dns)
		}
	}
	add(node.IP)
	add(node.PublicIP)
	var pubIPs, privIPs []string
	if len(node.PublicIPs) > 0 {
		_ = json.Unmarshal(node.PublicIPs, &pubIPs)
	}
	if len(node.PrivateIPs) > 0 {
		_ = json.Unmarshal(node.PrivateIPs, &privIPs)
	}
	for _, ip := range append(pubIPs, privIPs...) {
		add(ip)
	}
	for _, ip := range extraIPs {
		add(ip)
	}
	for _, nic := range ifaces {
		for _, cidr := range append(nic.IPv4CIDRs, nic.IPv6CIDRs...) {
			if host, _, ok := strings.Cut(strings.TrimSpace(cidr), "/"); ok && host != "" {
				add(host)
			}
		}
	}
	return out
}

func (a *API) issueNodeEnrollment(node store.Node, role string, extraIPs []string, ifaces []protocol.NetworkInterface, existingCert *x509.Certificate) (nodepki.Enrollment, error) {
	if role == protocol.AgentRoleSandbox || nodepki.IsSandboxCertificate(existingCert) {
		return a.pki.IssueSandboxNode(node.ID, node.Name, collectSandboxSANs(node, extraIPs, ifaces, existingCert))
	}
	return a.pki.IssueNode(node.ID, node.Name)
}

func (a *API) createNode(c *gin.Context) {
	var req struct {
		Name            string `json:"name" binding:"required"`
		Group           string `json:"group"`
		IP              string `json:"ip"`
		AddressMode     string `json:"address_mode"`
		OS              string `json:"os"`
		Arch            string `json:"arch"`
		Role            string `json:"role"`
		PrimaryDomainID string `json:"primary_domain_id"`
		NetworkDomainID string `json:"network_domain_id"`
	}
	if c.ShouldBindJSON(&req) != nil {
		fail(c, 400, "INVALID_ARGUMENT", "节点名称不能为空")
		return
	}
	role, roleOK := normalizeNodeRole(req.Role)
	if !roleOK {
		fail(c, 400, "INVALID_NODE_ROLE", "节点角色仅支持 full、edge_lite 或 sandbox")
		return
	}
	primaryDomain := strings.TrimSpace(req.PrimaryDomainID)
	if primaryDomain == "" {
		primaryDomain = strings.TrimSpace(req.NetworkDomainID)
	}
	storedDomain := ""
	if primaryDomain != "" && primaryDomain != store.DefaultNetworkDomainID {
		if !domainExists(a.db, primaryDomain) {
			fail(c, 404, "DOMAIN_NOT_FOUND", "所属网络域不存在")
			return
		}
		storedDomain = primaryDomain
	}
	addressMode := req.AddressMode
	if strings.TrimSpace(addressMode) == "" && strings.TrimSpace(req.IP) != "" {
		addressMode = nodeAddressCustom
	}
	node := store.Node{Base: store.NewBase(), Name: req.Name, GroupName: req.Group, Role: role, PrimaryDomainID: storedDomain, OS: req.OS, Arch: req.Arch, Status: "offline", Labels: datatypes.JSON("{}"), PublicIPs: encodeNodeIPs(nil), PrivateIPs: encodeNodeIPs(nil)}
	if err := configureNodeAddress(&node, addressMode, req.IP); err != nil {
		fail(c, 400, "INVALID_NODE_ADDRESS", err.Error())
		return
	}
	if a.db.Create(&node).Error != nil {
		fail(c, 500, "CREATE_FAILED", "创建节点失败")
		return
	}
	invalidateAllDomainProtectedSetCaches(a.db)
	senseConfig := store.NewNodeSenseConfig(node.ID)
	if a.db.Create(&senseConfig).Error != nil {
		fail(c, 500, "CREATE_FAILED", "初始化节点感知配置失败")
		return
	}
	node.Sense = &senseConfig
	token, err := a.issueNodeToken(&node)
	if err != nil {
		fail(c, 500, "TOKEN_ERROR", "签发节点令牌失败")
		return
	}
	relay := a.nodeRelayMeta(node)
	agentURL := a.effectiveAgentURL(relay)
	created(c, gin.H{"node": node, "registration_token": token, "expires_at": node.TokenExpiresAt, "agent_url": agentURL, "ca_sha256": a.pki.CAFingerprint(), "mtls": true, "install_command": a.installCommandWithRelayAndRole(node.ID, token, relay, node.Role), "install_commands": a.installCommandsWithRelayAndRole(node.ID, token, relay, node.Role)})
}

func (a *API) updateNode(c *gin.Context) {
	var item store.Node
	if a.db.First(&item, "id = ?", c.Param("id")).Error != nil {
		fail(c, 404, "NODE_NOT_FOUND", "节点不存在")
		return
	}
	var req struct {
		Name            *string         `json:"name"`
		Group           *string         `json:"group"`
		IP              *string         `json:"ip"`
		AddressMode     *string         `json:"address_mode"`
		Role            *string         `json:"role"`
		PrimaryDomainID *string         `json:"primary_domain_id"`
		NetworkDomainID *string         `json:"network_domain_id"`
		Labels          json.RawMessage `json:"labels"`
	}
	if c.ShouldBindJSON(&req) != nil {
		fail(c, 400, "INVALID_ARGUMENT", "请求格式错误")
		return
	}
	updates := map[string]any{}
	if req.Role != nil {
		role, roleOK := normalizeNodeRole(*req.Role)
		if !roleOK {
			fail(c, 400, "INVALID_NODE_ROLE", "节点角色仅支持 full、edge_lite 或 sandbox")
			return
		}
		updates["role"] = role
	}
	if req.Name != nil {
		name := strings.TrimSpace(*req.Name)
		if name == "" {
			fail(c, 400, "INVALID_ARGUMENT", "节点名称不能为空")
			return
		}
		updates["name"] = name
	}
	if req.Group != nil {
		updates["group_name"] = strings.TrimSpace(*req.Group)
	}
	domainIn := req.PrimaryDomainID
	if domainIn == nil {
		domainIn = req.NetworkDomainID
	}
	if domainIn != nil {
		dID := store.EffectiveDomainID(*domainIn)
		if !domainExists(a.db, dID) {
			fail(c, 404, "DOMAIN_NOT_FOUND", "所属网络域不存在")
			return
		}
		if dID == store.DefaultNetworkDomainID {
			updates["primary_domain_id"] = ""
		} else {
			updates["primary_domain_id"] = dID
		}
	}
	if req.AddressMode != nil || req.IP != nil {
		mode, selected := item.AddressMode, item.IP
		if req.AddressMode != nil {
			mode = *req.AddressMode
		}
		if req.IP != nil {
			selected = *req.IP
		}
		if err := configureNodeAddress(&item, mode, selected); err != nil {
			fail(c, 400, "INVALID_NODE_ADDRESS", err.Error())
			return
		}
		updates["address_mode"] = item.AddressMode
		updates["ip"] = item.IP
		updates["public_ip"] = item.PublicIP
		updates["public_ips"] = item.PublicIPs
		updates["private_ips"] = item.PrivateIPs
	}
	if len(req.Labels) > 0 {
		updates["labels"] = req.Labels
	}
	if len(updates) > 0 && a.db.Model(&item).Updates(updates).Error != nil {
		fail(c, 500, "UPDATE_FAILED", "更新节点失败")
		return
	}
	if len(updates) > 0 {
		invalidateAllDomainProtectedSetCaches(a.db)
	}
	a.db.First(&item, "id = ?", item.ID)
	ok(c, item)
}

func (a *API) deleteNode(c *gin.Context) {
	var item store.Node
	if a.db.First(&item, "id = ?", c.Param("id")).Error != nil {
		fail(c, 404, "NODE_NOT_FOUND", "节点不存在")
		return
	}
	var count int64
	a.db.Model(&store.PotInstance{}).Where("node_id = ?", item.ID).Count(&count)
	if count > 0 {
		fail(c, 409, "NODE_IN_USE", "请先删除该节点上的蜜罐实例")
		return
	}
	a.db.Model(&store.Decoy{}).Where("node_id = ?", item.ID).Count(&count)
	if count > 0 {
		fail(c, 409, "NODE_IN_USE", "请先删除该节点上的蜜饵")
		return
	}
	var darkLeaseCount int64
	if err := a.db.Model(&store.DarkIPLease{}).Where("target_node_id = ? AND active_slot IS NOT NULL", item.ID).Count(&darkLeaseCount).Error; err == nil && darkLeaseCount > 0 {
		fail(c, 409, "NODE_IN_USE", "请先撤销该节点承载的活跃空闲 IP 迁移租约")
		return
	}
	a.db.Model(&item).Updates(map[string]any{"status": "revoked", "registration_token_hash": "", "agent_token_hash": ""})
	a.agents.Revoke(item.ID)
	_ = a.db.Delete(&store.NodeDomainBinding{}, "node_id = ?", item.ID).Error
	a.db.Delete(&store.NodeSenseConfig{}, "node_id = ?", item.ID)
	a.db.Delete(&item)
	invalidateAllDomainProtectedSetCaches(a.db)
	okEmpty(c)
}

func (a *API) registerAgent(c *gin.Context) {
	nodeID := c.GetHeader("X-Node-ID")
	token := c.GetHeader("X-Node-Token")
	if nodeID == "" || token == "" || c.Request.TLS == nil {
		fail(c, 401, "REGISTRATION_FAILED", "节点注册信息无效")
		return
	}
	var req struct {
		Version           string                      `json:"version"`
		IP                string                      `json:"ip"`
		IPs               []string                    `json:"ips"`
		Interfaces        []protocol.NetworkInterface `json:"interfaces"`
		TransportMode     string                      `json:"transport_mode"`
		NetworkDomainHint string                      `json:"network_domain_hint"`
		Domain            string                      `json:"domain"`
		OS                string                      `json:"os"`
		Arch              string                      `json:"arch"`
		Role              string                      `json:"role"`
	}
	if c.ShouldBindJSON(&req) != nil {
		fail(c, 400, "INVALID_ARGUMENT", "节点信息格式错误")
		return
	}
	if len(req.Version) > 64 || len(req.OS) > 64 || len(req.Arch) > 64 || len(req.IPs) > 128 || len(req.Interfaces) > 64 {
		fail(c, 400, "INVALID_ARGUMENT", "节点信息字段超过允许范围")
		return
	}
	requestedRole := ""
	if strings.TrimSpace(req.Role) != "" {
		r, roleOK := normalizeNodeRole(req.Role)
		if !roleOK {
			fail(c, 400, "INVALID_NODE_ROLE", "节点角色仅支持 full、edge_lite 或 sandbox")
			return
		}
		requestedRole = r
	}
	reportedIPs := req.IPs
	if req.IP != "" {
		reportedIPs = append(append([]string(nil), reportedIPs...), req.IP)
	}
	observedIP := requestRemoteIP(c.Request)
	var node store.Node
	var enrollment nodepki.Enrollment
	err := a.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&node, "id = ?", nodeID).Error; err != nil || node.Status == "revoked" {
			return gorm.ErrRecordNotFound
		}
		sum := sha256.Sum256([]byte(token))
		expected, _ := hex.DecodeString(node.RegistrationTokenHash)
		if len(expected) != len(sum) || subtle.ConstantTimeCompare(expected, sum[:]) != 1 || node.TokenExpiresAt == nil || node.TokenExpiresAt.Before(time.Now()) {
			return errInvalidRegistrationToken
		}
		mergeNodeAddressReport(&node, observedIP, reportedIPs)
		effectiveRole := node.Role
		if requestedRole != "" {
			effectiveRole = requestedRole
			node.Role = requestedRole
		}
		if effectiveRole == "" {
			effectiveRole = protocol.AgentRoleFull
		}
		issued, err := a.issueNodeEnrollment(node, effectiveRole, append(append([]string(nil), reportedIPs...), observedIP), req.Interfaces, nil)
		if err != nil {
			return err
		}
		now := time.Now()
		hasCurrentCertificate := node.CertificateSerial != "" && node.CertificateExpiresAt != nil && node.CertificateExpiresAt.After(now)
		updates := map[string]any{
			"registration_token_hash": "", "agent_token_hash": "", "token_expires_at": nil,
			"version": req.Version, "role": effectiveRole, "ip": node.IP, "address_mode": node.AddressMode, "public_ip": node.PublicIP, "public_ips": node.PublicIPs, "private_ips": node.PrivateIPs, "os": req.OS, "arch": req.Arch,
			"transport_mode": normalizeTransportMode(req.TransportMode),
		}
		if len(req.Interfaces) > 0 {
			updates["interfaces"] = normalizeNodeInterfaces(req.Interfaces)
		}
		domainHint := strings.TrimSpace(req.NetworkDomainHint)
		if domainHint == "" {
			domainHint = strings.TrimSpace(req.Domain)
		}
		if node.PrimaryDomainID == "" && domainHint != "" {
			if resolvedID := resolveNetworkDomainHint(tx, domainHint); resolvedID != "" {
				updates["primary_domain_id"] = resolvedID
			}
		}
		if hasCurrentCertificate {
			// A reinstall is a staged certificate rotation. Keep the currently
			// running Agent valid until the replacement proves possession of its
			// key on the mTLS gateway.
			updates["pending_certificate_serial"] = issued.Serial
			updates["pending_certificate_not_after"] = issued.ExpiresAt
			updates["pending_certificate_activation_at"] = now.Add(15 * time.Minute)
		} else {
			updates["certificate_serial"] = issued.Serial
			updates["certificate_issued_at"] = now
			updates["certificate_expires_at"] = issued.ExpiresAt
			updates["pending_certificate_serial"] = ""
			updates["pending_certificate_not_after"] = nil
			updates["pending_certificate_activation_at"] = nil
			updates["status"] = "registered"
		}
		if err := tx.Model(&node).Updates(updates).Error; err != nil {
			return err
		}
		enrollment = issued
		return nil
	})
	if errors.Is(err, gorm.ErrRecordNotFound) {
		fail(c, 401, "REGISTRATION_FAILED", "节点注册信息无效")
		return
	}
	if errors.Is(err, errInvalidRegistrationToken) {
		fail(c, 401, "REGISTRATION_FAILED", "注册令牌无效、已使用或已过期")
		return
	}
	if err != nil {
		fail(c, 500, "REGISTRATION_FAILED", "节点注册失败")
		return
	}
	// Existing nodes keep serving with their current certificate while the new
	// certificate is staged. Broadcast the persisted status instead of briefly
	// making an online node appear to fall back to "registered" in the console.
	var current store.Node
	if err := a.db.First(&current, "id = ?", node.ID).Error; err != nil {
		fail(c, 500, "REGISTRATION_FAILED", "节点注册状态读取失败")
		return
	}
	a.hub.Broadcast("node.status", a.agents.nodeView(current, time.Now()).statusMessage())
	ok(c, enrollmentResponse(node.ID, a.cfg.AgentPublicURL, a.cfg.AgentRenewBefore, a.updateSigner.PublicKey(), a.updateSigner.KeyID(), enrollment))
}

var errInvalidRegistrationToken = errors.New("invalid registration token")

func enrollmentResponse(nodeID, agentURL string, renewBefore time.Duration, updatePublicKey, updateKeyID string, enrollment nodepki.Enrollment) gin.H {
	return gin.H{
		"node_id": nodeID, "agent_url": agentURL,
		"ca_certificate": string(enrollment.CACertificate), "client_certificate": string(enrollment.CertificatePEM), "client_key": string(enrollment.PrivateKeyPEM),
		"certificate_serial": enrollment.Serial, "certificate_expires_at": enrollment.ExpiresAt, "renew_before_seconds": int64(renewBefore.Seconds()),
		"update_public_key": updatePublicKey, "update_key_id": updateKeyID,
		"heartbeat_interval": 30,
	}
}

func (a *API) mtlsAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.Request.TLS == nil || len(c.Request.TLS.PeerCertificates) == 0 || len(c.Request.TLS.VerifiedChains) == 0 {
			fail(c, 401, "NODE_CERTIFICATE_REQUIRED", "节点客户端证书缺失或无效")
			c.Abort()
			return
		}
		certificate := c.Request.TLS.PeerCertificates[0]
		nodeID := nodepki.CertificateNodeID(certificate)
		var node store.Node
		if nodeID == "" || a.db.First(&node, "id = ?", nodeID).Error != nil || node.Status == "revoked" {
			fail(c, 401, "NODE_UNAUTHORIZED", "节点认证失败")
			c.Abort()
			return
		}
		now := time.Now()
		presentedSerial := nodepki.CertificateSerial(certificate)
		current := node.CertificateSerial != "" && strings.EqualFold(node.CertificateSerial, presentedSerial) && node.CertificateExpiresAt != nil && node.CertificateExpiresAt.After(now)
		pending := node.PendingCertificateSerial != "" && strings.EqualFold(node.PendingCertificateSerial, presentedSerial) && node.PendingCertificateActivationAt != nil && node.PendingCertificateActivationAt.After(now) && node.PendingCertificateNotAfter != nil && node.PendingCertificateNotAfter.After(now)
		if pending {
			result := a.db.Model(&store.Node{}).Where("id = ? AND pending_certificate_serial = ?", node.ID, node.PendingCertificateSerial).Updates(map[string]any{
				"certificate_serial": node.PendingCertificateSerial, "certificate_issued_at": now, "certificate_expires_at": node.PendingCertificateNotAfter,
				"pending_certificate_serial": "", "pending_certificate_not_after": nil, "pending_certificate_activation_at": nil,
			})
			if result.Error != nil || result.RowsAffected != 1 {
				fail(c, 409, "CERTIFICATE_CHANGED", "节点证书激活冲突，请重试")
				c.Abort()
				return
			}
			node.CertificateSerial = presentedSerial
			node.CertificateIssuedAt = &now
			node.CertificateExpiresAt = node.PendingCertificateNotAfter
			current = true
		}
		if !current {
			fail(c, 401, "NODE_CERTIFICATE_REVOKED", "节点证书已过期、已轮换或已吊销")
			c.Abort()
			return
		}
		c.Set("agent.node", node)
		c.Next()
	}
}

func (a *API) renewAgentCertificate(c *gin.Context) {
	node := c.MustGet("agent.node").(store.Node)
	var existingCert *x509.Certificate
	if c.Request.TLS != nil && len(c.Request.TLS.PeerCertificates) > 0 {
		existingCert = c.Request.TLS.PeerCertificates[0]
	}
	enrollment, err := a.issueNodeEnrollment(node, node.Role, nil, nil, existingCert)
	if err != nil {
		fail(c, 500, "CERTIFICATE_ERROR", "节点证书续期失败")
		return
	}
	now := time.Now()
	activationDeadline := now.Add(15 * time.Minute)
	result := a.db.Model(&store.Node{}).
		Where("id = ? AND certificate_serial = ?", node.ID, node.CertificateSerial).
		Updates(map[string]any{"pending_certificate_serial": enrollment.Serial, "pending_certificate_not_after": enrollment.ExpiresAt, "pending_certificate_activation_at": activationDeadline})
	if result.Error != nil || result.RowsAffected != 1 {
		fail(c, 409, "CERTIFICATE_CHANGED", "节点证书已被其他操作更新，请重新注册")
		return
	}
	ok(c, enrollmentResponse(node.ID, a.cfg.AgentPublicURL, a.cfg.AgentRenewBefore, a.updateSigner.PublicKey(), a.updateSigner.KeyID(), enrollment))
}
