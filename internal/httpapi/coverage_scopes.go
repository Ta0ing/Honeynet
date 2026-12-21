package httpapi

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func (a *API) coverageScopeRoutes(authed *gin.RouterGroup) {
	scopes := authed.Group("/operations/coverage-scopes")
	scopes.GET("", a.readCoverageScopes)
	scopes.GET("/:id", a.readCoverageScopes)
	admin := scopes.Group("", requireRoles("admin"), limitRequestBody(16<<10))
	admin.POST("", a.saveCoverageScope)
	admin.PUT("/:id", a.saveCoverageScope)
	admin.DELETE("/:id", a.saveCoverageScope)
}

type coverageScopeInput struct {
	NetworkDomainID string   `json:"network_domain_id"`
	DomainID        string   `json:"domain_id"`
	Name            string   `json:"name"`
	CIDR            string   `json:"cidr"`
	VLAN            *int     `json:"vlan"`
	Addresses       []string `json:"addresses"`
	Revision        int64    `json:"revision"`
}

func validateScopeAddress(prefix netip.Prefix, addr netip.Addr) error {
	if !prefix.Contains(addr) || addr.Zone() != "" || addr.Is4In6() || !addr.IsGlobalUnicast() {
		return errors.New("须为网段内的具体单播 IP")
	}
	if addr.Is4() && prefix.Bits() < 31 {
		ip := addr.As4()
		mask := ^uint32(0) >> prefix.Bits()
		if host := binary.BigEndian.Uint32(ip[:]) & mask; host == 0 || host == mask {
			return errors.New("为网络地址或广播地址")
		}
	}
	return nil
}

func (in coverageScopeInput) normalize() (store.CoverageScope, error) {
	var s store.CoverageScope
	name := strings.TrimSpace(in.Name)
	if name == "" || utf8.RuneCountInString(name) > 64 || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return s, errors.New("请输入 1 至 64 个字符的清单名称")
	}
	prefix, err := netip.ParsePrefix(strings.TrimSpace(in.CIDR))
	if err != nil || prefix.Addr().Is4In6() || prefix.Masked() != prefix {
		return s, errors.New("请输入 IPv4 或 IPv6 网络前缀，例如 192.0.2.0/24")
	}
	if in.VLAN != nil && (*in.VLAN < 1 || *in.VLAN > 4094) {
		return s, errors.New("VLAN 须在 1 至 4094 之间，或留空")
	}
	if len(in.Addresses) == 0 || len(in.Addresses) > 256 {
		return s, errors.New("每份清单请输入 1 至 256 个 IP 地址")
	}
	ips := make([]netip.Addr, 0, len(in.Addresses))
	for i, raw := range in.Addresses {
		addr, _ := netip.ParseAddr(strings.TrimSpace(raw))
		if err := validateScopeAddress(prefix, addr); err != nil {
			return s, fmt.Errorf("第 %d 项%w", i+1, err)
		}
		ips = append(ips, addr)
	}
	slices.SortFunc(ips, netip.Addr.Compare)
	raw, err := json.Marshal(slices.Compact(ips))
	rawDomain := strings.TrimSpace(in.NetworkDomainID)
	if rawDomain == "" {
		rawDomain = strings.TrimSpace(in.DomainID)
	}
	storedDomain := ""
	key := strings.ToLower(name)
	if rawDomain != "" && rawDomain != store.DefaultNetworkDomainID {
		storedDomain = rawDomain
		key = storedDomain + ":" + key
	}
	return store.CoverageScope{DomainID: storedDomain, Name: name, NameKey: &key, CIDR: prefix.String(), VLAN: in.VLAN, Addresses: raw}, err
}

var errScopeConflict = errors.New("coverage scope revision conflict")

func scopeFailure(c *gin.Context, err error) {
	switch {
	case errors.Is(err, gorm.ErrRecordNotFound):
		fail(c, 404, "SCOPE_NOT_FOUND", "清单不存在或已移除")
	case errors.Is(err, errScopeConflict):
		fail(c, 409, "SCOPE_CONFLICT", "清单已变更，请重新读取后再操作")
	case errors.Is(err, gorm.ErrDuplicatedKey), strings.Contains(err.Error(), "Duplicate entry"), strings.Contains(err.Error(), "UNIQUE constraint"):
		fail(c, 409, "SCOPE_NAME_CONFLICT", "清单名称已被使用")
	default:
		fail(c, 503, "SCOPE_UNAVAILABLE", "暂时无法读取或保存覆盖清单")
	}
}

// Audit the change without copying the protected address inventory into logs.
func auditScope(s store.CoverageScope) any {
	if s.ID == "" {
		return nil
	}
	var addresses []string
	_ = json.Unmarshal(s.Addresses, &addresses)
	return gin.H{"domain_id": store.EffectiveDomainID(s.DomainID), "revision": s.Revision, "vlan": s.VLAN, "address_count": len(addresses)}
}

func (a *API) saveCoverageScope(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	var in coverageScopeInput
	var before, after store.CoverageScope
	id := c.Param("id")
	remove := c.Request.Method == "DELETE"
	if remove {
		revision, err := strconv.ParseInt(c.Query("revision"), 10, 64)
		if err == nil {
			in.Revision = revision
		}
	} else {
		dec := json.NewDecoder(c.Request.Body)
		dec.DisallowUnknownFields()
		if dec.Decode(&in) != nil || dec.Decode(new(any)) != io.EOF {
			fail(c, 400, "INVALID_SCOPE", "清单格式有误或超过 16 KiB")
			return
		}
		var err error
		if after, err = in.normalize(); err != nil {
			fail(c, 400, "INVALID_SCOPE", err.Error())
			return
		}
	}
	if (id == "" && in.Revision != 0) || (id != "" && in.Revision < 1) {
		fail(c, 400, "INVALID_REVISION", "请核对清单版本")
		return
	}
	// A failed INSERT/UPDATE can otherwise log the full IP inventory.
	db := a.db.WithContext(c.Request.Context()).Session(&gorm.Session{Logger: logger.Discard})
	if !remove && after.DomainID != "" && !domainExists(db, after.DomainID) {
		fail(c, 404, "DOMAIN_NOT_FOUND", "所属网络域不存在")
		return
	}
	if id == "" {
		after.Base, after.Revision = store.NewBase(), 1
		if err := db.Create(&after).Error; err != nil {
			scopeFailure(c, err)
			return
		}
		after.DomainID = store.EffectiveDomainID(after.DomainID)
		setAuditChange(c, "coverage_scope", after.ID, nil, auditScope(after))
		created(c, after)
		return
	}
	if err := db.First(&before, "id = ?", id).Error; err != nil {
		scopeFailure(c, err)
		return
	}
	if before.Revision != in.Revision {
		scopeFailure(c, errScopeConflict)
		return
	}
	updates := map[string]any{"deleted_at": time.Now(), "name_key": nil}
	if !remove {
		if strings.TrimSpace(in.NetworkDomainID) == "" && strings.TrimSpace(in.DomainID) == "" && before.DomainID != "" {
			after.DomainID = before.DomainID
			scopedKey := before.DomainID + ":" + strings.ToLower(after.Name)
			after.NameKey = &scopedKey
		}
		after.ID, after.Revision = id, in.Revision+1
		updates = map[string]any{"domain_id": after.DomainID, "name": after.Name, "name_key": after.NameKey, "cidr": after.CIDR,
			"vlan": after.VLAN, "addresses": after.Addresses, "revision": after.Revision}
	}
	result := db.Model(&store.CoverageScope{}).Where("id = ? AND revision = ?", id, in.Revision).Updates(updates)
	if result.Error != nil {
		scopeFailure(c, result.Error)
	} else if result.RowsAffected != 1 {
		scopeFailure(c, errScopeConflict)
	} else {
		setAuditChange(c, "coverage_scope", id, auditScope(before), auditScope(after))
		if remove {
			okEmpty(c)
		} else {
			ok(c, gin.H{"id": id, "revision": after.Revision})
		}
	}
}
