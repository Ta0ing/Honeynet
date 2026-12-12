package httpapi

import (
	"encoding/json"
	"errors"
	"net/netip"
	"slices"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/gorm"
)

type scopeSummary struct {
	ID        string       `json:"id"`
	Name      string       `json:"name"`
	CIDR      string       `json:"cidr"`
	VLAN      *int         `json:"vlan"`
	Revision  int64        `json:"revision"`
	Count     int          `json:"count"`
	Confirmed int          `json:"confirmed"`
	Addresses []netip.Addr `json:"addresses,omitempty"` // full inventory for the admin editor only
}

func inventoryAddresses(cidr string, raw []byte) ([]netip.Addr, error) {
	prefix, err := netip.ParsePrefix(cidr)
	var ips []netip.Addr
	if err != nil || prefix.Masked() != prefix || json.Unmarshal(raw, &ips) != nil || len(ips) == 0 || len(ips) > 256 {
		return nil, errors.New("invalid stored inventory")
	}
	slices.SortFunc(ips, netip.Addr.Compare)
	ips = slices.Compact(ips)
	for _, ip := range ips {
		if err := validateScopeAddress(prefix, ip); err != nil {
			return nil, errors.New("invalid stored address")
		}
	}
	return ips, nil
}

func (a *API) readCoverageScopes(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	ctx := c.Request.Context()
	p, size := page(c)
	id := c.Param("id")
	view := c.DefaultQuery("view", "all")
	if view != "all" && (view != "gaps" || id == "") {
		fail(c, 400, "INVALID_VIEW", "请选择全部地址或待核实地址")
		return
	}
	var result gin.H
	err := a.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var scopes []store.CoverageScope
		var total int64
		if id != "" {
			var item store.CoverageScope
			if err := tx.First(&item, "id = ?", id).Error; err != nil {
				return err
			}
			scopes = []store.CoverageScope{item}
		} else {
			size = min(size, 32)
			if err := tx.Model(&store.CoverageScope{}).Count(&total).Error; err != nil {
				return err
			}
			if int64(p-1) <= total/int64(size) {
				if err := tx.Order("name, id").Limit(size).Offset((p - 1) * size).Find(&scopes).Error; err != nil {
					return err
				}
			}
		}
		owners := make(map[netip.Addr]*scopeOwner)
		addresses := make([][]netip.Addr, len(scopes))
		for i, scope := range scopes {
			ips, err := inventoryAddresses(scope.CIDR, scope.Addresses)
			if err != nil {
				return err
			}
			addresses[i] = ips
			for _, ip := range ips {
				owners[ip] = &scopeOwner{}
			}
		}
		if len(owners) > 0 {
			if err := scanScopeInventory(tx, owners, false); err != nil {
				return err
			}
		}
		// Include the listener breakdown even before the first inventory is saved.
		// Observe nodes, instances and ownership together in this read transaction.
		snapshot, err := a.readOperations(tx, false)
		if err != nil {
			return err
		}
		listeners, err := matchScopeAddresses(tx, snapshot.nodes, owners, nil)
		if err != nil {
			return err
		}
		summaries := make([]scopeSummary, 0, len(scopes))
		for i, scope := range scopes {
			s := scopeSummary{ID: scope.ID, Name: scope.Name, CIDR: scope.CIDR, VLAN: scope.VLAN,
				Revision: scope.Revision, Count: len(addresses[i])}
			items := make([]scopeAddress, 0)
			var totalAddresses int
			for _, ip := range addresses[i] {
				item := owners[ip].classify(ip)
				if item.Status == "confirmed" {
					s.Confirmed++
					if view == "gaps" {
						continue
					}
				}
				if id != "" && totalAddresses/size == p-1 {
					items = append(items, item)
				}
				totalAddresses++
			}
			if id != "" {
				if currentUser(c).Role == "admin" {
					s.Addresses = addresses[i]
				}
				result = pageResult(items, int64(totalAddresses), p, size)
				result["scope"] = s
			} else {
				summaries = append(summaries, s)
			}
		}
		if id == "" {
			result = pageResult(summaries, total, p, size)
		}
		result["listeners"] = listeners
		result["observed_at"], result["valid_until"] = snapshot.ObservedAt, snapshot.ValidUntil
		return nil
	})
	if err != nil {
		scopeFailure(c, err)
		return
	}
	ok(c, result)
}
