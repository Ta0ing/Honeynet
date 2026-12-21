package httpapi

import (
	"encoding/json"
	"errors"
	"net/netip"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/datatypes"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

var (
	errPotPortConflict = errors.New("pot port in use")
	errTemplateMissing = errors.New("pot template does not exist")
	errTemplateInUse   = errors.New("pot template in use")
)

func lockPotTemplate(tx *gorm.DB, id string) error {
	return tx.Clauses(clause.Locking{Strength: "UPDATE"}).Select("id").First(&store.PotTemplate{}, "id = ?", id).Error
}

func potExplicitBindAddr(raw datatypes.JSON) (netip.Addr, bool) {
	if len(raw) == 0 {
		return netip.Addr{}, false
	}
	var cfg map[string]any
	if json.Unmarshal(raw, &cfg) != nil || cfg == nil {
		return netip.Addr{}, false
	}
	bindText, ok := cfg["bind"].(string)
	if !ok || strings.TrimSpace(bindText) == "" {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(bindText))
	if err != nil || !addr.IsValid() || addr.IsUnspecified() || addr.Is4In6() {
		return netip.Addr{}, false
	}
	return addr.WithZone(""), true
}

func potsConflictOnBind(cfgA, cfgB datatypes.JSON) bool {
	addrA, explicitA := potExplicitBindAddr(cfgA)
	addrB, explicitB := potExplicitBindAddr(cfgB)
	if !explicitA || !explicitB {
		return true
	}
	return addrA == addrB
}

// Lock new bindings in the same order as a template edit (template, then
// node). Port checks, the revision and the actual edit share the node lock.
// Two instances on the same (node_id, port) are permitted iff both specify
// distinct explicit non-wildcard bind addresses.
func (a *API) changePot(item *store.PotInstance, templateID *string, port *int, edit func(*gorm.DB) *gorm.DB) error {
	return a.changePotWithConfig(item, templateID, port, item.Config, edit)
}

func (a *API) changePotWithConfig(item *store.PotInstance, templateID *string, port *int, candidateCfg datatypes.JSON, edit func(*gorm.DB) *gorm.DB) error {
	return a.db.Transaction(func(tx *gorm.DB) error {
		if templateID != nil {
			if err := lockPotTemplate(tx, *templateID); errors.Is(err, gorm.ErrRecordNotFound) {
				return errTemplateMissing
			} else if err != nil {
				return err
			}
		}
		if err := store.AdvancePotRevision(tx, item.NodeID); err != nil {
			return err
		}
		if port != nil {
			var peers []store.PotInstance
			if err := tx.Select("id", "config").Where("node_id = ? AND port = ? AND id <> ?", item.NodeID, *port, item.ID).Find(&peers).Error; err != nil {
				return err
			}
			for _, peer := range peers {
				if potsConflictOnBind(candidateCfg, peer.Config) {
					return errPotPortConflict
				}
			}
		}
		result := edit(tx)
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			return gorm.ErrRecordNotFound
		}
		return nil
	})
}

func potChangeFailed(c *gin.Context, err error, code, message string) {
	switch {
	case errors.Is(err, errPotPortConflict):
		fail(c, 409, "PORT_CONFLICT", "该节点端口已被其他蜜罐占用")
	case errors.Is(err, errTemplateMissing):
		fail(c, 404, "TEMPLATE_NOT_FOUND", "模板不存在")
	default:
		fail(c, 500, code, message)
	}
}
