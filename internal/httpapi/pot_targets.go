package httpapi

import (
	"errors"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/store"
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

// Lock new bindings in the same order as a template edit (template, then
// node). Port checks, the revision and the actual edit share the node lock.
func (a *API) changePot(item *store.PotInstance, templateID *string, port *int, edit func(*gorm.DB) *gorm.DB) error {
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
			var count int64
			if err := tx.Model(&store.PotInstance{}).Where("node_id = ? AND port = ? AND id <> ?", item.NodeID, *port, item.ID).Count(&count).Error; err != nil {
				return err
			}
			if count != 0 {
				return errPotPortConflict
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
