package httpapi

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

func (a *API) assetMarkerRoutes(authed *gin.RouterGroup) {
	m := authed.Group("/asset-markers", requireRoles("admin", "operator", "viewer"), limitRequestBody(1024))
	m.GET("", a.readAssetMarkers)
	m.GET("/:id/hits", a.readAssetMarkers)
	m.POST("", requireRoles("admin"), a.registerAssetMarker)
	m.PUT("/:id", requireRoles("admin"), a.toggleAssetMarker)
	m.POST("/import", requireRoles("admin", "operator"), a.importAssetMarker)
}

var markerLabel = regexp.MustCompile(`^LAB-(CLOUD|IDENTITY)-[0-9]{6}$`)
var errMarkerConflict = errors.New("asset marker changed")

func markerKind(label string) string {
	if !markerLabel.MatchString(label) {
		return ""
	}
	if strings.HasPrefix(label, "LAB-CLOUD-") {
		return "cloud"
	}
	return "identity"
}

func markerBody(c *gin.Context, out any) bool {
	dec := json.NewDecoder(c.Request.Body)
	dec.DisallowUnknownFields()
	if dec.Decode(out) == nil && dec.Decode(new(any)) == io.EOF {
		return true
	}
	fail(c, 400, "INVALID_MARKER", "仅接受指定的合成标记字段，大小不超过 1 KiB")
	return false
}

func markerFailure(c *gin.Context, err error) {
	switch {
	case errors.Is(err, gorm.ErrRecordNotFound):
		fail(c, 404, "MARKER_NOT_FOUND", "标记不存在")
	case errors.Is(err, errMarkerConflict), errors.Is(err, gorm.ErrDuplicatedKey),
		strings.Contains(err.Error(), "Duplicate entry"), strings.Contains(err.Error(), "UNIQUE constraint"):
		fail(c, 409, "MARKER_CONFLICT", "标记已变更或编号已使用，请核对后重试")
	default:
		fail(c, 503, "MARKER_UNAVAILABLE", "标记记录暂不可用，请稍后重试")
	}
}

func (a *API) registerAssetMarker(c *gin.Context) {
	var in struct {
		Label string `json:"label"`
	}
	if !markerBody(c, &in) {
		return
	}
	kind := markerKind(in.Label)
	if kind == "" {
		fail(c, 400, "INVALID_LABEL", "请使用 LAB-CLOUD- 或 LAB-IDENTITY- 加六位数字的合成标记")
		return
	}
	item := store.AssetMarker{Base: store.NewBase(), Label: in.Label, Kind: kind, Revision: 1}
	if err := a.db.WithContext(c.Request.Context()).Create(&item).Error; err != nil {
		markerFailure(c, err)
		return
	}
	setAuditChange(c, "asset_marker", item.ID, nil, gin.H{"kind": kind, "enabled": false})
	created(c, item)
}

func (a *API) toggleAssetMarker(c *gin.Context) {
	var in struct {
		Enabled  *bool `json:"enabled"`
		Revision int64 `json:"revision"`
	}
	if !markerBody(c, &in) {
		return
	}
	if in.Enabled == nil || in.Revision < 1 {
		fail(c, 400, "INVALID_MARKER", "请提供状态与标记版本")
		return
	}
	updates := map[string]any{"enabled": *in.Enabled, "active_since": nil, "revision": gorm.Expr("revision + 1")}
	if *in.Enabled {
		updates["active_since"] = time.Now().UTC().Truncate(time.Millisecond)
	}
	id := c.Param("id")
	res := a.db.WithContext(c.Request.Context()).Model(&store.AssetMarker{}).
		Where("id = ? AND revision = ? AND enabled <> ?", id, in.Revision, *in.Enabled).Updates(updates)
	if res.Error != nil {
		markerFailure(c, res.Error)
	} else if res.RowsAffected != 1 {
		markerFailure(c, errMarkerConflict)
	} else {
		setAuditChange(c, "asset_marker", id, !*in.Enabled, *in.Enabled)
		okEmpty(c)
	}
}

type markerHistoryRow struct {
	store.AssetMarkerHit
	AlertStatus string `json:"alert_status"`
}

func (a *API) readAssetMarkers(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	p, size := page(c)
	var result gin.H
	err := a.db.WithContext(c.Request.Context()).Transaction(func(tx *gorm.DB) error {
		var total int64
		id := c.Param("id")
		if id == "" {
			if err := tx.Model(&store.AssetMarker{}).Count(&total).Error; err != nil {
				return err
			}
			items := []store.AssetMarker{}
			if int64(p-1) <= total/int64(size) {
				if err := tx.Order("created_at DESC, id").Limit(size).Offset((p - 1) * size).Find(&items).Error; err != nil {
					return err
				}
			}
			result = pageResult(items, total, p, size)
			return nil
		}
		var item store.AssetMarker
		if err := tx.First(&item, "id = ?", id).Error; err != nil {
			return err
		}
		rows := []markerHistoryRow{}
		if int64(p-1) <= item.HitCount/int64(size) {
			err := tx.Model(&store.AssetMarkerHit{}).Select("asset_marker_hits.*, alerts.status AS alert_status").
				Joins("LEFT JOIN alerts ON alerts.id = asset_marker_hits.alert_id AND alerts.deleted_at IS NULL").
				Where("asset_marker_hits.marker_id = ?", id).Order("asset_marker_hits.observed_at DESC, asset_marker_hits.id").
				Limit(size).Offset((p - 1) * size).Scan(&rows).Error
			if err != nil {
				return err
			}
		}
		result = pageResult(rows, item.HitCount, p, size)
		result["marker"] = item
		return nil
	})
	if err != nil {
		markerFailure(c, err)
		return
	}
	ok(c, result)
}

type markerImport struct {
	Label      string    `json:"label"`
	RecordID   string    `json:"record_id"`
	ObservedAt time.Time `json:"observed_at"`
	Action     string    `json:"action"`
}

func (in markerImport) valid() bool {
	id, err := uuid.Parse(in.RecordID)
	if err != nil || id == uuid.Nil || id.String() != in.RecordID || in.ObservedAt.IsZero() || in.ObservedAt.After(time.Now()) {
		return false
	}
	switch markerKind(in.Label) {
	case "cloud":
		return in.Action == "metadata_read" || in.Action == "resource_list"
	case "identity":
		return in.Action == "directory_lookup" || in.Action == "group_lookup"
	}
	return false
}

// A manual inventory match creates an informational alert in the console only.
// It neither creates an Agent event nor queues a delivery to any external channel.
func (a *API) importAssetMarker(c *gin.Context) {
	var in markerImport
	if !markerBody(c, &in) {
		return
	}
	if !in.valid() {
		fail(c, 400, "INVALID_IMPORT", "请核对合成标记、动作、原记录 UUID 和非未来的观测时间")
		return
	}
	in.ObservedAt = in.ObservedAt.UTC().Truncate(time.Millisecond)
	var marker store.AssetMarker
	var hit store.AssetMarkerHit
	var alert store.Alert
	err := a.db.WithContext(c.Request.Context()).Transaction(func(tx *gorm.DB) error {
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("label = ?", in.Label).Limit(1).Find(&marker).Error; err != nil {
			return err
		}
		if err := tx.Where("record_id = ?", in.RecordID).Limit(1).Find(&hit).Error; err != nil {
			return err
		}
		if hit.ID != "" {
			if hit.MarkerID != marker.ID || hit.Action != in.Action || !hit.ObservedAt.Equal(in.ObservedAt) {
				return errMarkerConflict
			}
			return nil
		}
		if marker.Label != in.Label || marker.Kind != markerKind(in.Label) || !marker.Enabled ||
			marker.ActiveSince == nil || in.ObservedAt.Before(*marker.ActiveSince) {
			return nil
		}
		kind := map[string]string{"cloud": "云资产", "identity": "身份"}[marker.Kind]
		alert = store.Alert{
			Base: store.NewBase(), Level: "info", Status: "new", Service: "标记比对",
			Title:       "手工导入 · " + kind + "标记匹配",
			Description: fmt.Sprintf("手工导入的脱敏记录与 %s 匹配，请人工复核。观测时间 %s。", marker.Label, in.ObservedAt.Format(time.RFC3339)),
			Fingerprint: fmt.Sprintf("%x", sha256.Sum256([]byte("manual-marker|"+in.RecordID))),
		}
		hit = store.AssetMarkerHit{Base: store.NewBase(), MarkerID: marker.ID, RecordID: in.RecordID,
			ObservedAt: in.ObservedAt, Action: in.Action, AlertID: alert.ID, OperatorID: currentUser(c).ID}
		if err := tx.Create(&hit).Error; err != nil {
			return err
		}
		if err := tx.Create(&alert).Error; err != nil {
			return err
		}
		updates := map[string]any{"hit_count": gorm.Expr("hit_count + 1")}
		if marker.LastHitAt == nil || marker.LastHitAt.Before(in.ObservedAt) {
			updates["last_hit_at"] = in.ObservedAt
		}
		return tx.Model(&marker).Updates(updates).Error
	})
	if err != nil {
		markerFailure(c, err)
		return
	}
	if alert.ID != "" && a.hub != nil {
		a.hub.Broadcast("alert.new", alert)
	}
	result := gin.H{"matched": hit.ID != "", "duplicate": hit.ID != "" && alert.ID == "", "alert_id": hit.AlertID}
	setAuditChange(c, "manual_asset_match", marker.ID, nil, result)
	ok(c, result)
}
