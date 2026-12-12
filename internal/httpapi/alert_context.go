package httpapi

import (
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/gorm"
)

// Delivery records capture the channel at enqueue time. Keep the projection
// independent of today's channel configuration and of the raw delivery error.
type alertDeliveryView struct {
	ChannelName string     `json:"channel_name"`
	ChannelType string     `json:"channel_type"`
	Status      string     `json:"status"`
	Attempt     int        `json:"attempt"`
	LastAttempt *time.Time `json:"last_attempt,omitempty"`
	NextAttempt *time.Time `json:"next_attempt,omitempty"`
	DeliveredAt *time.Time `json:"delivered_at,omitempty"`
}

// A display name may itself have been copied from a channel configuration.
var privateAlertLabel = regexp.MustCompile(`(?i)://|@|:[0-9]{1,5}(/|$)|(?:token|key|secret|password)\s*[:=]`)

func alertLabel(name string) string {
	name = strings.TrimSpace(name)
	if privateAlertLabel.MatchString(name) {
		return ""
	}
	return name
}

func alertTimeIf(recorded bool, value *time.Time) *time.Time {
	if !recorded || value == nil || value.IsZero() {
		return nil
	}
	return value
}

func (a *API) alertContext(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	db := a.db.WithContext(c.Request.Context())
	var row struct {
		ID, RuleID, Status           string
		AckedAt                      *time.Time
		ThresholdName, DetectionName *string
	}
	// Alerts have a rule ID but no rule kind or historical rule snapshot.
	// Resolve both namespaces by ID, never by title or event contents.
	err := db.Model(&store.Alert{}).
		Select("alerts.id, alerts.status, alerts.acked_at, alerts.rule_id, ar.name AS threshold_name, dr.name AS detection_name").
		Joins("LEFT JOIN alert_rules ar ON ar.id = alerts.rule_id AND ar.deleted_at IS NULL").
		Joins("LEFT JOIN detection_rules dr ON dr.id = alerts.rule_id AND dr.deleted_at IS NULL").
		Take(&row, "alerts.id = ?", c.Param("id")).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		fail(c, http.StatusNotFound, "ALERT_NOT_FOUND", "告警不存在")
		return
	}
	if err != nil {
		fail(c, http.StatusServiceUnavailable, "ALERT_QUERY_FAILED", "告警详情查询暂不可用")
		return
	}

	rule := gin.H{"kind": "missing"}
	switch {
	case strings.TrimSpace(row.RuleID) == "":
		rule["kind"] = "none"
	case row.ThresholdName != nil && row.DetectionName != nil:
		rule["kind"] = "ambiguous"
	case row.ThresholdName != nil:
		rule["kind"], rule["current_name"] = "threshold", alertLabel(*row.ThresholdName)
	case row.DetectionName != nil:
		rule["kind"], rule["current_name"] = "detection", alertLabel(*row.DetectionName)
	}

	var deliveries []alertDeliveryView
	if err := db.Model(&store.AlertDelivery{}).
		Select("channel_name, channel_type, status, attempt, last_attempt, next_attempt, delivered_at").
		Where("alert_id = ?", row.ID).Order("created_at, id").Find(&deliveries).Error; err != nil {
		fail(c, http.StatusServiceUnavailable, "ALERT_QUERY_FAILED", "通知投递记录查询暂不可用")
		return
	}
	for i := range deliveries {
		d := &deliveries[i]
		d.ChannelName = alertLabel(d.ChannelName)
		// The dispatcher retains the old due date on terminal states and
		// can leave the previous last_attempt when a new cycle is queued.
		d.NextAttempt = alertTimeIf(d.Status == "pending" || d.Status == "retrying", d.NextAttempt)
		d.DeliveredAt = alertTimeIf(d.Status == "sent", d.DeliveredAt)
		d.LastAttempt = alertTimeIf(d.Attempt > 0, d.LastAttempt)
	}
	row.AckedAt = alertTimeIf(row.Status == "acked", row.AckedAt)
	ok(c, gin.H{"alert_id": row.ID, "status": row.Status, "acked_at": row.AckedAt, "rule": rule, "deliveries": deliveries})
}
