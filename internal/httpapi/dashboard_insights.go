package httpapi

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/analytics"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/gorm"
)

func eventRiskFilter(c *gin.Context) (string, bool) {
	level := c.Query("risk_level")
	if level != "" && analytics.EventRiskRank(level) < 0 {
		fail(c, http.StatusBadRequest, "INVALID_RISK_LEVEL", "事件风险等级无效")
		return "", false
	}
	return level, true
}

// Both the distribution and the event list use the highest severity on
// each event. A missing, empty or unrecognized detection array scores zero.
func eventRiskSQL(db *gorm.DB) string {
	if db.Dialector.Name() == "sqlite" {
		return `COALESCE((SELECT MAX(CASE LOWER(TRIM(
			CASE WHEN hit.type = 'object' THEN json_extract(hit.value, '$.severity') END
		))` + analytics.DetectionRiskCases + `)
		FROM json_each(CASE WHEN json_valid(events.detections) THEN
			CASE WHEN json_type(events.detections) = 'array' THEN events.detections END
		END) AS hit), 0)`
	}
	return `COALESCE((SELECT MAX(CASE LOWER(TRIM(hit.severity))` + analytics.DetectionRiskCases + `)
		FROM JSON_TABLE(
			IF(JSON_TYPE(events.detections) = 'ARRAY', events.detections, JSON_ARRAY()),
			'$[*]' COLUMNS (severity VARCHAR(64) PATH '$.severity' NULL ON EMPTY NULL ON ERROR)
		) AS hit), 0)`
}

func filterEventRisk(q *gorm.DB, level string) *gorm.DB {
	if level == "" {
		return q
	}
	return q.Where(eventRiskSQL(q)+" = ?", analytics.EventRiskRank(level))
}

// Use a single statement so all five dimensions refer to the same snapshot.
// Raw packets, payloads and source addresses never leave the event store.
func sqlEventInsights(db *gorm.DB, from, to time.Time) (analytics.EventInsights, error) {
	query := `WITH observations AS (
			SELECT service, pot_id, dst_ip, event_type, ` + eventRiskSQL(db) + ` AS risk_rank
			FROM events WHERE ` + eventWindowSQL(db) + `
		), services AS (
			SELECT service AS name, COUNT(*) AS n FROM observations
			WHERE LOWER(TRIM(service)) NOT IN ('', 'sense', 'decoy')
			GROUP BY service ORDER BY n DESC, service LIMIT 5
		), pots AS (
			SELECT pot_id AS name, COUNT(*) AS n FROM observations
			WHERE TRIM(pot_id) <> '' GROUP BY pot_id ORDER BY n DESC, pot_id LIMIT 5
		), targets AS (
			SELECT dst_ip AS name, COUNT(*) AS n FROM observations
			WHERE TRIM(dst_ip) <> '' GROUP BY dst_ip ORDER BY n DESC, dst_ip LIMIT 5
		), behaviors AS (
			SELECT event_type AS name, COUNT(*) AS n FROM observations
			WHERE TRIM(event_type) <> '' GROUP BY event_type ORDER BY n DESC, event_type LIMIT 5
		)
		SELECT 'service' AS dimension, name, n FROM services
		UNION ALL SELECT 'pot_id', name, n FROM pots
		UNION ALL SELECT 'dst_ip', name, n FROM targets
		UNION ALL SELECT 'event_type', name, n FROM behaviors
		UNION ALL SELECT 'risk', risk_rank, COUNT(*) FROM observations GROUP BY risk_rank
		ORDER BY dimension, n DESC, name ASC`
	rows, err := db.Raw(query, from, to).Rows()
	if err != nil {
		return analytics.EventInsights{}, err
	}
	defer rows.Close()
	return analytics.ScanEventInsights(rows, from, to)
}

type dashboardInsightsView struct {
	analytics.EventInsights
	PotNames map[string]string `json:"pot_names,omitempty"`
}

// Names are optional current control-plane metadata. Keep IDs as the group
// keys, even for renamed, deleted or temporarily unavailable instances.
func (a *API) dashboardPotNames(ctx context.Context, pots []analytics.NamedCount) map[string]string {
	if a.db == nil || len(pots) == 0 {
		return nil
	}
	ids := make([]string, 0, len(pots))
	for _, pot := range pots {
		ids = append(ids, pot.Name)
	}
	ctx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	var rows []struct{ ID, Name string }
	if err := a.db.WithContext(ctx).Model(&store.PotInstance{}).
		Select("id", "name").Where("id IN ?", ids).Find(&rows).Error; err != nil {
		return nil
	}
	names := make(map[string]string, len(rows))
	for _, row := range rows {
		if name := strings.TrimSpace(row.Name); name != "" {
			names[row.ID] = name
		}
	}
	return names
}

func (a *API) dashboardInsights(c *gin.Context) {
	now := time.Now().UTC()
	_, to, err := parseEventTimeRange("", c.Query("to"))
	if err != nil || to.After(now) || (!to.IsZero() && to.Unix() < 86400) || c.Query("from") != "" {
		fail(c, http.StatusBadRequest, "INVALID_TIME_RANGE", "请使用 RFC3339 格式指定不晚于当前时间的截止时间，统计窗口固定为 24 小时")
		return
	}
	if to.IsZero() {
		to = now
	}
	to = to.Truncate(time.Millisecond)
	from := to.Add(-24 * time.Hour)
	ctx, cancel := context.WithTimeout(c.Request.Context(), 8*time.Second)
	defer cancel()
	var result analytics.EventInsights
	if a.analytics == nil {
		result, err = sqlEventInsights(a.db.WithContext(ctx), from, to)
	} else if reader, supported := a.analytics.(analytics.InsightsQuery); supported {
		result, err = reader.EventInsights(ctx, from, to)
	} else {
		fail(c, http.StatusServiceUnavailable, "ANALYTICS_UNAVAILABLE", "事件分布暂不可用")
		return
	}
	if err != nil {
		fail(c, http.StatusServiceUnavailable, "ANALYTICS_UNAVAILABLE", "事件分布暂不可用")
		return
	}
	ok(c, dashboardInsightsView{EventInsights: result, PotNames: a.dashboardPotNames(ctx, result.Pots)})
}
