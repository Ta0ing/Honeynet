package httpapi

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/analytics"
	"gorm.io/gorm"
)

// Rank before looking up geography. This reads only nonempty locations from
// the same window, even if a source has many later events with no location.
func sqlSourceActivity(db *gorm.DB, from, to time.Time, source string) ([]analytics.AttackerCount, error) {
	seen := "ts"
	if db.Dialector.Name() == "sqlite" {
		// SQLite aggregates drop DATETIME type information and retain mixed
		// offsets. Compare canonical UTC timestamps at event precision.
		seen = "strftime('%Y-%m-%dT%H:%M:%fZ', ts)"
	}
	predicate := "TRIM(src_ip) <> ''"
	args := []any{from, to}
	if source != "" {
		predicate = "src_ip = ?"
		args = append(args, source)
	}
	query := `WITH observed AS (
			SELECT src_ip, event_id, TRIM(geo) AS geo, ` + seen + ` AS seen_at,
				TRIM(node_id) AS node_id, LOWER(TRIM(service)) AS service, TRIM(pot_id) AS pot_id
			FROM events WHERE ` + eventWindowSQL(db) + " AND " + predicate + `
		), ranked AS (
			SELECT src_ip, COUNT(*) AS n, MIN(seen_at) AS first_seen, MAX(seen_at) AS last_seen,
				COUNT(DISTINCT NULLIF(node_id, '')) AS node_count,
				COUNT(DISTINCT CASE WHEN service NOT IN ('', 'sense', 'decoy') THEN service END) AS service_count,
				COUNT(DISTINCT NULLIF(pot_id, '')) AS pot_count
			FROM observed GROUP BY src_ip
			ORDER BY n DESC, last_seen DESC, src_ip ASC LIMIT 10
		)
		SELECT src_ip, COALESCE((SELECT geo FROM observed
			WHERE observed.src_ip = ranked.src_ip AND geo <> ''
			ORDER BY seen_at DESC, event_id DESC LIMIT 1), ''),
			n, first_seen, last_seen, node_count, service_count, pot_count
		FROM ranked ORDER BY n DESC, last_seen DESC, src_ip ASC`
	rows, err := db.Raw(query, args...).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]analytics.AttackerCount, 0, 10)
	for rows.Next() {
		var item analytics.AttackerCount
		// database/sql also formats native MySQL times as RFC3339Nano when
		// scanning into strings, preserving the configured DSN location.
		var first, last string
		if err := rows.Scan(&item.SourceIP, &item.Geo, &item.Count, &first, &last,
			&item.NodeCount, &item.ServiceCount, &item.PotCount); err != nil {
			return nil, err
		}
		item.FirstSeen, item.LastSeen, err = parseEventTimeRange(first, last)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (a *API) sourceActivity(c *gin.Context) {
	window := 24 * time.Hour
	switch c.DefaultQuery("window", "24h") {
	case "24h":
	case "7d":
		window *= 7
	default:
		fail(c, http.StatusBadRequest, "INVALID_WINDOW", "来源统计仅支持近 24 小时或近 7 天")
		return
	}
	source := strings.TrimSpace(c.Query("src_ip"))
	if c.Query("src_ip") != "" && !analytics.ValidIP(source) {
		fail(c, http.StatusBadRequest, "INVALID_SOURCE", "请输入完整的 IPv4 或 IPv6 地址")
		return
	}
	now := time.Now().UTC()
	to := now
	if value, supplied := c.GetQuery("to"); supplied {
		_, parsed, err := parseEventTimeRange("", value)
		if err != nil || parsed.After(now) || parsed.Add(-window).Year() < 1970 {
			fail(c, http.StatusBadRequest, "INVALID_TIME_RANGE", "请使用 RFC3339 格式指定不晚于当前时间的截止时间")
			return
		}
		to = parsed
	}
	to = to.Truncate(time.Millisecond)
	from := to.Add(-window)
	if items, available := a.readSourceActivity(c, from, to, source); available {
		ok(c, gin.H{"from": from, "to": to, "items": items})
	}
}

// Preserve the existing seven-day dashboard array contract.
func (a *API) dashboardTopSources(c *gin.Context) {
	to := time.Now().UTC().Truncate(time.Millisecond)
	if items, available := a.readSourceActivity(c, to.Add(-7*24*time.Hour), to, ""); available {
		ok(c, items)
	}
}

func (a *API) readSourceActivity(c *gin.Context, from, to time.Time, source string) ([]analytics.AttackerCount, bool) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), 8*time.Second)
	defer cancel()
	var items []analytics.AttackerCount
	var err error
	if a.analytics != nil {
		items, err = a.analytics.TopAttackers(ctx, from, to, source)
	} else {
		items, err = sqlSourceActivity(a.db.WithContext(ctx), from, to, source)
	}
	if err != nil {
		fail(c, http.StatusServiceUnavailable, "ANALYTICS_UNAVAILABLE", "来源统计暂不可用")
		return nil, false
	}
	if items == nil {
		items = []analytics.AttackerCount{}
	}
	return items, true
}
