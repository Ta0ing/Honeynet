package httpapi

import (
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/gorm"
)

func (a *API) dashboardSummary(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	now := time.Now().UTC().Truncate(time.Millisecond)
	values := gin.H{}
	available := map[string]bool{}
	set := func(key string, value any, err error) {
		available[key] = err == nil
		if err != nil {
			values[key] = nil
			return
		}
		values[key] = value
	}
	count := func(key string, query *gorm.DB) {
		var value int64
		err := query.WithContext(c.Request.Context()).Count(&value).Error
		set(key, value, err)
	}
	count("nodes", a.db.Model(&store.Node{}))
	count("online_nodes", a.db.Model(&store.Node{}).Where("status IN ?", []string{"online", "degraded"}))
	count("degraded_nodes", a.db.Model(&store.Node{}).Where("status = ?", "degraded"))
	count("pots", a.db.Model(&store.PotInstance{}))
	count("running_pots", a.db.Model(&store.PotInstance{}).Where("actual_status = ?", "running"))
	count("unsettled_pots", a.unsettledPots(a.db.Model(&store.PotInstance{})))
	alerts, alertErr := readPendingAlerts(a.db.WithContext(c.Request.Context()), now)
	set("new_alerts", alerts.Pending, alertErr)
	set("urgent_alerts", alerts.Urgent, alertErr)
	set("aging_alerts", alerts.Aging, alertErr)
	since := now.Add(-24 * time.Hour)
	if a.analytics != nil {
		stats, err := a.analytics.Dashboard(c.Request.Context(), since, now)
		set("events_24h", stats.Events, err)
	} else {
		count("events_24h", a.db.Model(&store.AttackEvent{}).Where(eventWindowSQL(a.db), since, now))
	}
	values["server_healthy"] = available["nodes"] && available["online_nodes"] && available["degraded_nodes"] && available["pots"] && available["running_pots"] && available["unsettled_pots"] && available["new_alerts"]
	values["metrics_available"] = available
	values["observed_at"] = now.UTC()
	values["version"] = a.cfg.Version
	values["ipv6_capable"] = true
	values["geoip_enabled"] = a.geoIP != nil
	values["analytics"] = a.currentAnalyticsStatus(c.Request.Context())
	ok(c, values)
}

func (a *API) dashboardTrends(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	days, _ := strconv.Atoi(c.DefaultQuery("days", "7"))
	if days < 1 || days > 30 {
		days = 7
	}
	now := time.Now().UTC()
	from := now.AddDate(0, 0, -days+1).Truncate(24 * time.Hour)
	if a.analytics != nil {
		rows, err := a.analytics.Trends(c.Request.Context(), from, now)
		if err != nil {
			fail(c, 503, "ANALYTICS_UNAVAILABLE", "安全分析服务的趋势查询暂不可用")
			return
		}
		result := make([]gin.H, 0, len(rows))
		for _, row := range rows {
			result = append(result, gin.H{"day": row.Day, "count": row.Count})
		}
		ok(c, result)
		return
	}
	type row struct {
		Day   string `json:"day"`
		Count int64  `json:"count"`
	}
	rows := make([]row, 0)
	// Bind UTC boundaries as time values so the SQL driver converts them to
	// its configured location. DATE(ts) would instead group by the DSN's local day.
	ts, bound := sqlClock(a.db, "ts")
	bucket := "CASE "
	var boundaries []any
	for day := 0; day < days; day++ {
		start := from.AddDate(0, 0, day)
		bucket += "WHEN " + ts + " < " + bound + " THEN ? "
		boundaries = append(boundaries, start.AddDate(0, 0, 1), start.Format("2006-01-02"))
	}
	bucket += "END AS day, COUNT(*) AS count"
	if err := a.db.WithContext(c.Request.Context()).Model(&store.AttackEvent{}).Select(bucket, boundaries...).Where(eventWindowSQL(a.db), from, now).Group("day").Order("day").Scan(&rows).Error; err != nil {
		fail(c, 503, "ANALYTICS_UNAVAILABLE", "安全分析服务的趋势查询暂不可用")
		return
	}
	ok(c, rows)
}
