package clickhouse

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/honeynet/honeynet/internal/analytics"
)

const (
	eventCountQueryTimeout = 8 * time.Second
	eventListQueryTimeout  = 15 * time.Second
)

type queryBuilder struct {
	conditions  []string
	arguments   []any
	interaction bool
}

func (b *queryBuilder) add(condition string, arguments ...any) {
	b.conditions = append(b.conditions, condition)
	b.arguments = append(b.arguments, arguments...)
}

func (b queryBuilder) where() string {
	if len(b.conditions) == 0 {
		return ""
	}
	return " WHERE " + strings.Join(b.conditions, " AND ")
}

// clickhouse-go binds positional time.Time arguments at second precision.
// Compare DateTime64(3) events at their stored precision. Round an inclusive
// lower bound up if it falls between two representable instants.
const eventMillisSQL = "fromUnixTimestamp64Milli(?, 'UTC')"

func (b *queryBuilder) eventTimeRange(from, to time.Time) {
	if !from.IsZero() {
		millis := from.UnixMilli()
		if from.Nanosecond()%int(time.Millisecond) != 0 {
			millis++
		}
		b.add("event_time >= "+eventMillisSQL, millis)
	}
	if !to.IsZero() {
		b.add("event_time <= "+eventMillisSQL, to.UnixMilli())
	}
}

func eventConditions(filter analytics.EventFilter) (queryBuilder, error) {
	if err := analytics.ValidateRange(filter.From, filter.To); err != nil {
		return queryBuilder{}, err
	}
	builder := queryBuilder{}
	if filter.NodeID != "" {
		builder.add("node_id = ?", filter.NodeID)
	}
	if filter.PotID != "" {
		builder.add("pot_id = ?", filter.PotID)
	}
	if filter.SessionID != "" {
		if filter.Cursor != nil || filter.CursorMode {
			return queryBuilder{}, fmt.Errorf("interaction steps do not support a time cursor")
		}
		builder.interaction = true
		builder.add("session_id = ?", filter.SessionID)
	}
	if filter.DecoyID != "" {
		builder.add("decoy_id = ?", filter.DecoyID)
	}
	if filter.Service != "" {
		builder.add("service = ?", filter.Service)
	}
	if filter.EventType != "" {
		builder.add("event_type = ?", filter.EventType)
	}
	if filter.RiskLevel != "" {
		rank := analytics.EventRiskRank(filter.RiskLevel)
		if rank < 0 {
			return queryBuilder{}, fmt.Errorf("unsupported event risk %q", filter.RiskLevel)
		}
		builder.add(eventRiskSQL+" = ?", rank)
	}
	switch filter.EventClass {
	case "credential":
		builder.add("has_credential = 1")
	case "web":
		builder.add("startsWith(event_type, 'web.')")
	case "decoy":
		builder.add("startsWith(event_type, 'decoy.')")
	case "":
	default:
		return queryBuilder{}, fmt.Errorf("unsupported event class %q", filter.EventClass)
	}
	if filter.SourceIP != "" {
		builder.add("positionCaseInsensitive(src_ip, ?) > 0", filter.SourceIP)
	}
	if filter.ExactSourceIP != "" {
		builder.add("src_ip = ?", filter.ExactSourceIP)
	}
	if filter.ExactTargetIP != "" {
		builder.add("dst_ip = ?", filter.ExactTargetIP)
	}
	if episodeID := strings.TrimSpace(filter.EpisodeID); episodeID != "" {
		builder.add("episode_id = ?", episodeID)
	}
	if ingress := strings.TrimSpace(filter.IngressMode); ingress != "" {
		builder.add("ingress_mode = ?", normalizeIngressColumn(ingress))
	}
	if domainID := strings.TrimSpace(filter.NetworkDomainID); domainID != "" {
		builder.add("network_domain_id = ?", domainID)
	}
	if fp := strings.TrimSpace(filter.ClientFP); fp != "" {
		builder.add("client_fp = ?", fp)
	}
	if stackHint := strings.TrimSpace(filter.StackHint); stackHint != "" {
		builder.add("stack_hint = ?", stackHint)
	}
	if bcID := strings.TrimSpace(filter.CanaryBreadcrumbID); bcID != "" {
		builder.add("canary_breadcrumb_id = ?", bcID)
	}
	if sha := strings.ToLower(strings.TrimSpace(filter.ArtifactSHA256)); sha != "" {
		builder.add("artifact_sha256 = ?", sha)
	}
	if actor := strings.ToLower(strings.TrimSpace(filter.ActorClass)); actor != "" {
		builder.add("if(JSONExtractString(payload, 'client_assessment', 'actor_class') != '', JSONExtractString(payload, 'client_assessment', 'actor_class'), JSONExtractString(payload, 'actor_class')) = ?", actor)
	}
	builder.eventTimeRange(filter.From, filter.To)
	if filter.Cursor != nil {
		at := filter.Cursor.EventTime.UnixMilli()
		builder.add("(event_time < "+eventMillisSQL+" OR (event_time = "+eventMillisSQL+" AND event_id < ?))", at, at, filter.Cursor.EventID)
	}
	return builder, nil
}

func (r *Repository) List(ctx context.Context, filter analytics.EventFilter) (analytics.EventPage, error) {
	builder, err := eventConditions(filter)
	if err != nil {
		return analytics.EventPage{}, err
	}
	limit := analytics.ClampLimit(filter.Limit, 100, 1000)
	var total uint64
	totalKnown := !filter.CursorMode && !filter.SkipTotal
	if totalKnown {
		countFilter := filter
		countFilter.Cursor = nil
		countBuilder, countErr := eventConditions(countFilter)
		if countErr != nil {
			return analytics.EventPage{}, countErr
		}
		countCtx, cancelCount := context.WithTimeout(ctx, eventCountQueryTimeout)
		err = r.conn.QueryRow(countCtx, "SELECT count() FROM "+r.tableSQL()+" FINAL"+countBuilder.where(), countBuilder.arguments...).Scan(&total)
		cancelCount()
		if err != nil {
			return analytics.EventPage{}, fmt.Errorf("count clickhouse events: %w", err)
		}
	}
	fetchExtra := filter.CursorMode || filter.SkipTotal
	query, arguments, fetchLimit := buildEventListQuery(r.tableSQL(), builder, limit, filter.Offset, filter.CursorMode, filter.SkipTotal)
	queryCtx, cancelQuery := context.WithTimeout(ctx, eventListQueryTimeout)
	defer cancelQuery()
	rows, err := r.conn.Query(queryCtx, query, arguments...)
	if err != nil {
		return analytics.EventPage{}, fmt.Errorf("list clickhouse events: %w", err)
	}
	defer rows.Close()
	items := make([]analytics.Event, 0, fetchLimit)
	for rows.Next() {
		event, scanErr := scanEvent(rows)
		if scanErr != nil {
			return analytics.EventPage{}, fmt.Errorf("scan clickhouse event: %w", scanErr)
		}
		items = append(items, event)
	}
	if err := rows.Err(); err != nil {
		return analytics.EventPage{}, fmt.Errorf("iterate clickhouse events: %w", err)
	}
	hasMore := false
	if fetchExtra {
		hasMore = len(items) > limit
		if hasMore {
			items = items[:limit]
		}
	} else {
		hasMore = uint64(max(filter.Offset, 0)+len(items)) < total
	}
	page := analytics.EventPage{Items: items, Total: total, TotalKnown: totalKnown, HasMore: hasMore}
	if hasMore && len(items) > 0 && !builder.interaction {
		last := items[len(items)-1]
		page.NextCursor = &analytics.Cursor{EventTime: last.EventTime, EventID: last.EventID}
	}
	return page, nil
}

func buildEventListQuery(table string, builder queryBuilder, limit, offset int, cursorMode, skipTotal bool) (string, []any, int) {
	order := "event_time DESC,event_id DESC"
	if builder.interaction {
		order = "JSONExtractUInt(payload, 'step') DESC, " + order
	}
	base := "SELECT " + eventColumns + " FROM " + table + " FINAL" + builder.where() + " ORDER BY " + order + " LIMIT ?"
	arguments := append([]any(nil), builder.arguments...)
	if cursorMode || skipTotal {
		fetchLimit := limit + 1
		if skipTotal && offset > 0 {
			return base + " OFFSET ?", append(arguments, uint64(fetchLimit), uint64(offset)), fetchLimit
		}
		return base, append(arguments, uint64(fetchLimit)), fetchLimit
	}
	return base + " OFFSET ?", append(arguments, uint64(limit), uint64(max(offset, 0))), limit
}

func (r *Repository) Dashboard(ctx context.Context, from, to time.Time) (analytics.DashboardStats, error) {
	if err := analytics.ValidateRange(from, to); err != nil {
		return analytics.DashboardStats{}, err
	}
	builder := queryBuilder{}
	builder.eventTimeRange(from, to)
	var stats analytics.DashboardStats
	if err := r.conn.QueryRow(ctx, "SELECT count() FROM "+r.tableSQL()+" FINAL"+builder.where(), builder.arguments...).Scan(&stats.Events); err != nil {
		return analytics.DashboardStats{}, fmt.Errorf("query clickhouse dashboard: %w", err)
	}
	return stats, nil
}

func (r *Repository) Trends(ctx context.Context, from, to time.Time) ([]analytics.DayCount, error) {
	if err := analytics.ValidateRange(from, to); err != nil {
		return nil, err
	}
	builder := rangeConditions(from, to)
	rows, err := r.conn.Query(ctx, "SELECT toStartOfDay(event_time, 'UTC') AS day,count() AS count FROM "+r.tableSQL()+" FINAL"+builder.where()+" GROUP BY day ORDER BY day", builder.arguments...)
	if err != nil {
		return nil, fmt.Errorf("query clickhouse trends: %w", err)
	}
	defer rows.Close()
	items := []analytics.DayCount{}
	for rows.Next() {
		var item analytics.DayCount
		var day time.Time
		if err := rows.Scan(&day, &item.Count); err != nil {
			return nil, err
		}
		item.Day = day.UTC().Format("2006-01-02")
		items = append(items, item)
	}
	return items, rows.Err()
}

func (r *Repository) TopAttackers(ctx context.Context, from, to time.Time, exactSourceIP string) ([]analytics.AttackerCount, error) {
	if from.IsZero() || to.Before(from) || to.Sub(from) > 7*24*time.Hour {
		return nil, fmt.Errorf("invalid source activity window")
	}
	builder := queryBuilder{}
	builder.eventTimeRange(from, to)
	if exactSourceIP != "" {
		builder.add("src_ip = ?", exactSourceIP)
	} else {
		builder.add("trimBoth(src_ip) != ''")
	}
	query := `SELECT src_ip,
		argMaxIf(trimBoth(geo), tuple(event_time, event_id), trimBoth(geo) != '') AS latest_geo,
		count() AS n, min(event_time), max(event_time) AS last_seen,
		uniqExactIf(trimBoth(node_id), trimBoth(node_id) != ''),
		uniqExactIf(lower(trimBoth(service)), lower(trimBoth(service)) NOT IN ('', 'sense', 'decoy')),
		uniqExactIf(trimBoth(pot_id), trimBoth(pot_id) != '')
		FROM ` + r.tableSQL() + ` FINAL` + builder.where() + `
		GROUP BY src_ip ORDER BY n DESC, last_seen DESC, src_ip ASC LIMIT 10`
	rows, err := r.conn.Query(ctx, query, builder.arguments...)
	if err != nil {
		return nil, fmt.Errorf("query clickhouse top attackers: %w", err)
	}
	defer rows.Close()
	items := make([]analytics.AttackerCount, 0, 10)
	for rows.Next() {
		var item analytics.AttackerCount
		if err := rows.Scan(&item.SourceIP, &item.Geo, &item.Count, &item.FirstSeen, &item.LastSeen,
			&item.NodeCount, &item.ServiceCount, &item.PotCount); err != nil {
			return nil, err
		}
		item.FirstSeen = item.FirstSeen.UTC()
		item.LastSeen = item.LastSeen.UTC()
		items = append(items, item)
	}
	return items, rows.Err()
}

func (r *Repository) CountByNodes(ctx context.Context, nodeIDs []string) (map[string]uint64, error) {
	result := make(map[string]uint64, len(nodeIDs))
	if len(nodeIDs) == 0 {
		return result, nil
	}
	query := "SELECT node_id,count() FROM " + r.tableSQL() + " FINAL WHERE node_id IN (?) GROUP BY node_id"
	rows, err := r.conn.Query(ctx, query, nodeIDs)
	if err != nil {
		return nil, fmt.Errorf("count clickhouse events by node: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var nodeID string
		var count uint64
		if err := rows.Scan(&nodeID, &count); err != nil {
			return nil, err
		}
		result[nodeID] = count
	}
	return result, rows.Err()
}

// AggregateSourceActivity computes per-source event and ingress-mode counts
// in a single ClickHouse GROUP BY src_ip query.
func (r *Repository) AggregateSourceActivity(ctx context.Context, since time.Time, limit int) ([]analytics.SourceActivityRow, error) {
	limit = analytics.ClampLimit(limit, 10, 1000)
	builder := queryBuilder{}
	builder.add("trimBoth(src_ip) != ''")
	builder.eventTimeRange(since, time.Time{})
	query := `SELECT src_ip,
		count() AS events,
		countIf(ingress_mode = 'edge_forward') AS edge_forward,
		countIf(ingress_mode = 'waf_traction') AS waf_traction,
		countIf(ingress_mode = 'darkip_migration') AS darkip_migration
		FROM ` + r.tableSQL() + ` FINAL` + builder.where() + `
		GROUP BY src_ip ORDER BY events DESC, src_ip ASC LIMIT ?`
	args := append(append([]any(nil), builder.arguments...), uint64(limit))
	rows, err := r.conn.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("aggregate clickhouse source activity: %w", err)
	}
	defer rows.Close()
	items := make([]analytics.SourceActivityRow, 0, min(limit, 64))
	for rows.Next() {
		var row analytics.SourceActivityRow
		if err := rows.Scan(&row.SourceIP, &row.Events, &row.EdgeForward, &row.WAFTraction, &row.DarkIPMigration); err != nil {
			return nil, err
		}
		items = append(items, row)
	}
	return items, rows.Err()
}

var _ analytics.SourceActivityAggregator = (*Repository)(nil)

func rangeConditions(from, to time.Time) queryBuilder {
	builder := queryBuilder{}
	if !from.IsZero() {
		builder.add("event_time >= ?", from.UTC())
	}
	if !to.IsZero() {
		builder.add("event_time <= ?", to.UTC())
	}
	return builder
}
