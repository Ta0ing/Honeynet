package clickhouse

import (
	"context"
	"fmt"
	"time"

	"github.com/honeynet/honeynet/internal/analytics"
)

func (r *Repository) RecentEvents(ctx context.Context, to time.Time) ([]analytics.RecentEvent, error) {
	query := `SELECT event_id, event_time, node_id, src_ip, src_port, dst_ip, dst_port, service, event_type
		FROM ` + r.tableSQL() + ` FINAL WHERE event_time <= ` + eventMillisSQL + `
		ORDER BY event_time DESC, event_id DESC LIMIT ?`
	rows, err := r.conn.Query(ctx, query, to.UnixMilli(), uint64(analytics.RecentEventLimit))
	if err != nil {
		return nil, fmt.Errorf("query recent clickhouse events: %w", err)
	}
	defer rows.Close()
	items := make([]analytics.RecentEvent, 0, analytics.RecentEventLimit)
	for rows.Next() {
		var event analytics.RecentEvent
		if err := rows.Scan(&event.EventID, &event.EventTime, &event.NodeID, &event.SourceIP, &event.SourcePort,
			&event.TargetIP, &event.TargetPort, &event.Service, &event.EventType); err != nil {
			return nil, fmt.Errorf("scan recent clickhouse event: %w", err)
		}
		items = append(items, event)
	}
	return items, rows.Err()
}
