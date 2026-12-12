package clickhouse

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/honeynet/honeynet/internal/analytics"
)

const eventRiskSQL = `arrayMax(arrayMap(hit ->
	CASE lower(trimBoth(JSONExtractString(hit, 'severity')))` + analytics.DetectionRiskCases + `,
	JSONExtractArrayRaw(detections)))`

// EventInsights reads the same FINAL rows as List in one query. Expand only
// five dimensions per event, never one row per detection. The sixth slot
// accommodates unrated events in addition to the five severity levels.
func (r *Repository) EventInsights(ctx context.Context, from, to time.Time) (analytics.EventInsights, error) {
	if from.IsZero() || to.Sub(from) != 24*time.Hour {
		return analytics.EventInsights{}, errors.New("event insights require a 24-hour window")
	}
	builder := queryBuilder{}
	builder.eventTimeRange(from, to)
	query := `SELECT pair.1 AS dimension, pair.2 AS bucket, count() AS n
		FROM (
			SELECT arrayJoin([
				('service', toString(service)),
				('pot_id', pot_id),
				('dst_ip', dst_ip),
				('event_type', toString(event_type)),
				('risk', toString(` + eventRiskSQL + `))
			]) AS pair
			FROM ` + r.tableSQL() + ` FINAL` + builder.where() + `
		)
		WHERE trimBoth(pair.2) != ''
			AND (pair.1 != 'service' OR lower(trimBoth(pair.2)) NOT IN ('sense', 'decoy'))
		GROUP BY dimension, bucket
		ORDER BY dimension, n DESC, bucket ASC
		LIMIT 6 BY dimension`
	rows, err := r.conn.Query(ctx, query, builder.arguments...)
	if err != nil {
		return analytics.EventInsights{}, fmt.Errorf("query clickhouse event insights: %w", err)
	}
	defer rows.Close()
	return analytics.ScanEventInsights(rows, from, to)
}
