package clickhouse

import (
	"context"
	"errors"
	"time"

	"github.com/honeynet/honeynet/internal/analytics"
)

func (r *Repository) InteractionActivity(ctx context.Context, from, to time.Time) (analytics.InteractionActivity, error) {
	if from.IsZero() || to.Sub(from) != 24*time.Hour {
		return analytics.InteractionActivity{}, errors.New("interaction activity requires a 24-hour window")
	}
	builder := queryBuilder{}
	builder.add(analytics.InteractionTypesSQL)
	builder.eventTimeRange(from, to)
	// JSONExtractString also returns '' for objects and numbers. A web
	// page can only have a missing, null or empty intent.
	const noIntent = `JSONExtractRaw(payload, 'intent') IN ('','null','""')`
	text := func(field string) string {
		return "JSONExtractString(payload, '" + field + "')"
	}
	integer := func(field string) string {
		// Missing or quoted values must not default to zero. All valid
		// defense counters fit in two digits, so reject overflow as well.
		raw := "JSONExtractRaw(payload, '" + field + "')"
		return "if(length(" + raw + ") <= 2, toInt32OrNull(" + raw + "), NULL)"
	}
	bucket := analytics.InteractionBucketSQL("service", noIntent, text, integer)
	query := "SELECT event_type, " + bucket + " AS response_kind, toInt64(count()) FROM " +
		r.tableSQL() + " FINAL" + builder.where() + " GROUP BY event_type, response_kind"
	rows, err := r.conn.Query(ctx, query, builder.arguments...)
	if err != nil {
		return analytics.InteractionActivity{}, err
	}
	defer rows.Close()
	return analytics.ScanInteractionActivity(rows)
}
