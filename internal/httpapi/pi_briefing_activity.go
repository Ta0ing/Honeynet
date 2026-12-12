package httpapi

import (
	"context"
	"time"

	"github.com/honeynet/honeynet/internal/analytics"
	"gorm.io/gorm"
)

// Event availability is independent of deployment receipts. A missing
// projection, timeout or unreadable store is not evidence of zero activity.
func (a *API) piActivity(ctx context.Context, at time.Time) *analytics.InteractionActivity {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	to := at.Truncate(time.Millisecond)
	from := to.Add(-24 * time.Hour)
	var result analytics.InteractionActivity
	var err error
	if a.analytics == nil {
		result, err = sqlInteractionActivity(a.db.WithContext(ctx), from, to)
	} else if reader, ok := a.analytics.(analytics.InteractionQuery); ok {
		result, err = reader.InteractionActivity(ctx, from, to)
	} else {
		return nil
	}
	if err != nil {
		return nil
	}
	return &result
}

func sqlInteractionActivity(db *gorm.DB, from, to time.Time) (analytics.InteractionActivity, error) {
	mysql := db.Dialector.Name() == "mysql"
	types, service := analytics.InteractionTypesSQL, "service"
	if mysql {
		// Keep the indexed predicate, then exclude case/accent variants
		// admitted by the default collation before grouping event types.
		types += " AND CAST(event_type AS BINARY) IN " + analytics.InteractionTypeNamesSQL
		service = "CAST(service AS BINARY)"
	}
	field := func(name string) string {
		extract := "JSON_EXTRACT(payload, '$." + name + "')"
		if mysql {
			return "CAST(JSON_UNQUOTE(" + extract + ") AS BINARY)"
		}
		return "CASE WHEN json_valid(payload) THEN " + extract + " END"
	}
	noIntent := "COALESCE(" + field("intent") + ", '') = ''"
	if mysql {
		// JSON_UNQUOTE represents a JSON null as the literal text "null".
		noIntent += " OR JSON_TYPE(JSON_EXTRACT(payload, '$.intent')) = 'NULL'"
	}
	// The listener emits JSON integers. Missing retry times, strings and
	// booleans must not be coerced into a valid observation.
	integer := func(name string) string {
		path := "'$." + name + "'"
		extract := "JSON_EXTRACT(payload, " + path + ")"
		if mysql {
			return "CASE WHEN JSON_TYPE(" + extract + ") = 'INTEGER' THEN CAST(" + extract + " AS SIGNED) END"
		}
		return "CASE WHEN json_valid(payload) THEN CASE WHEN json_type(payload, " + path + ") = 'integer' THEN " + extract + " END END"
	}
	bucket := analytics.InteractionBucketSQL(service, noIntent, field, integer)
	query := "SELECT event_type, " + bucket + " AS response_kind, COUNT(*) FROM events WHERE " +
		types + " AND " + eventWindowSQL(db) + " GROUP BY event_type, response_kind"
	rows, err := db.Raw(query, from, to).Rows()
	if err != nil {
		return analytics.InteractionActivity{}, err
	}
	defer rows.Close()
	return analytics.ScanInteractionActivity(rows)
}

// Deployment gaps are comparable only for the same opted-in targets.
// Event counts are rolling-window context, never evidence of recovery.
func (w *piInteractionCoverage) sample(at time.Time) followupSample {
	s := followupSample{At: at, Scope: w.scope, Partial: !w.enabled() || w.Activity == nil}
	s.Values = []piMetric{{Label: "开启交互的实例", Value: int64(w.Web.Configured + w.Terminal.Configured)}}
	for _, channel := range []struct {
		title string
		d     piDeployment
	}{
		{"动态业务交互", w.Web}, {"业务对话", w.Chat}, {"模拟终端", w.Terminal},
	} {
		if channel.d.Configured > 0 {
			s.Values = append(s.Values, piMetric{Label: channel.title + "待核实", Value: int64(channel.d.Configured - channel.d.Applied)})
		}
	}
	if a := w.Activity; a != nil {
		s.Values = append(s.Values,
			piMetric{Label: "模型响应", Value: a.Web.Model + a.Chat.Model + a.Terminal.Model, Focus: "activity"},
			piMetric{Label: "本地回退", Value: a.Web.Fallback + a.Chat.Fallback + a.Terminal.Fallback, Focus: "activity"},
			piMetric{Label: "其中模型未配置", Value: a.Web.Unconfigured + a.Chat.Unconfigured + a.Terminal.Unconfigured, Focus: "activity"},
			piMetric{Label: "本地固定响应", Value: a.Web.Local + a.Chat.Local + a.Terminal.Local, Focus: "activity"},
			piMetric{Label: "来源待核实", Value: a.Web.Unknown + a.Chat.Unknown + a.Terminal.Unknown, Focus: "activity"},
		)
	}
	return s
}
