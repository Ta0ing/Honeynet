package analytics

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/store"
)

// Stores that cannot provide this projection must not be queried for raw rows.
type InteractionQuery interface {
	InteractionActivity(context.Context, time.Time, time.Time) (InteractionActivity, error)
}

type InteractionActivity struct {
	Web      InteractionCounts `json:"web"`
	Chat     InteractionCounts `json:"chat"`
	Terminal InteractionCounts `json:"terminal"`
	Probes   ProbeCounts       `json:"probes,omitzero"`
}

// Count recorded actions only. Repeated rate-limited requests within
// the same window do not produce further defense events.
type ProbeCounts struct {
	Observed int64 `json:"observed"`
	Limited  int64 `json:"limited"`
	Unknown  int64 `json:"unknown"`
}

type InteractionCounts struct {
	Model        int64 `json:"model"`
	Fallback     int64 `json:"fallback"`
	Unconfigured int64 `json:"unconfigured"` // included in Fallback
	Local        int64 `json:"local"`
	Unknown      int64 `json:"unknown"`
}

const InteractionTypeNamesSQL = "('" + protocol.AIInteractionCapability + "', '" +
	protocol.AIChatCapability + "', '" + protocol.AITerminalCapability + "', '" + protocol.AIDefenseCapability + "')"
const InteractionTypesSQL = "event_type IN " + InteractionTypeNamesSQL

// Only the built-in service catalog contributes SQL literals. Template
// listeners can emit defense events independently of a page session.
var probeServicesSQL = func() string {
	var codes []string
	for _, code := range store.CurrentPotServiceCodes() {
		if store.IsWebPotService(code) {
			codes = append(codes, "'"+strings.ReplaceAll(code, "'", "''")+"'")
		}
	}
	return "(" + strings.Join(codes, ",") + ")"
}()

func probeBucketSQL(service string, field, integer func(string) string) string {
	action, hits, retry := field("action"), integer("hits"), integer("retry_after_seconds")
	return `CASE WHEN ` + service + ` IN ` + probeServicesSQL + `
		AND ` + integer("threshold") + ` = 3 AND ` + integer("window_seconds") + ` = 30
	THEN CASE
		WHEN ` + action + ` = 'observe' AND ` + hits + ` IN (1,2) AND ` + retry + ` = 0 THEN 'observed'
		WHEN ` + action + ` = 'rate_limit' AND ` + hits + ` = 3 AND ` + retry + ` BETWEEN 1 AND 30 THEN 'limited'
		ELSE 'unknown' END
	ELSE 'unknown' END`
}

// Ingestion sets session_id only after validating the interaction step.
// Check that it still matches the evidence and that the scene permits this
// response. Neither the ID nor any payload field can become a group key.
func InteractionBucketSQL(service, noIntent string, field, integer func(string) string) string {
	stage, intent := field("stage"), field("intent")
	source, reason := field("source"), field("reason")
	return `CASE WHEN event_type = '` + protocol.AIDefenseCapability + `' THEN ` + probeBucketSQL(service, field, integer) + `
	WHEN length(session_id) = 32 AND session_id = ` + field("interaction_id") + ` AND (
		(event_type = '` + protocol.AIInteractionCapability + `' AND ` + service + ` IN ('http','https')
			AND ` + stage + ` IN ('overview','details','history') AND (` + noIntent + `) AND ` + source + ` <> 'local')
		OR (event_type = '` + protocol.AIChatCapability + `' AND ` + service + ` IN ('http','https') AND ` + stage + ` = 'chat'
			AND CASE WHEN ` + source + ` = 'local' THEN ` + intent + ` IN ('welcome','help','unknown')
				ELSE ` + intent + ` IN ('status','details','history','total') END)
		OR (event_type = '` + protocol.AITerminalCapability + `' AND ` + service + ` IN ('ssh','telnet') AND ` + stage + ` = 'terminal'
			AND CASE WHEN ` + source + ` = 'local' THEN ` + intent + ` IN ('help','identity','location','list','navigate','unsupported','exit')
				ELSE ` + intent + ` IN ('overview','details','history') END))
	THEN CASE
		WHEN ` + source + ` = 'model' AND ` + reason + ` = 'ok' THEN 'model'
		WHEN ` + source + ` = 'local' AND ` + reason + ` = 'fixed' THEN 'local'
		WHEN ` + source + ` = 'fallback' AND ` + reason + ` = 'unconfigured' THEN 'unconfigured'
		WHEN ` + source + ` = 'fallback' AND ` + reason + ` IN ('invalid_config','busy','budget','timeout','canceled','unavailable','invalid_response') THEN 'fallback'
		ELSE 'unknown' END
	ELSE 'unknown' END`
}

func ScanInteractionActivity(rows insightRows) (InteractionActivity, error) {
	var result InteractionActivity
	for rows.Next() {
		var kind, bucket string
		var n int64
		if err := rows.Scan(&kind, &bucket, &n); err != nil {
			return InteractionActivity{}, err
		}
		var counts *InteractionCounts
		switch kind {
		case protocol.AIInteractionCapability:
			counts = &result.Web
		case protocol.AIChatCapability:
			counts = &result.Chat
		case protocol.AITerminalCapability:
			counts = &result.Terminal
		case protocol.AIDefenseCapability:
			switch bucket {
			case "observed":
				result.Probes.Observed += n
			case "limited":
				result.Probes.Limited += n
			default:
				result.Probes.Unknown += n
			}
			continue
		default:
			return InteractionActivity{}, errors.New("unknown interaction type")
		}
		switch bucket {
		case "model":
			counts.Model += n
		case "local":
			counts.Local += n
		case "fallback", "unconfigured":
			counts.Fallback += n
			if bucket == "unconfigured" {
				counts.Unconfigured += n
			}
		default:
			counts.Unknown += n
		}
	}
	return result, rows.Err()
}
