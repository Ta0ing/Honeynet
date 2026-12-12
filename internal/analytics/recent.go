package analytics

import (
	"context"
	"time"
)

const RecentEventLimit = 12

// RecentEventsQuery is optional. A store that lacks this projection must
// never trigger a full evidence read or a control-plane fallback.
type RecentEventsQuery interface {
	RecentEvents(context.Context, time.Time) ([]RecentEvent, error)
}

// RecentEvent is the complete set of event fields allowed on the dashboard.
// Keep this separate from Event, including when redaction is disabled.
type RecentEvent struct {
	EventID    string    `json:"event_id"`
	EventTime  time.Time `json:"ts"`
	NodeID     string    `json:"node_id"`
	SourceIP   string    `json:"src_ip"`
	SourcePort uint16    `json:"src_port"`
	TargetIP   string    `json:"dst_ip"`
	TargetPort uint16    `json:"dst_port"`
	Service    string    `json:"service"`
	EventType  string    `json:"event_type"`
}
