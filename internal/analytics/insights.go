package analytics

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"time"
)

// InsightsQuery is optional. An analytical store without it must not cause a
// fallback to the control plane's incomplete copy of the events.
type InsightsQuery interface {
	EventInsights(context.Context, time.Time, time.Time) (EventInsights, error)
}

type EventInsights struct {
	From       time.Time    `json:"from"`
	To         time.Time    `json:"to"`
	Total      uint64       `json:"total"`
	Services   []NamedCount `json:"services"`
	Pots       []NamedCount `json:"pots"`
	TargetIPs  []NamedCount `json:"target_ips"`
	EventTypes []NamedCount `json:"event_types"`
	Risks      []NamedCount `json:"risks"`
}

// Rank zero is reserved for events without a recognized detection severity.
// Rank each hit before taking the maximum so multiple hits, including mixed
// Agent and Server hits, never add extra events to the distribution.
var eventRiskLevels = []string{"unrated", "info", "low", "medium", "high", "critical"}

const DetectionRiskCases = `
	WHEN 'critical' THEN 5 WHEN 'emergency' THEN 5 WHEN 'urgent' THEN 5
	WHEN 'high' THEN 4
	WHEN 'medium' THEN 3 WHEN 'warning' THEN 3 WHEN 'warn' THEN 3
	WHEN 'low' THEN 2
	WHEN 'info' THEN 1
	ELSE 0 END`

func EventRiskRank(level string) int {
	return slices.Index(eventRiskLevels, level)
}

type insightRows interface {
	Next() bool
	Scan(...any) error
	Err() error
}

// ScanEventInsights consumes groups ordered by count descending then name ascending.
// Only the risk groups cover every event in the window.
func ScanEventInsights(rows insightRows, from, to time.Time) (EventInsights, error) {
	result := EventInsights{
		From: from.UTC(), To: to.UTC(),
		Services: []NamedCount{}, Pots: []NamedCount{}, TargetIPs: []NamedCount{},
		EventTypes: []NamedCount{}, Risks: []NamedCount{},
	}
	for rows.Next() {
		var dimension string
		var item NamedCount
		if err := rows.Scan(&dimension, &item.Name, &item.Count); err != nil {
			return EventInsights{}, err
		}
		var top *[]NamedCount
		switch dimension {
		case "service":
			top = &result.Services
		case "pot_id":
			top = &result.Pots
		case "dst_ip":
			top = &result.TargetIPs
		case "event_type":
			top = &result.EventTypes
		case "risk":
			rank, err := strconv.Atoi(item.Name)
			if err != nil || rank < 0 || rank >= len(eventRiskLevels) {
				return EventInsights{}, errors.New("unexpected event risk rank")
			}
			item.Name = eventRiskLevels[rank]
			result.Risks = append(result.Risks, item)
			result.Total += item.Count
			continue
		default:
			return EventInsights{}, errors.New("unexpected event insight dimension")
		}
		if len(*top) < 5 {
			*top = append(*top, item)
		}
	}
	if err := rows.Err(); err != nil {
		return EventInsights{}, err
	}
	return result, nil
}
