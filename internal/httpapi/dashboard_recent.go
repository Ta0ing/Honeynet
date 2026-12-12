package httpapi

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/analytics"
	"github.com/honeynet/honeynet/internal/store"
)

type dashboardRecentEvent struct {
	analytics.RecentEvent
	NodeName    string `json:"node_name"`
	NodeAddress string `json:"node_address"`
}

func (a *API) readRecentEvents(ctx context.Context, to time.Time) ([]analytics.RecentEvent, error) {
	if a.analytics != nil {
		reader, supported := a.analytics.(analytics.RecentEventsQuery)
		if !supported {
			return nil, http.ErrNotSupported
		}
		return reader.RecentEvents(ctx, to)
	}

	db := a.db.WithContext(ctx)
	ts, bound := sqlClock(db, "ts")
	var events []analytics.RecentEvent
	// Match the ClickHouse adapter's safePort for legacy integer columns.
	err := db.Model(&store.AttackEvent{}).
		Select(`event_id, ts AS event_time, node_id, src_ip AS source_ip,
			CASE WHEN src_port BETWEEN 0 AND 65535 THEN src_port ELSE 0 END AS source_port,
			dst_ip AS target_ip,
			CASE WHEN dst_port BETWEEN 0 AND 65535 THEN dst_port ELSE 0 END AS target_port,
			service, event_type`).
		Where(ts+" <= "+bound, to).Order(ts + " DESC, event_id DESC").
		Limit(analytics.RecentEventLimit).Find(&events).Error
	return events, err
}

func (a *API) dashboardRecentEvents(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	// Finish before the next five-second dashboard poll. No list filters,
	// pagination options or evidence disclosure flags apply to this feed.
	ctx, cancel := context.WithTimeout(c.Request.Context(), 4*time.Second)
	defer cancel()
	events, err := a.readRecentEvents(ctx, time.Now().UTC().Truncate(time.Millisecond))
	if err != nil {
		fail(c, http.StatusServiceUnavailable, "ANALYTICS_UNAVAILABLE", "最近事件暂不可用")
		return
	}

	ids := make([]string, 0, len(events))
	for _, event := range events {
		if event.NodeID != "" && !slices.Contains(ids, event.NodeID) {
			ids = append(ids, event.NodeID)
		}
	}
	byID := make(map[string]eventNodeView, len(ids))
	if len(ids) > 0 {
		// Retain historical node context without replacing the observed dst_ip.
		var nodes []eventNodeView
		if err := a.db.WithContext(ctx).Unscoped().Model(&store.Node{}).
			Select("id", "name", "ip").Where("id IN ?", ids).Find(&nodes).Error; err != nil {
			fail(c, http.StatusServiceUnavailable, "NODE_QUERY_FAILED", "节点信息暂不可用")
			return
		}
		for _, node := range nodes {
			byID[node.ID] = node
		}
	}
	items := make([]dashboardRecentEvent, 0, len(events))
	for _, event := range events {
		event.EventTime = event.EventTime.UTC()
		node := byID[event.NodeID]
		items = append(items, dashboardRecentEvent{
			RecentEvent: event, NodeName: strings.TrimSpace(node.Name), NodeAddress: strings.TrimSpace(node.IP),
		})
	}
	ok(c, gin.H{"items": items})
}
