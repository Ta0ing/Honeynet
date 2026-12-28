package httpapi

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/analytics"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/gorm"
)

// SQLite preserves offsets in text. Compare the instants instead of sorting
// that text lexicographically. Keep native indexed predicates on MySQL.
func sqlClock(db *gorm.DB, column string) (string, string) {
	if db.Dialector.Name() == "sqlite" {
		return "julianday(" + column + ")", "julianday(?)"
	}
	return column, "?"
}

func eventWindowSQL(db *gorm.DB) string {
	ts, bound := sqlClock(db, "ts")
	return ts + " >= " + bound + " AND " + ts + " <= " + bound
}

const maxEventPage = 100

var (
	errInvalidEventPagination = errors.New("invalid event pagination")
	errEventPageTooDeep       = errors.New("event page is too deep")
)

type eventPagination struct {
	Page         int
	PageSize     int
	IncludeTotal bool
	CursorMode   bool
	Cursor       *analytics.Cursor
}

// parseEventPagination keeps the old bounded page contract while making
// keyset pagination explicit. An absent cursor in cursor mode means the first
// page; an explicitly empty/malformed cursor is rejected instead of silently
// restarting the result set.
func parseEventPagination(values url.Values) (eventPagination, error) {
	mode := strings.TrimSpace(values.Get("pagination"))
	_, cursorProvided := values["cursor"]
	if mode == "" && cursorProvided {
		mode = "cursor"
	}
	if mode != "" && mode != "page" && mode != "cursor" {
		return eventPagination{}, errInvalidEventPagination
	}
	if mode == "page" && cursorProvided {
		return eventPagination{}, errInvalidEventPagination
	}
	pageNumber, err := strictPositiveInt(values.Get("page"), 1)
	if err != nil {
		return eventPagination{}, errInvalidEventPagination
	}
	pageSize, err := strictPositiveInt(values.Get("page_size"), 10)
	if err != nil {
		return eventPagination{}, errInvalidEventPagination
	}
	if pageSize > 200 {
		pageSize = 200
	}
	if mode == "cursor" {
		includeTotal, err := strictEventBoolean(values.Get("include_total"), false)
		if err != nil || includeTotal {
			return eventPagination{}, errInvalidEventPagination
		}
		if pageNumber > 1 {
			return eventPagination{}, errInvalidEventPagination
		}
		result := eventPagination{Page: 1, PageSize: pageSize, IncludeTotal: false, CursorMode: true}
		if cursorProvided {
			cursor, err := analytics.DecodeCursor(values.Get("cursor"))
			if err != nil {
				return eventPagination{}, errInvalidEventPagination
			}
			result.Cursor = &cursor
		}
		return result, nil
	}
	if pageNumber > maxEventPage {
		return eventPagination{}, errEventPageTooDeep
	}
	includeTotal, err := strictEventBoolean(values.Get("include_total"), true)
	if err != nil {
		return eventPagination{}, errInvalidEventPagination
	}
	return eventPagination{Page: pageNumber, PageSize: pageSize, IncludeTotal: includeTotal}, nil
}

func strictEventBoolean(value string, fallback bool) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "":
		return fallback, nil
	case "1", "true":
		return true, nil
	case "0", "false":
		return false, nil
	default:
		return false, errInvalidEventPagination
	}
}

func strictPositiveInt(value string, fallback int) (int, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return fallback, nil
	}
	parsed, err := strconv.Atoi(value)
	if err != nil || parsed < 1 {
		return 0, errInvalidEventPagination
	}
	return parsed, nil
}

func encodeEventCursor(cursor *analytics.Cursor) (any, error) {
	if cursor == nil {
		return nil, nil
	}
	encoded, err := analytics.EncodeCursor(*cursor)
	if err != nil {
		return nil, err
	}
	return encoded, nil
}

// parseEventTimeRange keeps the HTTP contract strict and timezone-safe. The
// console always submits RFC3339 timestamps; accepting local/ambiguous values
// here would make ClickHouse and MySQL return different event windows.
func parseEventTimeRange(fromValue, toValue string) (time.Time, time.Time, error) {
	parse := func(name, value string) (time.Time, error) {
		value = strings.TrimSpace(value)
		if value == "" {
			return time.Time{}, nil
		}
		parsed, err := time.Parse(time.RFC3339Nano, value)
		if err != nil {
			return time.Time{}, fmt.Errorf("%s must be RFC3339: %w", name, err)
		}
		return parsed.UTC(), nil
	}
	from, err := parse("from", fromValue)
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	to, err := parse("to", toValue)
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	if !from.IsZero() && !to.IsZero() && from.After(to) {
		return time.Time{}, time.Time{}, fmt.Errorf("from must not be after to")
	}
	return from, to, nil
}

func filterEventProvenanceSQL(q *gorm.DB, db *gorm.DB, ingressMode, domainID string) *gorm.DB {
	switch ingressMode {
	case protocol.IngressWAFTraction:
		q = q.Where("tags LIKE ?", `%"`+protocol.TagWAFTraction+`"%`)
	case protocol.IngressDarkIPMigration:
		q = q.Where("tags LIKE ?", `%"`+protocol.TagDarkIPMigration+`"%`)
	case protocol.IngressEdgeForward:
		q = q.Where("(tags LIKE ? OR tags LIKE ? OR payload LIKE ?)",
			`%"`+protocol.TagEdgeForward+`"%`, `%"`+protocol.IngressEdgeForward+`"%`, `%"ingress_mode":"`+protocol.IngressEdgeForward+`"%`)
	case protocol.IngressDirect:
		q = q.Where("(tags IS NULL OR (tags NOT LIKE ? AND tags NOT LIKE ? AND tags NOT LIKE ? AND tags NOT LIKE ?))",
			`%"`+protocol.TagWAFTraction+`"%`, `%"`+protocol.TagDarkIPMigration+`"%`, `%"`+protocol.TagEdgeForward+`"%`, `%"`+protocol.IngressEdgeForward+`"%`)
	}
	if domainID == "" {
		return q
	}
	domainTag := `%"` + protocol.DomainTagPrefix + domainID + `"%`
	anyDomainTag := `%"` + protocol.DomainTagPrefix + `%`
	hasNodesTable := db != nil && dbHasTable(db, &store.Node{})
	if domainID == store.DefaultNetworkDomainID {
		if hasNodesTable {
			q = q.Where("(tags LIKE ? OR ((tags IS NULL OR tags NOT LIKE ?) AND node_id NOT IN (?)))",
				domainTag, anyDomainTag,
				db.Unscoped().Model(&store.Node{}).Select("id").Where("primary_domain_id <> '' AND primary_domain_id <> ?", domainID))
		} else {
			q = q.Where("(tags LIKE ? OR tags IS NULL OR tags NOT LIKE ?)", domainTag, anyDomainTag)
		}
	} else {
		if hasNodesTable {
			q = q.Where("(tags LIKE ? OR ((tags IS NULL OR tags NOT LIKE ?) AND node_id IN (?)))",
				domainTag, anyDomainTag,
				db.Unscoped().Model(&store.Node{}).Select("id").Where("primary_domain_id = ?", domainID))
		} else {
			q = q.Where("tags LIKE ?", domainTag)
		}
	}
	return q
}

type analyticsEventPostFilter struct {
	ingressMode  string
	domainID     string
	canaryOnly   bool
	breadcrumbID string
	hasArtifacts bool
}

func (a *API) listAnalyticsEventsFiltered(ctx context.Context, base analytics.EventFilter, pagination eventPagination, filter analyticsEventPostFilter) ([]store.AttackEvent, uint64, bool, *analytics.Cursor, error) {
	nodeDomains := map[string]eventNodeView{}
	if (filter.ingressMode != "" || filter.domainID != "") && a.db != nil && dbHasTable(a.db, &store.Node{}) {
		var nodes []eventNodeView
		if a.db.Unscoped().Model(&store.Node{}).Select("id", "name", "ip", "public_ip", "primary_domain_id").Scan(&nodes).Error == nil {
			for _, n := range nodes {
				nodeDomains[n.ID] = n
			}
		}
	}
	matches := func(ev store.AttackEvent) bool {
		if filter.ingressMode != "" || filter.domainID != "" {
			mode, dID, _, _ := extractEventProvenance(ev, nodeDomains[ev.NodeID], nil, false)
			if filter.ingressMode != "" && mode != filter.ingressMode {
				return false
			}
			if filter.domainID != "" && dID != filter.domainID {
				return false
			}
		}
		if filter.canaryOnly || filter.breadcrumbID != "" || filter.hasArtifacts {
			canaryAttr, artifacts := extractEventCanaryAndArtifacts(ev)
			if filter.canaryOnly && canaryAttr == nil {
				return false
			}
			if filter.breadcrumbID != "" && (canaryAttr == nil || canaryAttr.BreadcrumbID != filter.breadcrumbID) {
				return false
			}
			if filter.hasArtifacts && len(artifacts) == 0 {
				return false
			}
		}
		return true
	}

	const chunkSize = 200
	const maxScanned = 5000

	if pagination.CursorMode {
		cur := pagination.Cursor
		collected := make([]store.AttackEvent, 0, pagination.PageSize+1)
		scanned := 0
		for scanned < maxScanned && len(collected) <= pagination.PageSize {
			f := base
			f.CursorMode = true
			f.Cursor = cur
			f.SkipTotal = true
			f.Limit = chunkSize
			f.Offset = 0
			res, err := a.analytics.List(ctx, f)
			if err != nil {
				return nil, 0, false, nil, err
			}
			for _, raw := range res.Items {
				scanned++
				item := analytics.ToAttackEvent(raw)
				normalizeEventDetections(&item)
				if matches(item) {
					collected = append(collected, item)
					if len(collected) > pagination.PageSize {
						break
					}
				}
			}
			if !res.HasMore || res.NextCursor == nil || len(res.Items) == 0 {
				break
			}
			cur = res.NextCursor
		}
		hasMore := len(collected) > pagination.PageSize
		if hasMore {
			collected = collected[:pagination.PageSize]
		}
		var next *analytics.Cursor
		if hasMore && len(collected) > 0 {
			last := collected[len(collected)-1]
			next = &analytics.Cursor{EventTime: last.Timestamp, EventID: last.EventID}
		}
		return collected, 0, hasMore, next, nil
	}

	wantStart := (pagination.Page - 1) * pagination.PageSize
	wantEnd := wantStart + pagination.PageSize
	matchedCount := 0
	pageItems := make([]store.AttackEvent, 0, pagination.PageSize)
	hasMoreAfterPage := false

	var cur *analytics.Cursor
	scanned := 0
	for scanned < maxScanned {
		f := base
		f.CursorMode = true
		f.Cursor = cur
		f.SkipTotal = true
		f.Limit = chunkSize
		f.Offset = 0
		res, err := a.analytics.List(ctx, f)
		if err != nil {
			return nil, 0, false, nil, err
		}
		for _, raw := range res.Items {
			scanned++
			item := analytics.ToAttackEvent(raw)
			normalizeEventDetections(&item)
			if !matches(item) {
				continue
			}
			if matchedCount >= wantStart && matchedCount < wantEnd {
				pageItems = append(pageItems, item)
			} else if matchedCount >= wantEnd {
				hasMoreAfterPage = true
			}
			matchedCount++
			if !pagination.IncludeTotal && hasMoreAfterPage {
				break
			}
		}
		if (!pagination.IncludeTotal && hasMoreAfterPage) || !res.HasMore || res.NextCursor == nil || len(res.Items) == 0 {
			break
		}
		cur = res.NextCursor
	}
	return pageItems, uint64(matchedCount), hasMoreAfterPage, nil, nil
}
