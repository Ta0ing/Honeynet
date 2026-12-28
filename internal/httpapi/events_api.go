package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/analytics"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/datatypes"
)

func (a *API) listEvents(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	disclosure, permitted := a.eventDisclosureForRequest(c)
	if !permitted {
		fail(c, http.StatusForbidden, "SENSITIVE_EVENT_FORBIDDEN", "当前账号无权查看事件敏感原文")
		return
	}
	pagination, err := parseEventPagination(c.Request.URL.Query())
	if err != nil {
		if errors.Is(err, errEventPageTooDeep) {
			fail(c, http.StatusBadRequest, "PAGE_TOO_DEEP", "攻击事件最多支持查询前 100 页，请缩小时间范围或增加筛选条件")
		} else {
			fail(c, http.StatusBadRequest, "INVALID_PAGINATION", "攻击事件分页参数无效或相互冲突")
		}
		return
	}
	p, s := pagination.Page, pagination.PageSize
	from, to, err := parseEventTimeRange(c.Query("from"), c.Query("to"))
	if err != nil {
		fail(c, 400, "INVALID_TIME_RANGE", "事件时间范围必须使用 RFC3339 格式，且开始时间不能晚于结束时间")
		return
	}
	risk, valid := eventRiskFilter(c)
	if !valid {
		return
	}
	source, exactSource := c.Query("src_ip"), ""
	switch c.Query("src_ip_match") {
	case "exact":
		if source == "" {
			fail(c, 400, "INVALID_SOURCE", "精确查询需要来源地址")
			return
		}
		source, exactSource = "", source
	case "", "contains":
	default:
		fail(c, 400, "INVALID_SOURCE_MATCH", "来源地址匹配方式无效")
		return
	}
	ingressMode := strings.TrimSpace(c.Query("ingress_mode"))
	switch ingressMode {
	case "", protocol.IngressDirect, protocol.IngressWAFTraction, protocol.IngressDarkIPMigration, protocol.IngressEdgeForward:
	default:
		fail(c, 400, "INVALID_INGRESS_MODE", "无效的流量入口类型筛选")
		return
	}
	domainFilter := queryDomainFilter(c)
	episodeFilter := strings.TrimSpace(c.Query("episode_id"))
	clientFPFilter := strings.TrimSpace(c.Query("client_fp"))
	stackHintFilter := strings.TrimSpace(c.Query("stack_hint"))
	artifactSHAFilter := strings.ToLower(strings.TrimSpace(c.Query("artifact_sha256")))
	actorClassFilter := strings.TrimSpace(c.Query("actor_class"))
	canaryOnly := c.Query("canary_only") == "1" || strings.EqualFold(c.Query("canary_only"), "true")
	breadcrumbFilter := strings.TrimSpace(c.Query("breadcrumb_id"))
	hasArtifacts := c.Query("has_artifacts") == "1" || strings.EqualFold(c.Query("has_artifacts"), "true")
	if a.analytics != nil {
		baseFilter := analytics.EventFilter{
			NodeID: c.Query("node_id"), PotID: c.Query("pot_id"), Service: c.Query("service"),
			RiskLevel: risk,
			EventType: c.Query("event_type"), EventClass: c.Query("event_class"), DecoyID: c.Query("decoy_id"),
			SourceIP: source, ExactSourceIP: exactSource, ExactTargetIP: c.Query("dst_ip"),
			EpisodeID:          episodeFilter,
			IngressMode:        ingressMode,
			NetworkDomainID:    domainFilter,
			ClientFP:           clientFPFilter,
			StackHint:          stackHintFilter,
			CanaryBreadcrumbID: breadcrumbFilter,
			ArtifactSHA256:     artifactSHAFilter,
			ActorClass:         actorClassFilter,
			From:               from, To: to, Cursor: pagination.Cursor, CursorMode: pagination.CursorMode,
			SkipTotal: !pagination.IncludeTotal, Limit: s, Offset: (p - 1) * s,
		}
		var (
			items      []store.AttackEvent
			total      uint64
			hasMore    bool
			nextCursor *analytics.Cursor
			err        error
		)
		if canaryOnly || hasArtifacts {
			items, total, hasMore, nextCursor, err = a.listAnalyticsEventsFiltered(c.Request.Context(), baseFilter, pagination, analyticsEventPostFilter{
				ingressMode:  ingressMode,
				domainID:     domainFilter,
				canaryOnly:   canaryOnly,
				breadcrumbID: breadcrumbFilter,
				hasArtifacts: hasArtifacts,
			})
		} else {
			result, rErr := a.analytics.List(c.Request.Context(), baseFilter)
			err = rErr
			if err == nil {
				items = make([]store.AttackEvent, 0, len(result.Items))
				for _, event := range result.Items {
					item := analytics.ToAttackEvent(event)
					if event.EpisodeID != "" && readEpisodeIDFromPayload(item.Payload) == "" {
						item.Payload = datatypes.JSON(attachEpisodeIDToPayload(json.RawMessage(item.Payload), event.EpisodeID))
					}
					normalizeEventDetections(&item)
					items = append(items, item)
				}
				total, hasMore, nextCursor = result.Total, result.HasMore, result.NextCursor
			}
		}
		if err != nil {
			fail(c, 503, "ANALYTICS_UNAVAILABLE", "安全事件分析服务暂不可用")
			return
		}
		views := a.enrichEventThreatIntelligence(loadEventViewsWithDisclosure(a.db, items, disclosure))
		if disclosure.explicitReveal {
			if err := a.auditEventReveal(c, "", "list"); err != nil {
				fail(c, http.StatusServiceUnavailable, "AUDIT_UNAVAILABLE", "敏感原文查看审计暂不可用，请稍后重试")
				return
			}
		}
		if pagination.CursorMode {
			encodedCursor, encodeErr := encodeEventCursor(nextCursor)
			if encodeErr != nil {
				fail(c, http.StatusServiceUnavailable, "EVENT_PAGINATION_FAILED", "安全事件分页状态生成失败")
				return
			}
			ok(c, gin.H{"items": views, "total": nil, "total_known": false, "page_size": s, "pagination": "cursor", "next_cursor": encodedCursor, "has_more": hasMore})
		} else {
			response := gin.H{"items": views, "total": nil, "total_known": false, "page": p, "page_size": s, "pagination": "page", "max_page": maxEventPage, "has_more": hasMore}
			if pagination.IncludeTotal {
				response["total"] = int64(total)
				response["total_known"] = true
			}
			ok(c, response)
		}
		return
	}
	q := a.db.WithContext(c.Request.Context()).Model(&store.AttackEvent{})
	q = filterEventRisk(q, risk)
	q = filterEventProvenanceSQL(q, a.db, ingressMode, domainFilter)
	if canaryOnly {
		q = q.Where("tags LIKE ?", store.LikePattern(`"`+protocol.TagCanaryPivot+`"`))
	}
	if episodeFilter != "" {
		q = q.Where("payload LIKE ?", store.LikePattern(episodeFilter))
	}
	if clientFPFilter != "" {
		q = q.Where("payload LIKE ?", store.LikePattern(clientFPFilter))
	}
	if stackHintFilter != "" {
		q = q.Where("payload LIKE ?", store.LikePattern(stackHintFilter))
	}
	if artifactSHAFilter != "" {
		q = q.Where("payload LIKE ?", store.LikePattern(artifactSHAFilter))
	}
	if actorClassFilter != "" {
		q = q.Where("payload LIKE ?", store.LikePattern(actorClassFilter))
	}
	if breadcrumbFilter != "" {
		q = q.Where("payload LIKE ?", store.LikePattern(breadcrumbFilter))
	}
	if hasArtifacts {
		q = q.Where("payload LIKE ?", store.LikePattern(`"`+protocol.ArtifactsKey+`":`))
	}
	if value := c.Query("node_id"); value != "" {
		q = q.Where("node_id = ?", value)
	}
	if value := c.Query("pot_id"); value != "" {
		q = q.Where("pot_id = ?", value)
	}
	if value := c.Query("service"); value != "" {
		q = q.Where("service = ?", value)
	}
	if value := c.Query("event_type"); value != "" {
		q = q.Where("event_type = ?", value)
	}
	if value := c.Query("event_class"); value != "" {
		switch value {
		case "credential":
			q = q.Where("event_type LIKE ?", "%.credential")
		case "web":
			q = q.Where("event_type LIKE ?", "web.%")
		case "decoy":
			q = q.Where("event_type LIKE ?", "decoy.%")
		}
	}
	if value := c.Query("decoy_id"); value != "" {
		q = q.Where("decoy_id = ?", value)
	}
	if target := c.Query("dst_ip"); target != "" {
		q = q.Where("dst_ip = ?", target)
	}
	if exactSource != "" {
		q = q.Where("src_ip = ?", exactSource)
	} else if source != "" {
		q = q.Where("src_ip LIKE ?", store.LikePattern(source))
	}
	ts, bound := sqlClock(q, "ts")
	if !from.IsZero() {
		q = q.Where(ts+" >= "+bound, from)
	}
	if !to.IsZero() {
		q = q.Where(ts+" <= "+bound, to)
	}
	if pagination.CursorMode {
		if pagination.Cursor != nil {
			q = q.Where(ts+" < "+bound+" OR ("+ts+" = "+bound+" AND event_id < ?)", pagination.Cursor.EventTime, pagination.Cursor.EventTime, pagination.Cursor.EventID)
		}
		var items []store.AttackEvent
		if err := q.Order(ts + " DESC, event_id DESC").Limit(s + 1).Find(&items).Error; err != nil {
			fail(c, http.StatusServiceUnavailable, "EVENT_QUERY_FAILED", "安全事件查询暂不可用")
			return
		}
		hasMore := len(items) > s
		if hasMore {
			items = items[:s]
		}
		for index := range items {
			normalizeEventDetections(&items[index])
		}
		views := a.enrichEventThreatIntelligence(loadEventViewsWithDisclosure(a.db, items, disclosure))
		if canaryOnly || breadcrumbFilter != "" || hasArtifacts {
			filtered := make([]attackEventView, 0, len(views))
			for _, v := range views {
				if canaryOnly && v.CanaryAttribution == nil {
					continue
				}
				if breadcrumbFilter != "" && (v.CanaryAttribution == nil || v.CanaryAttribution.BreadcrumbID != breadcrumbFilter) {
					continue
				}
				if hasArtifacts && len(v.Artifacts) == 0 {
					continue
				}
				filtered = append(filtered, v)
			}
			views = filtered
		}
		if disclosure.explicitReveal {
			if err := a.auditEventReveal(c, "", "list"); err != nil {
				fail(c, http.StatusServiceUnavailable, "AUDIT_UNAVAILABLE", "敏感原文查看审计暂不可用，请稍后重试")
				return
			}
		}
		var next *analytics.Cursor
		if hasMore && len(items) > 0 {
			last := items[len(items)-1]
			next = &analytics.Cursor{EventTime: last.Timestamp, EventID: last.EventID}
		}
		nextCursor, encodeErr := encodeEventCursor(next)
		if encodeErr != nil {
			fail(c, http.StatusServiceUnavailable, "EVENT_PAGINATION_FAILED", "安全事件分页状态生成失败")
			return
		}
		ok(c, gin.H{"items": views, "total": nil, "total_known": false, "page_size": s, "pagination": "cursor", "next_cursor": nextCursor, "has_more": hasMore})
		return
	}
	var total int64
	if pagination.IncludeTotal {
		if err := q.Count(&total).Error; err != nil {
			fail(c, http.StatusServiceUnavailable, "EVENT_QUERY_FAILED", "安全事件总数查询暂不可用")
			return
		}
	}
	queryLimit := s
	if !pagination.IncludeTotal {
		queryLimit++
	}
	var items []store.AttackEvent
	if err := q.Order(ts + " DESC, event_id DESC").Offset((p - 1) * s).Limit(queryLimit).Find(&items).Error; err != nil {
		fail(c, http.StatusServiceUnavailable, "EVENT_QUERY_FAILED", "安全事件查询暂不可用")
		return
	}
	hasMore := int64(p*s) < total
	if !pagination.IncludeTotal {
		hasMore = len(items) > s
		if hasMore {
			items = items[:s]
		}
	}
	for index := range items {
		normalizeEventDetections(&items[index])
	}
	views := a.enrichEventThreatIntelligence(loadEventViewsWithDisclosure(a.db, items, disclosure))
	if disclosure.explicitReveal {
		if err := a.auditEventReveal(c, "", "list"); err != nil {
			fail(c, http.StatusServiceUnavailable, "AUDIT_UNAVAILABLE", "敏感原文查看审计暂不可用，请稍后重试")
			return
		}
	}
	response := gin.H{"items": views, "total": nil, "total_known": false, "page": p, "page_size": s, "pagination": "page", "max_page": maxEventPage, "has_more": hasMore}
	if pagination.IncludeTotal {
		response["total"] = total
		response["total_known"] = true
	}
	ok(c, response)
}

func (a *API) getEvent(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	disclosure, permitted := a.eventDisclosureForRequest(c)
	if !permitted {
		fail(c, http.StatusForbidden, "SENSITIVE_EVENT_FORBIDDEN", "当前账号无权查看事件敏感原文")
		return
	}
	item, found := a.eventByID(c)
	if !found {
		return
	}
	normalizeEventDetections(&item)
	views := a.enrichEventThreatIntelligence(loadEventViewsWithDisclosure(a.db, []store.AttackEvent{item}, disclosure))
	if len(views) == 0 {
		fail(c, 404, "EVENT_NOT_FOUND", "事件不存在")
		return
	}
	if disclosure.explicitReveal {
		if err := a.auditEventReveal(c, item.EventID, "event"); err != nil {
			fail(c, http.StatusServiceUnavailable, "AUDIT_UNAVAILABLE", "敏感原文查看审计暂不可用，请稍后重试")
			return
		}
	}
	ok(c, views[0])
}
