package reports

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/analytics"
	"github.com/honeynet/honeynet/internal/detection"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/datatypes"
	"gorm.io/gorm"
)

// ErrNetworkDomainNotFound is returned when Collect receives a non-empty
// NetworkDomainID that does not exist in network_domains.
var ErrNetworkDomainNotFound = errors.New("network domain not found")

const (
	maxCredScanRows        = 10000
	maxAnalyticsScanEvents = 5000
	maxDetailAlerts        = 100
	maxDetailEpisodes      = 50
	maxMITREScanEpisodes   = 500
	maxDetailDossiers      = 50
	maxMITREScanDossiers   = 500
	maxDetailCanaries      = 50
	maxDetailCredentials   = 100
	maxTopAttackers        = 20
)

// AnalyticsSource is the narrow read-only slice of analytics.Store required
// by report generation. Nil selects the SQL fallback path.
type AnalyticsSource interface {
	Dashboard(context.Context, time.Time, time.Time) (analytics.DashboardStats, error)
	Trends(context.Context, time.Time, time.Time) ([]analytics.DayCount, error)
	TopAttackers(context.Context, time.Time, time.Time, string) ([]analytics.AttackerCount, error)
	ListCredentials(context.Context, analytics.CredentialFilter) (analytics.CredentialPage, error)
	List(context.Context, analytics.EventFilter) (analytics.EventPage, error)
	Get(context.Context, string) (analytics.Event, error)
}

type CollectOptions struct {
	Title           string
	Period          PeriodWindow
	NetworkDomainID string
	Branding        Branding
	Now             time.Time
}

type domainScope struct {
	id            string
	name          string
	nodeIDs       []string
	hasNodesTable bool
}

func sqlClock(db *gorm.DB, column string) (string, string) {
	if db != nil && db.Dialector != nil && db.Dialector.Name() == "sqlite" {
		return "julianday(" + column + ")", "julianday(?)"
	}
	return column, "?"
}

func sqlDayExpr(db *gorm.DB, column string, loc *time.Location, ref time.Time) string {
	_, offsetSec := ref.In(loc).Zone()
	if db != nil && db.Dialector != nil && db.Dialector.Name() == "sqlite" {
		if offsetSec == 0 {
			return "strftime('%Y-%m-%d', " + column + ")"
		}
		return fmt.Sprintf("strftime('%%Y-%%m-%%d', %s, '%+d seconds')", column, offsetSec)
	}
	if offsetSec == 0 {
		return "DATE(" + column + ")"
	}
	sign := "+"
	abs := offsetSec
	if abs < 0 {
		sign = "-"
		abs = -abs
	}
	hh := abs / 3600
	mm := (abs % 3600) / 60
	return fmt.Sprintf("DATE(CONVERT_TZ(%s, '+00:00', '%s%02d:%02d'))", column, sign, hh, mm)
}

func hasTable(db *gorm.DB, model any) bool {
	return db != nil && db.Migrator().HasTable(model)
}

func resolveDomainScope(db *gorm.DB, domainID string) (domainScope, error) {
	scope := domainScope{
		id:            strings.TrimSpace(domainID),
		hasNodesTable: hasTable(db, &store.Node{}),
	}
	if scope.id == "" || db == nil {
		return scope, nil
	}
	if hasTable(db, &store.NetworkDomain{}) {
		var dom store.NetworkDomain
		if err := db.Select("id", "name").First(&dom, "id = ?", scope.id).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return scope, ErrNetworkDomainNotFound
			}
			return scope, err
		}
		scope.name = dom.Name
	}
	if !scope.hasNodesTable {
		return scope, nil
	}
	seen := map[string]struct{}{}
	var primaryIDs []string
	pq := db.Unscoped().Model(&store.Node{})
	if scope.id == store.DefaultNetworkDomainID {
		pq = pq.Where("primary_domain_id = '' OR primary_domain_id = ?", scope.id)
	} else {
		pq = pq.Where("primary_domain_id = ?", scope.id)
	}
	if err := pq.Pluck("id", &primaryIDs).Error; err != nil {
		return scope, err
	}
	for _, id := range primaryIDs {
		if id != "" {
			seen[id] = struct{}{}
		}
	}
	if hasTable(db, &store.NodeDomainBinding{}) {
		var boundIDs []string
		if err := db.Unscoped().Model(&store.NodeDomainBinding{}).
			Where("domain_id = ?", scope.id).
			Distinct("node_id").Pluck("node_id", &boundIDs).Error; err == nil {
			for _, id := range boundIDs {
				if id != "" {
					seen[id] = struct{}{}
				}
			}
		}
	}
	scope.nodeIDs = make([]string, 0, len(seen))
	for id := range seen {
		scope.nodeIDs = append(scope.nodeIDs, id)
	}
	sort.Strings(scope.nodeIDs)
	return scope, nil
}

func applyEventDomainFilter(q *gorm.DB, scope domainScope) *gorm.DB {
	if scope.id == "" {
		return q
	}
	domainTag := `%"` + protocol.DomainTagPrefix + scope.id + `"%`
	anyDomainTag := `%"` + protocol.DomainTagPrefix + `%`
	if !scope.hasNodesTable {
		if scope.id == store.DefaultNetworkDomainID {
			return q.Where("(tags LIKE ? OR tags IS NULL OR tags NOT LIKE ?)", domainTag, anyDomainTag)
		}
		return q.Where("tags LIKE ?", domainTag)
	}
	if len(scope.nodeIDs) == 0 {
		return q.Where("tags LIKE ?", domainTag)
	}
	return q.Where("(tags LIKE ? OR ((tags IS NULL OR tags NOT LIKE ?) AND node_id IN ?))",
		domainTag, anyDomainTag, scope.nodeIDs)
}

func applyEventCredentialPredicate(q *gorm.DB) *gorm.DB {
	return q.Where("event_type NOT LIKE ? AND service <> ?", "decoy.%", "decoy").
		Where("(event_type LIKE ? OR event_type LIKE ? OR event_type LIKE ? OR event_type LIKE ? OR tags LIKE ?)",
			"%.credential", "%.authentication", "%.username", "%.community", `%"credential"%`)
}

func Collect(ctx context.Context, db *gorm.DB, eventStore AnalyticsSource, opts CollectOptions) (ReportData, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	now := opts.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	loc, canonicalTZ := LoadLocation(opts.Period.Timezone)
	opts.Period.Timezone = canonicalTZ

	title := strings.TrimSpace(opts.Title)
	if title == "" {
		title = fmt.Sprintf("%s %s", opts.Period.Label, PeriodTypeLabelZH(opts.Period.PeriodType))
	}

	branding := opts.Branding
	if strings.TrimSpace(branding.SystemName) == "" {
		branding.SystemName = "Honeynet"
	}
	if strings.TrimSpace(branding.SystemVersion) == "" {
		branding.SystemVersion = "dev"
	}
	if strings.TrimSpace(branding.Copyright) == "" {
		branding.Copyright = "© " + branding.SystemName
	}
	branding.AccentColor = normalizeAccentColor(branding.AccentColor)

	prevPeriod := PreviousPeriod(opts.Period)
	postureAt := now
	data := ReportData{
		Title:               title,
		Period:              opts.Period,
		PreviousPeriod:      &prevPeriod,
		PostureSnapshotAt:   &postureAt,
		Branding:            branding,
		NetworkDomainID:     strings.TrimSpace(opts.NetworkDomainID),
		GeneratedAt:         now,
		DataWarnings:        []string{},
		EventTrends:         []TrendPoint{},
		AlertSeverity:       []LabelCount{},
		AlertStatus:         []LabelCount{},
		EpisodeStages:       []LabelCount{},
		ServiceDistribution: []LabelCount{},
		TopAttackers:        []AttackerRow{},
		TopAlerts:           []AlertRow{},
		TopEpisodes:         []EpisodeRow{},
		TopDossiers:         []DossierRow{},
		Credentials:         []CredentialRow{},
		TopUsernames:        []LabelCount{},
		TopPasswords:        []LabelCount{},
		CanarySummary:       []CanaryRow{},
		MITRECoverage:       []MITRERow{},
		NodeHealth:          []NodeRow{},
		Recommendations:     []string{},
	}

	warn := func(msg string) {
		data.PartialData = true
		data.DataWarnings = append(data.DataWarnings, msg)
	}

	if db == nil {
		warn("业务数据库连接不可用，报告不包含控制面统计数据")
		data.Recommendations = buildRecommendations(data.KPIs)
		return data, nil
	}
	qdb := db.WithContext(ctx)

	scope, err := resolveDomainScope(qdb, data.NetworkDomainID)
	if err != nil {
		return ReportData{}, err
	}
	data.NetworkDomainName = scope.name

	nodeNames := collectNodeNamesAndHealth(qdb, scope, &data, warn)
	serviceNames := collectServiceNames(qdb)
	collectEventsAndCredentials(ctx, qdb, eventStore, opts.Period, loc, scope, serviceNames, &data, warn)
	collectAlertsAndIncidents(qdb, opts.Period, scope, nodeNames, &data, warn)
	epTechCounts, dosTechCounts := collectEpisodesAndDossiers(qdb, opts.Period, scope.id, &data, warn)
	collectCanaries(qdb, opts.Period, scope.id, &data, warn)
	collectDecoysAndDefense(qdb, scope, &data, warn)
	collectMITRECoverage(qdb, epTechCounts, dosTechCounts, &data, warn)
	collectComparisonKPIs(ctx, qdb, eventStore, prevPeriod, scope, &data, warn)

	data = ScrubSensitive(data)
	data.Recommendations = buildRecommendations(data.KPIs)
	return data, nil
}

func collectNodeNamesAndHealth(db *gorm.DB, scope domainScope, data *ReportData, warn func(string)) map[string]string {
	nodeNames := map[string]string{}
	if !scope.hasNodesTable {
		warn("节点表不可用，无法统计节点健康状态")
		return nodeNames
	}
	if scope.id != "" && len(scope.nodeIDs) == 0 {
		return nodeNames
	}
	nq := db.Select("id", "name", "group_name", "status", "ip", "public_ip", "version")
	if scope.id != "" {
		nq = nq.Where("id IN ?", scope.nodeIDs)
	}
	var nodes []store.Node
	if err := nq.Order("name ASC, id ASC").Find(&nodes).Error; err != nil {
		warn("节点列表查询失败，节点健康指标已标记为部分数据")
		return nodeNames
	}
	data.KPIs.TotalNodes = int64(len(nodes))

	potTotalByNode := map[string]int64{}
	potRunByNode := map[string]int64{}
	if hasTable(db, &store.PotInstance{}) {
		pq := db.Model(&store.PotInstance{}).Select("node_id, actual_status, COUNT(*) AS count")
		if scope.id != "" {
			pq = pq.Where("node_id IN ?", scope.nodeIDs)
		}
		var pots []struct {
			NodeID       string
			ActualStatus string
			Count        int64
		}
		if err := pq.Group("node_id, actual_status").Scan(&pots).Error; err != nil {
			warn("蜜罐实例统计查询失败，节点运行蜜罐数已标记为部分数据")
		} else {
			for _, p := range pots {
				potTotalByNode[p.NodeID] += p.Count
				data.KPIs.TotalPots += p.Count
				if p.ActualStatus == "running" {
					potRunByNode[p.NodeID] += p.Count
					data.KPIs.RunningPots += p.Count
				}
			}
		}
	} else {
		warn("蜜罐实例表不可用，无法统计蜜罐数量")
	}

	for _, n := range nodes {
		nodeNames[n.ID] = n.Name
		if n.Status == "online" || n.Status == "degraded" {
			data.KPIs.OnlineNodes++
		}
		ip := strings.TrimSpace(n.PublicIP)
		if ip == "" {
			ip = strings.TrimSpace(n.IP)
		}
		data.NodeHealth = append(data.NodeHealth, NodeRow{
			Name:        n.Name,
			Group:       n.GroupName,
			Status:      n.Status,
			IP:          ip,
			Version:     n.Version,
			RunningPots: potRunByNode[n.ID],
			TotalPots:   potTotalByNode[n.ID],
		})
	}
	return nodeNames
}

func collectServiceNames(db *gorm.DB) map[string]string {
	out := map[string]string{}
	if !hasTable(db, &store.PotService{}) {
		return out
	}
	var rows []struct {
		Code string
		Name string
	}
	if err := db.Model(&store.PotService{}).Select("code", "name").Scan(&rows).Error; err == nil {
		for _, r := range rows {
			out[r.Code] = r.Name
		}
	}
	return out
}

type attackerAgg struct {
	geo       string
	count     int64
	nodes     map[string]struct{}
	services  map[string]struct{}
	pots      map[string]struct{}
	firstSeen time.Time
	lastSeen  time.Time
}

func scanAnalyticsEventsBounded(
	ctx context.Context,
	eventStore AnalyticsSource,
	period PeriodWindow,
	domainID string,
	maxEvents int,
) ([]analytics.Event, uint64, error) {
	countPage, err := eventStore.List(ctx, analytics.EventFilter{
		From:            period.Start,
		To:              period.End,
		NetworkDomainID: domainID,
		Limit:           1,
		Offset:          0,
	})
	if err != nil {
		return nil, 0, err
	}
	total := countPage.Total
	if total == 0 {
		return nil, 0, nil
	}
	events := make([]analytics.Event, 0, minInt(int(total), maxEvents))
	var cursor *analytics.Cursor
	for len(events) < maxEvents {
		batchLimit := 1000
		if rem := maxEvents - len(events); rem < batchLimit {
			batchLimit = rem
		}
		pg, lErr := eventStore.List(ctx, analytics.EventFilter{
			From:            period.Start,
			To:              period.End,
			NetworkDomainID: domainID,
			Cursor:          cursor,
			CursorMode:      true,
			Limit:           batchLimit,
		})
		if lErr != nil {
			return events, total, lErr
		}
		events = append(events, pg.Items...)
		if !pg.HasMore || pg.NextCursor == nil || len(pg.Items) == 0 {
			break
		}
		cursor = pg.NextCursor
	}
	return events, total, nil
}

func aggregateAnalyticsEvents(
	events []analytics.Event,
	loc *time.Location,
	serviceNames map[string]string,
	includeTrends bool,
	includeAttackers bool,
	includeCreds bool,
) ([]TrendPoint, []LabelCount, []AttackerRow, []CredentialRow, []LabelCount, []LabelCount) {
	dayCounts := map[string]int64{}
	svcCounts := map[string]int64{}
	atkMap := map[string]*attackerAgg{}
	userCounts := map[string]int64{}
	pwCounts := map[string]int64{}
	creds := []CredentialRow{}

	for _, ev := range events {
		if includeTrends && !ev.EventTime.IsZero() {
			dayCounts[ev.EventTime.In(loc).Format(displayDateLayout)]++
		}
		svcCode := strings.TrimSpace(ev.Service)
		if svcCode == "" {
			svcCode = "未分类"
		}
		svcLabel := strings.TrimSpace(serviceNames[svcCode])
		if svcLabel == "" {
			svcLabel = svcCode
		}
		svcCounts[svcLabel]++

		if includeAttackers && strings.TrimSpace(ev.SourceIP) != "" {
			agg, ok := atkMap[ev.SourceIP]
			if !ok {
				agg = &attackerAgg{
					nodes:     map[string]struct{}{},
					services:  map[string]struct{}{},
					pots:      map[string]struct{}{},
					firstSeen: ev.EventTime,
					lastSeen:  ev.EventTime,
				}
				atkMap[ev.SourceIP] = agg
			}
			agg.count++
			if ev.Geo != "" && agg.geo == "" {
				agg.geo = ev.Geo
			}
			if ev.NodeID != "" {
				agg.nodes[ev.NodeID] = struct{}{}
			}
			if svc := strings.ToLower(strings.TrimSpace(ev.Service)); svc != "" && svc != "sense" && svc != "decoy" {
				agg.services[svc] = struct{}{}
			}
			if ev.PotID != "" {
				agg.pots[ev.PotID] = struct{}{}
			}
			if !ev.EventTime.IsZero() {
				if agg.firstSeen.IsZero() || ev.EventTime.Before(agg.firstSeen) {
					agg.firstSeen = ev.EventTime
				}
				if ev.EventTime.After(agg.lastSeen) {
					agg.lastSeen = ev.EventTime
				}
			}
		}

		if includeCreds {
			row, valid := extractAnalyticsCredentialRow(ev, serviceNames)
			if valid {
				if row.Username != "" {
					userCounts[row.Username]++
				}
				if row.Password != "" {
					pwCounts[row.Password]++
				}
				if len(creds) < maxDetailCredentials {
					row.Password = maskIfNonEmpty(row.Password)
					row.AuthResponse = maskIfNonEmpty(row.AuthResponse)
					creds = append(creds, row)
				}
			}
		}
	}

	var trends []TrendPoint
	if includeTrends && len(dayCounts) > 0 {
		days := make([]string, 0, len(dayCounts))
		for d := range dayCounts {
			days = append(days, d)
		}
		sort.Strings(days)
		trends = make([]TrendPoint, 0, len(days))
		for _, d := range days {
			trends = append(trends, TrendPoint{Day: d, Count: dayCounts[d]})
		}
	}
	svcDist := topLabelCounts(svcCounts, 12, false)

	var attackers []AttackerRow
	if includeAttackers && len(atkMap) > 0 {
		attackers = make([]AttackerRow, 0, len(atkMap))
		for ip, agg := range atkMap {
			attackers = append(attackers, AttackerRow{
				SourceIP:     ip,
				Geo:          agg.geo,
				EventCount:   agg.count,
				NodeCount:    int64(len(agg.nodes)),
				ServiceCount: int64(len(agg.services)),
				PotCount:     int64(len(agg.pots)),
				FirstSeen:    agg.firstSeen,
				LastSeen:     agg.lastSeen,
			})
		}
		sort.Slice(attackers, func(i, j int) bool {
			if attackers[i].EventCount == attackers[j].EventCount {
				return attackers[i].LastSeen.After(attackers[j].LastSeen)
			}
			return attackers[i].EventCount > attackers[j].EventCount
		})
		if len(attackers) > maxTopAttackers {
			attackers = attackers[:maxTopAttackers]
		}
	}
	return trends, svcDist, attackers, creds, topLabelCounts(userCounts, 10, false), topLabelCounts(pwCounts, 10, true)
}

func collectEventsAndCredentials(
	ctx context.Context,
	db *gorm.DB,
	eventStore AnalyticsSource,
	period PeriodWindow,
	loc *time.Location,
	scope domainScope,
	serviceNames map[string]string,
	data *ReportData,
	warn func(string),
) {
	if eventStore != nil {
		if scope.id != "" {
			// Domain-scoped reports MUST NOT call unscoped Dashboard/Trends/TopAttackers/ListCredentials.
			events, total, err := scanAnalyticsEventsBounded(ctx, eventStore, period, scope.id, maxAnalyticsScanEvents)
			if err != nil {
				warn("分析库按网络域事件查询失败，事件与凭据指标已标记为部分数据")
				return
			}
			data.KPIs.TotalEvents = int64(total)
			if credCountPage, cErr := eventStore.List(ctx, analytics.EventFilter{
				From:            period.Start,
				To:              period.End,
				NetworkDomainID: scope.id,
				EventClass:      "credential",
				Limit:           1,
			}); cErr == nil {
				data.KPIs.CredentialCount = int64(credCountPage.Total)
			}
			trends, svcDist, attackers, creds, topUsers, topPws := aggregateAnalyticsEvents(events, loc, serviceNames, true, true, true)
			data.EventTrends = trends
			data.ServiceDistribution = svcDist
			data.TopAttackers = attackers
			data.Credentials = creds
			data.TopUsernames = topUsers
			data.TopPasswords = topPws
			if data.KPIs.CredentialCount == 0 && len(creds) > 0 {
				data.KPIs.CredentialCount = int64(len(creds))
			}
			if total > uint64(len(events)) {
				warn(fmt.Sprintf("网络域分析库事件共 %d 条，趋势/服务分布/攻击源/凭据统计基于最新 %d 条采样生成", total, len(events)))
			} else if data.KPIs.CredentialCount > int64(len(creds)) {
				warn(fmt.Sprintf("网络域捕获凭据共 %d 条，报告明细仅展示最新 %d 条", data.KPIs.CredentialCount, len(creds)))
			}
			return
		}

		stats, err := eventStore.Dashboard(ctx, period.Start, period.End)
		if err != nil {
			warn("分析库事件总量查询失败，事件总量指标已标记为部分数据")
		} else {
			data.KPIs.TotalEvents = int64(stats.Events)
		}

		trendRows, err := eventStore.Trends(ctx, period.Start, period.End)
		if err != nil {
			warn("分析库事件趋势查询失败，趋势图已标记为部分数据")
		} else {
			data.EventTrends = make([]TrendPoint, 0, len(trendRows))
			for _, tr := range trendRows {
				data.EventTrends = append(data.EventTrends, TrendPoint{Day: tr.Day, Count: int64(tr.Count)})
			}
		}

		attackers, atkErr := eventStore.TopAttackers(ctx, period.Start, period.End, "")
		needAtkFallback := false
		if atkErr != nil {
			needAtkFallback = true
		} else {
			for i, a := range attackers {
				if i >= maxTopAttackers {
					break
				}
				data.TopAttackers = append(data.TopAttackers, AttackerRow{
					SourceIP:     a.SourceIP,
					Geo:          a.Geo,
					EventCount:   int64(a.Count),
					NodeCount:    int64(a.NodeCount),
					ServiceCount: int64(a.ServiceCount),
					PotCount:     int64(a.PotCount),
					FirstSeen:    a.FirstSeen,
					LastSeen:     a.LastSeen,
				})
			}
		}

		// Populate ServiceDistribution (and TopAttackers fallback when window exceeds 7d)
		// from bounded ClickHouse cursor scan without touching unscoped full tables.
		sampledEvents, sampleTotal, sampleErr := scanAnalyticsEventsBounded(ctx, eventStore, period, "", maxAnalyticsScanEvents)
		if sampleErr != nil {
			warn("分析库服务分布采样失败，服务分布图已标记为部分数据")
			if needAtkFallback {
				warn("分析库攻击源排行查询失败，攻击源明细已标记为部分数据")
			}
		} else {
			if data.KPIs.TotalEvents == 0 && sampleTotal > 0 {
				data.KPIs.TotalEvents = int64(sampleTotal)
			}
			_, svcDist, fallbackAtks, _, _, _ := aggregateAnalyticsEvents(sampledEvents, loc, serviceNames, false, needAtkFallback, false)
			data.ServiceDistribution = svcDist
			if needAtkFallback {
				data.TopAttackers = fallbackAtks
				if sampleTotal > uint64(len(sampledEvents)) {
					warn(fmt.Sprintf("时间跨度超出分析库实时排行窗口，攻击源排行基于最新 %d / %d 条事件采样", len(sampledEvents), sampleTotal))
				}
			}
			if sampleTotal > uint64(len(sampledEvents)) {
				warn(fmt.Sprintf("分析库服务分布基于最新 %d / %d 条事件采样", len(sampledEvents), sampleTotal))
			}
		}

		credPage, err := eventStore.ListCredentials(ctx, analytics.CredentialFilter{
			From:             period.Start,
			To:               period.End,
			Limit:            maxDetailCredentials,
			Offset:           0,
			IncludeSensitive: false,
		})
		if err != nil {
			warn("分析库捕获凭据查询失败，凭据明细已标记为部分数据")
		} else {
			data.KPIs.CredentialCount = int64(credPage.Total)
			for _, item := range credPage.Items {
				svc := strings.TrimSpace(serviceNames[item.Service])
				if svc == "" {
					svc = item.Service
				}
				data.Credentials = append(data.Credentials, CredentialRow{
					EventID:      item.EventID,
					Timestamp:    item.EventTime,
					SourceIP:     item.SourceIP,
					Geo:          item.Geo,
					Service:      svc,
					Username:     item.Username,
					Password:     maskIfNonEmpty(item.Password),
					AuthResponse: maskIfNonEmpty(item.AuthResponse),
					Mechanism:    item.Mechanism,
				})
			}
			for _, u := range credPage.TopUsernames {
				data.TopUsernames = append(data.TopUsernames, LabelCount{Label: u.Value, Count: int64(u.Count)})
			}
			for _, p := range credPage.TopPasswords {
				data.TopPasswords = append(data.TopPasswords, LabelCount{Label: maskIfNonEmpty(p.Value), Count: int64(p.Count)})
			}
			if int64(credPage.Total) > int64(len(data.Credentials)) {
				warn(fmt.Sprintf("捕获凭据共 %d 条，明细表仅展示最新 %d 条", credPage.Total, len(data.Credentials)))
			}
		}
		return
	}

	if !hasTable(db, &store.AttackEvent{}) {
		warn("事件表不可用，无法统计攻击事件与凭据数据")
		return
	}
	ts, bound := sqlClock(db, "ts")
	window := ts + " >= " + bound + " AND " + ts + " <= " + bound

	baseEvQ := applyEventDomainFilter(db.Model(&store.AttackEvent{}).Where(window, period.Start, period.End), scope)
	var total int64
	if err := baseEvQ.Session(&gorm.Session{}).Count(&total).Error; err != nil {
		warn("事件总量查询失败，事件总量指标已标记为部分数据")
	} else {
		data.KPIs.TotalEvents = total
	}

	// Group by DATE() in SQL (MySQL 8.4 ONLY_FULL_GROUP_BY-clean + SQLite-compatible)
	// so quarterly/yearly reports never load every event timestamp into Go RAM.
	dayExpr := sqlDayExpr(db, "ts", loc, period.End)
	var trendRows []struct {
		Day   string
		Count int64
	}
	if err := baseEvQ.Session(&gorm.Session{}).
		Select(dayExpr + " AS day, COUNT(*) AS count").
		Group(dayExpr).Order("day ASC").Scan(&trendRows).Error; err != nil {
		warn("事件趋势查询失败，趋势图已标记为部分数据")
	} else {
		data.EventTrends = make([]TrendPoint, 0, len(trendRows))
		for _, r := range trendRows {
			if strings.TrimSpace(r.Day) != "" {
				data.EventTrends = append(data.EventTrends, TrendPoint{Day: r.Day, Count: r.Count})
			}
		}
	}

	var svcRows []struct {
		Service string
		Count   int64
	}
	if err := baseEvQ.Session(&gorm.Session{}).
		Select("service, COUNT(*) AS count").
		Group("service").Order("count DESC").Limit(12).Scan(&svcRows).Error; err != nil {
		warn("服务分布统计失败，服务分布图已标记为部分数据")
	} else {
		for _, r := range svcRows {
			label := strings.TrimSpace(serviceNames[r.Service])
			if label == "" {
				label = strings.TrimSpace(r.Service)
			}
			if label == "" {
				label = "未分类"
			}
			data.ServiceDistribution = append(data.ServiceDistribution, LabelCount{Label: label, Count: r.Count})
		}
	}

	var atkRows []struct {
		SrcIP        string
		Geo          string
		EventCount   int64
		NodeCount    int64
		ServiceCount int64
		PotCount     int64
		FirstSeen    string
		LastSeen     string
	}
	if err := baseEvQ.Session(&gorm.Session{}).
		Select("src_ip, MAX(geo) AS geo, COUNT(*) AS event_count, COUNT(DISTINCT node_id) AS node_count, COUNT(DISTINCT service) AS service_count, COUNT(DISTINCT pot_id) AS pot_count, MIN(ts) AS first_seen, MAX(ts) AS last_seen").
		Where("src_ip <> ''").
		Group("src_ip").Order("event_count DESC").Limit(maxTopAttackers).Scan(&atkRows).Error; err != nil {
		warn("攻击源排行查询失败，攻击源明细已标记为部分数据")
	} else {
		for _, r := range atkRows {
			data.TopAttackers = append(data.TopAttackers, AttackerRow{
				SourceIP:     r.SrcIP,
				Geo:          r.Geo,
				EventCount:   r.EventCount,
				NodeCount:    r.NodeCount,
				ServiceCount: r.ServiceCount,
				PotCount:     r.PotCount,
				FirstSeen:    parseSQLTime(r.FirstSeen),
				LastSeen:     parseSQLTime(r.LastSeen),
			})
		}
	}

	// Remove the pre-filter Limit(500) truncation; stream up to maxCredScanRows
	// matching domain + window so KPIs and Top lists stay accurate.
	credQuery := applyEventCredentialPredicate(baseEvQ.Session(&gorm.Session{})).
		Order(ts + " DESC").Limit(maxCredScanRows)
	credRows, err := credQuery.Rows()
	if err != nil {
		warn("捕获凭据查询失败，凭据统计已标记为部分数据")
	} else {
		defer credRows.Close()
		userCounts := map[string]int64{}
		pwCounts := map[string]int64{}
		var scanned int64
		var credTotal int64
		for credRows.Next() {
			scanned++
			var ev store.AttackEvent
			if scanErr := db.ScanRows(credRows, &ev); scanErr != nil {
				continue
			}
			row, valid := extractCredentialRow(ev, serviceNames)
			if !valid {
				continue
			}
			credTotal++
			if row.Username != "" {
				userCounts[row.Username]++
			}
			if row.Password != "" {
				pwCounts[row.Password]++
			}
			if len(data.Credentials) < maxDetailCredentials {
				row.Password = maskIfNonEmpty(row.Password)
				row.AuthResponse = maskIfNonEmpty(row.AuthResponse)
				data.Credentials = append(data.Credentials, row)
			}
		}
		if err := credRows.Err(); err != nil {
			warn("读取捕获凭据流时发生异常，凭据统计已标记为部分数据")
		} else {
			data.KPIs.CredentialCount = credTotal
			data.TopUsernames = topLabelCounts(userCounts, 10, false)
			data.TopPasswords = topLabelCounts(pwCounts, 10, true)
			if scanned >= maxCredScanRows {
				warn(fmt.Sprintf("凭据候选事件超过 %d 条扫描上限，凭据统计可能不完整", maxCredScanRows))
			} else if credTotal > int64(len(data.Credentials)) {
				warn(fmt.Sprintf("捕获凭据共 %d 条，明细表仅展示最新 %d 条（Top 用户名/口令基于全量统计）", credTotal, len(data.Credentials)))
			}
		}
	}
}

func collectAlertsAndIncidents(db *gorm.DB, period PeriodWindow, scope domainScope, nodeNames map[string]string, data *ReportData, warn func(string)) {
	if !hasTable(db, &store.Alert{}) {
		warn("告警表不可用，无法统计告警数据")
	} else if scope.id != "" && len(scope.nodeIDs) == 0 {
		for _, lv := range []string{"critical", "high", "medium", "low"} {
			data.AlertSeverity = append(data.AlertSeverity, LabelCount{Label: lv, Count: 0})
		}
		for _, st := range []string{"new", "acked"} {
			data.AlertStatus = append(data.AlertStatus, LabelCount{Label: st, Count: 0})
		}
	} else {
		col, bound := sqlClock(db, "created_at")
		win := col + " >= " + bound + " AND " + col + " <= " + bound
		baseQ := db.Model(&store.Alert{}).Where(win, period.Start, period.End)
		if scope.id != "" {
			baseQ = baseQ.Where("node_id IN ?", scope.nodeIDs)
		}

		var grp []struct {
			Level  string
			Status string
			Count  int64
		}
		if err := baseQ.Session(&gorm.Session{}).
			Select("level, status, COUNT(*) AS count").
			Group("level, status").Scan(&grp).Error; err != nil {
			warn("告警聚合查询失败，告警 KPI 已标记为部分数据")
		} else {
			sevCounts := map[string]int64{}
			statCounts := map[string]int64{}
			for _, g := range grp {
				data.KPIs.TotalAlerts += g.Count
				sevCounts[g.Level] += g.Count
				statCounts[g.Status] += g.Count
				if g.Level == "critical" {
					data.KPIs.CriticalAlerts += g.Count
				}
				if g.Level == "high" {
					data.KPIs.HighAlerts += g.Count
				}
				if g.Status == "new" {
					data.KPIs.PendingAlerts += g.Count
					if g.Level == "critical" || g.Level == "high" {
						data.KPIs.UrgentAlerts += g.Count
					}
				} else if g.Status == "acked" {
					data.KPIs.AckedAlerts += g.Count
				}
			}
			for _, lv := range []string{"critical", "high", "medium", "low", "info"} {
				if c := sevCounts[lv]; c > 0 || lv != "info" {
					data.AlertSeverity = append(data.AlertSeverity, LabelCount{Label: lv, Count: c})
				}
			}
			for _, st := range []string{"new", "acked"} {
				data.AlertStatus = append(data.AlertStatus, LabelCount{Label: st, Count: statCounts[st]})
			}
		}

		var topAlerts []store.Alert
		if err := baseQ.Session(&gorm.Session{}).
			Order("CASE level WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 WHEN 'low' THEN 4 ELSE 5 END ASC, " + col + " DESC").
			Limit(maxDetailAlerts).Find(&topAlerts).Error; err != nil {
			warn("重点告警明细查询失败，告警明细表已标记为部分数据")
		} else {
			for _, a := range topAlerts {
				data.TopAlerts = append(data.TopAlerts, AlertRow{
					ID:        a.ID,
					CreatedAt: a.CreatedAt,
					Level:     a.Level,
					Status:    a.Status,
					Title:     a.Title,
					SourceIP:  a.SourceIP,
					Service:   a.Service,
					NodeID:    a.NodeID,
					NodeName:  nodeNames[a.NodeID],
					RuleID:    a.RuleID,
					AckedAt:   a.AckedAt,
				})
			}
			if data.KPIs.TotalAlerts > int64(len(topAlerts)) {
				warn(fmt.Sprintf("告警总数 %d 条，重点告警明细仅展示 Top %d 条", data.KPIs.TotalAlerts, len(topAlerts)))
			}
		}
	}

	if hasTable(db, &store.Incident{}) {
		if scope.id != "" && len(scope.nodeIDs) == 0 {
			return
		}
		fCol, fBound := sqlClock(db, "first_at")
		lCol, lBound := sqlClock(db, "last_at")
		iq := db.Model(&store.Incident{}).
			Where(fCol+" <= "+lBound+" AND "+lCol+" >= "+fBound, period.End, period.Start)
		if scope.id != "" && hasTable(db, &store.Alert{}) {
			if hasTable(db, &store.IncidentAlert{}) {
				sub := db.Table("incident_alerts AS ia").
					Select("DISTINCT ia.incident_id").
					Joins("JOIN alerts AS a ON a.id = ia.alert_id").
					Where("a.node_id IN ?", scope.nodeIDs)
				iq = iq.Where("id IN (?)", sub)
			} else {
				sub := db.Model(&store.Alert{}).Select("id").Where("node_id IN ?", scope.nodeIDs)
				iq = iq.Where("anchor_id IN (?)", sub)
			}
		}
		var incCount int64
		if err := iq.Count(&incCount).Error; err != nil {
			warn("事件档案统计失败，事件档案数已标记为部分数据")
		} else {
			data.KPIs.IncidentCount = incCount
		}
	}
}

func collectEpisodesAndDossiers(db *gorm.DB, period PeriodWindow, domainID string, data *ReportData, warn func(string)) (map[string]int, map[string]int) {
	epTechCounts := map[string]int{}
	dosTechCounts := map[string]int{}

	if hasTable(db, &store.AttackEpisode{}) {
		fCol, bound := sqlClock(db, "first_seen_at")
		lCol, _ := sqlClock(db, "last_seen_at")
		baseQ := db.Model(&store.AttackEpisode{}).
			Where(fCol+" <= "+bound+" AND "+lCol+" >= "+bound, period.End, period.Start)
		if domainID != "" {
			baseQ = baseQ.Where("network_domain_id = ?", domainID)
		}

		var totalEp, activeEp, highRiskEp int64
		if err := baseQ.Session(&gorm.Session{}).Count(&totalEp).Error; err != nil {
			warn("攻击事件链总数统计失败，事件链 KPI 已标记为部分数据")
		} else {
			data.KPIs.EpisodeCount = totalEp
			_ = baseQ.Session(&gorm.Session{}).Where("status = ?", "active").Count(&activeEp).Error
			_ = baseQ.Session(&gorm.Session{}).Where("risk_score >= ?", 70).Count(&highRiskEp).Error
			data.KPIs.ActiveEpisodes = activeEp
			data.KPIs.HighRiskEpisodes = highRiskEp
		}

		var stageRows []struct {
			Stage string
			Count int64
		}
		stageCounts := map[string]int64{}
		if err := baseQ.Session(&gorm.Session{}).Select("stage, COUNT(*) AS count").Group("stage").Scan(&stageRows).Error; err == nil {
			for _, sr := range stageRows {
				stageCounts[sr.Stage] = sr.Count
			}
		}
		for _, st := range []string{"recon", "probing", "credential_access", "lateral_pivot", "payload_staging"} {
			data.EpisodeStages = append(data.EpisodeStages, LabelCount{Label: st, Count: stageCounts[st]})
		}

		var eps []store.AttackEpisode
		if err := baseQ.Session(&gorm.Session{}).
			Order("risk_score DESC, " + lCol + " DESC").Limit(maxMITREScanEpisodes).Find(&eps).Error; err != nil {
			warn("攻击事件链查询失败，事件链分析已标记为部分数据")
		} else {
			for i, ep := range eps {
				techs := decodeMITREJSONArray(ep.MITRETechniques)
				for _, t := range techs {
					epTechCounts[t]++
				}
				if i < maxDetailEpisodes {
					data.TopEpisodes = append(data.TopEpisodes, EpisodeRow{
						ID:               ep.ID,
						SourceIP:         ep.SourceIP,
						Stage:            ep.Stage,
						Status:           ep.Status,
						RiskScore:        ep.RiskScore,
						ActorClass:       ep.ActorClass,
						RawEventCount:    ep.RawEventCount,
						AlertCount:       ep.AlertCount,
						DistinctServices: ep.DistinctServices,
						DistinctTargets:  ep.DistinctTargets,
						FirstSeen:        ep.FirstSeenAt,
						LastSeen:         ep.LastSeenAt,
						MITRETechniques:  techs,
					})
				}
			}
			if data.KPIs.EpisodeCount > maxMITREScanEpisodes {
				warn(fmt.Sprintf("攻击事件链共 %d 条，明细展示 Top %d 条，ATT&CK 命中基于风险分 Top %d 条统计", data.KPIs.EpisodeCount, maxDetailEpisodes, maxMITREScanEpisodes))
			} else if data.KPIs.EpisodeCount > maxDetailEpisodes {
				warn(fmt.Sprintf("攻击事件链共 %d 条，明细表仅展示风险分 Top %d 条", data.KPIs.EpisodeCount, maxDetailEpisodes))
			}
		}
	}

	if hasTable(db, &store.AttackerDossier{}) {
		fCol, bound := sqlClock(db, "first_seen_at")
		lCol, _ := sqlClock(db, "last_seen_at")
		baseQ := db.Model(&store.AttackerDossier{}).
			Where("status <> ?", "archived").
			Where(fCol+" <= "+bound+" AND "+lCol+" >= "+bound, period.End, period.Start)
		if domainID != "" {
			if hasTable(db, &store.AttackEpisode{}) {
				epDosSub := db.Model(&store.AttackEpisode{}).
					Select("DISTINCT dossier_id").
					Where("network_domain_id = ?", domainID)
				baseQ = baseQ.Where("id IN (?)", epDosSub)
			} else {
				return epTechCounts, dosTechCounts
			}
		}

		var totalDos, confirmedDos int64
		if err := baseQ.Session(&gorm.Session{}).Count(&totalDos).Error; err != nil {
			warn("攻击者画像总数统计失败，画像 KPI 已标记为部分数据")
		} else {
			data.KPIs.DossierCount = totalDos
			_ = baseQ.Session(&gorm.Session{}).Where("status = ?", "confirmed").Count(&confirmedDos).Error
			data.KPIs.ConfirmedDossiers = confirmedDos
		}

		var dossiers []store.AttackerDossier
		if err := baseQ.Session(&gorm.Session{}).
			Order("max_risk_score DESC, " + lCol + " DESC").Limit(maxMITREScanDossiers).Find(&dossiers).Error; err != nil {
			warn("攻击者画像查询失败，画像统计已标记为部分数据")
		} else {
			for i, d := range dossiers {
				techs := decodeMITREJSONArray(d.MITRETechniques)
				for _, t := range techs {
					dosTechCounts[t]++
				}
				if i < maxDetailDossiers {
					data.TopDossiers = append(data.TopDossiers, DossierRow{
						ID:              d.ID,
						Status:          d.Status,
						MaxStage:        d.MaxStage,
						MaxRiskScore:    d.MaxRiskScore,
						ActorClass:      d.ActorClass,
						EpisodeCount:    d.EpisodeCount,
						TotalEvents:     d.TotalEvents,
						ObservedIPs:     decodeStringSlice(d.ObservedIPs),
						ConfirmedReason: d.ConfirmedReason,
						LastSeen:        d.LastSeenAt,
					})
				}
			}
			if data.KPIs.DossierCount > maxMITREScanDossiers {
				warn(fmt.Sprintf("攻击者画像共 %d 份，明细展示 Top %d 份，ATT&CK 命中基于风险分 Top %d 份统计", data.KPIs.DossierCount, maxDetailDossiers, maxMITREScanDossiers))
			} else if data.KPIs.DossierCount > maxDetailDossiers {
				warn(fmt.Sprintf("攻击者画像共 %d 份，明细表仅展示风险分 Top %d 份", data.KPIs.DossierCount, maxDetailDossiers))
			}
		}
	}

	return epTechCounts, dosTechCounts
}

func collectCanaries(db *gorm.DB, period PeriodWindow, domainID string, data *ReportData, warn func(string)) {
	if !hasTable(db, &store.CanaryBreadcrumb{}) {
		return
	}
	baseQ := db.Model(&store.CanaryBreadcrumb{})
	if domainID != "" {
		baseQ = baseQ.Where("domain_id = ?", domainID)
	}
	var agg struct {
		TotalCount int64
		TotalHits  int64
	}
	if err := baseQ.Session(&gorm.Session{}).
		Select("COUNT(*) AS total_count, COALESCE(SUM(hit_count), 0) AS total_hits").
		Scan(&agg).Error; err != nil {
		warn("蜜饵总量统计失败，蜜饵统计已标记为部分数据")
		return
	}
	data.KPIs.CanaryCount = agg.TotalCount
	data.KPIs.CanaryHits = agg.TotalHits

	trigCol, bound := sqlClock(db, "last_triggered_at")
	var triggeredInPeriod int64
	if err := baseQ.Session(&gorm.Session{}).
		Where("last_triggered_at IS NOT NULL AND "+trigCol+" >= "+bound+" AND "+trigCol+" <= "+bound, period.Start, period.End).
		Count(&triggeredInPeriod).Error; err == nil {
		data.KPIs.CanaryPeriodTriggered = triggeredInPeriod
	}

	// Never select secret_hash, mysql_native_hash, or nt_hash.
	var rows []store.CanaryBreadcrumb
	if err := baseQ.Session(&gorm.Session{}).
		Select("name", "token_kind", "source_node_name", "source_ip", "target_service", "status", "hit_count", "last_attacker_ip", "last_triggered_at").
		Order("hit_count DESC, updated_at DESC").Limit(maxDetailCanaries).Find(&rows).Error; err != nil {
		warn("蜜饵追踪令牌查询失败，蜜饵统计已标记为部分数据")
		return
	}
	for _, r := range rows {
		data.CanarySummary = append(data.CanarySummary, CanaryRow{
			Name:            r.Name,
			TokenKind:       r.TokenKind,
			SourceNodeName:  r.SourceNodeName,
			SourceIP:        r.SourceIP,
			TargetService:   r.TargetService,
			Status:          r.Status,
			HitCount:        r.HitCount,
			LastAttackerIP:  r.LastAttackerIP,
			LastTriggeredAt: r.LastTriggeredAt,
		})
	}
	if agg.TotalCount > int64(len(rows)) {
		warn(fmt.Sprintf("蜜饵令牌共 %d 个，明细表仅展示命中 Top %d 个（命中数为历史累计值）", agg.TotalCount, len(rows)))
	}
}

func collectDecoysAndDefense(db *gorm.DB, scope domainScope, data *ReportData, warn func(string)) {
	if hasTable(db, &store.Decoy{}) {
		if scope.id != "" && len(scope.nodeIDs) == 0 {
			data.KPIs.DecoyCount = 0
		} else {
			dq := db.Model(&store.Decoy{})
			if scope.id != "" {
				dq = dq.Where("node_id IN ?", scope.nodeIDs)
			}
			var cnt int64
			if err := dq.Count(&cnt).Error; err != nil {
				warn("诱饵数量查询失败")
			} else {
				data.KPIs.DecoyCount = cnt
			}
		}
	}
	if hasTable(db, &store.DarkIPLease{}) {
		q := db.Model(&store.DarkIPLease{}).Where("status = ?", "active")
		if scope.id != "" {
			q = q.Where("domain_id = ?", scope.id)
		}
		var cnt int64
		if err := q.Count(&cnt).Error; err != nil {
			warn("暗网 IP 租约统计失败")
		} else {
			data.KPIs.DarkIPActiveLeases = cnt
		}
	}
	if hasTable(db, &store.BGPPeer{}) {
		q := db.Model(&store.BGPPeer{}).Where("enabled = ?", true)
		if scope.id != "" {
			q = q.Where("domain_id = ?", scope.id)
		}
		var cnt int64
		if err := q.Count(&cnt).Error; err != nil {
			warn("BGP 对等体统计失败")
		} else {
			data.KPIs.BGPPeersEnabled = cnt
		}
	}
	if hasTable(db, &store.ResponseLease{}) {
		q := db.Model(&store.ResponseLease{}).Where("status = ?", "active")
		if scope.id != "" {
			q = q.Where("network_domain_id = ?", scope.id)
		}
		var cnt int64
		if err := q.Count(&cnt).Error; err != nil {
			warn("主动响应租约统计失败")
		} else {
			data.KPIs.ResponseActiveLeases = cnt
		}
	}
}

func collectComparisonKPIs(
	ctx context.Context,
	db *gorm.DB,
	eventStore AnalyticsSource,
	prev PeriodWindow,
	scope domainScope,
	data *ReportData,
	warn func(string),
) {
	var prevEvents, prevAlerts, prevPending, prevEpisodes, prevHighRisk, prevDossiers, prevCreds int64
	failed := false

	if eventStore != nil {
		if scope.id != "" {
			if pg, err := eventStore.List(ctx, analytics.EventFilter{From: prev.Start, To: prev.End, NetworkDomainID: scope.id, Limit: 1}); err != nil {
				failed = true
			} else {
				prevEvents = int64(pg.Total)
			}
			if cp, err := eventStore.List(ctx, analytics.EventFilter{From: prev.Start, To: prev.End, NetworkDomainID: scope.id, EventClass: "credential", Limit: 1}); err != nil {
				failed = true
			} else {
				prevCreds = int64(cp.Total)
			}
		} else {
			if st, err := eventStore.Dashboard(ctx, prev.Start, prev.End); err != nil {
				failed = true
			} else {
				prevEvents = int64(st.Events)
			}
			if cp, err := eventStore.ListCredentials(ctx, analytics.CredentialFilter{From: prev.Start, To: prev.End, Limit: 1}); err != nil {
				failed = true
			} else {
				prevCreds = int64(cp.Total)
			}
		}
	} else if hasTable(db, &store.AttackEvent{}) {
		ts, bound := sqlClock(db, "ts")
		win := ts + " >= " + bound + " AND " + ts + " <= " + bound
		q := applyEventDomainFilter(db.Model(&store.AttackEvent{}).Where(win, prev.Start, prev.End), scope)
		if err := q.Session(&gorm.Session{}).Count(&prevEvents).Error; err != nil {
			failed = true
		}
		if err := applyEventCredentialPredicate(q.Session(&gorm.Session{})).Count(&prevCreds).Error; err != nil {
			failed = true
		}
	}

	if hasTable(db, &store.Alert{}) && !(scope.id != "" && len(scope.nodeIDs) == 0) {
		col, bound := sqlClock(db, "created_at")
		aq := db.Model(&store.Alert{}).Where(col+" >= "+bound+" AND "+col+" <= "+bound, prev.Start, prev.End)
		if scope.id != "" {
			aq = aq.Where("node_id IN ?", scope.nodeIDs)
		}
		if err := aq.Session(&gorm.Session{}).Count(&prevAlerts).Error; err != nil {
			failed = true
		}
		if err := aq.Session(&gorm.Session{}).Where("status = ?", "new").Count(&prevPending).Error; err != nil {
			failed = true
		}
	}

	if hasTable(db, &store.AttackEpisode{}) {
		fCol, bound := sqlClock(db, "first_seen_at")
		lCol, _ := sqlClock(db, "last_seen_at")
		eq := db.Model(&store.AttackEpisode{}).Where(fCol+" <= "+bound+" AND "+lCol+" >= "+bound, prev.End, prev.Start)
		if scope.id != "" {
			eq = eq.Where("network_domain_id = ?", scope.id)
		}
		if err := eq.Session(&gorm.Session{}).Count(&prevEpisodes).Error; err != nil {
			failed = true
		}
		if err := eq.Session(&gorm.Session{}).Where("risk_score >= ?", 70).Count(&prevHighRisk).Error; err != nil {
			failed = true
		}
	}

	if hasTable(db, &store.AttackerDossier{}) {
		fCol, bound := sqlClock(db, "first_seen_at")
		lCol, _ := sqlClock(db, "last_seen_at")
		dq := db.Model(&store.AttackerDossier{}).Where("status <> ?", "archived").Where(fCol+" <= "+bound+" AND "+lCol+" >= "+bound, prev.End, prev.Start)
		if scope.id != "" {
			if hasTable(db, &store.AttackEpisode{}) {
				epSub := db.Model(&store.AttackEpisode{}).Select("DISTINCT dossier_id").Where("network_domain_id = ?", scope.id)
				dq = dq.Where("id IN (?)", epSub)
			} else {
				dq = nil
			}
		}
		if dq != nil {
			if err := dq.Count(&prevDossiers).Error; err != nil {
				failed = true
			}
		}
	}

	if failed {
		warn("上一周期对比指标查询失败，已省略环比/同比变化值")
		return
	}
	data.Deltas = &PeriodDeltas{
		Label:            DeltaComparisonLabelZH(data.Period.PeriodType),
		TotalEvents:      makeKPIDelta(data.KPIs.TotalEvents, prevEvents),
		TotalAlerts:      makeKPIDelta(data.KPIs.TotalAlerts, prevAlerts),
		PendingAlerts:    makeKPIDelta(data.KPIs.PendingAlerts, prevPending),
		EpisodeCount:     makeKPIDelta(data.KPIs.EpisodeCount, prevEpisodes),
		HighRiskEpisodes: makeKPIDelta(data.KPIs.HighRiskEpisodes, prevHighRisk),
		DossierCount:     makeKPIDelta(data.KPIs.DossierCount, prevDossiers),
		CredentialCount:  makeKPIDelta(data.KPIs.CredentialCount, prevCreds),
	}
}

func collectMITRECoverage(db *gorm.DB, epTechCounts, dosTechCounts map[string]int, data *ReportData, warn func(string)) {
	tactics := detection.MITRETactics()
	tacticNameByID := make(map[string]string, len(tactics))
	for _, t := range tactics {
		tacticNameByID[t.ID] = t.NameZH
	}
	catalog := detection.MITRETechniques()
	data.KPIs.MITRETotalTechniques = int64(len(catalog))

	ruleCounts := map[string]int{}
	if hasTable(db, &store.DetectionRule{}) {
		var rules []store.DetectionRule
		if err := db.Select("original_condition", "validation_error").
			Where("enabled = ? AND validation_error = ''", true).Find(&rules).Error; err != nil {
			warn("检测规则 ATT&CK 映射查询失败，覆盖度已标记为部分数据")
		} else {
			for _, r := range rules {
				for _, techID := range decodeRuleMITRE(r.OriginalCondition) {
					ruleCounts[techID]++
				}
			}
		}
	}

	var rows []MITRERow
	var covered int64
	for _, tech := range catalog {
		rc := ruleCounts[tech.ID]
		eh := epTechCounts[tech.ID]
		dh := dosTechCounts[tech.ID]
		if rc > 0 || eh > 0 || dh > 0 {
			covered++
			rows = append(rows, MITRERow{
				TechniqueID:  tech.ID,
				NameZH:       tech.NameZH,
				TacticID:     tech.TacticID,
				TacticNameZH: tacticNameByID[tech.TacticID],
				RuleCount:    rc,
				EpisodeHits:  eh,
				DossierHits:  dh,
			})
		}
	}
	data.KPIs.MITRECoveredTechniques = covered
	sort.Slice(rows, func(i, j int) bool {
		si := rows[i].EpisodeHits*100 + rows[i].DossierHits*50 + rows[i].RuleCount
		sj := rows[j].EpisodeHits*100 + rows[j].DossierHits*50 + rows[j].RuleCount
		if si == sj {
			return rows[i].TechniqueID < rows[j].TechniqueID
		}
		return si > sj
	})
	if len(rows) > 100 {
		rows = rows[:100]
	}
	data.MITRECoverage = rows
}

// HydrateSensitiveCredentials transiently restores plaintext password and
// auth_response values into a copy of ReportData solely for an authorized,
// audited export request, preserving full-window TopPasswords accuracy instead
// of recomputing from only the 100 displayed rows.
func HydrateSensitiveCredentials(ctx context.Context, db *gorm.DB, eventStore AnalyticsSource, src ReportData) (ReportData, error) {
	if len(src.Credentials) == 0 && src.KPIs.CredentialCount == 0 {
		return src, nil
	}
	out := src
	creds := make([]CredentialRow, len(src.Credentials))
	copy(creds, src.Credentials)

	ids := make([]string, 0, len(creds))
	for _, c := range creds {
		if strings.TrimSpace(c.EventID) != "" {
			ids = append(ids, c.EventID)
		}
	}

	if eventStore != nil {
		for i := range creds {
			if creds[i].EventID == "" {
				continue
			}
			ev, err := eventStore.Get(ctx, creds[i].EventID)
			if err != nil {
				continue
			}
			applyCredentialFromAnalyticsEvent(&creds[i], ev)
		}
	} else if db != nil && hasTable(db, &store.AttackEvent{}) && len(ids) > 0 {
		var events []store.AttackEvent
		if err := db.WithContext(ctx).Select("event_id", "payload").Where("event_id IN ?", ids).Find(&events).Error; err != nil {
			return src, err
		}
		byID := make(map[string]store.AttackEvent, len(events))
		for _, ev := range events {
			byID[ev.EventID] = ev
		}
		for i := range creds {
			ev, ok := byID[creds[i].EventID]
			if !ok {
				continue
			}
			var pm map[string]any
			if len(ev.Payload) > 0 && json.Unmarshal(ev.Payload, &pm) == nil {
				if pw := cleanCred(pm, 4096, "password"); pw != "" {
					creds[i].Password = pw
				}
				if ar := cleanCred(pm, 16<<10, "auth_response", "digest", "nt_response", "response", "community"); ar != "" {
					creds[i].AuthResponse = ar
				}
			}
		}
	}

	// Only compute TopPasswords from creds directly when creds contains the full
	// credential set; otherwise query full-window counts to avoid false 100-row stats.
	if src.KPIs.CredentialCount > 0 && int64(len(creds)) >= src.KPIs.CredentialCount {
		pwCounts := map[string]int64{}
		for _, c := range creds {
			if c.Password != "" && c.Password != MaskedValue {
				pwCounts[c.Password]++
			}
		}
		if len(pwCounts) > 0 {
			out.TopPasswords = topLabelCounts(pwCounts, 10, false)
		}
	} else if eventStore != nil {
		if src.NetworkDomainID == "" {
			if cp, err := eventStore.ListCredentials(ctx, analytics.CredentialFilter{
				From:             src.Period.Start,
				To:               src.Period.End,
				Limit:            1,
				IncludeSensitive: true,
			}); err == nil && len(cp.TopPasswords) > 0 {
				top := make([]LabelCount, 0, len(cp.TopPasswords))
				for _, p := range cp.TopPasswords {
					top = append(top, LabelCount{Label: p.Value, Count: int64(p.Count)})
				}
				out.TopPasswords = top
			}
		} else if events, _, err := scanAnalyticsEventsBounded(ctx, eventStore, src.Period, src.NetworkDomainID, maxAnalyticsScanEvents); err == nil {
			pwCounts := map[string]int64{}
			for _, ev := range events {
				if row, valid := extractAnalyticsCredentialRow(ev, nil); valid && row.Password != "" {
					pwCounts[row.Password]++
				}
			}
			if len(pwCounts) > 0 {
				out.TopPasswords = topLabelCounts(pwCounts, 10, false)
			}
		}
	} else if db != nil && hasTable(db, &store.AttackEvent{}) {
		qdb := db.WithContext(ctx)
		if scope, sErr := resolveDomainScope(qdb, src.NetworkDomainID); sErr == nil {
			ts, bound := sqlClock(qdb, "ts")
			win := ts + " >= " + bound + " AND " + ts + " <= " + bound
			q := applyEventCredentialPredicate(applyEventDomainFilter(qdb.Model(&store.AttackEvent{}).Where(win, src.Period.Start, src.Period.End), scope)).
				Order(ts + " DESC").Limit(maxCredScanRows)
			if rows, rErr := q.Rows(); rErr == nil {
				defer rows.Close()
				pwCounts := map[string]int64{}
				for rows.Next() {
					var ev store.AttackEvent
					if qdb.ScanRows(rows, &ev) != nil {
						continue
					}
					if row, valid := extractCredentialRow(ev, nil); valid && row.Password != "" {
						pwCounts[row.Password]++
					}
				}
				if len(pwCounts) > 0 {
					out.TopPasswords = topLabelCounts(pwCounts, 10, false)
				}
			}
		}
	}

	out.Credentials = creds
	return out, nil
}

func applyCredentialFromAnalyticsEvent(dst *CredentialRow, ev analytics.Event) {
	if ev.Credential != nil {
		if ev.Credential.Password != "" {
			dst.Password = ev.Credential.Password
		}
		if ev.Credential.AuthResponse != "" {
			dst.AuthResponse = ev.Credential.AuthResponse
		}
		return
	}
	var pm map[string]any
	if len(ev.Payload) > 0 && json.Unmarshal(ev.Payload, &pm) == nil {
		if pw := cleanCred(pm, 4096, "password"); pw != "" {
			dst.Password = pw
		}
		if ar := cleanCred(pm, 16<<10, "auth_response", "digest", "nt_response", "response", "community"); ar != "" {
			dst.AuthResponse = ar
		}
	}
}

func extractAnalyticsCredentialRow(ev analytics.Event, serviceNames map[string]string) (CredentialRow, bool) {
	if strings.HasPrefix(ev.EventType, "decoy.") || ev.Service == "decoy" || net.ParseIP(strings.TrimSpace(ev.SourceIP)) == nil {
		return CredentialRow{}, false
	}
	svc := strings.TrimSpace(serviceNames[ev.Service])
	if svc == "" {
		svc = strings.TrimSpace(ev.Service)
	}
	if ev.Credential != nil {
		if ev.Credential.Username == "" && ev.Credential.Password == "" && ev.Credential.AuthResponse == "" {
			return CredentialRow{}, false
		}
		mech := strings.TrimSpace(ev.Credential.Mechanism)
		if mech == "" {
			mech = "认证捕获"
		}
		return CredentialRow{
			EventID:      ev.EventID,
			Timestamp:    ev.EventTime,
			SourceIP:     ev.SourceIP,
			Geo:          ev.Geo,
			Service:      svc,
			Username:     ev.Credential.Username,
			Password:     ev.Credential.Password,
			AuthResponse: ev.Credential.AuthResponse,
			Mechanism:    mech,
		}, true
	}
	return extractCredentialRow(store.AttackEvent{
		EventID:   ev.EventID,
		Timestamp: ev.EventTime,
		Service:   ev.Service,
		EventType: ev.EventType,
		SrcIP:     ev.SourceIP,
		Geo:       ev.Geo,
		Payload:   datatypes.JSON(ev.Payload),
	}, serviceNames)
}

func buildRecommendations(k ReportKPIs) []string {
	recs := []string{}
	if k.PendingAlerts > 0 {
		recs = append(recs, fmt.Sprintf("当前周期有 %d 条待处置告警（其中严重/高危 %d 条），建议优先核查并升格或确认处置。", k.PendingAlerts, k.UrgentAlerts))
	}
	if k.HighRiskEpisodes > 0 {
		recs = append(recs, fmt.Sprintf("检测到 %d 条高风险多阶段攻击事件链（风险分 ≥ 70），建议结合事件时间线与来源画像实施精准封禁或限速。", k.HighRiskEpisodes))
	}
	if k.CanaryHits > 0 {
		recs = append(recs, fmt.Sprintf("蜜饵追踪令牌累计命中 %d 次（本周期新触发令牌 %d 个），存在疑似内网横向移动风险，请立即溯源零号节点并轮换相关凭据。", k.CanaryHits, k.CanaryPeriodTriggered))
	}
	if k.CredentialCount > 0 {
		recs = append(recs, fmt.Sprintf("本周期捕获有效凭据尝试 %d 条，建议排查高频攻击口令并核对内网弱口令与多因素认证策略。", k.CredentialCount))
	}
	if k.TotalNodes > 0 && k.OnlineNodes < k.TotalNodes {
		recs = append(recs, fmt.Sprintf("共有 %d / %d 个诱捕节点在线，存在离线节点，建议检查心跳链路与 Agent 服务状态。", k.OnlineNodes, k.TotalNodes))
	}
	if k.MITRETotalTechniques > 0 && k.MITRECoveredTechniques*3 < k.MITRETotalTechniques {
		recs = append(recs, fmt.Sprintf("ATT&CK 技术覆盖率为 %d / %d，建议按业务暴露面补充检测规则与高交互蜜罐人格。", k.MITRECoveredTechniques, k.MITRETotalTechniques))
	}
	if len(recs) == 0 {
		recs = append(recs, "当前统计周期运行平稳，未发现紧急待处置告警或离线节点，建议持续关注蜜饵与检测规则覆盖度。")
	}
	return recs
}

func extractCredentialRow(ev store.AttackEvent, serviceNames map[string]string) (CredentialRow, bool) {
	if strings.HasPrefix(ev.EventType, "decoy.") || ev.Service == "decoy" || net.ParseIP(strings.TrimSpace(ev.SrcIP)) == nil {
		return CredentialRow{}, false
	}
	var pm map[string]any
	if len(ev.Payload) == 0 || json.Unmarshal(ev.Payload, &pm) != nil {
		return CredentialRow{}, false
	}
	username := cleanCred(pm, 512, "username", "user")
	password := cleanCred(pm, 4096, "password")
	authResp := cleanCred(pm, 16<<10, "auth_response", "digest", "nt_response", "response", "community")
	if username == "" && password == "" && authResp == "" {
		return CredentialRow{}, false
	}
	mech := cleanCred(pm, 256, "mechanism")
	if mech == "" {
		mech = "认证捕获"
	}
	svc := strings.TrimSpace(serviceNames[ev.Service])
	if svc == "" {
		svc = strings.TrimSpace(ev.Service)
	}
	return CredentialRow{
		EventID:      ev.EventID,
		Timestamp:    ev.Timestamp,
		SourceIP:     ev.SrcIP,
		Geo:          ev.Geo,
		Service:      svc,
		Username:     username,
		Password:     password,
		AuthResponse: authResp,
		Mechanism:    mech,
	}, true
}

func cleanCred(payload map[string]any, maxBytes int, keys ...string) string {
	for _, k := range keys {
		raw, ok := payload[k].(string)
		if !ok {
			continue
		}
		v := strings.TrimSpace(raw)
		if v == "" || len(v) > maxBytes || !utf8.ValidString(v) {
			continue
		}
		bad := false
		for _, r := range v {
			if unicode.IsControl(r) {
				bad = true
				break
			}
		}
		if bad {
			continue
		}
		lower := strings.ToLower(v)
		switch lower {
		case "-", "--", "n/a", "na", "nil", "null", "none", "undefined", "unknown", "<nil>", "[object object]", "{}", "[]":
			continue
		}
		if strings.Contains(lower, "<script") || strings.Contains(lower, "<html") {
			continue
		}
		return v
	}
	return ""
}

func maskIfNonEmpty(v string) string {
	if strings.TrimSpace(v) == "" {
		return ""
	}
	return MaskedValue
}

func topLabelCounts(counts map[string]int64, limit int, mask bool) []LabelCount {
	out := make([]LabelCount, 0, len(counts))
	for k, v := range counts {
		label := k
		if mask && label != "" {
			label = MaskedValue
		}
		out = append(out, LabelCount{Label: label, Count: v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count == out[j].Count {
			return out[i].Label < out[j].Label
		}
		return out[i].Count > out[j].Count
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

func decodeRuleMITRE(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if !strings.HasPrefix(trimmed, "{") {
		return nil
	}
	var meta struct {
		MITRETechniques []string `json:"mitre_techniques"`
	}
	if json.Unmarshal([]byte(trimmed), &meta) != nil {
		return nil
	}
	return detection.NormalizeTaxonomyTags(meta.MITRETechniques)
}

func decodeMITREJSONArray(raw datatypes.JSON) []string {
	return detection.NormalizeTaxonomyTags(decodeStringSlice(raw))
}

func decodeStringSlice(raw datatypes.JSON) []string {
	if len(raw) == 0 {
		return nil
	}
	var out []string
	if json.Unmarshal(raw, &out) != nil {
		return nil
	}
	return out
}

func parseSQLTime(raw string) time.Time {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}
	}
	for _, layout := range []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02 15:04:05.999999999-07:00",
		"2006-01-02 15:04:05.999999999+00:00",
		"2006-01-02 15:04:05.999999999",
		"2006-01-02 15:04:05",
	} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
