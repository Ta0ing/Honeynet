package reports

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/honeynet/honeynet/internal/analytics"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/datatypes"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func TestResolvePeriodAndCompletedPeriodShanghai(t *testing.T) {
	loc, tz := LoadLocation(DefaultTimezone)
	if tz != DefaultTimezone {
		t.Fatalf("unexpected tz: %s", tz)
	}
	// 2026-12-27 00:30:00 +08:00 == 2026-12-26 16:30:00 UTC
	ref := time.Date(2026, 12, 26, 16, 30, 0, 0, time.UTC)

	daily, err := ResolvePeriod(PeriodDaily, "", "", DefaultTimezone, ref)
	if err != nil {
		t.Fatal(err)
	}
	if daily.Label != "2026-12-27" || daily.Start.In(loc).Day() != 27 {
		t.Fatalf("unexpected daily window: %#v", daily)
	}
	prevOfDaily := PreviousPeriod(daily)
	if prevOfDaily.Label != "2026-12-26" {
		t.Fatalf("unexpected previous daily window: %#v", prevOfDaily)
	}

	prevDaily, err := ResolveCompletedPeriod(PeriodDaily, DefaultTimezone, ref)
	if err != nil {
		t.Fatal(err)
	}
	if prevDaily.Label != "2026-12-26" {
		t.Fatalf("unexpected completed daily window: %#v", prevDaily)
	}

	quarterly, err := ResolvePeriod(PeriodQuarterly, "", "", DefaultTimezone, ref)
	if err != nil {
		t.Fatal(err)
	}
	if quarterly.Label != "2026 年 Q4 季度" || quarterly.End.Sub(quarterly.Start) < 90*24*time.Hour {
		t.Fatalf("unexpected quarterly window: %#v", quarterly)
	}
	if prevQ := PreviousPeriod(quarterly); prevQ.Label != "2026 年 Q3 季度" {
		t.Fatalf("unexpected previous quarter: %#v", prevQ)
	}

	yearly, err := ResolvePeriod(PeriodYearly, "", "", DefaultTimezone, ref)
	if err != nil {
		t.Fatal(err)
	}
	if yearly.Label != "2026 年度" || yearly.End.Sub(yearly.Start) < 364*24*time.Hour {
		t.Fatalf("unexpected yearly window: %#v", yearly)
	}
	if prevY := PreviousPeriod(yearly); prevY.Label != "2025 年度" {
		t.Fatalf("unexpected previous year: %#v", prevY)
	}

	custom, err := ResolvePeriod(PeriodCustom, "2026-01-01", "2026-06-30", DefaultTimezone, ref)
	if err != nil {
		t.Fatal(err)
	}
	if custom.End.Sub(custom.Start) < 180*24*time.Hour {
		t.Fatalf("unexpected custom window span: %#v", custom)
	}

	if _, err := ResolvePeriod(PeriodCustom, "", "", DefaultTimezone, ref); err == nil {
		t.Fatal("expected error for custom period without bounds")
	}
	if _, err := ResolvePeriod(PeriodCustom, "2026-07-01", "2026-06-01", DefaultTimezone, ref); err == nil {
		t.Fatal("expected error for inverted bounds")
	}
	if _, err := ResolvePeriod(PeriodDaily, "", "", "Mars/Olympus_Mons", ref); err == nil {
		t.Fatal("expected error for invalid timezone")
	}
	if _, _, err := LoadLocationStrict("Invalid/Zone_XYZ"); err == nil {
		t.Fatal("expected LoadLocationStrict to reject invalid timezone")
	}
}

func TestNextScheduleRunRollovers(t *testing.T) {
	after := time.Date(2026, 12, 27, 2, 0, 0, 0, time.UTC)

	daily, err := NextScheduleRun(ScheduleSpec{PeriodType: PeriodDaily, Timezone: DefaultTimezone, RunHour: 8, RunMinute: 30}, after)
	if err != nil {
		t.Fatal(err)
	}
	loc, _ := LoadLocation(DefaultTimezone)
	if daily.In(loc).Format("2006-01-02 15:04") != "2026-12-28 08:30" {
		t.Fatalf("unexpected next daily run: %s", daily.In(loc))
	}

	monthly, err := NextScheduleRun(ScheduleSpec{PeriodType: PeriodMonthly, Timezone: DefaultTimezone, RunDay: 1, RunHour: 9, RunMinute: 0}, after)
	if err != nil {
		t.Fatal(err)
	}
	if monthly.In(loc).Format("2006-01-02 15:04") != "2027-01-01 09:00" {
		t.Fatalf("unexpected next monthly run: %s", monthly.In(loc))
	}

	quarterly, err := NextScheduleRun(ScheduleSpec{PeriodType: PeriodQuarterly, Timezone: DefaultTimezone, RunDay: 2, RunHour: 8, RunMinute: 0}, after)
	if err != nil {
		t.Fatal(err)
	}
	if quarterly.In(loc).Format("2006-01-02 15:04") != "2027-01-02 08:00" {
		t.Fatalf("unexpected next quarterly run: %s", quarterly.In(loc))
	}

	if _, err := NormalizeScheduleSpec(ScheduleSpec{PeriodType: PeriodCustom, RunHour: 8}); err == nil {
		t.Fatal("custom period must be rejected for schedules")
	}
	if _, err := NormalizeScheduleSpec(ScheduleSpec{PeriodType: PeriodDaily, Timezone: "Not/A_Zone", RunHour: 8}); err == nil {
		t.Fatal("invalid timezone must be rejected for schedules")
	}
}

func TestNeutralizeSpreadsheetCellAndSafeFilename(t *testing.T) {
	for _, raw := range []string{"=SUM(A1)", "+1+1", "-cmd", "@foo", "\tbad", "\rbad"} {
		got := neutralizeSpreadsheetCell(raw)
		if !strings.HasPrefix(got, "'") {
			t.Fatalf("formula injection not neutralized for %q -> %q", raw, got)
		}
	}
	if got := neutralizeSpreadsheetCell("normal\x00text"); got != "normaltext" {
		t.Fatalf("control char not stripped: %q", got)
	}
	ascii, utf8Name := SafeExportFilename(`安全日报/2026:测试*`, PeriodDaily, "abcd1234-5678", "pdf")
	if ascii != "honeynet-daily-abcd1234.pdf" || strings.ContainsAny(utf8Name, "/:*") || !strings.HasSuffix(utf8Name, ".pdf") {
		t.Fatalf("unsafe filename: ascii=%q utf8=%q", ascii, utf8Name)
	}
	brandASCII, _ := SafeExportFilenameWithBrand("Acme Guard!", "日报", PeriodWeekly, "abcd1234-5678", "pdf")
	if brandASCII != "acme-guard-weekly-abcd1234.pdf" {
		t.Fatalf("unexpected branded filename: %q", brandASCII)
	}
	zhASCII, _ := SafeExportFilenameWithBrand("企业安全平台", "日报", PeriodWeekly, "abcd1234-5678", "pdf")
	if zhASCII != "honeynet-weekly-abcd1234.pdf" {
		t.Fatalf("expected honeynet fallback for non-ASCII brand, got %q", zhASCII)
	}
}

func TestDownsampleTrendsPreservesFullYearTotal(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	trends := make([]TrendPoint, 365)
	var expectedSum int64
	for i := 0; i < 365; i++ {
		cnt := int64(i + 1)
		trends[i] = TrendPoint{Day: start.AddDate(0, 0, i).Format("2006-01-02"), Count: cnt}
		expectedSum += cnt
	}
	buckets, label := downsampleTrends(trends, 90)
	if len(buckets) > 90 || label == "按日" {
		t.Fatalf("expected weekly/monthly downsampling <=90 buckets, got len=%d label=%s", len(buckets), label)
	}
	var gotSum int64
	for _, b := range buckets {
		gotSum += b.Count
	}
	if gotSum != expectedSum {
		t.Fatalf("downsampling lost counts: got=%d want=%d", gotSum, expectedSum)
	}
	monthly, mLabel := downsampleTrends(trends, 20)
	if len(monthly) != 12 || mLabel != "按月聚合" {
		t.Fatalf("expected 12 monthly buckets, got len=%d label=%s", len(monthly), mLabel)
	}
}

func newTestDomain(name, slug string) store.NetworkDomain {
	return store.NetworkDomain{
		Base:             store.NewBase(),
		Name:             name,
		Slug:             slug,
		Kind:             "vlan",
		CIDRs:            datatypes.JSON(`[]`),
		ProtectedAddrs:   datatypes.JSON(`[]`),
		KnownActiveAddrs: datatypes.JSON(`[]`),
		RelayMeta:        datatypes.JSON(`{}`),
		Revision:         1,
	}
}

func TestCollectDomainScopingDeltasAndCredentialCounts(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:"+uuid.NewString()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if sqlDB, err := db.DB(); err == nil {
		sqlDB.SetMaxOpenConns(1)
	}
	if err := db.AutoMigrate(
		&store.NetworkDomain{}, &store.NodeDomainBinding{}, &store.Node{}, &store.PotService{},
		&store.PotInstance{}, &store.Decoy{}, &store.CanaryBreadcrumb{}, &store.AttackEvent{},
		&store.Alert{}, &store.Incident{}, &store.IncidentAlert{}, &store.DetectionRule{},
		&store.AttackEpisode{}, &store.AttackerDossier{}, &store.DarkIPLease{}, &store.BGPPeer{},
		&store.ResponseLease{},
	); err != nil {
		t.Fatal(err)
	}
	domA := newTestDomain("生产域 A", "prod-a")
	domB := newTestDomain("隔离域 B", "iso-b")
	if err := db.Create(&domA).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&domB).Error; err != nil {
		t.Fatal(err)
	}
	nodeA := store.Node{Base: store.NewBase(), Name: "Node-A", Status: "online", IP: "10.0.1.1", PrimaryDomainID: domA.ID, PublicIPs: datatypes.JSON(`[]`), PrivateIPs: datatypes.JSON(`[]`)}
	nodeB := store.Node{Base: store.NewBase(), Name: "Node-B", Status: "online", IP: "10.0.2.1", PrimaryDomainID: domB.ID, PublicIPs: datatypes.JSON(`[]`), PrivateIPs: datatypes.JSON(`[]`)}
	_ = db.Create(&nodeA).Error
	_ = db.Create(&nodeB).Error
	_ = db.Create(&store.PotInstance{Base: store.NewBase(), NodeID: nodeA.ID, ServiceCode: "ssh", Name: "ssh-a", Port: 22, DesiredStatus: "running", ActualStatus: "running", Config: datatypes.JSON(`{}`)}).Error
	_ = db.Create(&store.PotInstance{Base: store.NewBase(), NodeID: nodeB.ID, ServiceCode: "http", Name: "http-b", Port: 80, DesiredStatus: "running", ActualStatus: "running", Config: datatypes.JSON(`{}`)}).Error
	_ = db.Create(&store.Decoy{Base: store.NewBase(), NodeID: nodeA.ID, Name: "d-a", Type: "file", Config: datatypes.JSON(`{}`)}).Error
	_ = db.Create(&store.Decoy{Base: store.NewBase(), NodeID: nodeB.ID, Name: "d-b", Type: "file", Config: datatypes.JSON(`{}`)}).Error

	// 2026-12-26 16:30 UTC == 2026-12-27 00:30 CST (+08:00)
	now := time.Date(2026, 12, 26, 16, 30, 0, 0, time.UTC)
	prevTs := now.AddDate(0, 0, -1)
	_ = db.Create(&store.AttackEvent{EventID: uuid.NewString(), NodeID: nodeA.ID, Service: "ssh", EventType: "ssh.credential", Timestamp: now, SrcIP: "203.0.113.10", Payload: datatypes.JSON(`{"username":"admin","password":"secretA"}`), Tags: datatypes.JSON(`["credential"]`)}).Error
	_ = db.Create(&store.AttackEvent{EventID: uuid.NewString(), NodeID: nodeA.ID, Service: "ssh", EventType: "ssh.login", Timestamp: prevTs, SrcIP: "203.0.113.10", Payload: datatypes.JSON(`{}`), Tags: datatypes.JSON(`[]`)}).Error
	_ = db.Create(&store.AttackEvent{EventID: uuid.NewString(), NodeID: nodeB.ID, Service: "http", EventType: "web.credential", Timestamp: now, SrcIP: "198.51.100.20", Payload: datatypes.JSON(`{"username":"root","password":"secretB"}`), Tags: datatypes.JSON(`["credential"]`)}).Error

	alA := store.Alert{Base: store.Base{ID: uuid.NewString(), CreatedAt: now}, Title: "A", Level: "high", Status: "new", NodeID: nodeA.ID, Fingerprint: uuid.NewString()}
	alB := store.Alert{Base: store.Base{ID: uuid.NewString(), CreatedAt: now}, Title: "B", Level: "critical", Status: "new", NodeID: nodeB.ID, Fingerprint: uuid.NewString()}
	_ = db.Create(&alA).Error
	_ = db.Create(&alB).Error

	incA := store.Incident{Base: store.NewBase(), AnchorID: alA.ID, SourceIP: "203.0.113.10", Service: "ssh", AlertCount: 1, EventCount: 1, FirstAt: now, LastAt: now, CreatedBy: "u1"}
	incB := store.Incident{Base: store.NewBase(), AnchorID: alB.ID, SourceIP: "198.51.100.20", Service: "http", AlertCount: 1, EventCount: 1, FirstAt: now, LastAt: now, CreatedBy: "u1"}
	_ = db.Create(&incA).Error
	_ = db.Create(&incB).Error
	_ = db.Create(&store.IncidentAlert{AlertID: alA.ID, IncidentID: incA.ID}).Error
	_ = db.Create(&store.IncidentAlert{AlertID: alB.ID, IncidentID: incB.ID}).Error

	dosA := store.AttackerDossier{Base: store.NewBase(), Status: "confirmed", MaxStage: "recon", MaxRiskScore: 80, ActorClass: "human", EpisodeCount: 1, TotalEvents: 1, ObservedIPs: datatypes.JSON(`["203.0.113.10"]`), FirstSeenAt: now, LastSeenAt: now}
	dosB := store.AttackerDossier{Base: store.NewBase(), Status: "confirmed", MaxStage: "recon", MaxRiskScore: 90, ActorClass: "human", EpisodeCount: 1, TotalEvents: 1, ObservedIPs: datatypes.JSON(`["198.51.100.20"]`), FirstSeenAt: now, LastSeenAt: now}
	_ = db.Create(&dosA).Error
	_ = db.Create(&dosB).Error
	_ = db.Create(&store.AttackEpisode{Base: store.NewBase(), NetworkDomainID: domA.ID, DossierID: dosA.ID, SourceIP: "203.0.113.10", Stage: "recon", Status: "active", RiskScore: 80, ActorClass: "human", RawEventCount: 1, FirstSeenAt: now, LastSeenAt: now, MITRETechniques: datatypes.JSON(`["T1110"]`)}).Error
	_ = db.Create(&store.AttackEpisode{Base: store.NewBase(), NetworkDomainID: domB.ID, DossierID: dosB.ID, SourceIP: "198.51.100.20", Stage: "recon", Status: "active", RiskScore: 90, ActorClass: "human", RawEventCount: 1, FirstSeenAt: now, LastSeenAt: now, MITRETechniques: datatypes.JSON(`["T1021"]`)}).Error

	_ = db.Create(&store.DarkIPLease{Base: store.NewBase(), DomainID: domA.ID, DarkIP: "10.0.1.99", TargetNodeID: nodeA.ID, NextHopIP: "10.0.1.1", Mode: "arp", Status: "active"}).Error
	_ = db.Create(&store.DarkIPLease{Base: store.NewBase(), DomainID: domB.ID, DarkIP: "10.0.2.99", TargetNodeID: nodeB.ID, NextHopIP: "10.0.2.1", Mode: "arp", Status: "active"}).Error

	period, err := ResolvePeriod(PeriodDaily, "", "", DefaultTimezone, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Collect(context.Background(), db, nil, CollectOptions{Period: period, NetworkDomainID: "missing-domain", Now: now}); !errors.Is(err, ErrNetworkDomainNotFound) {
		t.Fatalf("expected ErrNetworkDomainNotFound, got %v", err)
	}

	got, err := Collect(context.Background(), db, nil, CollectOptions{Period: period, NetworkDomainID: domA.ID, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	if got.NetworkDomainName != "生产域 A" || got.KPIs.TotalNodes != 1 || got.KPIs.TotalPots != 1 || got.KPIs.DecoyCount != 1 || got.KPIs.DarkIPActiveLeases != 1 {
		t.Fatalf("cross-domain leak in posture KPIs: %+v", got.KPIs)
	}
	if got.KPIs.TotalEvents != 1 || got.KPIs.TotalAlerts != 1 || got.KPIs.IncidentCount != 1 || got.KPIs.EpisodeCount != 1 || got.KPIs.DossierCount != 1 || got.KPIs.CredentialCount != 1 {
		t.Fatalf("cross-domain leak in event/alert/episode/dossier KPIs: %+v", got.KPIs)
	}
	if len(got.EventTrends) != 1 || got.EventTrends[0].Day != "2026-12-27" {
		t.Fatalf("expected SQL DATE grouping in Asia/Shanghai -> 2026-12-27, got %+v", got.EventTrends)
	}
	if got.Deltas == nil || got.Deltas.TotalEvents.Previous != 1 || got.Deltas.TotalEvents.Delta != 0 || got.PostureSnapshotAt == nil {
		t.Fatalf("expected valid previous-period deltas and posture timestamp, got deltas=%+v posture=%v", got.Deltas, got.PostureSnapshotAt)
	}
}

func TestCollectAndHydrateLargeCredentialSetWithoutTruncation(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:"+uuid.NewString()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if sqlDB, err := db.DB(); err == nil {
		sqlDB.SetMaxOpenConns(1)
	}
	if err := db.AutoMigrate(&store.AttackEvent{}, &store.PotService{}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	// Insert 120 valid credentials older rows carrying "common-pw" (110x) vs newest 10 rows "recent-pw" (10x).
	// Plus 550 invalid/placeholder rows newer than everything to break the old Limit(500) pre-filter bug!
	for i := 0; i < 550; i++ {
		_ = db.Create(&store.AttackEvent{
			EventID: uuid.NewString(), NodeID: "n1", Service: "ssh", EventType: "ssh.credential",
			Timestamp: now.Add(-time.Duration(i) * time.Millisecond), SrcIP: "not-an-ip",
			Payload: datatypes.JSON(`{"username":"bad"}`), Tags: datatypes.JSON(`["credential"]`),
		}).Error
	}
	for i := 0; i < 120; i++ {
		pw := "common-pw"
		if i < 10 {
			pw = "recent-pw"
		}
		payload, _ := json.Marshal(map[string]string{"username": fmt.Sprintf("user-%d", i%3), "password": pw})
		_ = db.Create(&store.AttackEvent{
			EventID: uuid.NewString(), NodeID: "n1", Service: "ssh", EventType: "ssh.credential",
			Timestamp: now.Add(-time.Duration(1000+i) * time.Millisecond), SrcIP: "203.0.113.5",
			Payload: datatypes.JSON(payload), Tags: datatypes.JSON(`["credential"]`),
		}).Error
	}
	period, _ := ResolvePeriod(PeriodDaily, "", "", DefaultTimezone, now)
	data, err := Collect(context.Background(), db, nil, CollectOptions{Period: period, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	if data.KPIs.CredentialCount != 120 {
		t.Fatalf("expected all 120 valid creds counted beyond 550 invalid rows, got %d", data.KPIs.CredentialCount)
	}
	if !data.PartialData || len(data.Credentials) != 100 {
		t.Fatalf("expected PartialData=true and 100 displayed rows, got partial=%v len=%d", data.PartialData, len(data.Credentials))
	}
	if len(data.TopPasswords) == 0 || data.TopPasswords[0].Count != 110 {
		t.Fatalf("expected TopPasswords[0].Count == 110 (not truncated), got %+v", data.TopPasswords)
	}

	// Verify HydrateSensitiveCredentials preserves true 110x "common-pw" count even though Credentials only has 100 rows.
	hydrated, err := HydrateSensitiveCredentials(context.Background(), db, nil, data)
	if err != nil {
		t.Fatal(err)
	}
	if len(hydrated.TopPasswords) == 0 || hydrated.TopPasswords[0].Label != "common-pw" || hydrated.TopPasswords[0].Count != 110 {
		t.Fatalf("HydrateSensitiveCredentials falsely truncated TopPasswords: %+v", hydrated.TopPasswords)
	}
}

type mockScopedAnalytics struct {
	unscopedCalled bool
	domainSeen     string
	events         []analytics.Event
}

func (m *mockScopedAnalytics) Dashboard(context.Context, time.Time, time.Time) (analytics.DashboardStats, error) {
	m.unscopedCalled = true
	return analytics.DashboardStats{Events: uint64(len(m.events))}, nil
}
func (m *mockScopedAnalytics) Trends(context.Context, time.Time, time.Time) ([]analytics.DayCount, error) {
	m.unscopedCalled = true
	return []analytics.DayCount{{Day: "2026-12-27", Count: uint64(len(m.events))}}, nil
}
func (m *mockScopedAnalytics) TopAttackers(context.Context, time.Time, time.Time, string) ([]analytics.AttackerCount, error) {
	m.unscopedCalled = true
	return nil, errors.New("window too large")
}
func (m *mockScopedAnalytics) ListCredentials(context.Context, analytics.CredentialFilter) (analytics.CredentialPage, error) {
	m.unscopedCalled = true
	return analytics.CredentialPage{}, nil
}
func (m *mockScopedAnalytics) Get(context.Context, string) (analytics.Event, error) {
	return analytics.Event{}, errors.New("not found")
}
func (m *mockScopedAnalytics) List(_ context.Context, filter analytics.EventFilter) (analytics.EventPage, error) {
	m.domainSeen = filter.NetworkDomainID
	out := []analytics.Event{}
	for _, ev := range m.events {
		if filter.NetworkDomainID != "" && !strings.Contains(string(ev.Tags), `"domain:`+filter.NetworkDomainID+`"`) {
			continue
		}
		if filter.EventClass == "credential" && !strings.HasSuffix(ev.EventType, ".credential") {
			continue
		}
		out = append(out, ev)
	}
	if filter.Limit > 0 && len(out) > filter.Limit {
		out = out[:filter.Limit]
	}
	total := uint64(0)
	for _, ev := range m.events {
		if filter.NetworkDomainID != "" && !strings.Contains(string(ev.Tags), `"domain:`+filter.NetworkDomainID+`"`) {
			continue
		}
		if filter.EventClass == "credential" && !strings.HasSuffix(ev.EventType, ".credential") {
			continue
		}
		total++
	}
	return analytics.EventPage{Items: out, Total: total, TotalKnown: true}, nil
}

func TestCollectClickHouseServiceDistributionAndDomainIsolation(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:"+uuid.NewString()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&store.NetworkDomain{}, &store.Node{}, &store.PotService{}); err != nil {
		t.Fatal(err)
	}
	dom := newTestDomain("DMZ", "dmz")
	if err := db.Create(&dom).Error; err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	stub := &mockScopedAnalytics{
		events: []analytics.Event{
			{EventID: "e1", NodeID: "n1", Service: "ssh", EventType: "ssh.credential", EventTime: now, SourceIP: "203.0.113.1", Tags: json.RawMessage(`["domain:` + dom.ID + `"]`), Payload: json.RawMessage(`{"username":"root","password":"pw"}`)},
			{EventID: "e2", NodeID: "n2", Service: "http", EventType: "web.request", EventTime: now, SourceIP: "203.0.113.2", Tags: json.RawMessage(`["domain:other-domain"]`)},
		},
	}
	period, _ := ResolvePeriod(PeriodDaily, "", "", DefaultTimezone, now)

	// Global call populates ServiceDistribution.
	global, err := Collect(context.Background(), db, stub, CollectOptions{Period: period, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	if len(global.ServiceDistribution) != 2 {
		t.Fatalf("expected ServiceDistribution populated in ClickHouse branch, got %+v", global.ServiceDistribution)
	}

	// Domain-scoped call MUST NOT invoke unscoped Dashboard/Trends/TopAttackers/ListCredentials.
	stub.unscopedCalled = false
	scoped, err := Collect(context.Background(), db, stub, CollectOptions{Period: period, NetworkDomainID: dom.ID, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	if stub.unscopedCalled {
		t.Fatal("domain-scoped ClickHouse collect must not call unscoped analytics methods")
	}
	if scoped.KPIs.TotalEvents != 1 || scoped.KPIs.CredentialCount != 1 || len(scoped.ServiceDistribution) != 1 || scoped.ServiceDistribution[0].Label != "ssh" {
		t.Fatalf("unexpected domain-scoped ClickHouse report: %+v %+v", scoped.KPIs, scoped.ServiceDistribution)
	}
}

func TestRenderAllFormatsParityAndYearlyTrends(t *testing.T) {
	now := time.Now().UTC()
	period, _ := ResolvePeriod(PeriodYearly, "", "", DefaultTimezone, now)
	prev := PreviousPeriod(period)
	postureAt := now
	pct := 25.0
	trends := make([]TrendPoint, 200)
	for i := 0; i < 200; i++ {
		trends[i] = TrendPoint{Day: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).AddDate(0, 0, i).Format("2006-01-02"), Count: 2}
	}
	data := ReportData{
		Title: "年度综合验证报告", Period: period, PreviousPeriod: &prev, PostureSnapshotAt: &postureAt,
		Deltas:              &PeriodDeltas{Label: "较上年（年同比）", TotalEvents: KPIDelta{Current: 400, Previous: 320, Delta: 80, Pct: &pct}},
		Branding:            Branding{SystemName: "Acme Guard", SystemVersion: "1.1.0", Copyright: "© Acme Guard", AccentColor: "#0f766e"},
		GeneratedAt:         now, PartialData: true, DataWarnings: []string{"分析库不可用，事件指标受限"},
		KPIs:                ReportKPIs{TotalEvents: 400, TotalAlerts: 5, CanaryCount: 1, CanaryHits: 9, CanaryPeriodTriggered: 1, OnlineNodes: 1, TotalNodes: 1},
		EventTrends:         trends,
		AlertSeverity:       []LabelCount{{Label: "high", Count: 5}},
		AlertStatus:         []LabelCount{{Label: "new", Count: 3}, {Label: "acked", Count: 2}},
		EpisodeStages:       []LabelCount{{Label: "recon", Count: 2}},
		ServiceDistribution: []LabelCount{{Label: "SSH 服务", Count: 250}},
		TopDossiers:         []DossierRow{{ID: "dos-abc", Status: "confirmed", MaxStage: "recon", MaxRiskScore: 80, ActorClass: "human", EpisodeCount: 2, TotalEvents: 40, ObservedIPs: []string{"203.0.113.1"}}},
		TopUsernames:        []LabelCount{{Label: "admin", Count: 12}},
		TopPasswords:        []LabelCount{{Label: MaskedValue, Count: 8}},
		CanarySummary:       []CanaryRow{{Name: "财务诱饵", TokenKind: "mysql_cred", SourceNodeName: "Node-1", TargetService: "mysql", Status: "triggered", HitCount: 9, LastAttackerIP: "203.0.113.1"}},
		NodeHealth:          []NodeRow{{Name: "Node-1", Group: "核心", Status: "online", IP: "10.0.0.1", Version: "1.1.0", RunningPots: 2, TotalPots: 2}},
		Recommendations:     []string{"请检查分析库连接。"},
	}

	htmlBytes, err := RenderHTML(data)
	if err != nil {
		t.Fatal(err)
	}
	htmlStr := string(htmlBytes)
	for _, want := range []string{"部分数据提示", "#0f766e", "按周聚合", "dos-abc", "admin", "SSH 服务", "已确认", "财务诱饵", "Node-1", "较上年"} {
		if !strings.Contains(htmlStr, want) {
			t.Fatalf("HTML missing parity element %q", want)
		}
	}

	pdfBytes, err := RenderPDF(data)
	if err != nil || !bytes.HasPrefix(pdfBytes, []byte("%PDF-1.4")) {
		t.Fatalf("RenderPDF failed: %v", err)
	}
	if !bytes.Contains(pdfBytes, []byte("/Producer <FEFF")) || !bytes.Contains(pdfBytes, []byte("/Creator <FEFF")) {
		t.Fatal("PDF missing branded UTF-16BE /Producer or /Creator")
	}

	docxBytes, err := RenderDOCX(data)
	if err != nil {
		t.Fatal(err)
	}
	dzr, err := zip.NewReader(bytes.NewReader(docxBytes), int64(len(docxBytes)))
	if err != nil {
		t.Fatal(err)
	}
	var docXML, fontXML string
	for _, f := range dzr.File {
		rc, _ := f.Open()
		raw, _ := io.ReadAll(rc)
		_ = rc.Close()
		if f.Name == "word/document.xml" {
			docXML = string(raw)
		}
		if f.Name == "word/fontTable.xml" {
			fontXML = string(raw)
		}
	}
	if !strings.Contains(fontXML, "Noto Sans CJK SC") || !strings.Contains(docXML, "dos-abc") || !strings.Contains(docXML, "SSH 服务") {
		t.Fatal("DOCX missing CJK fontTable or parity sections")
	}

	xlsxBytes, err := RenderXLSX(data)
	if err != nil {
		t.Fatal(err)
	}
	xzr, err := zip.NewReader(bytes.NewReader(xlsxBytes), int64(len(xlsxBytes)))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range xzr.File {
		if strings.HasSuffix(f.Name, ".xml") {
			rc, _ := f.Open()
			raw, _ := io.ReadAll(rc)
			_ = rc.Close()
			dec := xml.NewDecoder(bytes.NewReader(raw))
			for {
				if _, decErr := dec.Token(); errors.Is(decErr, io.EOF) {
					break
				} else if decErr != nil {
					t.Fatalf("invalid XML in %s: %v", f.Name, decErr)
				}
			}
		}
	}
	if len(xzr.File) < 15 {
		t.Fatalf("expected 10 XLSX sheets + 5 metadata entries, got %d", len(xzr.File))
	}

	if exec.Command("python3", "-c", "import pypdf").Run() == nil {
		tmpDir := t.TempDir()
		pdfPath := filepath.Join(tmpDir, "sample.pdf")
		if err := os.WriteFile(pdfPath, pdfBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command("python3", "-c", `
import sys
from pypdf import PdfReader
r = PdfReader(sys.argv[1])
txt = "\n".join((p.extract_text() or "") for p in r.pages)
assert "dos-abc" in txt and "SSH 服务" in txt and "按周聚合" in txt and "admin" in txt, repr(txt[:500])
`, pdfPath).CombinedOutput()
		if err != nil {
			t.Fatalf("pypdf parity check failed: %v (%s)", err, string(out))
		}
	}
}
