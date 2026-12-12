package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/datatypes"
	"gorm.io/gorm"
)

const followupInterval = 5 * time.Minute
const followupHistoryLimit = 5

func followupTopics(includeInteraction bool) []string {
	topics := []string{"alerts", "coverage", "delivery"}
	if includeInteraction {
		topics = append(topics, "interaction")
	}
	return topics
}

// Filter before pagination and scheduling. A newer server can leave topics
// this version cannot display or sample. MySQL comparisons must be exact.
func supportedFollowups(db *gorm.DB, includeInteraction bool) *gorm.DB {
	column := "topic"
	if db.Dialector.Name() == "mysql" {
		column = "CAST(topic AS BINARY)"
	}
	return db.Where(column+" IN ?", followupTopics(includeInteraction))
}

func (p *piBriefings) followupRoutes(staff *gin.RouterGroup) {
	group := staff.Group("/followups", limitRequestBody(1024))
	group.GET("", p.api.listFollowups)
	group.POST("", p.startFollowup)
	group.POST("/:id/check", p.api.updateFollowup(false))
	group.POST("/:id/finish", p.api.updateFollowup(true))
}

// Changes in the monitored population must not be mistaken for recovery.
// The digest stays local and contains no names, addresses or telemetry.
func (s operationsSnapshot) scopeHash() string {
	ids := make([]string, 0, len(s.nodes))
	for _, n := range s.nodes {
		ids = append(ids, n.ID)
	}
	return scopeDigest(ids)
}

func scopeDigest(ids []string) string {
	sort.Strings(ids)
	d := sha256.Sum256([]byte(strings.Join(ids, "\x00")))
	return hex.EncodeToString(d[:])
}

type followupMetrics []piMetric

// JSON null decoded directly into an integer would look like a measured zero.
// Keep an incomplete sample unavailable instead of reporting an improvement.
func (m *followupMetrics) UnmarshalJSON(data []byte) error {
	var values []struct {
		Label, Focus string
		Value        *int64
	}
	*m = followupMetrics{}
	if json.Unmarshal(data, &values) != nil {
		return nil
	}
	for _, v := range values {
		if strings.TrimSpace(v.Label) == "" || v.Value == nil || *v.Value < 0 {
			*m = followupMetrics{}
			return nil
		}
		*m = append(*m, piMetric{Label: v.Label, Focus: v.Focus, Value: *v.Value})
	}
	return nil
}

type followupCheck struct {
	At     time.Time       `json:"at"`
	Via    string          `json:"via"`
	Change string          `json:"change"`
	Values followupMetrics `json:"values"`
}

// Optional JSON fields keep old rows readable. Source belongs to the frozen
// baseline, history and outcome to the most recent sample. No free text.
type followupSample struct {
	Source  string          `json:"source,omitempty"`
	History []followupCheck `json:"history,omitempty"`
	Outcome string          `json:"outcome,omitempty"`
	At      time.Time       `json:"at"`
	Scope   string          `json:"scope,omitempty"`
	Partial bool            `json:"partial,omitempty"`
	Values  followupMetrics `json:"values"`
}

// Trends use adverse counts only. The IP denominator and its confirmed
// subset are displayed alongside the gap, without storing inventory rows.
func takeSample(t operationsTotals, topic, scope string, at time.Time) followupSample {
	s := followupSample{At: at, Scope: scope, Partial: t.Nodes == 0}
	switch topic {
	case "interaction":
		return t.interactions.sample(at)
	case "alerts":
		s.Scope, s.Partial = "", false
		s.Values = t.metrics("alerts")
	case "coverage":
		s.Values = []piMetric{
			{Label: "待核实节点", Value: int64(t.Coverage.Unverified)},
			{Label: "无运行目标", Value: int64(t.Coverage.NoTarget)},
			{Label: "未就绪蜜饵", Value: int64(t.Coverage.PendingDecoys)},
		}
		if a := t.addresses; a != nil {
			s.Scope += "/" + a.scope
			s.Partial = s.Partial || a.count == 0
			s.Values = append(s.Values, a.metrics()...)
		}
	case "delivery":
		s.Partial = s.Partial || t.Delivery.Unknown > 0
		s.Values = []piMetric{
			{Label: "缺少观测节点", Value: int64(t.Delivery.Unknown)},
			{Label: "需关注节点", Value: int64(t.Delivery.Attention)},
			{Label: "排队事件", Value: t.Delivery.Queued},
		}
	}
	return s
}

func (s followupSample) changeFrom(before followupSample) string {
	if len(before.Values) == 0 || len(s.Values) == 0 {
		return "unknown"
	}
	if before.Scope != s.Scope {
		return "scope_changed"
	}
	if before.Partial || s.Partial || len(s.Values) != len(before.Values) {
		return "unknown"
	}
	var more, fewer bool
	for i, v := range s.Values {
		if v.Label != before.Values[i].Label {
			return "unknown"
		}
		if v.Label == confirmedIPLabel || v.Focus == "activity" {
			continue // only adverse counters affect the trend
		}
		more = more || v.Value > before.Values[i].Value
		fewer = fewer || v.Value < before.Values[i].Value
	}
	switch {
	case more && fewer:
		return "mixed"
	case more:
		return "increased"
	case fewer:
		return "decreased"
	default:
		return "stable"
	}
}

func (s followupSample) encode() datatypes.JSON {
	// Only server time and fixed text/integer counters are serialized.
	raw, _ := json.Marshal(s)
	return raw
}

func followupView(row store.OperationFollowup) (gin.H, error) {
	before, now := followupSample{Values: followupMetrics{}}, followupSample{Values: followupMetrics{}}
	if err := json.Unmarshal(row.Baseline, &before); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(row.CurrentSample, &now); err != nil {
		return nil, err
	}
	// Old schedulers could write null metrics for an unrecognized topic.
	// Keep those gaps distinct from a measured zero, including in history.
	for i := range now.History {
		check := &now.History[i]
		if len(check.Values) == 0 {
			check.Values, check.Change = followupMetrics{}, "unknown"
		} else if len(before.Values) == 0 {
			check.Change = "unknown"
		}
	}
	change := now.changeFrom(before)
	if row.Checks == 0 {
		change = "pending"
	}
	if before.Source == "" {
		before.Source = "manual"
		if row.RunID != nil {
			before.Source = "model" // Prior versions only stored Pi runs.
		}
	}
	return gin.H{"id": row.ID, "topic": row.Topic, "from_pi": before.Source == "model", "change": change, "checks": row.Checks,
		"source": before.Source, "history": now.History, "outcome": now.Outcome,
		"started_at": before.At, "checked_at": now.At, "next_check_at": row.NextCheckAt, "finished_at": row.FinishedAt,
		"baseline": before.Values, "current": now.Values}, nil
}

func followupError(c *gin.Context) {
	fail(c, http.StatusServiceUnavailable, "FOLLOWUP_UNAVAILABLE", "跟进数据暂不可用，请稍后重试")
}

func (a *API) listFollowups(c *gin.Context) {
	var rows []store.OperationFollowup
	// Earlier consoles index a fixed map of three topics without a fallback.
	include := slices.Equal(c.QueryArray("include_interaction"), []string{"1"})
	db := supportedFollowups(a.db.WithContext(c.Request.Context()), include)
	if err := db.Where("owner_id = ?", currentUser(c).ID).
		Order("active DESC, updated_at DESC, id DESC").Limit(20).Find(&rows).Error; err != nil {
		followupError(c)
		return
	}
	items := make([]gin.H, 0, len(rows))
	for _, r := range rows {
		v, err := followupView(r)
		if err != nil {
			followupError(c)
			return
		}
		items = append(items, v)
	}
	c.Header("Cache-Control", "private, no-store")
	ok(c, gin.H{"items": items, "server_time": time.Now().UTC()})
}

func (run *piRun) canFollow(topic string) bool {
	// A completed report may offer a neutral inventory check. Unconsumed
	// model plans have no report and cannot issue a follow-up.
	if run.proposed == nil {
		return false
	}
	if topic == "interaction" {
		return run.totals.interactions.enabled()
	}
	return run.proposed[topic] || topic == "coverage" && run.totals.addresses != nil && run.totals.addresses.count == 0
}

func (p *piBriefings) startFollowup(c *gin.Context) {
	var req struct {
		Topic string `json:"topic"`
		RunID string `json:"run_id"`
	}
	// Interaction review requires a completed coverage report. It is never
	// a model-selectable topic or a user-supplied baseline.
	if !strictPiJSON(c.Request.Body, &req) || !slices.Contains(followupTopics(req.RunID != ""), req.Topic) {
		fail(c, 400, "INVALID_FOLLOWUP", "请选择要跟进的主题")
		return
	}
	user := currentUser(c)
	var sample followupSample
	if req.RunID != "" {
		p.mu.Lock()
		run := p.runs[req.RunID]
		p.mu.Unlock()
		if run == nil || run.owner != user || !run.canFollow(req.Topic) || !p.current(run) {
			expiredPiRun(c)
			return
		}
		sample = takeSample(run.totals, req.Topic, run.scope, run.observed)
		sample.Source = "snapshot"
		if run.model.Enabled {
			sample.Source = "model"
		}
	} else {
		snap, err := p.api.briefingSnapshot(c.Request.Context(), req.Topic == "coverage")
		if err != nil {
			followupError(c)
			return
		}
		sample = takeSample(snap.operationsTotals, req.Topic, snap.scopeHash(), snap.ObservedAt)
		sample.Source = "manual"
	}
	now := time.Now().UTC()
	next, active := now.Add(followupInterval), true
	data := sample.encode()
	row := store.OperationFollowup{Base: store.NewBase(), OwnerID: user.ID, Topic: req.Topic,
		Baseline: data, CurrentSample: data, Active: &active, NextCheckAt: &next}
	if req.RunID != "" {
		row.RunID = &req.RunID
	}
	db := p.api.db.WithContext(c.Request.Context())
	if err := db.Create(&row).Error; err != nil {
		var count int64
		if db.Model(&store.OperationFollowup{}).Where("owner_id = ? AND topic = ? AND active = ?", user.ID, req.Topic, true).Count(&count).Error == nil && count != 0 {
			fail(c, 409, "FOLLOWUP_EXISTS", "该主题已在跟进中")
			return
		}
		if row.RunID != nil && db.Model(&store.OperationFollowup{}).Where("run_id = ? AND topic = ?", req.RunID, req.Topic).Count(&count).Error == nil && count != 0 {
			expiredPiRun(c)
			return
		}
		followupError(c)
		return
	}
	setAuditChange(c, "operations_followup", row.ID, nil, gin.H{"topic": row.Topic, "run_id": row.RunID, "source": sample.Source})
	view, _ := followupView(row)
	created(c, view)
}

func (a *API) updateFollowup(finish bool) gin.HandlerFunc {
	return func(c *gin.Context) {
		ctx := c.Request.Context()
		var row store.OperationFollowup
		err := supportedFollowups(a.db.WithContext(ctx), true).
			First(&row, "id = ? AND owner_id = ? AND active = ?", c.Param("id"), currentUser(c).ID, true).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			fail(c, 404, "FOLLOWUP_NOT_FOUND", "跟进不存在或已结束")
			return
		}
		if err != nil {
			followupError(c)
			return
		}
		var sample followupSample
		if finish {
			if err := json.Unmarshal(row.CurrentSample, &sample); err != nil {
				followupError(c)
				return
			}
			// Empty requests from older clients only stop polling. A named
			// outcome must reference the review the operator actually saw.
			sample.Outcome = "stopped"
			if c.Request.ContentLength != 0 {
				var req struct {
					Checks  *int   `json:"checks"`
					Outcome string `json:"outcome"`
				}
				if !strictPiJSON(c.Request.Body, &req) || req.Checks == nil ||
					(req.Outcome != "verified" && req.Outcome != "handed_off" && req.Outcome != "stopped") {
					fail(c, 400, "INVALID_OUTCOME", "请选择结束结论")
					return
				}
				if *req.Checks != row.Checks {
					fail(c, 409, "FOLLOWUP_CHANGED", "复核结果已更新，请查看后重试")
					return
				}
				if req.Outcome == "verified" {
					var baseline followupSample
					if row.Checks == 0 || len(sample.Values) == 0 || json.Unmarshal(row.Baseline, &baseline) != nil || len(baseline.Values) == 0 {
						fail(c, 400, "FOLLOWUP_UNCHECKED", "缺少基线或复核指标，无法标记为已核实")
						return
					}
				}
				sample.Outcome = req.Outcome
			}
		} else {
			snap, err := a.readSnapshot(ctx, row.Topic == "coverage", row.Topic == "interaction")
			if err != nil {
				followupError(c)
				return
			}
			sample = takeSample(snap.operationsTotals, row.Topic, snap.scopeHash(), snap.ObservedAt)
		}
		updated, err := a.recordFollowup(ctx, row, sample, "manual")
		if err != nil {
			followupError(c)
			return
		}
		if !updated {
			fail(c, 409, "FOLLOWUP_CHANGED", "跟进已更新，请刷新后重试")
			return
		}
		setAuditChange(c, "operations_followup", row.ID, nil, gin.H{"topic": row.Topic, "finished": finish, "outcome": sample.Outcome, "sample_at": sample.At})
		ok(c, gin.H{"id": row.ID, "outcome": sample.Outcome})
	}
}

// The prior check count fences a late background sample against a newer
// manual review. A closed record can never be revived by an in-flight read.
func (a *API) recordFollowup(ctx context.Context, row store.OperationFollowup, sample followupSample, via string) (bool, error) {
	if !slices.Contains(followupTopics(true), row.Topic) || sample.Outcome == "" && len(sample.Values) == 0 {
		return false, nil
	}
	changes := map[string]any{"active": nil, "next_check_at": nil, "finished_at": time.Now().UTC()}
	if sample.Outcome == "" {
		var baseline, previous followupSample
		if err := json.Unmarshal(row.Baseline, &baseline); err != nil {
			return false, err
		}
		if err := json.Unmarshal(row.CurrentSample, &previous); err != nil {
			return false, err
		}
		history := append(previous.History, followupCheck{At: sample.At, Via: via, Change: sample.changeFrom(baseline), Values: sample.Values})
		sample.History = history[max(0, len(history)-followupHistoryLimit):]
		changes = map[string]any{"checks": row.Checks + 1, "next_check_at": sample.At.Add(followupInterval)}
	}
	changes["current_sample"] = sample.encode()
	tx := a.db.WithContext(ctx).Model(&store.OperationFollowup{}).
		Where("id = ? AND active = ? AND checks = ?", row.ID, true, row.Checks).Updates(changes)
	return tx.RowsAffected == 1, tx.Error
}

func (a *API) monitorFollowups(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			window, cancel := context.WithTimeout(ctx, 30*time.Second)
			err := a.checkDueFollowups(window, time.Now().UTC())
			cancel()
			if err != nil && ctx.Err() == nil {
				log.Printf("scheduled follow-up check unavailable")
			}
		}
	}
}

func (a *API) checkDueFollowups(ctx context.Context, now time.Time) error {
	var rows []store.OperationFollowup
	db := a.db.WithContext(ctx)
	owners := db.Model(&store.User{}).Select("id").Where("enabled = ? AND role IN ?", true, []string{"operator", "admin"})
	if err := supportedFollowups(db, true).Where("active = ? AND next_check_at <= ? AND owner_id IN (?)", true, now, owners).
		Order("next_check_at, id").Limit(250).Find(&rows).Error; err != nil || len(rows) == 0 {
		return err
	}
	coverage := slices.ContainsFunc(rows, func(row store.OperationFollowup) bool { return row.Topic == "coverage" })
	interaction := slices.ContainsFunc(rows, func(row store.OperationFollowup) bool { return row.Topic == "interaction" })
	snap, err := a.readSnapshot(ctx, coverage, interaction)
	if err != nil {
		return err
	}
	scope := snap.scopeHash()
	for _, row := range rows {
		sample := takeSample(snap.operationsTotals, row.Topic, scope, snap.ObservedAt)
		if _, err := a.recordFollowup(ctx, row, sample, "scheduled"); err != nil {
			return err
		}
	}
	return nil
}
