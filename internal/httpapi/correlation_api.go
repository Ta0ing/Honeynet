package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/analytics"
	"github.com/honeynet/honeynet/internal/config"
	"github.com/honeynet/honeynet/internal/correlation"
	"github.com/honeynet/honeynet/internal/detection"
	"github.com/honeynet/honeynet/internal/ingest"
	"github.com/honeynet/honeynet/internal/steering"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

func (a *API) ensureCorrelationEngine() *correlation.Engine {
	return a.ensureCorrelationEngineWithDB(a.db)
}

func (a *API) ensureCorrelationEngineWithDB(db *gorm.DB) *correlation.Engine {
	a.corrMu.Lock()
	if a.corrEngine != nil {
		eng := a.corrEngine
		a.corrMu.Unlock()
		return eng
	}
	a.corrMu.Unlock()

	if db == nil {
		db = a.db
	}
	maxEntries := correlation.DefaultMaxCacheEntries * max(1, ingest.DefaultShardCount())
	// Hydrate a local engine outside corrMu so corrMu remains a strict leaf lock
	// with zero DB I/O. Only publish it once hydration completes.
	hydrating := true
	// Single shared engine (serialized by corrMu) ensures cross-IP hard pivots
	// arriving on different ingest shards converge into one AttackerDossier.
	eng := correlation.NewEngine(correlation.Config{
		MaxCacheEntries: maxEntries,
		OnEvict: func(snap correlation.EpisodeSnapshot) {
			if hydrating || snap.State.Status != correlation.StatusActive {
				return
			}
			// Only invoked under a.corrMu via ProcessEvent / RestoreActiveIfAbsent.
			a.pendingEvicted = append(a.pendingEvicted, snap)
		},
	})
	a.hydrateCorrelationEngine(db, eng, maxEntries)
	hydrating = false

	a.corrMu.Lock()
	if a.corrEngine == nil {
		a.corrEngine = eng
	} else {
		eng = a.corrEngine
	}
	a.corrMu.Unlock()
	return eng
}

func (a *API) hydrateCorrelationEngine(db *gorm.DB, eng *correlation.Engine, maxEntries int) {
	if db == nil || eng == nil {
		return
	}
	if dbHasTable(db, &store.AttackerDossier{}) {
		var dossiers []store.AttackerDossier
		if err := db.Where("status <> ?", correlation.DossierArchived).
			Order("last_seen_at DESC").Limit(maxEntries).Find(&dossiers).Error; err == nil {
			for i := len(dossiers) - 1; i >= 0; i-- {
				ds := correlation.DossierStateFromStore(dossiers[i])
				ds.MITRETechniques = decodeStoredStringSlice(dossiers[i].MITRETechniques)
				ds.SequenceHits = decodeRawStringSlice(dossiers[i].SequenceHits)
				eng.RestoreDossier(ds)
			}
		}
	}
	if dbHasTable(db, &store.AttackEpisode{}) {
		var episodes []store.AttackEpisode
		if err := db.Where("active_slot IS NOT NULL").
			Order("last_seen_at DESC").Limit(maxEntries).Find(&episodes).Error; err == nil {
			for i := len(episodes) - 1; i >= 0; i-- {
				snap := correlation.EpisodeSnapshotFromStore(episodes[i])
				snap.State.SequenceHits = decodeRawStringSlice(episodes[i].SequenceHits)
				eng.RestoreEpisode(snap)
			}
		}
	}
}

func episodeModelFromState(state correlation.EpisodeState) store.AttackEpisode {
	ep := state.ToStoreModel()
	ep.SequenceHits = encodeRawStringSlice(state.SequenceHits)
	return ep
}

func dossierModelFromState(state correlation.DossierState) store.AttackerDossier {
	d := state.ToStoreModel()
	d.MITRETechniques = encodeStoredStringSlice(state.MITRETechniques)
	d.SequenceHits = encodeRawStringSlice(state.SequenceHits)
	return d
}

func (a *API) persistEvictedEpisode(db *gorm.DB, snap correlation.EpisodeSnapshot) {
	if db == nil {
		db = a.db
	}
	if db == nil || !dbHasTable(db, &store.AttackEpisode{}) {
		return
	}
	ep := episodeModelFromState(snap.State)
	_ = store.UpsertAttackEpisodeMonotonic(db, &ep)
}

func (a *API) drainPendingEvicted() []correlation.EpisodeSnapshot {
	a.corrMu.Lock()
	defer a.corrMu.Unlock()
	if len(a.pendingEvicted) == 0 {
		return nil
	}
	out := a.pendingEvicted
	a.pendingEvicted = nil
	return out
}

// buildCorrelationEvent adapts a stored AttackEvent into a correlation.Event.
func buildCorrelationEvent(ev store.AttackEvent, alertCount int) correlation.Event {
	var pm map[string]any
	if len(ev.Payload) > 0 {
		_ = json.Unmarshal(ev.Payload, &pm)
	}
	var tags []string
	if len(ev.Tags) > 0 {
		_ = json.Unmarshal(ev.Tags, &tags)
	}
	var detHits []detection.Hit
	var detMaps []map[string]any
	if len(ev.Detections) > 0 {
		if err := json.Unmarshal(ev.Detections, &detHits); err != nil {
			_ = json.Unmarshal(ev.Detections, &detMaps)
		}
	}
	if len(detHits) == 0 && len(detMaps) > 0 {
		for _, m := range detMaps {
			hit := detection.Hit{}
			hit.Severity, _ = m["severity"].(string)
			hit.Category, _ = m["category"].(string)
			if rawTechs, ok := m["mitre_techniques"].([]any); ok {
				for _, elem := range rawTechs {
					if s, ok := elem.(string); ok {
						hit.MITRETechniques = append(hit.MITRETechniques, s)
					}
				}
			}
			detHits = append(detHits, hit)
		}
	}
	protoEv := protocol.Event{
		EventID:    ev.EventID,
		PotID:      ev.PotID,
		DecoyID:    ev.DecoyID,
		Service:    ev.Service,
		EventType:  ev.EventType,
		TS:         ev.Timestamp.Unix(),
		Payload:    pm,
		Tags:       tags,
		Detections: detHits,
	}
	protoEv.Src.IP = ev.SrcIP
	protoEv.Src.Port = ev.SrcPort
	protoEv.Dst.IP = ev.DstIP
	protoEv.Dst.Port = ev.DstPort
	prov := protocol.ReadProvenance(pm, tags)
	ce := correlation.EventFromProtocol(store.EffectiveDomainID(prov.DomainID), ev.NodeID, protoEv)
	if ce.ASN == "" {
		ce.ASN = ev.ASN
	}
	if ce.PayloadHash == "" && strings.TrimSpace(ev.RawPacket) != "" {
		ce.PayloadHash = detection.ComputeStructuralPayloadHash(ev.RawPacket)
	}
	if alertCount > 0 {
		ce.AlertCount = alertCount
	} else if len(detHits) > 0 {
		ce.AlertCount = len(detHits)
	}
	return ce
}

func (a *API) persistCorrelationResult(tx *gorm.DB, res correlation.ProcessResult) error {
	if tx == nil {
		return nil
	}
	evicted := a.drainPendingEvicted()
	if len(evicted) > 0 && dbHasTable(tx, &store.AttackEpisode{}) {
		for _, snap := range evicted {
			evEp := episodeModelFromState(snap.State)
			if err := store.UpsertAttackEpisodeMonotonic(tx, &evEp); err != nil {
				return err
			}
		}
	}
	if res.Skipped {
		return nil
	}
	if res.ClosedEpisode != nil && dbHasTable(tx, &store.AttackEpisode{}) {
		closed := res.ClosedEpisode.StoreModel
		if err := tx.Model(&store.AttackEpisode{}).
			Where("id = ?", closed.ID).
			Updates(map[string]any{
				"status":      closed.Status,
				"active_slot": nil,
				"revision":    closed.Revision,
				"updated_at":  closed.UpdatedAt,
			}).Error; err != nil {
			return err
		}
	}
	if res.Dossier != nil && dbHasTable(tx, &store.AttackerDossier{}) {
		d := dossierModelFromState(res.Dossier.State)
		if err := upsertAttackerDossierMonotonic(tx, &d); err != nil {
			return err
		}
		res.Dossier.StoreModel = d
		for _, mergedID := range res.Dossier.MergedDossierIDs {
			if err := tx.Model(&store.AttackEpisode{}).Where("dossier_id = ?", mergedID).Update("dossier_id", d.ID).Error; err != nil {
				return err
			}
			if err := tx.Model(&store.AttackerDossier{}).Where("id = ?", mergedID).Update("status", correlation.DossierArchived).Error; err != nil {
				return err
			}
		}
	}
	if res.Episode != nil && dbHasTable(tx, &store.AttackEpisode{}) {
		ep := episodeModelFromState(res.Episode.State)
		if res.Episode.StoreModel.AlertCount > ep.AlertCount {
			ep.AlertCount = res.Episode.StoreModel.AlertCount
		}
		if err := store.UpsertAttackEpisodeMonotonic(tx, &ep); err != nil {
			return err
		}
		res.Episode.StoreModel = ep
		res.Episode.State.ID = ep.ID
	}
	return nil
}

func dossierStatusOrder(status string) int {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case correlation.DossierArchived:
		return 3
	case correlation.DossierConfirmed:
		return 2
	case correlation.DossierTracking:
		return 1
	default:
		return 0
	}
}

func dossierActorRank(actor string) int {
	switch strings.ToLower(strings.TrimSpace(actor)) {
	case correlation.ActorInteractiveHuman, correlation.ActorHuman:
		return 5
	case correlation.ActorHeadlessBrowser:
		return 4
	case correlation.ActorAutonomousCrawler:
		return 3
	case correlation.ActorSpoofedTool:
		return 2
	case correlation.ActorMassScanner:
		return 1
	default:
		return 0
	}
}

func upsertAttackerDossierMonotonic(tx *gorm.DB, d *store.AttackerDossier) error {
	var existing store.AttackerDossier
	err := tx.First(&existing, "id = ?", d.ID).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		if cErr := tx.Create(d).Error; cErr == nil {
			return nil
		} else if !isUniqueConstraintError(cErr) {
			return cErr
		}
		err = tx.First(&existing, "id = ?", d.ID).Error
	}
	if err != nil {
		return err
	}
	d.CreatedAt = existing.CreatedAt
	if dossierStatusOrder(existing.Status) > dossierStatusOrder(d.Status) {
		d.Status = existing.Status
	}
	if store.EpisodeStageRank(existing.MaxStage) > store.EpisodeStageRank(d.MaxStage) {
		d.MaxStage = existing.MaxStage
	}
	if existing.MaxRiskScore > d.MaxRiskScore {
		d.MaxRiskScore = existing.MaxRiskScore
	}
	if dossierActorRank(existing.ActorClass) > dossierActorRank(d.ActorClass) || strings.TrimSpace(d.ActorClass) == "" {
		d.ActorClass = existing.ActorClass
	}
	if existing.EpisodeCount > d.EpisodeCount {
		d.EpisodeCount = existing.EpisodeCount
	}
	if existing.TotalEvents > d.TotalEvents {
		d.TotalEvents = existing.TotalEvents
	}
	d.ObservedIPs = store.MergeJSONStringSlices(existing.ObservedIPs, d.ObservedIPs, 256)
	d.IdentityAnchors = store.MergeJSONStringSlices(existing.IdentityAnchors, d.IdentityAnchors, 64)
	d.ClientFPs = store.MergeJSONStringSlices(existing.ClientFPs, d.ClientFPs, 64)
	d.PatientZeroNodes = store.MergeJSONStringSlices(existing.PatientZeroNodes, d.PatientZeroNodes, 64)
	d.MITRETechniques = store.MergeJSONStringSlices(existing.MITRETechniques, d.MITRETechniques, 64)
	d.SequenceHits = store.MergeJSONStringSlices(existing.SequenceHits, d.SequenceHits, 64)
	if !existing.FirstSeenAt.IsZero() && (d.FirstSeenAt.IsZero() || existing.FirstSeenAt.Before(d.FirstSeenAt)) {
		d.FirstSeenAt = existing.FirstSeenAt
	}
	if !existing.LastSeenAt.IsZero() && (d.LastSeenAt.IsZero() || existing.LastSeenAt.After(d.LastSeenAt)) {
		d.LastSeenAt = existing.LastSeenAt
	}
	if d.ConfirmedReason == "" {
		d.ConfirmedReason = existing.ConfirmedReason
	}
	if d.Revision <= existing.Revision {
		d.Revision = existing.Revision + 1
	}
	return tx.Model(&store.AttackerDossier{}).
		Where("id = ?", existing.ID).
		Select("*").
		Omit("id", "created_at", "deleted_at").
		Updates(d).Error
}

func (a *API) broadcastCorrelationResult(res correlation.ProcessResult) {
	if res.Skipped {
		return
	}
	if res.Episode != nil {
		payload := res.Episode.StoreModel
		if a.hub != nil {
			a.hub.Broadcast("episode.updated", payload)
		} else {
			a.appendHABroadcast("episode.updated", payload)
		}
	}
	if res.Dossier != nil && res.Dossier.PromotedConfirmed {
		payload := res.Dossier.StoreModel
		if a.hub != nil {
			a.hub.Broadcast("dossier.confirmed", payload)
		} else {
			a.appendHABroadcast("dossier.confirmed", payload)
		}
	}
}

func (a *API) runCorrelationEvent(db *gorm.DB, _ int, ev store.AttackEvent, alertCount int) correlation.ProcessResult {
	if db == nil {
		db = a.db
	}
	ce := buildCorrelationEvent(ev, alertCount)
	if addr, err := netip.ParseAddr(strings.TrimSpace(ce.SourceIP)); err == nil && db != nil && dbHasTable(db, &store.NetworkDomain{}) {
		if blocked, _, pErr := a.checkResponseIPProtectedCached(db, ce.NetworkDomainID, addr); pErr != nil {
			return correlation.ProcessResult{Skipped: true, SkipReason: "protected_set_error"}
		} else if blocked {
			return correlation.ProcessResult{Skipped: true, SkipReason: "protected_ip"}
		}
	}
	eng := a.ensureCorrelationEngineWithDB(db)
	a.corrMu.Lock()
	hasEp := eng.HasEpisode(ce.NetworkDomainID, ce.SourceIP)
	a.corrMu.Unlock()

	var preSnap *correlation.EpisodeSnapshot
	if !hasEp && db != nil && dbHasTable(db, &store.AttackEpisode{}) {
		lookupIP := strings.TrimSpace(ce.SourceIP)
		if addr, err := netip.ParseAddr(lookupIP); err == nil {
			lookupIP = addr.Unmap().String()
		}
		var ep store.AttackEpisode
		if err := db.Where("network_domain_id = ? AND source_ip = ? AND active_slot IS NOT NULL",
			store.EffectiveDomainID(ce.NetworkDomainID), lookupIP).First(&ep).Error; err == nil {
			snap := correlation.EpisodeSnapshotFromStore(ep)
			snap.State.SequenceHits = decodeRawStringSlice(ep.SequenceHits)
			preSnap = &snap
		}
	}

	a.corrMu.Lock()
	var preEvicted []correlation.EpisodeSnapshot
	if preSnap != nil {
		evTime := ce.Timestamp.UTC()
		if evTime.IsZero() {
			evTime = time.Now().UTC()
		}
		preEvicted = eng.RestoreActiveIfAbsent(*preSnap, evTime)
	}
	res := eng.ProcessEvent(ce)
	if len(preEvicted) > 0 {
		res.Evicted = append(preEvicted, res.Evicted...)
	}
	a.corrMu.Unlock()
	return res
}

func isUniqueConstraintError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unique constraint") ||
		strings.Contains(msg, "duplicate entry") ||
		strings.Contains(msg, "error 1062")
}

var knownEpisodeStages = []string{"recon", "probing", "credential_access", "lateral_pivot", "payload_staging"}

type episodeSummaryStats struct {
	Total           int64 `json:"total"`
	HighRisk        int64 `json:"high_risk"`
	DistinctSources int64 `json:"distinct_sources"`
	TotalTargets    int64 `json:"total_targets"`
	ActiveCount     int64 `json:"active_count"`
}

type episodeTimelineItem struct {
	Kind      string    `json:"kind"`
	ID        string    `json:"id"`
	Timestamp time.Time `json:"ts"`
	EventType string    `json:"event_type,omitempty"`
	Service   string    `json:"service,omitempty"`
	Level     string    `json:"level,omitempty"`
	Title     string    `json:"title"`
	DstIP     string    `json:"dst_ip,omitempty"`
	DstPort   int       `json:"dst_port,omitempty"`
	NodeID    string    `json:"node_id,omitempty"`
	NodeName  string    `json:"node_name,omitempty"`
	Summary   string    `json:"summary,omitempty"`
}

type episodeTargetSummary struct {
	DstIP       string    `json:"dst_ip"`
	NodeID      string    `json:"node_id"`
	NodeName    string    `json:"node_name,omitempty"`
	Services    []string  `json:"services"`
	EventCount  int       `json:"event_count"`
	FirstSeenAt time.Time `json:"first_seen_at"`
	LastSeenAt  time.Time `json:"last_seen_at"`
}

func emptyStageCounts() map[string]int64 {
	counts := make(map[string]int64, len(knownEpisodeStages))
	for _, st := range knownEpisodeStages {
		counts[st] = 0
	}
	return counts
}

func (a *API) listEpisodes(c *gin.Context) {
	p, s := page(c)
	db := a.db.WithContext(c.Request.Context())
	if !dbHasTable(db, &store.AttackEpisode{}) {
		res := pageResult([]store.AttackEpisode{}, 0, p, s)
		res["stage_counts"] = emptyStageCounts()
		res["stage_total"] = int64(0)
		res["summary"] = episodeSummaryStats{}
		ok(c, res)
		return
	}
	baseQ := db.Model(&store.AttackEpisode{})
	if dID := queryDomainFilter(c); dID != "" {
		baseQ = baseQ.Where("network_domain_id = ?", dID)
	}
	if status := strings.TrimSpace(c.Query("status")); status != "" {
		baseQ = baseQ.Where("status = ?", status)
	}
	if src := strings.TrimSpace(c.Query("source_ip")); src != "" {
		baseQ = baseQ.Where("source_ip = ?", src)
	}
	if ac := strings.TrimSpace(c.Query("actor_class")); ac != "" {
		baseQ = baseQ.Where("actor_class = ?", ac)
	}
	if did := strings.TrimSpace(c.Query("dossier_id")); did != "" {
		baseQ = baseQ.Where("dossier_id = ?", did)
	}
	if minRiskStr := strings.TrimSpace(c.Query("min_risk")); minRiskStr != "" {
		if n, err := strconv.Atoi(minRiskStr); err == nil {
			baseQ = baseQ.Where("risk_score >= ?", n)
		}
	}
	if maxRiskStr := strings.TrimSpace(c.Query("max_risk")); maxRiskStr != "" {
		if n, err := strconv.Atoi(maxRiskStr); err == nil {
			baseQ = baseQ.Where("risk_score <= ?", n)
		}
	}
	lastCol, bound := sqlClock(db, "last_seen_at")
	switch strings.ToLower(strings.TrimSpace(c.Query("window"))) {
	case "24h":
		baseQ = baseQ.Where(lastCol+" >= "+bound, time.Now().UTC().Add(-24*time.Hour))
	case "7d":
		baseQ = baseQ.Where(lastCol+" >= "+bound, time.Now().UTC().Add(-7*24*time.Hour))
	case "30d":
		baseQ = baseQ.Where(lastCol+" >= "+bound, time.Now().UTC().Add(-30*24*time.Hour))
	}
	since, until, err := parseEventTimeRange(c.Query("since"), c.Query("until"))
	if err != nil {
		fail(c, http.StatusBadRequest, "INVALID_TIME_RANGE", "时间范围必须使用 RFC3339 格式，且 since 不能晚于 until")
		return
	}
	if !since.IsZero() {
		baseQ = baseQ.Where(lastCol+" >= "+bound, since)
	}
	if !until.IsZero() {
		baseQ = baseQ.Where(lastCol+" <= "+bound, until)
	}
	if kw := strings.TrimSpace(c.Query("q")); kw != "" {
		like := store.LikePattern(kw)
		baseQ = baseQ.Where("(source_ip LIKE ? OR network_domain_id LIKE ? OR canary_ids LIKE ? OR mitre_techniques LIKE ?)", like, like, like, like)
	}

	// Stage counts across non-stage filters (eliminates redundant frontend count requests).
	stageCounts := emptyStageCounts()
	var stageTotal int64
	var stageRows []struct {
		Stage string
		Count int64
	}
	if err := baseQ.Session(&gorm.Session{}).Select("stage, COUNT(*) AS count").Group("stage").Scan(&stageRows).Error; err != nil {
		fail(c, http.StatusInternalServerError, "EPISODE_QUERY_FAILED", "查询攻击事件失败")
		return
	}
	for _, r := range stageRows {
		if r.Stage != "" {
			stageCounts[r.Stage] = r.Count
		}
		stageTotal += r.Count
	}

	q := baseQ.Session(&gorm.Session{})
	if stage := strings.TrimSpace(c.Query("stage")); stage != "" {
		q = q.Where("stage = ?", stage)
	}
	var total int64
	if err := q.Count(&total).Error; err != nil {
		fail(c, http.StatusInternalServerError, "EPISODE_QUERY_FAILED", "查询攻击事件失败")
		return
	}

	var agg struct {
		HighRisk        int64
		DistinctSources int64
		TotalTargets    int64
		ActiveCount     int64
	}
	_ = q.Session(&gorm.Session{}).
		Select("COALESCE(SUM(CASE WHEN risk_score >= 70 THEN 1 ELSE 0 END), 0) AS high_risk, COUNT(DISTINCT source_ip) AS distinct_sources, COALESCE(SUM(distinct_targets), 0) AS total_targets, COALESCE(SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END), 0) AS active_count").
		Scan(&agg).Error
	summary := episodeSummaryStats{
		Total:           total,
		HighRisk:        agg.HighRisk,
		DistinctSources: agg.DistinctSources,
		TotalTargets:    agg.TotalTargets,
		ActiveCount:     agg.ActiveCount,
	}

	var items []store.AttackEpisode
	if int64(p-1) <= total/int64(s) {
		if err := q.Order("risk_score DESC, last_seen_at DESC, id DESC").Offset((p - 1) * s).Limit(s).Find(&items).Error; err != nil {
			fail(c, http.StatusInternalServerError, "EPISODE_QUERY_FAILED", "查询攻击事件失败")
			return
		}
	} else {
		items = []store.AttackEpisode{}
	}
	res := pageResult(items, total, p, s)
	res["stage_counts"] = stageCounts
	res["stage_total"] = stageTotal
	res["summary"] = summary
	ok(c, res)
}

func (a *API) getEpisode(c *gin.Context) {
	disclosure, permitted := a.eventDisclosureForRequest(c)
	if !permitted {
		fail(c, http.StatusForbidden, "SENSITIVE_EVENT_FORBIDDEN", "当前账号无权查看事件敏感原文")
		return
	}
	db := a.db.WithContext(c.Request.Context())
	if !dbHasTable(db, &store.AttackEpisode{}) {
		fail(c, http.StatusNotFound, "EPISODE_NOT_FOUND", "攻击事件不存在")
		return
	}
	var ep store.AttackEpisode
	if err := db.First(&ep, "id = ?", c.Param("id")).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			fail(c, http.StatusNotFound, "EPISODE_NOT_FOUND", "攻击事件不存在")
			return
		}
		fail(c, http.StatusInternalServerError, "EPISODE_QUERY_FAILED", "查询攻击事件失败")
		return
	}
	var dossier *store.AttackerDossier
	if ep.DossierID != "" && dbHasTable(db, &store.AttackerDossier{}) {
		var d store.AttackerDossier
		if err := db.First(&d, "id = ?", ep.DossierID).Error; err == nil {
			dossier = &d
		}
	}
	timeline, targets := a.buildEpisodeTimelineAndTargets(c.Request.Context(), db, ep, disclosure)
	if disclosure.explicitReveal {
		if err := a.auditEventReveal(c, ep.ID, "episode_timeline"); err != nil {
			fail(c, http.StatusServiceUnavailable, "AUDIT_UNAVAILABLE", "敏感原文查看审计暂不可用，请稍后重试")
			return
		}
	}
	ok(c, gin.H{"episode": ep, "dossier": dossier, "timeline": timeline, "targets": targets})
}

func (a *API) buildEpisodeTimelineAndTargets(ctx context.Context, db *gorm.DB, ep store.AttackEpisode, disclosure eventDisclosure) ([]episodeTimelineItem, []episodeTargetSummary) {
	fromWin := ep.FirstSeenAt.Add(-time.Minute)
	toWin := ep.LastSeenAt.Add(time.Minute)
	if fromWin.After(toWin) {
		fromWin, toWin = toWin, fromWin
	}

	var events []store.AttackEvent
	if a.analytics != nil {
		res, err := a.analytics.List(ctx, analytics.EventFilter{
			ExactSourceIP: ep.SourceIP,
			From:          fromWin,
			To:            toWin,
			Limit:         200,
			SkipTotal:     true,
		})
		if err == nil {
			events = make([]store.AttackEvent, 0, len(res.Items))
			for _, raw := range res.Items {
				events = append(events, analytics.ToAttackEvent(raw))
			}
			slices.SortFunc(events, func(x, y store.AttackEvent) int {
				if x.Timestamp.Before(y.Timestamp) {
					return -1
				}
				if x.Timestamp.After(y.Timestamp) {
					return 1
				}
				return strings.Compare(x.EventID, y.EventID)
			})
		}
	} else if db != nil && dbHasTable(db, &store.AttackEvent{}) {
		tsCol, bound := sqlClock(db, "ts")
		_ = db.Where("src_ip = ? AND "+tsCol+" >= "+bound+" AND "+tsCol+" <= "+bound, ep.SourceIP, fromWin, toWin).
			Order(tsCol + " ASC, event_id ASC").Limit(200).Find(&events).Error
	}

	var alerts []store.Alert
	if db != nil && dbHasTable(db, &store.Alert{}) {
		cCol, bound := sqlClock(db, "created_at")
		_ = db.Where("source_ip = ? AND "+cCol+" >= "+bound+" AND "+cCol+" <= "+bound, ep.SourceIP, fromWin, toWin).
			Order(cCol + " ASC, id ASC").Limit(50).Find(&alerts).Error
	}

	// Resolve node names in a single batch query.
	nodeIDs := make([]string, 0)
	seenNode := map[string]struct{}{}
	addNode := func(id string) {
		if id == "" {
			return
		}
		if _, ok := seenNode[id]; !ok {
			seenNode[id] = struct{}{}
			nodeIDs = append(nodeIDs, id)
		}
	}
	for _, ev := range events {
		addNode(ev.NodeID)
	}
	for _, al := range alerts {
		addNode(al.NodeID)
	}
	nodeNames := map[string]string{}
	if len(nodeIDs) > 0 && db != nil && dbHasTable(db, &store.Node{}) {
		var nodes []struct {
			ID   string
			Name string
		}
		if db.Unscoped().Model(&store.Node{}).Select("id", "name").Where("id IN ?", nodeIDs).Scan(&nodes).Error == nil {
			for _, n := range nodes {
				nodeNames[n.ID] = n.Name
			}
		}
	}

	type targetAcc struct {
		dstIP    string
		nodeID   string
		services map[string]struct{}
		count    int
		first    time.Time
		last     time.Time
	}
	targetMap := map[string]*targetAcc{}
	timeline := make([]episodeTimelineItem, 0, min(50, len(events)+len(alerts)))

	for _, ev := range events {
		dst := strings.TrimSpace(ev.DstIP)
		key := dst + "|" + ev.NodeID
		acc, ok := targetMap[key]
		if !ok {
			acc = &targetAcc{dstIP: dst, nodeID: ev.NodeID, services: map[string]struct{}{}, first: ev.Timestamp, last: ev.Timestamp}
			targetMap[key] = acc
		}
		acc.count++
		if s := strings.TrimSpace(ev.Service); s != "" {
			acc.services[s] = struct{}{}
		}
		if !ev.Timestamp.IsZero() && (acc.first.IsZero() || ev.Timestamp.Before(acc.first)) {
			acc.first = ev.Timestamp
		}
		if ev.Timestamp.After(acc.last) {
			acc.last = ev.Timestamp
		}

		safeEv := ev
		if !disclosure.includeSensitive {
			safeEv = redactAttackEvent(ev)
		}
		title := safeEv.EventType
		if safeEv.Service != "" {
			title = safeEv.Service + " · " + safeEv.EventType
		}
		timeline = append(timeline, episodeTimelineItem{
			Kind:      "event",
			ID:        safeEv.EventID,
			Timestamp: safeEv.Timestamp,
			EventType: safeEv.EventType,
			Service:   safeEv.Service,
			Title:     title,
			DstIP:     dst,
			DstPort:   safeEv.DstPort,
			NodeID:    safeEv.NodeID,
			NodeName:  nodeNames[safeEv.NodeID],
			Summary:   episodeEventSummary(safeEv),
		})
	}
	for _, al := range alerts {
		timeline = append(timeline, episodeTimelineItem{
			Kind:      "alert",
			ID:        al.ID,
			Timestamp: al.CreatedAt,
			Service:   al.Service,
			Level:     al.Level,
			Title:     al.Title,
			NodeID:    al.NodeID,
			NodeName:  nodeNames[al.NodeID],
			Summary:   al.Description,
		})
	}
	slices.SortFunc(timeline, func(x, y episodeTimelineItem) int {
		if x.Timestamp.Before(y.Timestamp) {
			return -1
		}
		if x.Timestamp.After(y.Timestamp) {
			return 1
		}
		if x.Kind != y.Kind {
			return strings.Compare(x.Kind, y.Kind)
		}
		return strings.Compare(x.ID, y.ID)
	})
	if len(timeline) > 50 {
		timeline = timeline[:50]
	}

	targets := make([]episodeTargetSummary, 0, len(targetMap))
	for _, acc := range targetMap {
		svcs := make([]string, 0, len(acc.services))
		for s := range acc.services {
			svcs = append(svcs, s)
		}
		slices.Sort(svcs)
		targets = append(targets, episodeTargetSummary{
			DstIP:       acc.dstIP,
			NodeID:      acc.nodeID,
			NodeName:    nodeNames[acc.nodeID],
			Services:    svcs,
			EventCount:  acc.count,
			FirstSeenAt: acc.first,
			LastSeenAt:  acc.last,
		})
	}
	slices.SortFunc(targets, func(x, y episodeTargetSummary) int {
		if x.EventCount != y.EventCount {
			return y.EventCount - x.EventCount
		}
		if x.LastSeenAt.After(y.LastSeenAt) {
			return -1
		}
		if x.LastSeenAt.Before(y.LastSeenAt) {
			return 1
		}
		return strings.Compare(x.DstIP, y.DstIP)
	})
	return timeline, targets
}

func episodeEventSummary(ev store.AttackEvent) string {
	var pm map[string]any
	if len(ev.Payload) == 0 || json.Unmarshal(ev.Payload, &pm) != nil {
		return ""
	}
	parts := make([]string, 0, 3)
	for _, key := range []string{"method", "path", "command", "query", "username", "password", "auth_response"} {
		if s, ok := pm[key].(string); ok && strings.TrimSpace(s) != "" {
			v := strings.TrimSpace(s)
			if len([]rune(v)) > 64 {
				v = string([]rune(v)[:64]) + "…"
			}
			parts = append(parts, key+"="+v)
			if len(parts) >= 3 {
				break
			}
		}
	}
	return strings.Join(parts, " ")
}

func (a *API) promoteEpisodeIncident(c *gin.Context) {
	db := a.db.WithContext(c.Request.Context())
	if !dbHasTable(db, &store.AttackEpisode{}) || !dbHasTable(db, &store.Incident{}) {
		fail(c, http.StatusNotFound, "EPISODE_NOT_FOUND", "攻击事件不存在")
		return
	}
	user := currentUser(c)
	var ep store.AttackEpisode
	var inc store.Incident
	var alreadyPromoted bool
	err := db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&ep, "id = ?", c.Param("id")).Error; err != nil {
			return err
		}
		if ep.PromotedIncident != "" {
			if err := tx.First(&inc, "id = ?", ep.PromotedIncident).Error; err == nil {
				alreadyPromoted = true
				return nil
			}
		}
		// Attach unlinked alerts for the same source within the episode time window.
		var alerts []store.Alert
		if dbHasTable(tx, &store.Alert{}) && dbHasTable(tx, &store.IncidentAlert{}) {
			unavailable := tx.Model(&store.IncidentAlert{}).Select("1").Where("alert_id = alerts.id")
			clock, bound := sqlClock(tx, "alerts.created_at")
			_ = tx.Model(&store.Alert{}).
				Where("source_ip = ?", ep.SourceIP).
				Where(clock+" BETWEEN "+bound+" AND "+bound, ep.FirstSeenAt.Add(-time.Minute), ep.LastSeenAt.Add(time.Minute)).
				Where("NOT EXISTS (?)", unavailable).
				Order(clock + " ASC, id ASC").
				Limit(200).Find(&alerts).Error
		}
		anchorID := ep.ID
		service := "multi-stage"
		if len(alerts) > 0 {
			anchorID = alerts[0].ID
			if strings.TrimSpace(alerts[0].Service) != "" {
				service = alerts[0].Service
			}
		}
		inc = store.Incident{
			Base:       store.Base{ID: uuid.NewString()},
			AnchorID:   anchorID,
			SourceIP:   ep.SourceIP,
			Service:    clampVARCHAR(service, 64),
			AlertCount: max(ep.AlertCount, len(alerts)),
			EventCount: int(ep.RawEventCount),
			FirstAt:    ep.FirstSeenAt,
			LastAt:     ep.LastSeenAt,
			CreatedBy:  user.ID,
		}
		if err := tx.Create(&inc).Error; err != nil {
			return err
		}
		for _, al := range alerts {
			entry := incidentEntry(al)
			entry.IncidentID = inc.ID
			_ = tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&entry).Error
		}
		now := time.Now().UTC()
		if err := tx.Model(&store.AttackEpisode{}).Where("id = ?", ep.ID).Updates(map[string]any{
			"status":            correlation.StatusPromotedIncident,
			"active_slot":       nil,
			"promoted_incident": inc.ID,
			"revision":          gorm.Expr("revision + 1"),
			"updated_at":        now,
		}).Error; err != nil {
			return err
		}
		ep.Status = correlation.StatusPromotedIncident
		ep.ActiveSlot = nil
		ep.PromotedIncident = inc.ID
		ep.Revision++
		return nil
	})
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			fail(c, http.StatusNotFound, "EPISODE_NOT_FOUND", "攻击事件不存在")
			return
		}
		fail(c, http.StatusInternalServerError, "PROMOTE_FAILED", "升格为事件档案失败")
		return
	}
	setAuditChange(c, "episode_promote", ep.ID, nil, gin.H{"incident_id": inc.ID, "already_promoted": alreadyPromoted})
	if !alreadyPromoted {
		if a.hub != nil {
			a.hub.Broadcast("episode.updated", ep)
		} else {
			a.appendHABroadcast("episode.updated", ep)
		}
	}
	ok(c, gin.H{"episode": ep, "incident": inc})
}

func (a *API) listDossiers(c *gin.Context) {
	p, s := page(c)
	db := a.db.WithContext(c.Request.Context())
	if !dbHasTable(db, &store.AttackerDossier{}) {
		ok(c, pageResult([]store.AttackerDossier{}, 0, p, s))
		return
	}
	q := db.Model(&store.AttackerDossier{})
	if status := strings.TrimSpace(c.Query("status")); status != "" {
		q = q.Where("status = ?", status)
	}
	if stage := strings.TrimSpace(c.Query("max_stage")); stage != "" {
		q = q.Where("max_stage = ?", stage)
	}
	if ac := strings.TrimSpace(c.Query("actor_class")); ac != "" {
		q = q.Where("actor_class = ?", ac)
	}
	if kw := strings.TrimSpace(c.Query("q")); kw != "" {
		like := store.LikePattern(kw)
		q = q.Where("confirmed_reason LIKE ? OR observed_ips LIKE ? OR identity_anchors LIKE ?", like, like, like)
	}
	var total int64
	if err := q.Count(&total).Error; err != nil {
		fail(c, http.StatusInternalServerError, "DOSSIER_QUERY_FAILED", "查询攻击者档案失败")
		return
	}
	var items []store.AttackerDossier
	if int64(p-1) <= total/int64(s) {
		if err := q.Order("max_risk_score DESC, last_seen_at DESC, id DESC").Offset((p - 1) * s).Limit(s).Find(&items).Error; err != nil {
			fail(c, http.StatusInternalServerError, "DOSSIER_QUERY_FAILED", "查询攻击者档案失败")
			return
		}
	} else {
		items = []store.AttackerDossier{}
	}
	ok(c, pageResult(items, total, p, s))
}

func (a *API) getDossier(c *gin.Context) {
	db := a.db.WithContext(c.Request.Context())
	if !dbHasTable(db, &store.AttackerDossier{}) {
		fail(c, http.StatusNotFound, "DOSSIER_NOT_FOUND", "攻击者档案不存在")
		return
	}
	var d store.AttackerDossier
	if err := db.First(&d, "id = ?", c.Param("id")).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			fail(c, http.StatusNotFound, "DOSSIER_NOT_FOUND", "攻击者档案不存在")
			return
		}
		fail(c, http.StatusInternalServerError, "DOSSIER_QUERY_FAILED", "查询攻击者档案失败")
		return
	}
	episodes := []store.AttackEpisode{}
	if dbHasTable(db, &store.AttackEpisode{}) {
		_ = db.Where("dossier_id = ?", d.ID).Order("last_seen_at DESC").Limit(100).Find(&episodes).Error
	}
	ok(c, gin.H{"dossier": d, "episodes": episodes})
}

const (
	DefaultBackfillBatchSize = 500
	MaxBackfillBatchSize     = 2000
)

var backfillIDNamespace = uuid.MustParse("c3e7a9d4-5b2f-4e1a-9c6d-8f0b1a2c3d4e")

// BackfillOptions configures historical correlation replay into attack_episodes
// and attacker_dossiers.
type BackfillOptions struct {
	Since     *time.Time
	BatchSize int
	DryRun          bool
	Rebuild         bool
	Now             time.Time
	MaxCacheEntries int
}

// BackfillSummary captures deterministic convergence metrics from a backfill run.
type BackfillSummary struct {
	EventsScanned          int64   `json:"events_scanned"`
	EventsSkippedProtected int64   `json:"events_skipped_protected"`
	EpisodesTotal          int     `json:"episodes_total"`
	EpisodesActive         int     `json:"episodes_active"`
	EpisodesClosed         int     `json:"episodes_closed"`
	DossiersTotal          int     `json:"dossiers_total"`
	DossiersConfirmed      int     `json:"dossiers_confirmed"`
	CompressionRatio       float64 `json:"compression_ratio"`
	DryRun                 bool    `json:"dry_run"`
}

// BackfillCorrelation deterministically replays persisted AttackEvent rows in
// (ts, event_id) order through correlation.Engine to materialize attack_episodes
// and attacker_dossiers without double-counting or leaking protected IPs.
func BackfillCorrelation(ctx context.Context, db *gorm.DB, cfg config.Config, opts BackfillOptions) (BackfillSummary, error) {
	api := &API{cfg: cfg, db: db}
	return api.backfillCorrelation(ctx, opts)
}

type sqliteBackfillEventRow struct {
	store.AttackEvent
	SortTS float64 `gorm:"column:_sort_ts"`
}

type backfillEpisodeKey struct {
	domainID string
	sourceIP string
}

func (a *API) backfillCorrelation(ctx context.Context, opts BackfillOptions) (BackfillSummary, error) {
	summary := BackfillSummary{DryRun: opts.DryRun}
	if ctx == nil {
		ctx = context.Background()
	}
	if a.db == nil {
		return summary, errors.New("database is required")
	}
	batchSize := opts.BatchSize
	if batchSize == 0 {
		batchSize = DefaultBackfillBatchSize
	}
	if batchSize < 1 || batchSize > MaxBackfillBatchSize {
		return summary, fmt.Errorf("batch size must be between 1 and %d", MaxBackfillBatchSize)
	}
	if opts.Rebuild && opts.Since != nil {
		return summary, errors.New("--rebuild cannot be combined with --since")
	}
	now := opts.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	db := a.db.WithContext(ctx)
	if !dbHasTable(db, &store.AttackEvent{}) {
		return summary, errors.New("events table does not exist; initialize the database with honeynet-server first")
	}
	hasAlerts := dbHasTable(db, &store.Alert{})

	maxEntries := opts.MaxCacheEntries
	if maxEntries <= 0 {
		maxEntries = correlation.DefaultMaxCacheEntries * max(1, ingest.DefaultShardCount())
	}
	collectedEpisodes := make(map[string]correlation.EpisodeState)
	collectedDossiers := make(map[string]correlation.DossierState)
	evictedByKey := make(map[backfillEpisodeKey]correlation.EpisodeSnapshot)

	var (
		currentDomain  string
		currentEventID string
		currentCallIdx int
	)

	eng := correlation.NewEngine(correlation.Config{
		MaxCacheEntries: maxEntries,
		IDFunc: func() string {
			currentCallIdx++
			key := fmt.Sprintf("v1|%s|%s|%d", currentDomain, currentEventID, currentCallIdx)
			return uuid.NewSHA1(backfillIDNamespace, []byte(key)).String()
		},
		OnEvict: func(snap correlation.EpisodeSnapshot) {
			if snap.State.Status != correlation.StatusActive {
				return
			}
			collectedEpisodes[snap.State.ID] = snap.State
			evictedByKey[backfillEpisodeKey{
				domainID: store.EffectiveDomainID(snap.State.NetworkDomainID),
				sourceIP: strings.TrimSpace(snap.State.SourceIP),
			}] = snap
		},
		LoadSnapshot: func(domainID, sourceIP string, eventTime time.Time) (*correlation.EpisodeSnapshot, bool) {
			k := backfillEpisodeKey{
				domainID: store.EffectiveDomainID(domainID),
				sourceIP: strings.TrimSpace(sourceIP),
			}
			snap, ok := evictedByKey[k]
			if !ok {
				return nil, false
			}
			if snap.State.Status == correlation.StatusActive && isBackfillEpisodeExpired(snap.State, eventTime.UTC()) {
				ep := collectedEpisodes[snap.State.ID]
				if ep.ID == "" {
					ep = snap.State
				}
				if ep.Status == correlation.StatusActive {
					ep.Status = correlation.StatusClosed
					ep.LifecycleStage = correlation.StageClosed
					ep.Revision++
					collectedEpisodes[ep.ID] = ep
				}
				delete(evictedByKey, k)
				return nil, false
			}
			delete(evictedByKey, k)
			cp := snap
			return &cp, true
		},
	})

	// Cache BuildProtectedSet per domain (same contract as checkResponseIPProtected)
	// so large historical replays run O(domains) queries while still failing closed.
	protectedGuards := make(map[string]*steering.ProtectedSet)
	isProtected := func(domainID string, addr netip.Addr) (bool, error) {
		dom := store.EffectiveDomainID(domainID)
		guard, ok := protectedGuards[dom]
		if !ok {
			var gErr error
			guard, _, gErr = a.buildDomainProtectedSet(db, dom, "")
			if gErr != nil {
				return true, fmt.Errorf("build protected set for domain %s: %w", dom, gErr)
			}
			protectedGuards[dom] = guard
		}
		if guard == nil {
			return false, nil
		}
		blocked, _ := guard.CheckDarkIP(addr)
		return blocked, nil
	}

	isSQLite := db.Dialector != nil && db.Dialector.Name() == "sqlite"
	var (
		hasCursor   bool
		lastTS      time.Time
		lastSortTS  float64
		lastEventID string
	)
	var sinceUTC time.Time
	if opts.Since != nil {
		sinceUTC = opts.Since.UTC()
	}

	for {
		if err := ctx.Err(); err != nil {
			return summary, err
		}
		var batch []store.AttackEvent
		if isSQLite {
			var rows []sqliteBackfillEventRow
			q := db.Table((store.AttackEvent{}).TableName()).Select("events.*, julianday(ts) AS _sort_ts")
			if opts.Since != nil {
				q = q.Where("julianday(ts) >= julianday(?)", sinceUTC)
			}
			if hasCursor {
				q = q.Where("(julianday(ts) > ? OR (julianday(ts) = ? AND event_id > ?))", lastSortTS, lastSortTS, lastEventID)
			}
			if err := q.Order("julianday(ts) ASC, event_id ASC").Limit(batchSize).Find(&rows).Error; err != nil {
				return summary, fmt.Errorf("query events batch: %w", err)
			}
			if len(rows) == 0 {
				break
			}
			batch = make([]store.AttackEvent, len(rows))
			for i, row := range rows {
				batch[i] = row.AttackEvent
			}
			last := rows[len(rows)-1]
			lastSortTS = last.SortTS
			lastEventID = last.EventID
			hasCursor = true
		} else {
			q := db.Model(&store.AttackEvent{})
			if opts.Since != nil {
				q = q.Where("ts >= ?", sinceUTC)
			}
			if hasCursor {
				q = q.Where("(ts > ? OR (ts = ? AND event_id > ?))", lastTS, lastTS, lastEventID)
			}
			if err := q.Order("ts ASC, event_id ASC").Limit(batchSize).Find(&batch).Error; err != nil {
				return summary, fmt.Errorf("query events batch: %w", err)
			}
			if len(batch) == 0 {
				break
			}
			last := batch[len(batch)-1]
			lastTS = last.Timestamp
			lastEventID = last.EventID
			hasCursor = true
		}

		alertCounts, err := loadBatchAlertCounts(db, hasAlerts, batch)
		if err != nil {
			return summary, err
		}

		for _, ev := range batch {
			summary.EventsScanned++
			ce := buildCorrelationEvent(ev, alertCounts[ev.EventID])
			domainID := store.EffectiveDomainID(ce.NetworkDomainID)
			if addr, parseErr := netip.ParseAddr(strings.TrimSpace(ce.SourceIP)); parseErr == nil {
				addr = addr.Unmap().WithZone("")
				blocked, pErr := isProtected(domainID, addr)
				if pErr != nil {
					return summary, pErr
				}
				if blocked {
					summary.EventsSkippedProtected++
					continue
				}
			}
			currentDomain = domainID
			currentEventID = strings.TrimSpace(ev.EventID)
			currentCallIdx = 0
			res := eng.ProcessEvent(ce)
			if res.Skipped {
				continue
			}
			if res.ClosedEpisode != nil {
				collectedEpisodes[res.ClosedEpisode.State.ID] = res.ClosedEpisode.State
			}
			if res.Dossier != nil {
				if len(res.Dossier.MergedDossierIDs) > 0 {
					mergedSet := make(map[string]struct{}, len(res.Dossier.MergedDossierIDs))
					for _, mid := range res.Dossier.MergedDossierIDs {
						mergedSet[mid] = struct{}{}
						delete(collectedDossiers, mid)
					}
					for id, ep := range collectedEpisodes {
						if _, merged := mergedSet[ep.DossierID]; merged {
							ep.DossierID = res.Dossier.State.ID
							collectedEpisodes[id] = ep
						}
					}
					for k, snap := range evictedByKey {
						if _, merged := mergedSet[snap.State.DossierID]; merged {
							snap.State.DossierID = res.Dossier.State.ID
							evictedByKey[k] = snap
						}
					}
				}
				collectedDossiers[res.Dossier.State.ID] = res.Dossier.State
			}
			if res.Episode != nil {
				collectedEpisodes[res.Episode.State.ID] = res.Episode.State
			}
		}

		if len(batch) < batchSize {
			break
		}
	}

	// Close episodes whose idle window or max lifetime has elapsed as of now.
	for _, closed := range eng.SweepExpired(now) {
		collectedEpisodes[closed.State.ID] = closed.State
	}
	for k, snap := range evictedByKey {
		if snap.State.Status == correlation.StatusActive && isBackfillEpisodeExpired(snap.State, now) {
			ep := collectedEpisodes[snap.State.ID]
			if ep.ID == "" {
				ep = snap.State
			}
			if ep.Status == correlation.StatusActive {
				ep.Status = correlation.StatusClosed
				ep.LifecycleStage = correlation.StageClosed
				ep.Revision++
				collectedEpisodes[ep.ID] = ep
			}
			delete(evictedByKey, k)
		}
	}
	for id, ep := range collectedEpisodes {
		if ep.Status == correlation.StatusActive && isBackfillEpisodeExpired(ep, now) {
			ep.Status = correlation.StatusClosed
			ep.LifecycleStage = correlation.StageClosed
			ep.Revision++
			collectedEpisodes[id] = ep
		}
	}

	dossiers := make([]store.AttackerDossier, 0, len(collectedDossiers))
	for _, ds := range collectedDossiers {
		dossiers = append(dossiers, dossierModelFromState(ds))
	}
	slices.SortFunc(dossiers, compareStoreDossiers)

	episodes := make([]store.AttackEpisode, 0, len(collectedEpisodes))
	for _, es := range collectedEpisodes {
		episodes = append(episodes, episodeModelFromState(es))
	}
	slices.SortFunc(episodes, compareStoreEpisodes)

	if opts.DryRun {
		populateSummaryFromSlices(&summary, episodes, dossiers)
		finalizeCompressionRatio(&summary)
		return summary, nil
	}

	if err := db.AutoMigrate(&store.AttackEpisode{}, &store.AttackerDossier{}); err != nil {
		return summary, fmt.Errorf("migrate correlation tables: %w", err)
	}
	if err := persistBackfill(db, episodes, dossiers, opts.Rebuild, &summary); err != nil {
		return summary, err
	}
	finalizeCompressionRatio(&summary)
	return summary, nil
}

func isBackfillEpisodeExpired(state correlation.EpisodeState, now time.Time) bool {
	if now.Before(state.LastSeenAt) {
		return false
	}
	idle := correlation.DefaultIdleWindowStandard
	if state.Stage == correlation.StageLateralPivot || state.Stage == correlation.StagePayloadStaging {
		idle = correlation.DefaultIdleWindowElevated
	}
	if now.Sub(state.LastSeenAt) > idle {
		return true
	}
	if now.Sub(state.FirstSeenAt) >= correlation.DefaultMaxLifetime {
		return true
	}
	return false
}

func loadBatchAlertCounts(db *gorm.DB, hasAlerts bool, batch []store.AttackEvent) (map[string]int, error) {
	counts := make(map[string]int, len(batch))
	if !hasAlerts || len(batch) == 0 {
		return counts, nil
	}
	ids := make([]string, 0, len(batch))
	for _, ev := range batch {
		if id := strings.TrimSpace(ev.EventID); id != "" {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return counts, nil
	}
	type alertCountRow struct {
		EventID string `gorm:"column:event_id"`
		Cnt     int    `gorm:"column:cnt"`
	}
	var rows []alertCountRow
	if err := db.Model(&store.Alert{}).
		Select("event_id, COUNT(*) AS cnt").
		Where("event_id IN ?", ids).
		Group("event_id").
		Find(&rows).Error; err != nil {
		return nil, fmt.Errorf("query alert counts: %w", err)
	}
	for _, r := range rows {
		counts[r.EventID] = r.Cnt
	}
	return counts, nil
}

func compareStoreEpisodes(a, b store.AttackEpisode) int {
	if !a.FirstSeenAt.Equal(b.FirstSeenAt) {
		if a.FirstSeenAt.Before(b.FirstSeenAt) {
			return -1
		}
		return 1
	}
	return strings.Compare(a.ID, b.ID)
}

func compareStoreDossiers(a, b store.AttackerDossier) int {
	if !a.FirstSeenAt.Equal(b.FirstSeenAt) {
		if a.FirstSeenAt.Before(b.FirstSeenAt) {
			return -1
		}
		return 1
	}
	return strings.Compare(a.ID, b.ID)
}

func timeWindowsOverlap(aStart, aEnd, bStart, bEnd time.Time) bool {
	if aStart.IsZero() || aEnd.IsZero() || bStart.IsZero() || bEnd.IsZero() {
		return false
	}
	return !aEnd.Before(bStart) && !bEnd.Before(aStart)
}

func persistBackfill(db *gorm.DB, episodes []store.AttackEpisode, dossiers []store.AttackerDossier, rebuild bool, summary *BackfillSummary) error {
	return db.Transaction(func(tx *gorm.DB) error {
		if rebuild {
			if err := rebuildCorrelationTables(tx, episodes, dossiers); err != nil {
				return err
			}
		} else {
			if err := mergeCorrelationTables(tx, episodes, dossiers); err != nil {
				return err
			}
		}
		return populateSummaryFromDB(tx, summary)
	})
}

func rebuildCorrelationTables(tx *gorm.DB, episodes []store.AttackEpisode, dossiers []store.AttackerDossier) error {
	var existingPromoted []store.AttackEpisode
	if err := tx.Where("status = ? OR (promoted_incident <> '' AND promoted_incident IS NOT NULL)", correlation.StatusPromotedIncident).
		Order("first_seen_at ASC, id ASC").Find(&existingPromoted).Error; err != nil {
		return fmt.Errorf("load promoted episodes: %w", err)
	}
	var existingDossiers []store.AttackerDossier
	if len(existingPromoted) > 0 {
		if err := tx.Where("status <> ?", correlation.DossierArchived).Find(&existingDossiers).Error; err != nil {
			return fmt.Errorf("load existing dossiers: %w", err)
		}
	}
	existingDossierByID := make(map[string]store.AttackerDossier, len(existingDossiers))
	for _, d := range existingDossiers {
		existingDossierByID[d.ID] = d
	}

	claimedPromoted := make(map[string]bool, len(existingPromoted))
	// First match exact IDs so deterministic re-runs always hit the exact row.
	for i := range episodes {
		for _, prev := range existingPromoted {
			if claimedPromoted[prev.ID] {
				continue
			}
			if episodes[i].ID == prev.ID {
				applyPromotedLink(&episodes[i], prev)
				claimedPromoted[prev.ID] = true
				break
			}
		}
	}
	// Then match remaining promoted episodes by (domain, source_ip) with overlapping window.
	for i := range episodes {
		if episodes[i].Status == correlation.StatusPromotedIncident {
			continue
		}
		for _, prev := range existingPromoted {
			if claimedPromoted[prev.ID] {
				continue
			}
			if store.EffectiveDomainID(episodes[i].NetworkDomainID) == store.EffectiveDomainID(prev.NetworkDomainID) &&
				episodes[i].SourceIP == prev.SourceIP &&
				timeWindowsOverlap(episodes[i].FirstSeenAt, episodes[i].LastSeenAt, prev.FirstSeenAt, prev.LastSeenAt) {
				applyPromotedLink(&episodes[i], prev)
				claimedPromoted[prev.ID] = true
				break
			}
		}
	}

	dossierPresent := make(map[string]bool, len(dossiers))
	for _, d := range dossiers {
		dossierPresent[d.ID] = true
	}
	// Retain any promoted episodes whose raw events were outside the replay set.
	for _, prev := range existingPromoted {
		if claimedPromoted[prev.ID] {
			continue
		}
		episodes = append(episodes, prev)
		if prev.DossierID != "" && !dossierPresent[prev.DossierID] {
			if oldDossier, ok := existingDossierByID[prev.DossierID]; ok {
				dossiers = append(dossiers, oldDossier)
				dossierPresent[oldDossier.ID] = true
			}
		}
	}

	if err := tx.Unscoped().Session(&gorm.Session{AllowGlobalUpdate: true}).Delete(&store.AttackEpisode{}).Error; err != nil {
		return fmt.Errorf("clear attack_episodes for rebuild: %w", err)
	}
	if err := tx.Unscoped().Session(&gorm.Session{AllowGlobalUpdate: true}).Delete(&store.AttackerDossier{}).Error; err != nil {
		return fmt.Errorf("clear attacker_dossiers for rebuild: %w", err)
	}
	if len(dossiers) > 0 {
		if err := tx.CreateInBatches(&dossiers, 200).Error; err != nil {
			return fmt.Errorf("insert rebuilt dossiers: %w", err)
		}
	}
	if len(episodes) > 0 {
		if err := tx.CreateInBatches(&episodes, 200).Error; err != nil {
			return fmt.Errorf("insert rebuilt episodes: %w", err)
		}
	}
	return nil
}

func applyPromotedLink(ep *store.AttackEpisode, prev store.AttackEpisode) {
	ep.ID = prev.ID
	ep.Status = correlation.StatusPromotedIncident
	ep.ActiveSlot = nil
	ep.PromotedIncident = prev.PromotedIncident
	if prev.Revision >= ep.Revision {
		ep.Revision = prev.Revision + 1
	}
	if !prev.CreatedAt.IsZero() {
		ep.CreatedAt = prev.CreatedAt
	}
}

func mergeCorrelationTables(tx *gorm.DB, episodes []store.AttackEpisode, dossiers []store.AttackerDossier) error {
	var existingEps []store.AttackEpisode
	if err := tx.Order("first_seen_at ASC, id ASC").Find(&existingEps).Error; err != nil {
		return fmt.Errorf("load existing episodes: %w", err)
	}
	var existingDossiers []store.AttackerDossier
	if err := tx.Find(&existingDossiers).Error; err != nil {
		return fmt.Errorf("load existing dossiers: %w", err)
	}
	if len(existingEps) == 0 && len(existingDossiers) == 0 {
		if len(dossiers) > 0 {
			if err := tx.CreateInBatches(&dossiers, 200).Error; err != nil {
				return fmt.Errorf("insert backfilled dossiers: %w", err)
			}
		}
		if len(episodes) > 0 {
			if err := tx.CreateInBatches(&episodes, 200).Error; err != nil {
				return fmt.Errorf("insert backfilled episodes: %w", err)
			}
		}
		return nil
	}

	existingDossierByID := make(map[string]store.AttackerDossier, len(existingDossiers))
	for _, d := range existingDossiers {
		existingDossierByID[d.ID] = d
	}

	// Match replayed episodes against existing DB episodes (1-to-1) so reruns
	// and live-ingested episodes with random UUIDs never duplicate rows or orphan dossiers.
	matchedExisting := make(map[string]bool, len(existingEps))
	matchedReplayed := make(map[int]store.AttackEpisode, len(episodes))
	existingByID := make(map[string]store.AttackEpisode, len(existingEps))
	for _, ex := range existingEps {
		existingByID[ex.ID] = ex
	}

	// Pass 1: exact ID match.
	for i := range episodes {
		if ex, ok := existingByID[episodes[i].ID]; ok && !matchedExisting[ex.ID] {
			matchedReplayed[i] = ex
			matchedExisting[ex.ID] = true
		}
	}
	// Pass 2: active replayed episode -> existing active slot for same (domain, source_ip).
	for i := range episodes {
		if _, done := matchedReplayed[i]; done || episodes[i].Status != correlation.StatusActive {
			continue
		}
		for _, ex := range existingEps {
			if matchedExisting[ex.ID] || ex.ActiveSlot == nil {
				continue
			}
			if store.EffectiveDomainID(episodes[i].NetworkDomainID) == store.EffectiveDomainID(ex.NetworkDomainID) &&
				episodes[i].SourceIP == ex.SourceIP {
				matchedReplayed[i] = ex
				matchedExisting[ex.ID] = true
				break
			}
		}
	}
	// Pass 3: promoted_incident episode with overlapping window.
	for i := range episodes {
		if _, done := matchedReplayed[i]; done {
			continue
		}
		for _, ex := range existingEps {
			if matchedExisting[ex.ID] || (ex.Status != correlation.StatusPromotedIncident && ex.PromotedIncident == "") {
				continue
			}
			if store.EffectiveDomainID(episodes[i].NetworkDomainID) == store.EffectiveDomainID(ex.NetworkDomainID) &&
				episodes[i].SourceIP == ex.SourceIP &&
				timeWindowsOverlap(episodes[i].FirstSeenAt, episodes[i].LastSeenAt, ex.FirstSeenAt, ex.LastSeenAt) {
				matchedReplayed[i] = ex
				matchedExisting[ex.ID] = true
				break
			}
		}
	}
	// Pass 4: any remaining episode with same (domain, source_ip) and overlapping window.
	for i := range episodes {
		if _, done := matchedReplayed[i]; done {
			continue
		}
		for _, ex := range existingEps {
			if matchedExisting[ex.ID] {
				continue
			}
			if store.EffectiveDomainID(episodes[i].NetworkDomainID) == store.EffectiveDomainID(ex.NetworkDomainID) &&
				episodes[i].SourceIP == ex.SourceIP &&
				timeWindowsOverlap(episodes[i].FirstSeenAt, episodes[i].LastSeenAt, ex.FirstSeenAt, ex.LastSeenAt) {
				matchedReplayed[i] = ex
				matchedExisting[ex.ID] = true
				break
			}
		}
	}

	dossierCandidates := make(map[string]map[string]struct{}, len(dossiers))
	addCandidate := func(replayedID, existingID string) {
		if replayedID == "" || existingID == "" {
			return
		}
		m, ok := dossierCandidates[replayedID]
		if !ok {
			m = make(map[string]struct{}, 2)
			dossierCandidates[replayedID] = m
		}
		m[existingID] = struct{}{}
	}
	for i, ex := range matchedReplayed {
		episodes[i].ID = ex.ID
		addCandidate(episodes[i].DossierID, ex.DossierID)
	}
	for i := range dossiers {
		if _, ok := existingDossierByID[dossiers[i].ID]; ok {
			addCandidate(dossiers[i].ID, dossiers[i].ID)
		}
	}

	dossierRemap := make(map[string]string, len(dossiers))
	activeCanons := make(map[string]bool, len(dossiers))
	superseded := make(map[string]string)
	for i := range dossiers {
		origID := dossiers[i].ID
		cands := dossierCandidates[origID]
		if len(cands) == 0 {
			dossierRemap[origID] = origID
			activeCanons[origID] = true
			continue
		}
		candIDs := make([]string, 0, len(cands))
		for cid := range cands {
			candIDs = append(candIDs, cid)
		}
		slices.SortFunc(candIDs, func(a, b string) int {
			da, okA := existingDossierByID[a]
			db, okB := existingDossierByID[b]
			if okA && okB && !da.FirstSeenAt.Equal(db.FirstSeenAt) {
				if da.FirstSeenAt.Before(db.FirstSeenAt) {
					return -1
				}
				return 1
			}
			return strings.Compare(a, b)
		})
		canon := candIDs[0]
		dossierRemap[origID] = canon
		activeCanons[canon] = true
		dossiers[i].ID = canon
		for _, other := range candIDs[1:] {
			superseded[other] = canon
		}
	}

	for i := range dossiers {
		if err := upsertAttackerDossierMonotonic(tx, &dossiers[i]); err != nil {
			return fmt.Errorf("upsert dossier %s: %w", dossiers[i].ID, err)
		}
	}
	for oldID, canonID := range superseded {
		if oldID == canonID || activeCanons[oldID] {
			continue
		}
		if err := tx.Model(&store.AttackEpisode{}).Where("dossier_id = ?", oldID).Update("dossier_id", canonID).Error; err != nil {
			return fmt.Errorf("repoint episodes from dossier %s to %s: %w", oldID, canonID, err)
		}
		if err := tx.Model(&store.AttackerDossier{}).Where("id = ?", oldID).Update("status", correlation.DossierArchived).Error; err != nil {
			return fmt.Errorf("archive superseded dossier %s: %w", oldID, err)
		}
	}
	for i := range episodes {
		if mapped, ok := dossierRemap[episodes[i].DossierID]; ok && mapped != "" {
			episodes[i].DossierID = mapped
		}
		if err := upsertBackfillEpisodeMonotonic(tx, &episodes[i]); err != nil {
			return fmt.Errorf("upsert episode %s: %w", episodes[i].ID, err)
		}
	}
	return nil
}

// upsertBackfillEpisodeMonotonic differs from store.UpsertAttackEpisodeMonotonic
// by matching ID first and falling back to the active slot only when ep itself
// is active, preventing a historical closed episode from hijacking the same IP's
// current active episode row. It also keeps the canonical remapped DossierID.
func upsertBackfillEpisodeMonotonic(tx *gorm.DB, ep *store.AttackEpisode) error {
	if tx == nil || ep == nil {
		return nil
	}
	if strings.TrimSpace(ep.ID) == "" {
		ep.ID = store.NewBase().ID
	}
	if strings.TrimSpace(ep.Stage) == "" {
		ep.Stage = correlation.StageRecon
	}
	if strings.TrimSpace(ep.Status) == "" {
		ep.Status = correlation.StatusActive
	}
	if ep.Status == correlation.StatusActive {
		active := true
		ep.ActiveSlot = &active
	} else {
		ep.ActiveSlot = nil
	}

	findExisting := func() (*store.AttackEpisode, bool, error) {
		var existing store.AttackEpisode
		q := tx
		if tx.Dialector != nil && tx.Dialector.Name() == "mysql" {
			q = q.Clauses(clause.Locking{Strength: "UPDATE"})
		}
		err := q.Where("id = ?", ep.ID).First(&existing).Error
		if err == nil {
			return &existing, true, nil
		}
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, false, err
		}
		if ep.Status == correlation.StatusActive {
			err = q.Where("network_domain_id = ? AND source_ip = ? AND active_slot IS NOT NULL", ep.NetworkDomainID, ep.SourceIP).
				First(&existing).Error
			if err == nil {
				return &existing, true, nil
			}
			if !errors.Is(err, gorm.ErrRecordNotFound) {
				return nil, false, err
			}
		}
		return nil, false, nil
	}

	existing, found, err := findExisting()
	if err != nil {
		return err
	}
	if !found {
		if cErr := tx.Create(ep).Error; cErr == nil {
			return nil
		} else if !isUniqueConstraintError(cErr) {
			return cErr
		}
		existing, found, err = findExisting()
		if err != nil {
			return err
		}
		if !found {
			return errors.New("concurrent attack_episode conflict could not locate existing row")
		}
	}

	ep.ID = existing.ID
	ep.CreatedAt = existing.CreatedAt
	if strings.TrimSpace(ep.DossierID) == "" {
		ep.DossierID = existing.DossierID
	}
	if store.EpisodeStageRank(existing.Stage) > store.EpisodeStageRank(ep.Stage) {
		ep.Stage = existing.Stage
	}
	if existing.Status == correlation.StatusPromotedIncident || ep.Status == correlation.StatusPromotedIncident {
		ep.Status = correlation.StatusPromotedIncident
	} else if existing.Status == correlation.StatusClosed || ep.Status == correlation.StatusClosed {
		ep.Status = correlation.StatusClosed
	} else {
		ep.Status = correlation.StatusActive
	}
	if ep.Status == correlation.StatusActive {
		active := true
		ep.ActiveSlot = &active
	} else {
		ep.ActiveSlot = nil
	}
	if existing.RiskScore > ep.RiskScore {
		ep.RiskScore = existing.RiskScore
	}
	if dossierActorRank(existing.ActorClass) > dossierActorRank(ep.ActorClass) || strings.TrimSpace(ep.ActorClass) == "" {
		ep.ActorClass = existing.ActorClass
	}
	if existing.RawEventCount > ep.RawEventCount {
		ep.RawEventCount = existing.RawEventCount
	}
	if existing.AlertCount > ep.AlertCount {
		ep.AlertCount = existing.AlertCount
	}
	if existing.DistinctServices > ep.DistinctServices {
		ep.DistinctServices = existing.DistinctServices
	}
	if existing.DistinctTargets > ep.DistinctTargets {
		ep.DistinctTargets = existing.DistinctTargets
	}
	ep.IngressModes = store.MergeJSONStringSlices(existing.IngressModes, ep.IngressModes, 64)
	ep.ClientFPs = store.MergeJSONStringSlices(existing.ClientFPs, ep.ClientFPs, 64)
	ep.CanaryIDs = store.MergeJSONStringSlices(existing.CanaryIDs, ep.CanaryIDs, 64)
	ep.ArtifactSHA256s = store.MergeJSONStringSlices(existing.ArtifactSHA256s, ep.ArtifactSHA256s, 64)
	ep.MITRETechniques = store.MergeJSONStringSlices(existing.MITRETechniques, ep.MITRETechniques, 64)
	ep.SequenceHits = store.MergeJSONStringSlices(existing.SequenceHits, ep.SequenceHits, 64)
	if !existing.FirstSeenAt.IsZero() && (ep.FirstSeenAt.IsZero() || existing.FirstSeenAt.Before(ep.FirstSeenAt)) {
		ep.FirstSeenAt = existing.FirstSeenAt
	}
	if !existing.LastSeenAt.IsZero() && (ep.LastSeenAt.IsZero() || existing.LastSeenAt.After(ep.LastSeenAt)) {
		ep.LastSeenAt = existing.LastSeenAt
	}
	if existing.PromotedIncident != "" && ep.PromotedIncident == "" {
		ep.PromotedIncident = existing.PromotedIncident
	}
	if ep.Revision <= existing.Revision {
		ep.Revision = existing.Revision + 1
	}
	if !existing.UpdatedAt.IsZero() && (ep.UpdatedAt.IsZero() || existing.UpdatedAt.After(ep.UpdatedAt)) {
		ep.UpdatedAt = existing.UpdatedAt
	}

	return tx.Model(&store.AttackEpisode{}).
		Where("id = ?", existing.ID).
		Select("*").
		Omit("id", "created_at", "deleted_at", "network_domain_id", "source_ip").
		Updates(ep).Error
}

func populateSummaryFromSlices(summary *BackfillSummary, episodes []store.AttackEpisode, dossiers []store.AttackerDossier) {
	summary.EpisodesTotal = len(episodes)
	summary.EpisodesActive = 0
	summary.EpisodesClosed = 0
	for _, ep := range episodes {
		switch ep.Status {
		case correlation.StatusActive:
			summary.EpisodesActive++
		case correlation.StatusClosed:
			summary.EpisodesClosed++
		}
	}
	summary.DossiersTotal = 0
	summary.DossiersConfirmed = 0
	for _, d := range dossiers {
		if d.Status == correlation.DossierArchived {
			continue
		}
		summary.DossiersTotal++
		if d.Status == correlation.DossierConfirmed {
			summary.DossiersConfirmed++
		}
	}
}

func populateSummaryFromDB(tx *gorm.DB, summary *BackfillSummary) error {
	var epTotal, epActive, epClosed, dTotal, dConfirmed int64
	if err := tx.Model(&store.AttackEpisode{}).Count(&epTotal).Error; err != nil {
		return err
	}
	if err := tx.Model(&store.AttackEpisode{}).Where("status = ?", correlation.StatusActive).Count(&epActive).Error; err != nil {
		return err
	}
	if err := tx.Model(&store.AttackEpisode{}).Where("status = ?", correlation.StatusClosed).Count(&epClosed).Error; err != nil {
		return err
	}
	if err := tx.Model(&store.AttackerDossier{}).Where("status <> ?", correlation.DossierArchived).Count(&dTotal).Error; err != nil {
		return err
	}
	if err := tx.Model(&store.AttackerDossier{}).Where("status = ?", correlation.DossierConfirmed).Count(&dConfirmed).Error; err != nil {
		return err
	}
	summary.EpisodesTotal = int(epTotal)
	summary.EpisodesActive = int(epActive)
	summary.EpisodesClosed = int(epClosed)
	summary.DossiersTotal = int(dTotal)
	summary.DossiersConfirmed = int(dConfirmed)
	return nil
}

func finalizeCompressionRatio(summary *BackfillSummary) {
	processed := summary.EventsScanned - summary.EventsSkippedProtected
	if processed > 0 && summary.EpisodesTotal > 0 {
		summary.CompressionRatio = math.Round((float64(processed)/float64(summary.EpisodesTotal))*100) / 100
		return
	}
	summary.CompressionRatio = 0
}
