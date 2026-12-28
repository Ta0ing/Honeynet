package correlation

import (
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
)

type episodeRecord struct {
	state    EpisodeState
	services map[string]struct{}
	targets  map[string]struct{}
	ingress  map[string]struct{}
	fps      map[string]struct{}
	canaries map[string]struct{}
	arts     map[string]struct{}
	mitre    map[string]struct{}
	detSevs  map[string]struct{}
	seqHits  map[string]struct{}
}

func (r *episodeRecord) copyState() EpisodeState {
	r.syncSlices()
	cp := r.state
	cp.IngressModes = append([]string(nil), r.state.IngressModes...)
	cp.ClientFPs = append([]string(nil), r.state.ClientFPs...)
	cp.CanaryIDs = append([]string(nil), r.state.CanaryIDs...)
	cp.ArtifactSHA256s = append([]string(nil), r.state.ArtifactSHA256s...)
	cp.MITRETechniques = append([]string(nil), r.state.MITRETechniques...)
	cp.DetectionSeverities = append([]string(nil), r.state.DetectionSeverities...)
	cp.SequenceHits = append([]string(nil), r.state.SequenceHits...)
	return cp
}

func (r *episodeRecord) snapshot() EpisodeSnapshot {
	return EpisodeSnapshot{
		State:    r.copyState(),
		Services: sortedKeys(r.services),
		Targets:  sortedKeys(r.targets),
	}
}

func (r *episodeRecord) syncSlices() {
	if len(r.services) > r.state.DistinctServices {
		r.state.DistinctServices = len(r.services)
	}
	if len(r.targets) > r.state.DistinctTargets {
		r.state.DistinctTargets = len(r.targets)
	}
	r.state.IngressModes = boundedSortedKeys(r.ingress, maxTrackedItemsPerSlice)
	r.state.ClientFPs = boundedSortedKeys(r.fps, maxTrackedItemsPerSlice)
	r.state.CanaryIDs = boundedSortedKeys(r.canaries, maxTrackedItemsPerSlice)
	r.state.ArtifactSHA256s = boundedSortedKeys(r.arts, maxTrackedItemsPerSlice)
	r.state.MITRETechniques = boundedSortedKeys(r.mitre, maxTrackedItemsPerSlice)
	r.state.DetectionSeverities = boundedSortedKeys(r.detSevs, maxTrackedItemsPerSlice)
	r.state.SequenceHits = boundedSortedKeys(r.seqHits, maxTrackedItemsPerSlice)
}

type dossierRecord struct {
	state          DossierState
	observedIPs    map[string]struct{}
	anchors        map[string]struct{}
	fps            map[string]struct{}
	patientZero    map[string]struct{}
	mitre          map[string]struct{}
	seqHits        map[string]struct{}
	webshellTimes  []time.Time
	intrusionTimes []time.Time
}

func (d *dossierRecord) syncSlices() {
	d.state.ObservedIPs = sortedKeys(d.observedIPs)
	d.state.IdentityAnchors = boundedSortedKeys(d.anchors, maxTrackedItemsPerSlice)
	d.state.ClientFPs = boundedSortedKeys(d.fps, maxTrackedItemsPerSlice)
	d.state.PatientZeroNodes = boundedSortedKeys(d.patientZero, maxTrackedItemsPerSlice)
	d.state.MITRETechniques = boundedSortedKeys(d.mitre, maxTrackedItemsPerSlice)
	d.state.SequenceHits = boundedSortedKeys(d.seqHits, maxTrackedItemsPerSlice)
}

func (d *dossierRecord) copyState() DossierState {
	d.syncSlices()
	cp := d.state
	cp.ObservedIPs = append([]string(nil), d.state.ObservedIPs...)
	cp.IdentityAnchors = append([]string(nil), d.state.IdentityAnchors...)
	cp.ClientFPs = append([]string(nil), d.state.ClientFPs...)
	cp.PatientZeroNodes = append([]string(nil), d.state.PatientZeroNodes...)
	cp.MITRETechniques = append([]string(nil), d.state.MITRETechniques...)
	cp.SequenceHits = append([]string(nil), d.state.SequenceHits...)
	return cp
}

// Engine is a deterministic, in-shard 4-stage signal convergence engine.
// It is intentionally lock-free so each internal/ingest source-affinity shard
// owns its own Engine instance without cross-shard contention.
type Engine struct {
	cfg          Config
	commonHashes map[string]struct{}

	maxDossiers      int
	maxAnchors       int
	maxArtifacts     int
	maxSSHKeys       int
	maxSoftIndexKeys int

	episodes            *episodeLRU
	dossiers            map[string]*dossierRecord
	lastDossierByKey    map[episodeKey]string
	anchorToDossier     map[string]string
	artifactSources     map[string]map[string]struct{}
	artifactSeen        map[string]time.Time
	artifactCommon      map[string]struct{}
	artifactCommonOrder []string
	sshKeySources       map[string]map[string]struct{}
	sshKeySeen          map[string]time.Time
	softIndex           map[string][]string
	softSeen            map[string]time.Time
}

// NewEngine constructs a correlation Engine with safe production defaults.
func NewEngine(cfg Config) *Engine {
	if cfg.MaxCacheEntries <= 0 {
		cfg.MaxCacheEntries = DefaultMaxCacheEntries
	}
	if cfg.IdleWindowStandard <= 0 {
		cfg.IdleWindowStandard = DefaultIdleWindowStandard
	}
	if cfg.IdleWindowElevated <= 0 {
		cfg.IdleWindowElevated = DefaultIdleWindowElevated
	}
	if cfg.MaxLifetime <= 0 {
		cfg.MaxLifetime = DefaultMaxLifetime
	}
	if cfg.LateEventGrace <= 0 {
		cfg.LateEventGrace = DefaultLateEventGrace
	}
	if cfg.MaxObservedIPs <= 0 {
		cfg.MaxObservedIPs = DefaultMaxObservedIPs
	}
	if cfg.RareArtifactMaxSources <= 0 {
		cfg.RareArtifactMaxSources = DefaultRareArtifactMaxSources
	}
	if cfg.MaxDossiers <= 0 {
		cfg.MaxDossiers = max(cfg.MaxCacheEntries*2, 1024)
	}
	if cfg.MaxTrackedKeys <= 0 {
		cfg.MaxTrackedKeys = max(cfg.MaxDossiers*2, 2048)
	}
	if cfg.IDFunc == nil {
		cfg.IDFunc = uuid.NewString
	}

	common := make(map[string]struct{}, len(defaultCommonScannerHashes)+len(cfg.CommonScannerHashes))
	maps.Copy(common, defaultCommonScannerHashes)
	for _, h := range cfg.CommonScannerHashes {
		hl := strings.ToLower(strings.TrimSpace(h))
		if hl != "" {
			common[hl] = struct{}{}
		}
	}

	return &Engine{
		cfg:              cfg,
		commonHashes:     common,
		maxDossiers:      cfg.MaxDossiers,
		maxAnchors:       max(cfg.MaxDossiers*4, 16),
		maxArtifacts:     cfg.MaxTrackedKeys,
		maxSSHKeys:       cfg.MaxTrackedKeys,
		maxSoftIndexKeys: cfg.MaxTrackedKeys,
		episodes:         newEpisodeLRU(cfg.MaxCacheEntries),
		dossiers:         make(map[string]*dossierRecord, min(cfg.MaxDossiers, 256)),
		lastDossierByKey: make(map[episodeKey]string, min(cfg.MaxDossiers, 256)),
		anchorToDossier:  make(map[string]string, min(cfg.MaxDossiers, 256)),
		artifactSources:  make(map[string]map[string]struct{}, 128),
		artifactSeen:     make(map[string]time.Time, 128),
		artifactCommon:   make(map[string]struct{}, 32),
		sshKeySources:    make(map[string]map[string]struct{}, 64),
		sshKeySeen:       make(map[string]time.Time, 64),
		softIndex:        make(map[string][]string, min(cfg.MaxTrackedKeys, 256)),
		softSeen:         make(map[string]time.Time, min(cfg.MaxTrackedKeys, 256)),
	}
}

// CacheLen returns the number of active episodes retained in the bounded LRU.
func (e *Engine) CacheLen() int {
	return e.episodes.len()
}

// Dossier returns a copy of the dossier state by ID if present.
func (e *Engine) Dossier(id string) (DossierState, bool) {
	d, ok := e.dossiers[id]
	if !ok {
		return DossierState{}, false
	}
	return d.copyState(), true
}

// MergeEpisodeSnapshot monotonically merges incoming onto existing so restarts,
// LRU evictions, and HA replicas never regress stage progression, risk score,
// actor classification, counters, or evidence sets. Taking max() on counters
// keeps replay/hydration idempotent without double-counting.
func MergeEpisodeSnapshot(existing, incoming EpisodeSnapshot) EpisodeSnapshot {
	services := unionSlice(existing.Services, incoming.Services, 0)
	targets := unionSlice(existing.Targets, incoming.Targets, 0)
	ingress := unionSlice(existing.State.IngressModes, incoming.State.IngressModes, maxTrackedItemsPerSlice)
	fps := unionSlice(existing.State.ClientFPs, incoming.State.ClientFPs, maxTrackedItemsPerSlice)
	canaries := unionSlice(existing.State.CanaryIDs, incoming.State.CanaryIDs, maxTrackedItemsPerSlice)
	arts := unionSlice(existing.State.ArtifactSHA256s, incoming.State.ArtifactSHA256s, maxTrackedItemsPerSlice)
	mitre := unionSlice(existing.State.MITRETechniques, incoming.State.MITRETechniques, maxTrackedItemsPerSlice)
	detSevs := unionSlice(existing.State.DetectionSeverities, incoming.State.DetectionSeverities, maxTrackedItemsPerSlice)
	seqHits := unionSlice(existing.State.SequenceHits, incoming.State.SequenceHits, maxTrackedItemsPerSlice)

	merged := existing.State
	if merged.ID == "" {
		merged.ID = incoming.State.ID
	}
	if merged.NetworkDomainID == "" {
		merged.NetworkDomainID = incoming.State.NetworkDomainID
	}
	if merged.NetworkDomainID == "" {
		merged.NetworkDomainID = DefaultDomainID
	}
	if merged.SourceIP == "" {
		merged.SourceIP = incoming.State.SourceIP
	}
	if merged.DossierID == "" {
		merged.DossierID = incoming.State.DossierID
	}
	merged.Stage = MaxStage(existing.State.Stage, incoming.State.Stage)
	merged.Status = mergeEpisodeStatus(existing.State.Status, incoming.State.Status)
	if merged.Status == StatusClosed {
		merged.LifecycleStage = StageClosed
	} else {
		merged.LifecycleStage = merged.Stage
	}
	merged.ActorClass = pickActorClass(existing.State.ActorClass, incoming.State.ActorClass)
	merged.CanaryPivot = existing.State.CanaryPivot || incoming.State.CanaryPivot || len(canaries) > 0
	merged.RawEventCount = max(existing.State.RawEventCount, incoming.State.RawEventCount)
	merged.AlertCount = max(existing.State.AlertCount, incoming.State.AlertCount)
	merged.DistinctServices = max(existing.State.DistinctServices, incoming.State.DistinctServices, len(services))
	merged.DistinctTargets = max(existing.State.DistinctTargets, incoming.State.DistinctTargets, len(targets))
	merged.IngressModes = ingress
	merged.ClientFPs = fps
	merged.CanaryIDs = canaries
	merged.ArtifactSHA256s = arts
	merged.MITRETechniques = mitre
	merged.DetectionSeverities = detSevs
	merged.SequenceHits = seqHits
	merged.RiskScore = max(
		existing.State.RiskScore,
		incoming.State.RiskScore,
		ComputeRiskScoreWithSignals(merged.Stage, merged.IngressModes, merged.CanaryPivot, merged.ActorClass, merged.DetectionSeverities, merged.SequenceHits),
	)
	merged.FirstSeenAt = earliestNonZero(existing.State.FirstSeenAt, incoming.State.FirstSeenAt)
	merged.LastSeenAt = latestNonZero(existing.State.LastSeenAt, incoming.State.LastSeenAt)
	if merged.PromotedIncident == "" {
		merged.PromotedIncident = incoming.State.PromotedIncident
	}
	merged.Revision = max(existing.State.Revision, incoming.State.Revision)

	return EpisodeSnapshot{
		State:    merged,
		Services: services,
		Targets:  targets,
	}
}

func mergeEpisodeStatus(a, b string) string {
	switch {
	case a == StatusPromotedIncident || b == StatusPromotedIncident:
		return StatusPromotedIncident
	case a == StatusClosed || b == StatusClosed:
		return StatusClosed
	default:
		return StatusActive
	}
}

func dossierStatusRank(status string) int {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case DossierArchived:
		return 3
	case DossierConfirmed:
		return 2
	case DossierTracking:
		return 1
	default:
		return 0
	}
}

func earliestNonZero(a, b time.Time) time.Time {
	switch {
	case a.IsZero():
		return b.UTC()
	case b.IsZero():
		return a.UTC()
	case b.Before(a):
		return b.UTC()
	default:
		return a.UTC()
	}
}

func latestNonZero(a, b time.Time) time.Time {
	switch {
	case a.IsZero():
		return b.UTC()
	case b.IsZero():
		return a.UTC()
	case b.After(a):
		return b.UTC()
	default:
		return a.UTC()
	}
}

func unionSlice(a, b []string, limit int) []string {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	m := make(map[string]struct{}, len(a)+len(b))
	for _, s := range a {
		if t := strings.TrimSpace(s); t != "" {
			m[t] = struct{}{}
		}
	}
	for _, s := range b {
		if t := strings.TrimSpace(s); t != "" {
			m[t] = struct{}{}
		}
	}
	return boundedSortedKeys(m, limit)
}

// RestoreDossier hydrates or monotonically merges a persisted AttackerDossier
// into the engine and indexes its hard identity anchors for cross-IP linking.
func (e *Engine) RestoreDossier(state DossierState) {
	id := strings.TrimSpace(state.ID)
	if id == "" {
		return
	}
	state.ID = id
	if state.Status == "" {
		state.Status = DossierTracking
	}
	if state.MaxStage == "" {
		state.MaxStage = StageRecon
	}
	if state.ActorClass == "" {
		state.ActorClass = ActorUnknown
	}

	d, exists := e.dossiers[id]
	if !exists {
		e.ensureDossierCapacity(state.LastSeenAt, "")
		d = &dossierRecord{
			state:       state,
			observedIPs: sliceToSet(state.ObservedIPs),
			anchors:     sliceToSet(state.IdentityAnchors),
			fps:         sliceToSet(state.ClientFPs),
			patientZero: sliceToSet(state.PatientZeroNodes),
			mitre:       sliceToSet(state.MITRETechniques),
			seqHits:     sliceToSet(state.SequenceHits),
		}
		if !d.state.FirstSeenAt.IsZero() {
			d.state.FirstSeenAt = d.state.FirstSeenAt.UTC()
		}
		if !d.state.LastSeenAt.IsZero() {
			d.state.LastSeenAt = d.state.LastSeenAt.UTC()
		}
		e.dossiers[id] = d
	} else {
		if dossierStatusRank(state.Status) > dossierStatusRank(d.state.Status) {
			d.state.Status = state.Status
		}
		d.state.MaxStage = MaxStage(d.state.MaxStage, state.MaxStage)
		if state.MaxRiskScore > d.state.MaxRiskScore {
			d.state.MaxRiskScore = state.MaxRiskScore
		}
		d.state.ActorClass = pickActorClass(d.state.ActorClass, state.ActorClass)
		d.state.EpisodeCount = max(d.state.EpisodeCount, state.EpisodeCount)
		d.state.TotalEvents = max(d.state.TotalEvents, state.TotalEvents)
		d.state.FirstSeenAt = earliestNonZero(d.state.FirstSeenAt, state.FirstSeenAt)
		d.state.LastSeenAt = latestNonZero(d.state.LastSeenAt, state.LastSeenAt)
		if d.state.ConfirmedReason == "" {
			d.state.ConfirmedReason = state.ConfirmedReason
		}
		if state.MassBotnetSuspected {
			d.state.MassBotnetSuspected = true
		}
		d.state.Revision = max(d.state.Revision, state.Revision)
		for _, ip := range state.ObservedIPs {
			if t := strings.TrimSpace(ip); t != "" {
				d.observedIPs[t] = struct{}{}
			}
		}
		for _, anchor := range state.IdentityAnchors {
			if t := strings.TrimSpace(anchor); t != "" {
				d.anchors[t] = struct{}{}
			}
		}
		for _, fp := range state.ClientFPs {
			if t := strings.TrimSpace(fp); t != "" {
				d.fps[t] = struct{}{}
			}
		}
		for _, pz := range state.PatientZeroNodes {
			if t := strings.TrimSpace(pz); t != "" {
				d.patientZero[t] = struct{}{}
			}
		}
		for _, mt := range state.MITRETechniques {
			if t := strings.TrimSpace(mt); t != "" {
				d.mitre[t] = struct{}{}
			}
		}
		for _, sh := range state.SequenceHits {
			if t := strings.TrimSpace(sh); t != "" {
				d.seqHits[t] = struct{}{}
			}
		}
	}
	d.syncSlices()
	for anchor := range d.anchors {
		e.registerAnchor(anchor, d)
	}
}

func (e *Engine) registerAnchor(anchor string, candidate *dossierRecord) {
	if anchor == "" || candidate == nil {
		return
	}
	if existingID, ok := e.anchorToDossier[anchor]; ok {
		if existing, alive := e.dossiers[existingID]; alive && existing.state.ID != candidate.state.ID {
			if !candidate.state.FirstSeenAt.IsZero() && (existing.state.FirstSeenAt.IsZero() || candidate.state.FirstSeenAt.Before(existing.state.FirstSeenAt)) {
				e.anchorToDossier[anchor] = candidate.state.ID
			}
			return
		}
	} else {
		e.ensureAnchorCapacity(candidate.state.LastSeenAt, candidate.state.ID)
	}
	e.anchorToDossier[anchor] = candidate.state.ID
}

func (e *Engine) ensureBackingDossier(rec *episodeRecord) {
	if rec == nil || strings.TrimSpace(rec.state.DossierID) == "" {
		return
	}
	d, ok := e.dossiers[rec.state.DossierID]
	if !ok {
		e.ensureDossierCapacity(rec.state.LastSeenAt, "")
		d = &dossierRecord{
			state: DossierState{
				ID:           rec.state.DossierID,
				Status:       DossierTracking,
				MaxStage:     rec.state.Stage,
				MaxRiskScore: rec.state.RiskScore,
				ActorClass:   rec.state.ActorClass,
				EpisodeCount: 1,
				TotalEvents:  rec.state.RawEventCount,
				FirstSeenAt:  rec.state.FirstSeenAt,
				LastSeenAt:   rec.state.LastSeenAt,
				Revision:     1,
			},
			observedIPs: make(map[string]struct{}, 1),
			anchors:     make(map[string]struct{}, len(rec.canaries)),
			fps:         cloneSet(rec.fps),
			patientZero: make(map[string]struct{}),
			mitre:       cloneSet(rec.mitre),
			seqHits:     cloneSet(rec.seqHits),
		}
		if rec.state.SourceIP != "" {
			d.observedIPs[rec.state.SourceIP] = struct{}{}
		}
		e.dossiers[d.state.ID] = d
	} else {
		d.state.MaxStage = MaxStage(d.state.MaxStage, rec.state.Stage)
		if rec.state.RiskScore > d.state.MaxRiskScore {
			d.state.MaxRiskScore = rec.state.RiskScore
		}
		d.state.ActorClass = pickActorClass(d.state.ActorClass, rec.state.ActorClass)
		if rec.state.RawEventCount > d.state.TotalEvents {
			d.state.TotalEvents = rec.state.RawEventCount
		}
		d.state.FirstSeenAt = earliestNonZero(d.state.FirstSeenAt, rec.state.FirstSeenAt)
		d.state.LastSeenAt = latestNonZero(d.state.LastSeenAt, rec.state.LastSeenAt)
		if rec.state.SourceIP != "" {
			d.observedIPs[rec.state.SourceIP] = struct{}{}
		}
		for fp := range rec.fps {
			d.fps[fp] = struct{}{}
		}
		for mt := range rec.mitre {
			d.mitre[mt] = struct{}{}
		}
		for sh := range rec.seqHits {
			d.seqHits[sh] = struct{}{}
		}
	}
	for cid := range rec.canaries {
		anchor := "canary_breadcrumb:" + cid
		d.anchors[anchor] = struct{}{}
		e.registerAnchor(anchor, d)
	}
	d.syncSlices()
}

// RestoreEpisode re-inserts or monotonically merges an EpisodeSnapshot into the LRU.
// Evicted active episodes keep StatusActive (ActiveSlot == true) when passed to OnEvict.
func (e *Engine) RestoreEpisode(snap EpisodeSnapshot) []EpisodeSnapshot {
	domainID := strings.TrimSpace(snap.State.NetworkDomainID)
	if domainID == "" {
		domainID = DefaultDomainID
	}
	snap.State.NetworkDomainID = domainID
	if _, canonical, ok := canonicalIP(snap.State.SourceIP); ok {
		snap.State.SourceIP = canonical
	} else {
		snap.State.SourceIP = strings.TrimSpace(snap.State.SourceIP)
	}
	if snap.State.Status == "" {
		snap.State.Status = StatusActive
	}
	if snap.State.Stage == "" {
		snap.State.Stage = StageRecon
	}
	if snap.State.LifecycleStage == "" {
		if snap.State.Status == StatusClosed {
			snap.State.LifecycleStage = StageClosed
		} else {
			snap.State.LifecycleStage = snap.State.Stage
		}
	}

	key := episodeKey{domainID: snap.State.NetworkDomainID, sourceIP: snap.State.SourceIP}
	if existing, exists := e.episodes.get(key); exists {
		snap = MergeEpisodeSnapshot(existing.snapshot(), snap)
	}

	var evicted []EpisodeSnapshot
	rec := recordFromSnapshot(snap)
	if evRec, did := e.episodes.put(key, rec); did {
		es := evRec.snapshot()
		evicted = append(evicted, es)
		if e.cfg.OnEvict != nil {
			e.cfg.OnEvict(es)
		}
	}
	e.ensureBackingDossier(rec)
	if rec.state.DossierID != "" {
		e.rememberKeyDossier(key, rec.state.DossierID, rec.state.LastSeenAt)
	}
	return evicted
}

// HasEpisode reports whether (domainID, sourceIP) is currently cached without mutating LRU order.
func (e *Engine) HasEpisode(domainID, sourceIP string) bool {
	if e == nil {
		return false
	}
	_, srcIP, ok := canonicalIP(sourceIP)
	if !ok {
		return false
	}
	dID := strings.TrimSpace(domainID)
	if dID == "" {
		dID = DefaultDomainID
	}
	_, exists := e.episodes.peek(episodeKey{domainID: dID, sourceIP: srcIP})
	return exists
}

// RestoreActiveIfAbsent hydrates a pre-fetched snapshot into the LRU only when
// the key is absent, the snapshot is active, and it has not expired at eventTime.
func (e *Engine) RestoreActiveIfAbsent(snap EpisodeSnapshot, eventTime time.Time) []EpisodeSnapshot {
	if e == nil {
		return nil
	}
	_, srcIP, ok := canonicalIP(snap.State.SourceIP)
	if !ok {
		return nil
	}
	dID := strings.TrimSpace(snap.State.NetworkDomainID)
	if dID == "" {
		dID = DefaultDomainID
	}
	key := episodeKey{domainID: dID, sourceIP: srcIP}
	if _, exists := e.episodes.peek(key); exists {
		return nil
	}
	snap.State.NetworkDomainID = dID
	snap.State.SourceIP = srcIP
	cand := recordFromSnapshot(snap)
	evTime := eventTime.UTC()
	if evTime.IsZero() {
		evTime = time.Now().UTC()
	}
	if cand.state.Status != StatusActive || e.isExpired(cand, evTime) {
		return nil
	}
	e.ensureBackingDossier(cand)
	return e.putWithEvict(key, cand)
}

// ProcessEvent ingests one normalized event and emits incremental EpisodeUpdate
// and DossierUpdate outputs mapped cleanly onto store.AttackEpisode / AttackerDossier.
func (e *Engine) ProcessEvent(ev Event) ProcessResult {
	addr, srcIP, ok := canonicalIP(ev.SourceIP)
	if !ok {
		return ProcessResult{Skipped: true, SkipReason: "invalid_source_ip"}
	}
	if e.cfg.IsProtected != nil && e.cfg.IsProtected(srcIP) {
		return ProcessResult{Skipped: true, SkipReason: "protected_ip"}
	}

	domainID := strings.TrimSpace(ev.NetworkDomainID)
	if domainID == "" {
		domainID = DefaultDomainID
	}
	evTime := ev.Timestamp.UTC()
	if evTime.IsZero() {
		evTime = time.Now().UTC()
	}

	key := episodeKey{domainID: domainID, sourceIP: srcIP}
	var res ProcessResult

	rec, exists := e.episodes.get(key)
	if !exists && e.cfg.LoadSnapshot != nil {
		if snap, found := e.cfg.LoadSnapshot(domainID, srcIP, evTime); found && snap != nil {
			cand := recordFromSnapshot(*snap)
			if cand.state.Status == StatusActive && !e.isExpired(cand, evTime) {
				rec = cand
				exists = true
				e.ensureBackingDossier(rec)
				res.Evicted = append(res.Evicted, e.putWithEvict(key, rec)...)
			}
		}
	}

	// Check idle window / max lifetime rollover for an existing active episode.
	if exists && e.isExpired(rec, evTime) {
		closed := e.closeRecord(rec)
		res.ClosedEpisode = &closed
		_, _ = e.episodes.remove(key)
		rec = nil
		exists = false
	}

	// Track distinct sources for rare_artifact and ssh_key_fp pivots.
	rareArtifacts, crossIPArtifact := e.recordArtifacts(srcIP, ev.ArtifactSHA256s, evTime)
	sshKeyPivot, crossIPSSHKey := e.recordSSHKey(srcIP, ev.SSHKeyFP, evTime)

	// Extract hard identity pivots (eligible for cross-IP dossier merge).
	hardAnchors := e.extractHardAnchors(ev, rareArtifacts, sshKeyPivot)

	// Create new episode if none is active for (domainID, srcIP).
	epCreated := false
	if !exists {
		epCreated = true
		rec = &episodeRecord{
			state: EpisodeState{
				ID:              e.cfg.IDFunc(),
				NetworkDomainID: domainID,
				SourceIP:        srcIP,
				Stage:           StageRecon,
				LifecycleStage:  StageRecon,
				Status:          StatusActive,
				ActorClass:      ActorUnknown,
				FirstSeenAt:     evTime,
				LastSeenAt:      evTime,
				Revision:        0,
			},
			services: make(map[string]struct{}),
			targets:  make(map[string]struct{}),
			ingress:  make(map[string]struct{}),
			fps:      make(map[string]struct{}),
			canaries: make(map[string]struct{}),
			arts:     make(map[string]struct{}),
			mitre:    make(map[string]struct{}),
			detSevs:  make(map[string]struct{}),
			seqHits:  make(map[string]struct{}),
		}
	}

	prevStage := rec.state.Stage
	prevRisk := rec.state.RiskScore

	// Accumulate episode sets and timestamps (preserving monotonic windows for late events).
	if evTime.Before(rec.state.FirstSeenAt) && rec.state.FirstSeenAt.Sub(evTime) <= e.cfg.LateEventGrace {
		rec.state.FirstSeenAt = evTime
	}
	if evTime.After(rec.state.LastSeenAt) {
		rec.state.LastSeenAt = evTime
	}
	rec.state.RawEventCount++
	if ev.AlertCount > 0 {
		rec.state.AlertCount += ev.AlertCount
	}
	if svc := strings.ToLower(strings.TrimSpace(ev.Service)); svc != "" {
		rec.services[svc] = struct{}{}
	}
	if tgt := strings.TrimSpace(ev.TargetID); tgt != "" {
		rec.targets[tgt] = struct{}{}
	}
	ingressMode := normalizeIngressMode(ev.IngressMode)
	if ingressMode != "" && ingressMode != "direct" {
		rec.ingress[ingressMode] = struct{}{}
	}
	for _, fp := range ev.ClientFPs {
		if f := strings.ToLower(strings.TrimSpace(fp)); f != "" {
			rec.fps[f] = struct{}{}
		}
	}
	if ev.CanaryPivot || hasTag(ev.Tags, "canary-pivot", "canary_pivot") {
		rec.state.CanaryPivot = true
	}
	for _, cid := range ev.CanaryIDs {
		if c := strings.TrimSpace(cid); c != "" {
			rec.canaries[c] = struct{}{}
			rec.state.CanaryPivot = true
		}
	}
	for _, sha := range ev.ArtifactSHA256s {
		if s := strings.ToLower(strings.TrimSpace(sha)); s != "" {
			rec.arts[s] = struct{}{}
		}
	}
	for _, t := range ev.MITRETechniques {
		if mt := strings.TrimSpace(t); mt != "" {
			rec.mitre[mt] = struct{}{}
		}
	}
	for _, sev := range ev.DetectionSeverities {
		if s := strings.ToLower(strings.TrimSpace(sev)); s != "" {
			rec.detSevs[s] = struct{}{}
		}
	}

	// Monotonic kill-chain stage advancement.
	evStage := classifyEventStage(ev, len(rec.services))
	rec.state.Stage = MaxStage(rec.state.Stage, evStage)
	rec.state.LifecycleStage = rec.state.Stage
	for _, mt := range defaultMITREForStage(evStage) {
		rec.mitre[mt] = struct{}{}
	}

	rec.state.ActorClass = pickActorClass(rec.state.ActorClass, ev.ActorClass)

	// Resolve, merge, or split AttackerDossier strictly using HARD identity pivots
	// (plus bounded exact (domainID, srcIP) continuity within 48h) before sequence
	// evaluation so 6h/24h/48h ordered rules persist across idle rollovers & sweeps.
	dossier, dossierCreated, mergedIDs, splitMassBotnet := e.resolveDossier(rec, key, srcIP, hardAnchors, evTime, epCreated)
	rec.state.DossierID = dossier.state.ID
	e.rememberKeyDossier(key, dossier.state.ID, evTime)

	// Evaluate the 3 ordered kill-chain sequence rules against strictly prior events.
	if isRCESignalEvent(ev) && hasPriorInWindow(dossier.webshellTimes, evTime, WindowWebshellToRCE) {
		rec.seqHits[SeqWebshellToRCE] = struct{}{}
		dossier.seqHits[SeqWebshellToRCE] = struct{}{}
	}
	if isExfilSignalEvent(ev) && hasPriorInWindow(dossier.intrusionTimes, evTime, WindowIntrusionToExfil) {
		rec.seqHits[SeqIntrusionToExfil] = struct{}{}
		dossier.seqHits[SeqIntrusionToExfil] = struct{}{}
	}
	if isC2SignalEvent(ev) && hasPriorInWindow(dossier.webshellTimes, evTime, WindowWebshellToC2) {
		rec.seqHits[SeqWebshellToC2] = struct{}{}
		dossier.seqHits[SeqWebshellToC2] = struct{}{}
	}
	// Record trigger timestamps AFTER matching so a single dual-tagged event cannot self-trigger.
	if isWebshellEvent(ev) {
		dossier.webshellTimes = appendBoundedTime(dossier.webshellTimes, evTime, maxSequenceTimestamps)
	}
	if isIntrusionSuccessEvent(ev) {
		dossier.intrusionTimes = appendBoundedTime(dossier.intrusionTimes, evTime, maxSequenceTimestamps)
	}

	rec.syncSlices()
	rec.state.RiskScore = ComputeRiskScoreWithSignals(
		rec.state.Stage,
		rec.state.IngressModes,
		rec.state.CanaryPivot,
		rec.state.ActorClass,
		rec.state.DetectionSeverities,
		rec.state.SequenceHits,
	)
	rec.state.Revision++

	// Update dossier rollups and check confirmed (「已落查」) promotion criteria.
	dossier.observedIPs[srcIP] = struct{}{}
	dossier.state.TotalEvents++
	if epCreated {
		dossier.state.EpisodeCount++
	}
	if evTime.Before(dossier.state.FirstSeenAt) {
		dossier.state.FirstSeenAt = evTime
	}
	if evTime.After(dossier.state.LastSeenAt) {
		dossier.state.LastSeenAt = evTime
	}
	dossier.state.MaxStage = MaxStage(dossier.state.MaxStage, rec.state.Stage)
	if rec.state.RiskScore > dossier.state.MaxRiskScore {
		dossier.state.MaxRiskScore = rec.state.RiskScore
	}
	dossier.state.ActorClass = pickActorClass(dossier.state.ActorClass, rec.state.ActorClass)
	for _, anchor := range hardAnchors {
		dossier.anchors[anchor] = struct{}{}
		e.registerAnchor(anchor, dossier)
	}
	for fp := range rec.fps {
		dossier.fps[fp] = struct{}{}
	}
	for mt := range rec.mitre {
		dossier.mitre[mt] = struct{}{}
	}
	if ev.SourceNodeID != "" {
		dossier.patientZero[strings.TrimSpace(ev.SourceNodeID)] = struct{}{}
	}

	promoted := false
	confirmReason := ""
	switch {
	case rec.state.CanaryPivot:
		confirmReason = "canary_pivot"
	case ev.DecoyProcActor:
		confirmReason = "decoy_proc_actor"
	case crossIPArtifact:
		confirmReason = "rare_artifact_cross_ip"
	case crossIPSSHKey:
		confirmReason = "ssh_key_cross_ip"
	}
	if confirmReason != "" && dossier.state.Status != DossierConfirmed {
		dossier.state.Status = DossierConfirmed
		dossier.state.ConfirmedReason = confirmReason
		promoted = true
	} else if confirmReason != "" && dossier.state.ConfirmedReason == "" {
		dossier.state.ConfirmedReason = confirmReason
	}

	dossier.state.Revision++
	dossierState := dossier.copyState()

	// Soft signals: compute related_dossiers hints ONLY — never trigger strong merge!
	softKeys := extractSoftSignals(addr, ev)
	related := e.lookupRelatedAndIndexSoft(dossier.state.ID, softKeys, evTime)

	// Persist episode into bounded LRU (emitting eviction snapshots if full).
	res.Evicted = append(res.Evicted, e.putWithEvict(key, rec)...)

	epState := rec.copyState()
	epUpdate := EpisodeUpdate{
		State:        epState,
		StoreModel:   epState.ToStoreModel(),
		Created:      epCreated,
		StageChanged: epCreated || prevStage != epState.Stage,
		RiskChanged:  epCreated || prevRisk != epState.RiskScore,
	}
	dossierUpdate := DossierUpdate{
		State:             dossierState,
		StoreModel:        dossierState.ToStoreModel(),
		Created:           dossierCreated,
		MergedDossierIDs:  mergedIDs,
		SplitMassBotnet:   splitMassBotnet,
		PromotedConfirmed: promoted,
		RelatedDossiers:   related,
	}
	res.Episode = &epUpdate
	res.Dossier = &dossierUpdate
	return res
}

// SweepExpired closes all active episodes in the LRU whose idle window or max
// lifetime has elapsed as of now, clearing their ActiveSlot to nil.
func (e *Engine) SweepExpired(now time.Time) []EpisodeUpdate {
	now = now.UTC()
	var closed []EpisodeUpdate
	for _, key := range e.episodes.snapshotKeys() {
		el, ok := e.episodes.items[key]
		if !ok {
			continue
		}
		rec := el.Value.(*episodeLRUEntry).ep
		if e.isExpired(rec, now) {
			closed = append(closed, e.closeRecord(rec))
			_, _ = e.episodes.remove(key)
		}
	}
	e.pruneExpiredAuxiliary(now)
	return closed
}

func (e *Engine) putWithEvict(key episodeKey, rec *episodeRecord) []EpisodeSnapshot {
	evRec, did := e.episodes.put(key, rec)
	if !did {
		return nil
	}
	snap := evRec.snapshot()
	if e.cfg.OnEvict != nil {
		e.cfg.OnEvict(snap)
	}
	return []EpisodeSnapshot{snap}
}

func (e *Engine) closeRecord(rec *episodeRecord) EpisodeUpdate {
	rec.state.Status = StatusClosed
	rec.state.LifecycleStage = StageClosed
	rec.state.Revision++
	state := rec.copyState()
	return EpisodeUpdate{
		State:      state,
		StoreModel: state.ToStoreModel(),
		Closed:     true,
	}
}

func (e *Engine) isExpired(rec *episodeRecord, evTime time.Time) bool {
	// Late out-of-order events within LateEventGrace must attach rather than roll over.
	if evTime.Before(rec.state.LastSeenAt) {
		return false
	}
	idle := e.cfg.IdleWindowStandard
	if rec.state.Stage == StageLateralPivot || rec.state.Stage == StagePayloadStaging {
		idle = e.cfg.IdleWindowElevated
	}
	if evTime.Sub(rec.state.LastSeenAt) > idle {
		return true
	}
	if evTime.Sub(rec.state.FirstSeenAt) >= e.cfg.MaxLifetime {
		return true
	}
	return false
}

func (e *Engine) recordArtifacts(srcIP string, hashes []string, evTime time.Time) (rare []string, crossIP bool) {
	for _, raw := range hashes {
		sha := strings.ToLower(strings.TrimSpace(raw))
		if sha == "" {
			continue
		}
		if _, banned := e.commonHashes[sha]; banned {
			continue
		}
		if _, tooCommon := e.artifactCommon[sha]; tooCommon {
			continue
		}
		srcs, ok := e.artifactSources[sha]
		if !ok {
			e.ensureSourceMapCapacity(e.artifactSources, e.artifactSeen, e.maxArtifacts, evTime)
			srcs = make(map[string]struct{}, 4)
			e.artifactSources[sha] = srcs
		}
		e.artifactSeen[sha] = evTime
		srcs[srcIP] = struct{}{}
		if len(srcs) >= e.cfg.RareArtifactMaxSources {
			// Exceeded rarity threshold: stop treating as rare_artifact pivot and release map.
			delete(e.artifactSources, sha)
			delete(e.artifactSeen, sha)
			e.markArtifactCommon(sha)
			continue
		}
		rare = append(rare, sha)
		if len(srcs) >= 2 {
			crossIP = true
		}
	}
	return rare, crossIP
}

func (e *Engine) markArtifactCommon(sha string) {
	if _, exists := e.artifactCommon[sha]; exists {
		return
	}
	for len(e.artifactCommon) >= e.maxArtifacts && len(e.artifactCommonOrder) > 0 {
		oldest := e.artifactCommonOrder[0]
		e.artifactCommonOrder = e.artifactCommonOrder[1:]
		delete(e.artifactCommon, oldest)
	}
	if len(e.artifactCommonOrder) > e.maxArtifacts*2 {
		// Compact backing array after heavy FIFO churn.
		cp := make([]string, len(e.artifactCommonOrder))
		copy(cp, e.artifactCommonOrder)
		e.artifactCommonOrder = cp
	}
	e.artifactCommon[sha] = struct{}{}
	e.artifactCommonOrder = append(e.artifactCommonOrder, sha)
}

func (e *Engine) recordSSHKey(srcIP, rawFP string, evTime time.Time) (fp string, crossIP bool) {
	fp = strings.TrimSpace(rawFP)
	if fp == "" {
		return "", false
	}
	srcs, ok := e.sshKeySources[fp]
	if !ok {
		e.ensureSourceMapCapacity(e.sshKeySources, e.sshKeySeen, e.maxSSHKeys, evTime)
		srcs = make(map[string]struct{}, 4)
		e.sshKeySources[fp] = srcs
	}
	e.sshKeySeen[fp] = evTime
	srcs[srcIP] = struct{}{}
	return fp, len(srcs) >= 2
}

func (e *Engine) extractHardAnchors(ev Event, rareArtifacts []string, sshKeyFP string) []string {
	var anchors []string
	seen := make(map[string]struct{}, 8)
	add := func(k string) {
		if k == "" {
			return
		}
		if _, ok := seen[k]; ok {
			return
		}
		seen[k] = struct{}{}
		anchors = append(anchors, k)
	}
	for _, cid := range ev.CanaryIDs {
		if c := strings.TrimSpace(cid); c != "" {
			add("canary_breadcrumb:" + c)
		}
	}
	if h := strings.TrimSpace(ev.TractSIDHash); h != "" {
		add("tract_sid:" + h)
	}
	if sshKeyFP != "" {
		add("ssh_key_fp:" + sshKeyFP)
	}
	for _, sha := range rareArtifacts {
		add("rare_artifact:" + sha)
	}
	slices.Sort(anchors)
	return anchors
}

func (e *Engine) rememberKeyDossier(key episodeKey, dossierID string, evTime time.Time) {
	if dossierID == "" {
		return
	}
	limit := max(e.cfg.MaxCacheEntries*2, 1024)
	if _, exists := e.lastDossierByKey[key]; !exists && len(e.lastDossierByKey) >= limit {
		for k, id := range e.lastDossierByKey {
			d, alive := e.dossiers[id]
			if !alive || evTime.Sub(d.state.LastSeenAt) > WindowWebshellToC2 {
				delete(e.lastDossierByKey, k)
			}
		}
		// If still at capacity with active dossiers, drop one arbitrary entry to stay bounded.
		if len(e.lastDossierByKey) >= limit {
			for k := range e.lastDossierByKey {
				delete(e.lastDossierByKey, k)
				break
			}
		}
	}
	e.lastDossierByKey[key] = dossierID
}

func (e *Engine) resolveDossier(rec *episodeRecord, key episodeKey, srcIP string, hardAnchors []string, evTime time.Time, epCreated bool) (target *dossierRecord, created bool, mergedIDs []string, splitMassBotnet bool) {
	candidateIDs := make([]string, 0, 2+len(hardAnchors))
	seen := make(map[string]struct{}, 2+len(hardAnchors))
	addCandidate := func(id string) {
		if id == "" {
			return
		}
		if _, ok := seen[id]; ok {
			return
		}
		if _, exists := e.dossiers[id]; !exists {
			return
		}
		seen[id] = struct{}{}
		candidateIDs = append(candidateIDs, id)
	}

	addCandidate(rec.state.DossierID)
	// Reuse exact same-(domainID, srcIP) dossier within the max sequence window (48h)
	// without allowing cross-IP merges or attaching to mass-botnet split dossiers.
	if prevID, ok := e.lastDossierByKey[key]; ok {
		if d, alive := e.dossiers[prevID]; alive && !d.state.MassBotnetSuspected && evTime.Sub(d.state.LastSeenAt) <= WindowWebshellToC2 {
			addCandidate(prevID)
		}
	}
	for _, anchor := range hardAnchors {
		if did, ok := e.anchorToDossier[anchor]; ok {
			addCandidate(did)
		}
	}

	if len(candidateIDs) == 0 {
		d := e.newDossier(evTime, false)
		return d, true, nil, false
	}

	// Pick canonical primary dossier: oldest FirstSeenAt, tie-break by ID.
	slices.SortFunc(candidateIDs, func(a, b string) int {
		da, db := e.dossiers[a], e.dossiers[b]
		if !da.state.FirstSeenAt.Equal(db.state.FirstSeenAt) {
			if da.state.FirstSeenAt.Before(db.state.FirstSeenAt) {
				return -1
			}
			return 1
		}
		return strings.Compare(a, b)
	})

	primary := e.dossiers[candidateIDs[0]]

	// Merge any additional hard-anchor-linked dossiers, enforcing the anti-super-cluster IP cap.
	for _, otherID := range candidateIDs[1:] {
		other := e.dossiers[otherID]
		combined := unionSize(primary.observedIPs, other.observedIPs)
		if _, has := primary.observedIPs[srcIP]; !has {
			if _, otherHas := other.observedIPs[srcIP]; !otherHas {
				combined++
			}
		}
		if combined > e.cfg.MaxObservedIPs {
			splitMassBotnet = true
			continue
		}
		e.mergeInto(primary, other)
		mergedIDs = append(mergedIDs, otherID)
	}

	// Enforce anti-super-cluster cap (<= 64 observed IPs per dossier).
	if _, alreadyObserved := primary.observedIPs[srcIP]; !alreadyObserved && len(primary.observedIPs) >= e.cfg.MaxObservedIPs {
		split := e.newDossier(evTime, true)
		if !epCreated {
			// Episode was attached to the old dossier; keep episode counts consistent.
			split.state.EpisodeCount = 1
		}
		return split, true, mergedIDs, true
	}

	return primary, false, mergedIDs, splitMassBotnet
}

func (e *Engine) newDossier(evTime time.Time, massBotnet bool) *dossierRecord {
	e.ensureDossierCapacity(evTime, "")
	id := e.cfg.IDFunc()
	d := &dossierRecord{
		state: DossierState{
			ID:                  id,
			Status:              DossierTracking,
			MaxStage:            StageRecon,
			ActorClass:          ActorUnknown,
			FirstSeenAt:         evTime,
			LastSeenAt:          evTime,
			MassBotnetSuspected: massBotnet,
			Revision:            0,
		},
		observedIPs: make(map[string]struct{}, 4),
		anchors:     make(map[string]struct{}, 4),
		fps:         make(map[string]struct{}, 4),
		patientZero: make(map[string]struct{}, 2),
		mitre:       make(map[string]struct{}, 4),
		seqHits:     make(map[string]struct{}, 3),
	}
	if massBotnet {
		d.state.ConfirmedReason = FlagMassBotnetSuspected
	}
	e.dossiers[id] = d
	return d
}

func (e *Engine) mergeInto(primary, other *dossierRecord) {
	if primary.state.ID == other.state.ID {
		return
	}
	maps.Copy(primary.observedIPs, other.observedIPs)
	maps.Copy(primary.anchors, other.anchors)
	maps.Copy(primary.fps, other.fps)
	maps.Copy(primary.patientZero, other.patientZero)
	maps.Copy(primary.mitre, other.mitre)
	maps.Copy(primary.seqHits, other.seqHits)
	primary.webshellTimes = mergeBoundedTimes(primary.webshellTimes, other.webshellTimes, maxSequenceTimestamps)
	primary.intrusionTimes = mergeBoundedTimes(primary.intrusionTimes, other.intrusionTimes, maxSequenceTimestamps)
	primary.state.EpisodeCount += other.state.EpisodeCount
	primary.state.TotalEvents += other.state.TotalEvents
	if other.state.FirstSeenAt.Before(primary.state.FirstSeenAt) {
		primary.state.FirstSeenAt = other.state.FirstSeenAt
	}
	if other.state.LastSeenAt.After(primary.state.LastSeenAt) {
		primary.state.LastSeenAt = other.state.LastSeenAt
	}
	primary.state.MaxStage = MaxStage(primary.state.MaxStage, other.state.MaxStage)
	if other.state.MaxRiskScore > primary.state.MaxRiskScore {
		primary.state.MaxRiskScore = other.state.MaxRiskScore
	}
	primary.state.ActorClass = pickActorClass(primary.state.ActorClass, other.state.ActorClass)
	if other.state.Status == DossierConfirmed {
		primary.state.Status = DossierConfirmed
		if primary.state.ConfirmedReason == "" {
			primary.state.ConfirmedReason = other.state.ConfirmedReason
		}
	}
	if other.state.MassBotnetSuspected {
		primary.state.MassBotnetSuspected = true
	}
	for anchor := range other.anchors {
		e.anchorToDossier[anchor] = primary.state.ID
	}
	for k, id := range e.lastDossierByKey {
		if id == other.state.ID {
			e.lastDossierByKey[k] = primary.state.ID
		}
	}
	// Re-point any active LRU episodes referencing the merged-away dossier.
	for _, el := range e.episodes.items {
		ep := el.Value.(*episodeLRUEntry).ep
		if ep.state.DossierID == other.state.ID {
			ep.state.DossierID = primary.state.ID
		}
	}
	delete(e.dossiers, other.state.ID)
}

func extractSoftSignals(addr netip.Addr, ev Event) []string {
	var out []string
	seen := make(map[string]struct{}, 6)
	add := func(k string) {
		if k == "" {
			return
		}
		if _, ok := seen[k]; ok {
			return
		}
		seen[k] = struct{}{}
		out = append(out, k)
	}
	for _, fp := range ev.ClientFPs {
		f := strings.ToLower(strings.TrimSpace(fp))
		if strings.HasPrefix(f, "ja3:") || strings.HasPrefix(f, "hassh:") {
			add(f)
		}
	}
	if s := strings.ToLower(strings.TrimSpace(ev.StackHint)); s != "" {
		add("stack_hint:" + s)
	}
	if a := strings.ToUpper(strings.TrimSpace(ev.ASN)); a != "" {
		add("asn:" + a)
	}
	if ph := strings.ToLower(strings.TrimSpace(ev.PayloadHash)); ph != "" {
		add("payload_hash:" + ph)
	}
	if p := softPrefixKey(addr); p != "" {
		add(p)
	}
	slices.Sort(out)
	return out
}

func (e *Engine) activeDossierRefs(extraKeepID string) map[string]struct{} {
	active := make(map[string]struct{}, len(e.episodes.items)+1)
	if extraKeepID != "" {
		active[extraKeepID] = struct{}{}
	}
	for _, el := range e.episodes.items {
		ep := el.Value.(*episodeLRUEntry).ep
		if ep != nil && ep.state.DossierID != "" {
			active[ep.state.DossierID] = struct{}{}
		}
	}
	return active
}

func (e *Engine) scrubDeadDossierRefs() {
	for anchor, id := range e.anchorToDossier {
		if _, alive := e.dossiers[id]; !alive {
			delete(e.anchorToDossier, anchor)
		}
	}
	for k, id := range e.lastDossierByKey {
		if _, alive := e.dossiers[id]; !alive {
			delete(e.lastDossierByKey, k)
		}
	}
	for sk, ids := range e.softIndex {
		kept := ids[:0]
		for _, id := range ids {
			if _, alive := e.dossiers[id]; alive {
				kept = append(kept, id)
			}
		}
		if len(kept) == 0 {
			delete(e.softIndex, sk)
			delete(e.softSeen, sk)
		} else {
			e.softIndex[sk] = kept
		}
	}
}

func (e *Engine) ensureDossierCapacity(now time.Time, keepID string) {
	if len(e.dossiers) < e.maxDossiers {
		return
	}
	active := e.activeDossierRefs(keepID)
	evictedAny := false
	if !now.IsZero() {
		for id, d := range e.dossiers {
			if _, keep := active[id]; keep {
				continue
			}
			if !d.state.LastSeenAt.IsZero() && now.Sub(d.state.LastSeenAt) > WindowWebshellToC2 {
				delete(e.dossiers, id)
				evictedAny = true
			}
		}
	}
	if len(e.dossiers) >= e.maxDossiers {
		target := max(e.maxDossiers-max(e.maxDossiers/8, 1), 0)
		type cand struct {
			id        string
			confirmed bool
			lastSeen  time.Time
		}
		collect := func(includeActive bool) []cand {
			out := make([]cand, 0, len(e.dossiers))
			for id, d := range e.dossiers {
				if id == keepID {
					continue
				}
				if !includeActive {
					if _, keep := active[id]; keep {
						continue
					}
				}
				out = append(out, cand{
					id:        id,
					confirmed: d.state.Status == DossierConfirmed,
					lastSeen:  d.state.LastSeenAt,
				})
			}
			slices.SortFunc(out, func(a, b cand) int {
				if a.confirmed != b.confirmed {
					if !a.confirmed {
						return -1
					}
					return 1
				}
				if !a.lastSeen.Equal(b.lastSeen) {
					return a.lastSeen.Compare(b.lastSeen)
				}
				return strings.Compare(a.id, b.id)
			})
			return out
		}
		for _, c := range collect(false) {
			if len(e.dossiers) <= target {
				break
			}
			delete(e.dossiers, c.id)
			evictedAny = true
		}
		if len(e.dossiers) >= e.maxDossiers {
			for _, c := range collect(true) {
				if len(e.dossiers) <= target {
					break
				}
				delete(e.dossiers, c.id)
				evictedAny = true
			}
		}
	}
	if evictedAny {
		e.scrubDeadDossierRefs()
	}
}

func (e *Engine) ensureAnchorCapacity(now time.Time, keepDossierID string) {
	if len(e.anchorToDossier) < e.maxAnchors {
		return
	}
	active := e.activeDossierRefs(keepDossierID)
	for anchor, id := range e.anchorToDossier {
		d, alive := e.dossiers[id]
		if !alive {
			delete(e.anchorToDossier, anchor)
			continue
		}
		if _, keep := active[id]; keep {
			continue
		}
		if !now.IsZero() && !d.state.LastSeenAt.IsZero() && now.Sub(d.state.LastSeenAt) > WindowWebshellToC2 {
			delete(e.anchorToDossier, anchor)
			delete(d.anchors, anchor)
		}
	}
	if len(e.anchorToDossier) < e.maxAnchors {
		return
	}
	target := max(e.maxAnchors-max(e.maxAnchors/8, 1), 0)
	type anchorCand struct {
		anchor   string
		id       string
		active   bool
		lastSeen time.Time
	}
	cands := make([]anchorCand, 0, len(e.anchorToDossier))
	for anchor, id := range e.anchorToDossier {
		if id == keepDossierID {
			continue
		}
		d := e.dossiers[id]
		_, isActive := active[id]
		var lastSeen time.Time
		if d != nil {
			lastSeen = d.state.LastSeenAt
		}
		cands = append(cands, anchorCand{anchor: anchor, id: id, active: isActive, lastSeen: lastSeen})
	}
	slices.SortFunc(cands, func(a, b anchorCand) int {
		if a.active != b.active {
			if !a.active {
				return -1
			}
			return 1
		}
		if !a.lastSeen.Equal(b.lastSeen) {
			return a.lastSeen.Compare(b.lastSeen)
		}
		return strings.Compare(a.anchor, b.anchor)
	})
	for _, c := range cands {
		if len(e.anchorToDossier) <= target {
			break
		}
		delete(e.anchorToDossier, c.anchor)
		if d, ok := e.dossiers[c.id]; ok {
			delete(d.anchors, c.anchor)
		}
	}
}

func (e *Engine) ensureSourceMapCapacity(m map[string]map[string]struct{}, seen map[string]time.Time, limit int, now time.Time) {
	if len(m) < limit {
		return
	}
	if !now.IsZero() {
		for k := range m {
			if ts, ok := seen[k]; !ok || now.Sub(ts) > WindowWebshellToC2 {
				delete(m, k)
				delete(seen, k)
			}
		}
	}
	if len(m) < limit {
		return
	}
	target := max(limit-max(limit/8, 1), 0)
	type seenCand struct {
		key string
		ts  time.Time
	}
	cands := make([]seenCand, 0, len(m))
	for k := range m {
		cands = append(cands, seenCand{key: k, ts: seen[k]})
	}
	slices.SortFunc(cands, func(a, b seenCand) int {
		if !a.ts.Equal(b.ts) {
			return a.ts.Compare(b.ts)
		}
		return strings.Compare(a.key, b.key)
	})
	for _, c := range cands {
		if len(m) <= target {
			break
		}
		delete(m, c.key)
		delete(seen, c.key)
	}
}

func (e *Engine) ensureSoftIndexCapacity(now time.Time) {
	if len(e.softIndex) < e.maxSoftIndexKeys {
		return
	}
	for sk, ids := range e.softIndex {
		if !now.IsZero() {
			if ts, ok := e.softSeen[sk]; !ok || now.Sub(ts) > WindowWebshellToC2 {
				delete(e.softIndex, sk)
				delete(e.softSeen, sk)
				continue
			}
		}
		kept := ids[:0]
		for _, id := range ids {
			if _, alive := e.dossiers[id]; alive {
				kept = append(kept, id)
			}
		}
		if len(kept) == 0 {
			delete(e.softIndex, sk)
			delete(e.softSeen, sk)
		} else {
			e.softIndex[sk] = kept
		}
	}
	if len(e.softIndex) < e.maxSoftIndexKeys {
		return
	}
	target := max(e.maxSoftIndexKeys-max(e.maxSoftIndexKeys/8, 1), 0)
	type seenCand struct {
		key string
		ts  time.Time
	}
	cands := make([]seenCand, 0, len(e.softIndex))
	for k := range e.softIndex {
		cands = append(cands, seenCand{key: k, ts: e.softSeen[k]})
	}
	slices.SortFunc(cands, func(a, b seenCand) int {
		if !a.ts.Equal(b.ts) {
			return a.ts.Compare(b.ts)
		}
		return strings.Compare(a.key, b.key)
	})
	for _, c := range cands {
		if len(e.softIndex) <= target {
			break
		}
		delete(e.softIndex, c.key)
		delete(e.softSeen, c.key)
	}
}

func (e *Engine) pruneExpiredAuxiliary(now time.Time) {
	if now.IsZero() {
		return
	}
	active := e.activeDossierRefs("")
	evictedDossier := false
	for id, d := range e.dossiers {
		if _, keep := active[id]; keep {
			continue
		}
		if !d.state.LastSeenAt.IsZero() && now.Sub(d.state.LastSeenAt) > WindowWebshellToC2 {
			delete(e.dossiers, id)
			evictedDossier = true
		}
	}
	for k := range e.artifactSources {
		if ts, ok := e.artifactSeen[k]; !ok || now.Sub(ts) > WindowWebshellToC2 {
			delete(e.artifactSources, k)
			delete(e.artifactSeen, k)
		}
	}
	for k := range e.sshKeySources {
		if ts, ok := e.sshKeySeen[k]; !ok || now.Sub(ts) > WindowWebshellToC2 {
			delete(e.sshKeySources, k)
			delete(e.sshKeySeen, k)
		}
	}
	for k := range e.softIndex {
		if ts, ok := e.softSeen[k]; !ok || now.Sub(ts) > WindowWebshellToC2 {
			delete(e.softIndex, k)
			delete(e.softSeen, k)
		}
	}
	if evictedDossier {
		e.scrubDeadDossierRefs()
	}
}

func (e *Engine) lookupRelatedAndIndexSoft(dossierID string, softKeys []string, evTime time.Time) []RelatedDossierHint {
	if len(softKeys) == 0 {
		return nil
	}
	reasonsByID := make(map[string][]string)
	for _, sk := range softKeys {
		ids, exists := e.softIndex[sk]
		if !exists {
			e.ensureSoftIndexCapacity(evTime)
		}
		present := false
		for _, id := range ids {
			if id == dossierID {
				present = true
				continue
			}
			if _, alive := e.dossiers[id]; !alive {
				continue
			}
			reasonsByID[id] = append(reasonsByID[id], sk)
		}
		if !present {
			ids = append(ids, dossierID)
			if len(ids) > maxSoftIndexPerKey {
				ids = ids[len(ids)-maxSoftIndexPerKey:]
			}
			e.softIndex[sk] = ids
		}
		e.softSeen[sk] = evTime
	}
	if len(reasonsByID) == 0 {
		return nil
	}
	hints := make([]RelatedDossierHint, 0, len(reasonsByID))
	for id, reasons := range reasonsByID {
		slices.Sort(reasons)
		hints = append(hints, RelatedDossierHint{
			DossierID: id,
			Reasons:   reasons,
			Score:     len(reasons),
		})
	}
	slices.SortFunc(hints, func(a, b RelatedDossierHint) int {
		if a.Score != b.Score {
			return b.Score - a.Score
		}
		return strings.Compare(a.DossierID, b.DossierID)
	})
	return hints
}

func recordFromSnapshot(snap EpisodeSnapshot) *episodeRecord {
	rec := &episodeRecord{
		state:    snap.State,
		services: sliceToSet(snap.Services),
		targets:  sliceToSet(snap.Targets),
		ingress:  sliceToSet(snap.State.IngressModes),
		fps:      sliceToSet(snap.State.ClientFPs),
		canaries: sliceToSet(snap.State.CanaryIDs),
		arts:     sliceToSet(snap.State.ArtifactSHA256s),
		mitre:    sliceToSet(snap.State.MITRETechniques),
		detSevs:  sliceToSet(snap.State.DetectionSeverities),
		seqHits:  sliceToSet(snap.State.SequenceHits),
	}
	rec.syncSlices()
	return rec
}

func hasPriorInWindow(times []time.Time, evTime time.Time, window time.Duration) bool {
	for _, ts := range times {
		delta := evTime.Sub(ts)
		if delta >= 0 && delta <= window {
			return true
		}
	}
	return false
}

func appendBoundedTime(times []time.Time, ts time.Time, limit int) []time.Time {
	times = append(times, ts.UTC())
	if limit > 0 && len(times) > limit {
		// Retain the most recent timestamps for sliding window checks.
		slices.SortFunc(times, func(a, b time.Time) int {
			return a.Compare(b)
		})
		times = append([]time.Time(nil), times[len(times)-limit:]...)
	}
	return times
}

func mergeBoundedTimes(a, b []time.Time, limit int) []time.Time {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	merged := make([]time.Time, 0, len(a)+len(b))
	merged = append(merged, a...)
	merged = append(merged, b...)
	slices.SortFunc(merged, func(x, y time.Time) int {
		return x.Compare(y)
	})
	if limit > 0 && len(merged) > limit {
		merged = merged[len(merged)-limit:]
	}
	return append([]time.Time(nil), merged...)
}

func sliceToSet(items []string) map[string]struct{} {
	m := make(map[string]struct{}, len(items))
	for _, item := range items {
		if item != "" {
			m[item] = struct{}{}
		}
	}
	return m
}

func cloneSet(src map[string]struct{}) map[string]struct{} {
	dst := make(map[string]struct{}, len(src))
	maps.Copy(dst, src)
	return dst
}

func sortedKeys(m map[string]struct{}) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func boundedSortedKeys(m map[string]struct{}, limit int) []string {
	out := sortedKeys(m)
	if limit > 0 && len(out) > limit {
		return out[:limit]
	}
	return out
}

func unionSize(a, b map[string]struct{}) int {
	n := len(a)
	for k := range b {
		if _, ok := a[k]; !ok {
			n++
		}
	}
	return n
}
