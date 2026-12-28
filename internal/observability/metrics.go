package observability

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"math"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ContentTypePrometheus is the standard text exposition format accepted by
// Prometheus and OpenMetrics scrapers.
const ContentTypePrometheus = "text/plain; version=0.0.4; charset=utf-8"

// DefaultAckLatencyBuckets defines fixed latency buckets (seconds) covering
// sub-millisecond WAL commits through multi-second backpressure stalls.
var DefaultAckLatencyBuckets = []float64{
	0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10,
}

// Counter is a lock-free monotonically increasing uint64 counter.
type Counter struct {
	value atomic.Uint64
}

func (c *Counter) Inc()         { c.value.Add(1) }
func (c *Counter) Add(n uint64) { c.value.Add(n) }
func (c *Counter) Set(n uint64) { c.value.Store(n) }
func (c *Counter) Value() uint64 {
	return c.value.Load()
}

// Gauge is a lock-free float64 gauge stored atomically as IEEE-754 bits.
type Gauge struct {
	bits atomic.Uint64
	set  atomic.Bool
}

func (g *Gauge) Set(v float64) {
	g.bits.Store(math.Float64bits(v))
	g.set.Store(true)
}
func (g *Gauge) Clear() {
	g.set.Store(false)
	g.bits.Store(0)
}
func (g *Gauge) IsSet() bool { return g.set.Load() }
func (g *Gauge) Value() float64 {
	return math.Float64frombits(g.bits.Load())
}
func (g *Gauge) Add(delta float64) {
	for {
		oldBits := g.bits.Load()
		next := math.Float64frombits(oldBits) + delta
		if g.bits.CompareAndSwap(oldBits, math.Float64bits(next)) {
			g.set.Store(true)
			return
		}
	}
}
func (g *Gauge) Inc() { g.Add(1) }
func (g *Gauge) Dec() { g.Add(-1) }

// Histogram is a lock-free fixed-bucket cumulative histogram.
type Histogram struct {
	bounds  []float64
	buckets []atomic.Uint64 // len == len(bounds); each counts samples <= bound
	count   atomic.Uint64
	sumBits atomic.Uint64
}

func newHistogram(bounds []float64) *Histogram {
	copied := make([]float64, len(bounds))
	copy(copied, bounds)
	sort.Float64s(copied)
	return &Histogram{
		bounds:  copied,
		buckets: make([]atomic.Uint64, len(copied)),
	}
}

// Observe records a sample value in the histogram.
func (h *Histogram) Observe(v float64) {
	if math.IsNaN(v) || v < 0 {
		return
	}
	for i, upper := range h.bounds {
		if v <= upper {
			h.buckets[i].Add(1)
		}
	}
	h.count.Add(1)
	for {
		oldBits := h.sumBits.Load()
		next := math.Float64frombits(oldBits) + v
		if h.sumBits.CompareAndSwap(oldBits, math.Float64bits(next)) {
			return
		}
	}
}

// Count returns the total number of observed samples.
func (h *Histogram) Count() uint64 { return h.count.Load() }

// Sum returns the sum of all observed samples.
func (h *Histogram) Sum() float64 { return math.Float64frombits(h.sumBits.Load()) }

// GaugeVec stores a bounded set of single-label gauges.
type GaugeVec struct {
	labelName string
	mu        sync.RWMutex
	items     map[string]*Gauge
}

func newGaugeVec(labelName string) *GaugeVec {
	return &GaugeVec{
		labelName: labelName,
		items:     make(map[string]*Gauge),
	}
}

// WithLabel returns the gauge associated with labelValue, creating it if needed.
func (gv *GaugeVec) WithLabel(labelValue string) *Gauge {
	gv.mu.RLock()
	if g, ok := gv.items[labelValue]; ok {
		gv.mu.RUnlock()
		return g
	}
	gv.mu.RUnlock()

	gv.mu.Lock()
	defer gv.mu.Unlock()
	if g, ok := gv.items[labelValue]; ok {
		return g
	}
	g := &Gauge{}
	gv.items[labelValue] = g
	return g
}

// Set updates the gauge for labelValue.
func (gv *GaugeVec) Set(labelValue string, v float64) {
	gv.WithLabel(labelValue).Set(v)
}

// Reset removes all label series from the vector.
func (gv *GaugeVec) Reset() {
	gv.mu.Lock()
	gv.items = make(map[string]*Gauge)
	gv.mu.Unlock()
}

// Replace atomically swaps the label set so disappeared labels are omitted.
func (gv *GaugeVec) Replace(values map[string]float64) {
	next := make(map[string]*Gauge, len(values))
	for k, v := range values {
		g := &Gauge{}
		g.Set(v)
		next[k] = g
	}
	gv.mu.Lock()
	gv.items = next
	gv.mu.Unlock()
}

type metricFamily struct {
	name     string
	help     string
	kind     string // "counter" | "gauge" | "histogram"
	optional bool
	counter  *Counter
	gauge    *Gauge
	gaugeVec *GaugeVec
	hist     *Histogram
}

// Registry holds all built-in Honeynet OpenMetrics/Prometheus metrics with zero
// external SDK dependencies.
type Registry struct {
	mu       sync.RWMutex
	families map[string]*metricFamily

	refreshMu   sync.Mutex
	lastRefresh time.Time
	nowFn       func() time.Time

	// Ingest & queue metrics
	IngestWALUsedBytes       *Gauge
	IngestWALCapacityBytes   *Gauge
	IngestAckLatencySeconds  *Histogram
	NodeThrottledEventsTotal *Counter
	AgentQueuedEvents        *Gauge

	// Storage & vault metrics
	ClickHouseBatchSize        *Gauge
	ClickHouseFlushErrorsTotal *Counter
	VaultUsedBytes             *Gauge
	VaultQuotaBytes            *Gauge

	// Deception & convergence metrics
	EpisodesActive         *GaugeVec // label: stage
	SignalConvergenceRatio *Gauge
	BGPPeersState          *GaugeVec // label: state
	BGPAnnouncedPrefixes   *Gauge
	DarkIPLeasesActive     *Gauge
	ResponseLeasesActive   *GaugeVec // label: action

	// Self-health metrics
	DBPoolOpenConnections           *Gauge
	DBPoolInUse                     *Gauge
	DBPoolIdle                      *Gauge
	DBPoolWaitCountTotal            *Counter
	TLSCertExpiryDays               *GaugeVec // label: cert ("server"|"ca"|"public"), omitted if absent
	NodesOfflineOver5m              *Gauge
	ProcessRSSBytes                 *Gauge // Linux /proc/self/statm only; omitted elsewhere
	BackupLastSuccessTimestampSeconds *Gauge // omitted when backup-status.json is absent/unreadable
	BackupOK                        *Gauge // omitted when backup-status.json is absent/unreadable
}

var (
	defaultOnce     sync.Once
	defaultRegistry *Registry
)

// Default returns the process-wide default metrics registry.
func Default() *Registry {
	defaultOnce.Do(func() {
		defaultRegistry = NewRegistry()
	})
	return defaultRegistry
}

// NewRegistry creates an isolated Registry pre-populated with all blueprint metrics.
func NewRegistry() *Registry {
	r := &Registry{
		families: make(map[string]*metricFamily),
	}
	r.IngestWALUsedBytes = r.registerGauge("honeynet_ingest_wal_used_bytes", "Current bytes stored in the server ingest write-ahead log.")
	r.IngestWALCapacityBytes = r.registerGauge("honeynet_ingest_wal_capacity_bytes", "Configured byte capacity of the server ingest write-ahead log.")
	r.IngestAckLatencySeconds = r.registerHistogram("honeynet_ingest_ack_latency_seconds", "Latency in seconds to durably acknowledge an ingested event batch.", DefaultAckLatencyBuckets)
	r.NodeThrottledEventsTotal = r.registerCounter("honeynet_node_throttled_events_total", "Total events rejected or throttled by per-node anti-poisoning limits.")
	r.AgentQueuedEvents = r.registerGauge("honeynet_agent_queued_events", "Current number of pending events buffered in the agent durable queue.")

	r.ClickHouseBatchSize = r.registerGauge("honeynet_clickhouse_batch_size", "Most recent ClickHouse bulk insert batch size in rows.")
	r.ClickHouseFlushErrorsTotal = r.registerCounter("honeynet_clickhouse_flush_errors_total", "Total failed ClickHouse batch flush attempts.")
	r.VaultUsedBytes = r.registerGauge("honeynet_vault_used_bytes", "Total ciphertext bytes currently stored in the HNVAULT1 artifact vault.")
	r.VaultQuotaBytes = r.registerGauge("honeynet_vault_quota_bytes", "Configured maximum byte quota of the HNVAULT1 artifact vault.")

	r.EpisodesActive = r.registerGaugeVec("honeynet_episodes_active", "Number of currently active attack episodes grouped by kill-chain stage.", "stage")
	r.SignalConvergenceRatio = r.registerGauge("honeynet_signal_convergence_ratio", "Ratio of raw telemetry events collapsed per active or recent episode.")
	r.BGPPeersState = r.registerGaugeVec("honeynet_bgp_peers_state", "Number of configured MP-BGP peers grouped by session state.", "state")
	r.BGPAnnouncedPrefixes = r.registerGauge("honeynet_bgp_announced_prefixes", "Total active single-host BGP prefixes currently announced.")
	r.DarkIPLeasesActive = r.registerGauge("honeynet_darkip_leases_active", "Number of active Dark-IP deception leases.")
	r.ResponseLeasesActive = r.registerGaugeVec("honeynet_response_leases_active", "Number of active guarded response leases grouped by action.", "action")

	r.DBPoolOpenConnections = r.registerGauge("honeynet_db_pool_open_connections", "Current number of established and in-use database connections.")
	r.DBPoolInUse = r.registerGauge("honeynet_db_pool_in_use", "Current number of database connections in use.")
	r.DBPoolIdle = r.registerGauge("honeynet_db_pool_idle", "Current number of idle database connections.")
	r.DBPoolWaitCountTotal = r.registerCounter("honeynet_db_pool_wait_count_total", "Total number of database connection pool waits.")
	r.TLSCertExpiryDays = r.registerOptionalGaugeVec("honeynet_tls_cert_expiry_days", "Days until the configured TLS certificate expires.", "cert")
	r.NodesOfflineOver5m = r.registerGauge("honeynet_nodes_offline_over_5m", "Number of nodes in offline status for more than five minutes.")
	r.ProcessRSSBytes = r.registerOptionalGauge("honeynet_process_rss_bytes", "Resident set size of the server process in bytes (Linux only).")
	r.BackupLastSuccessTimestampSeconds = r.registerOptionalGauge("honeynet_backup_last_success_timestamp_seconds", "Unix timestamp of the last successful local backup.")
	r.BackupOK = r.registerOptionalGauge("honeynet_backup_ok", "Whether the last local backup status check reported ok (1) or failed/invalid (0).")
	r.nowFn = time.Now
	return r
}

// SetClock overrides the clock used by RefreshWithTTL (primarily for tests).
func (r *Registry) SetClock(fn func() time.Time) {
	if r == nil {
		return
	}
	r.refreshMu.Lock()
	if fn == nil {
		r.nowFn = time.Now
	} else {
		r.nowFn = fn
	}
	r.refreshMu.Unlock()
}

// RefreshWithTTL executes fn at most once per ttl window, coalescing rapid scrapes.
// It returns true when fn ran and false when served from the cached window.
func (r *Registry) RefreshWithTTL(ttl time.Duration, fn func(now time.Time)) bool {
	if r == nil || fn == nil {
		return false
	}
	r.refreshMu.Lock()
	defer r.refreshMu.Unlock()
	now := time.Now()
	if r.nowFn != nil {
		now = r.nowFn()
	}
	if ttl > 0 && !r.lastRefresh.IsZero() && !now.Before(r.lastRefresh) && now.Sub(r.lastRefresh) < ttl {
		return false
	}
	fn(now)
	r.lastRefresh = now
	return true
}

// ReadProcessRSSBytes returns the current process resident set size in bytes on Linux.
func ReadProcessRSSBytes() (int64, bool) {
	return readProcessRSSBytes()
}

// SetAgentQueuedEvents updates the honeynet_agent_queued_events gauge,
// clamping negative values to zero.
func (r *Registry) SetAgentQueuedEvents(count int) {
	if r == nil || r.AgentQueuedEvents == nil {
		return
	}
	if count < 0 {
		count = 0
	}
	r.AgentQueuedEvents.Set(float64(count))
}

func (r *Registry) registerCounter(name, help string) *Counter {
	c := &Counter{}
	r.mu.Lock()
	r.families[name] = &metricFamily{name: name, help: help, kind: "counter", counter: c}
	r.mu.Unlock()
	return c
}

func (r *Registry) registerGauge(name, help string) *Gauge {
	g := &Gauge{}
	r.mu.Lock()
	r.families[name] = &metricFamily{name: name, help: help, kind: "gauge", gauge: g}
	r.mu.Unlock()
	return g
}

func (r *Registry) registerOptionalGauge(name, help string) *Gauge {
	g := &Gauge{}
	r.mu.Lock()
	r.families[name] = &metricFamily{name: name, help: help, kind: "gauge", optional: true, gauge: g}
	r.mu.Unlock()
	return g
}

func (r *Registry) registerGaugeVec(name, help, labelName string) *GaugeVec {
	gv := newGaugeVec(labelName)
	r.mu.Lock()
	r.families[name] = &metricFamily{name: name, help: help, kind: "gauge", gaugeVec: gv}
	r.mu.Unlock()
	return gv
}

func (r *Registry) registerOptionalGaugeVec(name, help, labelName string) *GaugeVec {
	gv := newGaugeVec(labelName)
	r.mu.Lock()
	r.families[name] = &metricFamily{name: name, help: help, kind: "gauge", optional: true, gaugeVec: gv}
	r.mu.Unlock()
	return gv
}

func (r *Registry) registerHistogram(name, help string, bounds []float64) *Histogram {
	h := newHistogram(bounds)
	r.mu.Lock()
	r.families[name] = &metricFamily{name: name, help: help, kind: "histogram", hist: h}
	r.mu.Unlock()
	return h
}

// Render encodes all registered metrics in deterministic Prometheus/OpenMetrics text format.
func (r *Registry) Render() string {
	r.mu.RLock()
	names := make([]string, 0, len(r.families))
	for name := range r.families {
		names = append(names, name)
	}
	sort.Strings(names)
	families := make([]*metricFamily, 0, len(names))
	for _, name := range names {
		families = append(families, r.families[name])
	}
	r.mu.RUnlock()

	var buf bytes.Buffer
	for _, fam := range families {
		var keys []string
		var vals map[string]float64
		if fam.kind == "gauge" {
			if fam.gaugeVec != nil {
				fam.gaugeVec.mu.RLock()
				keys = make([]string, 0, len(fam.gaugeVec.items))
				vals = make(map[string]float64, len(fam.gaugeVec.items))
				for k, g := range fam.gaugeVec.items {
					keys = append(keys, k)
					vals[k] = g.Value()
				}
				fam.gaugeVec.mu.RUnlock()
				if fam.optional && len(keys) == 0 {
					continue
				}
				sort.Strings(keys)
			} else if fam.optional && !fam.gauge.IsSet() {
				continue
			}
		}
		buf.WriteString("# HELP ")
		buf.WriteString(fam.name)
		buf.WriteByte(' ')
		buf.WriteString(escapeHelp(fam.help))
		buf.WriteByte('\n')
		buf.WriteString("# TYPE ")
		buf.WriteString(fam.name)
		buf.WriteByte(' ')
		buf.WriteString(fam.kind)
		buf.WriteByte('\n')

		switch fam.kind {
		case "counter":
			buf.WriteString(fam.name)
			buf.WriteByte(' ')
			buf.WriteString(strconv.FormatUint(fam.counter.Value(), 10))
			buf.WriteByte('\n')

		case "gauge":
			if fam.gaugeVec != nil {
				for _, k := range keys {
					buf.WriteString(fam.name)
					buf.WriteByte('{')
					buf.WriteString(fam.gaugeVec.labelName)
					buf.WriteString(`="`)
					buf.WriteString(escapeLabelValue(k))
					buf.WriteString(`"} `)
					buf.WriteString(formatFloat(vals[k]))
					buf.WriteByte('\n')
				}
			} else {
				buf.WriteString(fam.name)
				buf.WriteByte(' ')
				buf.WriteString(formatFloat(fam.gauge.Value()))
				buf.WriteByte('\n')
			}

		case "histogram":
			for i, upper := range fam.hist.bounds {
				buf.WriteString(fam.name)
				buf.WriteString(`_bucket{le="`)
				buf.WriteString(formatFloat(upper))
				buf.WriteString(`"} `)
				buf.WriteString(strconv.FormatUint(fam.hist.buckets[i].Load(), 10))
				buf.WriteByte('\n')
			}
			total := fam.hist.Count()
			buf.WriteString(fam.name)
			buf.WriteString(`_bucket{le="+Inf"} `)
			buf.WriteString(strconv.FormatUint(total, 10))
			buf.WriteByte('\n')
			buf.WriteString(fam.name)
			buf.WriteString("_sum ")
			buf.WriteString(formatFloat(fam.hist.Sum()))
			buf.WriteByte('\n')
			buf.WriteString(fam.name)
			buf.WriteString("_count ")
			buf.WriteString(strconv.FormatUint(total, 10))
			buf.WriteByte('\n')
		}
	}
	return buf.String()
}

// Handler returns an http.Handler serving the rendered OpenMetrics text payload.
func (r *Registry) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet && req.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		payload := r.Render()
		w.Header().Set("Content-Type", ContentTypePrometheus)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
		if req.Method == http.MethodGet {
			_, _ = w.Write([]byte(payload))
		}
	})
}

// AuthorizeMetricsRequest enforces fail-closed access control for /metrics:
//   - Direct loopback peers (127.0.0.1 / ::1 / ::ffff:127.0.0.1) are always allowed.
//     Proxy headers such as X-Forwarded-For are intentionally ignored.
//   - Non-loopback peers with no configured token are denied with 403 Forbidden.
//   - Non-loopback peers with a configured token must present a constant-time
//     matching "Authorization: Bearer <token>" header (otherwise 401 Unauthorized).
func AuthorizeMetricsRequest(r *http.Request, token string) (int, string) {
	if isLoopbackRemoteAddr(r.RemoteAddr) {
		return http.StatusOK, ""
	}
	expected := strings.TrimSpace(token)
	if expected == "" {
		return http.StatusForbidden, "metrics endpoint restricted to loopback"
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(auth) <= 7 || !strings.EqualFold(auth[:7], "Bearer ") {
		return http.StatusUnauthorized, "bearer token required"
	}
	provided := strings.TrimSpace(auth[7:])
	wantSum := sha256.Sum256([]byte(expected))
	gotSum := sha256.Sum256([]byte(provided))
	if subtle.ConstantTimeCompare(gotSum[:], wantSum[:]) != 1 {
		return http.StatusUnauthorized, "invalid bearer token"
	}
	return http.StatusOK, ""
}

// MetricsMiddleware wraps an http.Handler with fail-closed loopback or
// constant-time Bearer token authorization.
func MetricsMiddleware(token string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			status, msg := AuthorizeMetricsRequest(r, token)
			if status != http.StatusOK {
				if status == http.StatusUnauthorized {
					w.Header().Set("WWW-Authenticate", `Bearer realm="honeynet-metrics"`)
				}
				http.Error(w, msg, status)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func isLoopbackRemoteAddr(remoteAddr string) bool {
	raw := strings.TrimSpace(remoteAddr)
	if raw == "" {
		return false
	}
	host, _, err := net.SplitHostPort(raw)
	if err != nil {
		// Allow bare IP values from synthetic unit test requests.
		host = raw
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return addr.Unmap().IsLoopback()
}

func formatFloat(v float64) string {
	switch {
	case math.IsNaN(v):
		return "NaN"
	case math.IsInf(v, 1):
		return "+Inf"
	case math.IsInf(v, -1):
		return "-Inf"
	default:
		return strconv.FormatFloat(v, 'g', -1, 64)
	}
}

func escapeHelp(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	return strings.ReplaceAll(s, "\n", `\n`)
}

func escapeLabelValue(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	return strings.ReplaceAll(s, `"`, `\"`)
}
