package observability

import (
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRegistryRendersAllBlueprintMetrics(t *testing.T) {
	reg := NewRegistry()
	reg.IngestWALUsedBytes.Set(1024)
	reg.IngestWALCapacityBytes.Set(512 << 20)
	reg.IngestAckLatencySeconds.Observe(0.004)
	reg.IngestAckLatencySeconds.Observe(0.08)
	reg.NodeThrottledEventsTotal.Add(7)
	reg.AgentQueuedEvents.Set(42)
	reg.SetAgentQueuedEvents(-5)
	if got := reg.AgentQueuedEvents.Value(); got != 0 {
		t.Fatalf("negative SetAgentQueuedEvents = %v, want 0", got)
	}
	var nilReg *Registry
	nilReg.SetAgentQueuedEvents(10) // must not panic
	reg.SetAgentQueuedEvents(42)
	reg.ClickHouseBatchSize.Set(512)
	reg.ClickHouseFlushErrorsTotal.Inc()
	reg.VaultUsedBytes.Set(2048)
	reg.VaultQuotaBytes.Set(10 << 30)
	reg.EpisodesActive.Set("recon", 3)
	reg.EpisodesActive.Set("lateral_pivot", 1)
	reg.SignalConvergenceRatio.Set(125.5)
	reg.BGPPeersState.Set("established", 2)
	reg.BGPAnnouncedPrefixes.Set(18)
	reg.DarkIPLeasesActive.Set(6)
	reg.ResponseLeasesActive.Set("rate_limit", 4)
	reg.DBPoolOpenConnections.Set(5)
	reg.DBPoolInUse.Set(2)
	reg.DBPoolIdle.Set(3)
	reg.DBPoolWaitCountTotal.Set(11)
	reg.NodesOfflineOver5m.Set(1)

	out := reg.Render()
	required := []string{
		"honeynet_ingest_wal_used_bytes 1024",
		"honeynet_ingest_wal_capacity_bytes 5.36870912e+08",
		`honeynet_ingest_ack_latency_seconds_bucket{le="0.005"} 1`,
		`honeynet_ingest_ack_latency_seconds_bucket{le="0.1"} 2`,
		`honeynet_ingest_ack_latency_seconds_bucket{le="+Inf"} 2`,
		"honeynet_ingest_ack_latency_seconds_count 2",
		"honeynet_node_throttled_events_total 7",
		"honeynet_agent_queued_events 42",
		"honeynet_clickhouse_batch_size 512",
		"honeynet_clickhouse_flush_errors_total 1",
		"honeynet_vault_used_bytes 2048",
		"honeynet_vault_quota_bytes 1.073741824e+10",
		`honeynet_episodes_active{stage="lateral_pivot"} 1`,
		`honeynet_episodes_active{stage="recon"} 3`,
		"honeynet_signal_convergence_ratio 125.5",
		`honeynet_bgp_peers_state{state="established"} 2`,
		"honeynet_bgp_announced_prefixes 18",
		"honeynet_darkip_leases_active 6",
		`honeynet_response_leases_active{action="rate_limit"} 4`,
		"honeynet_db_pool_open_connections 5",
		"honeynet_db_pool_in_use 2",
		"honeynet_db_pool_idle 3",
		"honeynet_db_pool_wait_count_total 11",
		"honeynet_nodes_offline_over_5m 1",
	}
	for _, want := range required {
		if !strings.Contains(out, want) {
			t.Errorf("rendered metrics missing %q\nfull output:\n%s", want, out)
		}
	}
	// Optional metrics must be omitted until explicitly populated.
	for _, omitted := range []string{
		"honeynet_tls_cert_expiry_days",
		"honeynet_process_rss_bytes",
		"honeynet_backup_last_success_timestamp_seconds",
		"honeynet_backup_ok",
	} {
		if strings.Contains(out, omitted) {
			t.Errorf("optional metric %q should be omitted before being set", omitted)
		}
	}
	if got := strings.Count(out, "# TYPE "); got != 20 {
		t.Fatalf("metric family count = %d, want 20\n%s", got, out)
	}

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	reg.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != ContentTypePrometheus {
		t.Fatalf("Content-Type = %q, want %q", ct, ContentTypePrometheus)
	}
}

func TestRegistryConcurrency(t *testing.T) {
	reg := NewRegistry()
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 200 {
				reg.NodeThrottledEventsTotal.Inc()
				reg.AgentQueuedEvents.Add(1)
				reg.IngestAckLatencySeconds.Observe(0.002)
				reg.EpisodesActive.Set("probing", 5)
				_ = reg.Render()
			}
		})
	}
	wg.Wait()
	if got := reg.NodeThrottledEventsTotal.Value(); got != 1600 {
		t.Fatalf("counter = %d, want 1600", got)
	}
	if got := reg.IngestAckLatencySeconds.Count(); got != 1600 {
		t.Fatalf("histogram count = %d, want 1600", got)
	}
}

func TestMetricsMiddlewareFailClosedAuthorization(t *testing.T) {
	reg := NewRegistry()
	cases := []struct {
		name       string
		token      string
		remoteAddr string
		authHeader string
		xff        string
		wantCode   int
	}{
		{"loopback IPv4 without token", "", "127.0.0.1:41234", "", "", http.StatusOK},
		{"loopback IPv6 without token", "", "[::1]:41234", "", "", http.StatusOK},
		{"loopback IPv4-mapped IPv6", "", "[::ffff:127.0.0.1]:41234", "", "", http.StatusOK},
		{"non-loopback no token fails closed 403", "", "198.51.100.10:5555", "", "", http.StatusForbidden},
		{"spoofed X-Forwarded-For cannot bypass loopback", "", "198.51.100.10:5555", "", "127.0.0.1", http.StatusForbidden},
		{"non-loopback missing bearer token 401", "s3cr3t-metrics-tok", "198.51.100.10:5555", "", "", http.StatusUnauthorized},
		{"non-loopback wrong bearer token 401", "s3cr3t-metrics-tok", "198.51.100.10:5555", "Bearer wrong", "", http.StatusUnauthorized},
		{"non-loopback valid bearer token 200", "s3cr3t-metrics-tok", "198.51.100.10:5555", "Bearer s3cr3t-metrics-tok", "", http.StatusOK},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			handler := MetricsMiddleware(tc.token)(reg.Handler())
			req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
			req.RemoteAddr = tc.remoteAddr
			if tc.authHeader != "" {
				req.Header.Set("Authorization", tc.authHeader)
			}
			if tc.xff != "" {
				req.Header.Set("X-Forwarded-For", tc.xff)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d (body=%q)", rec.Code, tc.wantCode, rec.Body.String())
			}
		})
	}
}

func TestGaugeVecReplaceOptionalClearAndRefreshTTL(t *testing.T) {
	reg := NewRegistry()
	reg.BGPPeersState.Set("connecting", 2)
	reg.BGPPeersState.Set("established", 1)
	reg.BGPPeersState.Replace(map[string]float64{"established": 3})
	out := reg.Render()
	if strings.Contains(out, `state="connecting"`) {
		t.Fatalf("stale BGP label leaked after Replace:\n%s", out)
	}
	if !strings.Contains(out, `honeynet_bgp_peers_state{state="established"} 3`) {
		t.Fatalf("expected replaced BGP label:\n%s", out)
	}
	reg.BGPPeersState.Reset()
	if strings.Contains(reg.Render(), `honeynet_bgp_peers_state{`) {
		t.Fatalf("Reset did not clear BGP labels")
	}

	reg.BackupOK.Set(1)
	reg.BackupLastSuccessTimestampSeconds.Set(1700000000)
	reg.TLSCertExpiryDays.Replace(map[string]float64{"ca": 120.5})
	reg.ProcessRSSBytes.Set(64 << 20)
	out = reg.Render()
	if got := strings.Count(out, "# TYPE "); got != 24 {
		t.Fatalf("full metric family count = %d, want 24\n%s", got, out)
	}
	reg.BackupOK.Clear()
	reg.BackupLastSuccessTimestampSeconds.Clear()
	reg.TLSCertExpiryDays.Replace(nil)
	reg.ProcessRSSBytes.Clear()
	out = reg.Render()
	if strings.Contains(out, "honeynet_backup_ok") || strings.Contains(out, "honeynet_tls_cert_expiry_days") || strings.Contains(out, "honeynet_process_rss_bytes") {
		t.Fatalf("cleared optional metrics still rendered:\n%s", out)
	}

	now := time.Date(2026, 12, 27, 13, 0, 0, 0, time.UTC)
	reg.SetClock(func() time.Time { return now })
	calls := 0
	fn := func(time.Time) { calls++ }
	if !reg.RefreshWithTTL(5*time.Second, fn) || calls != 1 {
		t.Fatalf("first refresh did not execute: calls=%d", calls)
	}
	now = now.Add(4 * time.Second)
	if reg.RefreshWithTTL(5*time.Second, fn) || calls != 1 {
		t.Fatalf("refresh within TTL should be cached: calls=%d", calls)
	}
	now = now.Add(time.Second)
	if !reg.RefreshWithTTL(5*time.Second, fn) || calls != 2 {
		t.Fatalf("refresh at TTL boundary should execute: calls=%d", calls)
	}

	rss, ok := ReadProcessRSSBytes()
	if runtime.GOOS == "linux" {
		if !ok || rss <= 0 {
			t.Fatalf("expected positive Linux RSS, got rss=%d ok=%v", rss, ok)
		}
	} else if ok {
		t.Fatalf("expected non-Linux ReadProcessRSSBytes to omit, got rss=%d ok=%v", rss, ok)
	}
}
