package httpapi

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/honeynet/honeynet/internal/config"
	"github.com/honeynet/honeynet/internal/consolecert"
	"github.com/honeynet/honeynet/internal/observability"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func newMetricsTestAPI(t *testing.T) (*API, *gorm.DB) {
	t.Helper()
	dsn := "file:" + uuid.NewString() + "?mode=memory&cache=shared&_busy_timeout=5000"
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatalf("db.DB: %v", err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	if err := db.AutoMigrate(&store.Node{}, &store.AttackEpisode{}, &store.DarkIPLease{}, &store.ResponseLease{}); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return &API{
		db:      db,
		metrics: observability.NewRegistry(),
	}, db
}

func writeSelfSignedCertPEM(t *testing.T, path string, notBefore, notAfter time.Time) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "wave13-test"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(path, pemBytes, 0600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
}

func TestWave13MetricsTTLCacheDBPoolAndOfflineNodes(t *testing.T) {
	api, db := newMetricsTestAPI(t)
	now := time.Date(2026, 12, 27, 13, 0, 0, 0, time.UTC)
	api.metrics.SetClock(func() time.Time { return now })

	hbOld := now.Add(-10 * time.Minute)
	hbRecent := now.Add(-2 * time.Minute)
	nodes := []store.Node{
		{Base: store.NewBase(), Name: "online-1", Status: "online", QueuedEvents: 9, LastHeartbeatAt: &hbRecent},
		{Base: store.NewBase(), Name: "offline-recent", Status: "offline", LastHeartbeatAt: &hbRecent},
		{Base: store.NewBase(), Name: "offline-stale", Status: "offline", LastHeartbeatAt: &hbOld},
		{Base: store.NewBase(), Name: "revoked-stale", Status: "revoked", LastHeartbeatAt: &hbOld},
		{Base: store.Base{ID: uuid.NewString(), CreatedAt: hbOld, UpdatedAt: hbOld}, Name: "offline-null-old", Status: "offline"},
		{Base: store.Base{ID: uuid.NewString(), CreatedAt: hbRecent, UpdatedAt: hbRecent}, Name: "offline-null-new", Status: "offline"},
	}
	for i := range nodes {
		if err := db.Create(&nodes[i]).Error; err != nil {
			t.Fatalf("create node %s: %v", nodes[i].Name, err)
		}
	}
	// Ensure updated_at on offline-null-old stays old (GORM Create may override zero/preset UpdatedAt).
	if err := db.Model(&store.Node{}).Where("name = ?", "offline-null-old").UpdateColumn("updated_at", hbOld).Error; err != nil {
		t.Fatalf("backdate updated_at: %v", err)
	}

	api.refreshMetrics(context.Background())
	if got := api.metrics.NodesOfflineOver5m.Value(); got != 2 {
		t.Fatalf("nodes_offline_over_5m = %v, want 2", got)
	}
	if got := api.metrics.AgentQueuedEvents.Value(); got != 9 {
		t.Fatalf("agent_queued_events = %v, want 9", got)
	}
	if got := api.metrics.DBPoolOpenConnections.Value(); got < 1 {
		t.Fatalf("db_pool_open_connections = %v, want >= 1", got)
	}

	// Mutate DB and call refreshMetrics within 5s TTL — must serve cached metrics.
	if err := db.Model(&store.Node{}).Where("name = ?", "online-1").Update("queued_events", 77).Error; err != nil {
		t.Fatalf("update queued_events: %v", err)
	}
	now = now.Add(3 * time.Second)
	api.refreshMetrics(context.Background())
	if got := api.metrics.AgentQueuedEvents.Value(); got != 9 {
		t.Fatalf("expected TTL cache to keep queued_events=9, got %v", got)
	}

	// Advance past 5s TTL — refresh executes and sees updated value.
	now = now.Add(3 * time.Second)
	api.refreshMetrics(context.Background())
	if got := api.metrics.AgentQueuedEvents.Value(); got != 77 {
		t.Fatalf("expected refreshed queued_events=77 after TTL, got %v", got)
	}

	// Verify /metrics HTTP handler renders the new families.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	api.metrics.Handler().ServeHTTP(rec, req)
	body := rec.Body.String()
	for _, want := range []string{
		"honeynet_db_pool_open_connections ",
		"honeynet_db_pool_in_use ",
		"honeynet_db_pool_idle ",
		"honeynet_db_pool_wait_count_total ",
		"honeynet_nodes_offline_over_5m 2",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q in /metrics output:\n%s", want, body)
		}
	}
	if runtime.GOOS == "linux" {
		if !strings.Contains(body, "honeynet_process_rss_bytes ") {
			t.Fatalf("expected honeynet_process_rss_bytes on linux:\n%s", body)
		}
	} else if strings.Contains(body, "honeynet_process_rss_bytes") {
		t.Fatalf("expected honeynet_process_rss_bytes omitted on %s:\n%s", runtime.GOOS, body)
	}
}

func TestWave13MetricsBackupStatusJSON(t *testing.T) {
	api, _ := newMetricsTestAPI(t)
	now := time.Date(2026, 12, 27, 13, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	statusPath := filepath.Join(dir, "backup-status.json")

	// Absent file omits both backup metrics cleanly.
	api.populateMetrics(context.Background(), api.metrics, now, statusPath)
	out := api.metrics.Render()
	if strings.Contains(out, "honeynet_backup_ok") || strings.Contains(out, "honeynet_backup_last_success_timestamp_seconds") {
		t.Fatalf("absent backup status should omit backup metrics:\n%s", out)
	}

	// Healthy backup status JSON matching backup-honeynet.sh schema.
	healthy := `{"status":"ok","last_attempt_epoch":1798370000,"last_success_epoch":1798370000,"db_proto":"tcp","error":""}`
	if err := os.WriteFile(statusPath, []byte(healthy), 0600); err != nil {
		t.Fatal(err)
	}
	api.populateMetrics(context.Background(), api.metrics, now, statusPath)
	if got := api.metrics.BackupOK.Value(); got != 1 {
		t.Fatalf("backup_ok = %v, want 1", got)
	}
	if got := api.metrics.BackupLastSuccessTimestampSeconds.Value(); got != 1798370000 {
		t.Fatalf("backup_last_success_timestamp_seconds = %v, want 1798370000", got)
	}

	// Failed status retains previous last_success_epoch and marks backup_ok=0.
	failed := `{"status":"failed","last_success_epoch":1798200000,"error":"mysqldump failed"}`
	if err := os.WriteFile(statusPath, []byte(failed), 0600); err != nil {
		t.Fatal(err)
	}
	api.populateMetrics(context.Background(), api.metrics, now, statusPath)
	if got := api.metrics.BackupOK.Value(); got != 0 {
		t.Fatalf("backup_ok = %v, want 0", got)
	}
	if got := api.metrics.BackupLastSuccessTimestampSeconds.Value(); got != 1798200000 {
		t.Fatalf("backup_last_success_timestamp_seconds = %v, want 1798200000", got)
	}

	// Corrupt JSON sets backup_ok=0 and clears timestamp cleanly.
	if err := os.WriteFile(statusPath, []byte("{corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	api.populateMetrics(context.Background(), api.metrics, now, statusPath)
	if got := api.metrics.BackupOK.Value(); got != 0 || api.metrics.BackupLastSuccessTimestampSeconds.IsSet() {
		t.Fatalf("corrupt backup JSON: ok=%v tsSet=%v", got, api.metrics.BackupLastSuccessTimestampSeconds.IsSet())
	}

	// Symlink is ignored and clears previously populated metrics.
	realFile := filepath.Join(dir, "real.json")
	if err := os.WriteFile(realFile, []byte(healthy), 0600); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(statusPath)
	if err := os.Symlink(realFile, statusPath); err != nil {
		t.Fatal(err)
	}
	api.populateMetrics(context.Background(), api.metrics, now, statusPath)
	if api.metrics.BackupOK.IsSet() || api.metrics.BackupLastSuccessTimestampSeconds.IsSet() {
		t.Fatalf("symlink backup status must be ignored")
	}

	// Primary missing or symlinked falls back cleanly to a readable regular fallback path.
	fallbackPath := filepath.Join(dir, "fallback-backup-status.json")
	if err := os.WriteFile(fallbackPath, []byte(healthy), 0600); err != nil {
		t.Fatal(err)
	}
	api.populateMetrics(context.Background(), api.metrics, now, statusPath, fallbackPath)
	if got := api.metrics.BackupOK.Value(); got != 1 {
		t.Fatalf("fallback backup_ok = %v, want 1", got)
	}
	if got := api.metrics.BackupLastSuccessTimestampSeconds.Value(); got != 1798370000 {
		t.Fatalf("fallback backup_last_success_timestamp_seconds = %v, want 1798370000", got)
	}
	api.populateMetrics(context.Background(), api.metrics, now, filepath.Join(dir, "absent.json"), fallbackPath)
	if got := api.metrics.BackupOK.Value(); got != 1 {
		t.Fatalf("absent-primary fallback backup_ok = %v, want 1", got)
	}
}

func TestWave13MetricsTLSCertExpiryAndBGPStaleLabels(t *testing.T) {
	now := time.Date(2026, 12, 27, 13, 0, 0, 0, time.UTC)
	pkiDir := t.TempDir()
	writeSelfSignedCertPEM(t, filepath.Join(pkiDir, "ca.crt"), now.Add(-time.Hour), now.Add(365*24*time.Hour))
	writeSelfSignedCertPEM(t, filepath.Join(pkiDir, "server.crt"), now.Add(-time.Hour), now.Add(30*24*time.Hour))
	writeSelfSignedCertPEM(t, filepath.Join(pkiDir, "console-acme", "public.pem"), now.Add(-time.Hour), now.Add(5*24*time.Hour))

	api := &API{
		cfg:     config.Config{PKIDir: pkiDir},
		metrics: observability.NewRegistry(),
	}
	api.metrics.BGPPeersState.Set("connect", 4)
	api.metrics.BGPPeersState.Set("established", 1)
	api.metrics.BGPPeersState.Replace(map[string]float64{"established": 2})

	api.populateMetrics(context.Background(), api.metrics, now, "")
	out := api.metrics.Render()
	if strings.Contains(out, `state="connect"`) {
		t.Fatalf("stale BGP label leaked:\n%s", out)
	}
	if !strings.Contains(out, `honeynet_bgp_peers_state{state="established"} 2`) {
		t.Fatalf("missing current BGP label:\n%s", out)
	}
	checkDays := func(label string, want float64) {
		t.Helper()
		got := api.metrics.TLSCertExpiryDays.WithLabel(label).Value()
		if math.Abs(got-want) > 0.01 {
			t.Fatalf("cert %q expiry days = %v, want %v", label, got, want)
		}
	}
	checkDays("ca", 365)
	checkDays("server", 30)
	checkDays("public", 5)

	// Removing public.pem falls back to consoleStatus callback when present.
	_ = os.Remove(filepath.Join(pkiDir, "console-acme", "public.pem"))
	fallbackExp := now.Add(12 * 24 * time.Hour)
	api.consoleStatus = func() consolecert.Status { return consolecert.Status{State: "ready", Trusted: true, Expires: &fallbackExp} }
	api.populateMetrics(context.Background(), api.metrics, now, "")
	checkDays("public", 12)

	// Removing callback omits the public label cleanly while keeping ca/server.
	api.consoleStatus = nil
	api.populateMetrics(context.Background(), api.metrics, now, "")
	out = api.metrics.Render()
	if strings.Contains(out, `cert="public"`) {
		t.Fatalf("missing public cert should omit label:\n%s", out)
	}
	if !strings.Contains(out, `cert="ca"`) || !strings.Contains(out, `cert="server"`) {
		t.Fatalf("expected ca and server cert labels:\n%s", out)
	}
}
