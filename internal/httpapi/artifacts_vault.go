package httpapi

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/config"
	"github.com/honeynet/honeynet/internal/observability"
	"github.com/honeynet/honeynet/internal/store"
	"github.com/honeynet/honeynet/internal/vault"
	"gorm.io/datatypes"
)

func initVault(cfg config.Config) (*vault.Vault, vault.BlobBackend, error) {
	if strings.TrimSpace(cfg.VaultDir) == "" {
		return nil, nil, nil
	}
	backend, err := vault.NewLocalFSBackend(cfg.VaultDir)
	if err != nil {
		return nil, nil, err
	}
	keyPath := filepath.Join(cfg.VaultDir, "master.key")
	key, err := vault.LoadOrCreateKey(keyPath)
	if err != nil {
		return nil, nil, err
	}
	v, err := vault.New(vault.Config{
		RootDir:       cfg.VaultDir,
		MasterKey:     key,
		MaxVaultBytes: cfg.VaultQuotaBytes,
		Backend:       backend,
	})
	if err != nil {
		return nil, nil, err
	}
	return v, backend, nil
}

const (
	defaultMetricsRefreshTTL       = 5 * time.Second
	defaultBackupStatusPublicPath  = "/var/lib/honeynet/backup-status.json"
	defaultBackupStatusPath        = "/var/backups/honeynet/backup-status.json"
	maxCertMetricsFileBytes        = 1 << 20
	maxBackupStatusFileBytes       = 64 << 10
)

func (a *API) ensureMetrics() *observability.Registry {
	if a.metrics == nil {
		a.metrics = observability.NewRegistry()
	}
	return a.metrics
}

func (a *API) refreshMetrics(ctx context.Context) {
	reg := a.ensureMetrics()
	reg.RefreshWithTTL(defaultMetricsRefreshTTL, func(now time.Time) {
		a.populateMetrics(ctx, reg, now, defaultBackupStatusPublicPath, defaultBackupStatusPath)
	})
}

func (a *API) populateMetrics(ctx context.Context, reg *observability.Registry, now time.Time, backupStatusPaths ...string) {
	if a.ingestPipeline != nil {
		st := a.ingestPipeline.Stats()
		reg.IngestWALUsedBytes.Set(float64(st.WAL.UnconsumedBytes))
		reg.IngestWALCapacityBytes.Set(float64(st.WAL.MaxTotalBytes))
	}
	if a.vault != nil {
		vst := a.vault.Stats(ctx)
		reg.VaultUsedBytes.Set(float64(vst.UsedBytes))
		reg.VaultQuotaBytes.Set(float64(vst.QuotaBytes))
	}
	if a.db != nil {
		if sqlDB, err := a.db.DB(); err == nil && sqlDB != nil {
			st := sqlDB.Stats()
			reg.DBPoolOpenConnections.Set(float64(st.OpenConnections))
			reg.DBPoolInUse.Set(float64(st.InUse))
			reg.DBPoolIdle.Set(float64(st.Idle))
			if st.WaitCount > 0 {
				reg.DBPoolWaitCountTotal.Set(uint64(st.WaitCount))
			} else {
				reg.DBPoolWaitCountTotal.Set(0)
			}
		}
		db := a.db.WithContext(ctx)
		if dbHasTable(db, &store.AttackEpisode{}) {
			type stageCount struct {
				Stage string
				Cnt   int64
			}
			var rows []stageCount
			if err := db.Model(&store.AttackEpisode{}).
				Select("stage, COUNT(*) AS cnt").
				Where("status = ?", "active").
				Group("stage").Scan(&rows).Error; err == nil {
				for _, s := range []string{"recon", "probing", "credential_access", "lateral_pivot", "payload_staging"} {
					reg.EpisodesActive.Set(s, 0)
				}
				var totalEps int64
				for _, r := range rows {
					reg.EpisodesActive.Set(r.Stage, float64(r.Cnt))
					totalEps += r.Cnt
				}
				var sumEvents int64
				_ = db.Model(&store.AttackEpisode{}).Where("status = ?", "active").Select("COALESCE(SUM(raw_event_count), 0)").Scan(&sumEvents).Error
				if totalEps > 0 {
					reg.SignalConvergenceRatio.Set(float64(sumEvents) / float64(totalEps))
				} else {
					reg.SignalConvergenceRatio.Set(0)
				}
			}
		}
		if dbHasTable(db, &store.DarkIPLease{}) {
			var activeDark int64
			if err := db.Model(&store.DarkIPLease{}).Where("active_slot IS NOT NULL").Count(&activeDark).Error; err == nil {
				reg.DarkIPLeasesActive.Set(float64(activeDark))
			}
		}
		if dbHasTable(db, &store.Node{}) {
			var totalQueued int64
			if err := db.Model(&store.Node{}).
				Where("status IN ?", []string{"online", "degraded"}).
				Select("COALESCE(SUM(queued_events), 0)").Scan(&totalQueued).Error; err == nil {
				reg.SetAgentQueuedEvents(int(totalQueued))
			}
			cutoff := now.Add(-5 * time.Minute)
			var offlineOver5m int64
			if err := db.Model(&store.Node{}).
				Where("status = ? AND ((last_heartbeat_at IS NOT NULL AND last_heartbeat_at < ?) OR (last_heartbeat_at IS NULL AND updated_at < ?))", "offline", cutoff, cutoff).
				Count(&offlineOver5m).Error; err == nil {
				reg.NodesOfflineOver5m.Set(float64(offlineOver5m))
			}
		}
		if dbHasTable(db, &store.ResponseLease{}) {
			type actionCount struct {
				Action string
				Cnt    int64
			}
			var rows []actionCount
			if err := db.Model(&store.ResponseLease{}).
				Select("action, COUNT(*) AS cnt").
				Where("active_slot IS NOT NULL").
				Group("action").Scan(&rows).Error; err == nil {
				for _, act := range []string{"block_ingress", "rate_limit", "capture_pcap"} {
					reg.ResponseLeasesActive.Set(act, 0)
				}
				for _, r := range rows {
					reg.ResponseLeasesActive.Set(r.Action, float64(r.Cnt))
				}
			}
		}
	}
	if a.bgp != nil {
		stateCounts := map[string]float64{}
		announced := 0
		for _, snap := range a.bgp.AllStatuses() {
			stateCounts[snap.SessionState]++
			announced += snap.AnnouncedCount
		}
		reg.BGPPeersState.Replace(stateCounts)
		reg.BGPAnnouncedPrefixes.Set(float64(announced))
	}
	a.refreshTLSCertMetrics(reg, now)
	if rss, ok := observability.ReadProcessRSSBytes(); ok {
		reg.ProcessRSSBytes.Set(float64(rss))
	} else {
		reg.ProcessRSSBytes.Clear()
	}
	refreshBackupMetrics(reg, backupStatusPaths...)
}

func (a *API) refreshTLSCertMetrics(reg *observability.Registry, now time.Time) {
	days := make(map[string]float64, 3)
	pkiDir := strings.TrimSpace(a.cfg.PKIDir)
	if pkiDir != "" {
		if d, ok := readCertExpiryDays(filepath.Join(pkiDir, "server.crt"), now); ok {
			days["server"] = d
		}
		if d, ok := readCertExpiryDays(filepath.Join(pkiDir, "ca.crt"), now); ok {
			days["ca"] = d
		}
	}
	publicCertPath := strings.TrimSpace(a.cfg.TLSCertFile)
	if publicCertPath == "" && pkiDir != "" {
		publicCertPath = filepath.Join(pkiDir, "console-acme", "public.pem")
	}
	if publicCertPath != "" {
		if d, ok := readCertExpiryDays(publicCertPath, now); ok {
			days["public"] = d
		}
	}
	if _, hasPublic := days["public"]; !hasPublic && a.consoleStatus != nil {
		if st := a.consoleStatus(); st.Expires != nil {
			days["public"] = st.Expires.Sub(now).Hours() / 24
		}
	}
	reg.TLSCertExpiryDays.Replace(days)
}

func readCertExpiryDays(path string, now time.Time) (float64, bool) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxCertMetricsFileBytes {
		return 0, false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	rest := data
	for len(rest) > 0 {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = next
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, parseErr := x509.ParseCertificate(block.Bytes)
		if parseErr != nil {
			continue
		}
		return cert.NotAfter.Sub(now).Hours() / 24, true
	}
	return 0, false
}

type backupStatusPayload struct {
	Status           string `json:"status"`
	LastSuccessEpoch *int64 `json:"last_success_epoch"`
}

func refreshBackupMetrics(reg *observability.Registry, paths ...string) {
	var data []byte
	for _, path := range paths {
		p := strings.TrimSpace(path)
		if p == "" {
			continue
		}
		info, err := os.Lstat(p)
		if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxBackupStatusFileBytes {
			continue
		}
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		data = b
		break
	}
	if len(data) == 0 {
		reg.BackupOK.Clear()
		reg.BackupLastSuccessTimestampSeconds.Clear()
		return
	}
	var payload backupStatusPayload
	if err := json.Unmarshal(data, &payload); err != nil {
		reg.BackupOK.Set(0)
		reg.BackupLastSuccessTimestampSeconds.Clear()
		return
	}
	if strings.EqualFold(strings.TrimSpace(payload.Status), "ok") {
		reg.BackupOK.Set(1)
	} else {
		reg.BackupOK.Set(0)
	}
	if payload.LastSuccessEpoch != nil && *payload.LastSuccessEpoch >= 0 {
		reg.BackupLastSuccessTimestampSeconds.Set(float64(*payload.LastSuccessEpoch))
	} else {
		reg.BackupLastSuccessTimestampSeconds.Clear()
	}
}

func (a *API) metricsGinHandler() gin.HandlerFunc {
	return func(c *gin.Context) {
		mw := observability.MetricsMiddleware(a.cfg.MetricsToken)
		handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			a.refreshMetrics(r.Context())
			a.ensureMetrics().Handler().ServeHTTP(w, r)
		}))
		handler.ServeHTTP(c.Writer, c.Request)
		c.Abort()
	}
}

// headAgentArtifact serves HEAD /agent/v1/artifacts/:sha256 for zero-byte CAS deduplication.
func (a *API) headAgentArtifact(c *gin.Context) {
	if a.vault == nil {
		c.Status(http.StatusServiceUnavailable)
		return
	}
	sha, err := vault.ValidateSHA256(c.Param("sha256"))
	if err != nil {
		c.Status(http.StatusBadRequest)
		return
	}
	exists, err := a.vault.Exists(c.Request.Context(), sha)
	if err != nil {
		c.Status(http.StatusInternalServerError)
		return
	}
	if !exists {
		c.Status(http.StatusNotFound)
		return
	}
	c.Header("X-Artifact-SHA256", sha)
	c.Header("X-Artifact-Deduped", "true")
	c.Status(http.StatusOK)
}

// putAgentArtifact serves PUT /agent/v1/artifacts/:sha256 streaming into HNVAULT1.
func (a *API) putAgentArtifact(c *gin.Context) {
	if nodeVal, ok := c.Get("agent.node"); ok {
		if node, isNode := nodeVal.(store.Node); isNode && a.isNodeQuarantined(node) {
			fail(c, http.StatusForbidden, "NODE_QUARANTINED", "节点处于安全隔离状态，禁止上传样本")
			return
		}
	}
	if a.vault == nil {
		fail(c, http.StatusServiceUnavailable, "VAULT_UNAVAILABLE", "样本保险柜尚未启用")
		return
	}
	sha, err := vault.ValidateSHA256(c.Param("sha256"))
	if err != nil {
		fail(c, http.StatusBadRequest, "INVALID_SHA256", "artifact sha256 必须为 64 位十六进制摘要")
		return
	}
	kind, err := vault.ValidateKind(c.GetHeader("X-Artifact-Kind"))
	if err != nil {
		fail(c, http.StatusBadRequest, "INVALID_ARTIFACT_KIND", "X-Artifact-Kind 仅支持 malware_sample/sample 或 pcap_slice/pcap")
		return
	}
	var declaredSize int64
	if rawSize := strings.TrimSpace(c.GetHeader("X-Artifact-Size")); rawSize != "" {
		parsed, parseErr := strconv.ParseInt(rawSize, 10, 64)
		if parseErr != nil || parsed < 0 {
			fail(c, http.StatusBadRequest, "INVALID_ARTIFACT_SIZE", "X-Artifact-Size 必须为非负整数")
			return
		}
		declaredSize = parsed
	}
	nodeID := ""
	if nodeVal, ok := c.Get("agent.node"); ok {
		if node, isNode := nodeVal.(store.Node); isNode {
			nodeID = node.ID
		}
	}
	eventID := clampVARCHAR(strings.TrimSpace(c.GetHeader("X-Source-Event-ID")), 64)
	meta := vault.ObjectHeader{
		ArtifactKind:   kind,
		OriginalSHA256: sha,
		OriginalSize:   declaredSize,
		FirstNodeID:    nodeID,
		FirstEventID:   eventID,
		CapturedAtUnix: time.Now().UTC().Unix(),
	}
	maxBody := vault.DefaultMaxObjectSize + 1
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxBody)
	hdr, deduped, err := a.vault.PutStream(c.Request.Context(), meta, c.Request.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		switch {
		case errors.Is(err, vault.ErrQuotaExceeded):
			fail(c, http.StatusInsufficientStorage, "VAULT_QUOTA_EXCEEDED", "样本保险柜配额或可用磁盘空间不足")
		case errors.Is(err, vault.ErrObjectTooLarge), errors.As(err, &maxErr):
			fail(c, http.StatusRequestEntityTooLarge, "ARTIFACT_TOO_LARGE", "样本超过单对象大小上限")
		case errors.Is(err, vault.ErrDigestMismatch):
			fail(c, http.StatusBadRequest, "ARTIFACT_DIGEST_MISMATCH", "样本 SHA-256 与声明摘要不一致")
		case errors.Is(err, vault.ErrSizeMismatch):
			fail(c, http.StatusBadRequest, "ARTIFACT_SIZE_MISMATCH", "样本字节长度与声明不一致")
		case errors.Is(err, vault.ErrInvalidKind), errors.Is(err, vault.ErrInvalidSHA256):
			fail(c, http.StatusBadRequest, "INVALID_ARTIFACT", err.Error())
		default:
			fail(c, http.StatusInternalServerError, "VAULT_WRITE_FAILED", "样本写入保险柜失败")
		}
		return
	}
	vst := a.vault.Stats(c.Request.Context())
	reg := a.ensureMetrics()
	reg.VaultUsedBytes.Set(float64(vst.UsedBytes))
	reg.VaultQuotaBytes.Set(float64(vst.QuotaBytes))
	status := http.StatusCreated
	if deduped {
		status = http.StatusOK
	}
	c.JSON(status, gin.H{"data": gin.H{
		"sha256":  hdr.OriginalSHA256,
		"kind":    hdr.ArtifactKind,
		"size":    hdr.OriginalSize,
		"mime":    hdr.DetectedMIME,
		"deduped": deduped,
	}})
}

// downloadArtifact serves GET /api/v1/artifacts/:sha256/download (admin-only, audited).
func (a *API) downloadArtifact(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	if a.vault == nil {
		fail(c, http.StatusServiceUnavailable, "VAULT_UNAVAILABLE", "样本保险柜尚未启用")
		return
	}
	sha, err := vault.ValidateSHA256(c.Param("sha256"))
	if err != nil {
		fail(c, http.StatusBadRequest, "INVALID_SHA256", "样本 SHA-256 摘要格式无效")
		return
	}
	if c.Query("confirm_inert") != "1" {
		fail(c, http.StatusBadRequest, "CONFIRM_INERT_REQUIRED", "下载隔离样本必须显式携带 confirm_inert=1")
		return
	}
	format := strings.ToLower(strings.TrimSpace(c.DefaultQuery("format", "zip_infected")))
	if format != "zip_infected" && format != "hnv_raw" {
		fail(c, http.StatusBadRequest, "INVALID_FORMAT", "format 仅支持 zip_infected 或 hnv_raw")
		return
	}
	hdr, err := a.vault.InspectHeader(c.Request.Context(), sha)
	if err != nil {
		if errors.Is(err, vault.ErrObjectNotFound) {
			fail(c, http.StatusNotFound, "ARTIFACT_NOT_FOUND", "样本不存在")
			return
		}
		fail(c, http.StatusInternalServerError, "VAULT_READ_FAILED", "读取样本元数据失败")
		return
	}

	user := currentUser(c)
	detail, _ := json.Marshal(map[string]any{
		"request_id":    c.GetString("request_id"),
		"sha256":        sha,
		"format":        format,
		"kind":          hdr.ArtifactKind,
		"size":          hdr.OriginalSize,
		"confirm_inert": true,
	})
	if a.db != nil && dbHasTable(a.db, &store.AuditLog{}) {
		auditRow := store.AuditLog{
			Base:     store.NewBase(),
			UserID:   user.ID,
			Username: user.Username,
			Action:   "DOWNLOAD",
			Object:   "/api/v1/artifacts/:sha256/download",
			IP:       c.ClientIP(),
			Detail:   datatypes.JSON(detail),
		}
		if err := a.db.Create(&auditRow).Error; err != nil {
			fail(c, http.StatusInternalServerError, "AUDIT_FAILED", "样本下载审计写入失败，已中止下载")
			return
		}
	}

	// Mandatory inert download response headers.
	c.Header("Content-Security-Policy", "sandbox")
	c.Header("X-Content-Type-Options", "nosniff")
	c.Header("X-Artifact-SHA256", sha)

	if format == "hnv_raw" {
		if a.vaultBackend == nil {
			fail(c, http.StatusServiceUnavailable, "VAULT_UNAVAILABLE", "样本保险柜后端尚未启用")
			return
		}
		key, keyErr := vault.ObjectKey(sha)
		if keyErr != nil {
			fail(c, http.StatusBadRequest, "INVALID_SHA256", "样本 SHA-256 摘要格式无效")
			return
		}
		armored, openErr := a.vaultBackend.Open(c.Request.Context(), key)
		if openErr != nil {
			fail(c, http.StatusInternalServerError, "VAULT_READ_FAILED", "读取隔离样本失败")
			return
		}
		defer armored.Close()
		c.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.hnv"`, sha))
		c.Header("Content-Type", "application/octet-stream")
		c.Status(http.StatusOK)
		_, _ = io.Copy(c.Writer, armored)
		return
	}

	c.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.zip"`, sha))
	c.Header("Content-Type", "application/zip")
	c.Status(http.StatusOK)
	_, _ = a.vault.WriteInfectedZip(c.Request.Context(), sha, c.Writer)
}
