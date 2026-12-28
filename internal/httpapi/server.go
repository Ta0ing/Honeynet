package httpapi

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/agent/tunnel"
	"github.com/honeynet/honeynet/internal/agentupdate"
	aimodule "github.com/honeynet/honeynet/internal/ai"
	"github.com/honeynet/honeynet/internal/alerting"
	"github.com/honeynet/honeynet/internal/analytics"
	"github.com/honeynet/honeynet/internal/config"
	"github.com/honeynet/honeynet/internal/consolecert"
	"github.com/honeynet/honeynet/internal/correlation"
	"github.com/honeynet/honeynet/internal/cryptoenv"
	"github.com/honeynet/honeynet/internal/geoip"
	"github.com/honeynet/honeynet/internal/ingest"
	"github.com/honeynet/honeynet/internal/nodepki"
	"github.com/honeynet/honeynet/internal/observability"
	"github.com/honeynet/honeynet/internal/steering"
	steeringbgp "github.com/honeynet/honeynet/internal/steering/bgp"
	"github.com/honeynet/honeynet/internal/store"
	"github.com/honeynet/honeynet/internal/threatintel"
	"github.com/honeynet/honeynet/internal/vault"
	"gorm.io/gorm"
)

type API struct {
	cfg           config.Config
	db            *gorm.DB
	tokens        *TokenManager
	hub           *Hub
	agents        *AgentGateway
	alerts        *alerting.Dispatcher
	steering      *steering.Dispatcher
	pki           *nodepki.Authority
	updateSigner  *agentupdate.Signer
	upgrades      *UpgradeManager
	geoIP         eventGeoResolver
	threatIntel   *threatintel.Manager
	detection     *detectionRuntime
	ai            *aimodule.Runtime
	piLocal       *aimodule.Runtime
	aiSettings    *aimodule.SettingsStore
	aiAgent       *aimodule.Agent
	analytics     analytics.Store
	analyticsCfg  config.AnalyticsConfig
	loginLimiter     *loginAttemptLimiter
	authAuditLimiter *authAuditRateLimiter
	dataKey          [32]byte
	dataKeySet       bool
	consoleStatus    func() consolecert.Status
	canary        *canaryRuntime
	canaryInit    sync.Once
	bgp           *steeringbgp.Manager
	bgpInit       sync.Once
	vault         *vault.Vault
	vaultBackend  vault.BlobBackend
	metrics         *observability.Registry
	ingestPipeline  *ingest.Pipeline
	managedShutdown bool
	stopBg          context.CancelFunc
	shutdownOnce    sync.Once
	shutdownErr     error
	mcpLimiter      *mcpRateLimiter
	corrMu          sync.Mutex
	corrEngine      *correlation.Engine
	pendingEvicted  []correlation.EpisodeSnapshot
	preCorrMu       sync.Mutex
	preCorrByEvent  map[string]any
	tunnelMu        sync.Mutex
	tunnelBroker  *tunnel.BrokerBridge
	brokerWaiters map[string]*brokerWaiter
	ha            *HACoordinator
	webBundleDir  string
}

type eventGeoResolver interface {
	Lookup(string) (geoip.Result, error)
}

type Runtime struct {
	Console *gin.Engine
	Agent   *gin.Engine
	api     *API
}

// Shutdown stops background workers, drains the WAL ingest pipeline, closes
// BGP sessions, and closes the underlying SQL connection pool.
func (r Runtime) Shutdown(ctx context.Context) error {
	if r.api == nil {
		return nil
	}
	return r.api.Shutdown(ctx)
}

func (a *API) Shutdown(ctx context.Context) error {
	if a == nil {
		return nil
	}
	a.shutdownOnce.Do(func() {
		if ctx == nil {
			ctx = context.Background()
		}
		if a.stopBg != nil {
			a.stopBg()
		}
		var errs []error
		if a.ingestPipeline != nil {
			if err := a.ingestPipeline.Drain(ctx); err != nil {
				errs = append(errs, err)
			}
		}
		if a.bgp != nil {
			a.bgp.Close()
		}
		if a.db != nil {
			if sqlDB, err := a.db.DB(); err == nil && sqlDB != nil {
				if err := sqlDB.Close(); err != nil {
					errs = append(errs, err)
				}
			}
		}
		a.shutdownErr = errors.Join(errs...)
	})
	return a.shutdownErr
}

func New(cfg config.Config, db *gorm.DB) *gin.Engine {
	return NewWithContext(context.Background(), cfg, db)
}

func NewWithContext(ctx context.Context, cfg config.Config, db *gorm.DB) *gin.Engine {
	authority, err := nodepki.LoadOrCreate(cfg.PKIDir, cfg.AgentTLSNames, cfg.AgentCertValidity)
	if err != nil {
		panic(fmt.Sprintf("initialize node PKI: %v", err))
	}
	return NewRuntime(ctx, cfg, db, authority).Console
}

func NewRuntime(ctx context.Context, cfg config.Config, db *gorm.DB, authority *nodepki.Authority) Runtime {
	return NewRuntimeWithAnalytics(ctx, cfg, db, authority, nil, config.DefaultAnalyticsConfig(), nil)
}

func NewRuntimeWithAnalytics(ctx context.Context, cfg config.Config, db *gorm.DB, authority *nodepki.Authority, eventStore analytics.Store, analyticsCfg config.AnalyticsConfig, certificates *consolecert.Manager) Runtime {
	bgCtx, stopBg := context.WithCancel(ctx)
	dispatcher := alerting.NewDispatcher(db, cfg.PublicURL)
	geoResolver, err := geoip.Open(cfg.IPIPDBPath, cfg.IPIPLanguage)
	if err != nil {
		panic(fmt.Sprintf("initialize IPIP geolocation: %v", err))
	}
	threatIntelManager, err := threatintel.NewManager(threatintel.Config{
		Enabled: cfg.ThreatIntelEnabled, DatabasePath: cfg.ThreatIntelDBPath,
		DownloadURL: cfg.ThreatIntelDownloadURL, ArchivePassword: cfg.ThreatIntelArchivePassword,
		UpdateInterval: cfg.ThreatIntelUpdateInterval,
	})
	if err != nil {
		panic(fmt.Sprintf("initialize threat intelligence database: %v", err))
	}
	threatIntelManager.Start(bgCtx)
	signer, err := agentupdate.LoadOrCreateSigner(cfg.PKIDir)
	if err != nil {
		panic(fmt.Sprintf("initialize Agent update signer: %v", err))
	}
	masterKEK, err := cfg.EnvelopeMasterKey()
	if err != nil {
		panic(fmt.Sprintf("initialize envelope master key: %v", err))
	}
	dbSecretsKey, err := cryptoenv.DeriveKey(masterKEK, cryptoenv.DomainDBSecrets)
	if err != nil {
		panic(fmt.Sprintf("derive db secrets key: %v", err))
	}
	aiSettingsKey, err := cryptoenv.DeriveKey(masterKEK, cryptoenv.DomainAISettings)
	if err != nil {
		panic(fmt.Sprintf("derive AI settings key: %v", err))
	}
	aiSettings, err := aimodule.NewSettingsStoreWithKey(db, aiSettingsKey, cfg.JWTSecret)
	if err != nil {
		panic(fmt.Sprintf("initialize AI settings store: %v", err))
	}
	storedAISettings, err := aiSettings.LoadOrCreate(ctx, aimodule.Config{Enabled: cfg.AIEnabled, Provider: cfg.AIProvider, BaseURL: cfg.AIBaseURL, APIKey: cfg.AIAPIKey, Model: cfg.AIModel, Timeout: cfg.AITimeout, SendRawPacket: cfg.AISendRawPacket})
	if err != nil {
		panic(fmt.Sprintf("load AI settings: %v", err))
	}
	aiRuntime, err := aimodule.NewRuntime(storedAISettings.Config)
	if err != nil {
		panic(fmt.Sprintf("initialize AI runtime: %v", err))
	}
	var eventGeoIP eventGeoResolver
	if geoResolver != nil {
		eventGeoIP = geoResolver
	}
	api := &API{cfg: cfg, db: db, tokens: NewTokenManager(cfg.JWTSecret, cfg.JWTExpires).WithUserStore(db), hub: NewHub(), alerts: dispatcher, pki: authority, updateSigner: signer, geoIP: eventGeoIP, threatIntel: threatIntelManager, detection: &detectionRuntime{}, ai: aiRuntime, aiSettings: aiSettings, analytics: eventStore, analyticsCfg: analyticsCfg, loginLimiter: newLoginAttemptLimiter(), authAuditLimiter: newAuthAuditRateLimiter(), dataKey: dbSecretsKey, dataKeySet: true, mcpLimiter: newMCPRateLimiter(), managedShutdown: true, stopBg: stopBg, metrics: observability.NewRegistry()}
	dispatcher.SetConfigDecryptor(api.decryptAlertChannelConfig)
	if v, backend, vErr := initVault(cfg); vErr != nil {
		log.Printf("artifact vault disabled: %v", vErr)
	} else {
		api.vault = v
		api.vaultBackend = backend
		if v != nil {
			api.metrics.VaultQuotaBytes.Set(float64(cfg.VaultQuotaBytes))
		}
	}
	if certificates != nil {
		api.consoleStatus = certificates.Status
	}
	if api.piLocal, err = localBriefingProvider(cfg); err != nil {
		log.Printf("local Pi model disabled: %v", err)
	}
	api.aiAgent, err = api.newAIAgent()
	if err != nil {
		panic(fmt.Sprintf("initialize AI Agent runtime: %v", err))
	}
	api.ha = NewHACoordinator(db, cfg.ServerID, cfg.Addr, api.hub, nil)
	api.hub.SetBroadcastHook(func(topic string, payload any) {
		_ = api.ha.AppendBroadcast(context.Background(), topic, payload)
	})
	api.agents = NewAgentGatewayWithServerID(db, api.hub, api.ha.ServerID())
	api.agents.ha = api.ha
	api.ha.agents = api.agents
	api.agents.SetUpdateTrust(signer.PublicKey(), signer.KeyID())
	api.steering = steering.NewDispatcher(db, api.resolveSteeringEndpoint)
	api.steering.SetOnUpdate(api.onSteeringDeliveryUpdated)
	api.steering.SetLeaderCheck(func() bool {
		return api.ha == nil || api.ha.IsLeader(haLeaseKeyWebhooks)
	})
	api.alerts.SetLeaderCheck(func() bool {
		return api.ha == nil || api.ha.IsLeader(haLeaseKeyWebhooks)
	})
	api.ha.SetLeaseSweeper(api.sweepExpiredLeases)
	api.agents.protectedResolver = func(tx *gorm.DB, domainID string) []string {
		guard, _, gErr := api.buildDomainProtectedSet(tx, domainID, "")
		if gErr != nil || guard == nil {
			return nil
		}
		return guard.ProtectedCIDRStrings()
	}
	api.agents.onConflictRollback = api.enqueueConflictRollback
	api.agents.wakeSteering = func() {
		if api.steering != nil {
			api.steering.Notify()
		}
	}
	api.agents.onBGPReconcile = func(domainID string) {
		if api.ha != nil && !api.ha.IsLeader(haLeaseKeyBGP) {
			return
		}
		api.reconcileDomainBGPPeers(domainID)
	}
	api.agents.decryptTractionConfig = api.decryptTractionConfigBytes
	api.ensureBGPManager()
	api.upgrades = NewUpgradeManager(db, cfg, signer, api.agents, api.hub)
	api.upgrades.isLeader = func() bool {
		return api.ha == nil || api.ha.IsLeader(haLeaseKeyUpgrades)
	}
	api.agents.SetUpgradeManager(api.upgrades)
	api.ha.Start(bgCtx,
		func(isLeader bool) {
			if isLeader {
				api.startBGP(bgCtx)
				return
			}
			if api.bgp != nil {
				for peerID := range api.bgp.AllStatuses() {
					api.bgp.RemovePeer(peerID)
				}
			}
		},
		nil,
	)
	api.alerts.Start(bgCtx)
	api.steering.Start(bgCtx)
	api.upgrades.Start(bgCtx)
	if err := api.initIngestPipeline(bgCtx); err != nil {
		log.Printf("ingest WAL pipeline disabled (falling back to synchronous ingest): %v", err)
	}
	if report, err := api.importConfiguredDetectionRules(); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			log.Printf("detection rule import skipped: %v", err)
		}
	} else if report.Created+report.Updated > 0 {
		log.Printf("detection rules ready: %d created, %d updated, %d pending review", report.Created, report.Updated, report.Pending)
	}
	if err := api.refreshDetectionMatcher(); err != nil {
		panic(fmt.Sprintf("initialize detection matcher: %v", err))
	}
	if geoResolver != nil && eventStore == nil {
		log.Printf("IPIP geolocation enabled: %s (build %s, languages %s)", geoResolver.Path(), geoResolver.BuildTime().Format(time.RFC3339), strings.Join(geoResolver.Languages(), ","))
		go func() {
			defer recoverBackground("backfillEventGeo")
			api.backfillEventGeo(bgCtx)
		}()
	}
	go func() {
		defer recoverBackground("monitorFollowups")
		api.monitorFollowups(bgCtx)
	}()
	go func() {
		defer recoverBackground("reportScheduler")
		api.runReportScheduler(bgCtx)
	}()
	return Runtime{Console: api.consoleRouter(), Agent: api.agentRouter(), api: api}
}

func ok(c *gin.Context, data any)      { c.JSON(http.StatusOK, gin.H{"data": data}) }
func created(c *gin.Context, data any) { c.JSON(http.StatusCreated, gin.H{"data": data}) }
func okEmpty(c *gin.Context)           { ok(c, gin.H{"success": true}) }
func fail(c *gin.Context, status int, code, message string) {
	c.JSON(status, gin.H{"code": code, "message": message, "request_id": c.GetString("request_id")})
}

func page(c *gin.Context) (int, int) {
	p, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	s, _ := strconv.Atoi(c.DefaultQuery("page_size", "20"))
	if p < 1 {
		p = 1
	}
	if s < 1 {
		s = 20
	}
	if s > 200 {
		s = 200
	}
	return p, s
}

func pageResult(items any, total int64, p, s int) gin.H {
	return gin.H{"items": items, "total": total, "page": p, "page_size": s}
}

// A failed lookup must not turn a focused inspection into an empty inventory.
func loadAssetPage[T any](q *gorm.DB, items *[]T, p, size int) (int64, error) {
	var total int64
	if err := q.Count(&total).Error; err != nil {
		return 0, err
	}
	if int64(p-1) > total/int64(size) {
		*items = []T{}
		return total, nil
	}
	return total, q.Order("created_at DESC, id DESC").Offset((p - 1) * size).Limit(size).Find(items).Error
}

func (a *API) envelopeKey() ([32]byte, bool) {
	if a == nil {
		return [32]byte{}, false
	}
	if a.dataKeySet {
		return a.dataKey, true
	}
	master, err := a.cfg.EnvelopeMasterKey()
	if err != nil || len(master) == 0 {
		return [32]byte{}, false
	}
	derived, err := cryptoenv.DeriveKey(master, cryptoenv.DomainDBSecrets)
	if err != nil {
		return [32]byte{}, false
	}
	return derived, true
}

func (a *API) health(c *gin.Context) {
	sqlDB, err := a.db.DB()
	if err != nil {
		fail(c, 503, "DATABASE_UNAVAILABLE", "数据库连接异常")
		return
	}
	pingCtx, cancel := context.WithTimeout(c.Request.Context(), 2*time.Second)
	defer cancel()
	if sqlDB.PingContext(pingCtx) != nil {
		fail(c, 503, "DATABASE_UNAVAILABLE", "数据库连接异常")
		return
	}
	analyticsStatus := a.currentAnalyticsStatus(c.Request.Context())
	if a.analytics != nil && !analyticsStatus["healthy"].(bool) {
		fail(c, 503, "ANALYTICS_UNAVAILABLE", "安全分析引擎连接或数据结构异常")
		return
	}
	result := gin.H{"status": "ok", "time": time.Now(), "version": a.cfg.Version, "ipv6_capable": true, "mysql": gin.H{"healthy": true, "role": "business"}, "analytics": analyticsStatus}
	if a.consoleStatus != nil {
		result["public_tls"] = a.consoleStatus()
	}
	ok(c, result)
}

func (a *API) currentAnalyticsStatus(ctx context.Context) gin.H {
	if a.analytics == nil {
		return gin.H{"enabled": false, "healthy": false, "driver": "compatibility", "role": "security-analytics", "mode": "compatibility"}
	}
	status := a.analytics.Status(ctx)
	result := gin.H{
		"enabled": status.Enabled, "healthy": status.Healthy, "driver": "security-analytics",
		"role": "security-analytics", "mode": "primary", "database": a.analyticsCfg.Database,
		"table": a.analyticsCfg.Table, "schema_version": status.SchemaVersion,
	}
	if status.Database != "" {
		result["database"] = status.Database
	}
	if status.Table != "" {
		result["table"] = status.Table
	}
	if version := publicAnalyticsVersion(status.ServerVersion); version != "" {
		result["server_version"] = version
	}
	if status.LastWriteAt != nil {
		result["last_write_at"] = status.LastWriteAt
	}
	if status.Error != "" {
		// Repository status errors are intentionally generic and never include a
		// DSN. Preserve the distinction between connectivity and schema drift so
		// operators can take the correct recovery action from the console.
		result["error"] = status.Error
	}
	return result
}

// publicAnalyticsVersion keeps implementation-specific product and host names
// out of the management API while retaining the numeric version operators need
// for compatibility checks. Unknown formats are intentionally omitted rather
// than reflecting an arbitrary backend banner into the console.
func publicAnalyticsVersion(value string) string {
	const marker = "server version "
	lower := strings.ToLower(strings.TrimSpace(value))
	index := strings.Index(lower, marker)
	if index < 0 {
		return ""
	}
	fields := strings.Fields(value[index+len(marker):])
	if len(fields) == 0 {
		return ""
	}
	candidate := strings.Trim(fields[0], " ,;()[]")
	for _, character := range candidate {
		if (character < '0' || character > '9') && character != '.' && character != '-' {
			return ""
		}
	}
	return candidate
}

func (a *API) analyticsStatus(c *gin.Context) {
	result := a.currentAnalyticsStatus(c.Request.Context())
	mysqlStatus := gin.H{"healthy": false, "role": "business", "engine": "mysql"}
	if sqlDB, err := a.db.DB(); err == nil && sqlDB.PingContext(c.Request.Context()) == nil {
		mysqlStatus["healthy"] = true
	}
	result["mysql"] = mysqlStatus
	ok(c, result)
}

func (a *API) eventLocation(address, fallbackGeo, fallbackASN string) (string, string) {
	location, asn := strings.TrimSpace(fallbackGeo), strings.TrimSpace(fallbackASN)
	if a.geoIP == nil || strings.TrimSpace(address) == "" {
		return location, asn
	}
	resolved, err := a.geoIP.Lookup(address)
	if err != nil || resolved.Geo == "" {
		return location, asn
	}
	if resolved.Internal {
		return resolved.Geo, ""
	}
	location = resolved.Geo
	if resolved.ASN != "" {
		asn = resolved.ASN
	}
	return location, asn
}

func (a *API) backfillEventGeo(ctx context.Context) {
	const batchSize = 250
	var cursorTime time.Time
	cursorID := ""
	updated := int64(0)
	for {
		if ctx.Err() != nil {
			return
		}
		var events []store.AttackEvent
		query := a.db.WithContext(ctx).Where("src_ip <> '' AND (geo = '' OR geo IS NULL)")
		if !cursorTime.IsZero() {
			query = query.Where("created_at > ? OR (created_at = ? AND event_id > ?)", cursorTime, cursorTime, cursorID)
		}
		result := query.Order("created_at ASC").Order("event_id ASC").Limit(batchSize).Find(&events)
		if result.Error != nil {
			if ctx.Err() == nil {
				log.Printf("IPIP historical event backfill stopped: %v", result.Error)
			}
			return
		}
		if len(events) == 0 {
			break
		}
		for _, event := range events {
			location, asn := a.eventLocation(event.SrcIP, "", event.ASN)
			if location == "" {
				continue
			}
			values := map[string]any{"geo": location}
			if event.ASN == "" && asn != "" {
				values["asn"] = asn
			}
			write := a.db.WithContext(ctx).Model(&store.AttackEvent{}).
				Where("event_id = ? AND (geo = '' OR geo IS NULL)", event.EventID).Updates(values)
			if write.Error == nil {
				updated += write.RowsAffected
			}
		}
		last := events[len(events)-1]
		cursorTime, cursorID = last.CreatedAt, last.EventID
		if len(events) < batchSize {
			break
		}
	}
	if updated > 0 {
		log.Printf("IPIP geolocation backfilled %d historical events", updated)
	}
}
