//go:build linux && upgrade_integration

package httpapi

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	agentconfig "github.com/honeynet/honeynet/internal/agent/config"
	"github.com/honeynet/honeynet/internal/agentupdate"
	"github.com/honeynet/honeynet/internal/analytics"
	"github.com/honeynet/honeynet/internal/analytics/clickhouse"
	"github.com/honeynet/honeynet/internal/config"
	"github.com/honeynet/honeynet/internal/detection"
	"github.com/honeynet/honeynet/internal/nodepki"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/datatypes"
	"gorm.io/driver/mysql"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// scripts/test-linux-upgrade.sh supplies two real Agent builds, the stable
// guard and an isolated database. Keep the production observation deadlines.
func TestLinuxAgentUpgrade(t *testing.T) {
	password := os.Getenv("MYSQL_PASSWORD")
	if password == "" {
		t.Skip("run via scripts/test-linux-upgrade.sh")
	}
	sustained := os.Getenv("WITH_SUSTAINED") == "1"
	if sustained {
		requireIsolatedDeliveryHost(t)
	}
	gin.SetMode(gin.TestMode)
	awaitCondition(t, "MySQL startup", time.Minute, func() bool {
		conn, err := net.DialTimeout("tcp", "127.0.0.1:3306", time.Second)
		if err != nil {
			return false
		}
		conn.Close()
		return true
	})
	db, err := gorm.Open(mysql.Open("fixture:"+password+"@tcp(127.0.0.1:3306)/fixture?parseTime=true"), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	mustUpgrade(t, err)
	pool, err := db.DB()
	mustUpgrade(t, err)
	t.Cleanup(func() { _ = pool.Close() })
	// A pre-upgrade row must not acquire fabricated confirmation evidence.
	legacyID := store.NewBase().ID
	mustUpgrade(t, db.Exec("CREATE TABLE nodes (id char(36) PRIMARY KEY, name varchar(128) NOT NULL)").Error)
	mustUpgrade(t, db.Exec("INSERT INTO nodes (id,name) VALUES (?,?)", legacyID, "legacy").Error)
	mustUpgrade(t, db.AutoMigrate(
		&store.Node{}, &store.NodeSenseConfig{}, &store.Decoy{}, &store.PotInstance{}, &store.DetectionRule{},
		&store.AgentRelease{}, &store.AgentBuild{}, &store.UpgradeRollout{}, &store.UpgradeTask{},
	))
	t.Run("legacy_node", func(t *testing.T) {
		var node store.Node
		mustUpgrade(t, db.First(&node, "id = ?", legacyID).Error)
		if node.PotRevision != 1 || node.PotAppliedRevision != 0 || node.PotSyncStatus != "pending" ||
			node.PotSyncedAt != nil || node.DetectionRuleDigest != "" || len(node.HealthObservation) != 0 || node.QueuedEvents != 0 {
			t.Fatal("legacy node was not migrated to an unconfirmed initial revision")
		}
	})
	mustUpgrade(t, db.Create(&store.PotService{Code: "http", Name: "HTTP", DefaultPort: 8080}).Error)
	if sustained {
		t.Run("sustained_delivery", func(t *testing.T) {
			checkSustainedDelivery(t, ingestTestAPIForDB(t, db, nil))
		})
		return
	}
	t.Run("mysql_alert_focus", func(t *testing.T) {
		checkAlertFocus(t, ingestTestAPIForDB(t, db, nil))
	})
	t.Run("event_delivery", func(t *testing.T) {
		checkAgentRoundTrip(t, ingestTestAPIForDB(t, db, nil))
	})
	t.Run("mysql_insights", func(t *testing.T) {
		checkDashboardInsights(t, ingestTestAPIForDB(t, db, nil))
	})
	t.Run("mysql_pi_interactions", func(t *testing.T) {
		checkPiInteractionActivity(t, ingestTestAPIForDB(t, db, nil))
	})
	t.Run("mysql_sources", func(t *testing.T) {
		checkSourceActivity(t, ingestTestAPIForDB(t, db, nil))
	})
	t.Run("mysql_recent", func(t *testing.T) {
		api := ingestTestAPIForDB(t, db, nil)
		if !db.Migrator().HasIndex(&store.AttackEvent{}, "idx_event_time") {
			t.Fatal("missing event time index")
		}
		checkDashboardRecentEvents(t, api)
	})
	t.Run("mysql_followups", func(t *testing.T) {
		checkFollowups(t, ingestTestAPIForDB(t, db, nil))
	})
	t.Run("mysql_coverage_scopes", func(t *testing.T) {
		checkCoverageScopes(t, ingestTestAPIForDB(t, db, nil))
	})
	t.Run("mysql_incidents", func(t *testing.T) {
		mustUpgrade(t, db.AutoMigrate(&store.User{}, &store.AuditLog{}, &store.Incident{}, &store.IncidentAlert{}))
		checkIncidents(t, ingestTestAPIForDB(t, db, nil))
	})
	t.Run("mysql_asset_markers", func(t *testing.T) {
		mustUpgrade(t, db.AutoMigrate(&store.User{}, &store.AuditLog{}, &store.AssetMarker{}, &store.AssetMarkerHit{}))
		checkAssetMarkers(t, ingestTestAPIForDB(t, db, nil))
	})
	var eventStore analytics.Store
	if dsn := os.Getenv("HONEYPOT_TEST_CLICKHOUSE_DSN"); dsn != "" {
		repo, err := clickhouse.Open(clickhouse.Config{DSN: dsn, Database: "honeynet_analytics"})
		mustUpgrade(t, err)
		t.Cleanup(func() { _ = repo.Close() })
		mustUpgrade(t, repo.ValidateSchema(t.Context()))
		eventStore = repo
		t.Run("clickhouse_delivery", func(t *testing.T) {
			checkAgentRoundTrip(t, ingestTestAPIForDB(t, db, repo))
		})
		t.Run("clickhouse_insights", func(t *testing.T) {
			checkDashboardInsights(t, ingestTestAPIForDB(t, db, repo))
		})
		t.Run("clickhouse_pi_interactions", func(t *testing.T) {
			checkPiInteractionActivity(t, ingestTestAPIForDB(t, db, repo))
		})
		t.Run("clickhouse_sources", func(t *testing.T) {
			checkSourceActivity(t, ingestTestAPIForDB(t, db, repo))
		})
		t.Run("clickhouse_recent", func(t *testing.T) {
			checkDashboardRecentEvents(t, ingestTestAPIForDB(t, db, repo))
		})
	}
	t.Run("upload_pressure", func(t *testing.T) {
		checkUploadPressure(t, ingestTestAPIForDB(t, db, eventStore))
	})

	rule := testAgentRule("upgrade", 42)
	mustUpgrade(t, db.Create(&rule).Error)
	expected, err := detectionProtocolRule(rule)
	mustUpgrade(t, err)
	wantDigest := detection.Digest([]detection.Rule{expected})

	dir := t.TempDir()
	ca, err := nodepki.LoadOrCreate(dir, []string{"127.0.0.1"}, 30*24*time.Hour)
	mustUpgrade(t, err)
	signer, err := agentupdate.LoadOrCreateSigner(dir)
	mustUpgrade(t, err)
	api := &API{db: db, hub: NewHub(), cfg: config.Config{PKIDir: dir, DownloadsDir: "/fixture"}}
	t.Run("concurrent_targets", func(t *testing.T) { checkMySQLPotRevisions(t, api) })
	api.agents = NewAgentGateway(db, api.hub)
	api.agents.SetUpdateTrust(signer.PublicKey(), signer.KeyID())
	api.upgrades = NewUpgradeManager(db, api.cfg, signer, api.agents, api.hub)
	api.agents.SetUpgradeManager(api.upgrades)
	release, _, err := api.upgrades.ScanRelease("2.0.0", "")
	mustUpgrade(t, err)
	api.upgrades.Start(t.Context())
	server := httptest.NewUnstartedServer(api.agentRouter())
	server.TLS = ca.ServerTLSConfig()
	server.StartTLS()
	t.Cleanup(server.Close)

	for _, scenario := range []string{"upgrade", "same_version", "port_conflict"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			node := store.Node{Base: store.NewBase(), Name: scenario}
			cert, err := ca.IssueNode(node.ID, node.Name)
			mustUpgrade(t, err)
			node.CertificateSerial, node.CertificateExpiresAt = cert.Serial, &cert.ExpiresAt
			mustUpgrade(t, db.Create(&node).Error)
			socket, err := net.Listen("tcp", "127.0.0.1:0")
			mustUpgrade(t, err)
			address := socket.Addr().String()
			pot := store.PotInstance{Base: store.NewBase(), NodeID: node.ID, ServiceCode: "http", Name: "demo",
				Config: datatypes.JSON(`{"bind":"127.0.0.1"}`), DesiredStatus: "running", Port: socket.Addr().(*net.TCPAddr).Port}
			mustUpgrade(t, db.Create(&pot).Error)
			mustUpgrade(t, socket.Close())
			cfg := agentconfig.Config{NodeID: node.ID, ServerURL: server.URL, StateDir: root, ConfigPath: filepath.Join(root, "config.json")}
			mustUpgrade(t, cfg.SaveEnrollment(server.URL, cert.CACertificate, cert.CertificatePEM, cert.PrivateKeyPEM, cert.ExpiresAt, time.Hour))
			agent := filepath.Join(root, "agent")
			source, startVersion := "/fixture/old", "1.0.0"
			if scenario == "same_version" {
				source, startVersion = "/fixture/honeynet-agent-linux-"+runtime.GOARCH, "2.0.0"
			}
			data, err := os.ReadFile(source)
			mustUpgrade(t, err)
			mustUpgrade(t, os.WriteFile(agent, data, 0700))
			start := func() <-chan struct{} {
				cmd := exec.Command("/fixture/guard", agent, "--config", cfg.ConfigPath, "--state-dir", root)
				cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
				cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
				mustUpgrade(t, cmd.Start())
				done := make(chan struct{})
				go func() { _ = cmd.Wait(); close(done) }()
				t.Cleanup(func() {
					select {
					case <-done:
					default:
						_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
						<-done
					}
				})
				return done
			}
			awaitNode := func(version, status string) {
				t.Helper()
				awaitCondition(t, version+" "+status, 15*time.Second, func() bool {
					var n store.Node
					mustUpgrade(t, db.First(&n, "id = ?", node.ID).Error)
					if n.Version != version || n.PotSyncStatus != status {
						return false
					}
					view := api.agents.nodeView(n, time.Now())
					if status == "error" {
						return view.Health.Reason == "pots_error"
					}
					return n.Status == "online" && view.Health.State == "healthy"
				})
			}
			exit := start()
			awaitNode(startVersion, "synced")
			begin := time.Now()
			rollout, err := api.upgrades.CreateRollout(createRolloutInput{Name: scenario, ReleaseID: release.ID, NodeIDs: []string{node.ID}}, "")
			mustUpgrade(t, err)
			readTask := func() store.UpgradeTask {
				var task store.UpgradeTask
				mustUpgrade(t, db.First(&task, "rollout_id = ?", rollout.ID).Error)
				return task
			}
			awaitRollout := func(status string) {
				t.Helper()
				awaitCondition(t, "rollout "+status, 10*time.Second, func() bool {
					var current store.UpgradeRollout
					mustUpgrade(t, db.First(&current, "id = ?", rollout.ID).Error)
					return current.Status == status
				})
			}
			state := &agentupdate.Manager{StateDir: root}
			if scenario != "same_version" {
				awaitGuardExit(t, exit, 20*time.Second)
				pending := state.Status()
				if pending == nil || pending.Status != "awaiting_health" || pending.BusinessReady || pending.Baseline == nil {
					t.Fatal("replacement did not leave a pending upgrade with baseline")
				}
				if scenario == "port_conflict" {
					socket, err = net.Listen("tcp", address)
					mustUpgrade(t, err)
					defer socket.Close()
				}
				exit = start()
				status := "synced"
				if scenario == "port_conflict" {
					status = "error"
				}
				awaitNode("2.0.0", status)
				_, err := os.Stat(pending.BackupPath)
				mustUpgrade(t, err)
				if readTask().Status == "succeeded" {
					t.Fatal("connection alone advanced the rollout")
				}
			}
			if scenario == "port_conflict" {
				awaitGuardExit(t, exit, 140*time.Second)
				restored, err := os.ReadFile(agent)
				mustUpgrade(t, err)
				if !bytes.Equal(restored, data) {
					t.Fatal("previous executable was not restored before the first restart")
				}
				mustUpgrade(t, socket.Close())
				start()
				awaitNode("1.0.0", "synced")
				awaitCondition(t, "rollback receipt", 10*time.Second, func() bool { return readTask().Status == "rolled_back" })
				task := readTask()
				if task.LastError == "" || task.ConfirmedVersion != "1.0.0" || task.ConfirmedPotRevision != 0 || task.ConfirmedRuleDigest != "" {
					t.Fatalf("invalid rollback evidence: %+v", task)
				}
				awaitRollout("paused")
				return
			}
			awaitCondition(t, "verified upgrade", 100*time.Second, func() bool {
				task := readTask()
				if isUpgradeFailure(task.Status) {
					t.Fatalf("upgrade failed: %s", task.LastError)
				}
				return task.Status == "succeeded"
			})
			task := readTask()
			if time.Since(begin) < agentupdate.ObservationWindow || task.ConfirmedVersion != "2.0.0" ||
				task.ConfirmedPotRevision != 1 || task.ConfirmedRuleDigest != wantDigest {
				t.Fatalf("premature or incomplete confirmation: %+v", task)
			}
			awaitRollout("completed")
			if scenario == "same_version" {
				if state.Status() != nil {
					t.Fatal("same-version verification wrote an installation record")
				}
			} else {
				record := state.Status()
				if record == nil || !record.BusinessReady || record.Status != "healthy" {
					t.Fatal("missing local readiness evidence")
				}
				if _, err := os.Stat(record.BackupPath); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("confirmed upgrade retained its rollback copy")
				}
			}
		})
	}
}

// Two requests compete for each port. InnoDB must serialize the edits per
// node, with neither lost increments nor a revision for a rejected edit.
func checkMySQLPotRevisions(t *testing.T, api *API) {
	node := store.Node{Base: store.NewBase(), Name: "revision-test"}
	mustUpgrade(t, api.db.Create(&node).Error)
	const ports = 4
	start := make(chan struct{})
	results := make(chan error, 2*ports)
	for i := range 2 * ports {
		go func() {
			pot := store.PotInstance{Base: store.NewBase(), NodeID: node.ID, ServiceCode: "http",
				Name: fmt.Sprintf("target-%d", i), Port: 8000 + i%ports, DesiredStatus: "stopped"}
			<-start
			results <- api.changePot(&pot, nil, &pot.Port, func(tx *gorm.DB) *gorm.DB { return tx.Create(&pot) })
		}()
	}
	close(start)
	conflicts := 0
	for range 2 * ports {
		if err := <-results; errors.Is(err, errPotPortConflict) {
			conflicts++
		} else if err != nil {
			t.Error(err)
		}
	}
	var count int64
	mustUpgrade(t, api.db.Model(&store.PotInstance{}).Where("node_id = ?", node.ID).Count(&count).Error)
	mustUpgrade(t, api.db.First(&node, "id = ?", node.ID).Error)
	if conflicts != ports || count != ports || node.PotRevision != 1+ports || node.PotSyncStatus != "pending" {
		t.Fatalf("conflicts=%d targets=%d revision=%d status=%s", conflicts, count, node.PotRevision, node.PotSyncStatus)
	}
}

func mustUpgrade(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func awaitGuardExit(t *testing.T, done <-chan struct{}, timeout time.Duration) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(timeout):
		t.Fatal("guard failed to exit")
	}
}

func awaitCondition(t *testing.T, name string, timeout time.Duration, ready func() bool) {
	t.Helper()
	for deadline := time.Now().Add(timeout); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		if ready() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", name)
}
