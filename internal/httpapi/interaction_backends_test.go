//go:build linux && upgrade_integration

package httpapi

import (
	"database/sql"
	"os"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/analytics/clickhouse"
	"gorm.io/driver/mysql"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// WITH_CLICKHOUSE=1 UPGRADE_TEST_RUN='^TestInteractionBackends$' sh scripts/test-linux-upgrade.sh
func TestInteractionBackends(t *testing.T) {
	password := os.Getenv("MYSQL_PASSWORD")
	if password == "" {
		t.Skip("run via scripts/test-linux-upgrade.sh")
	}
	requireIsolatedDeliveryHost(t)
	gin.SetMode(gin.TestMode)
	pool, err := sql.Open("mysql", "fixture:"+password+"@tcp(127.0.0.1:3306)/fixture?parseTime=true&timeout=1s")
	mustUpgrade(t, err)
	t.Cleanup(func() { _ = pool.Close() })
	awaitCondition(t, "MySQL startup", time.Minute, func() bool {
		return pool.PingContext(t.Context()) == nil
	})
	db, err := gorm.Open(mysql.New(mysql.Config{Conn: pool}), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	mustUpgrade(t, err)

	t.Run("mysql", func(t *testing.T) {
		var version string
		mustUpgrade(t, db.Raw("SELECT VERSION()").Scan(&version).Error)
		t.Log("MySQL", version)
		runInteractionContract(t, ingestTestAPIForDB(t, db, nil))
	})
	t.Run("clickhouse", func(t *testing.T) {
		dsn := os.Getenv("HONEYPOT_TEST_CLICKHOUSE_DSN")
		if dsn == "" {
			t.Skip("set WITH_CLICKHOUSE=1")
		}
		repo, err := clickhouse.Open(clickhouse.Config{DSN: dsn, Database: "honeynet_analytics"})
		mustUpgrade(t, err)
		t.Cleanup(func() { _ = repo.Close() })
		status := repo.Status(t.Context())
		if !status.Healthy {
			t.Fatal(status.Error)
		}
		t.Log(status.ServerVersion)
		runInteractionContract(t, ingestTestAPIForDB(t, db, repo))
	})
}
