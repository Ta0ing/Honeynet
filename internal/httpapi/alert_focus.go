package httpapi

import (
	"time"

	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/gorm"
)

// An alert can be both urgent and aging. Always count pending alerts directly.
type pendingAlertCounts struct {
	Pending int64 `json:"pending"`
	Urgent  int64 `json:"urgent"`
	Aging   int64 `json:"aging"`
}

const urgentAlertSQL = "level IN ('high','critical')"

func agingAlertSQL(db *gorm.DB, now time.Time) (string, time.Time) {
	created, bound := sqlClock(db, "created_at")
	return created + " <= " + bound, now.Add(-time.Hour)
}

func readPendingAlerts(db *gorm.DB, now time.Time) (pendingAlertCounts, error) {
	var counts pendingAlertCounts
	aging, cutoff := agingAlertSQL(db, now)
	err := db.Model(&store.Alert{}).Where("status = ?", "new").
		Select(`COUNT(*) AS pending, COUNT(CASE WHEN `+urgentAlertSQL+` THEN 1 END) AS urgent,
			COUNT(CASE WHEN `+aging+` THEN 1 END) AS aging`, cutoff).Scan(&counts).Error
	return counts, err
}
