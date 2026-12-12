package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/gorm"
)

func alertTestAPI(t *testing.T) (*gorm.DB, func(method, path string, want int) []byte) {
	t.Helper()
	db := authTestDB(t)
	if err := db.AutoMigrate(&store.Alert{}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for _, id := range []string{"a", "b"} {
		alert := store.Alert{Base: store.Base{ID: id, CreatedAt: now}, Status: "new", Fingerprint: id}
		if err := db.Create(&alert).Error; err != nil {
			t.Fatal(err)
		}
	}
	api := &API{db: db}
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set(userContextKey, AuthUser{ID: "operator-1", Role: "operator"})
	})
	router.GET("/alerts", api.listAlerts)
	router.PUT("/alerts/:id/ack", requireRoles("admin", "operator"), api.ackAlert)
	return db, func(method, path string, want int) []byte {
		t.Helper()
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
		if rec.Code != want {
			t.Fatalf("%s %s: status=%d, want %d, body=%s", method, path, rec.Code, want, rec.Body)
		}
		return rec.Body.Bytes()
	}
}

func TestAlertReadFailuresReturnUnavailable(t *testing.T) {
	for _, tc := range []struct {
		name, method, path string
		failAt             int
	}{
		{"total", "GET", "/alerts", 1},
		{"rows", "GET", "/alerts", 2},
		{"ack lookup", "PUT", "/alerts/a/ack", 1},
		{"ack readback", "PUT", "/alerts/a/ack", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, send := alertTestAPI(t)
			reads := 0
			if err := db.Callback().Query().Before("gorm:query").Register("test:alert_read_error", func(tx *gorm.DB) {
				reads++
				if reads == tc.failAt {
					tx.AddError(errors.New("injected read error"))
				}
			}); err != nil {
				t.Fatal(err)
			}
			body := send(tc.method, tc.path, http.StatusServiceUnavailable)
			if !strings.Contains(string(body), `"code":"ALERT_QUERY_FAILED"`) {
				t.Fatalf("unexpected error response: %s", body)
			}
		})
	}
}

func TestAckAlertWriteFailure(t *testing.T) {
	for _, action := range []string{"RAISE(ABORT, 'write failed')", "RAISE(IGNORE)"} {
		t.Run(action, func(t *testing.T) {
			db, send := alertTestAPI(t)
			if err := db.Exec("CREATE TRIGGER reject_ack BEFORE UPDATE OF status ON alerts BEGIN SELECT " + action + "; END").Error; err != nil {
				t.Fatal(err)
			}
			body := send("PUT", "/alerts/a/ack", http.StatusInternalServerError)
			if !strings.Contains(string(body), `"code":"UPDATE_FAILED"`) {
				t.Fatalf("unexpected error response: %s", body)
			}
			var saved store.Alert
			if err := db.First(&saved, "id = ?", "a").Error; err != nil || saved.Status != "new" || saved.AckedAt != nil || saved.AckedBy != "" {
				t.Fatalf("failed write changed alert: %+v, err=%v", saved, err)
			}
		})
	}
}

func TestAlertPagingAndAck(t *testing.T) {
	_, send := alertTestAPI(t)
	send("PUT", "/alerts/missing/ack", http.StatusNotFound)
	checkPage := func(path string, total int, id string) {
		t.Helper()
		var body struct {
			Data struct {
				Total int
				Items []store.Alert
			}
		}
		if err := json.Unmarshal(send("GET", path, http.StatusOK), &body); err != nil || body.Data.Total != total || len(body.Data.Items) != 1 || body.Data.Items[0].ID != id {
			t.Fatalf("unexpected page: %+v, err=%v", body, err)
		}
	}
	checkPage("/alerts?status=new&page=2&page_size=1", 2, "a")
	var original time.Time
	for i := range 2 {
		var body struct{ Data store.Alert }
		if err := json.Unmarshal(send("PUT", "/alerts/a/ack", http.StatusOK), &body); err != nil || body.Data.Status != "acked" || body.Data.AckedBy != "operator-1" || body.Data.AckedAt == nil {
			t.Fatalf("unexpected acknowledgement: %+v, err=%v", body, err)
		}
		if i > 0 && !body.Data.AckedAt.Equal(original) {
			t.Fatal("retry overwrote the acknowledgement timestamp")
		}
		original = *body.Data.AckedAt
	}
	checkPage("/alerts?status=new", 1, "b")
	checkPage("/alerts?status=acked", 1, "a")
}

func TestAlertFocusMatchesDashboardAndPi(t *testing.T) {
	h, _ := operationsFixture(t)
	checkAlertFocus(t, h.api)
}

func checkAlertFocus(t *testing.T, api *API) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Millisecond)
	for i, item := range []struct {
		level, status string
		age           time.Duration
	}{
		{"high", "new", time.Minute},
		{"critical", "new", time.Hour},
		{"low", "new", 2 * time.Hour},
		{"high", "acked", 3 * time.Hour},
		{"medium", "new", time.Minute},
	} {
		a := store.Alert{Base: store.NewBase(), Level: item.level, Status: item.status}
		a.CreatedAt = now.Add(-item.age).In(time.FixedZone("local", (i-1)*3600))
		a.Fingerprint = a.ID
		if err := api.db.Create(&a).Error; err != nil {
			t.Fatal(err)
		}
	}
	router := gin.New()
	router.GET("/alerts", api.listAlerts)
	router.GET("/summary", api.dashboardSummary)
	check := func(pending, urgent, aging int64) {
		t.Helper()
		want := pendingAlertCounts{Pending: pending, Urgent: urgent, Aging: aging}
		s, err := api.operationsSnapshot(t.Context())
		if err != nil || s.Alerts != want {
			t.Fatalf("posture=%+v want=%+v err=%v", s.Alerts, want, err)
		}
		var summary struct {
			Pending int64 `json:"new_alerts"`
			Urgent  int64 `json:"urgent_alerts"`
			Aging   int64 `json:"aging_alerts"`
		}
		operationsRequest(t, router, "GET", "/summary", "", 200, &summary)
		if summary.Pending != pending || summary.Urgent != urgent || summary.Aging != aging {
			t.Fatalf("dashboard=%+v want=%+v", summary, want)
		}
		for focus, n := range map[string]int64{"": pending, "urgent": urgent, "aging": aging} {
			var list struct {
				Total int64
				Items []store.Alert
			}
			operationsRequest(t, router, "GET", "/alerts?status=new&focus="+focus, "", 200, &list)
			if list.Total != n || int64(len(list.Items)) != n {
				t.Fatalf("%s queue got %d want %d", focus, list.Total, n)
			}
			for _, a := range list.Items {
				if a.Status != "new" || focus == "urgent" && a.Level != "high" && a.Level != "critical" ||
					focus == "aging" && a.CreatedAt.After(now.Add(-time.Hour)) {
					t.Fatalf("unexpected alert in %s queue: %+v", focus, a)
				}
			}
		}
	}
	check(4, 2, 2)
	if err := api.db.Model(&store.Alert{}).Where("level = ?", "critical").Update("status", "acked").Error; err != nil {
		t.Fatal(err)
	}
	check(3, 1, 1)
	for _, params := range []string{"status=acked&focus=urgent", "focus=aging", "status=new&focus=all"} {
		operationsRequest(t, router, "GET", "/alerts?"+params, "", 400, nil)
	}
}
