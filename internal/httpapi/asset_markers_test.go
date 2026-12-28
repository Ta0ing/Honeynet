package httpapi

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/honeynet/honeynet/internal/store"
)

const markerPath = "/asset-markers"

func markerRouter(t *testing.T, api *API, user *AuthUser) *gin.Engine {
	t.Helper()
	if err := api.db.AutoMigrate(&store.AssetMarker{}, &store.AssetMarkerHit{}, &store.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	router := gin.New()
	api.assetMarkerRoutes(router.Group("", func(c *gin.Context) { c.Set(userContextKey, *user) }, api.audit()))
	return router
}

func TestAssetMarkers(t *testing.T) {
	api, _ := newIngestTestAPI(t, nil)
	checkAssetMarkers(t, api)
}

func checkAssetMarkers(t *testing.T, api *API) {
	t.Helper()
	user := AuthUser{ID: uuid.NewString(), Role: "admin"}
	router := markerRouter(t, api, &user)
	request := func(method, path, body string, code int, out any) string {
		t.Helper()
		return operationsRequest(t, router, method, markerPath+path, body, code, out)
	}
	for _, bad := range []string{
		`{"label":"someone@example.invalid"}`, `{"label":"LAB-CLOUD-12345"}`, `{"label":"LAB-CLOUD-123456","enabled":true}`,
		`{"label":"LAB-CLOUD-123456"}{}`, strings.Repeat(" ", 1024) + `{"label":"LAB-CLOUD-123456"}`,
	} {
		request("POST", "", bad, 400, nil)
	}
	for _, test := range []struct{ label, action, wrongAction string }{
		{"LAB-CLOUD-123456", "metadata_read", "directory_lookup"},
		{"LAB-IDENTITY-123456", "group_lookup", "resource_list"},
	} {
		user.Role = "admin"
		registration := fmt.Sprintf(`{"label":%q}`, test.label)
		var marker store.AssetMarker
		request("POST", "", registration, 201, &marker)
		if marker.ID == "" || marker.Enabled || marker.ActiveSince != nil || marker.HitCount != 0 {
			t.Fatalf("unexpected registration %+v", marker)
		}
		request("POST", "", registration, 409, nil)
		path := "/" + marker.ID
		enable := `{"enabled":true,"revision":1}`
		record := markerImport{Label: test.label, RecordID: uuid.NewString(), Action: test.action, ObservedAt: time.Now().Add(-time.Minute)}
		importRecord := func(code int, matched, duplicate bool) string {
			t.Helper()
			raw, _ := json.Marshal(record)
			var result struct {
				Matched, Duplicate bool
				AlertID            string `json:"alert_id"`
			}
			request("POST", "/import", string(raw), code, &result)
			if result.Matched != matched || result.Duplicate != duplicate || (result.AlertID != "") != matched {
				t.Fatalf("unexpected import result %+v", result)
			}
			return result.AlertID
		}
		importRecord(200, false, false)
		for _, role := range []string{"operator", "viewer"} {
			user.Role = role
			request("GET", "", "", 200, nil)
			request("GET", path+"/hits", "", 200, nil)
			request("POST", "", registration, 403, nil)
			request("PUT", path, enable, 403, nil)
			if role == "viewer" {
				importRecord(403, false, false)
			}
		}
		user.Role = "admin"
		request("PUT", path, enable, 200, nil)
		request("PUT", path, enable, 409, nil)
		user.Role = "operator"
		importRecord(200, false, false) // observed before activation
		record.ObservedAt = time.Now().Add(time.Hour)
		importRecord(400, false, false)
		record.ObservedAt = time.Now().UTC().Truncate(time.Millisecond)
		record.Action = test.wrongAction
		importRecord(400, false, false)
		record.Action = test.action
		raw, _ := json.Marshal(record)
		request("POST", "/import", strings.TrimSuffix(string(raw), "}")+`,"payload":"must-not-be-retained"}`, 400, nil)
		id := importRecord(200, true, false)
		if importRecord(200, true, true) != id {
			t.Fatal("duplicate import generated a new alert")
		}
		record.ObservedAt = record.ObservedAt.Add(-time.Second)
		importRecord(409, false, false)
		var alert store.Alert
		if err := api.db.First(&alert, "id = ?", id).Error; err != nil || alert.Level != "info" || alert.Status != "new" ||
			alert.EventID != "" || alert.SourceIP != "" || !strings.Contains(alert.Title, "手工导入") || !strings.Contains(alert.Description, test.label) {
			t.Fatalf("unexpected manual alert %+v err=%v", alert, err)
		}
		var deliveries int64
		if err := api.db.Model(&store.AlertDelivery{}).Where("alert_id = ?", id).Count(&deliveries).Error; err != nil || deliveries != 0 {
			t.Fatalf("manual match scheduled deliveries: %d %v", deliveries, err)
		}
		if err := api.db.Model(&alert).Update("status", "acked").Error; err != nil {
			t.Fatal(err)
		}
		var page struct {
			Marker store.AssetMarker
			Items  []markerHistoryRow
			Total  int
		}
		user.Role = "viewer"
		body := request("GET", path+"/hits?page_size=1", "", 200, &page)
		if page.Total != 1 || page.Marker.HitCount != 1 || len(page.Items) != 1 || page.Items[0].AlertStatus != "acked" ||
			page.Items[0].AlertID != id || strings.Contains(body, user.ID) || page.Marker.LastHitAt == nil {
			t.Fatalf("unexpected history %s", body)
		}
		request("GET", path+"/hits?page=9223372036854775807", "", 200, &page)
		if len(page.Items) != 0 || page.Total != 1 {
			t.Fatal("unexpected overflow page")
		}
		user.Role = "admin"
		request("PUT", path, `{"enabled":false,"revision":2}`, 200, nil)
		record.ObservedAt, record.RecordID = time.Now().UTC(), uuid.NewString()
		importRecord(200, false, false)
	}
	var logs []store.AuditLog
	if err := api.db.Where("user_id = ? AND action <> ?", user.ID, "AUTH_DENIED").Find(&logs).Error; err != nil || len(logs) != 16 {
		t.Fatalf("audit count %d err=%v", len(logs), err)
	}
}

func TestAssetMarkerAlertFailureRollsBack(t *testing.T) {
	api, db := newIngestTestAPI(t, nil)
	router := markerRouter(t, api, &AuthUser{ID: uuid.NewString(), Role: "operator"})
	now := time.Now().UTC().Add(-time.Minute).Truncate(time.Millisecond)
	marker := store.AssetMarker{Base: store.NewBase(), Kind: "cloud", Label: "LAB-CLOUD-000123", Enabled: true, ActiveSince: &now}
	if err := db.Create(&marker).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("CREATE TRIGGER stop_marker BEFORE INSERT ON alerts BEGIN SELECT RAISE(ABORT,'fail'); END").Error; err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(markerImport{Label: marker.Label, Action: "metadata_read", ObservedAt: now, RecordID: uuid.NewString()})
	operationsRequest(t, router, "POST", markerPath+"/import", string(raw), 503, nil)
	var count int64
	if err := db.Model(&store.AssetMarkerHit{}).Count(&count).Error; err != nil || count != 0 {
		t.Fatalf("orphaned hits %d err=%v", count, err)
	}
}
