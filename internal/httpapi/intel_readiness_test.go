package httpapi

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/honeynet/honeynet/internal/config"
	"github.com/honeynet/honeynet/internal/geoip"
	"github.com/honeynet/honeynet/internal/store"
	"github.com/honeynet/honeynet/internal/threatintel"
	"gorm.io/datatypes"
)

// Generated with threatintel.testDatabaseBytes in fast stream mode. These
// are two synthetic documentation addresses, with no publisher records:
// 192.0.2.7 (Hosting, 3) and 2001:db8::7 (Company, 2).
const intelFixture = "AAAAWQAAAAAAAAAAAAAAAfoiGm9hobokHXUIwhjuKBFUSAOFvad10ogVwPr2qs37b/6Pfq+OsIu7nNGkHxeM+0JBmEYfJXwH+RfnM2fkBgvvRAg+yiHHO4i6KS5BAAAAcgAAAAAAAAAAAAAAAvg9ad5dnrdjX6If71iUGnPbSphdQDqbjHg5+SF84sZMCG3eGkYPLb8GB4a2vXI3YObXvS3afn2lB8/ceVLjkW5NoOxs3dA+9cjQEQIyHXW7yo6pXgkZeF6ZiPy7aYP/InyrIZ6dPQAAAHIAAAAAAAAAAAAAAAPFwy2uUdRCWtpL7kP2Obhl6VuOK6Hh+eaIsn6IgTNrC/Q32knz9d6vIpHVxSu4hR1L00L3vOqTPkKt2LHwY1Ld3tTPeGZbKewcoDqUyPRgzoUl2J9SXZ0D7Zkhca7ZI4GyRQJxU4E="

type geoStatusStub struct{ stubGeoResolver }

func (geoStatusStub) Status() geoip.Status {
	return geoip.Status{Loaded: true, IPv4: true, NodeCount: 123, Language: "CN", City: true}
}

func TestThreatIntelligenceResponsesAndDisclosure(t *testing.T) {
	data, err := base64.StdEncoding.DecodeString(intelFixture)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "private-feed.db")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	manager := mustThreatIntelManager(t, threatintel.Config{
		Enabled: true, DatabasePath: path, ArchivePassword: "fixture-password",
		DownloadURL: "https://example.invalid/private-share",
	})
	api := &API{db: testHTTPDB(t), cfg: config.Config{RedactSensitiveEvents: true}, threatIntel: manager, geoIP: geoStatusStub{}}
	router := testAuthedRouter(t, api)
	get := func(route string) string {
		t.Helper()
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/intel/database/"+route, nil))
		body := response.Body.String()
		if response.Code != http.StatusOK {
			t.Fatalf("status %d", response.Code)
		}
		for _, secret := range []string{"private-feed", "fixture-password", "example.invalid", "private-share"} {
			if strings.Contains(body, secret) {
				t.Fatal("configuration disclosed in console response")
			}
		}
		return body
	}
	status := get("status")
	for _, want := range []string{`"limited":true`, `"metadata_verified":false`, fmt.Sprintf(`"database_sha256":"%x"`, sha256.Sum256(data)), `"geoip":{"loaded":true`, `"node_count":123`, `"ipv6":false`} {
		if !strings.Contains(status, want) {
			t.Fatalf("missing %s in %s", want, status)
		}
	}
	for _, tc := range []struct{ ip, canonical, tag string }{
		{"::ffff:192.0.2.7", "192.0.2.7", "托管主机"},
		{"2001:0db8:0:0::7", "2001:db8::7", "企业网络"},
		{"192.0.2.8", "192.0.2.8", ""},
	} {
		body := get("query?ip=" + url.QueryEscape(tc.ip))
		if !strings.Contains(body, `"ip":"`+tc.canonical+`"`) || !strings.Contains(body, fmt.Sprintf(`"matched":%t`, tc.tag != "")) || !strings.Contains(body, tc.tag) {
			t.Fatalf("unexpected query response %s", body)
		}
	}
	event := store.AttackEvent{SrcIP: "2001:db8::7", Tags: datatypes.JSON(`["existing"]`),
		Payload: datatypes.JSON(`{"auth":{"password":"sensitive-value"}}`), RawPacket: "sensitive-raw"}
	view := api.realtimeEventView(event)
	response, err := json.Marshal(view)
	if err != nil || !view.EvidenceRedacted || view.ThreatIntelligence == nil || !view.ThreatIntelligence.Matched ||
		bytes.Contains(response, []byte("sensitive-")) || !bytes.Contains(response, []byte("existing")) || !bytes.Contains(response, []byte("企业网络")) {
		t.Fatalf("unexpected enriched view: %v", err)
	}
	if !strings.Contains(string(event.Payload), "sensitive-value") || string(event.Tags) != `["existing"]` {
		t.Fatal("enrichment changed persisted evidence")
	}
}
