package httpapi

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/honeynet/honeynet/internal/detection"
	"github.com/honeynet/honeynet/internal/store"
)

func TestMergeDetectionHitsConfirmsAgentAndServerAgreement(t *testing.T) {
	server := []detection.Hit{{RuleKey: "builtin:CVE", Name: "CVE", Stage: "server", MITRETechniques: []string{"T1190"}, EngageActivities: []string{"EAC0005"}}}
	agent := []detection.Hit{{RuleKey: "builtin:CVE", Name: "CVE", Stage: "agent"}, {RuleKey: "custom:agent-only", Name: "Agent only", Stage: "agent"}}
	merged := mergeDetectionHits(server, agent)
	if len(merged) != 2 || !merged[0].Confirmed || merged[0].Stage != "server" {
		t.Fatalf("unexpected merged detections: %#v", merged)
	}
	if !slices.Equal(merged[0].MITRETechniques, []string{"T1190"}) || !slices.Equal(merged[0].EngageActivities, []string{"EAC0005"}) {
		t.Fatalf("taxonomy lost during merge: %#v", merged[0])
	}
	if merged[1].RuleKey != "custom:agent-only" || merged[1].Confirmed || merged[1].Stage != "agent" {
		t.Fatalf("unexpected agent-only detection: %#v", merged[1])
	}
}

func TestDetectionRuleViewPreservesExactRevisionForBrowser(t *testing.T) {
	const revision int64 = 1786499376223386001
	view := detectionRuleView(store.DetectionRule{Revision: revision})
	if got := view["revision_text"]; got != "1786499376223386001" {
		t.Fatalf("revision_text = %v", got)
	}
	data, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) == "" {
		t.Fatal("empty JSON view")
	}
}

func TestDetectionPipelineNodeViewPreservesExactRevisionsForBrowser(t *testing.T) {
	const current int64 = 1786499376223386001
	const target int64 = 1786499376223386999
	view := detectionPipelineNodeView(store.Node{DetectionRuleRevision: current}, target, "stale")
	if view["revision_text"] != "1786499376223386001" || view["target_revision_text"] != "1786499376223386999" {
		t.Fatalf("pipeline revision strings are not exact: %#v", view)
	}
}

func TestDetectionRuleSetStatusUsesMaximumRevision(t *testing.T) {
	items := []store.DetectionRule{
		{Enabled: true, AgentEnabled: true, ServerEnabled: true, Revision: 10},
		{Enabled: true, AgentEnabled: false, ServerEnabled: true, Revision: 20},
		{Enabled: true, AgentEnabled: true, ServerEnabled: true, Revision: 30, ValidationError: "unsupported"},
	}
	revision, count := summarizeDetectionRules(items, true)
	if revision != 10 || count != 1 {
		t.Fatalf("agent rules = revision %d, count %d; want 10, 1", revision, count)
	}
	revision, count = summarizeDetectionRules(items, false)
	if revision != 20 || count != 2 {
		t.Fatalf("server rules = revision %d, count %d; want 20, 2", revision, count)
	}
}

func TestDetectionRuleAPICRUDWithBooleanHexAndMITREMetadata(t *testing.T) {
	api, token := newAuthedConsoleTestEnv(t)
	if err := api.db.AutoMigrate(&store.DetectionRule{}); err != nil {
		t.Fatal(err)
	}
	router := api.consoleRouter()

	createBody := map[string]any{
		"key":               "custom:pe-or-stager",
		"name":              "PE Dropper or Multi-Stage Shell",
		"severity":          "critical",
		"condition":         "$method and ($pe_magic or 2 of ($stager*))",
		"mitre_techniques":  []string{"t1190", "T1059.004"},
		"engage_activities": []string{"EAC0005", "eac0011"},
		"patterns": []map[string]any{
			{"id": "method", "field": "method", "operator": "contains", "value": "POST"},
			{"id": "pe_magic", "field": "body", "operator": "hex", "value": "4D 5A ?? ?? 50 45 00 00"},
			{"id": "stager1", "field": "body", "operator": "contains", "value": "curl -fsSL"},
			{"id": "stager2", "field": "body", "operator": "contains", "value": "chmod +x"},
			{"id": "stager3", "field": "body", "operator": "contains", "value": "/tmp/.x"},
		},
	}
	rawCreate, _ := json.Marshal(createBody)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/detection-rules", bytes.NewReader(rawCreate))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create rule status=%d body=%s", rec.Code, rec.Body.String())
	}

	var createResp struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &createResp); err != nil {
		t.Fatal(err)
	}
	ruleID, _ := createResp.Data["id"].(string)
	if ruleID == "" || createResp.Data["condition"] != "$method and ($pe_magic or 2 of ($stager*))" {
		t.Fatalf("unexpected created rule view: %#v", createResp.Data)
	}

	// Ensure underlying DB Patterns column remains a pure JSON array for AI Harness compatibility.
	var stored store.DetectionRule
	if err := api.db.First(&stored, "id = ?", ruleID).Error; err != nil {
		t.Fatal(err)
	}
	var rawPatterns []detection.Pattern
	if err := json.Unmarshal(stored.Patterns, &rawPatterns); err != nil || len(rawPatterns) != 5 {
		t.Fatalf("stored.Patterns must remain pure []detection.Pattern, got err=%v len=%d", err, len(rawPatterns))
	}

	// Test matching via Base64-encoded PE body on /detection-rules/:id/test
	peBytes := []byte{0x4D, 0x5A, 0x90, 0x00, 0x50, 0x45, 0x00, 0x00, 0x4C, 0x01}
	testPayload, _ := json.Marshal(map[string]any{
		"event_type": "web.request",
		"service":    "http",
		"payload": map[string]any{
			"method": "POST",
			"body":   base64.StdEncoding.EncodeToString(peBytes),
		},
	})
	testReq := httptest.NewRequest(http.MethodPost, "/api/v1/detection-rules/"+ruleID+"/test", bytes.NewReader(testPayload))
	testReq.Header.Set("Authorization", "Bearer "+token)
	testReq.Header.Set("Content-Type", "application/json")
	testRec := httptest.NewRecorder()
	router.ServeHTTP(testRec, testReq)
	if testRec.Code != http.StatusOK {
		t.Fatalf("test rule status=%d body=%s", testRec.Code, testRec.Body.String())
	}
	var testResp struct {
		Data struct {
			Matched bool            `json:"matched"`
			Hits    []detection.Hit `json:"hits"`
		} `json:"data"`
	}
	if err := json.Unmarshal(testRec.Body.Bytes(), &testResp); err != nil {
		t.Fatal(err)
	}
	if !testResp.Data.Matched || len(testResp.Data.Hits) != 1 {
		t.Fatalf("expected hex Base64 PE body to match, got %#v", testResp.Data)
	}
	if !slices.Equal(testResp.Data.Hits[0].MITRETechniques, []string{"T1190", "T1059.004"}) ||
		!slices.Equal(testResp.Data.Hits[0].EngageActivities, []string{"EAC0005", "EAC0011"}) {
		t.Fatalf("unexpected hit taxonomy: %#v", testResp.Data.Hits[0])
	}

	// Verify invalid boolean condition is rejected with HTTP 400
	badUpdate, _ := json.Marshal(map[string]any{"condition": "$unknown_pat and ("})
	badReq := httptest.NewRequest(http.MethodPut, "/api/v1/detection-rules/"+ruleID, bytes.NewReader(badUpdate))
	badReq.Header.Set("Authorization", "Bearer "+token)
	badReq.Header.Set("Content-Type", "application/json")
	badRec := httptest.NewRecorder()
	router.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid condition, got %d %s", badRec.Code, badRec.Body.String())
	}
}
