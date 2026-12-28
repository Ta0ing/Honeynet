package httpapi

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/honeynet/honeynet/internal/agent/pots"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/correlation"
	"github.com/honeynet/honeynet/internal/decoyconfig"
	"github.com/honeynet/honeynet/internal/detection"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/datatypes"
)

func allWave7TestCapabilities() datatypes.JSON {
	codes := pots.SupportedCodes()
	caps := make([]string, 0, len(codes)+2)
	for _, code := range codes {
		caps = append(caps, "pot."+code)
	}
	caps = append(caps, protocol.AIDefenseCapability)
	raw, _ := json.Marshal(caps)
	return datatypes.JSON(raw)
}

func issueRoleToken(t *testing.T, api *API, role string) string {
	t.Helper()
	user := store.User{
		Base:         store.NewBase(),
		Username:     role + "_" + uuid.NewString()[:8],
		DisplayName:  role,
		PasswordHash: "x",
		Role:         role,
		Enabled:      true,
		TokenVersion: 1,
	}
	if err := api.db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	tok, _, err := api.tokens.Issue(AuthUser{ID: user.ID, Username: user.Username, Role: user.Role, TokenVersion: user.TokenVersion})
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestWave7PotServicesCatalogEnrichmentAndAIDefense(t *testing.T) {
	api, token := newAuthedConsoleTestEnv(t)
	if err := api.db.AutoMigrate(&store.PotService{}, &store.PotTemplate{}, &store.PotInstance{}, &store.WebBundle{}); err != nil {
		t.Fatal(err)
	}
	for _, code := range store.CurrentPotServiceCodes() {
		row := store.PotService{
			Code:        code,
			Name:        code,
			Category:    "测试分类",
			Protocol:    "tcp",
			DefaultPort: 8080,
		}
		if err := api.db.Where("code = ?", code).FirstOrCreate(&row).Error; err != nil {
			t.Fatal(err)
		}
	}

	router := api.consoleRouter()
	code, resp := doAuthedJSON(t, router, token, http.MethodGet, "/api/v1/pot-services?page_size=200", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /api/v1/pot-services status=%d resp=%v", code, resp)
	}
	data := resp["data"].(map[string]any)
	if total := int(data["total"].(float64)); total != 125 {
		t.Fatalf("total pot-services = %d, want 125", total)
	}
	items := data["items"].([]any)
	byCode := map[string]map[string]any{}
	for _, raw := range items {
		m := raw.(map[string]any)
		byCode[m["code"].(string)] = m
	}

	ollama, ok := byCode["ollama"]
	if !ok {
		t.Fatal("ollama missing from /api/v1/pot-services")
	}
	if ollama["enterprise_persona"] != true {
		t.Fatalf("ollama enterprise_persona = %v, want true", ollama["enterprise_persona"])
	}
	notes, ok := ollama["vulnerability_notes"].([]any)
	if !ok || len(notes) == 0 {
		t.Fatalf("ollama vulnerability_notes missing/empty: %#v", ollama["vulnerability_notes"])
	}
	joinedNotes := ""
	for _, n := range notes {
		joinedNotes += n.(string) + " "
	}
	if !strings.Contains(joinedNotes, "CVE-2024-37032") {
		t.Fatalf("ollama vulnerability_notes missing CVE-2024-37032: %q", joinedNotes)
	}
	envSchema, ok := ollama["env_schema"].([]any)
	if !ok || len(envSchema) == 0 {
		t.Fatalf("ollama env_schema missing/empty: %#v", ollama["env_schema"])
	}

	if _, hasFlag := byCode["ssh"]["enterprise_persona"]; hasFlag {
		t.Fatalf("ssh should not be marked enterprise_persona=true")
	}

	// Verify ai_defense: true is accepted on both Wave 2 cloud-native and Wave 7 enterprise personas.
	node := store.Node{
		Base:         store.NewBase(),
		Name:         "ai-cap-node",
		Status:       "online",
		OS:           "linux",
		Capabilities: allWave7TestCapabilities(),
	}
	if err := api.db.Create(&node).Error; err != nil {
		t.Fatal(err)
	}
	for i, svcCode := range []string{"spring-actuator", "ollama", "fortigate-sslvpn"} {
		st, body := doAuthedJSON(t, router, token, http.MethodPost, "/api/v1/pots", map[string]any{
			"node_id":      node.ID,
			"service_code": svcCode,
			"name":         "pot-" + svcCode,
			"port":         18080 + i,
			"config":       map[string]any{"ai_defense": true},
		})
		if st != http.StatusCreated {
			t.Fatalf("create pot %s with ai_defense=true failed: %d %v", svcCode, st, body)
		}
	}
}

func TestWave7BuiltinRulesImportFiltersCorrelationAndMITREMatrix(t *testing.T) {
	api, token := newAuthedConsoleTestEnv(t)
	api.cfg.DetectionRulesDir = filepath.Join(t.TempDir(), "missing-rules-dir")
	if err := api.db.AutoMigrate(&store.DetectionRule{}, &store.AttackEpisode{}, &store.AttackerDossier{}, &store.AttackEvent{}, &store.Alert{}, &store.NetworkDomain{}); err != nil {
		t.Fatal(err)
	}

	// 1. Seed 85 embedded Pure-Go rules even when rules/builtin is absent on disk.
	report1, err := api.importConfiguredDetectionRules()
	if err != nil {
		t.Fatalf("importConfiguredDetectionRules #1: %v", err)
	}
	if report1.Total != 85 || report1.Created != 85 || report1.Updated != 0 || report1.Pending != 0 {
		t.Fatalf("unexpected import report #1: %+v", report1)
	}
	if err := api.refreshDetectionMatcher(); err != nil {
		t.Fatalf("refreshDetectionMatcher: %v", err)
	}

	// Preserve operator disable toggle across idempotent re-import.
	if err := api.db.Model(&store.DetectionRule{}).Where("rule_key = ?", "builtin:xxljob-recon").Update("enabled", false).Error; err != nil {
		t.Fatal(err)
	}
	report2, err := api.importConfiguredDetectionRules()
	if err != nil {
		t.Fatalf("importConfiguredDetectionRules #2: %v", err)
	}
	if report2.Total != 85 || report2.Created != 0 || report2.Updated != 0 {
		t.Fatalf("re-import not idempotent: %+v", report2)
	}
	var disabledRule store.DetectionRule
	if err := api.db.First(&disabledRule, "rule_key = ?", "builtin:xxljob-recon").Error; err != nil {
		t.Fatal(err)
	}
	if disabledRule.Enabled {
		t.Fatal("re-import re-enabled a disabled builtin rule")
	}
	// Re-enable for clean matrix verification below.
	_ = api.db.Model(&store.DetectionRule{}).Where("id = ?", disabledRule.ID).Update("enabled", true).Error

	// 2. Verify category, severity, and mitre query filters on GET /api/v1/detection-rules.
	router := api.consoleRouter()
	st, resp := doAuthedJSON(t, router, token, http.MethodGet, "/api/v1/detection-rules?category=ai_llm&page_size=50", nil)
	if st != http.StatusOK {
		t.Fatalf("GET /api/v1/detection-rules?category=ai_llm status=%d", st)
	}
	aiData := resp["data"].(map[string]any)
	if int(aiData["total"].(float64)) != 4 {
		t.Fatalf("ai_llm rule count = %v, want 4", aiData["total"])
	}
	firstRule := aiData["items"].([]any)[0].(map[string]any)
	if firstRule["category"] != "ai_llm" || firstRule["source"] != "builtin" {
		t.Fatalf("unexpected ai_llm rule metadata: %#v", firstRule)
	}
	if tactics, ok := firstRule["mitre_tactics"].([]any); !ok || len(tactics) == 0 {
		t.Fatalf("missing mitre_tactics: %#v", firstRule)
	}
	if techs, ok := firstRule["mitre_techniques"].([]any); !ok || len(techs) == 0 {
		t.Fatalf("missing mitre_techniques: %#v", firstRule)
	}

	st, resp = doAuthedJSON(t, router, token, http.MethodGet, "/api/v1/detection-rules?severity=critical&page_size=100", nil)
	if st != http.StatusOK || int(resp["data"].(map[string]any)["total"].(float64)) != 28 {
		t.Fatalf("critical rules = status %d total %v, want 28", st, resp["data"].(map[string]any)["total"])
	}

	st, resp = doAuthedJSON(t, router, token, http.MethodGet, "/api/v1/detection-rules?mitre=T1505.003&page_size=100", nil)
	if st != http.StatusOK || int(resp["data"].(map[string]any)["total"].(float64)) == 0 {
		t.Fatalf("mitre=T1505.003 returned empty: %d %v", st, resp)
	}
	st, resp = doAuthedJSON(t, router, token, http.MethodGet, "/api/v1/detection-rules?mitre=TA0002&page_size=100", nil)
	if st != http.StatusOK || int(resp["data"].(map[string]any)["total"].(float64)) == 0 {
		t.Fatalf("mitre=TA0002 returned empty: %d %v", st, resp)
	}

	// 3. Verify buildCorrelationEvent extracts MITRETechniques, DetectionSeverities, DetectionCategories, PayloadHash
	// and live correlation persists SequenceHits & MITRETechniques on AttackEpisode & AttackerDossier.
	wsHit := []detection.Hit{{
		RuleKey:         "builtin:webshell-test",
		Name:            "WebShell Upload",
		Category:        "persistence",
		Severity:        "critical",
		Stage:           "server",
		MITRETechniques: []string{"T1505.003"},
		MITRETactics:    []string{"TA0003"},
	}}
	rceHit := []detection.Hit{{
		RuleKey:         "builtin:rce-test",
		Name:            "Shell Execution",
		Category:        "http_cmdi",
		Severity:        "high",
		Stage:           "server",
		MITRETechniques: []string{"T1059.004"},
		MITRETactics:    []string{"TA0002"},
	}}
	wsJSON, _ := json.Marshal(wsHit)
	rceJSON, _ := json.Marshal(rceHit)
	baseTime := time.Now().UTC().Add(-10 * time.Minute)
	ev1 := store.AttackEvent{
		EventID:    uuid.NewString(),
		NodeID:     "node-1",
		Service:    "http",
		EventType:  "web.request",
		Timestamp:  baseTime,
		SrcIP:      "203.0.113.77",
		RawPacket:  "POST /upload.jsp?a=1 HTTP/1.1\r\n\r\n<% eval(cmd) %>",
		Payload:    datatypes.JSON(`{"path":"/upload.jsp","body":"<% eval(cmd) %>"}`),
		Detections: datatypes.JSON(wsJSON),
	}
	ev2 := store.AttackEvent{
		EventID:    uuid.NewString(),
		NodeID:     "node-1",
		Service:    "http",
		EventType:  "web.request",
		Timestamp:  baseTime.Add(3 * time.Minute),
		SrcIP:      "203.0.113.77",
		Payload:    datatypes.JSON(`{"path":"/upload.jsp?cmd=id","command":"id; uname -a"}`),
		Detections: datatypes.JSON(rceJSON),
	}

	ce1 := buildCorrelationEvent(ev1, 1)
	if !slices.Equal(ce1.MITRETechniques, []string{"T1505.003"}) ||
		!slices.Equal(ce1.DetectionSeverities, []string{"critical"}) ||
		!slices.Equal(ce1.DetectionCategories, []string{"persistence"}) ||
		ce1.PayloadHash == "" {
		t.Fatalf("buildCorrelationEvent dropped detection metadata: %+v", ce1)
	}

	if err := api.db.Create(&ev1).Error; err != nil {
		t.Fatal(err)
	}
	if err := api.db.Create(&ev2).Error; err != nil {
		t.Fatal(err)
	}

	res1 := api.runCorrelationEvent(api.db, 0, ev1, 1)
	if err := api.persistCorrelationResult(api.db, res1); err != nil {
		t.Fatalf("persistCorrelationResult ev1: %v", err)
	}
	res2 := api.runCorrelationEvent(api.db, 0, ev2, 1)
	if err := api.persistCorrelationResult(api.db, res2); err != nil {
		t.Fatalf("persistCorrelationResult ev2: %v", err)
	}

	var ep store.AttackEpisode
	if err := api.db.First(&ep, "source_ip = ?", "203.0.113.77").Error; err != nil {
		t.Fatal(err)
	}
	epMITRE := decodeStoredStringSlice(ep.MITRETechniques)
	epSeq := decodeRawStringSlice(ep.SequenceHits)
	if !slices.Contains(epMITRE, "T1505.003") || !slices.Contains(epMITRE, "T1059.004") {
		t.Fatalf("episode missing MITRE techniques: %v", epMITRE)
	}
	if !slices.Contains(epSeq, correlation.SeqWebshellToRCE) {
		t.Fatalf("episode missing sequence hit %q: %v", correlation.SeqWebshellToRCE, epSeq)
	}

	var dossier store.AttackerDossier
	if err := api.db.First(&dossier, "id = ?", ep.DossierID).Error; err != nil {
		t.Fatal(err)
	}
	dMITRE := decodeStoredStringSlice(dossier.MITRETechniques)
	dSeq := decodeRawStringSlice(dossier.SequenceHits)
	if !slices.Contains(dMITRE, "T1505.003") || !slices.Contains(dMITRE, "T1059.004") {
		t.Fatalf("dossier missing MITRE techniques: %v", dMITRE)
	}
	if !slices.Contains(dSeq, correlation.SeqWebshellToRCE) {
		t.Fatalf("dossier missing sequence hit %q: %v", correlation.SeqWebshellToRCE, dSeq)
	}

	// Verify monotonic union never drops existing sequence hits or MITRE techniques.
	staleEp := ep
	staleEp.SequenceHits = datatypes.JSON(`["seq:intrusion_to_exfil"]`)
	if err := store.UpsertAttackEpisodeMonotonic(api.db, &staleEp); err != nil {
		t.Fatal(err)
	}
	mergedSeq := decodeRawStringSlice(staleEp.SequenceHits)
	if !slices.Contains(mergedSeq, correlation.SeqWebshellToRCE) || !slices.Contains(mergedSeq, "seq:intrusion_to_exfil") {
		t.Fatalf("UpsertAttackEpisodeMonotonic failed to union sequence_hits: %v", mergedSeq)
	}

	// Backfill replay also populates MITRETechniques and SequenceHits cleanly.
	summary, err := api.backfillCorrelation(context.Background(), BackfillOptions{Rebuild: true, Now: baseTime.Add(5 * time.Minute)})
	if err != nil {
		t.Fatalf("backfillCorrelation: %v", err)
	}
	if summary.EpisodesTotal != 1 || summary.DossiersTotal != 1 {
		t.Fatalf("unexpected backfill summary: %+v", summary)
	}
	var rebuiltDossier store.AttackerDossier
	if err := api.db.First(&rebuiltDossier).Error; err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(decodeRawStringSlice(rebuiltDossier.SequenceHits), correlation.SeqWebshellToRCE) {
		t.Fatalf("rebuilt dossier lost sequence_hits: %s", string(rebuiltDossier.SequenceHits))
	}

	// 4. Verify GET /api/v1/mitre/matrix reflects REAL DB counts.
	st, resp = doAuthedJSON(t, router, token, http.MethodGet, "/api/v1/mitre/matrix", nil)
	if st != http.StatusOK {
		t.Fatalf("GET /api/v1/mitre/matrix status=%d resp=%v", st, resp)
	}
	mData := resp["data"].(map[string]any)
	tactics := mData["tactics"].([]any)
	if len(tactics) != 14 {
		t.Fatalf("tactics count = %d, want 14", len(tactics))
	}
	if int(mData["total_techniques"].(float64)) != len(detection.MITRETechniques()) {
		t.Fatalf("total_techniques = %v, want %d", mData["total_techniques"], len(detection.MITRETechniques()))
	}
	if int(mData["covered_techniques"].(float64)) == 0 {
		t.Fatal("expected covered_techniques > 0")
	}
	foundWS := false
	for _, tRaw := range tactics {
		for _, techRaw := range tRaw.(map[string]any)["techniques"].([]any) {
			tech := techRaw.(map[string]any)
			if tech["id"] == "T1505.003" {
				foundWS = true
				if int(tech["rule_count"].(float64)) < 1 || int(tech["episode_hits"].(float64)) != 1 || int(tech["dossier_hits"].(float64)) != 1 {
					t.Fatalf("unexpected T1505.003 counts: %#v", tech)
				}
			}
		}
	}
	if !foundWS {
		t.Fatal("T1505.003 missing from ATT&CK matrix")
	}
}

func TestWave7DecoyTemplatesNewCanariesAndDOCXExport(t *testing.T) {
	api, adminToken := newAuthedConsoleTestEnv(t)
	viewerToken := issueRoleToken(t, api, "viewer")
	operatorToken := issueRoleToken(t, api, "operator")
	if err := api.db.AutoMigrate(&store.NetworkDomain{}, &store.Decoy{}, &store.CanaryBreadcrumb{}, &store.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	node := store.Node{Base: store.NewBase(), Name: "decoy-node", IP: "192.0.2.30", Status: "online"}
	if err := api.db.Create(&node).Error; err != nil {
		t.Fatal(err)
	}

	router := api.consoleRouter()
	st, resp := doAuthedJSON(t, router, viewerToken, http.MethodGet, "/api/v1/decoys/templates", nil)
	if st != http.StatusOK {
		t.Fatalf("GET /api/v1/decoys/templates status=%d", st)
	}
	tplItems := resp["data"].(map[string]any)["items"].([]any)
	if len(tplItems) != len(decoyconfig.DecoyTemplateCatalog()) || len(tplItems) != 12 {
		t.Fatalf("decoys/templates count = %d, want 12", len(tplItems))
	}

	newTemplates := []string{
		decoyconfig.KindAWSCredentials,
		decoyconfig.KindDockerConfig,
		decoyconfig.KindSpringApplicationYML,
		decoyconfig.KindShellHistory,
		decoyconfig.KindNPMRC,
		decoyconfig.KindTerraformTFState,
	}
	var firstBCID string
	for _, kind := range newTemplates {
		cStatus, cResp := doAuthedJSON(t, router, adminToken, http.MethodPost, "/api/v1/canary/breadcrumbs", map[string]any{
			"name":            "canary-" + kind,
			"template_format": kind,
			"source_node_id":  node.ID,
			"target_host":     "192.0.2.99",
			"target_port":     8443,
		})
		if cStatus != http.StatusCreated {
			t.Fatalf("create canary %s failed: %d %v", kind, cStatus, cResp)
		}
		d := cResp["data"].(map[string]any)
		bc := d["breadcrumb"].(map[string]any)
		snippet := d["rendered_snippet"].(string)
		if snippet == "" || bc["template_format"] != kind {
			t.Fatalf("unexpected canary %s response: %#v", kind, d)
		}
		if firstBCID == "" {
			firstBCID = bc["id"].(string)
		}
	}

	// Viewer must be denied DOCX export.
	vReq := httptest.NewRequest(http.MethodGet, "/api/v1/canary-breadcrumbs/"+firstBCID+"/docx", nil)
	vReq.Header.Set("Authorization", "Bearer "+viewerToken)
	vRec := httptest.NewRecorder()
	router.ServeHTTP(vRec, vReq)
	if vRec.Code != http.StatusForbidden {
		t.Fatalf("viewer DOCX export status = %d, want 403", vRec.Code)
	}

	// Operator gets a valid, audited, inert OOXML .docx with strict download headers.
	oReq := httptest.NewRequest(http.MethodGet, "/api/v1/canary-breadcrumbs/"+firstBCID+"/docx", nil)
	oReq.Header.Set("Authorization", "Bearer "+operatorToken)
	oRec := httptest.NewRecorder()
	router.ServeHTTP(oRec, oReq)
	if oRec.Code != http.StatusOK {
		t.Fatalf("operator DOCX export status = %d body=%s", oRec.Code, oRec.Body.String())
	}
	if !strings.HasPrefix(oRec.Header().Get("Content-Disposition"), "attachment; filename=") {
		t.Fatalf("bad Content-Disposition: %q", oRec.Header().Get("Content-Disposition"))
	}
	if oRec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("bad X-Content-Type-Options: %q", oRec.Header().Get("X-Content-Type-Options"))
	}
	if oRec.Header().Get("Content-Security-Policy") != "sandbox" {
		t.Fatalf("bad Content-Security-Policy: %q", oRec.Header().Get("Content-Security-Policy"))
	}
	zr, err := zip.NewReader(bytes.NewReader(oRec.Body.Bytes()), int64(oRec.Body.Len()))
	if err != nil {
		t.Fatalf("DOCX is not a valid zip archive: %v", err)
	}
	entries := map[string]string{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(rc)
		_ = rc.Close()
		entries[f.Name] = string(raw)
		if strings.Contains(strings.ToLower(f.Name), "vba") || strings.Contains(strings.ToLower(f.Name), "macro") {
			t.Fatalf("unexpected macro entry in DOCX: %s", f.Name)
		}
	}
	for _, required := range []string{"[Content_Types].xml", "_rels/.rels", "word/document.xml", "word/_rels/document.xml.rels"} {
		if _, ok := entries[required]; !ok {
			t.Fatalf("DOCX missing required OOXML entry %s", required)
		}
	}
	if !strings.Contains(entries["word/_rels/document.xml.rels"], "https://192.0.2.99:8443") {
		t.Fatalf("DOCX hyperlink rel missing expected URL: %s", entries["word/_rels/document.xml.rels"])
	}

	var auditCount int64
	if err := api.db.Model(&store.AuditLog{}).Where("object = ? AND action <> ?", "/api/v1/canary-breadcrumbs/:id/docx", "AUTH_DENIED").Count(&auditCount).Error; err != nil {
		t.Fatal(err)
	}
	if auditCount != 1 {
		t.Fatalf("expected 1 audit log for DOCX download, got %d", auditCount)
	}
}

func TestWave7HostPersonasAndScenarioDeployWithCanaryWiring(t *testing.T) {
	api, adminToken := newAuthedConsoleTestEnv(t)
	viewerToken := issueRoleToken(t, api, "viewer")
	if err := api.db.AutoMigrate(&store.NetworkDomain{}, &store.PotService{}, &store.PotTemplate{}, &store.PotInstance{}, &store.Decoy{}, &store.CanaryBreadcrumb{}); err != nil {
		t.Fatal(err)
	}

	router := api.consoleRouter()
	st, resp := doAuthedJSON(t, router, viewerToken, http.MethodGet, "/api/v1/personas", nil)
	if st != http.StatusOK {
		t.Fatalf("GET /api/v1/personas status=%d", st)
	}
	pItems := resp["data"].(map[string]any)["items"].([]any)
	if len(pItems) != 9 {
		t.Fatalf("personas count = %d, want 9", len(pItems))
	}
	pIDs := map[string]bool{}
	for _, raw := range pItems {
		pIDs[raw.(map[string]any)["id"].(string)] = true
	}
	for _, want := range []string{"ai-gpu-inference-node", "devsecops-cicd-bastion", "cloud-native-control-plane", "enterprise-vpn-sso-gateway"} {
		if !pIDs[want] {
			t.Fatalf("missing new host persona %q", want)
		}
	}

	// Scenarios catalog returns 6 blueprints.
	st, resp = doAuthedJSON(t, router, viewerToken, http.MethodGet, "/api/v1/scenarios", nil)
	if st != http.StatusOK {
		t.Fatalf("GET /api/v1/scenarios status=%d", st)
	}
	sItems := resp["data"].(map[string]any)["items"].([]any)
	if len(sItems) != 6 {
		t.Fatalf("scenarios count = %d, want 6", len(sItems))
	}

	node := store.Node{
		Base:         store.NewBase(),
		Name:         "scenario-node",
		IP:           "192.0.2.55",
		OS:           "linux",
		Status:       "online",
		PotRevision:  1,
		Capabilities: allWave7TestCapabilities(),
	}
	if err := api.db.Create(&node).Error; err != nil {
		t.Fatal(err)
	}

	// Pre-occupy default etcd (2379) and prometheus (9090) ports to verify non-colliding allocation.
	for _, port := range []int{2379, 9090} {
		if err := api.db.Create(&store.PotInstance{
			Base: store.NewBase(), NodeID: node.ID, ServiceCode: "http", Name: "existing", Port: port,
			Config: datatypes.JSON(`{}`), DesiredStatus: "stopped", ActualStatus: "stopped",
		}).Error; err != nil {
			t.Fatal(err)
		}
	}

	// Viewer cannot deploy scenario.
	st, _ = doAuthedJSON(t, router, viewerToken, http.MethodPost, "/api/v1/scenarios/cloud-native-control/deploy", map[string]any{
		"node_id": node.ID,
	})
	if st != http.StatusForbidden {
		t.Fatalf("viewer scenario deploy status=%d, want 403", st)
	}

	// Unknown scenario returns 404.
	st, _ = doAuthedJSON(t, router, adminToken, http.MethodPost, "/api/v1/scenarios/nonexistent/deploy", map[string]any{
		"node_id": node.ID,
	})
	if st != http.StatusNotFound {
		t.Fatalf("unknown scenario deploy status=%d, want 404", st)
	}

	// Deploy cloud-native-control with auto_wire_canaries=true and start=true.
	st, resp = doAuthedJSON(t, router, adminToken, http.MethodPost, "/api/v1/scenarios/cloud-native-control/deploy", map[string]any{
		"node_id":            node.ID,
		"prefix":             "prod-cp",
		"auto_wire_canaries": true,
		"start":              true,
	})
	if st != http.StatusCreated {
		t.Fatalf("deploy scenario status=%d resp=%v", st, resp)
	}
	dData := resp["data"].(map[string]any)
	if dData["scenario_id"] != "cloud-native-control" || dData["scenario_group"] != "prod-cp-cloud-native-control" {
		t.Fatalf("unexpected scenario deploy metadata: %#v", dData)
	}
	canaryID, _ := dData["canary_id"].(string)
	if canaryID == "" {
		t.Fatalf("expected canary_id from auto_wire_canaries=true, got %#v", dData)
	}
	deployedPots := dData["pots"].([]any)
	if len(deployedPots) != 6 {
		t.Fatalf("deployed pots = %d, want 6", len(deployedPots))
	}

	seenPorts := map[int]bool{2379: true, 9090: true}
	var etcdID string
	for _, raw := range deployedPots {
		pm := raw.(map[string]any)
		port := int(pm["port"].(float64))
		if seenPorts[port] {
			t.Fatalf("scenario allocated colliding port %d", port)
		}
		seenPorts[port] = true
		cfg := pm["config"].(map[string]any)
		if cfg["scenario_group"] != "prod-cp-cloud-native-control" {
			t.Fatalf("pot missing scenario_group tag: %#v", cfg)
		}
		if pm["desired_status"] != "running" {
			t.Fatalf("expected desired_status=running when start=true, got %v", pm["desired_status"])
		}
		if pm["service_code"] == "etcd" || pm["service_code"] == "prometheus" {
			if cfg["canary_token"] != "********" || cfg["canary_host"] == "" || cfg["canary_username"] == "" {
				t.Fatalf("hook pot %s canary fields invalid/unredacted: %#v", pm["service_code"], cfg)
			}
			if pm["service_code"] == "etcd" {
				etcdID = pm["id"].(string)
			}
		}
	}

	// Verify DB holds the real canary token (distinct from redaction mask) and matches Canary attribution.
	var storedEtcd store.PotInstance
	if err := api.db.First(&storedEtcd, "id = ?", etcdID).Error; err != nil {
		t.Fatal(err)
	}
	var etcdCfg map[string]any
	_ = json.Unmarshal(storedEtcd.Config, &etcdCfg)
	realToken, _ := etcdCfg["canary_token"].(string)
	if realToken == "" || realToken == "********" {
		t.Fatalf("stored etcd canary_token was not persisted: %q", realToken)
	}
	payload := map[string]any{"token": realToken}
	var tags []string
	if !api.attributeCanaryOnIngest(payload, &tags, "http.request", time.Now().UTC()) {
		t.Fatal("expected injected scenario canary_token to match attributeCanaryOnIngest")
	}

	// Verify GET /api/v1/pots and GET /api/v1/pots/:id redact canary_token for viewer sessions.
	st, resp = doAuthedJSON(t, router, viewerToken, http.MethodGet, "/api/v1/pots?node_id="+node.ID, nil)
	if st != http.StatusOK {
		t.Fatalf("viewer GET /api/v1/pots status=%d resp=%v", st, resp)
	}
	foundRedacted := false
	for _, raw := range resp["data"].(map[string]any)["items"].([]any) {
		pm := raw.(map[string]any)
		if pm["id"] == etcdID {
			foundRedacted = true
			if got := pm["config"].(map[string]any)["canary_token"]; got != "********" {
				t.Fatalf("viewer GET /api/v1/pots leaked canary_token: %#v", got)
			}
		}
	}
	if !foundRedacted {
		t.Fatalf("etcd pot %s missing from GET /api/v1/pots", etcdID)
	}
	st, resp = doAuthedJSON(t, router, viewerToken, http.MethodGet, "/api/v1/pots/"+etcdID, nil)
	if st != http.StatusOK || resp["data"].(map[string]any)["config"].(map[string]any)["canary_token"] != "********" {
		t.Fatalf("viewer GET /api/v1/pots/:id leaked canary_token: %d %#v", st, resp)
	}

	// Verify PUT /api/v1/pots/:id with redacted placeholder preserves the real DB secret.
	st, resp = doAuthedJSON(t, router, adminToken, http.MethodPut, "/api/v1/pots/"+etcdID, map[string]any{
		"name": "etcd-updated",
		"config": map[string]any{
			"scenario_group":  "prod-cp-cloud-native-control",
			"canary_host":     etcdCfg["canary_host"],
			"canary_username": etcdCfg["canary_username"],
			"canary_token":    "********",
		},
	})
	if st != http.StatusOK || resp["data"].(map[string]any)["config"].(map[string]any)["canary_token"] != "********" {
		t.Fatalf("PUT /api/v1/pots/:id unexpected response: %d %#v", st, resp)
	}
	var updatedEtcd store.PotInstance
	if err := api.db.First(&updatedEtcd, "id = ?", etcdID).Error; err != nil {
		t.Fatal(err)
	}
	var updatedEtcdCfg map[string]any
	_ = json.Unmarshal(updatedEtcd.Config, &updatedEtcdCfg)
	if updatedEtcdCfg["canary_token"] != realToken {
		t.Fatalf("PUT /api/v1/pots/:id clobbered canary_token: got %q, want %q", updatedEtcdCfg["canary_token"], realToken)
	}

	var refreshedNode store.Node
	if err := api.db.First(&refreshedNode, "id = ?", node.ID).Error; err != nil {
		t.Fatal(err)
	}
	if refreshedNode.PotRevision <= 1 {
		t.Fatalf("expected node pot_revision advanced after scenario deploy, got %d", refreshedNode.PotRevision)
	}
}
