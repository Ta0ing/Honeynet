package protocol

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestEvolutionCapabilitiesAndPersonas(t *testing.T) {
	for _, capName := range []string{
		DecoyMonitorInotifyCapability,
		DecoyMonitorKqueueCapability,
		DecoyMonitorWin32Capability,
	} {
		if !IsDecoyMonitorCapability(capName) {
			t.Fatalf("expected IsDecoyMonitorCapability(%q) = true", capName)
		}
	}
	if IsDecoyMonitorCapability("") || IsDecoyMonitorCapability("decoy.monitor.unknown") {
		t.Fatal("IsDecoyMonitorCapability accepted invalid capability")
	}

	for _, profile := range []string{
		TLSProfileNginxModern,
		TLSProfileIISWindows,
		TLSProfileTomcatJava,
		TLSProfileApplianceLegacy,
	} {
		if !ValidateTLSProfile(profile) {
			t.Fatalf("expected ValidateTLSProfile(%q) = true", profile)
		}
	}
	if ValidateTLSProfile("") || ValidateTLSProfile("unknown-tls") {
		t.Fatal("ValidateTLSProfile accepted invalid TLS profile")
	}

	for _, persona := range []string{
		PersonaWindowsDomain,
		PersonaLinuxApp,
		PersonaK8sWorker,
		PersonaEdgeAppliance,
		PersonaIndustrialGateway,
	} {
		if !ValidatePersona(persona) {
			t.Fatalf("expected ValidatePersona(%q) = true", persona)
		}
	}
	if ValidatePersona("") || ValidatePersona("custom-invalid") {
		t.Fatal("ValidatePersona accepted invalid persona")
	}

	if DarkIPCatchAllCapability != "darkip.catchall" || DarkIPCatchAllEventType != "darkip_catchall_probe" {
		t.Fatalf("unexpected darkip catchall constants: %q / %q", DarkIPCatchAllCapability, DarkIPCatchAllEventType)
	}
}

func TestAuthAttemptAttachReadAndLegacyFallback(t *testing.T) {
	ev := NewEvent("ssh.credential", Endpoint{IP: "198.51.100.12", Port: 44120}, Endpoint{IP: "192.0.2.15", Port: 22}, nil)
	want := AuthAttempt{
		Protocol:          "SSH",
		Username:          "svc-deploy",
		Password:          " cny_7f8e9a0b1c2d ",
		SSHKeyFingerprint: "SHA256:abcdef0123456789",
	}
	AttachAuthAttempt(&ev, want)

	got, ok := ReadAuthAttempt(ev.Payload)
	if !ok {
		t.Fatal("expected ReadAuthAttempt ok=true in memory")
	}
	if got.Protocol != "ssh" || got.Username != "svc-deploy" || got.Password != " cny_7f8e9a0b1c2d " || got.SSHKeyFingerprint != "SHA256:abcdef0123456789" {
		t.Fatalf("unexpected in-memory AuthAttempt: %+v", got)
	}

	raw, err := json.Marshal(ev)
	if err != nil {
		t.Fatalf("marshal event: %v", err)
	}
	var decoded Event
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal event: %v", err)
	}
	gotRoundTrip, ok := ReadAuthAttempt(decoded.Payload)
	if !ok || gotRoundTrip != got {
		t.Fatalf("round-trip ReadAuthAttempt = (%+v, %v), want (%+v, true)", gotRoundTrip, ok, got)
	}

	// Legacy pot payloads without payload["auth_attempt"] must still project credentials cleanly.
	legacyHTTP := map[string]any{
		"username": "ops-admin",
		"password": "canary-legacy-password",
		"path":     "/admin/login",
		"method":   "post",
	}
	gotLegacy, ok := ReadAuthAttempt(legacyHTTP)
	if !ok {
		t.Fatal("expected legacy payload fallback to match AuthAttempt")
	}
	if gotLegacy.Username != "ops-admin" || gotLegacy.Password != "canary-legacy-password" || gotLegacy.URI != "/admin/login" || gotLegacy.Method != "POST" {
		t.Fatalf("unexpected legacy AuthAttempt: %+v", gotLegacy)
	}

	// Alternate ssh_key_fingerprint key from raw map must also normalize.
	altKeyMap := map[string]any{
		AuthAttemptKey: map[string]any{
			"protocol":            "ssh",
			"username":            "git",
			"ssh_key_fingerprint": "SHA256:xyz987",
		},
	}
	if gotAlt, ok := ReadAuthAttempt(altKeyMap); !ok || gotAlt.SSHKeyFingerprint != "SHA256:xyz987" {
		t.Fatalf("unexpected alt ssh_key_fingerprint parse: %+v, ok=%v", gotAlt, ok)
	}

	// Plain unauthenticated web requests must not be misclassified as auth attempts.
	plainWeb := map[string]any{"method": "GET", "path": "/robots.txt", "status": 200}
	if gotPlain, ok := ReadAuthAttempt(plainWeb); ok {
		t.Fatalf("expected plain web request to return ok=false, got %+v", gotPlain)
	}
}

func TestCapturedArtifactsBoundsAndUTF8Preview(t *testing.T) {
	// Build a multi-byte UTF-8 preview (3-byte CJK runes + 4-byte emoji) that crosses byte 512.
	longPreview := strings.Repeat("蜜罐取证载荷🔍", 40) // 40 * (6*3 + 4) = 880 bytes
	inputs := make([]CapturedArtifact, 0, 12)
	for i := 0; i < 12; i++ {
		inputs = append(inputs, CapturedArtifact{
			Kind:        ArtifactKindCommand,
			Name:        fmt.Sprintf("stage-%02d.sh", i),
			SHA256:      "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789",
			Size:        len(longPreview),
			Preview:     longPreview,
			URLs:        []string{"http://198.51.100.88/drop.sh", "http://198.51.100.88/drop.sh", " "},
			ContentType: "text/x-shellscript",
		})
	}

	ev := NewEvent("redis.command", Endpoint{IP: "198.51.100.88", Port: 51234}, Endpoint{IP: "192.0.2.30", Port: 6379}, nil)
	AttachArtifacts(&ev, inputs)

	got := ReadArtifacts(ev.Payload)
	if len(got) != MaxArtifactsPerEvent {
		t.Fatalf("len(ReadArtifacts) = %d, want max %d", len(got), MaxArtifactsPerEvent)
	}
	for i, art := range got {
		if len(art.Preview) > MaxArtifactPreviewBytes {
			t.Fatalf("artifact[%d] preview len = %d > %d", i, len(art.Preview), MaxArtifactPreviewBytes)
		}
		if !utf8.ValidString(art.Preview) {
			t.Fatalf("artifact[%d] preview is not valid UTF-8", i)
		}
		if art.SHA256 != strings.ToLower(inputs[i].SHA256) {
			t.Fatalf("artifact[%d] sha256 not lowercased: %q", i, art.SHA256)
		}
		if len(art.URLs) != 1 || art.URLs[0] != "http://198.51.100.88/drop.sh" {
			t.Fatalf("artifact[%d] urls not deduplicated: %v", i, art.URLs)
		}
	}

	// Verify JSON round-trip and invalid UTF-8 input safety.
	invalidBytes := string([]byte{0xff, 0xfe, 'c', 'u', 'r', 'l', ' '}) + strings.Repeat("中", 200)
	ev2 := NewEvent("web.request", Endpoint{IP: "198.51.100.99", Port: 40000}, Endpoint{IP: "192.0.2.30", Port: 8080}, nil)
	AttachArtifacts(&ev2, []CapturedArtifact{{Kind: "unknown", Preview: invalidBytes, Size: -5}})
	raw, err := json.Marshal(ev2)
	if err != nil {
		t.Fatalf("marshal invalid-byte preview event: %v", err)
	}
	var decoded Event
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal event: %v", err)
	}
	got2 := ReadArtifacts(decoded.Payload)
	if len(got2) != 1 || got2[0].Kind != ArtifactKindPayload || got2[0].Size != 0 {
		t.Fatalf("unexpected sanitized artifact: %+v", got2)
	}
	if len(got2[0].Preview) > MaxArtifactPreviewBytes || !utf8.ValidString(got2[0].Preview) {
		t.Fatalf("invalid preview bounds/utf8 after round-trip: len=%d valid=%v", len(got2[0].Preview), utf8.ValidString(got2[0].Preview))
	}

	// Verify Agent raw artifact format ("download_url" + singular "url" + sub-kinds) round-trips cleanly.
	agentPayload := map[string]any{
		ArtifactsKey: []map[string]any{
			{
				"kind":    "download_url",
				"sha256":  "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
				"size":    34,
				"preview": "http://198.51.100.77/dropper.elf",
				"url":     "http://198.51.100.77/dropper.elf",
			},
			{
				"kind":    "base64_stager",
				"sha256":  "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
				"size":    48,
				"preview": "IyEvYmluL3NoCmN1cmwg...",
			},
			{
				"kind":    "webshell",
				"sha256":  "1111111111111111111111111111111111111111111111111111111111111111",
				"size":    29,
				"preview": "<?php eval($_POST['cmd']); ?>",
			},
		},
	}
	gotAgent := ReadArtifacts(agentPayload)
	if len(gotAgent) != 3 {
		t.Fatalf("len(gotAgent) = %d, want 3", len(gotAgent))
	}
	if gotAgent[0].Kind != ArtifactKindURL || !slices.Equal(gotAgent[0].URLs, []string{"http://198.51.100.77/dropper.elf"}) {
		t.Fatalf("download_url did not normalize to url + URLs: %+v", gotAgent[0])
	}
	if gotAgent[1].Kind != ArtifactKindBase64Stager || gotAgent[2].Kind != ArtifactKindWebshell {
		t.Fatalf("agent sub-kinds were collapsed: %+v / %+v", gotAgent[1], gotAgent[2])
	}
	// Also test json.RawMessage decoding of singular "url".
	rawAgentJSON, _ := json.Marshal(agentPayload[ArtifactsKey])
	gotRawJSON := ReadArtifacts(map[string]any{ArtifactsKey: json.RawMessage(rawAgentJSON)})
	if len(gotRawJSON) != 3 || !slices.Equal(gotRawJSON[0].URLs, []string{"http://198.51.100.77/dropper.elf"}) {
		t.Fatalf("json.RawMessage singular url round-trip failed: %+v", gotRawJSON)
	}
}

func TestCanaryAttributionAttachAndReadRoundTrip(t *testing.T) {
	hitAt := time.Date(2026, 12, 21, 19, 45, 12, 123000000, time.UTC)
	ev := NewEvent("ssh.credential", Endpoint{IP: "198.51.100.55", Port: 54001}, Endpoint{IP: "192.0.2.40", Port: 22}, nil, "ssh")
	want := CanaryAttribution{
		BreadcrumbID:   "00000000-0000-4000-8600-000000000001",
		TokenKind:      "password",
		MatchedField:   "password",
		DecoyID:        "00000000-0000-4000-8800-000000000001",
		DecoyName:      "prod-db-env",
		SourceNodeID:   "00000000-0000-4000-8000-000000000001",
		SourceNodeName: "web-dmz-01",
		SourceIP:       "192.0.2.11",
		DomainID:       "00000000-0000-4000-8300-000000000010",
		DeployedPath:   "/opt/app/.env",
		DecoyLastHitAt: &hitAt,
	}
	AttachCanaryAttribution(&ev, want)
	if !slices.Contains(ev.Tags, TagCanaryPivot) {
		t.Fatalf("expected %q tag in %v", TagCanaryPivot, ev.Tags)
	}

	got, ok := ReadCanaryAttribution(ev.Payload)
	if !ok {
		t.Fatal("expected ReadCanaryAttribution ok=true in memory")
	}
	if got.BreadcrumbID != want.BreadcrumbID || got.DecoyLastHitAt == nil || !got.DecoyLastHitAt.Equal(hitAt) {
		t.Fatalf("in-memory ReadCanaryAttribution = %+v, want %+v", got, want)
	}

	raw, err := json.Marshal(ev)
	if err != nil {
		t.Fatalf("marshal event: %v", err)
	}
	var decoded Event
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal event: %v", err)
	}
	gotRT, ok := ReadCanaryAttribution(decoded.Payload)
	if !ok || gotRT.BreadcrumbID != want.BreadcrumbID || gotRT.DeployedPath != "/opt/app/.env" || gotRT.DecoyLastHitAt == nil || !gotRT.DecoyLastHitAt.Equal(hitAt) {
		t.Fatalf("round-trip ReadCanaryAttribution = (%+v, %v), want %+v", gotRT, ok, want)
	}
}

func TestDarkIPApplyCatchAllOptionalFields(t *testing.T) {
	// Default zero values must omit catch_all_* keys for backward compatibility.
	legacy := DarkIPApply{NodeID: "node-1", Revision: 1, Leases: []DarkIPTarget{}}
	rawLegacy, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawLegacy), "catch_all") {
		t.Fatalf("expected omitempty on catch_all fields, got %s", rawLegacy)
	}

	withCatchAll := DarkIPApply{
		NodeID:         "node-1",
		Revision:       2,
		Leases:         []DarkIPTarget{{LeaseID: "l-1", IP: "192.0.2.210", PrefixLen: 32, Mode: DarkIPModeL3Sinkhole}},
		CatchAllPorts:  true,
		CatchAllBanner: "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n",
	}
	raw, err := json.Marshal(withCatchAll)
	if err != nil {
		t.Fatal(err)
	}
	var decoded DarkIPApply
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if !decoded.CatchAllPorts || decoded.CatchAllBanner != withCatchAll.CatchAllBanner {
		t.Fatalf("unexpected DarkIPApply catch-all round-trip: %+v", decoded)
	}
}
