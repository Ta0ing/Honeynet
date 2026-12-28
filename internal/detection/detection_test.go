package detection

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func TestMatcherAllPatternsAndMinCount(t *testing.T) {
	rules := []Rule{{ID: "1", Key: "test", Name: "SQL injection", Severity: "high", Patterns: []Pattern{
		{ID: "method", Field: "method", Operator: PatternContains, Value: "GET", MinCount: 1},
		{ID: "payload", Field: "raw", Operator: PatternContains, Value: "../", MinCount: 2},
	}}}
	matcher, err := Compile(rules)
	if err != nil {
		t.Fatal(err)
	}
	hits := matcher.Match(Event{RawPacket: "GET /?a=../../ HTTP/1.1\r\n\r\n", Payload: map[string]any{"method": "GET"}}, "agent")
	if len(hits) != 1 || hits[0].Severity != "high" {
		t.Fatalf("unexpected hits: %#v", hits)
	}
}

func TestImportBuiltinRules(t *testing.T) {
	_, current, _, _ := runtime.Caller(0)
	directory := filepath.Join(filepath.Dir(current), "..", "..", "cve-rules-decrypted", "Yara")
	rules, err := ImportRuleDirectory(directory)
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 54 {
		t.Fatalf("expected 54 rule blocks, got %d", len(rules))
	}
	valid := 0
	var cve8341 *Rule
	for i := range rules {
		if rules[i].ValidationError == "" {
			valid++
		}
		if rules[i].Rule.ExternalID == "100000008" || strings.Contains(rules[i].Rule.Key, "CVE_2019_8341") {
			cve8341 = &rules[i].Rule
		}
	}
	if valid != 53 {
		t.Fatalf("expected 53 portable rules (including boolean CVE-2019-8341), got %d", valid)
	}
	if cve8341 == nil || cve8341.Condition == "" {
		t.Fatalf("expected CVE-2019-8341 to import with portable boolean Condition, got %#v", cve8341)
	}
	matcher, err := Compile([]Rule{*cve8341})
	if err != nil {
		t.Fatalf("compile CVE-2019-8341: %v", err)
	}
	// Match boolean OR branches ($payload0..2 and $payload3..4) with $method = "GET"
	branch1 := "GET /render?tpl={{x.__class__.__base__.__subclasses__()}} HTTP/1.1\r\n\r\n"
	if hits := matcher.Match(Event{RawPacket: branch1, Payload: map[string]any{"method": "GET"}}, "server"); len(hits) != 1 {
		t.Fatalf("expected CVE-2019-8341 branch 1 hit, got %#v", hits)
	}
	branch2 := "GET /render?cmd=config['RUNCMD']&opt=SHELL=TRUE HTTP/1.1\r\n\r\n"
	if hits := matcher.Match(Event{RawPacket: branch2, Payload: map[string]any{"method": "GET"}}, "server"); len(hits) != 1 {
		t.Fatalf("expected CVE-2019-8341 branch 2 hit, got %#v", hits)
	}
	if hits := matcher.Match(Event{RawPacket: branch1, Payload: map[string]any{"method": "POST"}}, "server"); len(hits) != 0 {
		t.Fatalf("expected non-matching method to fail condition, got %#v", hits)
	}
}

func TestBooleanConditionsWildcardsCountsAndTaxonomy(t *testing.T) {
	rule := Rule{
		ID:               "r-bool-1",
		Key:              "custom:webshell-dropper",
		Name:             "Multi-branch Webshell Dropper",
		Severity:         "critical",
		Condition:        "$method and not $healthcheck and (2 of ($stage*) or any of ($exec*)) and #sep >= 2",
		MITRETechniques:  []string{"t1190", "T1059.004", "T1190"},
		EngageActivities: []string{"eac0005", "EAC0011"},
		Patterns: []Pattern{
			{ID: "method", Field: "method", Operator: PatternContains, Value: "POST"},
			{ID: "healthcheck", Field: "path", Operator: PatternContains, Value: "/healthz"},
			{ID: "stage1", Field: "body", Operator: PatternContains, Value: "Runtime.getRuntime"},
			{ID: "stage2", Field: "body", Operator: PatternContains, Value: "ProcessBuilder"},
			{ID: "stage3", Field: "body", Operator: PatternContains, Value: "defineClass"},
			{ID: "exec_sh", Field: "body", Operator: PatternContains, Value: "/bin/sh"},
			{ID: "exec_ps", Field: "body", Operator: PatternContains, Value: "powershell.exe", NoCase: true},
			{ID: "sep", Field: "body", Operator: PatternContains, Value: ";"},
		},
	}
	matcher, err := Compile([]Rule{rule})
	if err != nil {
		t.Fatalf("compile boolean rule: %v", err)
	}

	// 1. Matches via "2 of ($s*)" + "#sep >= 2"
	hits := matcher.Match(Event{Payload: map[string]any{
		"method": "POST",
		"path":   "/upload.jsp",
		"body":   "ProcessBuilder pb; defineClass(b); run();",
	}}, "server")
	if len(hits) != 1 {
		t.Fatalf("expected 1 hit via 2 of ($s*), got %#v", hits)
	}
	if !slices.Equal(hits[0].MITRETechniques, []string{"T1190", "T1059.004"}) {
		t.Fatalf("mitre_techniques = %#v", hits[0].MITRETechniques)
	}
	if !slices.Equal(hits[0].EngageActivities, []string{"EAC0005", "EAC0011"}) {
		t.Fatalf("engage_activities = %#v", hits[0].EngageActivities)
	}

	// 2. Matches via "any of ($exec*)"
	hits = matcher.Match(Event{Payload: map[string]any{
		"method": "POST",
		"path":   "/api/cmd",
		"body":   "POWERSHELL.EXE -enc a;b;c",
	}}, "agent")
	if len(hits) != 1 {
		t.Fatalf("expected 1 hit via any of ($exec*), got %#v", hits)
	}

	// 3. Blocked by "not $healthcheck"
	hits = matcher.Match(Event{Payload: map[string]any{
		"method": "POST",
		"path":   "/healthz",
		"body":   "/bin/sh -c id; echo ok;",
	}}, "server")
	if len(hits) != 0 {
		t.Fatalf("expected not $healthcheck to suppress match, got %#v", hits)
	}

	// 4. Blocked when only 1 of ($s*) matches and no $exec*
	hits = matcher.Match(Event{Payload: map[string]any{
		"method": "POST",
		"path":   "/upload.jsp",
		"body":   "ProcessBuilder only_one; sep2;",
	}}, "server")
	if len(hits) != 0 {
		t.Fatalf("expected 1 of ($s*) without $exec* to not match, got %#v", hits)
	}

	// 5. Blocked when #sep < 2
	hits = matcher.Match(Event{Payload: map[string]any{
		"method": "POST",
		"path":   "/api/cmd",
		"body":   "/bin/sh -c id",
	}}, "server")
	if len(hits) != 0 {
		t.Fatalf("expected #sep >= 2 constraint to reject single-command body, got %#v", hits)
	}
}

func TestConditionValidationAndRecursionBounds(t *testing.T) {
	basePatterns := []Pattern{
		{ID: "a1", Field: "raw", Operator: PatternContains, Value: "foo"},
		{ID: "a2", Field: "raw", Operator: PatternContains, Value: "bar"},
	}
	validConds := []string{
		"",
		"all of them",
		"any of them",
		"2 of them",
		"all of ($a*)",
		"any of ($a*)",
		"1 of ($a1, $a2)",
		"($a1 and not $a2) or ($a2 and not $a1)",
	}
	for _, cond := range validConds {
		r := Rule{Key: "k", Name: "n", Condition: cond, Patterns: basePatterns}
		if err := ValidateRule(r); err != nil {
			t.Fatalf("expected condition %q to be valid, got %v", cond, err)
		}
	}

	deepParens := strings.Repeat("(", 40) + "$a1" + strings.Repeat(")", 40)
	invalidCases := []struct {
		name string
		rule Rule
	}{
		{"unknown ref", Rule{Key: "k", Name: "n", Condition: "$missing", Patterns: basePatterns}},
		{"empty wildcard match", Rule{Key: "k", Name: "n", Condition: "any of ($z*)", Patterns: basePatterns}},
		{"quantifier zero", Rule{Key: "k", Name: "n", Condition: "0 of ($a*)", Patterns: basePatterns}},
		{"quantifier exceeds set", Rule{Key: "k", Name: "n", Condition: "3 of ($a*)", Patterns: basePatterns}},
		{"unclosed paren", Rule{Key: "k", Name: "n", Condition: "($a1 or $a2", Patterns: basePatterns}},
		{"trailing token", Rule{Key: "k", Name: "n", Condition: "$a1 $a2", Patterns: basePatterns}},
		{"recursion depth exceeded", Rule{Key: "k", Name: "n", Condition: deepParens, Patterns: basePatterns}},
		{"unsupported offset syntax", Rule{Key: "k", Name: "n", Condition: "@a1[1] < 10", Patterns: basePatterns}},
		{"bad MITRE ID", Rule{Key: "k", Name: "n", MITRETechniques: []string{"NOT_MITRE"}, Patterns: basePatterns}},
		{"bad Engage ID", Rule{Key: "k", Name: "n", EngageActivities: []string{"ENGAGE123"}, Patterns: basePatterns}},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateRule(tc.rule); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
}

func TestPatternHexWildcardsAcrossRawBodyAndDecodedBytes(t *testing.T) {
	// PE MZ...PE\x00\x00 header with variable 2-byte offset + nibble wildcard
	peRule := Rule{
		ID:       "hex-pe",
		Key:      "custom:pe-header",
		Name:     "Portable Executable Upload",
		Severity: "high",
		Patterns: []Pattern{
			{ID: "mz_pe", Field: "body", Operator: PatternHex, Value: "4D 5A ?? ?0 50 45 00 00"},
		},
	}
	matcher, err := Compile([]Rule{peRule})
	if err != nil {
		t.Fatalf("compile hex rule: %v", err)
	}

	sampleBinary := []byte{0x4D, 0x5A, 0x90, 0xF0, 0x50, 0x45, 0x00, 0x00, 0xDE, 0xAD}

	// 1. Direct raw bytes in Payload["body"]
	if hits := matcher.Match(Event{Payload: map[string]any{"body": string(sampleBinary)}}, "server"); len(hits) != 1 {
		t.Fatalf("expected raw string body hex match, got %#v", hits)
	}
	if hits := matcher.Match(Event{Payload: map[string]any{"body": sampleBinary}}, "server"); len(hits) != 1 {
		t.Fatalf("expected []byte body hex match, got %#v", hits)
	}

	// 2. Base64-encoded body and body_base64 companion field
	b64 := base64.StdEncoding.EncodeToString(sampleBinary)
	if hits := matcher.Match(Event{Payload: map[string]any{"body": b64}}, "server"); len(hits) != 1 {
		t.Fatalf("expected base64 body hex match, got %#v", hits)
	}
	if hits := matcher.Match(Event{Payload: map[string]any{"body_base64": b64}}, "server"); len(hits) != 1 {
		t.Fatalf("expected body_base64 hex match, got %#v", hits)
	}

	// 3. Hex-encoded, \xHH-escaped, and %HH URL-encoded binary stagers on raw field
	rawHexRule := peRule
	rawHexRule.Patterns = []Pattern{{ID: "mz_pe", Field: "raw", Operator: PatternHex, Value: "{ 4D 5A ?? ?? 50 45 00 00 }"}}
	rawMatcher, err := Compile([]Rule{rawHexRule})
	if err != nil {
		t.Fatal(err)
	}
	for _, encoded := range []string{
		"4d5a889950450000",
		`\x4d\x5a\x11\x22\x50\x45\x00\x00`,
		"GET /?p=%4D%5A%AA%BB%50%45%00%00 HTTP/1.1\r\n\r\n",
		"POST /up HTTP/1.1\r\nContent-Length: 16\r\n\r\n" + b64,
	} {
		if hits := rawMatcher.Match(Event{RawPacket: encoded}, "server"); len(hits) != 1 {
			t.Fatalf("expected hex match on encoded raw payload %q, got %#v", encoded, hits)
		}
	}

	// 4. Negative check when nibble mask (?0) fails (0x91 & 0x0F != 0x00)
	nonMatching := []byte{0x4D, 0x5A, 0x90, 0x91, 0x50, 0x45, 0x00, 0x00}
	if hits := matcher.Match(Event{Payload: map[string]any{"body": nonMatching}}, "server"); len(hits) != 0 {
		t.Fatalf("expected nibble mismatch to fail, got %#v", hits)
	}

	// 5. Invalid hex patterns rejected at validation time
	for _, badHex := range []string{"", "?? ??", "4D 5", "4D ZZ", "{ }"} {
		badRule := peRule
		badRule.Patterns = []Pattern{{ID: "bad", Field: "raw", Operator: PatternHex, Value: badHex}}
		if err := ValidateRule(badRule); err == nil {
			t.Fatalf("expected invalid hex pattern %q to fail validation", badHex)
		}
	}
}

func TestImportDirectorySupportsHexStringsAndMITREMetadata(t *testing.T) {
	dir := t.TempDir()
	yaraContent := `
rule Custom_ELF_Dropper {
    meta:
        id = 9000001
        name = "ELF Stager Upload"
        priority = "critical"
        mitre_techniques = "T1190, T1059.004"
        engage_activities = "EAC0005, EAC0011"
    strings:
        $elf = { 7F 45 4C 46 ?? 01 01 }
        $sh1 = "/bin/sh"
        $sh2 = "/bin/bash"
    condition:
        $elf and any of ($sh*)
}
`
	if err := os.WriteFile(filepath.Join(dir, "elf_dropper.yar"), []byte(yaraContent), 0o600); err != nil {
		t.Fatal(err)
	}
	imported, err := ImportRuleDirectory(dir)
	if err != nil || len(imported) != 1 {
		t.Fatalf("ImportRuleDirectory = %#v, err=%v", imported, err)
	}
	item := imported[0]
	if item.ValidationError != "" {
		t.Fatalf("unexpected validation error: %s", item.ValidationError)
	}
	if item.Rule.Condition != "$elf and any of ($sh*)" {
		t.Fatalf("unexpected imported condition: %q", item.Rule.Condition)
	}
	if !slices.Equal(item.Rule.MITRETechniques, []string{"T1190", "T1059.004"}) ||
		!slices.Equal(item.Rule.EngageActivities, []string{"EAC0005", "EAC0011"}) {
		t.Fatalf("unexpected imported taxonomy: mitre=%v engage=%v", item.Rule.MITRETechniques, item.Rule.EngageActivities)
	}
	matcher, err := Compile([]Rule{item.Rule})
	if err != nil {
		t.Fatal(err)
	}
	payload := "\x7fELF\x02\x01\x01\x00\x00/bin/bash -i"
	hits := matcher.Match(Event{RawPacket: payload}, "server")
	if len(hits) != 1 || hits[0].Severity != "critical" {
		t.Fatalf("expected ELF dropper hit, got %#v", hits)
	}
}
