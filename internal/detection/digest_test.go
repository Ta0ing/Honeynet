package detection

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
)

func TestDigestTracksContentWithoutChangingMatchOrder(t *testing.T) {
	rules := []Rule{{ID: "second", Key: "b", Revision: 9}, {ID: "first", Key: "a", Revision: 1}}
	digest := Digest(rules)
	if rules[0].ID != "second" || digest != Digest([]Rule{rules[1], rules[0]}) || Digest(nil) != Digest([]Rule{}) {
		t.Fatal("digest depends on input order or mutates matching order")
	}
	if digest == Digest(rules[:1]) {
		t.Fatal("deleting a lower-revision rule left digest unchanged")
	}
	rules[1].Patterns = []Pattern{{Value: "changed"}}
	if digest == Digest(rules) {
		t.Fatal("rule content change left digest unchanged")
	}
}

func TestDigestBackwardCompatibilityForLegacyEmptyCondition(t *testing.T) {
	type legacyRuleWire struct {
		ID          string    `json:"id"`
		Key         string    `json:"key"`
		Name        string    `json:"name"`
		Description string    `json:"description,omitempty"`
		Severity    string    `json:"severity"`
		Source      string    `json:"source,omitempty"`
		ExternalID  string    `json:"external_id,omitempty"`
		Revision    int64     `json:"revision"`
		Patterns    []Pattern `json:"patterns"`
	}
	legacy := []legacyRuleWire{{
		ID: "r1", Key: "builtin:test", Name: "Test", Severity: "high", Source: "builtin", Revision: 42,
		Patterns: []Pattern{{ID: "p1", Field: "raw", Operator: PatternContains, Value: "exploit", MinCount: 1}},
	}}
	legacyJSON, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	wantSum := sha256.Sum256(legacyJSON)
	wantDigest := hex.EncodeToString(wantSum[:])

	modern := []Rule{{
		ID: "r1", Key: "builtin:test", Name: "Test", Severity: "high", Source: "builtin", Revision: 42,
		Patterns: []Pattern{{ID: "p1", Field: "raw", Operator: PatternContains, Value: "exploit", MinCount: 1}},
	}}
	if got := Digest(modern); got != wantDigest {
		t.Fatalf("legacy rule digest changed: got %s, want %s", got, wantDigest)
	}

	withCond := []Rule{modern[0]}
	withCond[0].Condition = "any of them"
	if Digest(withCond) == wantDigest {
		t.Fatal("non-empty Condition must change rule digest")
	}

	withMITRE := []Rule{modern[0]}
	withMITRE[0].MITRETechniques = []string{"T1190"}
	if Digest(withMITRE) == wantDigest {
		t.Fatal("MITRETechniques must change rule digest")
	}
}
