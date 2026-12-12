package httpapi

import (
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/datatypes"
)

func testAgentRule(key string, revision int64) store.DetectionRule {
	return store.DetectionRule{
		Base: store.NewBase(), RuleKey: key, Name: key, Enabled: true, AgentEnabled: true,
		Revision: revision, Severity: "low",
		Patterns: datatypes.JSON(`[{"id":"demo","field":"event_type","operator":"contains","value":"test."}]`),
	}
}

func TestAgentRuleReceiptRequiresCurrentCommandAndDigest(t *testing.T) {
	h := newPotHarness(t)
	h.api.detection = &detectionRuntime{}
	h.send()
	low, high := testAgentRule("low", 1), testAgentRule("high", 10)
	for _, rule := range []*store.DetectionRule{&low, &high} {
		if err := h.db.Create(rule).Error; err != nil {
			t.Fatal(err)
		}
	}
	check := func(status string) {
		t.Helper()
		var node store.Node
		if err := h.db.First(&node, "id = ?", h.nodeID).Error; err != nil {
			t.Fatal(err)
		}
		if node.DetectionRuleStatus != status || h.client.rules.verified != (status == "synced") {
			t.Fatalf("status = %q, verified = %v, want %s", node.DetectionRuleStatus, h.client.rules.verified, status)
		}
		if status == "synced" && (node.DetectionRuleDigest != h.client.rules.digest || node.DetectionRuleSyncedAt == nil) {
			t.Fatal("successful receipt is missing its digest or time")
		}
	}
	reply := func(command ruleDelivery, digest string) {
		t.Helper()
		h.receive("result", gin.H{"operation": "rules", "ref_id": command.refID, "success": true,
			"revision": command.revision, "rule_count": command.count, "digest": digest})
	}
	h.api.afterDetectionRuleChange()
	initial := h.client.rules
	if initial.count != 2 || initial.revision != 10 || initial.digest == "" {
		t.Fatalf("incomplete rule snapshot: %+v", initial)
	}
	if err := h.db.Model(&low).Update("agent_enabled", false).Error; err != nil {
		t.Fatal(err)
	}
	h.api.afterDetectionRuleChange()
	current := h.client.rules
	if current.revision != initial.revision || current.digest == initial.digest || current.count != 1 {
		t.Fatal("disabling a lower revision must change the digest")
	}
	reply(initial, initial.digest)
	check("pending")
	reply(current, initial.digest)
	check("stale")
	h.receive("heartbeat", gin.H{"healthy": true, "rule_revision": 10, "rule_count": 1})
	check("stale")

	h.api.afterDetectionRuleChange()
	reply(h.client.rules, "")
	check("pending")
	h.api.afterDetectionRuleChange()
	reply(h.client.rules, current.digest)
	check("synced")
	h.api.afterDetectionRuleChange()
	h.receive("result", gin.H{"operation": "rules", "ref_id": h.client.rules.refID, "success": false, "error": "compile failed"})
	h.receive("heartbeat", gin.H{"healthy": true, "rule_revision": 10, "rule_count": 1})
	check("error")
}
