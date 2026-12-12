package httpapi

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/store"
)

func TestModelCapabilityExpiresWithReport(t *testing.T) {
	h, beat := operationsFixture(t)
	base := beat["capabilities"].([]string)
	check := func(want string) {
		t.Helper()
		var node store.Node
		if err := h.db.First(&node, "id = ?", h.nodeID).Error; err != nil {
			t.Fatal(err)
		}
		var caps []string
		if err := json.Unmarshal(node.Capabilities, &caps); err != nil {
			t.Fatal(err)
		}
		expected := slices.Clone(base)
		if want != "" {
			expected = append(expected, want)
		}
		slices.Sort(expected)
		if !slices.Equal(caps, expected) {
			t.Fatalf("capabilities %q, expected base with %q", caps, want)
		}
	}
	beat["capabilities"] = append(base, protocol.DecoyModelConfigured)
	h.receive("hello", beat)
	check("")
	h.receive("heartbeat", beat)
	check(protocol.DecoyModelConfigured)
	delete(beat, "capabilities")
	h.receive("heartbeat", beat)
	check("")
	for _, extra := range [][]string{
		{protocol.DecoyModelInvalid, protocol.DecoyModelConfigured},
		{"decoy.model.test", protocol.DecoyModelConfigured},
	} {
		beat["capabilities"] = append(base, extra...)
		h.receive("heartbeat", beat)
		check("")
	}
	many := append([]string{protocol.DecoyModelConfigured}, strings.Fields(strings.Repeat("pot.http ", maxNodeCapabilities))...)
	if strings.Contains(string(normalizeCapabilities(append(many, protocol.DecoyModelInvalid))), "decoy.model.") {
		t.Fatal("conflicting state retained")
	}
}

func TestNormalizeCapabilities(t *testing.T) {
	raw := normalizeCapabilities([]string{" pot.SSH ", "pot.ssh", "sense.passive", "invalid capability", "POT.DNS"})
	var got []string
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	want := []string{"pot.dns", "pot.ssh", "sense.passive"}
	if len(got) != len(want) {
		t.Fatalf("normalizeCapabilities() = %v", got)
	}
	for index := range want {
		if got[index] != want[index] {
			t.Fatalf("normalizeCapabilities() = %v, want %v", got, want)
		}
	}
}

func TestNodeSupportsService(t *testing.T) {
	unknown, supported := nodeSupportsService(store.Node{}, "ssh")
	if unknown || supported {
		t.Fatalf("empty capability state = %v, %v", unknown, supported)
	}
	node := store.Node{Capabilities: normalizeCapabilities([]string{"pot.ssh", "decoy.file"})}
	if known, ok := nodeSupportsService(node, "ssh"); !known || !ok {
		t.Fatalf("ssh support = %v, %v", known, ok)
	}
	if known, ok := nodeSupportsService(node, "ftp"); !known || ok {
		t.Fatalf("ftp support = %v, %v", known, ok)
	}
}
