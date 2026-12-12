package protocol_test

import (
	"errors"
	"reflect"
	"testing"

	"github.com/honeynet/honeynet/internal/agent/pots"
	"github.com/honeynet/honeynet/internal/agent/protocol"
)

func TestProbePattern(t *testing.T) {
	discovery := []string{"agent_discovery"}
	envelope := []string{"agent_discovery", "tool_protocol"}
	for _, tc := range []struct {
		hits           int
		current, prior []string
		want           string
	}{
		{1, envelope, nil, "single"},
		{2, envelope, discovery, "discovery_then_protocol"},
		{2, envelope, envelope, "repeated"},
		{3, []string{"tool_protocol", "agent_discovery"}, envelope, "repeated"},
		{3, []string{"model_endpoint"}, envelope, "discovery_then_protocol"},
		{3, discovery, envelope, "combined"},
		{1, discovery, discovery, ""},
		{2, discovery, nil, ""},
		{2, []string{"tool_protocol", "tool_protocol"}, discovery, ""},
		{2, []string{"untrusted"}, discovery, ""},
		{4, envelope, discovery, ""},
	} {
		if got := protocol.ProbePattern(tc.hits, tc.current, tc.prior); got != tc.want {
			t.Errorf("hits=%d current=%v previous=%v: got %q, want %q", tc.hits, tc.current, tc.prior, got, tc.want)
		}
	}
}

func TestInteractionProtocol(t *testing.T) {
	web := map[string]any{"ai_defense": true, "ai_interaction": true, "ai_chat": true}
	terminal := map[string]any{"ai_terminal": true}
	for _, tc := range []struct {
		service        string
		config         map[string]any
		valid, guarded bool
	}{
		{"ssh", nil, true, false},
		{"telnet", map[string]any{"ai_terminal": false}, true, false},
		{"https", map[string]any{"ai_defense": true, "ai_interaction": true}, true, false},
		{"http", web, true, true}, {"https", web, true, true},
		{"ssh", terminal, true, true}, {"telnet", terminal, true, true},
		{"http", terminal, false, true}, {"ssh", web, false, true},
		{"http", map[string]any{"ai_chat": true}, false, true},
		{"telnet", map[string]any{"ai_terminal": "true"}, false, false},
		{"ssh", map[string]any{"ai_terminal": true, "ai_defense": true}, false, true},
	} {
		target := protocol.PotTarget{Service: tc.service, Config: tc.config}
		wire := target.WireTarget()
		if !reflect.DeepEqual(wire.LocalTarget(), target) ||
			(protocol.ValidateInteraction(tc.service, tc.config) == nil) != tc.valid {
			t.Errorf("target not handled consistently: %v", target)
		}
		// Emulate a legacy runtime that passes the wire code to its factory.
		_, err := pots.New(wire.Service)
		if errors.Is(err, pots.ErrUnsupportedService) != tc.guarded {
			t.Errorf("unexpected downgrade behavior for %v: %v", target, err)
		}
	}
}
