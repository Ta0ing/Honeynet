package protocol

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// ClientAssessmentKey stores the passive L1/L2/L3 actor assessment on HTTP events.
const ClientAssessmentKey = "client_assessment"

// Canonical passive actor classes produced by the 3-level classifier.
const (
	ActorClassMassScanner       = "mass_scanner"
	ActorClassSpoofedTool       = "spoofed_tool"
	ActorClassAutonomousCrawler = "autonomous_crawler"
	ActorClassHeadlessBrowser   = "headless_browser"
	ActorClassInteractiveHuman  = "interactive_human"
	ActorClassUnknown           = "unknown"

	MaxAssessmentSignals = 16
)

// ClientAssessment summarizes passive cross-layer human/bot classification
// derived without active exploitation or third-party exfiltration.
type ClientAssessment struct {
	ActorClass  string   `json:"actor_class"`
	Confidence  int      `json:"confidence"`
	Signals     []string `json:"signals,omitempty"`
	FaviconMMH3 int32    `json:"favicon_mmh3,omitempty"`
}

// NormalizeActorClass canonicalizes an actor class string to one of the
// supported passive classification states.
func NormalizeActorClass(class string) string {
	switch strings.ToLower(strings.TrimSpace(class)) {
	case ActorClassMassScanner:
		return ActorClassMassScanner
	case ActorClassSpoofedTool:
		return ActorClassSpoofedTool
	case ActorClassAutonomousCrawler:
		return ActorClassAutonomousCrawler
	case ActorClassHeadlessBrowser:
		return ActorClassHeadlessBrowser
	case ActorClassInteractiveHuman:
		return ActorClassInteractiveHuman
	default:
		return ActorClassUnknown
	}
}

func sanitizeClientAssessment(ca ClientAssessment) ClientAssessment {
	ca.ActorClass = NormalizeActorClass(ca.ActorClass)
	if ca.Confidence < 0 {
		ca.Confidence = 0
	} else if ca.Confidence > 100 {
		ca.Confidence = 100
	}
	if len(ca.Signals) > 0 {
		out := make([]string, 0, min(len(ca.Signals), MaxAssessmentSignals))
		for _, sig := range ca.Signals {
			sig = TruncateUTF8Safe(strings.TrimSpace(sig), 64)
			if sig == "" || slices.Contains(out, sig) {
				continue
			}
			out = append(out, sig)
			if len(out) == MaxAssessmentSignals {
				break
			}
		}
		ca.Signals = out
	} else {
		ca.Signals = nil
	}
	return ca
}

// AttachClientAssessment writes a sanitized ClientAssessment into
// ev.Payload["client_assessment"] as a JSON-compatible map[string]any.
func AttachClientAssessment(ev *Event, ca ClientAssessment) {
	if ev == nil {
		return
	}
	ca = sanitizeClientAssessment(ca)
	if ev.Payload == nil {
		ev.Payload = map[string]any{}
	}
	doc := map[string]any{
		"actor_class": ca.ActorClass,
		"confidence":  ca.Confidence,
	}
	if len(ca.Signals) > 0 {
		doc["signals"] = ca.Signals
	}
	if ca.FaviconMMH3 != 0 {
		doc["favicon_mmh3"] = ca.FaviconMMH3
	}
	ev.Payload[ClientAssessmentKey] = doc
}

// ReadClientAssessment reconstructs ClientAssessment from Event.Payload across
// both in-memory maps and JSON-round-tripped payloads.
func ReadClientAssessment(payload map[string]any) (ClientAssessment, bool) {
	if len(payload) == 0 {
		return ClientAssessment{}, false
	}
	raw, exists := payload[ClientAssessmentKey]
	if !exists || raw == nil {
		return ClientAssessment{}, false
	}
	var parsed ClientAssessment
	switch typed := raw.(type) {
	case ClientAssessment:
		parsed = typed
	case *ClientAssessment:
		if typed == nil {
			return ClientAssessment{}, false
		}
		parsed = *typed
	case map[string]any:
		parsed = clientAssessmentFromMap(typed)
	case json.RawMessage:
		if json.Unmarshal(typed, &parsed) != nil {
			return ClientAssessment{}, false
		}
	case []byte:
		if json.Unmarshal(typed, &parsed) != nil {
			return ClientAssessment{}, false
		}
	default:
		encoded, err := json.Marshal(typed)
		if err != nil || json.Unmarshal(encoded, &parsed) != nil {
			return ClientAssessment{}, false
		}
	}
	return sanitizeClientAssessment(parsed), true
}

func clientAssessmentFromMap(m map[string]any) ClientAssessment {
	out := ClientAssessment{
		ActorClass: firstString(m, "actor_class"),
	}
	switch v := m["confidence"].(type) {
	case int:
		out.Confidence = v
	case int64:
		out.Confidence = int(v)
	case float64:
		out.Confidence = int(v)
	case json.Number:
		if n, err := v.Int64(); err == nil {
			out.Confidence = int(n)
		}
	}
	switch v := m["favicon_mmh3"].(type) {
	case int32:
		out.FaviconMMH3 = v
	case int:
		out.FaviconMMH3 = int32(v)
	case int64:
		out.FaviconMMH3 = int32(v)
	case float64:
		out.FaviconMMH3 = int32(v)
	case json.Number:
		if n, err := v.Int64(); err == nil {
			out.FaviconMMH3 = int32(n)
		}
	}
	switch v := m["signals"].(type) {
	case []string:
		out.Signals = append(out.Signals, v...)
	case []any:
		for _, elem := range v {
			if s, ok := elem.(string); ok {
				out.Signals = append(out.Signals, s)
			}
		}
	}
	return out
}

const (
	stackHintCacheLimit = 4096
	stackHintTTL        = 10 * time.Minute
)

type stackHintEntry struct {
	ip        string
	hint      string
	updatedAt time.Time
}

var (
	stackHintNow   = time.Now
	stackHintStore = struct {
		mu        sync.Mutex
		entries   map[string]stackHintEntry
		order     []string
		lastPrune time.Time
	}{
		entries: make(map[string]stackHintEntry),
	}
)

func pruneStackHintsLocked(now time.Time) {
	for ip, entry := range stackHintStore.entries {
		if now.Sub(entry.updatedAt) > stackHintTTL {
			delete(stackHintStore.entries, ip)
		}
	}
	stackHintStore.lastPrune = now
	compactStringOrder(stackHintStore.entries, &stackHintStore.order, stackHintCacheLimit)
}

// PruneExpiredStackHints removes entries expired as of now and compacts the
// FIFO eviction queue so both map size and slice capacity stay bounded.
func PruneExpiredStackHints(now time.Time) int {
	stackHintStore.mu.Lock()
	defer stackHintStore.mu.Unlock()
	pruneStackHintsLocked(now)
	return len(stackHintStore.entries)
}

// StackHintCacheStats returns the current entry count, FIFO order length, and
// underlying FIFO slice capacity for monitoring cache bounds.
func StackHintCacheStats() (entries, orderLen, orderCap int) {
	stackHintStore.mu.Lock()
	defer stackHintStore.mu.Unlock()
	return len(stackHintStore.entries), len(stackHintStore.order), cap(stackHintStore.order)
}

func compactStringOrder[V any](m map[string]V, order *[]string, limit int) {
	if len(m) == 0 {
		*order = nil
		return
	}
	if len(*order) == len(m) && cap(*order) <= limit {
		return
	}
	compacted := make([]string, 0, min(len(m)+1, limit))
	for _, k := range *order {
		if _, ok := m[k]; ok {
			compacted = append(compacted, k)
			if len(compacted) == limit {
				break
			}
		}
	}
	*order = compacted
}

func upsertBoundedOrder[V any](m map[string]V, order *[]string, limit int, key string, val V) {
	if _, exists := m[key]; !exists {
		compactStringOrder(m, order, limit)
		if len(m) >= limit {
			popped := 0
			for popped < len(*order) && len(m)-popped >= limit {
				delete(m, (*order)[popped])
				popped++
			}
			if popped > 0 {
				rem := copy(*order, (*order)[popped:])
				clear((*order)[rem:])
				*order = (*order)[:rem]
			}
			for len(m) >= limit {
				for k := range m {
					delete(m, k)
					break
				}
			}
		}
		if len(*order)+1 > cap(*order) && cap(*order)*2 > limit {
			next := make([]string, len(*order), limit)
			copy(next, *order)
			*order = next
		}
		*order = append(*order, key)
	}
	m[key] = val
}

// RecordStackHint caches the latest passive L3/L4 TCP SYN stack_hint observed
// for a canonical source IP so L7 HTTP pots can cross-check OS/UA mismatches
// without emitting any outbound probes.
func RecordStackHint(ip, hint string) {
	hint = strings.TrimSpace(hint)
	if ip == "" || hint == "" {
		return
	}
	addr, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(ip), "[]"))
	if err != nil || !addr.IsValid() {
		return
	}
	canonical := addr.Unmap().WithZone("").String()

	stackHintStore.mu.Lock()
	defer stackHintStore.mu.Unlock()
	now := stackHintNow()

	if len(stackHintStore.entries) >= stackHintCacheLimit ||
		len(stackHintStore.order) > len(stackHintStore.entries) ||
		now.Sub(stackHintStore.lastPrune) >= time.Minute {
		pruneStackHintsLocked(now)
	}
	upsertBoundedOrder(stackHintStore.entries, &stackHintStore.order, stackHintCacheLimit, canonical, stackHintEntry{
		ip:        canonical,
		hint:      hint,
		updatedAt: now,
	})
}

// LookupStackHint returns a recent passive TCP SYN stack_hint for ip if still
// within the 10-minute observation window.
func LookupStackHint(ip string) string {
	if ip == "" {
		return ""
	}
	addr, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(ip), "[]"))
	if err != nil || !addr.IsValid() {
		return ""
	}
	canonical := addr.Unmap().WithZone("").String()

	stackHintStore.mu.Lock()
	defer stackHintStore.mu.Unlock()
	now := stackHintNow()

	entry, ok := stackHintStore.entries[canonical]
	if !ok {
		return ""
	}
	if now.Sub(entry.updatedAt) > stackHintTTL {
		delete(stackHintStore.entries, canonical)
		compactStringOrder(stackHintStore.entries, &stackHintStore.order, stackHintCacheLimit)
		return ""
	}
	return entry.hint
}
