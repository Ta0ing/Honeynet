package pots

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
)

// The small, socket-only model chooses a trend. The agent owns the queue,
// all displayed text and the history. No raw input can enter the prompt.
func compactRequest(p statusPrompt) []byte {
	topic := p.Stage
	if topic == "chat" {
		topic = p.Activity
	}
	switch topic {
	case "details", "history", "total":
	default:
		topic = "status"
	}
	body, _ := json.Marshal(map[string]any{
		"model": "hn-reports", "stream": false, "max_tokens": 6,
		"prompt":      fmt.Sprintf("Queue %s %d/%d trend:", topic, p.Last.Processed, p.Last.Queued),
		"grammar":     "root ::= \"up\" | \"down\" | \"flat\" | \"slow\" | \"fast\"",
		"temperature": 1, "top_k": 5,
	})
	return body
}

// Read the envelope and its one choice without accepting duplicate keys or
// case-folded field names. Provider metadata is ignored.
func modelObject(raw []byte) map[string]json.RawMessage {
	d := json.NewDecoder(bytes.NewReader(raw))
	if start, _ := d.Token(); start != json.Delim('{') {
		return nil
	}
	fields := make(map[string]json.RawMessage)
	for d.More() {
		key, err := d.Token()
		k, ok := key.(string)
		var value json.RawMessage
		if err != nil || !ok || fields[k] != nil || d.Decode(&value) != nil {
			return nil
		}
		fields[k] = value
	}
	if _, err := d.Token(); err != nil || d.InputOffset() != int64(len(raw)) {
		return nil
	}
	return fields
}

func parseCompactResponse(raw []byte, p statusPrompt) (statusAnswer, bool) {
	var choices []json.RawMessage
	if len(raw) > maxDecoyResponse || json.Unmarshal(modelObject(bytes.TrimSpace(raw))["choices"], &choices) != nil || len(choices) != 1 {
		return statusAnswer{}, false
	}
	c := modelObject(choices[0])
	for key := range c {
		switch key {
		case "text", "finish_reason", "index", "logprobs":
		default:
			return statusAnswer{}, false
		}
	}
	var trend string
	if string(c["finish_reason"]) != "\"stop\"" || json.Unmarshal(c["text"], &trend) != nil {
		return statusAnswer{}, false
	}
	processed, queued := 0, 0
	switch trend {
	case "up":
		queued = 1
	case "down":
		queued = -1
	case "slow":
		processed, queued = -1, 1
	case "fast":
		processed, queued = 1, -1
	case "flat":
	default:
		return statusAnswer{}, false
	}
	opts := p.options()
	// Clamp at the ends. A forced shift excludes the previous queue value.
	step := func(values []int, last, delta int) int {
		i, found := slices.BinarySearch(values, last)
		if !found && delta >= 0 {
			delta = 0
		}
		return values[max(0, min(len(values)-1, i+delta))]
	}
	a := statusAnswer{statusSample: statusSample{
		Status:    p.Last.Status,
		Processed: step(opts.processed, p.Last.Processed, processed),
		Queued:    step(opts.queued, p.Last.Queued, queued),
	}}
	if !slices.Contains(opts.status, a.Status) {
		return statusAnswer{}, false
	}
	if len(opts.notes) != 0 {
		switch {
		case p.Stage == "history" || p.Activity == "history":
			a.Note = reportNotes[2]
		case p.Activity == "total" || processed > 0:
			a.Note = reportNotes[1]
		default:
			a.Note = reportNotes[0]
		}
	}
	return a, true
}
