package pots

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

// Only these finite synthetic values cross the model boundary. Never pass a
// *http.Request, a session identifier or a pot configuration to the provider.
type statusSample struct {
	Status    string `json:"status"`
	Processed int    `json:"processed"`
	Queued    int    `json:"queued"`
}

type statusPrompt struct {
	Stage    string       `json:"stage"`
	Page     int          `json:"page"`
	Previous string       `json:"previous_stage"`
	Activity string       `json:"activity"`
	Last     statusSample `json:"last_sample"`
	Terminal bool         `json:"terminal,omitempty"`
	Shift    bool         `json:"vary_queue,omitempty"`
}

type statusAnswer struct {
	statusSample
	Note string `json:"note,omitempty"`
}

var (
	statusValues    = []string{"healthy", "monitoring", "maintenance"}
	processedValues = []int{32, 48, 64, 80, 96, 112}
	queuedValues    = []int{0, 2, 4, 8, 16, 24}
	// The model can vary an explanation without a free-form output channel.
	reportNotes = []string{
		"Queued reports are counted separately.",
		"Totals include earlier deliveries.",
		"History shows the previous three intervals.",
	}
	// A process-wide cap prevents multiple listeners from flooding one model.
	decoySlots  = make(chan struct{}, 2)
	compactSlot = make(chan struct{}, 1)
	decoyURL    = regexp.MustCompile(`^http://(127\.0\.0\.1|\[::1\]):([1-9][0-9]{0,4})/v1/chat/completions$`)
	decoyName   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`)
)

const (
	maxDecoyResponse       = 16 << 10
	maxDecoyCallsPerMinute = 30
	statusModelTurns       = 12
	decoySocket            = "/run/honeynet-decoy/model.sock"
)

// The first turn establishes a queue state. Subsequent samples must stay
// within one step of the last validated counts, even if the model ignores the schema.
type sampleOptions struct {
	status            []string
	processed, queued []int
	notes             []string
}

func (p statusPrompt) options() sampleOptions {
	opts := sampleOptions{status: statusValues, processed: processedValues, queued: queuedValues}
	if p.Terminal || p.Stage == "chat" {
		opts.notes = reportNotes
	}
	if p.Previous == "" {
		return opts
	}
	adjacent := func(values []int, last int) []int {
		i := slices.Index(values, last)
		return values[max(0, i-1):min(len(values), i+2)]
	}
	opts.status = []string{p.Last.Status}
	opts.processed, opts.queued = adjacent(processedValues, p.Last.Processed), adjacent(queuedValues, p.Last.Queued)
	if p.Shift {
		// After two identical intervals, accept only an adjacent queue
		// length. The same constraint applies to a local fallback.
		opts.queued = slices.DeleteFunc(slices.Clone(opts.queued), func(n int) bool { return n == p.Last.Queued })
	}
	return opts
}

type decoyModel struct {
	url, name, key string
	socket         string
	disabled       string
	client         *http.Client
	mu             sync.Mutex
	reset          time.Time
	calls          int
}

// DecoyModelCapability reports configuration only. Heartbeats must not wake
// the model, send a prompt, or disclose the endpoint, alias or credentials.
func DecoyModelCapability() string {
	switch readDecoyConfig(0).disabled {
	case "":
		return protocol.DecoyModelConfigured
	case "unconfigured":
		return protocol.DecoyModelUnconfigured
	default:
		return protocol.DecoyModelInvalid
	}
}

func readDecoyConfig(listenPort int) *decoyModel {
	m := &decoyModel{
		url: os.Getenv("HONEYPOT_DECOY_MODEL_URL"), name: os.Getenv("HONEYPOT_DECOY_MODEL"),
		key: os.Getenv("HONEYPOT_DECOY_MODEL_KEY"),
	}
	if m.url == "" && m.name == "" && m.key == "" {
		return &decoyModel{disabled: "unconfigured"}
	}
	if runtime.GOOS == "linux" && m.url == "unix://"+decoySocket && m.name == "hn-reports" && m.key == "" {
		// A fixed, private endpoint. Never dial a caller-supplied socket.
		m.socket, m.url = decoySocket, "http://localhost/v1/completions"
		return m
	}
	match := decoyURL.FindStringSubmatch(m.url)
	if match == nil || !decoyName.MatchString(m.name) || len(m.key) > 4096 ||
		strings.IndexFunc(m.key, func(r rune) bool { return r <= ' ' || r > '~' }) >= 0 {
		return &decoyModel{disabled: "invalid_config"}
	}
	if port, err := strconv.ParseUint(match[2], 10, 16); err != nil || int(port) == listenPort {
		return &decoyModel{disabled: "invalid_config"}
	}
	return m
}

func localDecoyModel(listenPort int) *decoyModel {
	m := readDecoyConfig(listenPort)
	if m.disabled == "" {
		m.client = decoyClient(m.socket)
	}
	return m
}

func decoyClient(socket string) *http.Client {
	dialer := &net.Dialer{Timeout: 300 * time.Millisecond}
	dial := dialer.DialContext
	if socket != "" {
		dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", socket)
		}
	}
	return &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			Proxy: nil, DisableKeepAlives: true, DisableCompression: true,
			DialContext:            dial,
			MaxResponseHeaderBytes: 8 << 10,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (m *decoyModel) allow() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	if !now.Before(m.reset) {
		m.reset, m.calls = now.Add(time.Minute), 0
	}
	if m.calls >= maxDecoyCallsPerMinute {
		return false
	}
	m.calls++
	return true
}

func decoyRequest(name string, prompt statusPrompt) []byte {
	opts := prompt.options()
	instruction := "Simulate the next interval of a fictional report queue. Use the last sample and navigation activity. Keep status stable across pages, vary counts gradually. Output only JSON with status (healthy, monitoring, maintenance), processed (32,48,64,80,96,112), queued (0,2,4,8,16,24)."
	keys := []string{"status", "processed", "queued"}
	fields := map[string]any{
		"status":    map[string]any{"enum": opts.status},
		"processed": map[string]any{"enum": opts.processed},
		"queued":    map[string]any{"enum": opts.queued},
	}
	if len(opts.notes) != 0 {
		keys = append(keys, "note")
		fields["note"] = map[string]any{"enum": opts.notes}
		instruction += " Include one short note from the schema relevant to the current topic."
	}
	schema := map[string]any{
		"type": "object", "additionalProperties": false,
		"required": keys, "properties": fields,
	}
	contextJSON, _ := json.Marshal(prompt)
	request, _ := json.Marshal(map[string]any{
		"model": name, "stream": false, "max_tokens": 64,
		"messages": []map[string]string{
			{"role": "system", "content": instruction},
			{"role": "user", "content": string(contextJSON)},
		},
		"response_format": map[string]any{
			"type":        "json_schema",
			"json_schema": map[string]any{"name": "queue_sample", "strict": true, "schema": schema},
		},
	})
	return request
}

func (m *decoyModel) generate(ctx context.Context, prompt statusPrompt, turn int) (statusAnswer, string) {
	if m.disabled != "" {
		return statusAnswer{}, m.disabled
	}
	slots := decoySlots
	if m.socket != "" {
		slots = compactSlot
	}
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	default:
		return statusAnswer{}, "busy"
	}
	if turn > statusModelTurns || !m.allow() {
		return statusAnswer{}, "budget"
	}
	var body []byte
	if m.socket != "" {
		body = compactRequest(prompt)
	} else {
		body = decoyRequest(m.name, prompt)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.url, bytes.NewReader(body))
	if err != nil {
		return statusAnswer{}, "invalid_config"
	}
	req.Header.Set("Content-Type", "application/json")
	if m.key != "" {
		req.Header.Set("Authorization", "Bearer "+m.key)
	}
	resp, err := m.client.Do(req)
	if err != nil {
		return statusAnswer{}, modelFailure(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return statusAnswer{}, "unavailable"
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxDecoyResponse+1))
	if err != nil {
		return statusAnswer{}, modelFailure(err)
	}
	if m.socket != "" {
		if sample, ok := parseCompactResponse(raw, prompt); ok {
			return sample, "ok"
		}
	} else if sample, ok := parseDecoyResponse(raw, prompt.options()); ok {
		return sample, "ok"
	}
	return statusAnswer{}, "invalid_response"
}

func modelFailure(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	default:
		return "unavailable"
	}
}

func parseDecoyResponse(raw []byte, opts sampleOptions) (statusAnswer, bool) {
	var response struct {
		Choices []struct {
			Finish  string `json:"finish_reason"`
			Message struct {
				Role     string            `json:"role"`
				Content  string            `json:"content"`
				Tools    []json.RawMessage `json:"tool_calls"`
				Function *json.RawMessage  `json:"function_call"`
				Refusal  *json.RawMessage  `json:"refusal"`
			} `json:"message"`
		} `json:"choices"`
	}
	if len(raw) > maxDecoyResponse || json.Unmarshal(raw, &response) != nil || len(response.Choices) != 1 {
		return statusAnswer{}, false
	}
	choice := response.Choices[0]
	msg := choice.Message
	if choice.Finish != "stop" || msg.Role != "assistant" || len(msg.Tools) != 0 || msg.Function != nil || msg.Refusal != nil ||
		len(msg.Content) > 256 || !json.Valid([]byte(msg.Content)) {
		return statusAnswer{}, false
	}
	// Read tokens so duplicate, missing, extra or case-folded members
	// cannot bypass validation even without provider schema enforcement.
	d := json.NewDecoder(strings.NewReader(msg.Content))
	if start, _ := d.Token(); start != json.Delim('{') {
		return statusAnswer{}, false
	}
	s := statusAnswer{statusSample: statusSample{Queued: -1}}
	fields := 3
	if len(opts.notes) > 0 {
		fields++
	}
	for range fields {
		key, _ := d.Token()
		var err error
		switch key {
		case "status":
			err = d.Decode(&s.Status)
		case "processed":
			err = d.Decode(&s.Processed)
		case "queued":
			err = d.Decode(&s.Queued)
		case "note":
			err = d.Decode(&s.Note)
		default:
			return statusAnswer{}, false
		}
		if err != nil {
			return statusAnswer{}, false
		}
	}
	return s, !d.More() && (len(opts.notes) == 0 || slices.Contains(opts.notes, s.Note)) &&
		slices.Contains(opts.status, s.Status) &&
		slices.Contains(opts.processed, s.Processed) && slices.Contains(opts.queued, s.Queued)
}
