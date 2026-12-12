package pots

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"html/template"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

const (
	statusSessionLimit = 256
	statusLifetime     = 5 * time.Minute
	statusCookiePrefix = "report_sid_"
)

// State is private to one listener. The client cookie, random evidence ID
// and fictional queue number are independent. None goes to the model.
type aiInteraction struct {
	model    *decoyModel
	chat     bool
	cookie   string
	mu       sync.Mutex
	sessions map[string]*statusSession
	expiry   []*statusSession
}

type statusSession struct {
	token, id string
	peer      netip.Addr
	until     time.Time
	queue     int
	mu        sync.Mutex
	turn      int
	step      int
	total     int
	stage     string
	page      int
	pending   bool
	terminal  bool
	intervals int
	flat      bool
	last      statusSample
	history   [6]statusSample
	pages     [6]statusSample
	chat      chatState
}

func validateAIInteraction(target protocol.PotTarget) error {
	// Reserve the loopback endpoint even while the model is down. A sibling
	// listener must never record the model's authorization header as evidence.
	if modelPortConflict(target) {
		return errors.New("TCP listener overlaps the dedicated local interaction model endpoint")
	}
	return protocol.ValidateInteraction(target.Service, target.Config)
}

func modelPortConflict(target protocol.PotTarget) bool {
	match := decoyURL.FindStringSubmatch(os.Getenv("HONEYPOT_DECOY_MODEL_URL"))
	if match == nil || match[2] != strconv.Itoa(target.Port) {
		return false
	}
	switch target.Service {
	case "bacnet", "coap", "dns", "snmp", "tftp":
		return false // UDP only
	}
	bind, err := netip.ParseAddrPort(listenAddress(target))
	if err != nil || bind.Addr().IsUnspecified() {
		return true
	}
	model, err := netip.ParseAddrPort(match[1] + ":" + match[2])
	return err != nil || bind.Addr().WithZone("").Unmap() == model.Addr()
}

func newAIInteraction(target protocol.PotTarget) *aiInteraction {
	if target.Config["ai_interaction"] != true {
		return nil
	}
	return &aiInteraction{
		chat:  target.Config["ai_chat"] == true,
		model: localDecoyModel(target.Port), cookie: statusCookiePrefix + strconv.Itoa(target.Port),
		sessions: make(map[string]*statusSession),
	}
}

// The fixed lifetime keeps expiry ordered without a timer.
func (a *aiInteraction) session(r *http.Request, create bool) *statusSession {
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return nil
	}
	ip := peer.Addr().Unmap()
	cookie, _ := r.Cookie(a.cookie)
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	for len(a.expiry) > 0 && !now.Before(a.expiry[0].until) {
		a.evict()
	}
	if cookie != nil {
		if s := a.sessions[cookie.Value]; s != nil && s.peer == ip {
			return s
		}
	}
	if !create {
		return nil
	}
	if len(a.sessions) >= statusSessionLimit {
		a.evict()
	}
	s := newStatusSession(ip)
	a.sessions[s.token] = s
	a.expiry = append(a.expiry, s)
	return s
}

func newStatusSession(ip netip.Addr) *statusSession {
	var random [18]byte
	rand.Read(random[:])
	s := &statusSession{
		token: rand.Text(), id: hex.EncodeToString(random[:16]), peer: ip,
		until: time.Now().Add(statusLifetime), queue: 1000 + (int(random[16])*256+int(random[17]))%9000,
	}
	s.last = syntheticSample(s.queue)
	s.total = s.last.Processed
	for i := range s.history {
		s.history[i] = syntheticSample(s.queue - i - 1)
		s.total += s.history[i].Processed
	}
	return s
}

func (a *aiInteraction) evict() {
	delete(a.sessions, a.expiry[0].token)
	a.expiry[0] = nil
	a.expiry = a.expiry[1:]
}

func (a *aiInteraction) setSessionCookie(w http.ResponseWriter, r *http.Request, s *statusSession) {
	http.SetCookie(w, &http.Cookie{
		Name: a.cookie, Value: s.token, HttpOnly: true, Secure: r.TLS != nil, Path: "/",
		SameSite: http.SameSiteStrictMode, MaxAge: int(statusLifetime / time.Second),
	})
}

// Correlate observations and 429s with existing sessions without creating a
// session, advancing its turn or calling the model before the defense check.
func (a *aiInteraction) defenseSink(r *http.Request, sink Sink) Sink {
	if a == nil {
		return sink
	}
	return func(event protocol.Event) {
		if s := a.session(r, false); s != nil {
			s.mu.Lock()
			s.step++
			event.Payload["interaction_id"], event.Payload["step"] = s.id, s.step
			s.mu.Unlock()
		}
		sink(event)
	}
}

func (a *aiInteraction) serve(w http.ResponseWriter, r *http.Request, sink Sink) bool {
	if a == nil || r.Method != http.MethodGet {
		return false
	}
	stage, page := "", 1
	switch r.URL.RequestURI() {
	case "/status":
		stage = "overview"
	case "/status/details":
		stage = "details"
	case "/status/history", "/status/history?page=1":
		stage = "history"
	case "/status/history?page=2":
		stage, page = "history", 2
	default:
		return false
	}

	s := a.session(r, true)
	if s == nil {
		return false
	}
	view, source, reason := s.next(r.Context(), a.model, stage, page)
	view.Chat = a.chat
	if view.Turn == 1 {
		a.setSessionCookie(w, r, s)
	}

	sink(protocol.NewEvent(protocol.AIInteractionCapability, endpoint(remoteAddr(r.RemoteAddr)), endpoint(localAddr(r.Context())), map[string]any{
		"stage": stage, "page": page, "turn": view.Turn, "step": view.Step, "interaction_id": s.id,
		"source": source, "reason": reason, "status": view.Current.Status,
	}, "http", "ai_interaction"))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_ = reportStatus.Execute(w, view)
	return true
}

type statusView struct {
	Chat                           bool
	Note                           string
	Queue, Page, Turn, Step, Total int
	Stage                          string
	Current                        statusSample
	History                        []statusSample
}

// Commit responses in completion order. Overlapping reads do not wait for
// inference. If another page committed first, sample from its current state
// instead of applying a model answer based on stale counts.
func (s *statusSession) next(ctx context.Context, model *decoyModel, stage string, page int) (statusView, string, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	prompt := statusPrompt{Stage: stage, Page: page, Previous: s.stage, Last: s.last, Activity: "browse"}
	switch {
	case s.turn == 0:
		prompt.Activity = "entry"
	case stage == s.stage && page == s.page:
		prompt.Activity = "refresh"
	case stage == s.stage:
		prompt.Activity = "paginate"
	}
	return s.advanceLocked(ctx, model, prompt)
}

// Caller holds s.mu on entry and return. Release it only for inference.
func (s *statusSession) advanceLocked(ctx context.Context, model *decoyModel, prompt statusPrompt) (statusView, string, string) {
	stage, page := prompt.Stage, prompt.Page
	prompt.Shift, prompt.Terminal = s.flat, s.terminal
	source, reason := "model", model.disabled
	var answer statusAnswer
	if s.pending {
		reason = "busy"
	} else if reason == "" {
		previousTurn, interval := s.turn, s.intervals+1
		s.pending = true
		s.mu.Unlock()
		answer, reason = model.generate(ctx, prompt, interval)
		s.mu.Lock()
		s.pending = false
		if previousTurn != s.turn && reason == "ok" {
			reason = "busy"
		}
	}
	// Pagination pins the displayed rows, not the underlying queue. A later
	// details view or chat question must still see every intervening interval.
	copy(s.history[1:], s.history[:])
	s.history[0] = s.last
	history := s.history
	if stage == "history" {
		if s.stage != "history" {
			s.pages = history
		}
		history = s.pages
	}
	s.turn++
	s.step++
	view := statusView{
		Queue: s.queue, Page: page, Turn: s.turn, Step: s.step, Total: s.total,
		Stage: stage, History: history[(page-1)*3 : page*3], Current: answer.statusSample,
	}
	if reason != "ok" {
		source = "fallback"
		prompt.Previous, prompt.Last, prompt.Shift = s.stage, s.last, s.flat
		opts := prompt.options()
		seq := s.queue + view.Turn + len(stage) + page
		view.Current = statusSample{
			Status:    opts.status[(seq/3)%len(opts.status)],
			Processed: opts.processed[seq%len(opts.processed)],
			Queued:    opts.queued[(seq+1)%len(opts.queued)],
		}
		if len(opts.notes) > 0 {
			view.Note = opts.notes[seq%len(opts.notes)]
		}
	} else {
		view.Note = answer.Note
	}
	view.Total += view.Current.Processed
	s.flat = s.intervals > 0 && s.last == view.Current
	s.intervals++
	s.last, s.total = view.Current, view.Total
	s.stage, s.page = stage, page
	return view, source, reason
}

func syntheticSample(sequence int) statusSample {
	queued := queuedValues[sequence%len(queuedValues)]
	status := "healthy"
	if queued >= 16 {
		status = "monitoring"
	}
	return statusSample{
		Status: status, Processed: processedValues[(sequence/2)%len(processedValues)], Queued: queued,
	}
}

var reportStatus = template.Must(template.New("report-status").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Report delivery · Service status</title>
<style>
body{margin:0;padding:6vh 5vw;font:16px/1.6 system-ui,sans-serif;background:#f4f6f8;color:#24344b}
main{max-width:44rem;margin:auto;background:white;padding:5%;border:1px solid #dce2ea}
a{color:#145cab;margin-right:1rem}h1{font-size:1.6rem;margin-bottom:.3rem}
strong{text-transform:capitalize}table{border-collapse:collapse;width:100%;text-align:left}
th,td{padding:.45rem .2rem;border-bottom:1px solid #dce2ea}small{color:#516780}
</style></head><body><main>
<small>Service status · Queue RD-{{.Queue}}</small><h1>Report delivery</h1>
<nav><a href="/status">Overview</a><a href="/status/details">Details</a><a href="/status/history">History</a>{{if .Chat}}<a href="/status/chat">Ask about this queue</a>{{end}}</nav>
<p><strong>{{.Current.Status}}</strong> · {{.Current.Processed}} reports delivered · {{.Current.Queued}} queued</p>
<p>Batch total · {{.Total}} reports delivered</p>
{{if eq .Stage "overview"}}<p>Scheduled exports and report notifications. Counts reflect the latest processing interval.</p>
{{else if eq .Stage "details"}}<h2>Processing details</h2>
<p>{{if eq .Current.Status "healthy"}}The delivery pool is running normally.{{else if eq .Current.Status "monitoring"}}Delivery times are being monitored.{{else}}A rolling maintenance window is in progress.{{end}}</p>
<p>Previous interval · {{(index .History 0).Processed}} delivered · {{(index .History 0).Queued}} queued</p>
{{else}}<h2>Previous intervals</h2>
<table><thead><tr><th>Status</th><th>Delivered</th><th>Queued</th></tr></thead>
<tbody>{{range .History}}<tr><td>{{.Status}}</td><td>{{.Processed}}</td><td>{{.Queued}}</td></tr>{{end}}</tbody></table>
<p>Page {{.Page}} of 2 · {{if eq .Page 1}}<a href="/status/history?page=2">Older</a>{{else}}<a href="/status/history?page=1">Newer</a>{{end}}</p>
{{end}}<a href="/">Portal</a>
</main></body></html>`))
