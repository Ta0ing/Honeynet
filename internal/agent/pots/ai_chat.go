package pots

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

const (
	chatPath          = "/status/chat"
	chatBodyLimit     = 2 << 10 // Includes percent encoding of up to 160 UTF-8 characters.
	chatMessageLimit  = 160
	chatQuestionLimit = 12
)

type chatLanguage uint8

const (
	keepLanguage chatLanguage = iota
	chatEnglish
	chatChinese
)

type chatQuestion struct {
	csrf, intent string
	language     chatLanguage
}

// Keep only fixed topics and validated queue snapshots. Earlier answers can
// be displayed in either language without keeping a question or resampling.
// Like the queue itself, this state is protected by statusSession.mu.
type chatState struct {
	csrf       string
	questions  int
	lastIntent string
	language   chatLanguage
	recent     [3]chatEntry
}

type chatEntry struct {
	intent string
	view   statusView
}

type chatReply struct {
	Topic, Answer string
}

type chatView struct {
	statusView
	CSRF, Intent string
	Closed       bool
	Chinese      bool
	Latest       chatReply
	Earlier      []chatReply
}

func isChatPath(p string) bool {
	return p == chatPath || strings.HasPrefix(p, chatPath+"/") || path.Clean(p) == chatPath
}

func (a *aiInteraction) serveChat(w http.ResponseWriter, r *http.Request, defense *aiDefense, sink Sink) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Del("X-Powered-By")
	w.Header().Del("X-Content-Type-Options")
	if w.Header().Get("Server") == "" {
		w.Header().Set("Server", "nginx")
	}

	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(5 * time.Second))
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, chatBodyLimit))
	if r.Context().Err() != nil {
		return
	}
	if defense.limit(w, r, raw, a.defenseSink(r, sink)) {
		return
	}
	if err != nil {
		code := http.StatusBadRequest
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			code = http.StatusRequestEntityTooLarge
		}
		writeChatPlainError(w, code, http.StatusText(code))
		return
	}
	question, code := parseChatRequest(r, raw)
	if code != 0 {
		if code == http.StatusMethodNotAllowed {
			w.Header().Set("Allow", "GET, POST")
		}
		writeChatPlainError(w, code, http.StatusText(code))
		return
	}
	s := a.session(r, r.Method == http.MethodGet)
	if s == nil {
		writeChatPlainError(w, http.StatusForbidden, "Open the delivery assistant to start a session.")
		return
	}
	view, source, reason, code := s.chatTurn(r.Context(), a.model, question)
	if code != 0 {
		writeChatPlainError(w, code, http.StatusText(code))
		return
	}
	if view.Turn == 1 {
		a.setSessionCookie(w, r, s)
	}
	sink(protocol.NewEvent(protocol.AIChatCapability, endpoint(remoteAddr(r.RemoteAddr)), endpoint(localAddr(r.Context())), map[string]any{
		"stage": "chat", "page": 1, "turn": view.Turn, "step": view.Step, "interaction_id": s.id,
		"intent": view.Intent, "source": source, "reason": reason, "status": view.Current.Status,
	}, "http", "ai_chat"))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = reportChat.Execute(w, view)
}

func writeChatPlainError(w http.ResponseWriter, status int, message string) {
	w.Header().Del("X-Content-Type-Options")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, message+"\n")
}

// Only the CSRF token, fixed intent and local display language leave the parser.
// Parse the body alone so no query value can substitute for a form field.
func parseChatRequest(r *http.Request, raw []byte) (chatQuestion, int) {
	if r.URL.RequestURI() != chatPath {
		return chatQuestion{}, http.StatusBadRequest
	}
	scheme := "http://"
	if r.TLS != nil {
		scheme = "https://"
	}
	if origins := r.Header.Values("Origin"); len(origins) > 1 || len(origins) == 1 && !strings.EqualFold(origins[0], scheme+r.Host) {
		return chatQuestion{}, http.StatusForbidden
	}
	if sites := r.Header.Values("Sec-Fetch-Site"); len(sites) > 1 || len(sites) == 1 && sites[0] != "same-origin" && sites[0] != "none" {
		return chatQuestion{}, http.StatusForbidden
	}
	switch r.Method {
	case http.MethodGet:
		if len(raw) != 0 {
			return chatQuestion{}, http.StatusBadRequest
		}
		lang := chatEnglish
		tag, _, _ := strings.Cut(r.Header.Get("Accept-Language"), ",")
		tag, _, _ = strings.Cut(tag, ";")
		primary, _, _ := strings.Cut(strings.TrimSpace(tag), "-")
		if strings.EqualFold(primary, "zh") {
			lang = chatChinese
		}
		return chatQuestion{intent: "welcome", language: lang}, 0
	case http.MethodPost:
	default:
		return chatQuestion{}, http.StatusMethodNotAllowed
	}
	kind, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || kind != "application/x-www-form-urlencoded" || len(r.Header.Values("Content-Type")) != 1 ||
		r.Header.Get("Content-Encoding") != "" || (params["charset"] != "" && !strings.EqualFold(params["charset"], "utf-8")) {
		return chatQuestion{}, http.StatusUnsupportedMediaType
	}
	form, err := url.ParseQuery(string(raw))
	if err != nil || len(form) != 2 || len(form["message"]) != 1 || len(form["csrf"]) != 1 {
		return chatQuestion{}, http.StatusBadRequest
	}
	msg := form.Get("message")
	if !utf8.ValidString(msg) || strings.TrimSpace(msg) == "" || utf8.RuneCountInString(msg) > chatMessageLimit || strings.IndexFunc(msg, unicode.IsControl) >= 0 {
		return chatQuestion{}, http.StatusBadRequest
	}
	q := chatQuestion{csrf: form.Get("csrf"), intent: "unknown", language: questionLanguage(msg)}
	if len(aiSignals(r, raw)) == 0 {
		q.intent = chatIntent(msg)
	}
	return q, 0
}

func questionLanguage(message string) chatLanguage {
	// Both sets of buttons use the same form values. A click should not
	// switch a Chinese session to English or change the model input.
	switch message {
	case "status", "details", "history", "total", "again":
		return keepLanguage
	}
	language := keepLanguage
	for _, r := range message {
		if unicode.Is(unicode.Han, r) {
			return chatChinese
		}
		if unicode.Is(unicode.Latin, r) {
			language = chatEnglish
		}
	}
	return language
}

func chatIntent(message string) string {
	text := strings.ToLower(message)
	words := strings.FieldsFunc(text, func(r rune) bool { return !unicode.IsLetter(r) })
	for _, topic := range []struct {
		intent  string
		english []string
		chinese []string
	}{
		{"history", []string{"history", "previous", "earlier", "trend", "changed", "compare", "last"}, []string{"历史", "记录", "上一", "上轮", "之前", "前三轮", "最近", "趋势", "变化", "对比"}},
		{"total", []string{"total", "batch", "cumulative", "overall"}, []string{"合计", "累计", "总共", "总计", "总量", "一共", "总数"}},
		{"details", []string{"details", "detail", "why", "delay", "delayed", "slow", "maintenance", "explain"}, []string{"详情", "详细", "原因", "为什么", "延迟", "维护", "这么慢"}},
		{"status", []string{"status", "queue", "queued", "pending", "waiting", "delivery", "delivered", "reports", "health", "backlog"}, []string{"状态", "队列", "积压", "排队", "等待", "投递", "报表", "送达", "还剩", "待处理"}},
		{"repeat", []string{"again", "refresh", "recheck"}, []string{"再查", "再看", "刷新", "再来一次", "重新查"}},
		{"help", []string{"help", "hello", "hi", "topics"}, []string{"帮助", "你好", "能做什么"}},
	} {
		for _, word := range topic.english {
			if slices.Contains(words, word) {
				return topic.intent
			}
		}
		for _, word := range topic.chinese {
			if strings.Contains(text, word) {
				return topic.intent
			}
		}
	}
	return "unknown"
}

func (s *statusSession) chatTurn(ctx context.Context, model *decoyModel, q chatQuestion) (chatView, string, string, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := &s.chat
	intent := q.intent
	if intent == "welcome" {
		if c.csrf == "" {
			c.csrf = rand.Text()
			c.language = q.language
		}
	} else {
		if c.csrf == "" || subtle.ConstantTimeCompare([]byte(q.csrf), []byte(c.csrf)) != 1 {
			return chatView{}, "", "", http.StatusForbidden
		}
		if c.questions >= chatQuestionLimit {
			return chatView{}, "", "", http.StatusTooManyRequests
		}
		// Reserve before advanceLocked can release the mutex for inference.
		c.questions++
		if intent == "repeat" {
			intent = c.lastIntent
			if intent == "" {
				intent = "status"
			}
		}
	}

	var v statusView
	source, reason := "local", "fixed"
	switch intent {
	case "status", "details", "history", "total":
		v, source, reason = s.advanceLocked(ctx, model, statusPrompt{
			Stage: "chat", Page: 1, Previous: s.stage, Last: s.last, Activity: intent,
		})
		c.lastIntent = intent
	default:
		// Navigation and guidance do not advance the simulated queue.
		s.turn++
		s.step++
		s.stage, s.page = "chat", 1
		v = statusView{Queue: s.queue, Current: s.last, Total: s.total, Turn: s.turn, Step: s.step}
	}
	if intent != "welcome" {
		if q.language != keepLanguage {
			c.language = q.language
		}
		copy(c.recent[1:], c.recent[:])
		c.recent[0] = chatEntry{intent, v}
	}
	zh := c.language == chatChinese
	var recent [3]chatReply
	for i, entry := range c.recent {
		if entry.intent != "" {
			recent[i] = entry.reply(zh)
		}
	}
	view := chatView{statusView: v, CSRF: c.csrf, Intent: intent, Chinese: zh, Closed: c.questions >= chatQuestionLimit, Latest: recent[0], Earlier: recent[1:]}
	return view, source, reason, 0
}

func (entry chatEntry) reply(chinese bool) chatReply {
	if chinese {
		reply := chineseChatAnswer(entry.intent, entry.view)
		reply.Answer += chineseReportNotes[entry.view.Note]
		return reply
	}
	reply := chatAnswer(entry.intent, entry.view)
	if entry.view.Note != "" {
		reply.Answer += " " + entry.view.Note
	}
	return reply
}

var chineseReportNotes = map[string]string{
	"Queued reports are counted separately.":      "排队中的报表单独统计。",
	"Totals include earlier deliveries.":          "累计数量包含此前送达的报表。",
	"History shows the previous three intervals.": "历史记录显示前三轮的投递情况。",
}

func chineseChatAnswer(intent string, view statusView) chatReply {
	now := view.Current
	waiting := "当前没有报表在排队。"
	if now.Queued > 0 {
		waiting = fmt.Sprintf("另有 %d 份正在排队。", now.Queued)
	}
	switch intent {
	case "status":
		return chatReply{"队列状态", fmt.Sprintf("本轮已送达 %d 份报表。%s", now.Processed, waiting)}
	case "details":
		condition := "报表投递正常。"
		switch now.Status {
		case "monitoring":
			condition = "正在监测投递耗时。"
		case "maintenance":
			condition = "投递服务正在分批维护。"
		}
		last := view.History[0]
		return chatReply{"投递详情", fmt.Sprintf("%s本轮送达 %d 份，排队 %d 份。上轮送达 %d 份，排队 %d 份。", condition, now.Processed, now.Queued, last.Processed, last.Queued)}
	case "history":
		h := view.History
		return chatReply{"投递记录", fmt.Sprintf("从早到晚，前三轮分别送达 %d、%d、%d 份报表。本轮送达 %d 份。", h[2].Processed, h[1].Processed, h[0].Processed, now.Processed)}
	case "total":
		return chatReply{"累计送达", fmt.Sprintf("本批次累计送达 %d 份报表，其中本轮送达 %d 份。%s", view.Total, now.Processed, waiting)}
	case "help":
		return chatReply{"帮助", "可以查询队列状态、投递详情、历史记录和累计送达量。输入“再查一次”可更新上次的查询结果。"}
	default:
		return chatReply{"其他问题", "我只能查询报表投递情况。可以试试“队列状态”或“投递记录”。"}
	}
}

func chatAnswer(intent string, view statusView) chatReply {
	now := view.Current
	switch intent {
	case "status":
		return chatReply{"Queue status", fmt.Sprintf("The latest interval ended with %d reports delivered and %d waiting in the queue.", now.Processed, now.Queued)}
	case "details":
		condition := "The delivery pool is running normally."
		switch now.Status {
		case "monitoring":
			condition = "Delivery times are being monitored."
		case "maintenance":
			condition = "A rolling maintenance window is in progress."
		}
		last := view.History[0]
		return chatReply{"Processing details", fmt.Sprintf("%s We delivered %d reports this interval and %d last interval. The queue went from %d to %d.", condition, now.Processed, last.Processed, last.Queued, now.Queued)}
	case "history":
		h := view.History
		return chatReply{"Recent history", fmt.Sprintf("In the three previous intervals, we delivered %d, %d and %d reports, oldest first. This interval added %d. Ask for the batch total to see all deliveries.", h[2].Processed, h[1].Processed, h[0].Processed, now.Processed)}
	case "total":
		return chatReply{"Batch total", fmt.Sprintf("This batch has delivered %d reports so far, including %d in the latest interval. The queue has %d remaining.", view.Total, now.Processed, now.Queued)}
	case "help":
		return chatReply{"Help", "I can check this queue, compare intervals or show the batch total. Try “How many are waiting?”"}
	default:
		return chatReply{"Other question", "I can only answer questions about report delivery. Choose one of the topics below."}
	}
}
