package pots

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

func chatTarget(service string, port int) protocol.PotTarget {
	p := interactionTarget(service, port)
	p.Config["ai_chat"] = true
	return p
}

func chatToken(t *testing.T, page string) string {
	t.Helper()
	found := regexp.MustCompile(`name="csrf" value="([[:alnum:]]+)"`).FindStringSubmatch(page)
	if len(found) != 2 || len(found[1]) < 20 {
		t.Fatal("missing session-bound form token")
	}
	return found[1]
}

func chatForm(csrf, message string) string {
	return url.Values{"csrf": {csrf}, "message": {message}}.Encode()
}

func TestAIChatOptIn(t *testing.T) {
	setDecoyModel(t, "", "", "")
	for _, config := range []map[string]any{
		{"ai_chat": true}, {"ai_chat": true, "ai_defense": true}, {"ai_chat": true, "ai_interaction": true},
		{"ai_chat": nil}, {"ai_chat": "true", "ai_interaction": true, "ai_defense": true},
	} {
		p := target("http", 0)
		p.Config = config
		if validateAIInteraction(p) == nil {
			t.Fatal("accepted invalid chat configuration")
		}
	}
	if validateAIInteraction(chatTarget("web-template", 0)) == nil {
		t.Fatal("chat enabled for a template service")
	}
	for _, explicit := range []bool{false, true} {
		p := interactionTarget("http", freePort(t))
		if explicit {
			p.Config["ai_chat"] = false
		}
		portal := openStatusPortal(t, p)
		_, page := portal.request(t, "GET", "/status", "", 200)
		portal.event(t, "web.request")
		portal.event(t, protocol.AIInteractionCapability)
		if strings.Contains(page, chatPath) {
			t.Fatal("chat link visible without opt-in")
		}
		_, page = portal.request(t, "GET", chatPath, "", 200)
		portal.event(t, "web.request")
		if !strings.Contains(page, "Sign in") || len(portal.events) != 0 {
			t.Fatal("disabled chat changed ordinary portal behavior")
		}
	}
}

func TestAIChatModelContinuity(t *testing.T) {
	samples := []statusSample{
		{"maintenance", 48, 8}, {"maintenance", 64, 16}, {"maintenance", 80, 24},
		{"maintenance", 64, 16}, {"maintenance", 48, 8}, {"maintenance", 32, 4},
	}
	var calls atomic.Int32
	prompts := make(chan statusPrompt, 16)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var req struct{ Messages []struct{ Content string } }
		var prompt statusPrompt
		if r.RequestURI != "/v1/chat/completions" || r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "Bearer fixture-key" ||
			json.Unmarshal(raw, &req) != nil || len(req.Messages) != 2 || json.Unmarshal([]byte(req.Messages[1].Content), &prompt) != nil ||
			string(raw) != string(decoyRequest("fixture", prompt)) || strings.Contains(string(raw), "private") || strings.Contains(string(raw), "csrf") ||
			strings.Contains(string(raw), "zh-CN") || strings.Contains(string(raw), "历史记录") || strings.Contains(string(raw), "累计送达") {
			t.Error("provider received data outside the finite queue contract")
			w.WriteHeader(500)
			return
		}
		prompts <- prompt
		index := int(calls.Add(1)) - 1
		if index >= len(samples) {
			io.WriteString(w, completion(`{"status":"private-response","processed":64,"queued":0}`))
			return
		}
		next := statusAnswer{statusSample: samples[index]}
		if index != 0 {
			next.Note = reportNotes[index%len(reportNotes)]
		}
		raw, _ = json.Marshal(next)
		io.WriteString(w, completion(string(raw)))
	}))
	defer srv.Close()
	setDecoyModel(t, srv.URL+"/v1/chat/completions", "fixture", "fixture-key")
	portal := openStatusPortal(t, chatTarget("http", freePort(t)))
	_, overview := portal.request(t, "GET", "/status", "", 200)
	portal.event(t, "web.request")
	first := portal.event(t, protocol.AIInteractionCapability)
	queue := regexp.MustCompile(`RD-[0-9]+`).FindString(overview)
	total := regexp.MustCompile(`Batch total · ([0-9]+)`).FindStringSubmatch(overview)
	if !strings.Contains(overview, `href="/status/chat"`) || queue == "" || len(total) != 2 || first.Payload["source"] != "model" {
		t.Fatal("missing chat link, queue or initial model sample")
	}
	<-prompts
	base, _ := strconv.Atoi(total[1])
	_, page := portal.request(t, "GET", chatPath, "", 200)
	csrf := chatToken(t, page)
	e := portal.event(t, protocol.AIChatCapability)
	if e.Payload["intent"] != "welcome" || e.Payload["source"] != "local" || e.Payload["turn"] != 2 ||
		e.Payload["interaction_id"] != first.Payload["interaction_id"] || !strings.Contains(page, "48 delivered · 8 queued") {
		t.Fatal("opening chat did not preserve the queue")
	}
	modelTurns := 1
	for i, tc := range []struct{ question, intent, source, reason, lang, answer string }{
		{"How many are waiting?", "status", "model", "ok", "en", "64 reports delivered and 16 waiting"},
		{"Why?", "details", "model", "ok", "en", "80 reports this interval and 64 last interval"},
		{"help", "help", "local", "fixed", "en", "I can check this queue"},
		{"something unrelated", "unknown", "local", "fixed", "en", "I can only answer questions"},
		{"看看历史记录", "history", "model", "ok", "zh-CN", "前三轮分别送达 48、64、80 份报表。本轮送达 64 份。排队中的报表单独统计。"},
		{"累计送达多少", "total", "model", "ok", "zh-CN", fmt.Sprintf("本批次累计送达 %d 份报表", base+64+80+64+48)},
		{"Again", "total", "model", "ok", "en", fmt.Sprintf("delivered %d reports so far", base+64+80+64+48+32)},
		{"status", "status", "fallback", "invalid_response", "en", "Queue status"},
	} {
		message := tc.question + " <private-note> &password=private-value"
		_, page = portal.request(t, "POST", chatPath, chatForm(csrf, message), 200)
		e := portal.event(t, protocol.AIChatCapability)
		raw, _ := json.Marshal(e)
		if len(e.Payload) != 9 || e.RawPacket != "" || e.Payload["interaction_id"] != first.Payload["interaction_id"] ||
			e.Payload["turn"] != i+3 || e.Payload["step"] != i+3 || e.Payload["stage"] != "chat" || e.Payload["page"] != 1 ||
			e.Payload["status"] != "maintenance" || e.Payload["source"] != tc.source || e.Payload["reason"] != tc.reason || e.Payload["intent"] != tc.intent {
			t.Fatalf("inconsistent evidence at question %d", i)
		}
		earlier := "Earlier questions"
		if tc.lang == "zh-CN" {
			earlier = "之前的提问"
		}
		if strings.Contains(string(raw), csrf) || strings.Contains(string(raw), "private") || strings.Contains(page, "private") ||
			strings.Contains(page, first.Payload["interaction_id"].(string)) || !strings.Contains(page, queue) ||
			!strings.Contains(page, `lang="`+tc.lang+`"`) || !strings.Contains(page, tc.answer) || strings.Contains(page, earlier) != (i > 0) {
			t.Fatalf("sensitive data or inconsistent answer at question %d", i)
		}
		if tc.source != "local" {
			p := <-prompts
			if p.Stage != "chat" || p.Activity != tc.intent || p.Previous != "chat" || p.Page != 1 || p.Last != samples[modelTurns-1] {
				t.Fatalf("unexpected prompt at question %d", i)
			}
			modelTurns++
		}
		if len(portal.events) != 0 || len(prompts) != 0 || int(calls.Load()) != modelTurns {
			t.Fatal("unexpected capture or extra inference")
		}
	}
}

// Uses only the explicitly configured loopback endpoint, like TestAIInteractionLocalModel.
func TestAIChatLocalModel(t *testing.T) {
	if os.Getenv("HONEYPOT_DECOY_INTEGRATION") != "1" {
		t.Skip("set HONEYPOT_DECOY_INTEGRATION=1 with a dedicated loopback model to run")
	}
	p := openStatusPortal(t, chatTarget("http", freePort(t)))
	_, page := p.request(t, "GET", chatPath, "", 200)
	first := p.event(t, protocol.AIChatCapability)
	csrf := chatToken(t, page)
	queue := regexp.MustCompile(`Queue RD-[0-9]+`).FindString(page)
	for i, intent := range []string{"status", "details", "history", "total"} {
		start := time.Now()
		_, page := p.request(t, "POST", chatPath, chatForm(csrf, intent), 200)
		e := p.event(t, protocol.AIChatCapability)
		if e.Payload["source"] != "model" || e.Payload["reason"] != "ok" || e.Payload["intent"] != intent ||
			e.Payload["interaction_id"] != first.Payload["interaction_id"] || e.Payload["turn"] != i+2 ||
			e.Payload["status"] != first.Payload["status"] || queue == "" || !strings.Contains(page, queue) {
			t.Fatalf("question %d: source=%v reason=%v, expected a consistent model response", i+1, e.Payload["source"], e.Payload["reason"])
		}
		t.Logf("question=%d intent=%s status=%v elapsed=%s", i+1, intent, e.Payload["status"], time.Since(start).Round(time.Millisecond))
	}
}

func TestAIChatChineseQueueLabelsAndNotes(t *testing.T) {
	if len(reportNotes) != len(chineseReportNotes) {
		t.Fatal("all fixed notes need local translations")
	}
	for i, tc := range []struct{ status, heading, condition, note string }{
		{"healthy", "运行正常", "报表投递正常。", "排队中的报表单独统计。"},
		{"monitoring", "监测中", "正在监测投递耗时。", "累计数量包含此前送达的报表。"},
		{"maintenance", "维护中", "投递服务正在分批维护。", "历史记录显示前三轮的投递情况。"},
	} {
		v := statusView{
			Current: statusSample{tc.status, 64, 0},
			History: []statusSample{{tc.status, 48, 2}},
			Note:    reportNotes[i],
		}
		page := chatView{statusView: v, Chinese: true}
		entry := chatEntry{intent: "details", view: v}
		if page.StatusLabel() != tc.heading || entry.reply(true).Answer != tc.condition+"本轮送达 64 份，排队 0 份。上轮送达 48 份，排队 2 份。"+tc.note ||
			!strings.HasSuffix(entry.reply(false).Answer, v.Note) {
			t.Fatalf("bad localized status, counts or explanation for %s", tc.status)
		}
		entry.intent = "status"
		if !strings.Contains(entry.reply(true).Answer, "当前没有报表在排队") {
			t.Fatal("incorrect empty queue reply")
		}
	}
}
