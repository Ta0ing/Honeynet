package httpapi

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/analytics"
	"github.com/honeynet/honeynet/internal/store"
	gossh "golang.org/x/crypto/ssh"
)

func TestInteractionScenes(t *testing.T) {
	for _, key := range []string{"HONEYPOT_DECOY_MODEL_URL", "HONEYPOT_DECOY_MODEL", "HONEYPOT_DECOY_MODEL_KEY"} {
		t.Setenv(key, "")
	}
	runInteractionScenes(t, "fallback", "unconfigured")
}

func TestInteractionScenesLocalModel(t *testing.T) {
	if os.Getenv("HONEYPOT_DECOY_INTEGRATION") != "1" {
		t.Skip("requires HONEYPOT_DECOY_INTEGRATION=1 and a dedicated loopback model")
	}
	runInteractionScenes(t, "model", "ok")
}

// Take all three scenes through configuration receipts, real loopback listeners,
// the mTLS uploader, persisted evidence and the viewer's interaction endpoint.
func runInteractionScenes(t *testing.T, source, reason string) (*API, string, map[string]string) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	await := func(name string, ready func() bool) {
		t.Helper()
		for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(15 * time.Millisecond) {
			if ready() {
				return
			}
		}
		t.Fatalf("timeout waiting for %s", name)
	}

	db := authTestDB(t)
	pool, err := db.DB()
	must(err)
	pool.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = pool.Close() })
	api := ingestTestAPIForDB(t, db, nil)
	api.cfg.RedactSensitiveEvents = true
	api.tokens = NewTokenManager(rand.Text()+rand.Text(), time.Minute)
	node := startRoundTripAgent(t, api, t.TempDir(), nil)
	call := soarConsole(t, api, "")
	converged := func(rev int64) {
		t.Helper()
		await(fmt.Sprintf("healthy configuration revision %d", rev), func() bool {
			var n store.Node
			must(db.First(&n, "id = ?", node.ID).Error)
			return n.PotRevision == rev && n.PotAppliedRevision == rev && api.agents.nodeView(n, time.Now()).Health.State == "healthy"
		})
	}
	converged(1)
	pots := map[string]store.PotInstance{}
	for i, code := range []string{"http", "ssh", "telnet"} {
		opts := `"ai_terminal":true`
		if code == "http" {
			opts = `"ai_defense":true,"ai_interaction":true,"ai_chat":true`
		} else {
			must(db.FirstOrCreate(&store.PotService{Code: code, Name: strings.ToUpper(code)}).Error)
		}
		sock, err := net.Listen("tcp4", "127.0.0.1:0")
		must(err)
		port := sock.Addr().(*net.TCPAddr).Port
		must(sock.Close())
		var p store.PotInstance
		call("admin", "POST", "/pots", fmt.Sprintf(
			`{"node_id":%q,"name":%q,"service_code":%q,"port":%d,"desired_status":"running","config":{"bind":"127.0.0.1",%s}}`,
			node.ID, code, code, port, opts), 201, &p)
		converged(int64(i + 2))
		pots[code] = p
	}
	addr := func(code string) string { return fmt.Sprintf("127.0.0.1:%d", pots[code].Port) }
	const marker = "private-scene-input"
	browser := &http.Client{Timeout: 4 * time.Second, Transport: &http.Transport{},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	t.Cleanup(browser.CloseIdleConnections)
	var cookie *http.Cookie
	web := func(method, path, body string) string {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, "http://"+addr("http")+path, strings.NewReader(body))
		must(err)
		if cookie != nil {
			req.AddCookie(cookie)
			req.Header.Set("X-Scene-Input", marker)
		}
		if method == "POST" {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		res, err := browser.Do(req)
		must(err)
		defer res.Body.Close()
		data, err := io.ReadAll(io.LimitReader(res.Body, 32<<10))
		must(err)
		if res.StatusCode != 200 || bytes.Contains(data, []byte(marker)) || res.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("%s %s returned %d or exposed client input", method, path, res.StatusCode)
		}
		if cookie == nil {
			if len(res.Cookies()) != 1 || !res.Cookies()[0].HttpOnly || res.Cookies()[0].Value == "" {
				t.Fatal("missing session cookie")
			}
			cookie = res.Cookies()[0]
		} else if len(res.Cookies()) != 0 {
			t.Fatal("chat replaced the original session")
		}
		return string(data)
	}
	queue := regexp.MustCompile(`Queue RD-[0-9]{4}`).FindString(web("GET", "/status", ""))
	welcome := web("GET", "/status/chat", "")
	match := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(welcome)
	if queue == "" || !strings.Contains(welcome, queue) || len(match) != 2 {
		t.Fatal("chat lost the page queue or CSRF token")
	}
	csrf := match[1]
	answer := web("POST", "/status/chat", url.Values{"csrf": {csrf}, "message": {"status " + marker}}.Encode())
	if !strings.Contains(answer, queue) || !strings.Contains(answer, "Queue status") {
		t.Fatal("missing queue response")
	}

	const input = marker + "\nstatus\nexit\n"
	for _, code := range []string{"ssh", "telnet"} {
		conn, err := net.DialTimeout("tcp", addr(code), time.Second)
		must(err)
		defer conn.Close()
		must(conn.SetDeadline(time.Now().Add(6 * time.Second)))
		var out bytes.Buffer
		if code == "ssh" {
			c, chans, reqs, err := gossh.NewClientConn(conn, addr(code), &gossh.ClientConfig{User: marker, HostKeyCallback: gossh.InsecureIgnoreHostKey()})
			must(err)
			client := gossh.NewClient(c, chans, reqs)
			defer client.Close()
			s, err := client.NewSession()
			must(err)
			s.Stdin, s.Stdout = strings.NewReader(input), &out
			must(s.Shell())
			must(s.Wait())
		} else {
			_, err := io.WriteString(conn, input)
			must(err)
			_, err = io.Copy(&out, io.LimitReader(conn, 4096))
			must(err)
		}
		if strings.Contains(out.String(), marker) || !strings.Contains(out.String(), "Queue RD-") || !strings.Contains(out.String(), "logout") {
			t.Fatalf("missing %s report or reflected input", code)
		}
	}

	// One ordinary /status request plus three derived steps per listener.
	await("ten processed receipts", func() bool {
		var n int64
		must(db.Model(&store.EventReceipt{}).Where("node_id = ? AND processed_at IS NOT NULL", node.ID).Count(&n).Error)
		return n >= 10
	})
	seen := map[string]bool{}
	anchors := map[string]string{}
	for code, p := range pots {
		var events []store.AttackEvent
		must(db.Where("node_id = ? AND pot_id = ?", node.ID, p.ID).Find(&events).Error)
		type expected struct{ kind, stage, intent, source, reason string }
		want := []expected{
			{protocol.AITerminalCapability, "terminal", "unsupported", "local", "fixed"},
			{protocol.AITerminalCapability, "terminal", "overview", source, reason},
			{protocol.AITerminalCapability, "terminal", "exit", "local", "fixed"},
		}
		if code == "http" {
			want = []expected{
				{protocol.AIInteractionCapability, "overview", "", source, reason},
				{protocol.AIChatCapability, "chat", "welcome", "local", "fixed"},
				{protocol.AIChatCapability, "chat", "status", source, reason},
			}
		}
		var id, original string
		steps := make([]interactionStep, len(want))
		for _, e := range events {
			for _, private := range []string{marker, csrf, cookie.Value} {
				if strings.Contains(e.RawPacket+string(e.Payload), private) {
					t.Fatalf("%s persisted private input", code)
				}
			}
			if e.Service != code || e.DstPort != p.Port {
				t.Fatalf("incorrect service attribution for %s", code)
			}
			if e.EventType == "web.request" && code == "http" && e.SessionID == "" && original == "" {
				original = e.EventID
				continue
			}
			var v struct {
				interactionStep
				ID string `json:"interaction_id"`
			}
			must(json.Unmarshal(e.Payload, &v))
			if !validInteractionID.MatchString(v.ID) || v.ID != e.SessionID || id != "" && v.ID != id || e.RawPacket != "" ||
				v.Step < 1 || int(v.Step) > len(steps) || v.Step != v.Turn || v.Page != 1 || steps[v.Step-1].EventID != "" {
				t.Fatalf("invalid %s session or step %d", code, v.Step)
			}
			id = v.ID
			if (expected{e.EventType, v.Stage, v.Intent, v.Source, v.Reason}) != want[v.Step-1] ||
				!slices.Contains([]string{"healthy", "monitoring", "maintenance"}, v.Status) {
				t.Fatalf("%s step %d unexpected stage, intent or outcome %s/%s", code, v.Step, v.Source, v.Reason)
			}
			v.EventID = e.EventID
			steps[v.Step-1] = v.interactionStep
		}
		if seen[id] || id == "" || code == "http" && original == "" || slices.ContainsFunc(steps, func(s interactionStep) bool { return s.EventID == "" }) {
			t.Fatalf("%s missing events or cross-listener session", code)
		}
		seen[id] = true
		anchors[code] = steps[1].EventID
		var raw json.RawMessage
		call("viewer", "GET", "/events/"+steps[2].EventID+"/interaction", "", 200, &raw)
		for _, private := range []string{marker, cookie.Value, csrf, id, node.ID, p.ID, "127.0.0.1"} {
			if bytes.Contains(raw, []byte(private)) {
				t.Fatalf("%s timeline disclosed private evidence", code)
			}
		}
		var timeline struct {
			Items     []interactionStep
			Truncated bool
			Alerts    interactionAlerts
		}
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		must(decoder.Decode(&timeline))
		if timeline.Truncated || len(timeline.Items) != len(steps) {
			t.Fatalf("incomplete %s timeline", code)
		}
		for i, step := range timeline.Items {
			event := steps[i]
			if step.EventID != event.EventID || step.Step != event.Step || step.Turn != event.Turn || step.Stage != event.Stage ||
				step.Intent != event.Intent || step.Source != event.Source || step.Reason != event.Reason || step.Status != event.Status {
				t.Fatalf("%s timeline differs from committed step %d", code, i+1)
			}
		}
	}
	// Use the committed events and live receipts, not a second fixture for Pi.
	wantCounts := func(dynamic, fixed int64) analytics.InteractionCounts {
		counts := analytics.InteractionCounts{Local: fixed}
		if source == "model" {
			counts.Model = dynamic
		} else {
			counts.Fallback, counts.Unconfigured = dynamic, dynamic
		}
		return counts
	}
	await("Pi deployment and response counts", func() bool {
		snap, err := api.readSnapshot(t.Context(), false, true)
		must(err)
		w := snap.interactions
		one, two := piDeployment{Configured: 1, Applied: 1}, piDeployment{Configured: 2, Applied: 2}
		return w != nil && w.Web == one && w.Chat == one && w.Terminal == two &&
			w.Activity != nil && w.Activity.Web == wantCounts(1, 0) &&
			w.Activity.Chat == wantCounts(1, 1) && w.Activity.Terminal == wantCounts(2, 4)
	})
	t.Logf("mTLS receipts, viewer timelines and Pi totals verified for chat, SSH and Telnet with %s/%s and local/fixed", source, reason)
	return api, "http://" + addr("http"), anchors
}
