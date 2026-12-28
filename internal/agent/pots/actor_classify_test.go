package pots

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/honeynet/honeynet/internal/agent/potcert"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/agent/sense"
)

func TestProtocolClientAssessmentAttachAndReadRoundTrip(t *testing.T) {
	ev := protocol.NewEvent("web.request", protocol.Endpoint{IP: "198.51.100.10", Port: 54321}, protocol.Endpoint{IP: "192.0.2.1", Port: 443}, nil)
	want := protocol.ClientAssessment{
		ActorClass:  protocol.ActorClassSpoofedTool,
		Confidence:  135, // clamped to 100
		Signals:     []string{"ja3_ua_mismatch", "ja3_ua_mismatch", "missing_sec_fetch", "os_ua_stack_mismatch"},
		FaviconMMH3: -123456789,
	}
	protocol.AttachClientAssessment(&ev, want)

	got, ok := protocol.ReadClientAssessment(ev.Payload)
	if !ok {
		t.Fatal("expected ReadClientAssessment ok=true")
	}
	if got.ActorClass != protocol.ActorClassSpoofedTool || got.Confidence != 100 || got.FaviconMMH3 != -123456789 {
		t.Fatalf("unexpected ClientAssessment: %+v", got)
	}
	if len(got.Signals) != 3 {
		t.Fatalf("expected deduplicated 3 signals, got %v", got.Signals)
	}

	raw, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	var decoded protocol.Event
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	rt, ok := protocol.ReadClientAssessment(decoded.Payload)
	if !ok || rt.ActorClass != got.ActorClass || rt.Confidence != 100 || rt.FaviconMMH3 != -123456789 || len(rt.Signals) != 3 {
		t.Fatalf("round-trip mismatch: %+v", rt)
	}
}

func TestComputeFaviconMMH3DeterministicVector(t *testing.T) {
	if got := ComputeFaviconMMH3(nil); got != 0 {
		t.Fatalf("ComputeFaviconMMH3(nil) = %d, want 0", got)
	}
	if got := murmur3x86_32([]byte("The quick brown fox jumps over the lazy dog"), 0); got != 0x2e4ff723 {
		t.Fatalf("murmur3x86_32(fox) = %#x, want 0x2e4ff723", uint32(got))
	}
	if got := ComputeFaviconMMH3([]byte("hello")); got != 1155597304 {
		t.Fatalf("ComputeFaviconMMH3(\"hello\") = %d, want 1155597304", got)
	}
	// Multi-line 76-char RFC 2045 base64 wrapping + negative signed int32 check.
	longFav := make([]byte, 100)
	for i := range longFav {
		longFav[i] = 'A'
	}
	if got := ComputeFaviconMMH3(longFav); got != -1846453327 {
		t.Fatalf("ComputeFaviconMMH3(A*100) = %d, want -1846453327", got)
	}
}

func TestL1ClassifierDetectsSpoofedToolsMassScannersAndCleanBrowsers(t *testing.T) {
	const chromeUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

	// 1. Chrome UA + Go crypto/tls JA3 + missing Sec-Fetch-Mode over HTTPS -> spoofed_tool.
	httpsReq := httptest.NewRequest(http.MethodGet, "https://corp.internal/login", nil)
	httpsReq.Header.Set("User-Agent", chromeUA)
	httpsReq.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, NegotiatedProtocol: "http/1.1"}
	gotGoSpoof := AssessHTTPRequest(AssessInput{
		Request:        httpsReq,
		JA3:            &ClientFingerprint{Kind: "ja3", Hash: computeRuntimeGoClientJA3Hash(), Raw: "771,4865-4866,0-10-11-13-16-43-51,29-23,0"},
		ServerOffersH2: true,
	})
	if gotGoSpoof.ActorClass != protocol.ActorClassSpoofedTool || gotGoSpoof.Confidence < 90 {
		t.Fatalf("expected spoofed_tool for Go JA3 + Chrome UA, got %+v", gotGoSpoof)
	}

	// 2. Chrome/Windows UA + Linux TCP SYN stack_hint (via sense.Detector -> protocol.RecordStackHint) -> os_ua_stack_mismatch -> spoofed_tool!
	det, err := sense.NewDetector(protocol.SenseConfig{TCPEnabled: true, DistinctPorts: 3, WindowSeconds: 10, CooldownSeconds: 60})
	if err != nil {
		t.Fatal(err)
	}
	for idx, p := range []int{80, 443, 8080} {
		det.Observe(time.Now().Add(time.Duration(idx)*time.Millisecond), sense.Probe{
			Protocol: "tcp", SourceIP: "198.51.100.71", SourcePort: 50000 + idx, DestIP: "192.0.2.10", DestPort: p,
			IPTTL: 64, TCPWindow: 64240, MSS: 1460, StackHint: sense.StackHintLinux,
		})
	}
	httpWinReq := httptest.NewRequest(http.MethodGet, "http://corp.internal/login", nil)
	httpWinReq.RemoteAddr = "198.51.100.71:51234"
	httpWinReq.Header.Set("User-Agent", chromeUA)
	gotStackMismatch := AssessHTTPRequest(AssessInput{Request: httpWinReq})
	if gotStackMismatch.ActorClass != protocol.ActorClassSpoofedTool {
		t.Fatalf("expected spoofed_tool on Windows UA + Linux stack_hint, got %+v", gotStackMismatch)
	}
	hasOSMismatch := false
	for _, s := range gotStackMismatch.Signals {
		if s == "os_ua_stack_mismatch" {
			hasOSMismatch = true
		}
	}
	if !hasOSMismatch {
		t.Fatalf("missing os_ua_stack_mismatch in signals: %v", gotStackMismatch.Signals)
	}

	// 3. Explicit mass scanner UA -> mass_scanner.
	scanReq := httptest.NewRequest(http.MethodGet, "http://corp.internal/.env", nil)
	scanReq.Header.Set("User-Agent", "Nuclei - Open-source project (github.com/projectdiscovery/nuclei)")
	gotScanner := AssessHTTPRequest(AssessInput{Request: scanReq})
	if gotScanner.ActorClass != protocol.ActorClassMassScanner || gotScanner.Confidence < 85 {
		t.Fatalf("expected mass_scanner for nuclei UA, got %+v", gotScanner)
	}

	// 4. Consistent modern browser headers + h2 ALPN + matching Linux stack -> unknown (zero false positive).
	cleanReq := httptest.NewRequest(http.MethodGet, "https://corp.internal/login", nil)
	cleanReq.RemoteAddr = "198.51.100.71:51235"
	cleanReq.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	cleanReq.Header.Set("Sec-Fetch-Mode", "navigate")
	cleanReq.Header.Set("Sec-Fetch-Site", "none")
	cleanReq.Header.Set("Sec-Fetch-Dest", "document")
	cleanReq.Header.Set("Sec-Ch-Ua", `"Google Chrome";v="131", "Chromium";v="131"`)
	cleanReq.Header.Set("Sec-Ch-Ua-Platform", `"Linux"`)
	cleanReq.Header.Set("Accept-Language", "en-US,en;q=0.9")
	cleanReq.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, NegotiatedProtocol: "h2"}
	gotClean := AssessHTTPRequest(AssessInput{
		Request:        cleanReq,
		JA3:            &ClientFingerprint{Kind: "ja3", Hash: "abcdef0123456789abcdef0123456789", Raw: "771,4865-4866-4867-49195,0-5-10-11-13-16-18-23-27-35-43-45-51,29-23-24,0"},
		ServerOffersH2: true,
	})
	if gotClean.ActorClass != protocol.ActorClassUnknown {
		t.Fatalf("expected unknown (no false positive) for consistent browser, got %+v", gotClean)
	}
}

func TestL2CrawlerTrapAndL3SameOriginMicroTelemetryLive(t *testing.T) {
	certs, err := potcert.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	port := freePort(t)
	events := make(chan protocol.Event, 32)
	svc := &HTTPService{secure: true, tlsProvider: certs}
	tgt := protocol.PotTarget{
		ID:      "pot-l2-l3",
		Service: "https",
		Port:    port,
		Config: map[string]any{
			"bind":                     "127.0.0.1",
			"tls_profile":              TLSProfileNginxModern,
			"enable_crawler_trap":      true,
			"enable_browser_telemetry": true,
			"crawler_trap_secret":      "test-trap-secret-1",
		},
	}
	if err := svc.Start(context.Background(), tgt, func(ev protocol.Event) { events <- ev }); err != nil {
		t.Fatal(err)
	}
	defer svc.Stop()

	// Check L3 script size and strict compliance rules (zero WebRTC/JSONP/clipboard/external URLs).
	classifier := newWebActorClassifier(tgt, true, "nginx/1.24.0", 0)
	script := classifier.TelemetryScript()
	if len(script) >= 1536 {
		t.Fatalf("L3 telemetry script length = %d bytes, must be < 1536", len(script))
	}
	for _, banned := range []string{"RTCPeerConnection", "stun:", "jsonp", "clipboard", "http://", "https://"} {
		if strings.Contains(strings.ToLower(script), strings.ToLower(banned)) {
			t.Fatalf("L3 telemetry script contains forbidden token %q: %s", banned, script)
		}
	}

	client := webTemplateHTTPClient()
	base := "https://127.0.0.1:" + strconv.Itoa(port)

	// 1. Live HTTPS request with Chrome UA using Go http.Client triggers L1 spoofed_tool and receives L2 anchor + L3 script.
	req, _ := http.NewRequest(http.MethodGet, base+"/", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	pageBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	page := string(pageBytes)
	if !strings.Contains(page, classifier.trapPath) || !strings.Contains(page, classifier.telemetryPath) {
		t.Fatalf("expected L2 trap path and L3 telemetry script in page:\n%s", page)
	}
	if strings.Contains(page, "shift") || strings.Contains(page, "agent-probe-sim") {
		t.Fatalf("page contains banned synthetic lure artifacts")
	}

	ev1 := waitType(t, events, "web.request")
	ca1, ok := protocol.ReadClientAssessment(ev1.Payload)
	if !ok || ca1.ActorClass != protocol.ActorClassSpoofedTool {
		t.Fatalf("expected L1 spoofed_tool on live Go TLS client spoofing Chrome UA, got %+v (ok=%v)", ca1, ok)
	}

	// 2. robots.txt exposes Disallow: <trapPath>, and hitting <trapPath> marks autonomous_crawler!
	robotsReq, _ := http.NewRequest(http.MethodGet, base+"/robots.txt", nil)
	robotsReq.Header.Set("User-Agent", "CustomCrawler/1.0")
	robotsResp, err := client.Do(robotsReq)
	if err != nil {
		t.Fatal(err)
	}
	robotsBody, _ := io.ReadAll(robotsResp.Body)
	_ = robotsResp.Body.Close()
	if robotsResp.StatusCode != http.StatusOK || !strings.Contains(string(robotsBody), "Disallow: "+classifier.trapPath) {
		t.Fatalf("unexpected /robots.txt response %d: %q", robotsResp.StatusCode, string(robotsBody))
	}
	_ = waitType(t, events, "web.request")

	trapReq, _ := http.NewRequest(http.MethodGet, base+classifier.trapPath, nil)
	trapReq.Header.Set("User-Agent", "CustomCrawler/1.0")
	trapResp, err := client.Do(trapReq)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, trapResp.Body)
	_ = trapResp.Body.Close()
	if trapResp.StatusCode != http.StatusForbidden {
		t.Fatalf("trap path status = %d, want 403", trapResp.StatusCode)
	}
	trapEv := waitType(t, events, "web.request")
	trapCA, ok := protocol.ReadClientAssessment(trapEv.Payload)
	if !ok || trapCA.ActorClass != protocol.ActorClassAutonomousCrawler || trapCA.Confidence < 95 {
		t.Fatalf("expected autonomous_crawler on trap path hit, got %+v", trapCA)
	}

	// 3. Test L3 micro-telemetry directly on a clean classifier instance (no prior crawler hit for IP, consistent browser L1):
	//    interactive_human vs headless_browser, plus strict schema & spoof resistance!
	c3 := newWebActorClassifier(tgt, true, "nginx/1.24.0", 0)
	humanTele := `{"webdriver_flag":false,"headless_ua_ch":false,"has_pointer_or_key_event":true,"viewport_nonzero":true}`
	teleReq := httptest.NewRequest(http.MethodPost, c3.telemetryPath, strings.NewReader(humanTele))
	teleReq.RemoteAddr = "198.51.100.201:44444"
	teleReq.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36")
	teleReq.Header.Set("Sec-Fetch-Mode", "cors")
	teleReq.Header.Set("Sec-Fetch-Site", "same-origin")
	teleReq.Header.Set("Accept-Language", "en-US")
	wRec := httptest.NewRecorder()
	var teleEv protocol.Event
	if handled := c3.HandleControlRoute(wRec, teleReq, []byte(humanTele), nil, func(ca protocol.ClientAssessment) {
		teleEv = protocol.NewEvent("web.request", protocol.Endpoint{IP: "198.51.100.201"}, protocol.Endpoint{}, nil)
		protocol.AttachClientAssessment(&teleEv, ca)
	}); !handled || wRec.Code != http.StatusNoContent {
		t.Fatalf("telemetry route handled=%v code=%d", handled, wRec.Code)
	}
	humanCA, ok := protocol.ReadClientAssessment(teleEv.Payload)
	if !ok || humanCA.ActorClass != protocol.ActorClassInteractiveHuman || humanCA.Confidence < 90 {
		t.Fatalf("expected interactive_human from L3 telemetry, got %+v", humanCA)
	}

	// Headless browser flag via L3 telemetry.
	headlessTele := `{"webdriver_flag":true,"headless_ua_ch":false,"has_pointer_or_key_event":false,"viewport_nonzero":true}`
	headlessReq := httptest.NewRequest(http.MethodPost, c3.telemetryPath, strings.NewReader(headlessTele))
	headlessReq.RemoteAddr = "198.51.100.202:44445"
	headlessReq.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36")
	headlessReq.Header.Set("Sec-Fetch-Mode", "cors")
	headlessReq.Header.Set("Accept-Language", "en-US")
	wRec2 := httptest.NewRecorder()
	var headlessEv protocol.Event
	c3.HandleControlRoute(wRec2, headlessReq, []byte(headlessTele), nil, func(ca protocol.ClientAssessment) {
		headlessEv = protocol.NewEvent("web.request", protocol.Endpoint{IP: "198.51.100.202"}, protocol.Endpoint{}, nil)
		protocol.AttachClientAssessment(&headlessEv, ca)
	})
	headlessCA, _ := protocol.ReadClientAssessment(headlessEv.Payload)
	if headlessCA.ActorClass != protocol.ActorClassHeadlessBrowser || headlessCA.Confidence < 90 {
		t.Fatalf("expected headless_browser from webdriver_flag=true, got %+v", headlessCA)
	}

	// Reject unknown JSON fields in L3 telemetry endpoint.
	badTele := `{"webdriver_flag":false,"headless_ua_ch":false,"has_pointer_or_key_event":true,"viewport_nonzero":true,"extra":"nope"}`
	badReq := httptest.NewRequest(http.MethodPost, c3.telemetryPath, strings.NewReader(badTele))
	badReq.RemoteAddr = "198.51.100.203:44446"
	wBad := httptest.NewRecorder()
	if handled := c3.HandleControlRoute(wBad, badReq, []byte(badTele), nil, nil); !handled || wBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on extra telemetry JSON field, got handled=%v code=%d", handled, wBad.Code)
	}
}

func TestActorAndStackHintCachesStayStrictlyBoundedAcrossTTLExpiry(t *testing.T) {
	baseNow := time.Date(2026, 12, 26, 1, 0, 0, 0, time.UTC)
	curNow := baseNow
	origActorNow := actorCacheNow
	actorCacheNow = func() time.Time { return curNow }
	defer func() { actorCacheNow = origActorNow }()

	tgt := protocol.PotTarget{
		ID: "pot-bounded", Service: "http", Port: 8080,
		Config: map[string]any{"enable_crawler_trap": true, "enable_browser_telemetry": true},
	}
	c := newWebActorClassifier(tgt, false, "", 0)

	// Cycle > 3 * maxActorCacheEntries across multiple TTL expirations and bursts.
	const totalActorChurn = 3*maxActorCacheEntries + 512
	for i := range totalActorChurn {
		if i > 0 && i%(maxActorCacheEntries/2) == 0 {
			// Advance past both browserTelemetryTTL (15m) and crawlerTrapHitTTL (30m) intermittently.
			if i%maxActorCacheEntries == 0 {
				curNow = curNow.Add(35 * time.Minute)
			} else {
				curNow = curNow.Add(16 * time.Minute)
			}
		}
		ip := fmt.Sprintf("198.51.%d.%d", (i>>8)&0xff, i&0xff)
		c.recordCrawlerHit(ip, curNow)
		c.recordTelemetry(ip, browserTelemetryPayload{HasPointerOrKeyEvent: true, ViewportNonzero: true}, curNow)

		c.mu.Lock()
		if len(c.crawlerHits) > maxActorCacheEntries || len(c.crawlerOrder) > maxActorCacheEntries || cap(c.crawlerOrder) > maxActorCacheEntries {
			c.mu.Unlock()
			t.Fatalf("crawler cache exceeded bound at i=%d: map=%d len=%d cap=%d", i, len(c.crawlerHits), len(c.crawlerOrder), cap(c.crawlerOrder))
		}
		if len(c.telemetryHits) > maxActorCacheEntries || len(c.telemetryOrd) > maxActorCacheEntries || cap(c.telemetryOrd) > maxActorCacheEntries {
			c.mu.Unlock()
			t.Fatalf("telemetry cache exceeded bound at i=%d: map=%d len=%d cap=%d", i, len(c.telemetryHits), len(c.telemetryOrd), cap(c.telemetryOrd))
		}
		c.mu.Unlock()
	}

	// Expire everything via AssessRequest prune and verify maps & order slices collapse cleanly.
	curNow = curNow.Add(45 * time.Minute)
	c.mu.Lock()
	c.pruneLocked(curNow)
	if len(c.crawlerHits) != 0 || len(c.crawlerOrder) != 0 || cap(c.crawlerOrder) != 0 ||
		len(c.telemetryHits) != 0 || len(c.telemetryOrd) != 0 || cap(c.telemetryOrd) != 0 {
		c.mu.Unlock()
		t.Fatalf("expected full cleanup after TTL expiry, got crawler=(%d,%d,%d) tele=(%d,%d,%d)",
			len(c.crawlerHits), len(c.crawlerOrder), cap(c.crawlerOrder),
			len(c.telemetryHits), len(c.telemetryOrd), cap(c.telemetryOrd))
	}
	c.mu.Unlock()

	// Also exercise protocol.RecordStackHint / LookupStackHint / PruneExpiredStackHints
	// across > 3 * 4096 churn + TTL expiry, asserting map len, order len, and cap stay <= 4096.
	const stackLimit = 4096
	const stackChurn = 3*stackLimit + 256
	protocol.PruneExpiredStackHints(time.Now().Add(time.Hour))
	for i := range stackChurn {
		if i > 0 && i%(stackLimit/2) == 0 {
			protocol.PruneExpiredStackHints(time.Now().Add(15 * time.Minute))
		}
		ip := fmt.Sprintf("10.%d.%d.%d", (i>>16)&0xff, (i>>8)&0xff, i&0xff)
		protocol.RecordStackHint(ip, sense.StackHintLinux)
		entries, ordLen, ordCap := protocol.StackHintCacheStats()
		if entries > stackLimit || ordLen > stackLimit || ordCap > stackLimit {
			t.Fatalf("stackHint cache exceeded bound at i=%d: entries=%d len=%d cap=%d", i, entries, ordLen, ordCap)
		}
	}
	// Burst without intervening TTL prunes must strictly evict oldest while keeping cap <= 4096.
	for i := range stackLimit + 500 {
		ip := fmt.Sprintf("172.16.%d.%d", (i>>8)&0xff, i&0xff)
		protocol.RecordStackHint(ip, sense.StackHintWindows)
		entries, ordLen, ordCap := protocol.StackHintCacheStats()
		if entries > stackLimit || ordLen > stackLimit || ordCap > stackLimit {
			t.Fatalf("stackHint burst exceeded bound at i=%d: entries=%d len=%d cap=%d", i, entries, ordLen, ordCap)
		}
	}
	if gotOld := protocol.LookupStackHint("172.16.0.0"); gotOld != "" {
		t.Fatalf("expected oldest burst IP 172.16.0.0 to be evicted, got %q", gotOld)
	}
	if gotNew := protocol.LookupStackHint("172.16.17.243"); gotNew != sense.StackHintWindows {
		t.Fatalf("expected newest burst IP 172.16.17.243 to remain cached, got %q", gotNew)
	}
	if remaining := protocol.PruneExpiredStackHints(time.Now().Add(time.Hour)); remaining != 0 {
		t.Fatalf("expected 0 remaining stack hints after full expiry, got %d", remaining)
	}
	if entries, ordLen, ordCap := protocol.StackHintCacheStats(); entries != 0 || ordLen != 0 || ordCap != 0 {
		t.Fatalf("expected full stackHint cleanup after expiry, got entries=%d len=%d cap=%d", entries, ordLen, ordCap)
	}
}
