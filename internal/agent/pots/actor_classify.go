package pots

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

const (
	maxActorCacheEntries  = 2048
	crawlerTrapHitTTL     = 30 * time.Minute
	browserTelemetryTTL   = 15 * time.Minute
	maxTelemetryBodyBytes = 512
	maxHTMLInjectBytes    = 4 << 20
)

var (
	processTrapSecretOnce sync.Once
	processTrapSecret     []byte

	goClientJA3Once sync.Once
	goClientJA3Hash string

	actorCacheNow = time.Now
)

func getProcessTrapSecret() []byte {
	processTrapSecretOnce.Do(func() {
		buf := make([]byte, 32)
		_, _ = rand.Read(buf)
		processTrapSecret = buf
	})
	return processTrapSecret
}

// computeRuntimeGoClientJA3Hash computes the passive TLS ClientHello JA3 hash
// of the active Go toolchain's default crypto/tls client once in memory via
// net.Pipe without touching any real socket or external host.
func computeRuntimeGoClientJA3Hash() string {
	goClientJA3Once.Do(func() {
		cConn, sConn := net.Pipe()
		defer cConn.Close()
		defer sConn.Close()

		_ = cConn.SetDeadline(time.Now().Add(time.Second))
		_ = sConn.SetDeadline(time.Now().Add(time.Second))

		done := make(chan struct{})
		go func() {
			defer close(done)
			tlsClient := tls.Client(cConn, &tls.Config{
				ServerName:         "probe.internal",
				InsecureSkipVerify: true, // #nosec G402 -- local in-memory net.Pipe JA3 self-signature only
				NextProtos:         []string{"h2", "http/1.1"},
			})
			_ = tlsClient.Handshake()
			_ = tlsClient.Close()
		}()

		buf := make([]byte, 4096)
		var raw []byte
		for len(raw) < maxJA3CaptureBytes {
			n, err := sConn.Read(buf)
			if n > 0 {
				raw = append(raw, buf[:n]...)
				if fp, complete := tryParseTLSClientHelloJA3(raw); complete {
					if fp != nil {
						goClientJA3Hash = fp.Hash
					}
					break
				}
			}
			if err != nil {
				break
			}
		}
		_ = sConn.Close()
		_ = cConn.Close()
		<-done
	})
	return goClientJA3Hash
}

// knownToolJA3Hashes lists canonical JA3 MD5 digests for common headless HTTP
// client libraries, vulnerability scanners, and network probers.
var knownToolJA3Hashes = map[string]string{
	"3b5074b1b5d032e5620f69f9f700ff0e": "python_requests",
	"b32309a26951912be7dba376398abc3b": "python_requests",
	"8d9f7747675e24454cd9b7ed35c58707": "python_httpx",
	"9a5d328284196c873380e0a00b31861d": "python_urllib",
	"456523fc94726331a4d5a2e1d40b2cd7": "curl",
	"0149f47eabf9a20d0893e2a44e5a6323": "curl",
	"773906b0efdefa24a7f2b8eb6985bf37": "curl",
	"473cd7cb9faa642487833865d516e578": "go_http_client",
	"b386946a5a44d0ddcc843c753364bfb1": "go_http_client",
	"c12f54a3f91dc7bafd92cb59fe009a35": "go_http_client",
	"19e29534fd49dd27d09234e639c4057e": "nuclei_go_tls",
	"de350869b8c85de67a350c8d186f11e6": "zgrab2",
	"28a2c9bd18a11de089ef85a160da29e4": "openssl_client",
	"e7d705a3286e19ea42f587b344ee6865": "java_httpclient",
}

var explicitMassScannerUATokens = []string{
	"nuclei", "sqlmap", "nikto", "nmap", "masscan", "zgrab", "gobuster",
	"dirbuster", "ffuf", "feroxbuster", "wpscan", "httpx", "subfinder",
	"nessus", "openvas", "acunetix", "netsparker", "burp", "zaproxy",
	"censys", "shodan", "binaryedge", "internetmeasurement",
}

var genericAutomationUATokens = []string{
	"curl/", "python-requests", "python-urllib", "python-httpx", "aiohttp",
	"go-http-client", "libwww-perl", "wget/", "java/", "okhttp", "scrapy",
	"mechanize", "axios/", "undici", "httpie/", "ruby",
}

var headlessBrowserUATokens = []string{
	"headlesschrome", "phantomjs", "playwright", "puppeteer", "selenium",
	"webdriver", "electron/",
}

type browserTelemetryPayload struct {
	WebdriverFlag        bool `json:"webdriver_flag"`
	HeadlessUACH         bool `json:"headless_ua_ch"`
	HasPointerOrKeyEvent bool `json:"has_pointer_or_key_event"`
	ViewportNonzero      bool `json:"viewport_nonzero"`
}

type browserTelemetryEntry struct {
	actorClass string
	confidence int
	signals    []string
	updatedAt  time.Time
}

type webActorClassifier struct {
	enableCrawlerTrap      bool
	enableBrowserTelemetry bool
	serverOffersH2         bool
	serverHeader           string
	faviconMMH3            int32
	trapPath               string
	telemetryPath          string

	mu            sync.Mutex
	crawlerHits   map[string]time.Time
	crawlerOrder  []string
	telemetryHits map[string]browserTelemetryEntry
	telemetryOrd  []string
}

func newWebActorClassifier(target protocol.PotTarget, serverOffersH2 bool, serverHeader string, faviconMMH3 int32) *webActorClassifier {
	enableTrap := target.Config["enable_crawler_trap"] == true
	enableTelemetry := target.Config["enable_browser_telemetry"] == true
	if faviconMMH3 == 0 {
		if rawMMH3, ok := target.Config["favicon_mmh3"]; ok && rawMMH3 != nil {
			switch v := rawMMH3.(type) {
			case int32:
				faviconMMH3 = v
			case int:
				faviconMMH3 = int32(v)
			case int64:
				faviconMMH3 = int32(v)
			case float64:
				faviconMMH3 = int32(v)
			}
		}
	}

	var key []byte
	if secret := strings.TrimSpace(configString(target.Config, "crawler_trap_secret", "")); secret != "" {
		key = []byte(secret)
	} else {
		key = getProcessTrapSecret()
	}
	trapHex := deriveHMACRouteTag(key, "crawler-trap", target.ID, target.Service, target.Port)
	teleHex := deriveHMACRouteTag(key, "browser-telemetry", target.ID, target.Service, target.Port)

	return &webActorClassifier{
		enableCrawlerTrap:      enableTrap,
		enableBrowserTelemetry: enableTelemetry,
		serverOffersH2:         serverOffersH2,
		serverHeader:           serverHeader,
		faviconMMH3:            faviconMMH3,
		trapPath:               "/ops/archive-" + trapHex + "/manifest",
		telemetryPath:          "/_assets/m-" + teleHex,
		crawlerHits:            make(map[string]time.Time),
		telemetryHits:          make(map[string]browserTelemetryEntry),
	}
}

func deriveHMACRouteTag(key []byte, kind, targetID, service string, port int) string {
	mac := hmac.New(sha256.New, key)
	_, _ = fmt.Fprintf(mac, "%s|%s|%s|%d", kind, targetID, service, port)
	return hex.EncodeToString(mac.Sum(nil))[:12]
}

// AssessInput bundles passive per-request observables for L1/L2/L3 evaluation.
type AssessInput struct {
	Request        *http.Request
	JA3            *ClientFingerprint
	ServerOffersH2 bool
	StackHint      string
	FaviconMMH3    int32
}

// AssessHTTPRequest performs purely passive L1 cross-layer classification using
// JA3, TLS ALPN, TCP SYN stack_hint, User-Agent, Sec-Fetch-*, and Sec-Ch-Ua.
func AssessHTTPRequest(in AssessInput) protocol.ClientAssessment {
	r := in.Request
	if r == nil {
		return protocol.ClientAssessment{
			ActorClass:  protocol.ActorClassUnknown,
			FaviconMMH3: in.FaviconMMH3,
		}
	}

	ua := strings.TrimSpace(r.UserAgent())
	uaLower := strings.ToLower(ua)
	secFetchMode := strings.TrimSpace(r.Header.Get("Sec-Fetch-Mode"))
	secFetchSite := strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))
	secFetchDest := strings.TrimSpace(r.Header.Get("Sec-Fetch-Dest"))
	secChUa := strings.TrimSpace(r.Header.Get("Sec-Ch-Ua"))
	secChPlatform := strings.TrimSpace(r.Header.Get("Sec-Ch-Ua-Platform"))
	acceptLang := strings.TrimSpace(r.Header.Get("Accept-Language"))

	claimsBrowser := looksLikeModernBrowserUA(uaLower)
	claimsWindows := strings.Contains(uaLower, "windows nt")
	claimsLinux := (strings.Contains(uaLower, "linux") && !strings.Contains(uaLower, "android")) || strings.Contains(uaLower, "x11;")
	claimsMac := strings.Contains(uaLower, "macintosh") || strings.Contains(uaLower, "mac os x")

	var signals []string
	addSignal := func(sig string) {
		if sig != "" && !slices.Contains(signals, sig) {
			signals = append(signals, sig)
		}
	}

	headlessUA := containsAnyToken(uaLower, headlessBrowserUATokens)
	if headlessUA {
		addSignal("headless_ua")
	}
	if strings.Contains(strings.ToLower(secChUa), "headlesschrome") {
		addSignal("headless_sec_ch_ua")
	}

	explicitScannerUA := containsAnyToken(uaLower, explicitMassScannerUATokens)
	genericToolUA := containsAnyToken(uaLower, genericAutomationUATokens)
	if explicitScannerUA {
		addSignal("scanner_ua")
	} else if genericToolUA {
		addSignal("automation_tool_ua")
	} else if ua == "" {
		addSignal("empty_ua")
	}

	// Cross-check Client Hints vs User-Agent.
	if secChUa != "" {
		secChLower := strings.ToLower(secChUa)
		if strings.Contains(secChLower, "chromium") || strings.Contains(secChLower, "google chrome") || strings.Contains(secChLower, "microsoft edge") {
			if strings.Contains(uaLower, "firefox/") || (strings.Contains(uaLower, "safari/") && !strings.Contains(uaLower, "chrome/") && !strings.Contains(uaLower, "edg/")) {
				addSignal("sec_ch_ua_mismatch")
			}
		}
	}
	if secChPlatform != "" && claimsBrowser {
		platLower := strings.ToLower(strings.Trim(secChPlatform, `"`))
		if (platLower == "windows" && (claimsLinux || claimsMac)) ||
			(platLower == "linux" && (claimsWindows || claimsMac)) ||
			((platLower == "macos" || platLower == "mac os x") && (claimsWindows || claimsLinux)) {
			addSignal("sec_ch_ua_platform_mismatch")
		}
	}

	// Cross-check JA3 + ALPN on TLS requests.
	ja3Mismatch := false
	ja3Anomaly := false
	alpnDowngrade := false
	if r.TLS != nil {
		if in.JA3 != nil && in.JA3.Hash != "" {
			if _, known := knownToolJA3Hashes[in.JA3.Hash]; known || in.JA3.Hash == computeRuntimeGoClientJA3Hash() {
				if claimsBrowser {
					ja3Mismatch = true
					addSignal("ja3_ua_mismatch")
				} else {
					addSignal("ja3_known_tool")
				}
			} else if claimsBrowser && ja3LacksBrowserFeatures(in.JA3.Raw) {
				ja3Anomaly = true
				addSignal("ja3_browser_anomaly")
			}
		}
		if in.ServerOffersH2 && claimsBrowser && r.TLS.NegotiatedProtocol != "h2" {
			alpnDowngrade = true
			addSignal("alpn_h2_downgrade")
		}
	}

	// Cross-check Sec-Fetch-* metadata on claimed modern browsers.
	missingSecFetch := claimsBrowser && secFetchMode == "" && secFetchSite == "" && secFetchDest == ""
	if missingSecFetch {
		addSignal("missing_sec_fetch")
	}
	if claimsBrowser && acceptLang == "" {
		addSignal("missing_accept_language")
	}

	// Cross-check passive L3/L4 TCP SYN stack_hint against HTTP User-Agent OS.
	stackHint := strings.TrimSpace(in.StackHint)
	if stackHint == "" {
		if src := endpoint(remoteAddr(r.RemoteAddr)); src.IP != "" {
			stackHint = protocol.LookupStackHint(src.IP)
		}
	}
	if stackHint == "stateless_scanner" {
		addSignal("tcp_stateless_scanner")
	}
	osMismatch := false
	switch stackHint {
	case "linux":
		if claimsWindows || claimsMac {
			osMismatch = true
		}
	case "bsd_macos":
		if claimsWindows || claimsLinux {
			osMismatch = true
		}
	case "windows":
		if claimsLinux || claimsMac {
			osMismatch = true
		}
	}
	if osMismatch {
		addSignal("os_ua_stack_mismatch")
	}

	// Deterministic L1 ActorClass + Confidence decision.
	actorClass := protocol.ActorClassUnknown
	confidence := 0

	switch {
	case headlessUA || slices.Contains(signals, "headless_sec_ch_ua"):
		actorClass = protocol.ActorClassHeadlessBrowser
		confidence = 92
	case claimsBrowser && (ja3Mismatch || ja3Anomaly || alpnDowngrade || osMismatch ||
		slices.Contains(signals, "sec_ch_ua_mismatch") ||
		slices.Contains(signals, "sec_ch_ua_platform_mismatch") ||
		(r.TLS != nil && missingSecFetch) ||
		(missingSecFetch && slices.Contains(signals, "missing_accept_language"))):
		actorClass = protocol.ActorClassSpoofedTool
		confidence = 85
		if ja3Mismatch || osMismatch {
			confidence = 95
		} else if alpnDowngrade && missingSecFetch {
			confidence = 92
		}
	case explicitScannerUA || stackHint == "stateless_scanner":
		actorClass = protocol.ActorClassMassScanner
		confidence = 90
	case genericToolUA || ua == "":
		actorClass = protocol.ActorClassMassScanner
		confidence = 80
		if ua == "" {
			confidence = 75
		}
	default:
		if claimsBrowser && secFetchMode != "" {
			addSignal("consistent_browser_headers")
			confidence = 30
		}
	}

	return protocol.ClientAssessment{
		ActorClass:  actorClass,
		Confidence:  confidence,
		Signals:     signals,
		FaviconMMH3: in.FaviconMMH3,
	}
}

func (c *webActorClassifier) AssessRequest(r *http.Request) protocol.ClientAssessment {
	var ja3 *ClientFingerprint
	if r != nil {
		if fpSrc, ok := r.Context().Value(connClientFPSourceKey{}).(clientFPProvider); ok && fpSrc != nil {
			ja3 = fpSrc.ClientFingerprint()
		}
	}
	var offersH2 bool
	var faviconMMH3 int32
	if c != nil {
		offersH2 = c.serverOffersH2
		faviconMMH3 = c.faviconMMH3
	}

	assessment := AssessHTTPRequest(AssessInput{
		Request:        r,
		JA3:            ja3,
		ServerOffersH2: offersH2,
		FaviconMMH3:    faviconMMH3,
	})
	if c == nil || r == nil {
		return assessment
	}

	srcIP := endpoint(remoteAddr(r.RemoteAddr)).IP
	if srcIP == "" {
		return assessment
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	now := actorCacheNow()
	c.pruneLocked(now)

	if c.enableCrawlerTrap {
		if _, hit := c.crawlerHits[srcIP]; hit || (r.URL != nil && r.URL.Path == c.trapPath) {
			if !slices.Contains(assessment.Signals, "dom_crawler_trap") {
				assessment.Signals = append(assessment.Signals, "dom_crawler_trap")
			}
			assessment.ActorClass = protocol.ActorClassAutonomousCrawler
			assessment.Confidence = max(assessment.Confidence, 95)
			return assessment
		}
	}

	if c.enableBrowserTelemetry {
		if entry, ok := c.telemetryHits[srcIP]; ok {
			for _, sig := range entry.signals {
				if !slices.Contains(assessment.Signals, sig) {
					assessment.Signals = append(assessment.Signals, sig)
				}
			}
			// Never downgrade a strong L1 spoofed_tool / mass_scanner finding
			// if an attacker forged telemetry JSON over Python/Go TLS or mismatched OS stack.
			if assessment.ActorClass == protocol.ActorClassUnknown || assessment.ActorClass == protocol.ActorClassHeadlessBrowser {
				assessment.ActorClass = entry.actorClass
				assessment.Confidence = max(assessment.Confidence, entry.confidence)
			}
		}
	}

	return assessment
}

// HandleControlRoute intercepts opt-in L2 crawler trap routes (/robots.txt,
// HMAC trap path) and L3 same-origin micro-telemetry POSTs.
// Returns true if the HTTP response has already been written.
func (c *webActorClassifier) HandleControlRoute(w http.ResponseWriter, r *http.Request, raw []byte, sink Sink, emitNormalRequest func(protocol.ClientAssessment)) bool {
	if c == nil || r == nil || r.URL == nil {
		return false
	}
	reqPath := r.URL.Path

	// L2: Non-rendered crawler trap route hit.
	if c.enableCrawlerTrap && reqPath == c.trapPath {
		srcIP := endpoint(remoteAddr(r.RemoteAddr)).IP
		c.recordCrawlerHit(srcIP, actorCacheNow())
		assessment := c.AssessRequest(r)
		if emitNormalRequest != nil {
			emitNormalRequest(assessment)
		}
		if w.Header().Get("Server") == "" && c.serverHeader != "" {
			w.Header().Set("Server", c.serverHeader)
		}
		w.Header().Del("X-Powered-By")
		body := `<!doctype html><html><head><title>Forbidden</title></head><body><h1>403 Forbidden</h1></body></html>`
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(http.StatusForbidden)
		if r.Method != http.MethodHead {
			_, _ = io.WriteString(w, body)
		}
		return true
	}

	// L3: Same-origin passive 4-boolean browser micro-telemetry endpoint.
	if c.enableBrowserTelemetry && reqPath == c.telemetryPath && r.Method == http.MethodPost {
		if len(raw) > maxTelemetryBodyBytes {
			writeNoSniffPlain(w, http.StatusRequestEntityTooLarge, "Payload Too Large", c.serverHeader)
			return true
		}
		var tele browserTelemetryPayload
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&tele); err != nil {
			writeNoSniffPlain(w, http.StatusBadRequest, "Bad Request", c.serverHeader)
			return true
		}
		var extra any
		if dec.Decode(&extra) != io.EOF {
			writeNoSniffPlain(w, http.StatusBadRequest, "Bad Request", c.serverHeader)
			return true
		}
		srcIP := endpoint(remoteAddr(r.RemoteAddr)).IP
		c.recordTelemetry(srcIP, tele, actorCacheNow())
		assessment := c.AssessRequest(r)
		if emitNormalRequest != nil {
			emitNormalRequest(assessment)
		}
		if w.Header().Get("Server") == "" && c.serverHeader != "" {
			w.Header().Set("Server", c.serverHeader)
		}
		w.Header().Del("X-Powered-By")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
		return true
	}

	return false
}

// ServeRobotsTxt serves or augments /robots.txt only when L2 enable_crawler_trap is enabled.
func (c *webActorClassifier) ServeRobotsTxt(w http.ResponseWriter, r *http.Request, existing []byte) bool {
	if c == nil || !c.enableCrawlerTrap || r == nil || r.URL == nil || r.URL.Path != "/robots.txt" {
		return false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	var body string
	if len(bytes.TrimSpace(existing)) > 0 {
		trimmed := strings.TrimRight(string(existing), "\r\n")
		body = trimmed + "\nDisallow: " + c.trapPath + "\n"
	} else {
		body = "User-agent: *\nDisallow: " + c.trapPath + "\n"
	}
	if w.Header().Get("Server") == "" && c.serverHeader != "" {
		w.Header().Set("Server", c.serverHeader)
	}
	w.Header().Del("X-Powered-By")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, body)
	}
	return true
}

// EnabledHTMLInjection reports whether L2 or L3 HTML instrumentation is active.
func (c *webActorClassifier) EnabledHTMLInjection() bool {
	return c != nil && (c.enableCrawlerTrap || c.enableBrowserTelemetry)
}

// InjectHTML injects L2 hidden anchor and/or L3 <1.5 KiB same-origin telemetry
// script into HTML pages only when explicitly opted-in. When both are disabled,
// it returns body untouched with zero allocation.
func (c *webActorClassifier) InjectHTML(body []byte) []byte {
	if !c.EnabledHTMLInjection() || len(body) == 0 || len(body) > maxHTMLInjectBytes {
		return body
	}
	snippet := c.BuildHTMLSnippet()
	if snippet == "" {
		return body
	}
	lower := bytes.ToLower(body)
	idx := bytes.LastIndex(lower, []byte("</body>"))
	if idx < 0 {
		out := make([]byte, 0, len(body)+len(snippet))
		out = append(out, body...)
		out = append(out, snippet...)
		return out
	}
	out := make([]byte, 0, len(body)+len(snippet))
	out = append(out, body[:idx]...)
	out = append(out, snippet...)
	out = append(out, body[idx:]...)
	return out
}

// BuildHTMLSnippet returns the optional L2 hidden anchor and/or L3 <1.5 KiB
// same-origin micro-telemetry snippet.
func (c *webActorClassifier) BuildHTMLSnippet() string {
	if c == nil {
		return ""
	}
	var sb strings.Builder
	if c.enableCrawlerTrap {
		fmt.Fprintf(&sb, `<a href="%s" aria-hidden="true" tabindex="-1" style="position:absolute;left:-9999px;width:1px;height:1px;overflow:hidden">archive</a>`, c.trapPath)
	}
	if c.enableBrowserTelemetry {
		sb.WriteString(c.TelemetryScript())
	}
	return sb.String()
}

// TelemetryScript returns the strictly <1.5 KiB same-origin inline script
// reporting only the 4 passive booleans (no WebRTC/JSONP/clipboard/external URLs).
func (c *webActorClassifier) TelemetryScript() string {
	if c == nil {
		return ""
	}
	return fmt.Sprintf(`<script>(function(){try{var p=false,s=false,u=%q;var d=function(){if(s)return;s=true;var b={webdriver_flag:!!navigator.webdriver,headless_ua_ch:!!(navigator.userAgentData&&navigator.userAgentData.brands&&navigator.userAgentData.brands.some(function(x){return /headless/i.test(x.brand||"")})),has_pointer_or_key_event:p,viewport_nonzero:window.innerWidth>0&&window.innerHeight>0};var j=JSON.stringify(b);if(navigator.sendBeacon){navigator.sendBeacon(u,new Blob([j],{type:"application/json"}))}else if(window.fetch){fetch(u,{method:"POST",credentials:"same-origin",headers:{"Content-Type":"application/json"},body:j,keepalive:true}).catch(function(){})}};var m=function(){p=true;d()};window.addEventListener("pointerdown",m,{once:true,passive:true});window.addEventListener("keydown",m,{once:true,passive:true});window.addEventListener("pagehide",d,{once:true});setTimeout(d,1500)}catch(e){}})();</script>`, c.telemetryPath)
}

func (c *webActorClassifier) recordCrawlerHit(ip string, now time.Time) {
	if ip == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pruneLocked(now)
	upsertActorBounded(c.crawlerHits, &c.crawlerOrder, maxActorCacheEntries, ip, now)
}

func (c *webActorClassifier) recordTelemetry(ip string, tele browserTelemetryPayload, now time.Time) {
	if ip == "" {
		return
	}
	entry := browserTelemetryEntry{updatedAt: now}
	switch {
	case tele.WebdriverFlag || tele.HeadlessUACH:
		entry.actorClass = protocol.ActorClassHeadlessBrowser
		entry.confidence = 95
		if tele.WebdriverFlag {
			entry.signals = append(entry.signals, "webdriver_flag")
		}
		if tele.HeadlessUACH {
			entry.signals = append(entry.signals, "headless_ua_ch")
		}
	case tele.HasPointerOrKeyEvent && tele.ViewportNonzero:
		entry.actorClass = protocol.ActorClassInteractiveHuman
		entry.confidence = 90
		entry.signals = []string{"has_pointer_or_key_event", "viewport_nonzero"}
	case !tele.HasPointerOrKeyEvent && !tele.ViewportNonzero:
		entry.actorClass = protocol.ActorClassHeadlessBrowser
		entry.confidence = 82
		entry.signals = []string{"zero_viewport_no_input"}
	default:
		entry.actorClass = protocol.ActorClassUnknown
		entry.confidence = 40
		if tele.ViewportNonzero {
			entry.signals = []string{"viewport_nonzero"}
		}
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	c.pruneLocked(now)
	upsertActorBounded(c.telemetryHits, &c.telemetryOrd, maxActorCacheEntries, ip, entry)
}

func (c *webActorClassifier) pruneLocked(now time.Time) {
	for ip, ts := range c.crawlerHits {
		if now.Sub(ts) > crawlerTrapHitTTL {
			delete(c.crawlerHits, ip)
		}
	}
	compactActorOrder(c.crawlerHits, &c.crawlerOrder, maxActorCacheEntries)

	for ip, entry := range c.telemetryHits {
		if now.Sub(entry.updatedAt) > browserTelemetryTTL {
			delete(c.telemetryHits, ip)
		}
	}
	compactActorOrder(c.telemetryHits, &c.telemetryOrd, maxActorCacheEntries)
}

func compactActorOrder[V any](m map[string]V, order *[]string, limit int) {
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

func upsertActorBounded[V any](m map[string]V, order *[]string, limit int, key string, val V) {
	if _, exists := m[key]; !exists {
		compactActorOrder(m, order, limit)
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

func looksLikeModernBrowserUA(uaLower string) bool {
	if uaLower == "" || containsAnyToken(uaLower, headlessBrowserUATokens) || containsAnyToken(uaLower, explicitMassScannerUATokens) || containsAnyToken(uaLower, genericAutomationUATokens) {
		return false
	}
	if !strings.Contains(uaLower, "mozilla/5.0") {
		return false
	}
	return strings.Contains(uaLower, "chrome/") ||
		strings.Contains(uaLower, "crios/") ||
		strings.Contains(uaLower, "edg/") ||
		strings.Contains(uaLower, "firefox/") ||
		strings.Contains(uaLower, "fxios/") ||
		strings.Contains(uaLower, "safari/")
}

func containsAnyToken(lower string, tokens []string) bool {
	for _, tok := range tokens {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	return false
}

func ja3LacksBrowserFeatures(raw string) bool {
	parts := strings.Split(raw, ",")
	if len(parts) < 5 {
		return true
	}
	var exts []string
	if parts[2] != "" {
		exts = strings.Split(parts[2], "-")
	}
	// Modern Chrome/Firefox/Edge browsers send >= 6 non-GREASE TLS extensions
	// including supported_versions (43) or SNI (0) + ALPN (16).
	if len(exts) < 6 {
		return true
	}
	hasSupportedVersions := slices.Contains(exts, "43")
	hasALPN := slices.Contains(exts, "16")
	return !hasSupportedVersions && !hasALPN
}

func writeNoSniffPlain(w http.ResponseWriter, status int, body, serverHeader string) {
	if serverHeader != "" && w.Header().Get("Server") == "" {
		w.Header().Set("Server", serverHeader)
	}
	w.Header().Del("X-Powered-By")
	w.Header().Del("X-Content-Type-Options")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

// ComputeFaviconMMH3 computes the Shodan-compatible signed 32-bit MurmurHash3
// (seed=0) of standard MIME Base64-encoded favicon bytes (76-char line wraps
// with trailing newline, matching Python's codecs.encode(..., 'base64')).
func ComputeFaviconMMH3(favicon []byte) int32 {
	if len(favicon) == 0 {
		return 0
	}
	b64 := base64.StdEncoding.EncodeToString(favicon)
	var wrapped bytes.Buffer
	wrapped.Grow(len(b64) + len(b64)/76 + 2)
	for i := 0; i < len(b64); i += 76 {
		end := min(i+76, len(b64))
		wrapped.WriteString(b64[i:end])
		wrapped.WriteByte('\n')
	}
	return murmur3x86_32(wrapped.Bytes(), 0)
}

func murmur3x86_32(data []byte, seed uint32) int32 {
	const (
		c1 uint32 = 0xcc9e2d51
		c2 uint32 = 0x1b873593
	)
	h1 := seed
	nblocks := len(data) / 4
	for i := 0; i < nblocks; i++ {
		k1 := binary.LittleEndian.Uint32(data[i*4 : (i+1)*4])
		k1 *= c1
		k1 = (k1 << 15) | (k1 >> 17)
		k1 *= c2
		h1 ^= k1
		h1 = (h1 << 13) | (h1 >> 19)
		h1 = h1*5 + 0xe6546b64
	}
	tail := data[nblocks*4:]
	var k1 uint32
	switch len(tail) {
	case 3:
		k1 ^= uint32(tail[2]) << 16
		fallthrough
	case 2:
		k1 ^= uint32(tail[1]) << 8
		fallthrough
	case 1:
		k1 ^= uint32(tail[0])
		k1 *= c1
		k1 = (k1 << 15) | (k1 >> 17)
		k1 *= c2
		h1 ^= k1
	}
	h1 ^= uint32(len(data))
	h1 ^= h1 >> 16
	h1 *= 0x85ebca6b
	h1 ^= h1 >> 13
	h1 *= 0xc2b2ae35
	h1 ^= h1 >> 16
	return int32(h1)
}
