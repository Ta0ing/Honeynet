package pots

import (
	"context"
	"encoding/base64"
	"fmt"
	"html"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

const maxEnterpriseAIPayloadBytes = 4096

// EnterprisePersonaService serves Pure-Go HTTP/HTTPS decoys for the 16
// enterprise, AI/LLM, cloud-native, observability, MQ, DevSecOps, IAM/SSO,
// and SSL-VPN personas without on-disk template dependencies.
type EnterprisePersonaService struct {
	httpListener
	code        string
	meta        EnterprisePersonaMeta
	tlsProvider TLSProvider
}

func newEnterprisePersonaService(code string, provider TLSProvider) Service {
	meta := enterprisePersonaByCode[code]
	return &EnterprisePersonaService{
		code:        code,
		meta:        meta,
		tlsProvider: provider,
	}
}

// Start launches the TCP (and optional TLS) listener for the configured
// enterprise persona service.
func (s *EnterprisePersonaService) Start(ctx context.Context, target protocol.PotTarget, sink Sink) error {
	meta, ok := enterprisePersonaByCode[s.code]
	if !ok {
		return fmt.Errorf("%w: %s", ErrUnsupportedService, s.code)
	}
	s.meta = meta

	listener, err := listenTCP(ctx, target)
	if err != nil {
		return err
	}

	secure := shouldUseEnterpriseTLS(target.Config, meta.DefaultTLS)
	if secure {
		listener, err = wrapTLSListenerForTarget(listener, s.tlsProvider, target.Config)
		if err != nil {
			return err
		}
	}

	s.traction = newTractionResolver(target.Config)
	defense := newAIDefense(target.Config)
	serverHeader := resolveEnterpriseServerHeader(meta, target.Config)
	classifier := newWebActorClassifier(target, secure && profileOffersH2(target.Config), serverHeader, 0)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.handle(w, r, target, sinkForRequest(r, sink), defense, classifier, serverHeader)
	})
	s.startHTTP(ctx, listener, handler, 128<<10)
	return nil
}

func shouldUseEnterpriseTLS(cfg map[string]any, defaultTLS bool) bool {
	if raw, exists := cfg["tls"]; exists {
		if b, ok := raw.(bool); ok {
			return b
		}
	}
	if raw, exists := cfg["https"]; exists {
		if b, ok := raw.(bool); ok && b {
			return true
		}
	}
	if strings.TrimSpace(configString(cfg, "tls_profile", "")) != "" {
		return true
	}
	return defaultTLS
}

func resolveEnterpriseServerHeader(meta EnterprisePersonaMeta, cfg map[string]any) string {
	if custom := sanitizeHeaderOrSubject(configString(cfg, "server_header", ""), ""); custom != "" {
		return custom
	}
	if profileName := strings.TrimSpace(configString(cfg, "tls_profile", "")); profileName != "" {
		if profile, ok := LookupTLSProfile(profileName); ok {
			return profile.ServerHeader
		}
	}
	return meta.DefaultServer
}

type enterpriseReqCtx struct {
	w          http.ResponseWriter
	r          *http.Request
	cfg        map[string]any
	values     map[string][]string
	raw        []byte
	hasAuth    bool
	classifier *webActorClassifier
	title      string
	version    string
	seed       string
}

func (s *EnterprisePersonaService) handle(w http.ResponseWriter, r *http.Request, target protocol.PotTarget, sink Sink, defense *aiDefense, classifier *webActorClassifier, serverHeader string) {
	defer r.Body.Close()
	r, raw := readEvidence(w, r, 64<<10+1)
	if r == nil {
		return
	}
	truncated := len(raw) > 64<<10
	if truncated {
		raw = raw[:64<<10]
	}

	values := webRequestValues(r, raw)
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	rawRequest, bodyBase64 := httpRequestSnapshot(r, raw, truncated)

	emitRequest := func(assessment protocol.ClientAssessment) (string, string, string, string) {
		payload := map[string]any{
			"method": r.Method, "path": r.URL.RequestURI(), "host": r.Host, "scheme": scheme,
			"user_agent": r.UserAgent(), "headers": r.Header, "body": string(raw), "body_truncated": truncated,
			"persona_service": s.code, "raw_request": rawRequest,
		}
		if bodyBase64 != "" {
			payload["body"] = "[binary body]"
			payload["body_base64"] = bodyBase64
		}
		attachHTTPForwardedAudit(r, payload)
		attachArtifacts(payload, scheme, r.URL.RequestURI(), string(raw))
		attachEnterpriseAIContext(s.code, r.URL.Path, values, payload)

		username, password, token, mechanism := extractEnterpriseAuth(s.code, r, values)
		if username != "" || password != "" || token != "" {
			extras := map[string]any{"path": r.URL.Path}
			if token != "" {
				extras["token"] = token
			}
			attachAuthAttempt(payload, scheme, mechanism, username, password, extras)
		}
		ev := protocol.NewEvent("web.request", endpoint(remoteAddr(r.RemoteAddr)), endpoint(localAddr(r.Context())), payload, "http", s.code)
		protocol.AttachClientAssessment(&ev, assessment)
		sink(ev)

		if username != "" || password != "" || token != "" {
			credPayload := map[string]any{
				"username": username, "password": password, "mechanism": mechanism,
				"path": r.URL.Path, "persona_service": s.code,
			}
			if token != "" {
				credPayload["token"] = token
			}
			extras := map[string]any{"path": r.URL.Path}
			if token != "" {
				extras["token"] = token
			}
			attachAuthAttempt(credPayload, scheme, mechanism, username, password, extras)
			sink(protocol.NewEvent("web.credential", endpoint(remoteAddr(r.RemoteAddr)), endpoint(localAddr(r.Context())), credPayload, "credential", s.code))
		}
		return username, password, token, mechanism
	}

	if classifier.HandleControlRoute(w, r, raw, sink, func(ca protocol.ClientAssessment) {
		_, _, _, _ = emitRequest(ca)
	}) {
		return
	}

	assessment := classifier.AssessRequest(r)
	u, p, tok, _ := emitRequest(assessment)
	hasAuth := u != "" || p != "" || tok != ""

	if serverHeader != "" {
		w.Header().Set("Server", serverHeader)
	}
	w.Header().Del("X-Powered-By")
	w.Header().Del("X-Content-Type-Options")

	if defense.limit(w, r, raw, sink) {
		return
	}
	if classifier.ServeRobotsTxt(w, r, nil) {
		return
	}

	defaultTitle := s.meta.Name
	if len(s.meta.EnvSchema) > 0 && s.meta.EnvSchema[0].Key == "title" {
		if defTitle, ok := s.meta.EnvSchema[0].Default.(string); ok && defTitle != "" {
			defaultTitle = defTitle
		}
	}
	ctx := enterpriseReqCtx{
		w:          w,
		r:          r,
		cfg:        target.Config,
		values:     values,
		raw:        raw,
		hasAuth:    hasAuth,
		classifier: classifier,
		title:      configString(target.Config, "title", defaultTitle),
		version:    sanitizeJSONString(configString(target.Config, "version", s.meta.DefaultVersion)),
		seed:       personaSeedFromConfig(fmt.Sprintf("%s|%s|%s|%d", s.code, target.ID, target.Name, target.Port), target.Config),
	}

	if handler, ok := enterpriseHandlers[s.code]; ok {
		handler(ctx)
	}
}

func extractEnterpriseAuth(serviceCode string, r *http.Request, values map[string][]string) (username, password, token, mechanism string) {
	// Check service-specific header/query/path tokens before generic form extraction
	// so API tokens are captured under token rather than misclassified as form passwords.
	switch serviceCode {
	case ServiceVault:
		if tok := strings.TrimSpace(r.Header.Get("X-Vault-Token")); tok != "" {
			token, mechanism = tok, "vault_token"
		}
	case ServiceConsul:
		if tok := strings.TrimSpace(r.Header.Get("X-Consul-Token")); tok != "" {
			token, mechanism = tok, "consul_token"
		} else if tok := strings.TrimSpace(r.URL.Query().Get("token")); tok != "" {
			token, mechanism = tok, "consul_token"
		}
	case ServiceVLLMGateway:
		if tok := strings.TrimSpace(r.Header.Get("api-key")); tok != "" {
			token, mechanism = tok, "api_key"
		}
	}

	u, p, tok, mech := extractHTTPAuth(r, values)
	if token != "" && tok == "" {
		tok = token
		if mech == "" || mech == "form" {
			mech = mechanism
		}
	}

	switch serviceCode {
	case ServiceVault:
		if strings.HasPrefix(r.URL.Path, "/v1/auth/userpass/login/") && u == "" {
			pathUser := strings.Trim(strings.TrimPrefix(r.URL.Path, "/v1/auth/userpass/login/"), "/")
			if pathUser != "" && !strings.Contains(pathUser, "/") {
				u = pathUser
				if mech == "" {
					mech = "userpass"
				}
			}
		}
		if u == "" && p == "" {
			roleID := first(values, "role_id")
			secretID := first(values, "secret_id")
			if roleID != "" || secretID != "" {
				return roleID, secretID, tok, "approle"
			}
		}
	case ServiceKeycloak:
		if u == "" && p == "" {
			clientID := first(values, "client_id")
			clientSecret := first(values, "client_secret")
			if clientID != "" && clientSecret != "" {
				return clientID, clientSecret, tok, "client_credentials"
			}
		}
	case ServiceFortiGateSSLVPN:
		if p == "" {
			if cred := first(values, "credential", "secretkey"); cred != "" {
				p = cred
				if mech == "" {
					mech = "form"
				}
				if u == "" {
					u = first(values, httpUsernameFields...)
				}
			}
		}
	}

	return u, p, tok, mech
}

func attachEnterpriseAIContext(serviceCode, reqPath string, values map[string][]string, payload map[string]any) {
	switch serviceCode {
	case ServiceOllama, ServiceVLLMGateway, ServiceDify, ServiceLangflow:
	default:
		return
	}
	if model := first(values, "model", "name"); model != "" {
		payload["ai_model"] = protocol.TruncateUTF8Safe(model, maxEnterpriseAIPayloadBytes)
		if serviceCode == ServiceOllama && strings.TrimSuffix(reqPath, "/") == "/api/pull" {
			payload["pulled_model"] = protocol.TruncateUTF8Safe(model, maxEnterpriseAIPayloadBytes)
		}
	}
	prompt := first(values, "prompt", "query", "input_value", "code")
	if prompt == "" && len(values["content"]) > 0 {
		prompt = strings.Join(values["content"], "\n")
	}
	if sys := first(values, "system"); sys != "" && prompt != "" && !strings.Contains(prompt, sys) {
		prompt = sys + "\n" + prompt
	} else if sys != "" && prompt == "" {
		prompt = sys
	}
	if prompt != "" {
		payload["ai_prompt"] = protocol.TruncateUTF8Safe(prompt, maxEnterpriseAIPayloadBytes)
	}
}

type loginHTMLOptions struct {
	Title       string
	Heading     string
	Subtitle    string
	AccentColor string
	BgColor     string
	CardBg      string
	TextColor   string
	Action      string
	UserField   string
	UserLabel   string
	PassField   string
	PassLabel   string
	ButtonText  string
	ExtraHTML   string
	Layout      string
	Seed        string
}

func renderLoginPortalHTML(opts loginHTMLOptions) string {
	bg := opts.BgColor
	if bg == "" {
		bg = "#f3f4f6"
	}
	card := opts.CardBg
	if card == "" {
		card = "#ffffff"
	}
	textColor := opts.TextColor
	if textColor == "" {
		textColor = "#111827"
	}
	accent := opts.AccentColor
	if accent == "" {
		accent = "#2563eb"
	}
	userField := opts.UserField
	if userField == "" {
		userField = "username"
	}
	passField := opts.PassField
	if passField == "" {
		passField = "password"
	}
	buttonText := opts.ButtonText
	if buttonText == "" {
		buttonText = "Sign in"
	}
	initial := "A"
	if t := strings.TrimSpace(opts.Title); t != "" {
		r := []rune(t)
		initial = strings.ToUpper(string(r[0]))
	}
	iconSVG := fmt.Sprintf(`<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'><rect width='32' height='32' rx='6' fill='%s'/><text x='16' y='22' text-anchor='middle' font-family='sans-serif' font-size='18' font-weight='700' fill='white'>%s</text></svg>`,
		strings.ReplaceAll(accent, "#", "%23"), html.EscapeString(initial))
	faviconTag := fmt.Sprintf(`<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%s">`, iconSVG)
	layout := opts.Layout
	if layout == "" {
		layouts := []string{"centered", "split", "panel", "topbar", "minimal"}
		layout = layouts[int(personaSeedUint64(opts.Title+"|"+opts.Seed, "login-layout")%uint64(len(layouts)))]
	}
	width := 340 + int(personaSeedUint64(opts.Title+"|"+opts.Action, "login-w")%7)*14
	radius := 2 + int(personaSeedUint64(opts.Title, "login-r")%10)
	cls := "auth-" + personaSeedHex(opts.Title+"|"+opts.Action, "login-cls", 2)
	formHTML := fmt.Sprintf(
		`<form method="post" action="%s"><div class="fg"><label>%s</label><input name="%s" placeholder="%s" autocomplete="username"></div><div class="fg"><label>%s</label><input name="%s" type="password" placeholder="%s" autocomplete="current-password"></div><button type="submit">%s</button></form>%s`,
		html.EscapeString(opts.Action),
		html.EscapeString(opts.UserLabel),
		html.EscapeString(userField),
		html.EscapeString(opts.UserLabel),
		html.EscapeString(opts.PassLabel),
		html.EscapeString(passField),
		html.EscapeString(opts.PassLabel),
		html.EscapeString(buttonText),
		opts.ExtraHTML,
	)
	switch layout {
	case "split":
		return fmt.Sprintf(
			`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">%s<title>%s</title><style>*{box-sizing:border-box}body{margin:0;min-height:100vh;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:%s;color:%s;display:grid;grid-template-columns:minmax(220px,36%%) 1fr}.aside{background:%s;color:#fff;padding:48px 36px;display:flex;flex-direction:column;justify-content:center}.aside h1{margin:0 0 12px;font-size:26px}.aside p{margin:0;opacity:.88;font-size:14px;line-height:1.5}.main{display:flex;align-items:center;justify-content:center;padding:32px}.%s{width:%dpx;background:%s;padding:30px;border-radius:%dpx;border:1px solid rgba(128,128,128,.22)}.fg{margin-bottom:14px}label{display:block;font-size:12px;margin-bottom:5px;opacity:.82}input{width:100%%;padding:9px 11px;border:1px solid rgba(128,128,128,.38);border-radius:%dpx;background:rgba(255,255,255,.05);color:inherit}button{width:100%%;padding:10px;border:0;border-radius:%dpx;background:%s;color:#fff;font-weight:600;cursor:pointer}.meta{margin-top:14px;font-size:12px;opacity:.75}</style></head><body><aside class="aside"><h1>%s</h1><p>%s</p></aside><main class="main"><section class="%s">%s</section></main></body></html>`,
			faviconTag, html.EscapeString(opts.Title), bg, textColor, accent, cls, width, card, radius, max(2, radius-2), max(2, radius-2), accent,
			html.EscapeString(opts.Heading), html.EscapeString(opts.Subtitle), cls, formHTML)
	case "topbar":
		return fmt.Sprintf(
			`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">%s<title>%s</title><style>*{box-sizing:border-box}body{margin:0;min-height:100vh;font-family:Inter,Segoe UI,Arial,sans-serif;background:%s;color:%s}.bar{height:52px;background:%s;color:#fff;display:flex;align-items:center;padding:0 24px;font-weight:600;letter-spacing:.2px}.wrap{display:flex;justify-content:center;padding-top:10vh}.%s{width:%dpx;background:%s;padding:26px 28px;border-top:3px solid %s;border-radius:%dpx;box-shadow:0 2px 10px rgba(0,0,0,.14)}h2{margin:0 0 6px;font-size:19px}.sub{margin:0 0 18px;font-size:13px;opacity:.76}.fg{margin-bottom:13px}label{display:block;font-size:12px;margin-bottom:4px;opacity:.8}input{width:100%%;padding:8px 10px;border:1px solid rgba(128,128,128,.35);border-radius:3px;background:rgba(255,255,255,.04);color:inherit}button{width:100%%;padding:10px;border:0;border-radius:3px;background:%s;color:#fff;font-weight:600;cursor:pointer}.meta{margin-top:12px;font-size:12px;opacity:.74}</style></head><body><header class="bar">%s</header><div class="wrap"><div class="%s"><h2>%s</h2><p class="sub">%s</p>%s</div></div></body></html>`,
			faviconTag, html.EscapeString(opts.Title), bg, textColor, accent, cls, width, card, accent, radius, accent,
			html.EscapeString(opts.Title), cls, html.EscapeString(opts.Heading), html.EscapeString(opts.Subtitle), formHTML)
	case "minimal":
		return fmt.Sprintf(
			`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">%s<title>%s</title><style>*{box-sizing:border-box}body{margin:0;min-height:100vh;font-family:Helvetica Neue,Helvetica,Arial,sans-serif;background:%s;color:%s;display:flex;align-items:flex-start;justify-content:center;padding-top:14vh}.%s{width:%dpx;padding:24px 0}h2{margin:0 0 4px;font-size:22px;font-weight:600}.sub{margin:0 0 20px;font-size:13px;opacity:.74}.fg{margin-bottom:14px}label{display:block;font-size:12px;margin-bottom:4px;font-weight:500}input{width:100%%;padding:10px 12px;border:1px solid rgba(128,128,128,.4);border-radius:%dpx;background:%s;color:inherit}button{padding:10px 20px;border:0;border-radius:%dpx;background:%s;color:#fff;font-weight:600;cursor:pointer}.meta{margin-top:16px;font-size:12px;opacity:.72}</style></head><body><main class="%s"><h2>%s</h2><p class="sub">%s</p>%s</main></body></html>`,
			faviconTag, html.EscapeString(opts.Title), bg, textColor, cls, width, radius, card, radius, accent, cls,
			html.EscapeString(opts.Heading), html.EscapeString(opts.Subtitle), formHTML)
	case "panel":
		return fmt.Sprintf(
			`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">%s<title>%s</title><style>*{box-sizing:border-box}body{margin:0;min-height:100vh;font-family:Noto Sans,Arial,sans-serif;background:%s;color:%s;display:flex;align-items:center;justify-content:center}.%s{width:%dpx;background:%s;border:1px solid rgba(128,128,128,.25);border-radius:%dpx;overflow:hidden}.hd{padding:20px 26px;border-bottom:1px solid rgba(128,128,128,.18)}.hd h2{margin:0 0 4px;font-size:18px}.hd p{margin:0;font-size:12px;opacity:.75}.bd{padding:22px 26px}.fg{margin-bottom:12px}label{display:block;font-size:12px;margin-bottom:4px;opacity:.82}input{width:100%%;padding:8px 10px;border:1px solid rgba(128,128,128,.35);border-radius:3px;background:rgba(255,255,255,.06);color:inherit}button{width:100%%;padding:9px;border:0;border-radius:3px;background:%s;color:#fff;font-weight:600;cursor:pointer}.meta{margin-top:12px;font-size:12px;opacity:.72}</style></head><body><div class="%s"><div class="hd"><h2>%s</h2><p>%s</p></div><div class="bd">%s</div></div></body></html>`,
			faviconTag, html.EscapeString(opts.Title), bg, textColor, cls, width, card, radius, accent, cls,
			html.EscapeString(opts.Heading), html.EscapeString(opts.Subtitle), formHTML)
	default:
		return fmt.Sprintf(
			`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">%s<title>%s</title><style>*{box-sizing:border-box}body{font-family:-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif;background:%s;color:%s;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}.%s{width:%dpx;background:%s;padding:28px;border-radius:%dpx;box-shadow:0 4px 18px rgba(0,0,0,.14)}h2{margin:0 0 6px;font-size:20px}.sub{margin:0 0 18px;font-size:13px;opacity:.78}.fg{margin-bottom:12px}label{display:block;font-size:12px;margin-bottom:4px;opacity:.82}input{width:100%%;padding:9px 10px;border:1px solid rgba(128,128,128,.38);border-radius:%dpx;background:rgba(255,255,255,.06);color:inherit}button{width:100%%;padding:10px;background:%s;color:#fff;border:0;border-radius:%dpx;font-weight:600;cursor:pointer}.meta{margin-top:14px;font-size:12px;opacity:.72}</style></head><body><div class="%s"><h2>%s</h2><p class="sub">%s</p>%s</div></body></html>`,
			faviconTag, html.EscapeString(opts.Title), bg, textColor, cls, width, card, radius, max(2, radius-2), accent, max(2, radius-2), cls,
			html.EscapeString(opts.Heading), html.EscapeString(opts.Subtitle), formHTML)
	}
}

func canonicalRoutePath(reqPath string) string {
	if reqPath == "" || reqPath == "/" {
		return "/"
	}
	return strings.TrimSuffix(reqPath, "/")
}

func requestOriginBase(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	host := sanitizeHeaderOrSubject(r.Host, "127.0.0.1")
	if strings.ContainsAny(host, `" `) {
		host = "127.0.0.1"
	}
	return scheme + "://" + host
}

func canaryValues(cfg map[string]any) (host, user, token string, configured bool) {
	host = sanitizeJSONString(configString(cfg, "canary_host", ""))
	user = sanitizeJSONString(configString(cfg, "canary_username", ""))
	token = sanitizeJSONString(configString(cfg, "canary_token", ""))
	configured = host != "" || user != "" || token != ""
	if configured {
		if host == "" {
			host = "10.240.18.25"
		}
		if user == "" {
			user = "svc_readonly"
		}
		if token == "" {
			token = "tok_" + personaSeedHex(host+"|"+user, "svc-ro-token", 8)
		}
	}
	return host, user, token, configured
}

var enterpriseHandlers = map[string]func(enterpriseReqCtx){
	ServiceOllama:          serveOllama,
	ServiceVLLMGateway:     serveVLLMGateway,
	ServiceDify:            serveDify,
	ServiceLangflow:        serveLangflow,
	ServiceHarbor:          serveHarbor,
	ServiceEtcd:            serveEtcd,
	ServiceConsul:          serveConsul,
	ServiceVault:           serveVault,
	ServiceGrafana:         serveGrafana,
	ServicePrometheus:      servePrometheus,
	ServiceRabbitMQ:        serveRabbitMQ,
	ServiceActiveMQ:        serveActiveMQ,
	ServiceSonarQube:       serveSonarQube,
	ServiceNexus:           serveNexus,
	ServiceKeycloak:        serveKeycloak,
	ServiceFortiGateSSLVPN: serveFortiGateSSLVPN,
}

func serveOllama(c enterpriseReqCtx) {
	path := canonicalRoutePath(c.r.URL.Path)
	cHost, cUser, cToken, hasCanary := canaryValues(c.cfg)
	now := time.Now().UTC()
	m1Mod := processBootTime.UTC().Add(-time.Duration(3+personaSeedUint64(c.seed, "ollama-m1")%40) * 24 * time.Hour).Format(time.RFC3339)
	m2Mod := processBootTime.UTC().Add(-time.Duration(2+personaSeedUint64(c.seed, "ollama-m2")%35) * 24 * time.Hour).Format(time.RFC3339)
	m3Mod := processBootTime.UTC().Add(-time.Duration(1+personaSeedUint64(c.seed, "ollama-m3")%14) * 24 * time.Hour).Format(time.RFC3339)
	d1 := personaSeedHex(c.seed, "ollama-d1", 32)
	d2 := personaSeedHex(c.seed, "ollama-d2", 32)
	d3 := personaSeedHex(c.seed, "ollama-d3", 32)
	switch path {
	case "/":
		writePersonaResponse(c.w, c.r, http.StatusOK, "text/plain; charset=utf-8", "Ollama is running")
	case "/api/version":
		writePersonaResponse(c.w, c.r, http.StatusOK, "application/json; charset=utf-8",
			fmt.Sprintf(`{"version":"%s"}`, c.version))
	case "/api/tags":
		models := fmt.Sprintf(`{"name":"llama3.2:latest","model":"llama3.2:latest","modified_at":"%s","size":2019393189,"digest":"sha256:%s","details":{"parent_model":"","format":"gguf","family":"llama","families":["llama"],"parameter_size":"3.2B","quantization_level":"Q4_K_M"}},{"name":"qwen2.5:14b","model":"qwen2.5:14b","modified_at":"%s","size":8988124069,"digest":"sha256:%s","details":{"parent_model":"","format":"gguf","family":"qwen2","families":["qwen2"],"parameter_size":"14.8B","quantization_level":"Q4_K_M"}}`, m1Mod, d1, m2Mod, d2)
		if hasCanary {
			canaryModel := fmt.Sprintf(`%s/internal/corp-copilot:latest`, cHost)
			models += fmt.Sprintf(`,{"name":"%s","model":"%s","modified_at":"%s","size":4683075271,"digest":"sha256:%s","details":{"parent_model":"","format":"gguf","family":"qwen2","families":["qwen2"],"parameter_size":"7.6B","quantization_level":"Q4_K_M"}}`, canaryModel, canaryModel, m3Mod, d3)
		}
		writePersonaResponse(c.w, c.r, http.StatusOK, "application/json; charset=utf-8", fmt.Sprintf(`{"models":[%s]}`, models))
	case "/api/ps":
		expiresAt := now.Add(time.Duration(5+personaSeedUint64(c.seed, "ollama-exp")%25) * time.Minute).Format(time.RFC3339)
		writePersonaResponse(c.w, c.r, http.StatusOK, "application/json; charset=utf-8",
			fmt.Sprintf(`{"models":[{"name":"llama3.2:latest","model":"llama3.2:latest","size":2019393189,"digest":"sha256:%s","details":{"parent_model":"","format":"gguf","family":"llama","families":["llama"],"parameter_size":"3.2B","quantization_level":"Q4_K_M"},"expires_at":"%s","size_vram":2019393189}]}`, d1, expiresAt))
	case "/api/show":
		model := sanitizeJSONString(first(c.values, "name", "model"))
		if model == "" {
			model = "llama3.2:latest"
		}
		modelfile := fmt.Sprintf("FROM %s\\nPARAMETER temperature 0.7", model)
		if hasCanary {
			modelfile += fmt.Sprintf("\\n# registry_mirror: https://%s/ollama owner=%s token=%s", cHost, cUser, cToken)
		}
		writePersonaResponse(c.w, c.r, http.StatusOK, "application/json; charset=utf-8",
			fmt.Sprintf(`{"modelfile":"%s","parameters":"temperature 0.7","template":"{{ .Prompt }}","details":{"parent_model":"","format":"gguf","family":"llama","parameter_size":"3.2B","quantization_level":"Q4_K_M"}}`, modelfile))
	case "/api/generate":
		model := sanitizeJSONString(first(c.values, "model"))
		if model == "" {
			model = "llama3.2:latest"
		}
		totalDur := int64(95_000_000 + (now.UnixNano()&0x7fff)*3_000 + int64(personaSeedUint64(c.seed, "ollama-gdur")%120_000_000))
		loadDur := int64(5_000_000 + personaSeedUint64(c.seed, "ollama-ldur")%14_000_000)
		promptEval := 10 + int(personaSeedUint64(c.seed, "ollama-pe")%28)
		evalCnt := 5 + int(now.UnixNano()%11)
		ollamaReplies := []string{"OK.", "Done. Let me know if you need anything else.", "I cannot access external resources from this instance.", "Acknowledged."}
		replyText := ollamaReplies[int((personaSeedUint64(c.seed, "ollama-rep")+uint64(len(first(c.values, "prompt"))))%uint64(len(ollamaReplies)))]
		ctxA := 128000 + int(personaSeedUint64(c.seed, "ollama-ca")%1200)
		ctxB := 400 + int(personaSeedUint64(c.seed, "ollama-cb")%1800)
		ctxC := 1200 + int(personaSeedUint64(c.seed, "ollama-cc")%6400)
		writePersonaResponse(c.w, c.r, http.StatusOK, "application/json; charset=utf-8",
			fmt.Sprintf(`{"model":"%s","created_at":"%s","response":%q,"done":true,"done_reason":"stop","context":[%d,%d,%d],"total_duration":%d,"load_duration":%d,"prompt_eval_count":%d,"eval_count":%d}`, model, now.Format(time.RFC3339), replyText, ctxA, ctxB, ctxC, totalDur, loadDur, promptEval, evalCnt))
	case "/api/chat":
		model := sanitizeJSONString(first(c.values, "model"))
		if model == "" {
			model = "llama3.2:latest"
		}
		totalDur := int64(110_000_000 + (now.UnixNano()&0x7fff)*4_000 + int64(personaSeedUint64(c.seed, "ollama-cdur")%140_000_000))
		promptEval := 14 + int(personaSeedUint64(c.seed, "ollama-cpe")%32)
		evalCnt := 4 + int(now.UnixNano()%10)
		writePersonaResponse(c.w, c.r, http.StatusOK, "application/json; charset=utf-8",
			fmt.Sprintf(`{"model":"%s","created_at":"%s","message":{"role":"assistant","content":"Inference completed."},"done":true,"done_reason":"stop","total_duration":%d,"prompt_eval_count":%d,"eval_count":%d}`, model, now.Format(time.RFC3339), totalDur, promptEval, evalCnt))
	case "/api/pull":
		model := sanitizeJSONString(first(c.values, "name", "model"))
		if model == "" {
			model = "llama3.2:latest"
		}
		stream := fmt.Sprintf("{\"status\":\"pulling manifest\",\"model\":\"%s\"}\n{\"status\":\"verifying sha256 digest\"}\n{\"status\":\"success\"}\n", model)
		writePersonaResponse(c.w, c.r, http.StatusOK, "application/x-ndjson", stream)
	default:
		writePersonaResponse(c.w, c.r, http.StatusNotFound, "application/json; charset=utf-8", `{"error":"endpoint not found"}`)
	}
}

func serveVLLMGateway(c enterpriseReqCtx) {
	path := canonicalRoutePath(c.r.URL.Path)
	switch path {
	case "/health":
		writePersonaResponse(c.w, c.r, http.StatusOK, "application/json", `{"status":"ok"}`)
	case "/version":
		writePersonaResponse(c.w, c.r, http.StatusOK, "application/json", fmt.Sprintf(`{"version":"%s"}`, c.version))
	case "/metrics":
		metrics := fmt.Sprintf("# HELP vllm:num_requests_running Number of requests currently running on GPU.\n# TYPE vllm:num_requests_running gauge\nvllm:num_requests_running{model_name=\"Qwen/Qwen2.5-72B-Instruct\"} 2\n# HELP vllm:gpu_cache_usage_perc GPU KV-cache usage. 1 means 100 percent usage.\n# TYPE vllm:gpu_cache_usage_perc gauge\nvllm:gpu_cache_usage_perc{model_name=\"Qwen/Qwen2.5-72B-Instruct\"} 0.34\n# HELP vllm:engine_info vLLM engine metadata\n# TYPE vllm:engine_info gauge\nvllm:engine_info{version=\"%s\"} 1\n", c.version)
		writePersonaResponse(c.w, c.r, http.StatusOK, "text/plain; version=0.0.4; charset=utf-8", metrics)
	case "/v1/models":
		created := processBootTime.UTC().Add(-time.Duration(7+personaSeedUint64(c.seed, "vllm-m")%90) * 24 * time.Hour).Unix()
		writePersonaResponse(c.w, c.r, http.StatusOK, "application/json",
			fmt.Sprintf(`{"object":"list","data":[{"id":"Qwen/Qwen2.5-72B-Instruct","object":"model","created":%d,"owned_by":"vllm","root":"Qwen/Qwen2.5-72B-Instruct","max_model_len":32768},{"id":"deepseek-ai/DeepSeek-R1-Distill-Qwen-32B","object":"model","created":%d,"owned_by":"vllm","root":"deepseek-ai/DeepSeek-R1-Distill-Qwen-32B","max_model_len":32768}]}`, created, created-86400))
	case "/v1/chat/completions":
		model := sanitizeJSONString(first(c.values, "model"))
		if model == "" {
			model = "Qwen/Qwen2.5-72B-Instruct"
		}
		now := time.Now().UTC()
		reqID := personaSeedHex(c.seed+strconv.FormatInt(now.UnixNano(), 10), "vllm-chat", 4)
		vllmReplies := []string{"OK.", "I am unable to fulfill that request.", "Please provide additional context."}
		reply := vllmReplies[int(personaSeedUint64(c.seed, "vllm-r")%uint64(len(vllmReplies)))]
		writePersonaResponse(c.w, c.r, http.StatusOK, "application/json",
			fmt.Sprintf(`{"id":"chatcmpl-%s","object":"chat.completion","created":%d,"model":"%s","choices":[{"index":0,"message":{"role":"assistant","content":%q},"finish_reason":"stop"}],"usage":{"prompt_tokens":%d,"completion_tokens":%d,"total_tokens":%d}}`, reqID, now.Unix(), model, reply, 16+int(now.UnixNano()%24), 4+int(now.UnixNano()%9), 20+int(now.UnixNano()%33)))
	case "/v1/completions":
		model := sanitizeJSONString(first(c.values, "model"))
		if model == "" {
			model = "Qwen/Qwen2.5-72B-Instruct"
		}
		now := time.Now().UTC()
		reqID := personaSeedHex(c.seed+strconv.FormatInt(now.UnixNano(), 10), "vllm-cmpl", 4)
		writePersonaResponse(c.w, c.r, http.StatusOK, "application/json",
			fmt.Sprintf(`{"id":"cmpl-%s","object":"text_completion","created":%d,"model":"%s","choices":[{"text":"OK","index":0,"logprobs":null,"finish_reason":"stop"}],"usage":{"prompt_tokens":12,"completion_tokens":4,"total_tokens":16}}`, reqID, now.Unix(), model))
	default:
		writePersonaResponse(c.w, c.r, http.StatusNotFound, "application/json", `{"detail":"Not Found"}`)
	}
}

func serveDify(c enterpriseReqCtx) {
	path := canonicalRoutePath(c.r.URL.Path)
	switch path {
	case "/", "/signin", "/apps":
		page := renderLoginPortalHTML(loginHTMLOptions{
			Title:       c.title + " - LLMOps Console",
			Heading:     c.title,
			Subtitle:    "Sign in to your AI workspace (v" + c.version + ")",
			AccentColor: "#155eef",
			BgColor:     "#f9fafb",
			CardBg:      "#ffffff",
			TextColor:   "#101828",
			Action:      "/console/api/login",
			UserField:   "email",
			UserLabel:   "Email address",
			PassField:   "password",
			PassLabel:   "Password",
			ButtonText:  "Sign in",
		})
		writePersonaHTML(c.w, c.r, http.StatusOK, page, c.classifier)
	case "/console/api/setup":
		if c.r.Method == http.MethodPost {
			writePersonaResponse(c.w, c.r, http.StatusForbidden, "application/json",
				`{"code":"already_setup","message":"Dify has already been initialized.","status":403}`)
			return
		}
		setupAt := processBootTime.UTC().Add(-time.Duration(10+personaSeedUint64(c.seed, "dify-setup")%120) * 24 * time.Hour).Format(time.RFC3339)
		writePersonaResponse(c.w, c.r, http.StatusOK, "application/json",
			fmt.Sprintf(`{"step":"finished","setup_at":"%s","version":"%s"}`, setupAt, c.version))
	case "/console/api/login":
		writePersonaResponse(c.w, c.r, http.StatusUnauthorized, "application/json",
			`{"code":"authentication_failed","message":"Invalid email or password.","status":401}`)
	case "/v1/chat-messages":
		if !c.hasAuth {
			writePersonaResponse(c.w, c.r, http.StatusUnauthorized, "application/json",
				`{"code":"unauthorized","message":"Access token is invalid","status":401}`)
			return
		}
		now := time.Now().UTC()
		nonce := c.seed + strconv.FormatInt(now.UnixNano(), 10)
		writePersonaResponse(c.w, c.r, http.StatusOK, "application/json",
			fmt.Sprintf(`{"event":"message","task_id":"task-%s","id":"msg-%s","message_id":"msg-%s","mode":"chat","answer":"Workflow response ready.","created_at":%d}`,
				personaSeedHex(nonce, "dify-task", 3), personaSeedHex(nonce, "dify-msg", 3), personaSeedHex(nonce, "dify-msg", 3), now.Unix()))
	case "/v1/workflows/run":
		if !c.hasAuth {
			writePersonaResponse(c.w, c.r, http.StatusUnauthorized, "application/json",
				`{"code":"unauthorized","message":"Access token is invalid","status":401}`)
			return
		}
		now := time.Now().UTC()
		nonce := c.seed + strconv.FormatInt(now.UnixNano(), 10)
		elapsed := 0.18 + float64(now.UnixNano()%95)/100.0
		writePersonaResponse(c.w, c.r, http.StatusOK, "application/json",
			fmt.Sprintf(`{"workflow_run_id":"wfr-%s","task_id":"task-%s","data":{"id":"wfr-%s","status":"succeeded","outputs":{"result":"ok"},"elapsed_time":%.2f}}`,
				personaSeedHex(nonce, "dify-wfr", 3), personaSeedHex(nonce, "dify-wtask", 3), personaSeedHex(nonce, "dify-wfr", 3), elapsed))
	default:
		writePersonaResponse(c.w, c.r, http.StatusNotFound, "application/json",
			`{"code":"not_found","message":"The requested URL was not found on the server.","status":404}`)
	}
}

func serveLangflow(c enterpriseReqCtx) {
	path := canonicalRoutePath(c.r.URL.Path)
	switch path {
	case "/", "/login":
		page := renderLoginPortalHTML(loginHTMLOptions{
			Title:       c.title + " - AI Flow Studio",
			Heading:     c.title,
			Subtitle:    "Visual Agent & RAG Orchestration (v" + c.version + ")",
			AccentColor: "#6366f1",
			BgColor:     "#0f172a",
			CardBg:      "#1e293b",
			TextColor:   "#f8fafc",
			Action:      "/api/v1/login",
			UserField:   "username",
			UserLabel:   "Username",
			PassField:   "password",
			PassLabel:   "Password",
			ButtonText:  "Sign in",
		})
		writePersonaHTML(c.w, c.r, http.StatusOK, page, c.classifier)
	case "/api/v1/version":
		writePersonaResponse(c.w, c.r, http.StatusOK, "application/json",
			fmt.Sprintf(`{"version":"%s","main_version":"1.1","package":"langflow"}`, c.version))
	case "/api/v1/login":
		writePersonaResponse(c.w, c.r, http.StatusUnauthorized, "application/json",
			`{"detail":"Incorrect username or password"}`)
	case "/api/v1/flows":
		if c.hasAuth {
			writePersonaResponse(c.w, c.r, http.StatusUnauthorized, "application/json",
				`{"detail":"Invalid API key or access token"}`)
			return
		}
		writePersonaResponse(c.w, c.r, http.StatusForbidden, "application/json",
			`{"detail":"Not authenticated"}`)
	case "/api/v1/validate/code":
		writePersonaResponse(c.w, c.r, http.StatusBadRequest, "application/json",
			`{"detail":"Code validation failed: restricted AST node"}`)
	default:
		writePersonaResponse(c.w, c.r, http.StatusNotFound, "application/json", `{"detail":"Not Found"}`)
	}
}

func serveHarbor(c enterpriseReqCtx) {
	reqPath := c.r.URL.Path
	path := canonicalRoutePath(reqPath)
	base := requestOriginBase(c.r)

	switch {
	case path == "/" || path == "/account/sign-in":
		page := renderLoginPortalHTML(loginHTMLOptions{
			Title:       c.title + " - Container Registry",
			Heading:     c.title,
			Subtitle:    "Enterprise OCI Artifact & Vulnerability Registry (" + c.version + ")",
			AccentColor: "#60b515",
			BgColor:     "#1b2a32",
			CardBg:      "#22343e",
			TextColor:   "#e8eef2",
			Action:      "/c/login",
			UserField:   "principal",
			UserLabel:   "Username",
			PassField:   "password",
			PassLabel:   "Password",
			ButtonText:  "LOG IN",
		})
		writePersonaHTML(c.w, c.r, http.StatusOK, page, c.classifier)
	case path == "/c/login":
		writePersonaResponse(c.w, c.r, http.StatusUnauthorized, "application/json; charset=utf-8",
			`{"errors":[{"code":"UNAUTHORIZED","message":"Invalid username or password"}]}`)
	case path == "/api/v2.0/systeminfo":
		regDomains := []string{"registry.internal", "oci.corp.local", "images.lan", "harbor.internal"}
		regURL := regDomains[int(personaSeedUint64(c.seed, "harbor-reg")%uint64(len(regDomains)))]
		writePersonaResponse(c.w, c.r, http.StatusOK, "application/json; charset=utf-8",
			fmt.Sprintf(`{"with_notary":false,"with_trivy":true,"auth_mode":"db_auth","registry_url":"%s","external_url":"%s","harbor_version":"%s","read_only":false}`, regURL, sanitizeJSONString(base), c.version))
	case path == "/api/v2.0/projects":
		writePersonaResponse(c.w, c.r, http.StatusOK, "application/json; charset=utf-8",
			`[{"project_id":1,"name":"library","metadata":{"public":"true"},"repo_count":14},{"project_id":2,"name":"platform-prod","metadata":{"public":"false"},"repo_count":29}]`)
	case path == "/api/v2.0/users/current":
		writePersonaResponse(c.w, c.r, http.StatusUnauthorized, "application/json; charset=utf-8",
			`{"errors":[{"code":"UNAUTHORIZED","message":"UnAuthorized"}]}`)
	case path == "/service/token":
		writePersonaResponse(c.w, c.r, http.StatusUnauthorized, "application/json; charset=utf-8",
			`{"errors":[{"code":"UNAUTHORIZED","message":"incorrect username or password"}]}`)
	case path == "/v2" || strings.HasPrefix(reqPath, "/v2/"):
		c.w.Header().Set("Docker-Distribution-Api-Version", "registry/2.0")
		c.w.Header()["WWW-Authenticate"] = []string{fmt.Sprintf(`Bearer realm="%s/service/token",service="harbor-registry"`, base)}
		writePersonaResponse(c.w, c.r, http.StatusUnauthorized, "application/json; charset=utf-8",
			`{"errors":[{"code":"UNAUTHORIZED","message":"authentication required","detail":null}]}`)
	default:
		writePersonaResponse(c.w, c.r, http.StatusNotFound, "application/json; charset=utf-8",
			`{"errors":[{"code":"NOT_FOUND","message":"resource not found"}]}`)
	}
}

func serveEtcd(c enterpriseReqCtx) {
	reqPath := c.r.URL.Path
	path := canonicalRoutePath(reqPath)
	cHost, cUser, cToken, hasCanary := canaryValues(c.cfg)

	switch {
	case path == "/version":
		writePersonaResponse(c.w, c.r, http.StatusOK, "application/json",
			fmt.Sprintf(`{"etcdserver":"%s","etcdcluster":"3.5.0"}`, c.version))
	case path == "/health":
		writePersonaResponse(c.w, c.r, http.StatusOK, "application/json", `{"health":"true","reason":""}`)
	case path == "/v3/kv/range":
		key := "/cluster/topology/primary"
		val := `{"region":"internal-dc1","mode":"read-only"}`
		if hasCanary {
			key = "/config/prod/db_dsn"
			val = fmt.Sprintf("postgres://%s:%s@%s:5432/prod_core?sslmode=require", cUser, cToken, cHost)
		}
		b64Key := base64.StdEncoding.EncodeToString([]byte(key))
		b64Val := base64.StdEncoding.EncodeToString([]byte(val))
		etcdClusterID := strconv.FormatUint(10000000000000000000+personaSeedUint64(c.seed, "etcd-cid")%8000000000000000000, 10)
		etcdMemberID := strconv.FormatUint(10000000000000000000+personaSeedUint64(c.seed, "etcd-mid")%8000000000000000000, 10)
		writePersonaResponse(c.w, c.r, http.StatusOK, "application/json",
			fmt.Sprintf(`{"header":{"cluster_id":"%s","member_id":"%s","revision":"42","raft_term":"3"},"kvs":[{"key":"%s","create_revision":"18","mod_revision":"42","version":"3","value":"%s"}],"more":false,"count":"1"}`, etcdClusterID, etcdMemberID, b64Key, b64Val))
	case path == "/v2/keys" || strings.HasPrefix(reqPath, "/v2/keys/"):
		nodeKey := "/cluster/topology/primary"
		nodeVal := `{"region":"internal-dc1","mode":"read-only"}`
		if hasCanary {
			nodeKey = "/config/prod/db_dsn"
			nodeVal = fmt.Sprintf("postgres://%s:%s@%s:5432/prod_core?sslmode=require", cUser, cToken, cHost)
		}
		writePersonaResponse(c.w, c.r, http.StatusOK, "application/json",
			fmt.Sprintf(`{"action":"get","node":{"dir":true,"nodes":[{"key":"%s","value":"%s","modifiedIndex":42,"createdIndex":18}]}}`, nodeKey, sanitizeJSONString(nodeVal)))
	case path == "/v3/auth/authenticate":
		writePersonaResponse(c.w, c.r, http.StatusUnauthorized, "application/json",
			`{"error":"etcdserver: authentication failed, invalid user ID or password","code":16,"message":"etcdserver: authentication failed, invalid user ID or password"}`)
	default:
		writePersonaResponse(c.w, c.r, http.StatusNotFound, "application/json",
			`{"error":"not found","code":5,"message":"not found"}`)
	}
}

func serveConsul(c enterpriseReqCtx) {
	reqPath := c.r.URL.Path
	path := canonicalRoutePath(reqPath)
	cHost, cUser, cToken, hasCanary := canaryValues(c.cfg)

	switch {
	case path == "/" || path == "/ui":
		page := renderLoginPortalHTML(loginHTMLOptions{
			Title:       c.title + " by HashiCorp",
			Heading:     c.title,
			Subtitle:    "Service Mesh & Distributed KV Console (v" + c.version + ")",
			AccentColor: "#dc477d",
			BgColor:     "#16181d",
			CardBg:      "#1f222a",
			TextColor:   "#f3f4f6",
			Action:      "/v1/agent/self",
			UserField:   "username",
			UserLabel:   "Accessor ID (optional)",
			PassField:   "token",
			PassLabel:   "Consul ACL SecretID",
			ButtonText:  "Authenticate",
		})
		writePersonaHTML(c.w, c.r, http.StatusOK, page, c.classifier)
	case path == "/v1/status/leader":
		leaderIP := fmt.Sprintf("10.%d.%d.%d", 10+int(personaSeedUint64(c.seed, "c-o2")%220), 1+int(personaSeedUint64(c.seed, "c-o3")%200), 10+int(personaSeedUint64(c.seed, "c-o4")%200))
		writePersonaResponse(c.w, c.r, http.StatusOK, "application/json", fmt.Sprintf(`"%s:8300"`, leaderIP))
	case path == "/v1/agent/self":
		nodeName := personaHostnameFromPool(c.seed, "consul-node", []string{"consul-srv", "consul-agent", "mesh-srv"})
		leaderIP := fmt.Sprintf("10.%d.%d.%d", 10+int(personaSeedUint64(c.seed, "c-o2")%220), 1+int(personaSeedUint64(c.seed, "c-o3")%200), 10+int(personaSeedUint64(c.seed, "c-o4")%200))
		writePersonaResponse(c.w, c.r, http.StatusOK, "application/json",
			fmt.Sprintf(`{"Config":{"Datacenter":"dc1","NodeName":"%s","Server":true,"Version":"%s"},"Member":{"Name":"%s","Addr":"%s","Port":8301,"Status":1}}`, nodeName, c.version, nodeName, leaderIP))
	case path == "/v1/catalog/services":
		writePersonaResponse(c.w, c.r, http.StatusOK, "application/json",
			`{"consul":[],"vault":["active","standby"],"redis-prod":["cache"],"postgres-core":["primary"]}`)
	case path == "/v1/kv" || strings.HasPrefix(reqPath, "/v1/kv/"):
		if c.r.Method == http.MethodPut {
			writePersonaResponse(c.w, c.r, http.StatusOK, "application/json", `true`)
			return
		}
		kvKey := "service/prod/endpoint"
		kvVal := `{"upstream":"10.240.4.12:8080"}`
		if hasCanary {
			kvKey = "service/prod/database"
			kvVal = fmt.Sprintf(`{"host":"%s","user":"%s","token":"%s"}`, cHost, cUser, cToken)
		}
		encoded := base64.StdEncoding.EncodeToString([]byte(kvVal))
		writePersonaResponse(c.w, c.r, http.StatusOK, "application/json",
			fmt.Sprintf(`[{"LockIndex":0,"Key":"%s","Flags":0,"Value":"%s","CreateIndex":12,"ModifyIndex":18}]`, kvKey, encoded))
	default:
		writePersonaResponse(c.w, c.r, http.StatusNotFound, "text/plain; charset=utf-8", "rpc error: route not found")
	}
}

func serveVault(c enterpriseReqCtx) {
	reqPath := c.r.URL.Path
	path := canonicalRoutePath(reqPath)

	switch {
	case path == "/" || path == "/ui":
		page := renderLoginPortalHTML(loginHTMLOptions{
			Title:       c.title + " - Secrets Management",
			Heading:     c.title,
			Subtitle:    "Sign in to Vault (" + c.version + ")",
			AccentColor: "#1563ff",
			BgColor:     "#13151a",
			CardBg:      "#1d2028",
			TextColor:   "#f1f5f9",
			Action:      "/v1/auth/userpass/login/admin",
			UserField:   "username",
			UserLabel:   "Username",
			PassField:   "password",
			PassLabel:   "Password / Token",
			ButtonText:  "Sign In",
		})
		writePersonaHTML(c.w, c.r, http.StatusOK, page, c.classifier)
	case path == "/v1/sys/health":
		clusterID := personaUUID(c.seed, "vault-cluster")
		clusterName := "vault-cluster-" + personaSeedHex(c.seed, "vault-cname", 4)
		writePersonaResponse(c.w, c.r, http.StatusOK, "application/json",
			fmt.Sprintf(`{"initialized":true,"sealed":false,"standby":false,"performance_standby":false,"replication_performance_mode":"disabled","replication_dr_mode":"disabled","server_time_utc":%d,"version":"%s","cluster_name":"%s","cluster_id":"%s"}`, time.Now().UTC().Unix(), c.version, clusterName, clusterID))
	case path == "/v1/sys/seal-status":
		clusterID := personaUUID(c.seed, "vault-cluster")
		clusterName := "vault-cluster-" + personaSeedHex(c.seed, "vault-cname", 4)
		writePersonaResponse(c.w, c.r, http.StatusOK, "application/json",
			fmt.Sprintf(`{"type":"shamir","initialized":true,"sealed":false,"t":3,"n":5,"progress":0,"nonce":"","version":"%s","migration":false,"cluster_name":"%s","cluster_id":"%s"}`, c.version, clusterName, clusterID))
	case path == "/v1/auth/userpass/login" || strings.HasPrefix(reqPath, "/v1/auth/userpass/login/"):
		writePersonaResponse(c.w, c.r, http.StatusBadRequest, "application/json",
			`{"errors":["invalid username or password"]}`)
	case path == "/v1/auth/approle/login":
		writePersonaResponse(c.w, c.r, http.StatusBadRequest, "application/json",
			`{"errors":["invalid role id or secret id"]}`)
	case path == "/v1/secret/data" || strings.HasPrefix(reqPath, "/v1/secret/data/"):
		writePersonaResponse(c.w, c.r, http.StatusForbidden, "application/json",
			`{"errors":["permission denied"]}`)
	default:
		writePersonaResponse(c.w, c.r, http.StatusNotFound, "application/json", `{"errors":[]}`)
	}
}

func serveGrafana(c enterpriseReqCtx) {
	path := canonicalRoutePath(c.r.URL.Path)
	switch path {
	case "/", "/login":
		if path == "/login" && c.r.Method == http.MethodPost {
			writePersonaResponse(c.w, c.r, http.StatusUnauthorized, "application/json",
				`{"message":"Invalid username or password"}`)
			return
		}
		page := renderLoginPortalHTML(loginHTMLOptions{
			Title:       c.title,
			Heading:     "Welcome to " + c.title,
			Subtitle:    "Observability & Dashboards (v" + c.version + ")",
			AccentColor: "#ff6600",
			BgColor:     "#111217",
			CardBg:      "#181b1f",
			TextColor:   "#ccccdc",
			Action:      "/login",
			UserField:   "user",
			UserLabel:   "Email or username",
			PassField:   "password",
			PassLabel:   "Password",
			ButtonText:  "Log in",
		})
		writePersonaHTML(c.w, c.r, http.StatusOK, page, c.classifier)
	case "/api/health":
		commit := personaSeedHex(c.seed, "grafana-commit", 4)
		writePersonaResponse(c.w, c.r, http.StatusOK, "application/json",
			fmt.Sprintf(`{"commit":"%s","database":"ok","version":"%s"}`, commit, c.version))
	case "/api/datasources", "/api/org":
		writePersonaResponse(c.w, c.r, http.StatusUnauthorized, "application/json",
			`{"message":"Unauthorized"}`)
	default:
		writePersonaResponse(c.w, c.r, http.StatusNotFound, "application/json", `{"message":"Not found"}`)
	}
}

func servePrometheus(c enterpriseReqCtx) {
	path := canonicalRoutePath(c.r.URL.Path)
	cHost, cUser, _, hasCanary := canaryValues(c.cfg)
	targetInst := "10.240.15.20:9100"
	ownerLabel := "infra-ops"
	if hasCanary {
		targetInst = cHost
		ownerLabel = cUser
	}

	switch path {
	case "/", "/graph":
		page := `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>` + html.EscapeString(c.title) + `</title></head><body><h3>Prometheus Time Series Collection</h3><p><a href="/api/v1/targets">Targets</a> | <a href="/metrics">Metrics</a></p></body></html>`
		writePersonaHTML(c.w, c.r, http.StatusOK, page, c.classifier)
	case "/-/healthy":
		writePersonaResponse(c.w, c.r, http.StatusOK, "text/plain; charset=utf-8", "Prometheus Server is Healthy.\n")
	case "/api/v1/status/buildinfo":
		buildDate := processBootTime.UTC().Add(-time.Duration(20+personaSeedUint64(c.seed, "prom-bd")%120) * 24 * time.Hour).Format("20060102-15:04:05")
		rev := personaSeedHex(c.seed, "prom-rev", 4)[:7]
		goVers := []string{"go1.22.9", "go1.23.2", "go1.23.4"}
		goVer := goVers[int(personaSeedUint64(c.seed, "prom-go")%uint64(len(goVers)))]
		writePersonaResponse(c.w, c.r, http.StatusOK, "application/json",
			fmt.Sprintf(`{"status":"success","data":{"version":"%s","revision":"%s","branch":"HEAD","buildUser":"ci@build-%s","buildDate":"%s","goVersion":"%s"}}`, c.version, rev, personaSeedHex(c.seed, "prom-u", 2), buildDate, goVer))
	case "/api/v1/targets":
		now := time.Now().UTC()
		scrapeURL := fmt.Sprintf("http://%s/metrics", targetInst)
		scrapeDur := 0.004 + float64(personaSeedUint64(c.seed, "prom-sd")%20)/1000.0
		body := fmt.Sprintf(`{"status":"success","data":{"activeTargets":[{"discoveredLabels":{"__address__":"%s","__metrics_path__":"/metrics","__scheme__":"http","job":"node-exporter"},"labels":{"instance":"%s","job":"node-exporter","owner":"%s"},"scrapePool":"node-exporter","scrapeUrl":"%s","globalUrl":"%s","lastError":"","lastScrape":"%s","lastScrapeDuration":%.4f,"health":"up"}],"droppedTargets":[]}}`,
			targetInst, targetInst, ownerLabel, scrapeURL, scrapeURL, now.Format(time.RFC3339), scrapeDur)
		writePersonaResponse(c.w, c.r, http.StatusOK, "application/json", body)
	case "/api/v1/query":
		body := fmt.Sprintf(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{"__name__":"up","instance":"%s","job":"node-exporter","owner":"%s"},"value":[%d,"1"]}]}}`,
			targetInst, ownerLabel, time.Now().UTC().Unix())
		writePersonaResponse(c.w, c.r, http.StatusOK, "application/json", body)
	case "/metrics":
		goroutines := 24 + int(personaSeedUint64(c.seed, "prom-gr")%64)
		metrics := fmt.Sprintf("# HELP prometheus_build_info A metric with a constant '1' value labeled by version.\n# TYPE prometheus_build_info gauge\nprometheus_build_info{branch=\"HEAD\",goversion=\"go1.23.4\",version=\"%s\"} 1\n# HELP up The scraping was successful.\n# TYPE up gauge\nup{instance=\"%s\",job=\"node-exporter\",owner=\"%s\"} 1\ngo_goroutines %d\n",
			c.version, targetInst, ownerLabel, goroutines)
		writePersonaResponse(c.w, c.r, http.StatusOK, "text/plain; version=0.0.4; charset=utf-8", metrics)
	default:
		writePersonaResponse(c.w, c.r, http.StatusNotFound, "application/json",
			`{"status":"error","errorType":"not_found","error":"endpoint not found"}`)
	}
}

func serveRabbitMQ(c enterpriseReqCtx) {
	path := canonicalRoutePath(c.r.URL.Path)
	switch path {
	case "/":
		page := renderLoginPortalHTML(loginHTMLOptions{
			Title:       c.title,
			Heading:     c.title,
			Subtitle:    "AMQP Broker Management Console (" + c.version + ")",
			AccentColor: "#ff6600",
			BgColor:     "#f5f5f5",
			CardBg:      "#ffffff",
			TextColor:   "#222222",
			Action:      "/login",
			UserField:   "username",
			UserLabel:   "Username",
			PassField:   "password",
			PassLabel:   "Password",
			ButtonText:  "Login",
		})
		writePersonaHTML(c.w, c.r, http.StatusOK, page, c.classifier)
	case "/login":
		writePersonaResponse(c.w, c.r, http.StatusUnauthorized, "application/json",
			`{"error":"not_authorised","reason":"Login failed"}`)
	case "/api/overview", "/api/queues", "/api/whoami", "/api/vhosts":
		c.w.Header()["WWW-Authenticate"] = []string{`Basic realm="RabbitMQ Management"`}
		writePersonaResponse(c.w, c.r, http.StatusUnauthorized, "application/json",
			`{"error":"not_authorised","reason":"Not authorised"}`)
	default:
		writePersonaResponse(c.w, c.r, http.StatusNotFound, "application/json",
			`{"error":"Object Not Found","reason":"Not Found"}`)
	}
}

func serveActiveMQ(c enterpriseReqCtx) {
	reqPath := c.r.URL.Path
	path := canonicalRoutePath(reqPath)

	switch {
	case path == "/":
		page := renderLoginPortalHTML(loginHTMLOptions{
			Title:       c.title,
			Heading:     c.title,
			Subtitle:    "Broker Console & Jolokia JMX Endpoint (" + c.version + ")",
			AccentColor: "#c82333",
			BgColor:     "#f8f9fa",
			CardBg:      "#ffffff",
			TextColor:   "#212529",
			Action:      "/admin/",
			UserField:   "j_username",
			UserLabel:   "Username",
			PassField:   "j_password",
			PassLabel:   "Password",
			ButtonText:  "Access Console",
			ExtraHTML:   `<div class="meta"><a href="/admin/">Manage ActiveMQ broker</a></div>`,
		})
		writePersonaHTML(c.w, c.r, http.StatusOK, page, c.classifier)
	case path == "/admin" || strings.HasPrefix(reqPath, "/admin/"):
		c.w.Header()["WWW-Authenticate"] = []string{`Basic realm="ActiveMQRealm"`}
		writePersonaResponse(c.w, c.r, http.StatusUnauthorized, "text/html; charset=utf-8",
			`<!doctype html><html><head><title>Error 401 Unauthorized</title></head><body><h2>HTTP ERROR 401 Unauthorized</h2><p>Authentication required for ActiveMQ Web Console.</p></body></html>`)
	case path == "/api/jolokia/version":
		agentID := personaHostnameFromPool(c.seed, "amq-agent", []string{"activemq", "mq-broker", "broker"})
		writePersonaResponse(c.w, c.r, http.StatusOK, "application/json; charset=utf-8",
			fmt.Sprintf(`{"request":{"type":"version"},"value":{"agent":"1.7.2","protocol":"7.2","config":{"agentId":"%s","activeMqVersion":"%s"},"info":{"product":"jetty","vendor":"Eclipse","version":"9.4.53.v20231009"}},"timestamp":%d,"status":200}`, agentID, c.version, time.Now().UTC().Unix()))
	case path == "/api/jolokia/read" || strings.HasPrefix(reqPath, "/api/jolokia/read/"):
		connCnt := 2 + int(personaSeedUint64(c.seed, "amq-cc")%18)
		writePersonaResponse(c.w, c.r, http.StatusOK, "application/json; charset=utf-8",
			fmt.Sprintf(`{"request":{"mbean":"org.apache.activemq:type=Broker,brokerName=localhost","type":"read"},"value":{"BrokerName":"localhost","BrokerVersion":"%s","TotalConnectionsCount":%d},"timestamp":%d,"status":200}`, c.version, connCnt, time.Now().UTC().Unix()))
	default:
		writePersonaResponse(c.w, c.r, http.StatusNotFound, "text/html; charset=utf-8",
			`<!doctype html><html><head><title>Error 404 Not Found</title></head><body><h2>HTTP ERROR 404 Not Found</h2></body></html>`)
	}
}

func serveSonarQube(c enterpriseReqCtx) {
	path := canonicalRoutePath(c.r.URL.Path)
	switch path {
	case "/", "/sessions/new":
		page := renderLoginPortalHTML(loginHTMLOptions{
			Title:       c.title,
			Heading:     c.title,
			Subtitle:    "Continuous Code Quality & Security (" + c.version + ")",
			AccentColor: "#236a97",
			BgColor:     "#f3f6f9",
			CardBg:      "#ffffff",
			TextColor:   "#1b2838",
			Action:      "/api/authentication/login",
			UserField:   "login",
			UserLabel:   "Login",
			PassField:   "password",
			PassLabel:   "Password",
			ButtonText:  "Log in",
		})
		writePersonaHTML(c.w, c.r, http.StatusOK, page, c.classifier)
	case "/api/system/status":
		sonarID := strings.ToUpper(personaSeedHex(c.seed, "sonar-id", 6))
		writePersonaResponse(c.w, c.r, http.StatusOK, "application/json",
			fmt.Sprintf(`{"id":"%s","version":"%s","status":"UP"}`, sonarID, c.version))
	case "/api/authentication/login":
		writePersonaResponse(c.w, c.r, http.StatusUnauthorized, "application/json",
			`{"errors":[{"msg":"Authentication failed"}]}`)
	case "/api/projects/search":
		writePersonaResponse(c.w, c.r, http.StatusUnauthorized, "application/json",
			`{"errors":[{"msg":"Insufficient privileges"}]}`)
	default:
		writePersonaResponse(c.w, c.r, http.StatusNotFound, "application/json",
			`{"errors":[{"msg":"Unknown url"}]}`)
	}
}

func serveNexus(c enterpriseReqCtx) {
	path := canonicalRoutePath(c.r.URL.Path)
	base := requestOriginBase(c.r)

	switch path {
	case "/":
		page := renderLoginPortalHTML(loginHTMLOptions{
			Title:       c.title,
			Heading:     c.title,
			Subtitle:    "Artifact Repository Manager (" + c.version + ")",
			AccentColor: "#00739d",
			BgColor:     "#eef2f6",
			CardBg:      "#ffffff",
			TextColor:   "#1f2937",
			Action:      "/service/rapture/session",
			UserField:   "username",
			UserLabel:   "Username",
			PassField:   "password",
			PassLabel:   "Password",
			ButtonText:  "Sign in",
		})
		writePersonaHTML(c.w, c.r, http.StatusOK, page, c.classifier)
	case "/service/rest/v1/status":
		writePersonaResponse(c.w, c.r, http.StatusOK, "application/json",
			fmt.Sprintf(`{"status":"available","version":"%s"}`, c.version))
	case "/service/rest/v1/repositories":
		safeBase := sanitizeJSONString(base)
		writePersonaResponse(c.w, c.r, http.StatusOK, "application/json",
			fmt.Sprintf(`[{"name":"maven-public","format":"maven2","type":"group","url":"%s/repository/maven-public"},{"name":"npm-private","format":"npm","type":"hosted","url":"%s/repository/npm-private"},{"name":"docker-hosted","format":"docker","type":"hosted","url":"%s/repository/docker-hosted"}]`, safeBase, safeBase, safeBase))
	case "/service/rapture/session":
		writePersonaResponse(c.w, c.r, http.StatusForbidden, "application/json",
			`{"message":"Incorrect username or password, or no permission to use the application."}`)
	default:
		writePersonaResponse(c.w, c.r, http.StatusNotFound, "application/json",
			`{"status":404,"message":"Not Found"}`)
	}
}

func serveKeycloak(c enterpriseReqCtx) {
	reqPath := c.r.URL.Path
	path := canonicalRoutePath(reqPath)
	base := sanitizeJSONString(requestOriginBase(c.r))

	switch {
	case path == "/" || path == "/admin" || path == "/admin/master/console" || path == "/realms/master/protocol/openid-connect/auth":
		page := renderLoginPortalHTML(loginHTMLOptions{
			Title:       "Sign in to " + c.title,
			Heading:     c.title,
			Subtitle:    "Identity and Access Management (" + c.version + ")",
			AccentColor: "#0066cc",
			BgColor:     "#f0f2f5",
			CardBg:      "#ffffff",
			TextColor:   "#151515",
			Action:      "/realms/master/protocol/openid-connect/token",
			UserField:   "username",
			UserLabel:   "Username or email",
			PassField:   "password",
			PassLabel:   "Password",
			ButtonText:  "Sign In",
		})
		writePersonaHTML(c.w, c.r, http.StatusOK, page, c.classifier)
	case path == "/.well-known/openid-configuration" || path == "/realms/master/.well-known/openid-configuration":
		issuer := base + "/realms/master"
		body := fmt.Sprintf(`{"issuer":"%s","authorization_endpoint":"%s/protocol/openid-connect/auth","token_endpoint":"%s/protocol/openid-connect/token","userinfo_endpoint":"%s/protocol/openid-connect/userinfo","jwks_uri":"%s/protocol/openid-connect/certs","grant_types_supported":["authorization_code","implicit","refresh_token","password","client_credentials"],"response_types_supported":["code","id_token","token"],"subject_types_supported":["public","pairwise"],"id_token_signing_alg_values_supported":["RS256"]}`,
			issuer, issuer, issuer, issuer, issuer)
		writePersonaResponse(c.w, c.r, http.StatusOK, "application/json", body)
	case path == "/realms/master/protocol/openid-connect/token":
		writePersonaResponse(c.w, c.r, http.StatusUnauthorized, "application/json",
			`{"error":"invalid_grant","error_description":"Invalid user credentials"}`)
	default:
		writePersonaResponse(c.w, c.r, http.StatusNotFound, "application/json",
			`{"error":"RESTEASY003210: Could not find resource for full path"}`)
	}
}

func serveFortiGateSSLVPN(c enterpriseReqCtx) {
	path := canonicalRoutePath(c.r.URL.Path)
	switch path {
	case "/", "/remote/login":
		page := renderLoginPortalHTML(loginHTMLOptions{
			Title:       c.title,
			Heading:     "Please Login",
			Subtitle:    "FortiGate SSL-VPN Gateway",
			AccentColor: "#da291c",
			BgColor:     "#2b303a",
			CardBg:      "#ffffff",
			TextColor:   "#1f2937",
			Action:      "/remote/logincheck",
			UserField:   "username",
			UserLabel:   "Username",
			PassField:   "credential",
			PassLabel:   "Password",
			ButtonText:  "Login",
		})
		writePersonaHTML(c.w, c.r, http.StatusOK, page, c.classifier)
	case "/remote/logincheck":
		writePersonaResponse(c.w, c.r, http.StatusUnauthorized, "text/plain; charset=utf-8",
			"ret=0,err=1,msg=Permission denied")
	case "/remote/hostcheck_validate":
		writePersonaResponse(c.w, c.r, http.StatusOK, "text/plain; charset=utf-8", "ret=0")
	case "/remote/info":
		builds := []string{"1575", "1639", "1706", "2463"}
		build := builds[int(personaSeedUint64(c.seed, "fg-build")%uint64(len(builds)))]
		writePersonaResponse(c.w, c.r, http.StatusOK, "application/json",
			fmt.Sprintf(`{"version":"%s","build":"%s","sslvpn":"enabled","status":"ok"}`, c.version, build))
	default:
		writePersonaResponse(c.w, c.r, http.StatusNotFound, "text/html; charset=utf-8",
			`<!doctype html><html><head><title>404 Not Found</title></head><body><h1>Not Found</h1><p>The requested URL was not found on this server.</p></body></html>`)
	}
}
