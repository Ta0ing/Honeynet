package pots

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"html"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

func springNowTimestamp() string {
	return time.Now().UTC().Format("2006-01-02T15:04:05.000+00:00")
}

const (
	ServiceK8sAPIServer   = "k8s-apiserver"
	ServiceDockerRegistry = "docker-registry"
	ServiceSpringActuator = "spring-actuator"
	ServiceNacos          = "nacos"
	ServiceXXLJob         = "xxl-job"
	ServiceMinIOConsole   = "minio-console"
)

var cloudNativePersonaSet = map[string]struct{}{
	ServiceK8sAPIServer:   {},
	ServiceDockerRegistry: {},
	ServiceSpringActuator: {},
	ServiceNacos:          {},
	ServiceXXLJob:         {},
	ServiceMinIOConsole:   {},
}

// CloudNativePersonaService provides lightweight, pure-Go cloud-native HTTP/HTTPS
// honeypot personas without on-disk template packs or Go stdlib HTTP giveaways.
type CloudNativePersonaService struct {
	httpListener
	code        string
	tlsProvider TLSProvider
}

func newCloudNativePersonaService(code string, provider TLSProvider) Service {
	return &CloudNativePersonaService{code: code, tlsProvider: provider}
}

func (s *CloudNativePersonaService) Start(ctx context.Context, target protocol.PotTarget, sink Sink) error {
	if _, ok := cloudNativePersonaSet[s.code]; !ok {
		return fmt.Errorf("%w: %s", ErrUnsupportedService, s.code)
	}
	listener, err := listenTCP(ctx, target)
	if err != nil {
		return err
	}

	secure := s.shouldUseTLS(target.Config)
	if secure {
		listener, err = wrapTLSListenerForTarget(listener, s.tlsProvider, target.Config)
		if err != nil {
			return err
		}
	}

	s.traction = newTractionResolver(target.Config)
	defense := newAIDefense(target.Config)
	serverHeader := resolveCloudNativeServerHeader(target.Config)
	classifier := newWebActorClassifier(target, secure && profileOffersH2(target.Config), serverHeader, 0)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.handle(w, r, target, sinkForRequest(r, sink), defense, classifier, serverHeader)
	})
	s.startHTTP(ctx, listener, handler, 128<<10)
	return nil
}

func (s *CloudNativePersonaService) shouldUseTLS(cfg map[string]any) bool {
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
	return s.code == ServiceK8sAPIServer
}

func resolveCloudNativeServerHeader(cfg map[string]any) string {
	if profileName := strings.TrimSpace(configString(cfg, "tls_profile", "")); profileName != "" {
		if profile, ok := LookupTLSProfile(profileName); ok {
			if custom := sanitizeHeaderOrSubject(configString(cfg, "server_header", ""), ""); custom != "" {
				return custom
			}
			return profile.ServerHeader
		}
	}
	return sanitizeHeaderOrSubject(configString(cfg, "server_header", ""), "")
}

func (s *CloudNativePersonaService) handle(w http.ResponseWriter, r *http.Request, target protocol.PotTarget, sink Sink, defense *aiDefense, classifier *webActorClassifier, serverHeader string) {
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
		username, password, token, mechanism := extractCloudNativeAuth(s.code, r, values)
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

	if defense.limit(w, r, raw, sink) {
		return
	}
	if classifier.ServeRobotsTxt(w, r, nil) {
		return
	}

	if serverHeader != "" {
		w.Header().Set("Server", serverHeader)
	}
	w.Header().Del("X-Powered-By")
	w.Header().Del("X-Content-Type-Options")

	switch s.code {
	case ServiceK8sAPIServer:
		s.serveK8sAPIServer(w, r, hasAuth)
	case ServiceDockerRegistry:
		s.serveDockerRegistry(w, r, hasAuth)
	case ServiceSpringActuator:
		s.serveSpringActuator(w, r, target.Config)
	case ServiceNacos:
		s.serveNacos(w, r, classifier)
	case ServiceXXLJob:
		s.serveXXLJob(w, r, classifier)
	case ServiceMinIOConsole:
		s.serveMinIOConsole(w, r, classifier)
	}
}

func extractCloudNativeAuth(serviceCode string, r *http.Request, values map[string][]string) (username, password, token, mechanism string) {
	u, p, tok, mech := extractHTTPAuth(r, values)
	if tok == "" && serviceCode == ServiceXXLJob {
		if xxlTok := strings.TrimSpace(r.Header.Get("XXL-JOB-ACCESS-TOKEN")); xxlTok != "" {
			tok = xxlTok
			if mech == "" {
				mech = "access_token"
			}
		}
	}
	if tok == "" && serviceCode == ServiceNacos {
		if nacosTok := strings.TrimSpace(first(values, "accessToken")); nacosTok != "" {
			tok = nacosTok
			if mech == "" {
				mech = "access_token"
			}
		}
	}
	return u, p, tok, mech
}

func writePersonaResponse(w http.ResponseWriter, r *http.Request, status int, contentType string, body string) {
	w.Header().Del("X-Powered-By")
	w.Header().Del("X-Content-Type-Options")
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	if r == nil || r.Method != http.MethodHead {
		_, _ = io.WriteString(w, body)
	}
}

func writePersonaHTML(w http.ResponseWriter, r *http.Request, status int, htmlBody string, classifier *webActorClassifier) {
	injected := string(classifier.InjectHTML([]byte(htmlBody)))
	writePersonaResponse(w, r, status, "text/html; charset=utf-8", injected)
}

func newK8sAuditID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

func (s *CloudNativePersonaService) serveK8sAPIServer(w http.ResponseWriter, r *http.Request, hasAuth bool) {
	w.Header().Set("Audit-Id", newK8sAuditID())
	w.Header().Set("Cache-Control", "no-cache, private")

	reqPath := r.URL.Path
	if hasAuth && reqPath != "/healthz" && reqPath != "/livez" && reqPath != "/readyz" {
		writePersonaResponse(w, r, http.StatusUnauthorized, "application/json",
			`{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Failure","message":"Unauthorized","reason":"Unauthorized","code":401}`)
		return
	}

	switch reqPath {
	case "/healthz", "/livez", "/readyz":
		writePersonaResponse(w, r, http.StatusOK, "text/plain; charset=utf-8", "ok")
	case "/version":
		writePersonaResponse(w, r, http.StatusOK, "application/json",
			`{"major":"1","minor":"29","gitVersion":"v1.29.4","gitCommit":"55019c83b0151c0d1f3e5f80f2a70a6f6d4c3e21","gitTreeState":"clean","buildDate":"2024-04-16T15:08:23Z","goVersion":"go1.22.2","compiler":"gc","platform":"linux/amd64"}`)
	case "/api":
		writePersonaResponse(w, r, http.StatusOK, "application/json",
			`{"kind":"APIVersions","versions":["v1"],"serverAddressByClientCIDRs":[{"clientCIDR":"0.0.0.0/0","serverAddress":"10.96.0.1:443"}]}`)
	case "/api/v1":
		writePersonaResponse(w, r, http.StatusOK, "application/json",
			`{"kind":"APIResourceList","groupVersion":"v1","resources":[{"name":"configmaps","namespaced":true,"kind":"ConfigMap","verbs":["get","list","watch"]},{"name":"endpoints","namespaced":true,"kind":"Endpoints","verbs":["get","list","watch"]},{"name":"namespaces","namespaced":false,"kind":"Namespace","verbs":["get","list","watch"]},{"name":"nodes","namespaced":false,"kind":"Node","verbs":["get","list","watch"]},{"name":"pods","namespaced":true,"kind":"Pod","verbs":["get","list","watch"]},{"name":"secrets","namespaced":true,"kind":"Secret","verbs":["get","list","watch"]},{"name":"serviceaccounts","namespaced":true,"kind":"ServiceAccount","verbs":["get","list","watch"]},{"name":"services","namespaced":true,"kind":"Service","verbs":["get","list","watch"]}]}`)
	case "/apis":
		writePersonaResponse(w, r, http.StatusOK, "application/json",
			`{"kind":"APIGroupList","apiVersion":"v1","groups":[{"name":"apps","versions":[{"groupVersion":"apps/v1","version":"v1"}],"preferredVersion":{"groupVersion":"apps/v1","version":"v1"}},{"name":"batch","versions":[{"groupVersion":"batch/v1","version":"v1"}],"preferredVersion":{"groupVersion":"batch/v1","version":"v1"}},{"name":"rbac.authorization.k8s.io","versions":[{"groupVersion":"rbac.authorization.k8s.io/v1","version":"v1"}],"preferredVersion":{"groupVersion":"rbac.authorization.k8s.io/v1","version":"v1"}}]}`)
	default:
		writePersonaResponse(w, r, http.StatusUnauthorized, "application/json",
			`{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Failure","message":"Unauthorized","reason":"Unauthorized","code":401}`)
	}
}

func (s *CloudNativePersonaService) serveDockerRegistry(w http.ResponseWriter, r *http.Request, hasAuth bool) {
	w.Header().Set("Docker-Distribution-Api-Version", "registry/2.0")
	reqPath := r.URL.Path

	realmHost := sanitizeHeaderOrSubject(r.Host, "registry.internal")
	if strings.ContainsAny(realmHost, `" `) {
		realmHost = "registry.internal"
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	realm := fmt.Sprintf(`%s://%s/v2/token`, scheme, realmHost)

	switch {
	case reqPath == "/v2" || reqPath == "/v2/":
		w.Header()["WWW-Authenticate"] = []string{fmt.Sprintf(`Bearer realm="%s",service="registry.docker.io"`, realm)}
		writePersonaResponse(w, r, http.StatusUnauthorized, "application/json; charset=utf-8",
			`{"errors":[{"code":"UNAUTHORIZED","message":"authentication required","detail":null}]}`)
	case reqPath == "/v2/token":
		if hasAuth {
			writePersonaResponse(w, r, http.StatusUnauthorized, "application/json; charset=utf-8",
				`{"errors":[{"code":"UNAUTHORIZED","message":"incorrect username or password","detail":null}]}`)
			return
		}
		w.Header()["WWW-Authenticate"] = []string{`Basic realm="Registry Token Service"`}
		writePersonaResponse(w, r, http.StatusUnauthorized, "application/json; charset=utf-8",
			`{"errors":[{"code":"UNAUTHORIZED","message":"authentication required","detail":null}]}`)
	case strings.HasPrefix(reqPath, "/v2/"):
		w.Header()["WWW-Authenticate"] = []string{fmt.Sprintf(`Bearer realm="%s",service="registry.docker.io",scope="registry:catalog:*"`, realm)}
		writePersonaResponse(w, r, http.StatusUnauthorized, "application/json; charset=utf-8",
			`{"errors":[{"code":"UNAUTHORIZED","message":"authentication required","detail":[{"Type":"registry","Name":"catalog","Action":"*"}]}]}`)
	default:
		writePersonaResponse(w, r, http.StatusNotFound, "application/json; charset=utf-8",
			`{"errors":[{"code":"UNSUPPORTED","message":"The operation is unsupported."}]}`)
	}
}

func (s *CloudNativePersonaService) serveSpringActuator(w http.ResponseWriter, r *http.Request, cfg map[string]any) {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	host := sanitizeHeaderOrSubject(r.Host, "127.0.0.1:8080")
	baseURL := scheme + "://" + host + "/actuator"
	safeBase := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(baseURL)

	reqPath := strings.TrimSuffix(r.URL.Path, "/")
	if reqPath == "" {
		reqPath = "/"
	}

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		if reqPath == "/actuator/env" || reqPath == "/actuator/refresh" || reqPath == "/actuator/restart" {
			writePersonaResponse(w, r, http.StatusUnauthorized, "application/json",
				fmt.Sprintf(`{"timestamp":%q,"status":401,"error":"Unauthorized","path":%q}`, springNowTimestamp(), r.URL.Path))
			return
		}
		writePersonaResponse(w, r, http.StatusMethodNotAllowed, "application/json",
			fmt.Sprintf(`{"timestamp":%q,"status":405,"error":"Method Not Allowed","path":%q}`, springNowTimestamp(), r.URL.Path))
		return
	}

	switch reqPath {
	case "/actuator":
		body := fmt.Sprintf(`{"_links":{"self":{"href":"%s","templated":false},"health":{"href":"%s/health","templated":false},"health-path":{"href":"%s/health/{*path}","templated":true},"info":{"href":"%s/info","templated":false},"env":{"href":"%s/env","templated":false},"mappings":{"href":"%s/mappings","templated":false},"metrics":{"href":"%s/metrics","templated":false}}}`,
			safeBase, safeBase, safeBase, safeBase, safeBase, safeBase, safeBase)
		writePersonaResponse(w, r, http.StatusOK, "application/vnd.spring-boot.actuator.v3+json", body)
	case "/actuator/health":
		writePersonaResponse(w, r, http.StatusOK, "application/vnd.spring-boot.actuator.v3+json",
			`{"status":"UP","components":{"db":{"status":"UP","details":{"database":"MySQL","validationQuery":"isValid()"}},"diskSpace":{"status":"UP","details":{"total":107374182400,"free":74321092608,"threshold":10485760,"exists":true}},"ping":{"status":"UP"},"redis":{"status":"UP","details":{"version":"7.0.15"}}}}`)
	case "/actuator/info":
		writePersonaResponse(w, r, http.StatusOK, "application/vnd.spring-boot.actuator.v3+json",
			`{"app":{"name":"erp-gateway-service","version":"2.14.3","encoding":"UTF-8"},"java":{"version":"17.0.10"}}`)
	case "/actuator/env":
		dbHost := sanitizeJSONString(configString(cfg, "canary_host", "10.240.12.18"))
		dbUser := sanitizeJSONString(configString(cfg, "canary_username", "svc_erp_ro"))
		body := fmt.Sprintf(`{"activeProfiles":["prod"],"propertySources":[{"name":"server.ports","properties":{"local.server.port":{"value":8080}}},{"name":"Config resource 'class path resource [application-prod.yml]'","properties":{"spring.application.name":{"value":"erp-gateway-service"},"spring.datasource.url":{"value":"jdbc:mysql://%s:3306/erp_core?useSSL=true"},"spring.datasource.username":{"value":"%s"},"spring.datasource.password":{"value":"******"},"spring.redis.host":{"value":"10.240.12.24"},"spring.redis.password":{"value":"******"},"management.endpoints.web.exposure.include":{"value":"health,info,env,mappings,metrics"}}}]}`,
			dbHost, dbUser)
		writePersonaResponse(w, r, http.StatusOK, "application/vnd.spring-boot.actuator.v3+json", body)
	case "/actuator/mappings":
		writePersonaResponse(w, r, http.StatusOK, "application/vnd.spring-boot.actuator.v3+json",
			`{"contexts":{"application":{"mappings":{"dispatcherServlets":{"dispatcherServlet":[{"handler":"org.springframework.boot.actuate.endpoint.web.servlet.AbstractWebMvcEndpointHandlerMapping$OperationHandler","predicate":"{GET [/actuator/health]}"},{"handler":"org.springframework.boot.actuate.endpoint.web.servlet.AbstractWebMvcEndpointHandlerMapping$OperationHandler","predicate":"{GET [/actuator/env]}"},{"handler":"com.corp.erp.auth.LoginController#login(LoginRequest)","predicate":"{POST [/api/v1/auth/login], consumes [application/json]}"}]}}}}}`)
	case "/actuator/metrics", "/metrics":
		writePersonaResponse(w, r, http.StatusOK, "application/vnd.spring-boot.actuator.v3+json",
			`{"names":["jvm.memory.used","jvm.threads.live","http.server.requests","system.cpu.usage","process.uptime"]}`)
	case "/actuator/heapdump", "/jolokia":
		writePersonaResponse(w, r, http.StatusUnauthorized, "application/json",
			fmt.Sprintf(`{"timestamp":%q,"status":401,"error":"Unauthorized","path":%q}`, springNowTimestamp(), r.URL.Path))
	default:
		if strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/html") {
			writePersonaResponse(w, r, http.StatusNotFound, "text/html;charset=UTF-8",
				fmt.Sprintf(`<html><body><h1>Whitelabel Error Page</h1><p>This application has no explicit mapping for /error, so you are seeing this as a fallback.</p><div>There was an unexpected error (type=Not Found, status=404).</div></body></html>`))
			return
		}
		writePersonaResponse(w, r, http.StatusNotFound, "application/json",
			fmt.Sprintf(`{"timestamp":%q,"status":404,"error":"Not Found","path":%q}`, springNowTimestamp(), r.URL.Path))
	}
}

func (s *CloudNativePersonaService) serveNacos(w http.ResponseWriter, r *http.Request, classifier *webActorClassifier) {
	reqPath := r.URL.Path
	switch reqPath {
	case "/":
		w.Header().Set("Location", "/nacos/")
		w.Header().Set("Content-Length", "0")
		w.WriteHeader(http.StatusFound)
	case "/nacos", "/nacos/", "/nacos/index.html":
		const page = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Nacos</title><style>body{font-family:Arial,sans-serif;background:#1f2329;color:#e6edf3;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}.panel{width:340px;background:#2b313a;padding:28px;border-radius:4px}input{width:100%;padding:9px;margin:8px 0;box-sizing:border-box;background:#1f2329;border:1px solid #3f4754;color:#fff}button{width:100%;padding:10px;background:#1890ff;border:0;color:#fff;cursor:pointer}</style></head><body><div class="panel"><h2>Nacos</h2><form method="post" action="/nacos/v1/auth/login"><input name="username" placeholder="Username"><input name="password" type="password" placeholder="Password"><button type="submit">Submit</button></form></div></body></html>`
		writePersonaHTML(w, r, http.StatusOK, page, classifier)
	case "/nacos/v1/auth/login", "/nacos/v1/auth/users/login":
		writePersonaResponse(w, r, http.StatusForbidden, "application/json;charset=UTF-8",
			fmt.Sprintf(`{"timestamp":%q,"status":403,"error":"Forbidden","message":"unknown user!","path":%q}`, springNowTimestamp(), reqPath))
	case "/nacos/v1/cs/configs", "/nacos/v1/ns/instance/list", "/nacos/v1/ns/service/list":
		writePersonaResponse(w, r, http.StatusForbidden, "application/json;charset=UTF-8",
			fmt.Sprintf(`{"timestamp":%q,"status":403,"error":"Forbidden","message":"user not found!","path":%q}`, springNowTimestamp(), reqPath))
	default:
		writePersonaResponse(w, r, http.StatusNotFound, "application/json;charset=UTF-8",
			fmt.Sprintf(`{"timestamp":%q,"status":404,"error":"Not Found","message":"No message available","path":%q}`, springNowTimestamp(), reqPath))
	}
}

func (s *CloudNativePersonaService) serveXXLJob(w http.ResponseWriter, r *http.Request, classifier *webActorClassifier) {
	reqPath := r.URL.Path
	switch {
	case reqPath == "/":
		w.Header().Set("Location", "/xxl-job-admin/toLogin")
		w.Header().Set("Content-Length", "0")
		w.WriteHeader(http.StatusFound)
	case reqPath == "/xxl-job-admin" || reqPath == "/xxl-job-admin/" || reqPath == "/xxl-job-admin/toLogin":
		const page = `<!doctype html><html><head><meta charset="utf-8"><title>任务调度中心</title><style>body{font-family:Arial,sans-serif;background:#d2d6de;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}.login-box{width:340px;background:#fff;padding:24px;box-shadow:0 2px 8px rgba(0,0,0,.15)}input{width:100%;padding:8px;margin:8px 0;box-sizing:border-box}button{width:100%;padding:9px;background:#3c8dbc;color:#fff;border:0}</style></head><body><div class="login-box"><h3>XXL-JOB</h3><form method="post" action="/xxl-job-admin/login"><input name="userName" placeholder="请输入登录账号"><input name="password" type="password" placeholder="请输入登录密码"><button type="submit">登录</button></form></div></body></html>`
		writePersonaHTML(w, r, http.StatusOK, page, classifier)
	case reqPath == "/xxl-job-admin/login":
		writePersonaResponse(w, r, http.StatusOK, "application/json;charset=UTF-8",
			`{"code":500,"msg":"账号或密码错误","content":null}`)
	case strings.HasPrefix(reqPath, "/xxl-job-admin/api/"):
		writePersonaResponse(w, r, http.StatusOK, "application/json;charset=UTF-8",
			`{"code":500,"msg":"The access token is wrong.","content":null}`)
	default:
		writePersonaResponse(w, r, http.StatusNotFound, "application/json;charset=UTF-8",
			fmt.Sprintf(`{"timestamp":%q,"status":404,"error":"Not Found","path":%q}`, springNowTimestamp(), reqPath))
	}
}

func (s *CloudNativePersonaService) serveMinIOConsole(w http.ResponseWriter, r *http.Request, classifier *webActorClassifier) {
	reqPath := r.URL.Path
	switch {
	case reqPath == "/" || reqPath == "/login":
		const page = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>MinIO Console</title><style>body{font-family:Inter,Arial,sans-serif;background:#081c2b;color:#f5f7fa;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}.card{width:340px;background:#0e293d;padding:28px;border-radius:4px}input{width:100%;padding:9px;margin:8px 0;box-sizing:border-box;background:#081c2b;border:1px solid #294b63;color:#fff}button{width:100%;padding:10px;background:#2f80ed;color:#fff;border:0}</style></head><body><div class="card"><h2>MinIO Console</h2><form method="post" action="/api/v1/login"><input name="accessKey" placeholder="Username"><input name="secretKey" type="password" placeholder="Password"><button type="submit">Login</button></form></div></body></html>`
		writePersonaHTML(w, r, http.StatusOK, page, classifier)
	case reqPath == "/minio/health/live" || reqPath == "/minio/health/ready":
		writePersonaResponse(w, r, http.StatusOK, "application/json", `{"status":"ok"}`)
	case reqPath == "/api/v1/login":
		writePersonaResponse(w, r, http.StatusUnauthorized, "application/json", `{"message":"invalid login"}`)
	case strings.HasPrefix(reqPath, "/api/v1/"):
		writePersonaResponse(w, r, http.StatusUnauthorized, "application/json", `{"message":"unauthorized"}`)
	default:
		writePersonaResponse(w, r, http.StatusNotFound, "application/json",
			fmt.Sprintf(`{"message":"route not found: %s"}`, sanitizeJSONString(reqPath)))
	}
}

func sanitizeJSONString(raw string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\r", "", "\n", "").Replace(html.UnescapeString(raw))
}
