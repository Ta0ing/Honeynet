package pots

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/webtemplate"
)

const maxTemplateRequestBody = 64 << 10

type TemplateHTTPService struct {
	httpListener
	tlsProvider    TLSProvider
	templateRoot   string
	bundleRoot     string
	bundleDelegate *WebTemplateService
}

func (s *TemplateHTTPService) Start(ctx context.Context, target protocol.PotTarget, sink Sink) error {
	if bundleDir := strings.TrimSpace(configString(target.Config, "web_bundle_dir", "")); bundleDir != "" && (target.Template == nil || target.Template.YAML == "") {
		delegate := &WebTemplateService{
			code:         target.Service,
			templateRoot: s.templateRoot,
			bundleRoot:   s.bundleRoot,
			tlsProvider:  s.tlsProvider,
		}
		if err := delegate.Start(ctx, target, sink); err != nil {
			return err
		}
		s.bundleDelegate = delegate
		return nil
	}
	if target.Template == nil || target.Template.YAML == "" {
		return errors.New("web template configuration is required")
	}
	document, err := webtemplate.Parse(target.Template.YAML)
	if err != nil {
		return err
	}
	listener, err := listenTCP(ctx, target)
	if err != nil {
		return err
	}
	secure := target.Config["tls"] == true || target.Config["https"] == true || strings.TrimSpace(configString(target.Config, "tls_profile", "")) != ""
	if secure {
		listener, err = wrapTLSListenerForTarget(listener, s.tlsProvider, target.Config)
		if err != nil {
			return err
		}
	}
	s.traction = newTractionResolver(target.Config)
	persona := resolveHTTPPersona(target.Config)
	defense := newAIDefense(target.Config)
	classifier := newWebActorClassifier(target, secure && profileOffersH2(target.Config), persona.ServerHeader, 0)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.handle(w, r, target, document, sinkForRequest(r, sink), defense, persona, classifier)
	})
	s.startHTTP(ctx, listener, handler, 128<<10)
	return nil
}

func (s *TemplateHTTPService) Stop() error {
	if s.bundleDelegate != nil {
		return s.bundleDelegate.Stop()
	}
	return s.httpListener.Stop()
}

func (s *TemplateHTTPService) handle(w http.ResponseWriter, request *http.Request, target protocol.PotTarget, document webtemplate.Document, sink Sink, defense *aiDefense, persona httpPersona, classifier *webActorClassifier) {
	defer request.Body.Close()
	request, raw := readEvidence(w, request, maxTemplateRequestBody+1)
	if request == nil {
		return
	}
	truncated := len(raw) > maxTemplateRequestBody
	if truncated {
		raw = raw[:maxTemplateRequestBody]
	}
	page := matchTemplatePage(document, request.Method, request.URL.Path)
	rawRequest, bodyBase64 := httpRequestSnapshot(request, raw, truncated)
	scheme := "http"
	if request.TLS != nil {
		scheme = "https"
	}
	values := requestValues(request, raw)
	emitRequest := func(assessment protocol.ClientAssessment) {
		payload := map[string]any{
			"method": request.Method, "path": request.URL.RequestURI(), "host": request.Host, "scheme": scheme,
			"user_agent": request.UserAgent(), "headers": request.Header, "body": string(raw),
			"body_truncated": truncated, "matched": page != nil,
			"template_id": target.Template.ID, "template_name": target.Template.Name,
			"template_version": target.Template.Version,
			"raw_request":      rawRequest,
		}
		if bodyBase64 != "" {
			payload["body"] = "[binary body]"
			payload["body_base64"] = bodyBase64
		}
		attachHTTPForwardedAudit(request, payload)
		attachArtifacts(payload, scheme, request.URL.RequestURI(), string(raw))
		authUser, authPass, authToken, authMech := extractHTTPAuth(request, values)
		if authUser != "" || authPass != "" || authToken != "" {
			extras := map[string]any{"path": request.URL.Path}
			if authToken != "" {
				extras["token"] = authToken
			}
			attachAuthAttempt(payload, scheme, authMech, authUser, authPass, extras)
		}
		ev := protocol.NewEvent("web.request", endpoint(remoteAddr(request.RemoteAddr)), endpoint(localAddr(request.Context())), payload, "http", "template")
		protocol.AttachClientAssessment(&ev, assessment)
		sink(ev)

		if page != nil && len(page.Capture.Fields) > 0 {
			captured := make(map[string]string, len(page.Capture.Fields))
			for _, field := range page.Capture.Fields {
				if value, exists := lookupValue(values, field); exists {
					captured[field] = value
				}
			}
			if len(captured) > 0 {
				credential := map[string]any{
					"fields": captured, "path": request.URL.Path, "method": request.Method,
					"template_id": target.Template.ID, "template_name": target.Template.Name,
					"template_version": target.Template.Version,
				}
				for key, value := range captured {
					credential[key] = value
				}
				u, p, tok, mech := authUser, authPass, authToken, authMech
				if u == "" {
					u = first(values, httpUsernameFields...)
				}
				if p == "" {
					p = first(values, httpPasswordFields...)
				}
				if mech == "" {
					mech = "form"
				}
				extras := map[string]any{"path": request.URL.Path}
				if tok != "" {
					extras["token"] = tok
				}
				attachAuthAttempt(credential, scheme, mech, u, p, extras)
				sink(protocol.NewEvent(page.Capture.EventType, endpoint(remoteAddr(request.RemoteAddr)), endpoint(localAddr(request.Context())), credential, "credential", "template"))
			}
		}
	}

	if classifier.HandleControlRoute(w, request, raw, sink, emitRequest) {
		return
	}
	emitRequest(classifier.AssessRequest(request))

	if defense.limit(w, request, raw, sink) {
		return
	}
	if classifier.ServeRobotsTxt(w, request, nil) {
		return
	}
	w.Header().Set("Server", persona.ServerHeader)
	w.Header().Del("X-Powered-By")
	w.Header().Del("X-Content-Type-Options")
	if page == nil {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		if request.Method != http.MethodHead {
			_, _ = io.WriteString(w, persona.NotFoundBody)
		}
		return
	}
	preservePoweredBy := target.Config["preserve_powered_by"] == true
	for name, value := range page.Response.Headers {
		if !preservePoweredBy && strings.EqualFold(name, "X-Powered-By") {
			continue
		}
		w.Header().Set(name, value)
	}
	if w.Header().Get("Content-Type") == "" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
	}
	bodyBytes := []byte(page.Response.Body)
	if page.Response.Status == http.StatusOK && strings.Contains(strings.ToLower(w.Header().Get("Content-Type")), "text/html") {
		bodyBytes = classifier.InjectHTML(bodyBytes)
	}
	w.WriteHeader(page.Response.Status)
	if request.Method != http.MethodHead {
		_, _ = w.Write(bodyBytes)
	}
}

func matchTemplatePage(document webtemplate.Document, method, requestPath string) *webtemplate.Page {
	for index := range document.Pages {
		page := &document.Pages[index]
		if page.Path == requestPath && (page.Method == "*" || page.Method == method || method == http.MethodHead && page.Method == http.MethodGet) {
			return page
		}
	}
	return nil
}

func requestValues(request *http.Request, raw []byte) map[string][]string {
	values := make(map[string][]string, len(request.URL.Query()))
	for key, items := range request.URL.Query() {
		values[key] = append([]string(nil), items...)
	}
	contentType := strings.ToLower(request.Header.Get("Content-Type"))
	if strings.Contains(contentType, "application/x-www-form-urlencoded") {
		if form, err := url.ParseQuery(string(raw)); err == nil {
			for key, items := range form {
				values[key] = append(values[key], items...)
			}
		}
	}
	if strings.Contains(contentType, "application/json") {
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		var object map[string]any
		if decoder.Decode(&object) == nil {
			for key, value := range object {
				switch item := value.(type) {
				case string:
					values[key] = append(values[key], item)
				case json.Number:
					values[key] = append(values[key], item.String())
				case bool:
					if item {
						values[key] = append(values[key], "true")
					} else {
						values[key] = append(values[key], "false")
					}
				}
			}
		}
	}
	return values
}

func lookupValue(values map[string][]string, field string) (string, bool) {
	for key, items := range values {
		if strings.EqualFold(key, field) && len(items) > 0 {
			return items[len(items)-1], true
		}
	}
	return "", false
}
