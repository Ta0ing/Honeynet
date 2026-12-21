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
}

func (s *TemplateHTTPService) Start(ctx context.Context, target protocol.PotTarget, sink Sink) error {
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
	s.traction = newTractionResolver(target.Config)
	persona := resolveHTTPPersona(target.Config)
	defense := newAIDefense(target.Config)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.handle(w, r, target, document, sinkForRequest(r, sink), defense, persona)
	})
	s.startHTTP(ctx, listener, handler, 128<<10)
	return nil
}

func (s *TemplateHTTPService) handle(w http.ResponseWriter, request *http.Request, target protocol.PotTarget, document webtemplate.Document, sink Sink, defense *aiDefense, persona httpPersona) {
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
	payload := map[string]any{
		"method": request.Method, "path": request.URL.RequestURI(), "host": request.Host,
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
	attachArtifacts(payload, "http", request.URL.RequestURI(), string(raw))
	values := requestValues(request, raw)
	authUser, authPass, authToken, authMech := extractHTTPAuth(request, values)
	if authUser != "" || authPass != "" || authToken != "" {
		extras := map[string]any{"path": request.URL.Path}
		if authToken != "" {
			extras["token"] = authToken
		}
		attachAuthAttempt(payload, "http", authMech, authUser, authPass, extras)
	}
	sink(protocol.NewEvent("web.request", endpoint(remoteAddr(request.RemoteAddr)), endpoint(localAddr(request.Context())), payload, "http", "template"))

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
				u = first(values, "username", "user", "login", "email")
			}
			if p == "" {
				p = first(values, "password", "pass", "passwd", "pwd")
			}
			if mech == "" {
				mech = "form"
			}
			extras := map[string]any{"path": request.URL.Path}
			if tok != "" {
				extras["token"] = tok
			}
			attachAuthAttempt(credential, "http", mech, u, p, extras)
			sink(protocol.NewEvent(page.Capture.EventType, endpoint(remoteAddr(request.RemoteAddr)), endpoint(localAddr(request.Context())), credential, "credential", "template"))
		}
	}

	if defense.limit(w, request, raw, sink) {
		return
	}
	w.Header().Set("Server", persona.ServerHeader)
	if page == nil {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		if request.Method != http.MethodHead {
			_, _ = io.WriteString(w, persona.NotFoundBody)
		}
		return
	}
	for name, value := range page.Response.Headers {
		w.Header().Set(name, value)
	}
	if w.Header().Get("Content-Type") == "" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
	}
	w.WriteHeader(page.Response.Status)
	if request.Method != http.MethodHead {
		_, _ = io.WriteString(w, page.Response.Body)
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
