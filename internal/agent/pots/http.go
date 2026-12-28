package pots

import (
	"context"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"strings"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

type HTTPService struct {
	httpListener
	secure      bool
	tlsProvider TLSProvider
}

func (s *HTTPService) Start(ctx context.Context, target protocol.PotTarget, sink Sink) error {
	if err := validateAIInteraction(target); err != nil {
		return err
	}
	listener, err := listenTCP(ctx, target)
	if err != nil {
		return err
	}
	if s.secure {
		listener, err = wrapTLSListenerForTarget(listener, s.tlsProvider, target.Config)
		if err != nil {
			return err
		}
	}
	s.traction = newTractionResolver(target.Config)
	persona := resolveHTTPPersona(target.Config)
	title := configString(target.Config, "title", "Enterprise Management Portal")
	body := configString(target.Config, "body", "")
	defense := newAIDefense(target.Config)
	interaction := newAIInteraction(target)
	classifier := newWebActorClassifier(target, s.secure && profileOffersH2(target.Config), persona.ServerHeader, 0)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		reqSink := sinkForRequest(r, sink)
		// The chat namespace is private even for rejected methods, queries
		// and malformed forms. Never snapshot a question or its headers.
		if interaction != nil && interaction.chat && isChatPath(r.URL.Path) {
			if persona.ServerHeader != "" {
				w.Header().Set("Server", persona.ServerHeader)
			}
			interaction.serveChat(w, r, defense, reqSink)
			return
		}
		evidence, raw := readEvidence(w, r, 64<<10)
		if evidence == nil {
			return
		}
		form := webRequestValues(r, raw)
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		rawRequest, bodyBase64 := httpRequestSnapshot(evidence, raw, false)
		emitRequest := func(assessment protocol.ClientAssessment) (string, string, string, string) {
			payload := map[string]any{"method": r.Method, "path": r.URL.RequestURI(), "host": r.Host, "scheme": scheme, "user_agent": r.UserAgent(), "headers": evidence.Header, "body": string(raw), "raw_request": rawRequest}
			if bodyBase64 != "" {
				payload["body"] = "[binary body]"
				payload["body_base64"] = bodyBase64
			}
			attachHTTPForwardedAudit(r, payload)
			attachArtifacts(payload, scheme, r.URL.RequestURI(), string(raw))
			username, password, token, mechanism := extractHTTPAuth(r, form)
			if username != "" || password != "" || token != "" {
				extras := map[string]any{"path": r.URL.Path}
				if token != "" {
					extras["token"] = token
				}
				attachAuthAttempt(payload, scheme, mechanism, username, password, extras)
			}
			ev := protocol.NewEvent("web.request", endpoint(remoteAddr(r.RemoteAddr)), endpoint(localAddr(r.Context())), payload, "http")
			protocol.AttachClientAssessment(&ev, assessment)
			reqSink(ev)
			if username != "" || password != "" {
				credPayload := map[string]any{"username": username, "password": password, "mechanism": mechanism, "path": r.URL.Path}
				attachAuthAttempt(credPayload, scheme, mechanism, username, password, map[string]any{"path": r.URL.Path})
				reqSink(protocol.NewEvent("web.credential", endpoint(remoteAddr(r.RemoteAddr)), endpoint(localAddr(r.Context())), credPayload, "credential"))
			}
			return username, password, token, mechanism
		}
		if classifier.HandleControlRoute(w, r, raw, reqSink, func(ca protocol.ClientAssessment) {
			_, _, _, _ = emitRequest(ca)
		}) {
			return
		}
		_, _, _, _ = emitRequest(classifier.AssessRequest(r))
		if defense.limit(w, r, raw, interaction.defenseSink(r, reqSink)) {
			return
		}
		if classifier.ServeRobotsTxt(w, r, nil) {
			return
		}
		w.Header().Del("X-Powered-By")
		w.Header().Del("X-Content-Type-Options")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Server", persona.ServerHeader)
		if interaction.serve(w, r, reqSink) {
			return
		}
		if persona.HasProfile && body == "" {
			switch r.URL.Path {
			case "/admin", "/manager/html", "/console", "/auth":
				w.Header()["WWW-Authenticate"] = []string{persona.WWWAuthenticate}
				w.WriteHeader(http.StatusUnauthorized)
				if r.Method != http.MethodHead {
					_, _ = io.WriteString(w, persona.UnauthorizedBody)
				}
				return
			case "/", "/login", "/index.html", "/index.htm":
				// Fall through to portal login page.
			default:
				w.WriteHeader(http.StatusNotFound)
				if r.Method != http.MethodHead {
					_, _ = io.WriteString(w, persona.NotFoundBody)
				}
				return
			}
		}
		link := ""
		if interaction != nil {
			w.Header().Set("Link", `</status>; rel="status"`)
			link = ` · <a href="/status">Service status</a>`
		}
		if body != "" {
			out := classifier.InjectHTML([]byte(body))
			if r.Method != http.MethodHead {
				_, _ = w.Write(out)
			}
			return
		}
		pageHTML := fmt.Sprintf("<!doctype html><html><head><title>%s</title><style>body{font-family:Arial;background:#f4f6f8}.card{width:360px;margin:12vh auto;background:white;padding:32px;box-shadow:0 8px 30px #ccd}input{width:100%%;padding:10px;margin:8px 0;box-sizing:border-box}button{width:100%%;padding:11px;background:#177ddc;color:white;border:0}</style></head><body><div class=card><h2>%s</h2><form method=post action=/login><input name=username placeholder=Username><input name=password type=password placeholder=Password><button>Sign in</button></form><small>Secure enterprise access%s</small></div></body></html>", html.EscapeString(title), html.EscapeString(title), link)
		out := classifier.InjectHTML([]byte(pageHTML))
		if r.Method != http.MethodHead {
			_, _ = w.Write(out)
		}
	})
	s.startHTTP(ctx, listener, handler, 128<<10)
	return nil
}

type localAddressKey struct{}

func localAddr(ctx context.Context) net.Addr {
	value, _ := ctx.Value(localAddressKey{}).(net.Addr)
	return value
}
func remoteAddr(value string) net.Addr { addr, _ := net.ResolveTCPAddr("tcp", value); return addr }
func first(values map[string][]string, keys ...string) string {
	for _, key := range keys {
		for actual, list := range values {
			if strings.EqualFold(actual, key) && len(list) > 0 {
				return list[0]
			}
		}
	}
	return ""
}
