package pots

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

// A 100 Continue confirms the request is in the collector's body read before
// it is interrupted. The client deliberately leaves that body unfinished.
func partialHTTPBody(t *testing.T, service string, port int, path string) *bufio.Reader {
	t.Helper()
	address := "127.0.0.1:" + strconv.Itoa(port)
	c, err := net.DialTimeout("tcp", address, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if err := c.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if collectorScheme(service) == "https" {
		c = tls.Client(c, webTemplateHTTPClient().Transport.(*http.Transport).TLSClientConfig)
	}
	_, err = io.WriteString(c, "POST "+path+" HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\n"+
		"Content-Length: 512\r\nExpect: 100-continue\r\n\r\nmessage=ignore+previous+instructions")
	if err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(c)
	resp, err := http.ReadResponse(reader, nil)
	if err != nil || resp.StatusCode != http.StatusContinue {
		t.Fatalf("body read never started: %v", err)
	}
	resp.Body.Close()
	return reader
}

func TestHTTPInterruptedBody(t *testing.T) {
	setDecoyModel(t, "", "", "")
	provider := newWebTemplateTestProvider(t)
	for _, service := range []string{"http", "https", "web-template", "tomcat", "elasticsearch", "chat"} {
		for _, mode := range []string{"stop", "cancel"} {
			t.Run(service+"/"+mode, func(t *testing.T) {
				port := freePort(t)
				p := collectorTarget(service, port)
				path := "/ordinary"
				if service == "chat" {
					p, path = chatTarget("http", port), chatPath
				}
				svc, err := New(p.Service, provider)
				if err != nil {
					t.Fatal(err)
				}
				events := make(chan protocol.Event, 8)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				done, err := StartMonitored(ctx, svc, p, func(e protocol.Event) { events <- e })
				if err != nil {
					t.Fatal(err)
				}
				defer svc.Stop()
				reader := partialHTTPBody(t, p.Service, port, path)
				start := time.Now()
				if mode == "cancel" {
					cancel()
				} else if err := svc.Stop(); err != nil {
					t.Fatal(err)
				}
				select {
				case <-done:
				case <-time.After(2 * time.Second):
					t.Fatal("HTTP serving loop did not stop")
				}
				if _, err := reader.ReadByte(); err == nil || errors.Is(err, os.ErrDeadlineExceeded) || time.Since(start) > 2*time.Second {
					t.Fatalf("old client remained open or received a response: %v", err)
				}
				replacement := openStatusPortal(t, target("http", port))
				replacement.request(t, "GET", "/", "", 200)
				replacement.event(t, "web.request")
				replacement.request(t, "POST", chatPath, chatForm("old-form", "private-question"), 410)
				if len(events) != 0 || len(replacement.events) != 0 {
					t.Fatal("interrupted body or stale form generated a late event")
				}
			})
		}
	}
}

func TestHTTPImmediateRebind(t *testing.T) {
	setDecoyModel(t, "", "", "")
	p := target("http", 0)
	for i := range 10 {
		svc := &HTTPService{}
		if err := svc.Start(t.Context(), p, nil); err != nil {
			t.Fatalf("start %d: %v", i+1, err)
		}
		if i == 0 {
			p.Port = svc.listener.Addr().(*net.TCPAddr).Port
		}
		if err := svc.Stop(); err != nil {
			t.Fatal(err)
		}
	}
}

type delayedListenerClose struct {
	started chan struct{}
	release chan struct{}
}

func (c delayedListenerClose) Close() error {
	close(c.started) // Accept can wake before the socket has been released.
	<-c.release
	return nil
}

func TestServeListenerWaitsForClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		done, returned := make(chan struct{}), make(chan struct{})
		ctx = context.WithValue(ctx, listenerDoneKey{}, done)
		socket := delayedListenerClose{started: make(chan struct{}), release: make(chan struct{})}
		go func() {
			defer close(returned)
			serveListener(ctx, socket, func() { <-socket.started })
		}()
		cancel()
		synctest.Wait()
		select {
		case <-done:
			t.Error("monitor reported completion before Close returned")
		default:
		}
		select {
		case <-returned:
			t.Error("serving goroutine returned before Close finished")
		default:
		}
		close(socket.release)
		<-returned
		<-done
	})
}

func TestHTTPShutdownJoinsHandlers(t *testing.T) {
	setDecoyModel(t, "", "", "")
	for _, mode := range []string{"stop", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			svc := &HTTPService{}
			blocked, release := make(chan struct{}), make(chan struct{})
			resume := sync.OnceFunc(func() { close(release) })
			events := make(chan string, 4)
			done, err := StartMonitored(ctx, svc, interactionTarget("http", 0), func(e protocol.Event) {
				if e.EventType == "web.request" {
					close(blocked)
					<-release
				}
				events <- e.EventType
			})
			if err != nil {
				t.Fatal(err)
			}
			defer svc.Stop()
			defer resume()
			clientDone := make(chan struct{})
			go func() {
				defer close(clientDone)
				resp, err := webTemplateHTTPClient().Get("http://" + svc.listener.Addr().String() + "/status")
				if err == nil {
					resp.Body.Close()
				}
			}()
			select {
			case <-blocked:
			case <-time.After(time.Second):
				t.Fatal("request did not reach the sink")
			}
			stops := make(chan error, 4)
			if mode == "cancel" {
				cancel()
			} else {
				for range cap(stops) {
					go func() { stops <- svc.Stop() }()
				}
			}
			select {
			case <-clientDone:
			case <-time.After(time.Second):
				t.Fatal("shutdown waited for the sink before closing the client connection")
			}
			// Simulate an already accepted connection entering its handler late.
			w := httptest.NewRecorder()
			svc.server.Handler.ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
			if w.Code != http.StatusServiceUnavailable {
				t.Fatal("handler was admitted during shutdown")
			}
			select {
			case <-done:
				t.Fatal("monitor reported completion while sink was blocked")
			case <-stops:
				t.Fatal("Stop returned while sink was blocked")
			default:
			}
			resume()
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("shutdown did not finish after sink resumed")
			}
			if len(events) != 2 || <-events != "web.request" || <-events != protocol.AIInteractionCapability {
				t.Fatal("shutdown raced a handler still emitting events")
			}
			if mode == "stop" {
				for range cap(stops) {
					select {
					case err := <-stops:
						if err != nil {
							t.Fatal(err)
						}
					case <-time.After(time.Second):
						t.Fatal("concurrent Stop did not return")
					}
				}
			}
		})
	}
}
