package pots

import (
	"context"
	"io"
	"log"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

type listenerDoneKey struct{}

// StartMonitored reports the lifetime of the serving loop. It never sends
// probes to a pot, which would generate synthetic security events.
func StartMonitored(ctx context.Context, service Service, target protocol.PotTarget, sink Sink) (<-chan struct{}, error) {
	if err := validateAIInteraction(target); err != nil {
		return nil, err
	}
	done := make(chan struct{})
	err := service.Start(context.WithValue(ctx, listenerDoneKey{}, done), target, sink)
	return done, err
}

func serveListener(ctx context.Context, socket io.Closer, serve func()) {
	closed := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = socket.Close()
		close(closed)
	})
	defer func() {
		// Accept can return before Close releases the port. If cancellation
		// started the callback, join it before signaling either kind of caller.
		if !stop() {
			<-closed
		}
		if done, ok := ctx.Value(listenerDoneKey{}).(chan struct{}); ok {
			close(done)
		}
	}()
	serve()
}

type httpListener struct {
	listener net.Listener
	server   *http.Server
	stop     func() error
	traction *tractionResolver
}

// All HTTP collectors must cancel the request context before interrupting
// body reads. Closing only the listening socket leaves accepted clients alive.
func (s *httpListener) startHTTP(ctx context.Context, listener net.Listener, handler http.Handler, limit int64) {
	base, cancel := context.WithCancel(ctx)
	var mu sync.Mutex
	var active sync.WaitGroup
	stopping := false
	stopAccepting := func() {
		mu.Lock()
		stopping = true
		mu.Unlock()
		cancel()
	}
	resolver := s.traction
	// A connection may have been accepted before shutdown without having
	// entered the handler yet. Serialize admission with the last possible Add.
	guarded := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		if stopping || base.Err() != nil {
			mu.Unlock()
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		active.Add(1)
		mu.Unlock()
		defer active.Done()
		if r.ContentLength > limit && limit > 0 {
			body := "<html><head><title>413 Request Entity Too Large</title></head><body><center><h1>413 Request Entity Too Large</h1></center></body></html>"
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			_, _ = io.WriteString(w, body)
			return
		}
		if limit > 0 {
			r.Body = http.MaxBytesReader(w, r.Body, limit)
		}
		r, _ = resolver.resolveHTTP(r)
		handler.ServeHTTP(w, r)
	})
	server := &http.Server{
		Handler:           guarded,
		ErrorLog:          log.New(io.Discard, "", 0),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    64 << 10,
		BaseContext:       func(net.Listener) context.Context { return base },
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			ctx = context.WithValue(ctx, localAddressKey{}, c.LocalAddr())
			if attr, ok := extractConnAttribution(c); ok {
				ctx = context.WithValue(ctx, connAttributionKey{}, attr)
			}
			if fpSrc := extractClientFPSource(c); fpSrc != nil {
				ctx = context.WithValue(ctx, connClientFPSourceKey{}, fpSrc)
			}
			return ctx
		},
	}
	done := make(chan struct{})
	var closeErr error
	s.listener, s.server = listener, server
	s.stop = func() error {
		stopAccepting()
		<-done
		return closeErr
	}
	go func() {
		defer close(done)
		// Cancellation closes the listening socket first. Only the serving
		// goroutine closes active connections, then joins in-flight sinks
		// before either Stop or StartMonitored can signal completion.
		serveListener(base, listener, func() {
			_ = server.Serve(listener)
			stopAccepting()
			closeErr = server.Close()
			active.Wait()
		})
	}()
}

func (s *httpListener) Stop() error {
	if s.stop == nil {
		return nil
	}
	return s.stop()
}

func acceptLoop(ctx context.Context, listener net.Listener, handler func(net.Conn)) {
	serveListener(ctx, listener, func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go handler(conn)
		}
	})
}
