package pots

import (
	"context"
	"io"
	"net"
	"net/http"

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
	stop := context.AfterFunc(ctx, func() { _ = socket.Close() })
	defer stop()
	if done, ok := ctx.Value(listenerDoneKey{}).(chan struct{}); ok {
		defer close(done)
	}
	serve()
}

func serveHTTP(ctx context.Context, listener net.Listener, server *http.Server) {
	serveListener(ctx, listener, func() { _ = server.Serve(listener) })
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
