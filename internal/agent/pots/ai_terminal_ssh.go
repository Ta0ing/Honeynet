package pots

import (
	"context"
	"io"
	"net"
	"sync"
	"unicode/utf8"

	gossh "golang.org/x/crypto/ssh"
)

// Keep draining requests and channel opens while the console reads input or
// waits for a sample. At most one session and one shell or exec can run.
func serveTerminalSSH(ctx context.Context, raw net.Conn, config *gossh.ServerConfig, session *terminalSession) {
	server, channels, global, err := gossh.NewServerConn(raw, config)
	if err != nil {
		return
	}
	defer server.Close()
	var workers sync.WaitGroup
	workers.Go(func() { gossh.DiscardRequests(global) })
	accepted := false
	for next := range channels {
		if accepted || next.ChannelType() != "session" || len(next.ExtraData()) != 0 {
			_ = next.Reject(gossh.Prohibited, "Unsupported channel")
			continue
		}
		ch, requests, err := next.Accept()
		if err != nil {
			_ = server.Close()
			continue
		}
		accepted = true
		workers.Go(func() {
			defer server.Close()
			session.sshRequests(ctx, server, ch, requests)
		})
	}
	workers.Wait()
}

func (s *terminalSession) sshRequests(ctx context.Context, server *gossh.ServerConn, ch gossh.Channel, requests <-chan *gossh.Request) {
	for req := range requests {
		if req.Type == "pty-req" || req.Type == "window-change" {
			// No real PTY is allocated. Ignore terminal names and modes.
			_ = req.Reply(len(req.Payload) <= 1024, nil)
			continue
		}
		var command struct{ Value string }
		shell := req.Type == "shell" && len(req.Payload) == 0
		exec := req.Type == "exec" && len(req.Payload) <= terminalLineLimit+4 &&
			gossh.Unmarshal(req.Payload, &command) == nil && utf8.ValidString(command.Value)
		if !shell && !exec {
			_ = req.Reply(false, nil)
			continue
		}
		if req.Reply(true, nil) != nil {
			_ = server.Close()
			gossh.DiscardRequests(requests)
			return
		}
		channelCtx, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer server.Close()
			defer ch.Close()
			var code uint32
			if shell {
				s.shell(channelCtx, ch, false)
			} else {
				intent, output := s.reply(channelCtx, command.Value)
				if intent == "unsupported" {
					code = 127
				}
				_, _ = io.WriteString(ch, output)
			}
			_, _ = ch.SendRequest("exit-status", false, gossh.Marshal(struct{ Status uint32 }{code}))
		}()
		gossh.DiscardRequests(requests)
		cancel()
		<-done
		return
	}
}
