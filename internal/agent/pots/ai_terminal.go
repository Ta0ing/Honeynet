package pots

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

const (
	terminalConnections = 32
	terminalWireLimit   = 256 << 10
	terminalLineLimit   = 256
	terminalTurnLimit   = 64
	terminalIdle        = time.Minute
)

// Limit the transport before SSH negotiation, including traffic outside the
// session channel. The separate context deadline cannot be renewed by reads.
type terminalConn struct {
	net.Conn
	reader io.Reader
}

func (c *terminalConn) Read(p []byte) (int, error) {
	if err := c.SetDeadline(time.Now().Add(terminalIdle)); err != nil {
		return 0, err
	}
	return c.reader.Read(p)
}

type terminalHandler func(context.Context, net.Conn, *terminalSession)

func startAITerminal(parent context.Context, l net.Listener, sink Sink, handle terminalHandler) func() {
	return startAITerminalWithOptions(parent, l, sink, false, handle)
}

func startAITerminalWithOptions(parent context.Context, l net.Listener, sink Sink, recordCommands bool, handle terminalHandler) func() {
	model := localDecoyModel(l.Addr().(*net.TCPAddr).Port)
	return startTerminalListener(parent, l, terminalConnections, func(ctx context.Context, conn net.Conn) {
		runTerminalConnectionWithOptions(ctx, conn, model, sink, recordCommands, handle)
	})
}

func startLegacyTerminal(parent context.Context, l net.Listener, handle func(net.Conn)) func() {
	return startTerminalListener(parent, l, 0, func(ctx context.Context, conn net.Conn) {
		stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
		defer stop()
		handle(conn)
	})
}

// A replacement listener must not be reported ready while connections owned
// by the previous mode can still emit events. Both modes cancel and join all
// accepted clients. Only the simulated terminal has an admission limit.
func startTerminalListener(parent context.Context, l net.Listener, limit int, handle func(context.Context, net.Conn)) func() {
	ctx, cancel := context.WithCancel(parent)
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		serveListener(ctx, l, func() {
			defer l.Close()
			var clients sync.WaitGroup
			defer clients.Wait()
			defer cancel()
			slots := make(chan struct{}, limit)
			for {
				conn, err := l.Accept()
				if err != nil {
					return
				}
				if limit > 0 {
					select {
					case slots <- struct{}{}:
					default:
						_ = conn.Close()
						continue
					}
				}
				clients.Go(func() {
					if limit > 0 {
						defer func() { <-slots }()
					}
					handle(ctx, conn)
				})
			}
		})
	}()
	return func() {
		cancel()
		<-stopped
	}
}

func runTerminalConnection(parent context.Context, conn net.Conn, model *decoyModel, sink Sink, handle terminalHandler) {
	runTerminalConnectionWithOptions(parent, conn, model, sink, false, handle)
}

func runTerminalConnectionWithOptions(parent context.Context, conn net.Conn, model *decoyModel, sink Sink, recordCommands bool, handle terminalHandler) {
	defer conn.Close()
	ctx, cancel := context.WithTimeout(parent, statusLifetime)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	src, dst := endpoint(conn.RemoteAddr()), endpoint(conn.LocalAddr())
	ip, _ := netip.ParseAddr(src.IP)
	s := &terminalSession{
		queue:          newStatusSession(ip),
		model:          model,
		src:            src,
		dst:            dst,
		sink:           sinkForConn(conn, sink),
		recordCommands: recordCommands,
	}
	s.queue.terminal = true
	handle(ctx, &terminalConn{conn, io.LimitReader(conn, terminalWireLimit)}, s)
}

// One shell or exec owns this state for the lifetime of one connection.
// Only the model budget is shared between connections on the same listener.
type terminalSession struct {
	queue          *statusSession
	model          *decoyModel
	src, dst       protocol.Endpoint
	sink           Sink
	reports        bool
	turn           int
	recordCommands bool
}

func (s *terminalSession) directory() string {
	if s.reports {
		return "/reports"
	}
	return "/"
}

// Match complete, literal inputs. No argument expansion, user-controlled
// paths, shell evaluation, or passthrough to either the model or evidence.
func (s *terminalSession) command(line string) (intent, text string) {
	switch strings.Trim(line, " \t") {
	case "":
		return "", ""
	case "help":
		return "help", "Report delivery: status, details, history\r\nNavigation: pwd, ls, cd reports, cd ..\r\nOther: whoami, id, exit\r\n"
	case "whoami", "id":
		return "identity", "report-reader\r\n"
	case "pwd":
		return "location", s.directory() + "\r\n"
	case "ls":
		if s.reports {
			return "list", "status  details  history\r\n"
		}
		return "list", "reports/\r\n"
	case "cd reports", "cd /reports":
		s.reports = true
		return "navigate", ""
	case "cd ..", "cd /", "cd":
		s.reports = false
		return "navigate", ""
	case "status":
		return "overview", ""
	case "details":
		return "details", ""
	case "history":
		return "history", ""
	case "exit", "logout":
		return "exit", "logout\r\n"
	default:
		return "unsupported", "Command unavailable. Type help.\r\n"
	}
}

func (s *terminalSession) reply(ctx context.Context, line string) (string, string) {
	if ctx.Err() != nil {
		return "", ""
	}
	intent, text := s.command(line)
	if intent == "" {
		return "", ""
	}
	source, reason := "local", "fixed"
	switch intent {
	case "overview", "details", "history":
		var v statusView
		v, source, reason = s.queue.next(ctx, s.model, intent, 1)
		text = fmt.Sprintf("Queue RD-%d | %s | delivered=%d queued=%d total=%d\r\n",
			v.Queue, v.Current.Status, v.Current.Processed, v.Current.Queued, v.Total)
		if intent == "details" {
			text += fmt.Sprintf("Previous interval: delivered=%d queued=%d\r\n", v.History[0].Processed, v.History[0].Queued)
		}
		if intent == "history" {
			for i, h := range v.History {
				text += fmt.Sprintf("Previous %d: %s delivered=%d queued=%d\r\n", i+1, h.Status, h.Processed, h.Queued)
			}
		}
		text += v.Note + "\r\n"
	}
	s.turn++
	evPayload := map[string]any{
		"interaction_id": s.queue.id, "step": s.turn, "turn": s.turn, "stage": "terminal", "page": 1,
		"intent": intent, "source": source, "reason": reason, "status": s.queue.last.Status,
	}
	if s.recordCommands {
		evPayload["command"] = safePreview(strings.TrimSpace(line), terminalLineLimit)
	}
	attachArtifacts(evPayload, "terminal", line)
	s.sink(protocol.NewEvent(protocol.AITerminalCapability, s.src, s.dst, evPayload, "session", "ai_terminal"))
	return intent, text
}

func (s *terminalSession) shell(ctx context.Context, ch io.ReadWriter, telnet bool) {
	greeting := "Report delivery | Read-only console | Type help\r\n"
	if telnet {
		// WILL ECHO suppresses client-side echo. Never echo received bytes.
		greeting = "\xff\xfb\x01\xff\xfb\x03\r\n" + greeting
	}
	prompt := func() string { return "reports:" + s.directory() + "$ " }
	if _, err := io.WriteString(ch, greeting+prompt()); err != nil {
		return
	}
	input := terminalInput{reader: bufio.NewReaderSize(ch, terminalLineLimit), telnet: telnet}
	for n := 1; n <= terminalTurnLimit; n++ {
		line, ok := input.readLine()
		if !ok || ctx.Err() != nil {
			return
		}
		intent, text := s.reply(ctx, line)
		finished := intent == "exit" || n == terminalTurnLimit
		if !finished {
			text += prompt()
		}
		if _, err := io.WriteString(ch, text); err != nil || finished {
			return
		}
	}
}

type terminalInput struct {
	reader  *bufio.Reader
	telnet  bool
	afterCR bool
}

// SSH PTYs commonly send CR alone. Accept CRLF without treating LF as a
// second line, even if it arrives in a later packet. Fail closed on overflow.
func (in *terminalInput) readLine() (string, bool) {
	var line [terminalLineLimit]byte
	n := 0
	for {
		b, err := in.reader.ReadByte()
		if err != nil {
			return "", false
		}
		if in.telnet && b == 255 {
			// Only negotiate WILL/WONT/DO/DONT before a line. No subnegotiation.
			op, err := in.reader.ReadByte()
			if n != 0 || err != nil || op < 251 || op > 254 {
				return "", false
			}
			if _, err := in.reader.ReadByte(); err != nil {
				return "", false
			}
			continue
		}
		if in.afterCR {
			in.afterCR = false
			if b == '\n' || in.telnet && b == 0 {
				continue
			}
		}
		if b == '\r' || b == '\n' {
			in.afterCR = b == '\r'
			return string(line[:n]), true
		}
		if n == len(line) {
			return "", false
		}
		line[n] = b
		n++
	}
}
