package pots

import (
	"bufio"
	"context"
	"io"
	"net"
	"strings"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

type TelnetService struct {
	listener     net.Listener
	stopTerminal func()
}

func (s *TelnetService) Start(ctx context.Context, target protocol.PotTarget, sink Sink) error {
	if err := validateAIInteraction(target); err != nil {
		return err
	}
	listener, err := listenTCP(ctx, target)
	if err != nil {
		return err
	}
	s.listener = listener
	if target.Config["ai_terminal"] == true {
		s.stopTerminal = startAITerminal(ctx, listener, sink, func(ctx context.Context, conn net.Conn, session *terminalSession) {
			session.shell(ctx, conn, true)
		})
		return nil
	}
	s.stopTerminal = startLegacyTerminal(ctx, listener, func(conn net.Conn) { s.handle(conn, sinkForConn(conn, sink)) })
	return nil
}
func (s *TelnetService) Stop() error {
	if s.stopTerminal != nil {
		s.stopTerminal()
	}
	return nil
}
func (s *TelnetService) handle(conn net.Conn, sink Sink) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Minute))
	reader := bufio.NewReader(io.LimitReader(conn, 64<<10))
	_, _ = io.WriteString(conn, "\xff\xfb\x01\xff\xfb\x03\r\nUbuntu 22.04 LTS\r\nlogin: ")
	user, err := readLine(reader)
	if err != nil {
		return
	}
	_, _ = io.WriteString(conn, "Password: ")
	password, err := readLine(reader)
	if err != nil {
		return
	}
	src, dst := endpoint(conn.RemoteAddr()), endpoint(conn.LocalAddr())
	if user != "" || password != "" {
		credPayload := map[string]any{"username": user, "password": password}
		attachAuthAttempt(credPayload, "telnet", "password", user, password, nil)
		sink(protocol.NewEvent("telnet.credential", src, dst, credPayload, "credential"))
	}
	_, _ = io.WriteString(conn, "\r\nWelcome to Ubuntu 22.04 LTS\r\n$ ")
	for {
		command, err := readLine(reader)
		if err != nil {
			return
		}
		command = strings.TrimSpace(command)
		if command == "" {
			_, _ = io.WriteString(conn, "$ ")
			continue
		}
		cmdPayload := map[string]any{"command": command}
		attachArtifacts(cmdPayload, "telnet", command)
		sink(protocol.NewEvent("telnet.command", src, dst, cmdPayload, "session"))
		switch command {
		case "exit", "logout":
			_, _ = io.WriteString(conn, "logout\r\n")
			return
		case "id":
			_, _ = io.WriteString(conn, "uid=1000(admin) gid=1000(admin) groups=1000(admin)\r\n")
		case "whoami":
			_, _ = io.WriteString(conn, "admin\r\n")
		case "uname -a":
			_, _ = io.WriteString(conn, "Linux server 5.15.0-91-generic #101-Ubuntu SMP x86_64 GNU/Linux\r\n")
		default:
			_, _ = io.WriteString(conn, "-bash: "+command+": command not found\r\n")
		}
		_, _ = io.WriteString(conn, "$ ")
	}
}
func readLine(reader *bufio.Reader) (string, error) {
	line, err := reader.ReadString('\n')
	return strings.TrimSpace(strings.Trim(line, "\x00\r\n")), err
}
