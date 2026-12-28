package pots

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

type POP3Service struct {
	listener    net.Listener
	once        sync.Once
	secure      bool
	tlsProvider TLSProvider
	fqdn        string
	domain      string
	seed        string
	pid         int
}

func (s *POP3Service) Start(ctx context.Context, target protocol.PotTarget, sink Sink) error {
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
	s.listener = listener
	s.seed = personaSeedFromConfig(fmt.Sprintf("pop3|%s|%s|%d", target.ID, target.Name, target.Port), target.Config)
	s.fqdn = resolveMailFQDN(s.seed, target.Config, "pop")
	if _, dom, ok := strings.Cut(s.fqdn, "."); ok && dom != "" {
		s.domain = dom
	} else {
		s.domain = "corp.internal"
	}
	s.pid = 1000 + int(personaSeedUint64(s.seed, "pop3-pid")%28000)
	go acceptLoop(ctx, listener, func(conn net.Conn) { s.handle(conn, sinkForConn(conn, sink)) })
	return nil
}

func (s *POP3Service) Stop() error {
	if s.listener == nil {
		return nil
	}
	var err error
	s.once.Do(func() { err = s.listener.Close() })
	return err
}

func (s *POP3Service) handle(conn net.Conn, sink Sink) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Minute))
	reader := bufio.NewReader(io.LimitReader(conn, 128<<10))
	src, dst := endpoint(conn.RemoteAddr()), endpoint(conn.LocalAddr())
	fqdn := s.fqdn
	if fqdn == "" {
		fqdn = resolveMailFQDN("default-pop3", nil, "pop")
	}
	domain := s.domain
	if domain == "" {
		domain = "corp.internal"
	}
	pid := s.pid
	if pid == 0 {
		pid = 4821
	}
	seed := s.seed
	if seed == "" {
		seed = "default-pop3"
	}
	apopID := fmt.Sprintf("<%d.%d@%s>", pid, time.Now().Unix(), fqdn)
	_, _ = io.WriteString(conn, "+OK "+fqdn+" POP3 server ready "+apopID+"\r\n")
	username := ""
	authenticated := false
	uidl1 := strings.ToUpper(personaSeedHex(seed, "pop3-uidl-1", 8))
	uidl2 := strings.ToUpper(personaSeedHex(seed, "pop3-uidl-2", 8))
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		command, argument, _ := strings.Cut(line, " ")
		command = strings.ToUpper(command)
		argument = strings.TrimSpace(argument)
		eventArgument := argument
		if command == "PASS" || command == "AUTH" {
			eventArgument = "***"
		}
		sink(protocol.NewEvent("pop3.command", src, dst, map[string]any{"command": command, "argument": eventArgument}, "mail", "session"))
		switch command {
		case "CAPA":
			_, _ = io.WriteString(conn, "+OK Capability list follows\r\nUSER\r\nSASL PLAIN\r\nUIDL\r\nTOP\r\n.\r\n")
		case "USER":
			username = argument
			_, _ = io.WriteString(conn, "+OK Password required\r\n")
		case "PASS":
			sink(protocol.NewEvent("pop3.credential", src, dst, map[string]any{"username": username, "password": argument, "mechanism": "USER/PASS"}, "credential"))
			time.Sleep(capJitterDuration(15))
			authenticated = true
			_, _ = io.WriteString(conn, "+OK Mailbox locked and ready\r\n")
		case "APOP":
			user, digest, _ := strings.Cut(argument, " ")
			sink(protocol.NewEvent("pop3.authentication", src, dst, map[string]any{"username": user, "digest": strings.TrimSpace(digest), "mechanism": "APOP"}, "credential"))
			time.Sleep(capJitterDuration(15))
			authenticated = true
			_, _ = io.WriteString(conn, "+OK Mailbox locked and ready\r\n")
		case "AUTH":
			mechanism, initial, _ := strings.Cut(argument, " ")
			if strings.EqualFold(mechanism, "PLAIN") {
				if initial == "" {
					_, _ = io.WriteString(conn, "+ \r\n")
					initial, _ = reader.ReadString('\n')
					initial = strings.TrimSpace(initial)
				}
				decoded, _ := base64.StdEncoding.DecodeString(initial)
				parts := strings.Split(string(decoded), "\x00")
				user, password := "", ""
				if len(parts) >= 3 {
					user, password = parts[len(parts)-2], parts[len(parts)-1]
				}
				sink(protocol.NewEvent("pop3.credential", src, dst, map[string]any{"username": user, "password": password, "mechanism": "PLAIN"}, "credential"))
				time.Sleep(capJitterDuration(15))
				authenticated = true
				_, _ = io.WriteString(conn, "+OK Authentication successful\r\n")
			} else {
				_, _ = io.WriteString(conn, "-ERR Unsupported authentication mechanism\r\n")
			}
		case "STAT":
			if !authenticated {
				_, _ = io.WriteString(conn, "-ERR Authenticate first\r\n")
				continue
			}
			_, _ = io.WriteString(conn, "+OK 2 640\r\n")
		case "LIST":
			if !authenticated {
				_, _ = io.WriteString(conn, "-ERR Authenticate first\r\n")
				continue
			}
			_, _ = io.WriteString(conn, "+OK 2 messages\r\n1 320\r\n2 320\r\n.\r\n")
		case "UIDL":
			if !authenticated {
				_, _ = io.WriteString(conn, "-ERR Authenticate first\r\n")
				continue
			}
			_, _ = io.WriteString(conn, "+OK\r\n1 "+uidl1+"\r\n2 "+uidl2+"\r\n.\r\n")
		case "RETR", "TOP":
			if !authenticated {
				_, _ = io.WriteString(conn, "-ERR Authenticate first\r\n")
				continue
			}
			_, _ = io.WriteString(conn, "+OK 160 octets\r\nFrom: ops@"+domain+"\r\nTo: staff@"+domain+"\r\nSubject: System maintenance window\r\n\r\nScheduled maintenance starts Sunday 02:00 UTC.\r\n.\r\n")
		case "DELE", "RSET":
			if !authenticated {
				_, _ = io.WriteString(conn, "-ERR Authenticate first\r\n")
				continue
			}
			_, _ = io.WriteString(conn, "+OK\r\n")
		case "NOOP":
			_, _ = io.WriteString(conn, "+OK\r\n")
		case "QUIT":
			_, _ = io.WriteString(conn, "+OK "+fqdn+" signing off\r\n")
			return
		default:
			_, _ = io.WriteString(conn, "-ERR Unknown command\r\n")
		}
	}
}
