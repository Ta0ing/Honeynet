package pots

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
	gossh "golang.org/x/crypto/ssh"
)

type SSHService struct {
	listener     net.Listener
	stopTerminal func()
}

func (s *SSHService) Start(ctx context.Context, target protocol.PotTarget, sink Sink) error {
	if err := validateAIInteraction(target); err != nil {
		return err
	}
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	signer, err := gossh.NewSignerFromKey(privateKey)
	if err != nil {
		return err
	}
	serverVersion, err := validateSSHBanner(configString(target.Config, "ssh_banner", ""))
	if err != nil {
		return err
	}
	config := &gossh.ServerConfig{ServerVersion: serverVersion}
	if target.Config["ai_terminal"] == true {
		// The isolated report console never requests credentials.
		config.NoClientAuth = true
	} else {
		config.PasswordCallback = func(meta gossh.ConnMetadata, password []byte) (*gossh.Permissions, error) {
			payload := map[string]any{"username": meta.User(), "password": string(password)}
			attachAuthAttempt(payload, "ssh", "password", meta.User(), string(password), nil)
			sink(protocol.NewEvent("ssh.credential", endpoint(meta.RemoteAddr()), endpoint(meta.LocalAddr()), payload, "credential"))
			return nil, nil
		}
		config.PublicKeyCallback = func(meta gossh.ConnMetadata, key gossh.PublicKey) (*gossh.Permissions, error) {
			fp := gossh.FingerprintSHA256(key)
			payload := map[string]any{"username": meta.User(), "ssh_key_fp": fp, "key_type": key.Type()}
			attachAuthAttempt(payload, "ssh", "publickey", meta.User(), "", map[string]any{"ssh_key_fp": fp, "key_type": key.Type()})
			sink(protocol.NewEvent("ssh.credential", endpoint(meta.RemoteAddr()), endpoint(meta.LocalAddr()), payload, "credential"))
			return nil, errors.New("public key authentication rejected")
		}
	}
	config.AddHostKey(signer)
	listener, err := listenTCP(ctx, target)
	if err != nil {
		return err
	}
	s.listener = listener
	if config.NoClientAuth {
		s.stopTerminal = startAITerminal(ctx, listener, sink, func(ctx context.Context, conn net.Conn, session *terminalSession) {
			serveTerminalSSH(ctx, conn, config, session)
		})
		return nil
	}
	s.stopTerminal = startLegacyTerminal(ctx, listener, func(conn net.Conn) { s.handle(conn, config, sink) })
	return nil
}
func (s *SSHService) Stop() error {
	if s.stopTerminal != nil {
		s.stopTerminal()
	}
	return nil
}
func (s *SSHService) handle(raw net.Conn, config *gossh.ServerConfig, sink Sink) {
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(5 * time.Minute))
	connSink := sinkForConn(raw, sink)
	connCfg := *config
	if !connCfg.NoClientAuth {
		connCfg.PasswordCallback = func(meta gossh.ConnMetadata, password []byte) (*gossh.Permissions, error) {
			payload := map[string]any{"username": meta.User(), "password": string(password)}
			attachAuthAttempt(payload, "ssh", "password", meta.User(), string(password), nil)
			connSink(protocol.NewEvent("ssh.credential", endpoint(meta.RemoteAddr()), endpoint(meta.LocalAddr()), payload, "credential"))
			return nil, nil
		}
		connCfg.PublicKeyCallback = func(meta gossh.ConnMetadata, key gossh.PublicKey) (*gossh.Permissions, error) {
			fp := gossh.FingerprintSHA256(key)
			payload := map[string]any{"username": meta.User(), "ssh_key_fp": fp, "key_type": key.Type()}
			attachAuthAttempt(payload, "ssh", "publickey", meta.User(), "", map[string]any{"ssh_key_fp": fp, "key_type": key.Type()})
			connSink(protocol.NewEvent("ssh.credential", endpoint(meta.RemoteAddr()), endpoint(meta.LocalAddr()), payload, "credential"))
			return nil, errors.New("public key authentication rejected")
		}
	}
	serverConn, channels, requests, err := gossh.NewServerConn(raw, &connCfg)
	if err != nil {
		return
	}
	defer serverConn.Close()
	var workers sync.WaitGroup
	workers.Go(func() { gossh.DiscardRequests(requests) })
	src, dst := endpoint(serverConn.RemoteAddr()), endpoint(serverConn.LocalAddr())
	connSink(protocol.NewEvent("ssh.session", src, dst, map[string]any{"username": serverConn.User(), "client_version": string(serverConn.ClientVersion())}, "session"))
	for newChannel := range channels {
		if newChannel.ChannelType() != "session" {
			_ = newChannel.Reject(gossh.UnknownChannelType, "unsupported channel")
			continue
		}
		channel, reqs, err := newChannel.Accept()
		if err != nil {
			continue
		}
		workers.Go(func() { s.handleChannel(channel, reqs, src, dst, connSink) })
	}
	workers.Wait()
}
func (s *SSHService) handleChannel(channel gossh.Channel, requests <-chan *gossh.Request, src, dst protocol.Endpoint, sink Sink) {
	var drain sync.WaitGroup
	defer drain.Wait()
	defer channel.Close()
	for req := range requests {
		if req.Type == "shell" || req.Type == "exec" {
			// Keep the SSH multiplexer free to deliver EOF on shutdown even
			// if a client keeps sending requests after starting its command.
			drain.Go(func() {
				for range requests {
					// Preserve the legacy behavior of ignoring subsequent requests.
				}
			})
		}
		switch req.Type {
		case "pty-req", "window-change":
			req.Reply(true, nil)
		case "shell":
			req.Reply(true, nil)
			s.shell(channel, src, dst, sink)
			return
		case "exec":
			var command struct{ Value string }
			_ = gossh.Unmarshal(req.Payload, &command)
			req.Reply(true, nil)
			cmdPayload := map[string]any{"command": command.Value}
			attachArtifacts(cmdPayload, "ssh", command.Value)
			sink(protocol.NewEvent("ssh.command", src, dst, cmdPayload, "session"))
			_, _ = io.WriteString(channel, commandOutput(command.Value))
			_, _ = channel.SendRequest("exit-status", false, gossh.Marshal(struct{ Status uint32 }{0}))
			return
		default:
			req.Reply(false, nil)
		}
	}
}
func (s *SSHService) shell(channel gossh.Channel, src, dst protocol.Endpoint, sink Sink) {
	_, _ = io.WriteString(channel, "Welcome to Ubuntu 22.04.3 LTS\r\n\r\nadmin@server:~$ ")
	scanner := bufio.NewScanner(io.LimitReader(channel, 1<<20))
	for scanner.Scan() {
		command := strings.TrimSpace(scanner.Text())
		if command == "" {
			_, _ = io.WriteString(channel, "admin@server:~$ ")
			continue
		}
		cmdPayload := map[string]any{"command": command}
		attachArtifacts(cmdPayload, "ssh", command)
		sink(protocol.NewEvent("ssh.command", src, dst, cmdPayload, "session"))
		if command == "exit" || command == "logout" {
			_, _ = io.WriteString(channel, "logout\r\n")
			return
		}
		_, _ = io.WriteString(channel, commandOutput(command))
		_, _ = io.WriteString(channel, "admin@server:~$ ")
	}
}
func commandOutput(command string) string {
	command = strings.TrimSpace(command)
	if command == "" {
		return ""
	}
	switch command {
	case "id":
		return "uid=1000(admin) gid=1000(admin) groups=1000(admin),27(sudo)\r\n"
	case "whoami":
		return "admin\r\n"
	case "pwd":
		return "/home/admin\r\n"
	case "ls", "ls -la":
		return "total 32\r\ndrwxr-xr-x 4 admin admin 4096 Jan 12 09:32 .\r\n-rw-r--r-- 1 admin admin  220 Jan  6  2022 .bash_logout\r\ndrwxr-xr-x 2 admin admin 4096 Jan 12 09:31 backups\r\n"
	case "uname -a":
		return "Linux server 5.15.0-91-generic #101-Ubuntu SMP x86_64 GNU/Linux\r\n"
	case "cat /etc/os-release":
		return "PRETTY_NAME=\"Ubuntu 22.04.3 LTS\"\r\nNAME=\"Ubuntu\"\r\nVERSION_ID=\"22.04\"\r\n"
	default:
		return fmt.Sprintf("-bash: %s: command not found\r\n", strings.Fields(command)[0])
	}
}

const defaultSSHBanner = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"

// validateSSHBanner validates an optional Config["ssh_banner"] value according
// to RFC 4253 section 4.2: must begin with "SSH-2.0-", contain printable ASCII
// only (0x20..0x7E, rejecting CR/LF injection), and fit within 253 bytes.
func validateSSHBanner(raw string) (string, error) {
	if raw == "" {
		return defaultSSHBanner, nil
	}
	if len(raw) > 253 || !strings.HasPrefix(raw, "SSH-2.0-") || len(raw) == len("SSH-2.0-") {
		return "", fmt.Errorf("invalid ssh_banner: must start with SSH-2.0- and be at most 253 printable ASCII bytes")
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 || raw[i] > 0x7e {
			return "", fmt.Errorf("invalid ssh_banner: contains non-printable or newline character")
		}
	}
	return raw, nil
}
