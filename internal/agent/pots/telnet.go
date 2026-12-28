package pots

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

type TelnetService struct {
	listener     net.Listener
	stopTerminal func()
	sandbox      *EphemeralSandbox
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
		recordCmds := target.Config["ai_terminal_record_commands"] == true || target.Config["record_commands"] == true
		s.stopTerminal = startAITerminalWithOptions(ctx, listener, sink, recordCmds, func(ctx context.Context, conn net.Conn, session *terminalSession) {
			session.shell(ctx, conn, true)
		})
		return nil
	}
	stateful := true
	if raw, ok := target.Config["stateful_sandbox"].(bool); ok {
		stateful = raw
	}
	if stateful {
		s.sandbox = newShellSandbox()
	} else {
		s.sandbox = nil
	}
	seed := personaSeedFromConfig(fmt.Sprintf("telnet|%s|%s|%d", target.ID, target.Name, target.Port), target.Config)
	hostname := sanitizeShellToken(configString(target.Config, "hostname", ""), personaHostnameFromPool(seed, "telnet-host", []string{"gw", "edge", "srv", "node"}))
	bannerHint := configString(target.Config, "ssh_banner", "")
	s.stopTerminal = startLegacyTerminal(ctx, listener, func(conn net.Conn) {
		s.handle(conn, hostname, bannerHint, seed, sinkForConn(conn, sink))
	})
	return nil
}

func (s *TelnetService) Stop() error {
	if s.stopTerminal != nil {
		s.stopTerminal()
	}
	return nil
}

func (s *TelnetService) handle(conn net.Conn, hostname, bannerHint, seed string, sink Sink) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Minute))
	reader := bufio.NewReader(io.LimitReader(conn, 64<<10))
	distro := resolveSSHDistroPersonaForHost(bannerHint, hostname, seed)
	osLabel := "Ubuntu 22.04.4 LTS"
	for _, line := range strings.Split(distro.OSRelease, "\n") {
		if val, ok := strings.CutPrefix(strings.TrimSpace(line), "PRETTY_NAME="); ok {
			trimmed := strings.Trim(strings.TrimSpace(val), `"`)
			if trimmed != "" {
				osLabel = trimmed
			}
			break
		}
	}
	_, _ = io.WriteString(conn, "\xff\xfb\x01\xff\xfb\x03\r\n"+osLabel+" "+hostname+"\r\nlogin: ")
	src, dst := endpoint(conn.RemoteAddr()), endpoint(conn.LocalAddr())
	accepted := false
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			time.Sleep(capJitterDuration(20))
			_, _ = io.WriteString(conn, "\r\nLogin incorrect\r\nlogin: ")
		}
		user, err := readLine(reader)
		if err != nil {
			return
		}
		_, _ = io.WriteString(conn, "Password: ")
		password, err := readLine(reader)
		if err != nil {
			return
		}
		accepted = !isObviousHoneypotProbeCredential(user, password)
		if user != "" || password != "" {
			credPayload := map[string]any{"username": user, "password": password, "accepted": accepted}
			attachAuthAttempt(credPayload, "telnet", "password", user, password, nil)
			sink(protocol.NewEvent("telnet.credential", src, dst, credPayload, "credential"))
		}
		if accepted {
			sb := s.sandbox
			// Partitioned per source IP by EphemeralSandbox; allocate an isolated
			// sandbox when stateless or when peer IP is empty so sessions never collide.
			if sb == nil || strings.TrimSpace(src.IP) == "" {
				sb = newShellSandbox()
			}
			vfs := newVirtualShellSessionWithSeed(user, hostname, bannerHint, seed, sb, src, dst)
			_, _ = io.WriteString(conn, "\r\nWelcome to "+osLabel+"\r\n"+vfs.prompt())
			for range 128 {
				command, err := readLine(reader)
				if err != nil {
					return
				}
				command = strings.TrimSpace(command)
				if command == "" {
					_, _ = io.WriteString(conn, vfs.prompt())
					continue
				}
				cmdPayload := map[string]any{"command": command}
				attachArtifacts(cmdPayload, "telnet", command)
				sink(protocol.NewEvent("telnet.command", src, dst, cmdPayload, "session"))

				out, _, shouldExit := vfs.ExecuteLine(command)
				if out != "" {
					_, _ = io.WriteString(conn, out)
				}
				if shouldExit {
					return
				}
				_, _ = io.WriteString(conn, vfs.prompt())
			}
			return
		}
	}
	_, _ = io.WriteString(conn, "\r\nLogin incorrect\r\n")
}

func readLine(reader *bufio.Reader) (string, error) {
	const maxTelnetLineBytes = 4096
	const (
		telnetIAC  byte = 0xff
		telnetSE   byte = 0xf0
		telnetSB   byte = 0xfa
		telnetWILL byte = 0xfb
		telnetWONT byte = 0xfc
		telnetDO   byte = 0xfd
		telnetDONT byte = 0xfe
	)
	clean := make([]byte, 0, 64)
	inSubneg := false
	seenIACInSubneg := false
	for {
		b, err := reader.ReadByte()
		if err != nil {
			return strings.TrimSpace(strings.Trim(string(clean), "\x00\r\n")), err
		}
		if inSubneg {
			if seenIACInSubneg {
				seenIACInSubneg = false
				if b == telnetSE {
					inSubneg = false
				} else if b == telnetIAC {
					// Escaped 0xff byte inside subnegotiation payload.
				}
				continue
			}
			if b == telnetIAC {
				seenIACInSubneg = true
			}
			continue
		}
		if b == telnetIAC {
			cmd, cmdErr := reader.ReadByte()
			if cmdErr != nil {
				return strings.TrimSpace(strings.Trim(string(clean), "\x00\r\n")), cmdErr
			}
			switch cmd {
			case telnetSB:
				inSubneg = true
				seenIACInSubneg = false
			case telnetWILL, telnetWONT, telnetDO, telnetDONT:
				// Discard the option byte for 3-byte negotiation commands.
				if _, optErr := reader.ReadByte(); optErr != nil {
					return strings.TrimSpace(strings.Trim(string(clean), "\x00\r\n")), optErr
				}
			case telnetIAC:
				if len(clean) < maxTelnetLineBytes {
					clean = append(clean, telnetIAC)
				}
			default:
				// Ignore other 2-byte Telnet IAC commands (e.g. NOP, AYT, GA).
			}
			continue
		}
		if b == '\n' {
			return strings.TrimSpace(strings.Trim(string(clean), "\x00\r\n")), nil
		}
		if len(clean) < maxTelnetLineBytes {
			clean = append(clean, b)
		}
	}
}
