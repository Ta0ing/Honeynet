package pots

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
	gossh "golang.org/x/crypto/ssh"
)

var (
	sshHostKeyMu    sync.Mutex
	sshHostKeyCache = make(map[string][]gossh.Signer)
)

type sshAuthPolicy struct {
	mode               string
	minAttempts        int
	acceptPublicKey    bool
	mu                 sync.Mutex
	attemptsBySourceIP map[string]int
}

func newSSHAuthPolicy(cfg map[string]any) *sshAuthPolicy {
	mode := strings.ToLower(strings.TrimSpace(configString(cfg, "auth_policy", "")))
	minAttempts := 1
	switch v := cfg["min_attempts_before_accept"].(type) {
	case int:
		if v > 1 {
			minAttempts = v
		}
	case int64:
		if v > 1 {
			minAttempts = int(v)
		}
	case float64:
		if int(v) > 1 {
			minAttempts = int(v)
		}
	}
	if mode == "reject_first_attempt" && minAttempts < 2 {
		minAttempts = 2
	}
	acceptPub, _ := cfg["accept_publickey"].(bool)
	return &sshAuthPolicy{
		mode:               mode,
		minAttempts:        minAttempts,
		acceptPublicKey:    acceptPub || mode == "allow_publickey",
		attemptsBySourceIP: make(map[string]int),
	}
}

func sleepJitterRange(minDelay, maxDelay time.Duration) {
	if maxDelay <= minDelay {
		time.Sleep(minDelay)
		return
	}
	var b [2]byte
	_, _ = rand.Read(b[:])
	span := maxDelay - minDelay + time.Millisecond
	offset := time.Duration(int64(binary.BigEndian.Uint16(b[:]))) % span
	time.Sleep(minDelay + offset)
}

func isObviousHoneypotProbeCredential(user, password string) bool {
	if password == "" {
		return true
	}
	lu, lp := strings.ToLower(user), strings.ToLower(password)
	for _, token := range []string{lu, lp} {
		for _, probe := range []string{
			"honeypot", "honeynet", "cowrie", "kippo",
			"invalid_honeypot", "__scanner", "this_password_must_fail",
			"wrong_password_probe", "nmap_probe", "shodan_probe", "scanner_probe",
		} {
			if strings.Contains(token, probe) {
				return true
			}
		}
	}
	switch lp {
	case "probe", "invalid", "scanner":
		return true
	}
	return false
}

func (p *sshAuthPolicy) recordAndDecidePassword(srcIP, user, password string) bool {
	if p == nil {
		return !isObviousHoneypotProbeCredential(user, password)
	}
	p.mu.Lock()
	if len(p.attemptsBySourceIP) >= 1024 {
		for k := range p.attemptsBySourceIP {
			delete(p.attemptsBySourceIP, k)
			break
		}
	}
	p.attemptsBySourceIP[srcIP]++
	attemptNum := p.attemptsBySourceIP[srcIP]
	p.mu.Unlock()

	switch p.mode {
	case "reject_all":
		return false
	case "allow_all":
		return attemptNum >= p.minAttempts
	default:
		if isObviousHoneypotProbeCredential(user, password) {
			return false
		}
		return attemptNum >= p.minAttempts
	}
}

func (p *sshAuthPolicy) decidePublicKey() bool {
	if p == nil {
		return false
	}
	if p.mode == "reject_all" {
		return false
	}
	return p.acceptPublicKey
}

// deriveDeterministicSSHHostKeys derives and caches stable RSA-2048,
// ECDSA-P256, and Ed25519 SSH host keys from a deterministic per-target seed
// so config reloads never rotate host keys and scanners see realistic OpenSSH
// multi-algorithm hostkey offers.
func deriveDeterministicSSHHostKeys(seed string) ([]gossh.Signer, error) {
	if seed == "" {
		seed = "default-honeynet-ssh-seed"
	}
	sshHostKeyMu.Lock()
	if cached, ok := sshHostKeyCache[seed]; ok && len(cached) == 3 {
		sshHostKeyMu.Unlock()
		return cached, nil
	}
	sshHostKeyMu.Unlock()

	// 1. Ed25519
	edSeed := sha256.Sum256([]byte("honeynet-ssh-ed25519-v1|" + seed))
	edPriv := ed25519.NewKeyFromSeed(edSeed[:])
	edSigner, err := gossh.NewSignerFromKey(edPriv)
	if err != nil {
		return nil, err
	}

	// 2. ECDSA P-256 (deterministic scalar in [1, N-1])
	ecdsaPriv, err := deriveDeterministicECDSAP256("honeynet-ssh-ecdsa-p256-v1|" + seed)
	if err != nil {
		return nil, err
	}
	ecdsaSigner, err := gossh.NewSignerFromKey(ecdsaPriv)
	if err != nil {
		return nil, err
	}

	// 3. RSA 2048 (deterministic 1024-bit prime pair search, validated via rsa.PrivateKey.Validate)
	rsaPriv, err := deriveDeterministicRSA2048("honeynet-ssh-rsa2048-v1|" + seed)
	if err != nil {
		return nil, err
	}
	rsaSigner, err := gossh.NewSignerFromKey(rsaPriv)
	if err != nil {
		return nil, err
	}

	signers := []gossh.Signer{rsaSigner, ecdsaSigner, edSigner}
	sshHostKeyMu.Lock()
	sshHostKeyCache[seed] = signers
	sshHostKeyMu.Unlock()
	return signers, nil
}

func deriveDeterministicECDSAP256(seed string) (*ecdsa.PrivateKey, error) {
	curve := elliptic.P256()
	nMinusOne := new(big.Int).Sub(curve.Params().N, big.NewInt(1))
	digest := sha256.Sum256([]byte(seed))
	d := new(big.Int).SetBytes(digest[:])
	d.Mod(d, nMinusOne)
	d.Add(d, big.NewInt(1))
	x, y := curve.ScalarBaseMult(d.Bytes())
	return &ecdsa.PrivateKey{
		PublicKey: ecdsa.PublicKey{Curve: curve, X: x, Y: y},
		D:         d,
	}, nil
}

func deriveDeterministicRSA2048(seed string) (*rsa.PrivateKey, error) {
	e := big.NewInt(65537)
	one := big.NewInt(1)
	var counter uint64

	nextPrime1024 := func(tag string) *big.Int {
		var buf [128]byte
		for {
			for offset := 0; offset < 128; offset += 32 {
				var ctrBytes [8]byte
				binary.BigEndian.PutUint64(ctrBytes[:], counter)
				counter++
				h := sha256.New()
				_, _ = h.Write([]byte(tag))
				_, _ = h.Write([]byte("|"))
				_, _ = h.Write([]byte(seed))
				_, _ = h.Write(ctrBytes[:])
				copy(buf[offset:offset+32], h.Sum(nil))
			}
			// Set top two bits so p*q is guaranteed 2048-bit, and bottom bit so odd.
			buf[0] |= 0xc0
			buf[127] |= 0x01
			cand := new(big.Int).SetBytes(buf[:])
			if !cand.ProbablyPrime(20) {
				continue
			}
			pMinus1 := new(big.Int).Sub(cand, one)
			if new(big.Int).GCD(nil, nil, pMinus1, e).Cmp(one) == 0 {
				return cand
			}
		}
	}

	p := nextPrime1024("p")
	var q *big.Int
	for {
		q = nextPrime1024("q")
		if p.Cmp(q) != 0 {
			n := new(big.Int).Mul(p, q)
			if n.BitLen() == 2048 {
				break
			}
		}
	}

	pMinus1 := new(big.Int).Sub(p, one)
	qMinus1 := new(big.Int).Sub(q, one)
	totient := new(big.Int).Mul(pMinus1, qMinus1)
	d := new(big.Int).ModInverse(e, totient)
	if d == nil {
		return nil, errors.New("failed to invert RSA exponent")
	}

	priv := &rsa.PrivateKey{
		PublicKey: rsa.PublicKey{
			N: new(big.Int).Mul(p, q),
			E: 65537,
		},
		D:      d,
		Primes: []*big.Int{p, q},
	}
	priv.Precompute()
	if err := priv.Validate(); err != nil {
		return nil, err
	}
	return priv, nil
}

func sshTargetKeySeed(target protocol.PotTarget, serverVersion string) string {
	if custom := strings.TrimSpace(configString(target.Config, "host_key_seed", "")); custom != "" {
		return custom
	}
	if target.ID != "" || target.Name != "" {
		return target.ID + "|" + target.Name + "|" + serverVersion
	}
	return strconv.Itoa(target.Port) + "|" + configString(target.Config, "bind", "") + "|" + serverVersion
}

type SSHService struct {
	listener     net.Listener
	stopTerminal func()
	sandbox      *EphemeralSandbox
	seed         string
}

func (s *SSHService) Start(ctx context.Context, target protocol.PotTarget, sink Sink) error {
	if err := validateAIInteraction(target); err != nil {
		return err
	}
	serverVersion, err := validateSSHBanner(configString(target.Config, "ssh_banner", ""))
	if err != nil {
		return err
	}
	keySeed := sshTargetKeySeed(target, serverVersion)
	s.seed = keySeed
	signers, err := deriveDeterministicSSHHostKeys(keySeed)
	if err != nil {
		return err
	}

	config := &gossh.ServerConfig{
		ServerVersion: serverVersion,
		Config: gossh.Config{
			KeyExchanges: []string{
				"curve25519-sha256",
				"curve25519-sha256@libssh.org",
				"ecdh-sha2-nistp256",
				"ecdh-sha2-nistp384",
				"ecdh-sha2-nistp521",
				"diffie-hellman-group14-sha256",
				"diffie-hellman-group16-sha512",
			},
			Ciphers: []string{
				"chacha20-poly1305@openssh.com",
				"aes128-ctr",
				"aes192-ctr",
				"aes256-ctr",
				"aes128-gcm@openssh.com",
				"aes256-gcm@openssh.com",
			},
			MACs: []string{
				"hmac-sha2-256-etm@openssh.com",
				"hmac-sha2-512-etm@openssh.com",
				"hmac-sha2-256",
				"hmac-sha2-512",
			},
		},
	}
	for _, signer := range signers {
		config.AddHostKey(signer)
	}
	if target.Config["ai_terminal"] == true {
		// The isolated report console never requests credentials.
		config.NoClientAuth = true
	}

	listener, err := listenTCP(ctx, target)
	if err != nil {
		return err
	}
	s.listener = listener
	if config.NoClientAuth {
		recordCmds := target.Config["ai_terminal_record_commands"] == true || target.Config["record_commands"] == true
		s.stopTerminal = startAITerminalWithOptions(ctx, listener, sink, recordCmds, func(ctx context.Context, conn net.Conn, session *terminalSession) {
			serveTerminalSSH(ctx, conn, config, session)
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
	defaultHost := "server"
	if target.ID != "" || target.Name != "" || target.Port > 0 {
		defaultHost = personaHostnameFromPool(keySeed, "ssh-host", sshHostPrefixes)
	}
	hostname := sanitizeShellToken(configString(target.Config, "hostname", ""), defaultHost)
	policy := newSSHAuthPolicy(target.Config)

	s.stopTerminal = startLegacyTerminal(ctx, listener, func(conn net.Conn) {
		s.handle(conn, config, policy, serverVersion, hostname, sink)
	})
	return nil
}

func (s *SSHService) Stop() error {
	if s.stopTerminal != nil {
		s.stopTerminal()
	}
	return nil
}

func (s *SSHService) handle(raw net.Conn, config *gossh.ServerConfig, policy *sshAuthPolicy, serverVersion, hostname string, sink Sink) {
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(5 * time.Minute))
	hc := newHASSHConn(raw)
	connSink := sinkForConn(hc, sink)
	connCfg := *config
	if !connCfg.NoClientAuth {
		connCfg.PasswordCallback = func(meta gossh.ConnMetadata, password []byte) (*gossh.Permissions, error) {
			srcEp, dstEp := endpoint(meta.RemoteAddr()), endpoint(meta.LocalAddr())
			passStr := string(password)
			sleepJitterRange(25*time.Millisecond, 85*time.Millisecond)
			accepted := policy.recordAndDecidePassword(srcEp.IP, meta.User(), passStr)
			payload := map[string]any{
				"username": meta.User(),
				"password": passStr,
				"accepted": accepted,
			}
			attachAuthAttempt(payload, "ssh", "password", meta.User(), passStr, nil)
			connSink(protocol.NewEvent("ssh.credential", srcEp, dstEp, payload, "credential"))
			if !accepted {
				return nil, errors.New("permission denied")
			}
			return &gossh.Permissions{Extensions: map[string]string{"user": meta.User()}}, nil
		}
		connCfg.PublicKeyCallback = func(meta gossh.ConnMetadata, key gossh.PublicKey) (*gossh.Permissions, error) {
			srcEp, dstEp := endpoint(meta.RemoteAddr()), endpoint(meta.LocalAddr())
			fp := gossh.FingerprintSHA256(key)
			accepted := policy.decidePublicKey()
			payload := map[string]any{
				"username":   meta.User(),
				"ssh_key_fp": fp,
				"key_type":   key.Type(),
				"accepted":   accepted,
			}
			attachAuthAttempt(payload, "ssh", "publickey", meta.User(), "", map[string]any{"ssh_key_fp": fp, "key_type": key.Type()})
			connSink(protocol.NewEvent("ssh.credential", srcEp, dstEp, payload, "credential"))
			if !accepted {
				return nil, errors.New("public key authentication rejected")
			}
			return &gossh.Permissions{Extensions: map[string]string{"user": meta.User()}}, nil
		}
	}

	serverConn, channels, requests, err := gossh.NewServerConn(hc, &connCfg)
	if err != nil {
		return
	}
	defer serverConn.Close()
	var workers sync.WaitGroup
	workers.Go(func() { gossh.DiscardRequests(requests) })
	src, dst := endpoint(serverConn.RemoteAddr()), endpoint(serverConn.LocalAddr())
	loginUser := serverConn.User()
	connSink(protocol.NewEvent("ssh.session", src, dst, map[string]any{
		"username":       loginUser,
		"client_version": string(serverConn.ClientVersion()),
	}, "session"))

	for newChannel := range channels {
		if newChannel.ChannelType() != "session" {
			_ = newChannel.Reject(gossh.UnknownChannelType, "unsupported channel")
			continue
		}
		channel, reqs, err := newChannel.Accept()
		if err != nil {
			continue
		}
		workers.Go(func() {
			s.handleChannel(channel, reqs, loginUser, hostname, serverVersion, src, dst, connSink)
		})
	}
	workers.Wait()
}

func (s *SSHService) newChannelVFS(loginUser, hostname, serverVersion string, src, dst protocol.Endpoint) *virtualShellSession {
	sb := s.sandbox
	// Partitioned per source IP by EphemeralSandbox; allocate an isolated
	// sandbox when stateless or when peer IP is empty so sessions never collide.
	if sb == nil || strings.TrimSpace(src.IP) == "" {
		sb = newShellSandbox()
	}
	return newVirtualShellSessionWithSeed(loginUser, hostname, serverVersion, s.seed, sb, src, dst)
}

func (s *SSHService) handleChannel(channel gossh.Channel, requests <-chan *gossh.Request, loginUser, hostname, serverVersion string, src, dst protocol.Endpoint, sink Sink) {
	var drain sync.WaitGroup
	defer drain.Wait()
	defer channel.Close()

	vfs := s.newChannelVFS(loginUser, hostname, serverVersion, src, dst)
	ptyAllocated := false

	startDrain := func() {
		drain.Go(func() {
			for req := range requests {
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
			}
		})
	}

	for req := range requests {
		switch req.Type {
		case "pty-req":
			ptyAllocated = true
			_ = req.Reply(true, nil)

		case "window-change":
			_ = req.Reply(true, nil)

		case "env":
			var envReq struct {
				Name  string
				Value string
			}
			if gossh.Unmarshal(req.Payload, &envReq) == nil && sanitizeShellToken(envReq.Name, "") == envReq.Name && len(envReq.Value) <= 256 {
				vfs.env[envReq.Name] = envReq.Value
			}
			_ = req.Reply(true, nil)

		case "shell":
			_ = req.Reply(true, nil)
			startDrain()
			s.shell(channel, vfs, ptyAllocated, src, dst, sink)
			_, _ = channel.SendRequest("exit-status", false, gossh.Marshal(struct{ Status uint32 }{uint32(vfs.lastExit)}))
			return

		case "exec":
			var command struct{ Value string }
			_ = gossh.Unmarshal(req.Payload, &command)
			_ = req.Reply(true, nil)
			startDrain()

			cmdPayload := map[string]any{"command": command.Value}
			attachArtifacts(cmdPayload, "ssh", command.Value)
			sink(protocol.NewEvent("ssh.command", src, dst, cmdPayload, "session"))

			if scpTarget, isSCP := isSCPSinkCommand(command.Value); isSCP {
				status := handleSCPSink(channel, scpTarget, vfs, src, dst, sink)
				_, _ = channel.SendRequest("exit-status", false, gossh.Marshal(struct{ Status uint32 }{status}))
				return
			}

			out, exitCode, _ := vfs.ExecuteLine(command.Value)
			if out != "" {
				_, _ = io.WriteString(channel, out)
			}
			_, _ = channel.SendRequest("exit-status", false, gossh.Marshal(struct{ Status uint32 }{uint32(exitCode)}))
			return

		case "subsystem":
			var sub struct{ Name string }
			if gossh.Unmarshal(req.Payload, &sub) == nil && sub.Name == "sftp" {
				_ = req.Reply(true, nil)
				startDrain()
				sink(protocol.NewEvent("ssh.subsystem", src, dst, map[string]any{"subsystem": "sftp"}, "session"))
				handleSFTPSubsystem(channel, vfs, src, dst, sink)
				_, _ = channel.SendRequest("exit-status", false, gossh.Marshal(struct{ Status uint32 }{0}))
				return
			}
			_ = req.Reply(false, nil)

		default:
			_ = req.Reply(false, nil)
		}
	}
}

func (s *SSHService) shell(channel gossh.Channel, vfs *virtualShellSession, ptyAllocated bool, src, dst protocol.Endpoint, sink Sink) {
	_, _ = io.WriteString(channel, vfs.distro.WelcomeBanner+"\r\n\r\n"+vfs.prompt())
	reader := bufio.NewReaderSize(io.LimitReader(channel, 1<<20), 4096)
	skipNextLF := false

	for range 1024 {
		line, action, ok := readInteractiveShellLineWithVFS(reader, channel, ptyAllocated, &skipNextLF, vfs)
		if !ok {
			return
		}
		switch action {
		case shellLineCtrlC:
			_, _ = io.WriteString(channel, "^C\r\n"+vfs.prompt())
			continue
		case shellLineCtrlD:
			_, _ = io.WriteString(channel, "logout\r\n")
			return
		}

		command := strings.TrimSpace(line)
		if command == "" {
			_, _ = io.WriteString(channel, vfs.prompt())
			continue
		}
		cmdPayload := map[string]any{"command": command}
		attachArtifacts(cmdPayload, "ssh", command)
		sink(protocol.NewEvent("ssh.command", src, dst, cmdPayload, "session"))

		out, _, shouldExit := vfs.ExecuteLine(command)
		if out != "" {
			_, _ = io.WriteString(channel, out)
		}
		if shouldExit {
			return
		}
		_, _ = io.WriteString(channel, vfs.prompt())
	}
}

type shellLineAction uint8

const (
	shellLineNormal shellLineAction = iota
	shellLineCtrlC
	shellLineCtrlD
)

// readInteractiveShellLine reads one command line from an SSH channel. When a
// PTY was negotiated (`ptyAllocated == true`), it echoes printable characters,
// handles Backspace (0x7f / 0x08), Ctrl+C, Ctrl+D, Ctrl+U, and discards CSI
// escape sequences cleanly.
func readInteractiveShellLine(reader *bufio.Reader, echo io.Writer, ptyAllocated bool, skipNextLF *bool) (string, shellLineAction, bool) {
	return readInteractiveShellLineWithVFS(reader, echo, ptyAllocated, skipNextLF, nil)
}

func readInteractiveShellLineWithVFS(reader *bufio.Reader, echo io.Writer, ptyAllocated bool, skipNextLF *bool, vfs *virtualShellSession) (string, shellLineAction, bool) {
	const maxShellLineBytes = 4096
	var buf []byte
	histIdx := 0
	if vfs != nil {
		histIdx = len(vfs.history)
	}
	replaceLine := func(next string) {
		if ptyAllocated && len(buf) > 0 {
			_, _ = io.WriteString(echo, strings.Repeat("\b \b", len(buf)))
		}
		buf = append(buf[:0], next...)
		if ptyAllocated && len(buf) > 0 {
			_, _ = echo.Write(buf)
		}
	}
	for {
		b, err := reader.ReadByte()
		if err != nil {
			if len(buf) > 0 {
				return string(buf), shellLineNormal, true
			}
			return "", shellLineNormal, false
		}
		if skipNextLF != nil && *skipNextLF {
			*skipNextLF = false
			if b == '\n' || b == 0x00 {
				continue
			}
		}

		switch {
		case b == '\r' || b == '\n':
			if skipNextLF != nil {
				*skipNextLF = (b == '\r')
			}
			if ptyAllocated {
				_, _ = io.WriteString(echo, "\r\n")
			}
			return string(buf), shellLineNormal, true

		case b == 0x03: // Ctrl+C
			return "", shellLineCtrlC, true

		case b == 0x04: // Ctrl+D
			if len(buf) == 0 {
				return "", shellLineCtrlD, true
			}

		case b == 0x7f || b == 0x08: // Backspace / DEL
			if len(buf) > 0 {
				// Pop one UTF-8 rune cleanly.
				i := len(buf) - 1
				for i > 0 && (buf[i]&0xc0) == 0x80 {
					i--
				}
				buf = buf[:i]
				if ptyAllocated {
					_, _ = io.WriteString(echo, "\b \b")
				}
			}

		case b == 0x15: // Ctrl+U (kill line)
			replaceLine("")

		case b == '\t': // Basic VFS TAB completion when interactive PTY is active
			if vfs != nil && ptyAllocated {
				cur := string(buf)
				if sp := strings.LastIndexByte(cur, ' '); sp >= 0 {
					prefix := cur[sp+1:]
					if prefix != "" {
						resolved := vfs.resolvePath(prefix)
						dir := vfs.cwd
						base := prefix
						if strings.Contains(prefix, "/") {
							slash := strings.LastIndexByte(prefix, '/')
							dir = vfs.resolvePath(prefix[:slash+1])
							base = prefix[slash+1:]
						}
						if entries, ok := vfs.listDir(dir); ok {
							var matches []string
							for _, e := range entries {
								if strings.HasPrefix(e.Name, base) {
									matches = append(matches, e.Name)
								}
							}
							if len(matches) == 1 && len(matches[0]) > len(base) {
								suffix := matches[0][len(base):]
								if vfs.isDir(resolved + suffix) {
									suffix += "/"
								}
								if len(buf)+len(suffix) < maxShellLineBytes {
									buf = append(buf, suffix...)
									_, _ = io.WriteString(echo, suffix)
								}
							}
						}
					}
				}
				continue
			}
			if len(buf) < maxShellLineBytes {
				buf = append(buf, b)
				if ptyAllocated {
					_, _ = echo.Write([]byte{b})
				}
			}

		case b == 0x1b: // ANSI Escape / CSI sequence (arrow keys Up/Down history)
			if next, peekErr := reader.Peek(1); peekErr == nil && len(next) == 1 && (next[0] == '[' || next[0] == 'O') {
				_, _ = reader.ReadByte()
				var final byte
				for range 8 {
					seqByte, seqErr := reader.ReadByte()
					if seqErr != nil {
						break
					}
					if seqByte >= 0x40 && seqByte <= 0x7e {
						final = seqByte
						break
					}
				}
				if vfs != nil && len(vfs.history) > 0 {
					switch final {
					case 'A': // Up arrow
						if histIdx > 0 {
							histIdx--
							replaceLine(vfs.history[histIdx])
						}
					case 'B': // Down arrow
						if histIdx < len(vfs.history)-1 {
							histIdx++
							replaceLine(vfs.history[histIdx])
						} else if histIdx == len(vfs.history)-1 {
							histIdx = len(vfs.history)
							replaceLine("")
						}
					}
				}
			}

		case b >= 0x20 && b != 0x7f:
			if len(buf) < maxShellLineBytes {
				buf = append(buf, b)
				if ptyAllocated {
					_, _ = echo.Write([]byte{b})
				}
			}
		}
	}
}

func commandOutput(command string) string {
	vfs := newVirtualShellSession("admin", "server", defaultSSHBanner, nil, protocol.Endpoint{}, protocol.Endpoint{})
	out, _, _ := vfs.ExecuteLine(command)
	return out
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
