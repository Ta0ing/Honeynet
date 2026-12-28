package pots

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

const (
	maxSMBFrame            = 1 << 20
	maxNTLMResponseCapture = 1024
)

type smbIdentity struct {
	netbiosDomain string
	netbiosHost   string
	dnsDomain     string
	dnsHost       string
	winMajor      byte
	winMinor      byte
	winBuild      uint16
	serverGUID    [16]byte
	bootTimeFT    uint64
}

var smbDomainPool = []struct {
	nbDomain string
	dns      string
	hosts    []string
}{
	{"CORP", "corp.internal", []string{"FS-APP01", "SRV-FILE02", "AD-DC02"}},
	{"ENTERPRISE", "ent.lan", []string{"WIN-FS01", "FILE-SRV03", "UTIL-01"}},
	{"OFFICE", "office.internal", []string{"FILES01", "BACKUP-02", "APP-WIN04"}},
	{"PROD", "prod.internal", []string{"WIN-SHARE01", "SMB-NODE02", "STOR-01"}},
	{"HQ", "hq.internal", []string{"HQ-FS01", "HQ-DC02", "HQ-FILE03"}},
}

var smbWinBuildPool = []struct {
	major byte
	minor byte
	build uint16
}{
	{10, 0, 17763}, // Windows Server 2019
	{10, 0, 20348}, // Windows Server 2022
	{10, 0, 14393}, // Windows Server 2016
}

func resolveSMBIdentity(seed string, cfg map[string]any) smbIdentity {
	domIdx := int(personaSeedUint64(seed, "smb-dom") % uint64(len(smbDomainPool)))
	dom := smbDomainPool[domIdx]
	hostIdx := int(personaSeedUint64(seed, "smb-host") % uint64(len(dom.hosts)))
	winIdx := int(personaSeedUint64(seed, "smb-win") % uint64(len(smbWinBuildPool)))
	win := smbWinBuildPool[winIdx]

	nbDomain := strings.ToUpper(sanitizeHeaderOrSubject(configString(cfg, "smb_domain", ""), dom.nbDomain))
	dnsDomain := strings.ToLower(sanitizeHeaderOrSubject(configString(cfg, "smb_dns_domain", ""), dom.dns))
	nbHost := strings.ToUpper(sanitizeHeaderOrSubject(configString(cfg, "hostname", ""), dom.hosts[hostIdx]))
	dnsHost := nbHost + "." + dnsDomain

	id := smbIdentity{
		netbiosDomain: nbDomain,
		netbiosHost:   nbHost,
		dnsDomain:     dnsDomain,
		dnsHost:       dnsHost,
		winMajor:      win.major,
		winMinor:      win.minor,
		winBuild:      win.build,
	}
	digest := personaSeedDigest("smb-guid|" + seed)
	copy(id.serverGUID[:], digest[:16])
	id.serverGUID[6] = (id.serverGUID[6] & 0x0f) | 0x40
	id.serverGUID[8] = (id.serverGUID[8] & 0x3f) | 0x80
	bootSecs := personaUptimeSeconds(seed, "smb-boot", processBootTime)
	bootTime := processBootTime.Add(-time.Duration(bootSecs) * time.Second)
	id.bootTimeFT = uint64(bootTime.UnixNano()/100) + 116444736000000000
	return id
}

func defaultSMBIdentity() smbIdentity {
	return resolveSMBIdentity("default-smb", nil)
}

type SMBService struct {
	listener      net.Listener
	once          sync.Once
	identity      smbIdentity
	nextSessionID atomic.Uint64
}

func (s *SMBService) Start(ctx context.Context, target protocol.PotTarget, sink Sink) error {
	listener, err := listenTCP(ctx, target)
	if err != nil {
		return err
	}
	s.listener = listener
	seed := personaSeedFromConfig(fmt.Sprintf("smb|%s|%s|%d", target.ID, target.Name, target.Port), target.Config)
	s.identity = resolveSMBIdentity(seed, target.Config)
	s.nextSessionID.Store(0x40000000 + (personaSeedUint64(seed, "smb-sid") % 0x0fffffff))
	acceptAuth, _ := target.Config["smb_accept_auth"].(bool)
	go acceptLoop(ctx, listener, func(conn net.Conn) { s.handle(conn, sinkForConn(conn, sink), acceptAuth) })
	return nil
}

func (s *SMBService) Stop() error {
	if s.listener == nil {
		return nil
	}
	var err error
	s.once.Do(func() { err = s.listener.Close() })
	return err
}

type smbConnState struct {
	challenge8 [8]byte
	acceptAuth bool
	identity   smbIdentity
	sessionID  uint64
	nextTreeID uint32
}

func (s *SMBService) handle(conn net.Conn, sink Sink, acceptAuth bool) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Minute))
	src, dst := endpoint(conn.RemoteAddr()), endpoint(conn.LocalAddr())
	id := s.identity
	if id.netbiosHost == "" {
		id = defaultSMBIdentity()
	}
	sid := s.nextSessionID.Add(1)
	if sid == 0 {
		sid = 0x40000001
	}
	state := &smbConnState{acceptAuth: acceptAuth, identity: id, sessionID: sid, nextTreeID: 1}
	_, _ = rand.Read(state.challenge8[:])

	for {
		frame, err := readNetBIOSFrame(conn)
		if err != nil {
			return
		}
		switch {
		case len(frame) >= 64 && string(frame[:4]) == "\xfeSMB":
			if !handleSMB2Frame(conn, frame, state, src, dst, sink) {
				return
			}
		case len(frame) >= 32 && string(frame[:4]) == "\xffSMB":
			command := frame[4]
			sink(protocol.NewEvent("smb.request", src, dst, map[string]any{"version": "SMB1", "command": smb1CommandName(command)}, "file-sharing", "recon"))
			response := append([]byte(nil), frame[:32]...)
			binary.LittleEndian.PutUint32(response[5:9], 0xc00000bb)
			response = append(response, 0, 0, 0)
			if err := writeNetBIOSFrame(conn, response); err != nil {
				return
			}
		default:
			return
		}
	}
}

func readNetBIOSFrame(reader io.Reader) ([]byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return nil, err
	}
	if header[0] != 0 {
		return nil, errors.New("unsupported NetBIOS session message")
	}
	length := int(header[1])<<16 | int(header[2])<<8 | int(header[3])
	if length < 4 || length > maxSMBFrame {
		return nil, errors.New("invalid NetBIOS frame length")
	}
	frame := make([]byte, length)
	_, err := io.ReadFull(reader, frame)
	return frame, err
}

func writeNetBIOSFrame(writer io.Writer, frame []byte) error {
	if len(frame) > 0xffffff {
		return errors.New("SMB frame is too large")
	}
	header := []byte{0, byte(len(frame) >> 16), byte(len(frame) >> 8), byte(len(frame))}
	if _, err := writer.Write(header); err != nil {
		return err
	}
	_, err := writer.Write(frame)
	return err
}

func handleSMB2Frame(conn net.Conn, request []byte, state *smbConnState, src, dst protocol.Endpoint, sink Sink) bool {
	command := binary.LittleEndian.Uint16(request[12:14])
	sink(protocol.NewEvent("smb.request", src, dst, map[string]any{
		"version": "SMB2", "command": smb2CommandName(command), "message_id": binary.LittleEndian.Uint64(request[24:32]),
	}, "file-sharing", "session"))
	switch command {
	case 0: // NEGOTIATE
		dialects := smb2Dialects(request[64:])
		selectedDialect := selectSMB2Dialect(dialects)
		sink(protocol.NewEvent("smb.negotiate", src, dst, map[string]any{"dialects": dialects, "selected_dialect": fmt.Sprintf("0x%04x", selectedDialect)}, "file-sharing", "recon"))
		body := make([]byte, 64)
		binary.LittleEndian.PutUint16(body[0:2], 65)
		binary.LittleEndian.PutUint16(body[2:4], 1)
		binary.LittleEndian.PutUint16(body[4:6], selectedDialect)
		copy(body[8:24], state.identity.serverGUID[:])
		binary.LittleEndian.PutUint32(body[24:28], 1)
		binary.LittleEndian.PutUint32(body[28:32], 1<<20)
		binary.LittleEndian.PutUint32(body[32:36], 1<<20)
		binary.LittleEndian.PutUint32(body[36:40], 1<<20)
		binary.LittleEndian.PutUint64(body[40:48], smbFiletimeNow())
		binary.LittleEndian.PutUint64(body[48:56], state.identity.bootTimeFT)
		binary.LittleEndian.PutUint16(body[56:58], 128)
		return writeNetBIOSFrame(conn, append(smb2ResponseHeader(request, 0, 0, 0), body...)) == nil

	case 1: // SESSION_SETUP
		blob := smb2SecurityBlob(request)
		messageType := ntlmMessageType(blob)
		if messageType == 3 {
			challengeHex := hex.EncodeToString(state.challenge8[:])
			authentication := parseNTLMType3(blob, challengeHex)
			user, _ := authentication["username"].(string)
			domain, _ := authentication["domain"].(string)
			workstation, _ := authentication["workstation"].(string)
			ntResp, _ := authentication["nt_response"].(string)
			attachAuthAttempt(authentication, "smb", "ntlm", user, "", map[string]any{
				"server_challenge": challengeHex,
				"domain":           domain,
				"username":         user,
				"workstation":      workstation,
				"nt_response":      ntResp,
			})
			sink(protocol.NewEvent("smb.authentication", src, dst, authentication, "credential"))
			body := make([]byte, 8)
			binary.LittleEndian.PutUint16(body[0:2], 9)
			// Null/anonymous sessions (user == "") or explicit smb_accept_auth allow
			// follow-up IPC$ share enumeration probes; credential logins return LOGON_FAILURE
			// unless smb_accept_auth is enabled.
			status := uint32(0xc000006d)
			if state.acceptAuth || user == "" {
				status = 0
				if user == "" {
					binary.LittleEndian.PutUint16(body[2:4], 0x0001) // SMB2_SESSION_FLAG_IS_GUEST
				}
			}
			return writeNetBIOSFrame(conn, append(smb2ResponseHeader(request, status, state.sessionID, 0), body...)) == nil
		}
		_, _ = rand.Read(state.challenge8[:])
		challenge := ntlmType2ChallengeFor(state.challenge8[:], state.identity)
		body := make([]byte, 8)
		binary.LittleEndian.PutUint16(body[0:2], 9)
		binary.LittleEndian.PutUint16(body[4:6], 72)
		binary.LittleEndian.PutUint16(body[6:8], uint16(len(challenge)))
		body = append(body, challenge...)
		return writeNetBIOSFrame(conn, append(smb2ResponseHeader(request, 0xc0000016, state.sessionID, 0), body...)) == nil

	case 2: // LOGOFF
		body := make([]byte, 4)
		binary.LittleEndian.PutUint16(body[0:2], 4)
		return writeNetBIOSFrame(conn, append(smb2ResponseHeader(request, 0, binary.LittleEndian.Uint64(request[40:48]), 0), body...)) == nil

	case 3: // TREE_CONNECT
		uncPath := parseSMB2TreeConnectPath(request)
		shareName := extractSMBShareName(uncPath)
		sink(protocol.NewEvent("smb.tree_connect", src, dst, map[string]any{
			"path": uncPath, "share": shareName,
		}, "file-sharing", "recon"))
		sessionID := binary.LittleEndian.Uint64(request[40:48])
		if sessionID == 0 {
			sessionID = state.sessionID
		}
		if strings.EqualFold(shareName, "IPC$") {
			treeID := state.nextTreeID
			state.nextTreeID++
			body := make([]byte, 16)
			binary.LittleEndian.PutUint16(body[0:2], 16)          // StructureSize
			body[2] = 0x02                                        // SMB2_SHARE_TYPE_PIPE
			binary.LittleEndian.PutUint32(body[4:8], 0x00000030)  // ShareFlags
			binary.LittleEndian.PutUint32(body[8:12], 0)          // Capabilities
			binary.LittleEndian.PutUint32(body[12:16], 0x001f01ff) // MaximalAccess
			return writeNetBIOSFrame(conn, append(smb2ResponseHeader(request, 0, sessionID, treeID), body...)) == nil
		}
		body := make([]byte, 8)
		binary.LittleEndian.PutUint16(body[0:2], 9)
		return writeNetBIOSFrame(conn, append(smb2ResponseHeader(request, 0xc0000022, sessionID, 0), body...)) == nil

	case 4, 13: // TREE_DISCONNECT, ECHO
		body := make([]byte, 4)
		binary.LittleEndian.PutUint16(body[0:2], 4)
		return writeNetBIOSFrame(conn, append(smb2ResponseHeader(request, 0, binary.LittleEndian.Uint64(request[40:48]), binary.LittleEndian.Uint32(request[36:40])), body...)) == nil

	default:
		body := make([]byte, 8)
		binary.LittleEndian.PutUint16(body[0:2], 9)
		return writeNetBIOSFrame(conn, append(smb2ResponseHeader(request, 0xc00000bb, binary.LittleEndian.Uint64(request[40:48]), binary.LittleEndian.Uint32(request[36:40])), body...)) == nil
	}
}

func smbFiletimeNow() uint64 {
	return uint64(time.Now().UnixNano()/100) + 116444736000000000
}

func smb2ResponseHeader(request []byte, status uint32, sessionID uint64, treeID uint32) []byte {
	header := make([]byte, 64)
	copy(header[:4], "\xfeSMB")
	binary.LittleEndian.PutUint16(header[4:6], 64)
	binary.LittleEndian.PutUint32(header[8:12], status)
	copy(header[12:16], request[12:16])
	// Set SMB2_FLAGS_SERVER_TO_REDIR (0x00000001).
	flags := binary.LittleEndian.Uint32(request[16:20]) | 0x00000001
	binary.LittleEndian.PutUint32(header[16:20], flags)
	copy(header[24:40], request[24:40])
	if treeID != 0 {
		binary.LittleEndian.PutUint32(header[36:40], treeID)
	}
	if sessionID == 0 {
		sessionID = binary.LittleEndian.Uint64(request[40:48])
	}
	binary.LittleEndian.PutUint64(header[40:48], sessionID)
	return header
}

func parseSMB2TreeConnectPath(request []byte) string {
	if len(request) < 72 {
		return ""
	}
	pathOffset := int(binary.LittleEndian.Uint16(request[68:70]))
	pathLength := int(binary.LittleEndian.Uint16(request[70:72]))
	if pathOffset < 64 || pathLength <= 0 || pathOffset+pathLength > len(request) {
		return ""
	}
	return strings.TrimRight(decodeUTF16LE(request[pathOffset:pathOffset+pathLength]), "\x00")
}

func extractSMBShareName(uncPath string) string {
	normalized := strings.ReplaceAll(strings.TrimSpace(uncPath), "/", `\`)
	normalized = strings.TrimRight(normalized, `\`)
	if idx := strings.LastIndex(normalized, `\`); idx >= 0 {
		return normalized[idx+1:]
	}
	return normalized
}

func smb2Dialects(payload []byte) []string {
	if len(payload) < 36 {
		return nil
	}
	count := int(binary.LittleEndian.Uint16(payload[2:4]))
	if count > 64 || 36+count*2 > len(payload) {
		return nil
	}
	dialects := make([]string, 0, count)
	for index := 0; index < count; index++ {
		value := binary.LittleEndian.Uint16(payload[36+index*2 : 38+index*2])
		dialects = append(dialects, "0x"+hex.EncodeToString([]byte{byte(value >> 8), byte(value)}))
	}
	return dialects
}

func smb2SecurityBlob(request []byte) []byte {
	if len(request) < 88 {
		return nil
	}
	offset := int(binary.LittleEndian.Uint16(request[76:78]))
	length := int(binary.LittleEndian.Uint16(request[78:80]))
	if offset < 64 || length < 0 || offset+length > len(request) {
		return nil
	}
	return request[offset : offset+length]
}

func ntlmMessageType(blob []byte) uint32 {
	index := strings.Index(string(blob), "NTLMSSP\x00")
	if index < 0 || index+12 > len(blob) {
		return 0
	}
	return binary.LittleEndian.Uint32(blob[index+8 : index+12])
}

func appendNTLMAVPair(dst []byte, avID uint16, raw []byte) []byte {
	var hdr [4]byte
	binary.LittleEndian.PutUint16(hdr[0:2], avID)
	binary.LittleEndian.PutUint16(hdr[2:4], uint16(len(raw)))
	dst = append(dst, hdr[:]...)
	return append(dst, raw...)
}

func selectSMB2Dialect(dialects []string) uint16 {
	best := uint16(0)
	for _, raw := range dialects {
		var value uint16
		if _, err := fmt.Sscanf(strings.ToLower(strings.TrimPrefix(raw, "0x")), "%x", &value); err != nil {
			continue
		}
		switch value {
		case 0x0202, 0x0210, 0x0300, 0x0302:
			if value > best {
				best = value
			}
		}
	}
	if best == 0 {
		return 0x0210
	}
	return best
}

func ntlmType2Challenge(challenge8 []byte) []byte {
	return ntlmType2ChallengeFor(challenge8, defaultSMBIdentity())
}

func ntlmType2ChallengeFor(challenge8 []byte, id smbIdentity) []byte {
	if id.netbiosDomain == "" {
		id = defaultSMBIdentity()
	}
	targetName := encodeUTF16LE(id.netbiosDomain)
	var ft [8]byte
	binary.LittleEndian.PutUint64(ft[:], smbFiletimeNow())

	var targetInfo []byte
	targetInfo = appendNTLMAVPair(targetInfo, 0x0002, encodeUTF16LE(id.netbiosDomain)) // MsvAvNbDomainName
	targetInfo = appendNTLMAVPair(targetInfo, 0x0001, encodeUTF16LE(id.netbiosHost))   // MsvAvNbComputerName
	targetInfo = appendNTLMAVPair(targetInfo, 0x0004, encodeUTF16LE(id.dnsDomain))     // MsvAvDnsDomainName
	targetInfo = appendNTLMAVPair(targetInfo, 0x0003, encodeUTF16LE(id.dnsHost))       // MsvAvDnsComputerName
	targetInfo = appendNTLMAVPair(targetInfo, 0x0007, ft[:])                           // MsvAvTimestamp
	targetInfo = appendNTLMAVPair(targetInfo, 0x0000, nil)                             // MsvAvEOL

	const headerLen = 56
	challenge := make([]byte, headerLen, headerLen+len(targetName)+len(targetInfo))
	copy(challenge[0:8], "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(challenge[8:12], 2)

	// TargetNameFields [12:20]
	binary.LittleEndian.PutUint16(challenge[12:14], uint16(len(targetName)))
	binary.LittleEndian.PutUint16(challenge[14:16], uint16(len(targetName)))
	binary.LittleEndian.PutUint32(challenge[16:20], headerLen)

	// NegotiateFlags: UNICODE | REQUEST_TARGET | NTLM | TARGET_TYPE_DOMAIN | EXTENDED_SESSIONSECURITY | TARGET_INFO | VERSION
	binary.LittleEndian.PutUint32(challenge[20:24], 0x02898205)

	// ServerChallenge [24:32]
	if len(challenge8) >= 8 {
		copy(challenge[24:32], challenge8[:8])
	} else {
		_, _ = rand.Read(challenge[24:32])
	}

	// TargetInfoFields [40:48]
	targetInfoOffset := headerLen + len(targetName)
	binary.LittleEndian.PutUint16(challenge[40:42], uint16(len(targetInfo)))
	binary.LittleEndian.PutUint16(challenge[42:44], uint16(len(targetInfo)))
	binary.LittleEndian.PutUint32(challenge[44:48], uint32(targetInfoOffset))

	// Windows Version [48:56]: NTLMSSP_REVISION_W2K3 (15)
	challenge[48], challenge[49] = id.winMajor, id.winMinor
	binary.LittleEndian.PutUint16(challenge[50:52], id.winBuild)
	challenge[55] = 15

	challenge = append(challenge, targetName...)
	challenge = append(challenge, targetInfo...)
	return challenge
}

func parseNTLMType3(blob []byte, serverChallengeHex string) map[string]any {
	index := strings.Index(string(blob), "NTLMSSP\x00")
	if index < 0 {
		out := map[string]any{"mechanism": "NTLM", "malformed": true}
		if serverChallengeHex != "" {
			out["server_challenge"] = serverChallengeHex
		}
		return out
	}
	message := blob[index:]
	readField := func(offset int, unicode bool) string {
		if offset+8 > len(message) {
			return ""
		}
		length := int(binary.LittleEndian.Uint16(message[offset : offset+2]))
		start := int(binary.LittleEndian.Uint32(message[offset+4 : offset+8]))
		if length < 0 || start < 0 || start+length > len(message) {
			return ""
		}
		if unicode {
			return decodeUTF16LE(message[start : start+length])
		}
		return string(message[start : start+length])
	}
	flags := uint32(0)
	if len(message) >= 64 {
		flags = binary.LittleEndian.Uint32(message[60:64])
	}
	unicode := flags&0x00000001 != 0
	ntResponse := ""
	ntResponseTruncated := false
	if len(message) >= 28 {
		length := int(binary.LittleEndian.Uint16(message[20:22]))
		start := int(binary.LittleEndian.Uint32(message[24:28]))
		if length >= 0 && start >= 0 && start+length <= len(message) {
			if length > maxNTLMResponseCapture {
				length = maxNTLMResponseCapture
				ntResponseTruncated = true
			}
			ntResponse = hex.EncodeToString(message[start : start+length])
		}
	}
	out := map[string]any{
		"mechanism":             "NTLM",
		"domain":                readField(28, unicode),
		"username":              readField(36, unicode),
		"workstation":           readField(44, unicode),
		"nt_response":           ntResponse,
		"nt_response_truncated": ntResponseTruncated,
	}
	if serverChallengeHex != "" {
		out["server_challenge"] = serverChallengeHex
	}
	return out
}

func smb2CommandName(command uint16) string {
	names := []string{"NEGOTIATE", "SESSION_SETUP", "LOGOFF", "TREE_CONNECT", "TREE_DISCONNECT", "CREATE", "CLOSE", "FLUSH", "READ", "WRITE", "LOCK", "IOCTL", "CANCEL", "ECHO", "QUERY_DIRECTORY", "CHANGE_NOTIFY", "QUERY_INFO", "SET_INFO", "OPLOCK_BREAK"}
	if int(command) < len(names) {
		return names[command]
	}
	return "UNKNOWN"
}

func smb1CommandName(command byte) string {
	if command == 0x72 {
		return "NEGOTIATE"
	}
	if command == 0x73 {
		return "SESSION_SETUP_ANDX"
	}
	return "UNKNOWN"
}
