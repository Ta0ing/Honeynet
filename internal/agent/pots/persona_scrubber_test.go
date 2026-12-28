package pots

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

func TestMySQLPersonaScrubbedAndCachingSHA2Negotiation(t *testing.T) {
	runSession := func(id, name string, cfg map[string]any, pluginToSend string) (hostname, uptime, connID string, tables []string, handshakePlugin string, credEv protocol.Event) {
		t.Helper()
		events := make(chan protocol.Event, 32)
		svc := &MySQLService{}
		port := freePort(t)
		tgt := protocol.PotTarget{ID: id, Name: name, Service: "mysql", Port: port, Config: cfg}
		if err := svc.Start(context.Background(), tgt, func(ev protocol.Event) { events <- ev }); err != nil {
			t.Fatal(err)
		}
		defer svc.Stop()

		conn := dialTCP(t, port)
		defer conn.Close()

		greeting, _, err := readMySQLPacket(conn)
		if err != nil {
			t.Fatal(err)
		}
		trimmed := bytes.TrimSuffix(greeting, []byte{0})
		lastNul := bytes.LastIndexByte(trimmed, 0)
		handshakePlugin = string(trimmed[lastNul+1:])

		login := make([]byte, 32)
		caps := mysqlCapabilities
		binary.LittleEndian.PutUint32(login[0:4], caps)
		login = append(login, []byte("svc_app")...)
		login = append(login, 0)
		authBytes := bytes.Repeat([]byte{0xab}, 32)
		if pluginToSend == mysqlPluginNative {
			authBytes = bytes.Repeat([]byte{0xcd}, 20)
		}
		login = append(login, byte(len(authBytes)))
		login = append(login, authBytes...)
		login = append(login, []byte("testdb")...)
		login = append(login, 0)
		if pluginToSend != "" {
			login = append(login, []byte(pluginToSend)...)
			login = append(login, 0)
		}
		if err := writeMySQLPacket(conn, 1, login); err != nil {
			t.Fatal(err)
		}

		// Handle AuthSwitchRequest (0xfe) if server requests caching_sha2_password.
		pkt, seq, err := readMySQLPacket(conn)
		if err != nil {
			t.Fatal(err)
		}
		if len(pkt) > 0 && pkt[0] == 0xfe {
			if !bytes.Contains(pkt, []byte(mysqlPluginCachingSHA2)) {
				t.Fatalf("unexpected AuthSwitchRequest: %q", pkt)
			}
			switched := bytes.Repeat([]byte{0xef}, 32)
			if err := writeMySQLPacket(conn, seq+1, switched); err != nil {
				t.Fatal(err)
			}
			pkt, _, err = readMySQLPacket(conn)
			if err != nil {
				t.Fatal(err)
			}
		}
		// Expect AuthMoreData fast-auth success (0x01 0x03) before OK when caching_sha2_password is negotiated.
		if len(pkt) == 2 && pkt[0] == 0x01 && pkt[1] == 0x03 {
			pkt, _, err = readMySQLPacket(conn)
			if err != nil {
				t.Fatal(err)
			}
		}
		if len(pkt) == 0 || pkt[0] != 0x00 {
			t.Fatalf("expected OK packet, got %x", pkt)
		}
		credEv = waitType(t, events, "mysql.credential")

		sendSQL := func(sql string) [][]string {
			t.Helper()
			if err := writeMySQLPacket(conn, 0, append([]byte{0x03}, []byte(sql)...)); err != nil {
				t.Fatal(err)
			}
			_, rows := readMySQLResultSetRows(t, conn)
			return rows
		}
		rows := sendSQL("SELECT @@hostname, connection_id()")
		hostname, connID = rows[0][0], rows[0][1]
		for _, r := range sendSQL("SHOW STATUS") {
			if r[0] == "Uptime" {
				uptime = r[1]
			}
		}
		for _, r := range sendSQL("SHOW TABLES") {
			tables = append(tables, r[0])
		}
		return hostname, uptime, connID, tables, handshakePlugin, credEv
	}

	h1, u1, c1, t1, p1, ev1 := runSession("mysql-a", "orders-db", map[string]any{"bind": "127.0.0.1"}, "")
	h2, u2, c2, t2, p2, ev2 := runSession("mysql-b", "billing-db", map[string]any{"bind": "127.0.0.1", "auth_plugin": mysqlPluginCachingSHA2}, mysqlPluginCachingSHA2)
	_, _, _, _, p3, ev3 := runSession("mysql-c", "crm-db", map[string]any{"bind": "127.0.0.1", "auth_plugin": mysqlPluginCachingSHA2}, mysqlPluginNative)
	_, _, _, _, _, ev4 := runSession("mysql-d", "legacy-db", map[string]any{"bind": "127.0.0.1"}, mysqlPluginCachingSHA2)

	if h1 == "db-prod-01" || h2 == "db-prod-01" || u1 == "428910" || u2 == "428910" || c1 == "42" || c2 == "42" {
		t.Fatalf("retired static MySQL fingerprints still present: h=(%q,%q) u=(%q,%q) c=(%q,%q)", h1, h2, u1, u2, c1, c2)
	}
	if u1 == u2 {
		t.Fatalf("distinct MySQL instances shared identical Uptime=%s", u1)
	}
	if p1 != mysqlPluginNative || p2 != mysqlPluginCachingSHA2 || p3 != mysqlPluginCachingSHA2 {
		t.Fatalf("unexpected handshake plugins: p1=%q p2=%q p3=%q", p1, p2, p3)
	}
	if ev1.Payload["auth_plugin"] != mysqlPluginNative || ev2.Payload["auth_plugin"] != mysqlPluginCachingSHA2 || ev3.Payload["auth_plugin"] != mysqlPluginCachingSHA2 || ev4.Payload["auth_plugin"] != mysqlPluginCachingSHA2 {
		t.Fatalf("unexpected negotiated auth_plugin values: %v %v %v %v",
			ev1.Payload["auth_plugin"], ev2.Payload["auth_plugin"], ev3.Payload["auth_plugin"], ev4.Payload["auth_plugin"])
	}
	if len(t1) == 0 || len(t2) == 0 {
		t.Fatalf("expected non-empty table lists: %v %v", t1, t2)
	}
	if strings.Join(t1, ",") == "users,api_tokens,audit_logs,sessions" && strings.Join(t2, ",") == "users,api_tokens,audit_logs,sessions" {
		t.Fatalf("MySQL schemas remained identical legacy set")
	}

	// Verify response jitter is strictly capped to [5ms, 35ms] and injectable (0ms sleep in tests).
	var gotMin, gotMax time.Duration
	calls := 0
	jSvc := &MySQLService{
		jitterFn: func(lo, hi time.Duration) {
			calls++
			gotMin, gotMax = lo, hi
		},
	}
	port := freePort(t)
	if err := jSvc.Start(context.Background(), protocol.PotTarget{
		ID: "mysql-j", Name: "jitter-test", Service: "mysql", Port: port,
		Config: map[string]any{"bind": "127.0.0.1", "response_jitter_ms": 9999},
	}, func(protocol.Event) {}); err != nil {
		t.Fatal(err)
	}
	defer jSvc.Stop()
	conn := dialTCP(t, port)
	defer conn.Close()
	_, _, _ = readMySQLPacket(conn)
	login := make([]byte, 32)
	binary.LittleEndian.PutUint32(login[0:4], mysqlCapabilities)
	login = append(login, 'r', 'o', 'o', 't', 0, 1, 0xaa)
	_ = writeMySQLPacket(conn, 1, login)
	_, _, _ = readMySQLPacket(conn)
	if calls == 0 || gotMin != 5*time.Millisecond || gotMax != 35*time.Millisecond {
		t.Fatalf("jitter calls=%d min=%v max=%v, want >0 [5ms,35ms]", calls, gotMin, gotMax)
	}
}

func TestRedisPersonaDynamicCommandCountAndClientIDs(t *testing.T) {
	events := make(chan protocol.Event, 16)
	port := freePort(t)
	tgt := protocol.PotTarget{ID: "redis-1", Name: "cache-a", Service: "redis", Port: port, Config: map[string]any{"redis_version": "7.0.15"}}
	svc := &RedisService{}
	if err := svc.Start(context.Background(), tgt, func(ev protocol.Event) { events <- ev }); err != nil {
		t.Fatal(err)
	}
	defer svc.Stop()

	dialAndAsk := func(cmd ...string) string {
		t.Helper()
		conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		sendRESP(t, conn, cmd...)
		if cmd[0] == "INFO" {
			return readRESPBulkReply(t, r)
		}
		line, _ := r.ReadString('\n')
		return strings.TrimSpace(line)
	}

	cntReply := dialAndAsk("COMMAND", "COUNT")
	if !strings.HasPrefix(cntReply, ":") {
		t.Fatalf("COMMAND COUNT = %q", cntReply)
	}
	cnt, err := strconv.Atoi(cntReply[1:])
	if err != nil || cnt <= 200 {
		t.Fatalf("COMMAND COUNT = %d, want > 200", cnt)
	}
	id1 := dialAndAsk("CLIENT", "ID")
	id2 := dialAndAsk("CLIENT", "ID")
	if id1 == id2 || id1 == ":1" {
		t.Fatalf("CLIENT ID did not vary/increment: id1=%q id2=%q", id1, id2)
	}
	info := dialAndAsk("INFO")
	if !strings.Contains(info, "uptime_in_seconds:") || !strings.Contains(info, "run_id:") {
		t.Fatalf("INFO missing dynamic uptime/run_id: %q", info)
	}
}

func TestSSHVFSPersonaVariationAndMonotonicUptime(t *testing.T) {
	s1 := newVirtualShellSessionWithSeed("ops", "web-01", "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6", "seed-ssh-alpha", nil, protocol.Endpoint{IP: "198.51.100.1"}, protocol.Endpoint{IP: "10.0.0.11", Port: 22})
	s2 := newVirtualShellSessionWithSeed("ops", "db-02", "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6", "seed-ssh-beta", nil, protocol.Endpoint{IP: "198.51.100.1"}, protocol.Endpoint{IP: "10.0.0.12", Port: 22})

	up1, _, _ := s1.ExecuteLine("cat /proc/uptime")
	up2, _, _ := s2.ExecuteLine("cat /proc/uptime")
	if strings.Contains(up1, "428910") || strings.Contains(up2, "428910") || up1 == up2 {
		t.Fatalf("SSH /proc/uptime reused static or identical value: up1=%q up2=%q", up1, up2)
	}
	mac1, _, _ := s1.ExecuteLine("ip addr")
	mac2, _, _ := s2.ExecuteLine("ip addr")
	if strings.Contains(mac1, "52:54:00:4a:9c:1e") || mac1 == mac2 {
		t.Fatalf("SSH MAC remained static or identical:\n%s\n---\n%s", mac1, mac2)
	}
	mem1, _, _ := s1.ExecuteLine("cat /proc/meminfo")
	free1, _, _ := s1.ExecuteLine("free")
	wantTotal := strconv.Itoa(s1.mem.totalKB)
	if !strings.Contains(mem1, wantTotal) || !strings.Contains(free1, wantTotal) {
		t.Fatalf("meminfo and free MemTotal disagreed for %s:\n%s\n%s", wantTotal, mem1, free1)
	}
	if strings.Contains(s1.distro.WelcomeBanner, "Jan 15") || strings.Contains(s1.distro.WelcomeBanner, "08:14:22") {
		t.Fatalf("WelcomeBanner still contains hardcoded date: %q", s1.distro.WelcomeBanner)
	}
	// Verify CPU/Mem variation across a handful of seeds.
	cpuSeen := map[string]bool{}
	memSeen := map[int]bool{}
	for i := range 12 {
		ss := newVirtualShellSessionWithSeed("ops", "h", defaultSSHBanner, "ssh-var-"+strconv.Itoa(i), nil, protocol.Endpoint{}, protocol.Endpoint{})
		cpuSeen[ss.cpu.model] = true
		memSeen[ss.mem.totalKB] = true
	}
	if len(cpuSeen) < 2 || len(memSeen) < 2 {
		t.Fatalf("expected varied CPU (%d) and Mem (%d) profiles across instances", len(cpuSeen), len(memSeen))
	}
}

func TestEnterprisePersonasNoStaticTimestampsOrIDs(t *testing.T) {
	retired := []string{
		"2026-12-20T08:15:00Z",
		"2026-12-26T12:00:00Z",
		"2026-12-26T20:00:00Z",
		"2026-12-01T08:00:00Z",
		"148000000",
		"1735185600",
		"1735000000",
		"chatcmpl-9a8f12c3",
		"cmpl-4b7d21a0",
		"task-8f2a10",
		"msg-9c3d41",
		"wfr-3e91a2",
		"9c1e8b40-31a2-4a6b-9f0c-12a4b6c8d0e2",
		"A4F2C8E1-SONAR",
		"14841639068965178418",
		"10276657743932975437",
		"consul-srv-01",
		"activemq-01",
	}

	call := func(code, method, path, seed string, hasAuth bool) string {
		t.Helper()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(method, "http://127.0.0.1"+path, nil)
		ctx := enterpriseReqCtx{
			w: rec, r: req, cfg: map[string]any{}, values: map[string][]string{},
			hasAuth: hasAuth, title: "Test", version: "1.0.0", seed: seed,
		}
		enterpriseHandlers[code](ctx)
		body := rec.Body.String()
		for _, tok := range retired {
			if strings.Contains(body, tok) {
				t.Fatalf("%s %s leaked retired static fingerprint %q: %s", code, path, tok, body)
			}
		}
		return body
	}

	call(ServiceOllama, http.MethodGet, "/api/tags", "seed-a", false)
	call(ServiceOllama, http.MethodGet, "/api/ps", "seed-a", false)
	call(ServiceOllama, http.MethodPost, "/api/generate", "seed-a", false)
	call(ServiceOllama, http.MethodPost, "/api/chat", "seed-a", false)
	call(ServiceVLLMGateway, http.MethodGet, "/v1/models", "seed-a", false)
	call(ServiceVLLMGateway, http.MethodPost, "/v1/chat/completions", "seed-a", false)
	call(ServiceVLLMGateway, http.MethodPost, "/v1/completions", "seed-a", false)
	call(ServiceDify, http.MethodGet, "/console/api/setup", "seed-a", false)
	call(ServiceDify, http.MethodPost, "/v1/chat-messages", "seed-a", true)
	call(ServiceDify, http.MethodPost, "/v1/workflows/run", "seed-a", true)
	vA := call(ServiceVault, http.MethodGet, "/v1/sys/health", "seed-a", false)
	vB := call(ServiceVault, http.MethodGet, "/v1/sys/health", "seed-b", false)
	if vA == vB {
		t.Fatalf("Vault health cluster_id did not vary across seeds: %s", vA)
	}
	call(ServicePrometheus, http.MethodGet, "/api/v1/targets", "seed-a", false)
	call(ServicePrometheus, http.MethodGet, "/api/v1/query", "seed-a", false)
	call(ServiceActiveMQ, http.MethodGet, "/api/jolokia/version", "seed-a", false)
	sA := call(ServiceSonarQube, http.MethodGet, "/api/system/status", "seed-a", false)
	sB := call(ServiceSonarQube, http.MethodGet, "/api/system/status", "seed-b", false)
	if sA == sB {
		t.Fatalf("SonarQube id did not vary across seeds: %s", sA)
	}
	eA := call(ServiceEtcd, http.MethodPost, "/v3/kv/range", "seed-a", false)
	eB := call(ServiceEtcd, http.MethodPost, "/v3/kv/range", "seed-b", false)
	if eA == eB {
		t.Fatalf("etcd cluster_id/member_id did not vary across seeds: %s", eA)
	}
	call(ServiceConsul, http.MethodGet, "/v1/agent/self", "seed-a", false)
}
