package pots

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

var antiDetectForbiddenPattern = regexp.MustCompile(
	`(?i)(honeynet|honeypot|decoy|canary|embedded-honeypot|蜜罐|免杀马|光头强|AC管理演示|192\.0\.2\.|2026-12-25T16:00:00|svc_canary_ro|canary_placeholder_cred|canary_dsn|HoneynetPortalSnapshot)`,
)

func assertNoForbiddenWireLeak(t *testing.T, label string, data []byte) {
	t.Helper()
	if loc := antiDetectForbiddenPattern.FindIndex(data); loc != nil {
		snippetStart := loc[0] - 24
		if snippetStart < 0 {
			snippetStart = 0
		}
		snippetEnd := loc[1] + 24
		if snippetEnd > len(data) {
			snippetEnd = len(data)
		}
		t.Errorf("%s leaked forbidden anti-detect marker %q (context: %q)", label, data[loc[0]:loc[1]], data[snippetStart:snippetEnd])
	}
}

func startAntiDetectPot(t *testing.T, code string, cfg map[string]any) (int, func()) {
	t.Helper()
	svc, err := New(code, newWebTemplateTestProvider(t))
	if err != nil {
		t.Fatalf("New(%q): %v", code, err)
	}
	port := freePort(t)
	merged := map[string]any{"bind": "127.0.0.1"}
	for k, v := range cfg {
		merged[k] = v
	}
	tgt := protocol.PotTarget{
		ID:            "antidetect-" + code,
		Name:          "prod-" + code,
		Service:       code,
		Port:          port,
		DesiredStatus: "running",
		Config:        merged,
	}
	if err := svc.Start(context.Background(), tgt, func(protocol.Event) {}); err != nil {
		t.Fatalf("Start(%q): %v", code, err)
	}
	return port, func() { _ = svc.Stop() }
}

func TestAntiDetectZeroForbiddenWireLeaks(t *testing.T) {
	httpClient := webTemplateHTTPClient()

	scanHTTP := func(t *testing.T, code, scheme string, cfg map[string]any, paths []string) {
		t.Helper()
		port, stop := startAntiDetectPot(t, code, cfg)
		defer stop()
		base := fmt.Sprintf("%s://127.0.0.1:%d", scheme, port)
		for _, p := range paths {
			resp, err := httpClient.Get(base + p)
			if err != nil {
				t.Errorf("%s GET %s failed: %v", code, p, err)
				continue
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			var headerDump strings.Builder
			for k, vals := range resp.Header {
				for _, v := range vals {
					headerDump.WriteString(k + ": " + v + "\n")
				}
			}
			assertNoForbiddenWireLeak(t, code+" "+p+" headers", []byte(headerDump.String()))
			assertNoForbiddenWireLeak(t, code+" "+p+" body", body)
		}
	}

	t.Run("cloud_native_personas", func(t *testing.T) {
		cases := []struct {
			code   string
			scheme string
			paths  []string
		}{
			{ServiceK8sAPIServer, "https", []string{"/", "/version", "/api/v1/namespaces", "/__missing_probe"}},
			{ServiceDockerRegistry, "http", []string{"/v2/", "/v2/_catalog", "/__missing_probe"}},
			{ServiceSpringActuator, "http", []string{"/", "/actuator", "/actuator/env", "/actuator/heapdump", "/__missing_probe"}},
			{ServiceNacos, "http", []string{"/nacos/", "/nacos/v1/cs/configs", "/__missing_probe"}},
			{ServiceXXLJob, "http", []string{"/xxl-job-admin/", "/xxl-job-admin/api/callback", "/__missing_probe"}},
			{ServiceMinIOConsole, "http", []string{"/", "/api/v1/login", "/__missing_probe"}},
		}
		for _, tc := range cases {
			scanHTTP(t, tc.code, tc.scheme, nil, tc.paths)
		}
	})

	t.Run("enterprise_personas_and_canary_defaults", func(t *testing.T) {
		onlyHostCfg := map[string]any{"canary_host": "db-internal.lan"}
		for _, code := range EnterprisePersonaCodes() {
			scheme := "http"
			for _, spec := range EnterprisePersonaCatalog() {
				if spec.Code == code && spec.DefaultTLS {
					scheme = "https"
					break
				}
			}
			paths := []string{"/", "/favicon.ico", "/__missing_probe"}
			var cfg map[string]any
			if code == ServiceEtcd {
				paths = append(paths, "/v2/keys", "/version")
				cfg = onlyHostCfg
			} else if code == ServiceConsul {
				paths = append(paths, "/v1/kv/service?recurse=true", "/v1/agent/self")
				cfg = onlyHostCfg
			}
			scanHTTP(t, code, scheme, cfg, paths)
		}
		// Explicitly verify etcd v3 KV range key/value decode cleanly with no "canary" word.
		port, stop := startAntiDetectPot(t, ServiceEtcd, onlyHostCfg)
		defer stop()
		resp, err := httpClient.Post(
			fmt.Sprintf("http://127.0.0.1:%d/v3/kv/range", port),
			"application/json",
			strings.NewReader(`{"key":"AA=="}`),
		)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		assertNoForbiddenWireLeak(t, "etcd /v3/kv/range raw", body)
		var parsed struct {
			KVs []struct {
				Key   string `json:"key"`
				Value string `json:"value"`
			} `json:"kvs"`
		}
		if err := json.Unmarshal(body, &parsed); err != nil || len(parsed.KVs) == 0 {
			t.Fatalf("unexpected etcd v3 response: %s (%v)", body, err)
		}
		if dec, err := url.QueryUnescape(parsed.KVs[0].Key); err == nil {
			assertNoForbiddenWireLeak(t, "etcd /v3/kv/range key", []byte(dec))
		}
	})

	t.Run("web_templates_scrubbed_and_blocked", func(t *testing.T) {
		for _, tc := range []struct {
			code   string
			scheme string
		}{
			{"uniaccess-lr", "http"},
			{"router-ikuai", "http"},
		} {
			resolved, err := resolveWebTemplate(webTemplateTestRoot(), tc.code)
			if err != nil {
				t.Fatalf("resolveWebTemplate(%q): %v", tc.code, err)
			}
			if resolved.Secure {
				tc.scheme = "https"
			}
			port, stop := startAntiDetectPot(t, tc.code, nil)
			base := fmt.Sprintf("%s://127.0.0.1:%d", tc.scheme, port)
			paths := []string{"/"}
			if tc.code == "router-ikuai" {
				paths = append(paths, "/static/i18n/zh-CN.json")
			}
			for _, p := range paths {
				resp, err := httpClient.Get(base + p)
				if err != nil {
					t.Errorf("%s GET %s failed: %v", tc.code, p, err)
					continue
				}
				body, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				assertNoForbiddenWireLeak(t, tc.code+" "+p, body)
			}
			for _, blocked := range []string{"/蜜罐配置.readme", "/README.md", "/index.html.bak", "/index.html.old", "/config.swp"} {
				resp, err := httpClient.Get(base + blocked)
				if err != nil {
					t.Errorf("%s GET %s failed: %v", tc.code, blocked, err)
					continue
				}
				body, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusNotFound {
					t.Errorf("%s %s expected 404 blocked, got %d", tc.code, blocked, resp.StatusCode)
				}
				assertNoForbiddenWireLeak(t, tc.code+" "+blocked, body)
			}
			stop()
		}
	})

	t.Run("elasticsearch_strict_routes_and_404", func(t *testing.T) {
		port, stop := startAntiDetectPot(t, "elasticsearch", nil)
		defer stop()
		base := fmt.Sprintf("http://127.0.0.1:%d", port)
		for _, p := range []string{"/", "/_cluster/health", "/_cat/indices", "/_nodes"} {
			resp, err := httpClient.Get(base + p)
			if err != nil {
				t.Fatalf("ES %s: %v", p, err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			assertNoForbiddenWireLeak(t, "es "+p, body)
		}
		resp, err := httpClient.Get(base + "/__does_not_exist")
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("ES unknown path status = %d, want 404 (body=%s)", resp.StatusCode, body)
		}
		assertNoForbiddenWireLeak(t, "es 404", body)
	})

	t.Run("mongodb_buildinfo_and_unknown_cmd", func(t *testing.T) {
		port, stop := startAntiDetectPot(t, "mongodb", nil)
		defer stop()
		conn := dialTCP(t, port)
		defer conn.Close()
		sendMongo := func(cmd string) []byte {
			doc := bsonAppendDocumentStart(nil)
			doc = bsonAppendInt32(doc, cmd, 1)
			doc = bsonAppendDocumentEnd(doc)
			var hdr [20]byte
			binary.LittleEndian.PutUint32(hdr[0:4], uint32(len(hdr)+len(doc)))
			binary.LittleEndian.PutUint32(hdr[4:8], 1)
			binary.LittleEndian.PutUint32(hdr[12:16], 2013) // OP_MSG
			pkt := append(hdr[:], 0)
			pkt = append(pkt, doc...)
			binary.LittleEndian.PutUint32(pkt[0:4], uint32(len(pkt)))
			if _, err := conn.Write(pkt); err != nil {
				t.Fatal(err)
			}
			var rHdr [16]byte
			if _, err := io.ReadFull(conn, rHdr[:]); err != nil {
				t.Fatal(err)
			}
			rLen := int(binary.LittleEndian.Uint32(rHdr[0:4]))
			rBody := make([]byte, rLen-16)
			if _, err := io.ReadFull(conn, rBody); err != nil {
				t.Fatal(err)
			}
			return rBody
		}
		bi := sendMongo("buildInfo")
		assertNoForbiddenWireLeak(t, "mongodb buildInfo", bi)
		if !bytes.Contains(bi, []byte("gitVersion")) || bytes.Contains(bi, []byte("embedded-honeypot")) {
			t.Fatalf("mongodb buildInfo unexpected: %q", bi)
		}
		unk := sendMongo("definitelyUnknownCmd")
		assertNoForbiddenWireLeak(t, "mongodb unknown", unk)
		if !bytes.Contains(unk, []byte("CommandNotFound")) {
			t.Fatalf("mongodb unknown command did not return CommandNotFound: %q", unk)
		}
	})

	t.Run("redis_ftp_smtp_pop3_imap_rtsp_zk_telnet", func(t *testing.T) {
		// Redis
		rPort, rStop := startAntiDetectPot(t, "redis", nil)
		rConn := dialTCP(t, rPort)
		_, _ = io.WriteString(rConn, "*1\r\n$4\r\nINFO\r\n*2\r\n$5\r\nHELLO\r\n$1\r\n2\r\n*2\r\n$6\r\nCONFIG\r\n$3\r\nFOO\r\n*1\r\n$4\r\nQUIT\r\n")
		_ = rConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		rOut, _ := io.ReadAll(rConn)
		_ = rConn.Close()
		rStop()
		assertNoForbiddenWireLeak(t, "redis", rOut)

		// FTP pre-auth 530 + unknown command 500
		fPort, fStop := startAntiDetectPot(t, "ftp", nil)
		fConn := dialTCP(t, fPort)
		fr := bufio.NewReader(fConn)
		fBanner, _ := fr.ReadString('\n')
		_, _ = io.WriteString(fConn, "PWD\r\nFOOBARCMD\r\nQUIT\r\n")
		fPwd, _ := fr.ReadString('\n')
		fUnk, _ := fr.ReadString('\n')
		_ = fConn.Close()
		fStop()
		assertNoForbiddenWireLeak(t, "ftp", []byte(fBanner+fPwd+fUnk))
		if !strings.HasPrefix(fPwd, "530 ") {
			t.Fatalf("FTP pre-auth PWD = %q, want 530", fPwd)
		}
		if !strings.HasPrefix(fUnk, "500 ") {
			t.Fatalf("FTP unknown command = %q, want 500", fUnk)
		}

		// SMTP banner + multiline EHLO
		sPort, sStop := startAntiDetectPot(t, "smtp", nil)
		sConn := dialTCP(t, sPort)
		sr := bufio.NewReader(sConn)
		var sBuf strings.Builder
		l, _ := sr.ReadString('\n')
		sBuf.WriteString(l)
		_, _ = io.WriteString(sConn, "EHLO probe.example\r\n")
		for {
			line, err := sr.ReadString('\n')
			if err != nil {
				break
			}
			sBuf.WriteString(line)
			if strings.HasPrefix(line, "250 ") {
				break
			}
		}
		_, _ = io.WriteString(sConn, "QUIT\r\n")
		_ = sConn.Close()
		sStop()
		assertNoForbiddenWireLeak(t, "smtp", []byte(sBuf.String()))

		// POP3 banner
		pPort, pStop := startAntiDetectPot(t, "pop3", nil)
		pConn := dialTCP(t, pPort)
		pr := bufio.NewReader(pConn)
		pBanner, _ := pr.ReadString('\n')
		_ = pConn.Close()
		pStop()
		assertNoForbiddenWireLeak(t, "pop3", []byte(pBanner))
		if strings.Contains(pBanner, "<1896.697170952@") {
			t.Fatalf("POP3 leaked RFC 1939 example APOP ID: %q", pBanner)
		}

		// IMAP banner
		iPort, iStop := startAntiDetectPot(t, "imap", nil)
		iConn := dialTCP(t, iPort)
		ir := bufio.NewReader(iConn)
		iBanner, _ := ir.ReadString('\n')
		_ = iConn.Close()
		iStop()
		assertNoForbiddenWireLeak(t, "imap", []byte(iBanner))

		// RTSP OPTIONS + DESCRIBE
		rtPort, rtStop := startAntiDetectPot(t, "rtsp-camera", nil)
		rtConn := dialTCP(t, rtPort)
		_, _ = io.WriteString(rtConn, "OPTIONS rtsp://127.0.0.1/stream1 RTSP/1.0\r\nCSeq: 1\r\n\r\n")
		_ = rtConn.SetReadDeadline(time.Now().Add(time.Second))
		rtBuf := make([]byte, 2048)
		n, _ := rtConn.Read(rtBuf)
		_ = rtConn.Close()
		rtStop()
		assertNoForbiddenWireLeak(t, "rtsp", rtBuf[:n])
		if bytes.Contains(rtBuf[:n], []byte("Embedded RTSP Server")) {
			t.Fatalf("RTSP leaked generic Server header: %q", rtBuf[:n])
		}

		// ZooKeeper stat + envi + unknown 4-letter cmd
		for _, cmd := range []string{"stat", "envi", "mntr", "wxyz"} {
			zPort, zStop := startAntiDetectPot(t, "zookeeper", nil)
			zConn := dialTCP(t, zPort)
			_, _ = io.WriteString(zConn, cmd)
			_ = zConn.SetReadDeadline(time.Now().Add(time.Second))
			zOut, _ := io.ReadAll(zConn)
			_ = zConn.Close()
			zStop()
			assertNoForbiddenWireLeak(t, "zookeeper "+cmd, zOut)
			if cmd == "wxyz" && !strings.Contains(string(zOut), "not in the whitelist") {
				t.Fatalf("ZooKeeper unknown 4-letter cmd = %q", zOut)
			}
		}

		// Telnet banner
		tPort, tStop := startAntiDetectPot(t, "telnet", nil)
		tConn := dialTCP(t, tPort)
		_ = tConn.SetReadDeadline(time.Now().Add(time.Second))
		tBuf := make([]byte, 1024)
		tn, _ := tConn.Read(tBuf)
		_ = tConn.Close()
		tStop()
		assertNoForbiddenWireLeak(t, "telnet", tBuf[:tn])
	})

	t.Run("kafka_apiversions_and_dns_and_coap_and_tftp", func(t *testing.T) {
		// Kafka ApiVersions v1 includes key 18
		kPort, kStop := startAntiDetectPot(t, "kafka", nil)
		kConn := dialTCP(t, kPort)
		var req [14]byte
		binary.BigEndian.PutUint32(req[0:4], 10)
		binary.BigEndian.PutUint16(req[4:6], 18) // ApiVersions
		binary.BigEndian.PutUint16(req[6:8], 1)  // v1
		binary.BigEndian.PutUint32(req[8:12], 7) // corrID
		binary.BigEndian.PutUint16(req[12:14], 0)
		if _, err := kConn.Write(req[:]); err != nil {
			t.Fatal(err)
		}
		var sz [4]byte
		if _, err := io.ReadFull(kConn, sz[:]); err != nil {
			t.Fatal(err)
		}
		kResp := make([]byte, binary.BigEndian.Uint32(sz[:]))
		if _, err := io.ReadFull(kConn, kResp); err != nil {
			t.Fatal(err)
		}
		_ = kConn.Close()
		kStop()
		assertNoForbiddenWireLeak(t, "kafka", kResp)
		count := int(binary.BigEndian.Uint32(kResp[6:10]))
		foundKey18 := false
		for i := 0; i < count; i++ {
			off := 10 + i*6
			if binary.BigEndian.Uint16(kResp[off:off+2]) == 18 {
				foundKey18 = true
				break
			}
		}
		if !foundKey18 {
			t.Fatalf("Kafka ApiVersions omitted key 18: %x", kResp)
		}

		// DNS internal answer != 192.0.2.*
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		dPort := pc.LocalAddr().(*net.UDPAddr).Port
		_ = pc.Close()
		dSvc := &DNSService{}
		if err := dSvc.Start(context.Background(), target("dns", dPort), func(protocol.Event) {}); err != nil {
			t.Fatal(err)
		}
		dClient, err := net.Dial("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(dPort)))
		if err != nil {
			t.Fatal(err)
		}
		q := []byte{0x01, 0x02, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 3, 'a', 'p', 'i', 4, 'c', 'o', 'r', 'p', 5, 'l', 'o', 'c', 'a', 'l', 0, 0, 1, 0, 1}
		_ = dClient.SetDeadline(time.Now().Add(time.Second))
		_, _ = dClient.Write(q)
		dResp := make([]byte, 512)
		dn, _ := dClient.Read(dResp)
		_ = dClient.Close()
		_ = dSvc.Stop()
		if dn >= 4 {
			ansIP := net.IP(dResp[dn-4 : dn]).String()
			assertNoForbiddenWireLeak(t, "dns answer ip", []byte(ansIP))
		}

		// CoAP unknown path -> 4.04
		cpc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		cPort := cpc.LocalAddr().(*net.UDPAddr).Port
		_ = cpc.Close()
		cSvc := &CoAPService{}
		if err := cSvc.Start(context.Background(), target("coap", cPort), func(protocol.Event) {}); err != nil {
			t.Fatal(err)
		}
		cClient, err := net.Dial("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(cPort)))
		if err != nil {
			t.Fatal(err)
		}
		cReq := []byte{0x40, 0x01, 0x00, 0x11, 0xb7, 'u', 'n', 'k', 'n', 'o', 'w', 'n'}
		_ = cClient.SetDeadline(time.Now().Add(time.Second))
		_, _ = cClient.Write(cReq)
		cResp := make([]byte, 512)
		cn, _ := cClient.Read(cResp)
		_ = cClient.Close()
		_ = cSvc.Stop()
		if cn < 4 || cResp[1] != 0x84 {
			t.Fatalf("CoAP unknown path = %x, want code 0x84 (4.04)", cResp[:cn])
		}
		assertNoForbiddenWireLeak(t, "coap", cResp[:cn])

		// TFTP unknown filename -> Error 1 File not found
		tpc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		tfPort := tpc.LocalAddr().(*net.UDPAddr).Port
		_ = tpc.Close()
		tfSvc := &TFTPService{}
		if err := tfSvc.Start(context.Background(), target("tftp", tfPort), func(protocol.Event) {}); err != nil {
			t.Fatal(err)
		}
		tfClient, err := net.Dial("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(tfPort)))
		if err != nil {
			t.Fatal(err)
		}
		tfReq := append([]byte{0, 1}, []byte("missing-file.txt\x00octet\x00")...)
		_ = tfClient.SetDeadline(time.Now().Add(time.Second))
		_, _ = tfClient.Write(tfReq)
		tfResp := make([]byte, 512)
		tfn, _ := tfClient.Read(tfResp)
		_ = tfClient.Close()
		_ = tfSvc.Stop()
		if tfn < 5 || tfResp[1] != 5 || tfResp[3] != 1 {
			t.Fatalf("TFTP missing file = %x, want error code 1", tfResp[:tfn])
		}
		assertNoForbiddenWireLeak(t, "tftp", tfResp[:tfn])
	})
}

func bsonAppendDocumentStart(dst []byte) []byte {
	return append(dst, 0, 0, 0, 0)
}

func bsonAppendInt32(dst []byte, key string, val int32) []byte {
	dst = append(dst, 0x10)
	dst = append(dst, key...)
	dst = append(dst, 0)
	var raw [4]byte
	binary.LittleEndian.PutUint32(raw[:], uint32(val))
	return append(dst, raw[:]...)
}

func bsonAppendDocumentEnd(dst []byte) []byte {
	dst = append(dst, 0)
	binary.LittleEndian.PutUint32(dst[0:4], uint32(len(dst)))
	return dst
}
