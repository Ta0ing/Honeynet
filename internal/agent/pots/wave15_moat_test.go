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
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

func TestSSHAndTelnetSandboxIsolationAcrossAttackers(t *testing.T) {
	sshSvc := &SSHService{sandbox: newShellSandbox(), seed: "iso-seed"}
	telnetSvc := &TelnetService{sandbox: newShellSandbox()}

	srcA := protocol.Endpoint{IP: "198.51.100.10", Port: 41001}
	srcB := protocol.Endpoint{IP: "198.51.100.20", Port: 41002}
	dst := protocol.Endpoint{IP: "198.51.100.1", Port: 22}

	vfsA := sshSvc.newChannelVFS("root", "srv-01", defaultSSHBanner, srcA, dst)
	vfsB := sshSvc.newChannelVFS("root", "srv-01", defaultSSHBanner, srcB, dst)

	if err := vfsA.writeFile("/tmp/attacker_a_marker.txt", "only-a", false); err != nil {
		t.Fatalf("attacker A write failed: %v", err)
	}
	if got, ok := vfsA.readFile("/tmp/attacker_a_marker.txt"); !ok || got != "only-a" {
		t.Fatalf("attacker A should see own file, got (%q, %v)", got, ok)
	}
	if got, ok := vfsB.readFile("/tmp/attacker_a_marker.txt"); ok {
		t.Fatalf("attacker A filesystem write leaked to attacker B: %q", got)
	}

	// Empty source IP sessions must never collide in a shared bucket.
	emptyA := newVirtualShellSessionWithSeed("root", "srv-01", defaultSSHBanner, "iso-seed", telnetSvc.sandbox, protocol.Endpoint{}, dst)
	emptyB := newVirtualShellSessionWithSeed("root", "srv-01", defaultSSHBanner, "iso-seed", telnetSvc.sandbox, protocol.Endpoint{}, dst)
	if err := emptyA.writeFile("/tmp/empty_marker.txt", "secret", false); err != nil {
		t.Fatal(err)
	}
	if got, ok := emptyB.readFile("/tmp/empty_marker.txt"); ok {
		t.Fatalf("empty-IP session leaked filesystem write to another empty-IP session: %q", got)
	}
}

func TestTelnetProbeCredentialParityAndIACSubnegStripping(t *testing.T) {
	// Unit-test IAC SB..SE stripping including escaped IAC IAC and embedded LF.
	raw := append([]byte{
		0xff, 0xfb, 0x01, // WILL ECHO
		0xff, 0xfa, 0x20, 'T', '\n', 0xff, 0xff, 'X', 0xff, 0xf0, // SB ... SE with LF + escaped IAC
	}, []byte("admin\r\n")...)
	got, err := readLine(bufio.NewReader(bytes.NewReader(raw)))
	if err != nil || got != "admin" {
		t.Fatalf("readLine() = (%q, %v), want (\"admin\", nil)", got, err)
	}

	events := make(chan protocol.Event, 8)
	svc := &TelnetService{}
	port := freePort(t)
	if err := svc.Start(context.Background(), target("telnet", port), func(ev protocol.Event) { events <- ev }); err != nil {
		t.Fatal(err)
	}
	defer svc.Stop()

	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	reader := bufio.NewReader(conn)
	if _, err := reader.ReadString(':'); err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(conn, "root\r\n")
	if _, err := reader.ReadString(':'); err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(conn, "honeypot_probe\r\n")
	ev := waitType(t, events, "telnet.credential")
	if ev.Payload["accepted"] != false {
		t.Fatalf("telnet accepted obvious honeypot probe credential: %#v", ev.Payload)
	}
	reply, err := reader.ReadString(':')
	if err != nil || !strings.Contains(reply, "Login incorrect") {
		t.Fatalf("expected Login incorrect after probe password, got %q (%v)", reply, err)
	}
}

func TestTFTPMultiBlockReadRecentVersionAndWRQSpool(t *testing.T) {
	captured := make(chan struct {
		proto    string
		transfer string
		filename string
		sha256   string
		data     []byte
	}, 4)
	prev := SetUploadHandler(func(stream *UploadStream) {
		r, err := stream.Open()
		if err != nil {
			return
		}
		defer r.Close()
		data, _ := io.ReadAll(r)
		captured <- struct {
			proto    string
			transfer string
			filename string
			sha256   string
			data     []byte
		}{stream.Protocol, stream.Transfer, stream.Filename, stream.SHA256, data}
	})
	defer SetUploadHandler(prev)

	events := make(chan protocol.Event, 16)
	port := freeUDPPort(t)
	startProtocolService(t, "tftp", port, events)

	conn, err := net.Dial("udp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	// Multi-block RRQ for router.cfg
	rrq := append([]byte{0, 1}, []byte("router.cfg\x00octet\x00")...)
	if _, err := conn.Write(rrq); err != nil {
		t.Fatal(err)
	}
	var full []byte
	buf := make([]byte, 1024)
	for block := uint16(1); ; block++ {
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatalf("read TFTP block %d: %v", block, err)
		}
		if n < 4 || binary.BigEndian.Uint16(buf[:2]) != 3 || binary.BigEndian.Uint16(buf[2:4]) != block {
			t.Fatalf("unexpected TFTP block %d packet: %x", block, buf[:n])
		}
		full = append(full, buf[4:n]...)
		_, _ = conn.Write([]byte{0, 4, byte(block >> 8), byte(block)})
		if n-4 < tftpBlockSize {
			if block < 2 {
				t.Fatalf("expected multi-block router.cfg (>=2 blocks), got only %d bytes", len(full))
			}
			break
		}
	}
	text := string(full)
	if strings.Contains(text, "config_version=2025.") {
		t.Fatalf("router.cfg still uses static 2025 config_version: %q", text)
	}
	currentYear := strconv.Itoa(time.Now().UTC().Year())
	prevYear := strconv.Itoa(time.Now().UTC().Year() - 1)
	if !strings.Contains(text, "config_version="+currentYear+".") && !strings.Contains(text, "config_version="+prevYear+".") {
		t.Fatalf("router.cfg config_version is not recent: %q", text)
	}

	// WRQ multi-block upload spooled through upload_spool
	wrq := append([]byte{0, 2}, []byte("dropper.bin\x00octet\x00")...)
	if _, err := conn.Write(wrq); err != nil {
		t.Fatal(err)
	}
	n, err := conn.Read(buf)
	if err != nil || n != 4 || !bytes.Equal(buf[:4], []byte{0, 4, 0, 0}) {
		t.Fatalf("expected ACK 0 for WRQ, got %x (%v)", buf[:n], err)
	}
	payload := append(bytes.Repeat([]byte("A"), tftpBlockSize), []byte("tail-bytes")...)
	blk1 := append([]byte{0, 3, 0, 1}, payload[:tftpBlockSize]...)
	_, _ = conn.Write(blk1)
	if _, err := conn.Read(buf); err != nil {
		t.Fatal(err)
	}
	blk2 := append([]byte{0, 3, 0, 2}, payload[tftpBlockSize:]...)
	_, _ = conn.Write(blk2)
	if _, err := conn.Read(buf); err != nil {
		t.Fatal(err)
	}

	waitType(t, events, "tftp.upload")
	select {
	case got := <-captured:
		if got.proto != "tftp" || got.transfer != "wrq" || got.filename != "dropper.bin" {
			t.Fatalf("unexpected upload stream metadata: %+v", got)
		}
		if !bytes.Equal(got.data, payload) {
			t.Fatalf("spooled TFTP upload bytes mismatch: got %d want %d", len(got.data), len(payload))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for spooled TFTP WRQ upload")
	}
}

func TestElasticsearchCatPlainTextAndThreeNodes(t *testing.T) {
	port, stop := startAntiDetectPot(t, "elasticsearch", nil)
	defer stop()

	base := fmt.Sprintf("http://127.0.0.1:%d", port)
	catResp, err := http.Get(base + "/_cat/indices?v")
	if err != nil {
		t.Fatal(err)
	}
	catBody, _ := io.ReadAll(catResp.Body)
	_ = catResp.Body.Close()
	if ct := catResp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Fatalf("/_cat/indices Content-Type = %q, want text/plain", ct)
	}
	if !strings.Contains(string(catBody), "health status index") || !strings.Contains(string(catBody), "green  open") {
		t.Fatalf("unexpected /_cat/indices text table:\n%s", catBody)
	}
	assertNoForbiddenWireLeak(t, "es /_cat/indices", catBody)

	nodesResp, err := http.Get(base + "/_nodes")
	if err != nil {
		t.Fatal(err)
	}
	nodesBody, _ := io.ReadAll(nodesResp.Body)
	_ = nodesResp.Body.Close()
	var parsed struct {
		Nodes map[string]any `json:"nodes"`
	}
	if err := json.Unmarshal(nodesBody, &parsed); err != nil {
		t.Fatalf("decode /_nodes: %v", err)
	}
	if len(parsed.Nodes) != 3 {
		t.Fatalf("/_nodes returned %d nodes, want 3 matching /_cluster/health", len(parsed.Nodes))
	}
	assertNoForbiddenWireLeak(t, "es /_nodes", nodesBody)
}

func TestDNSInternalRecordTypesAndExternalRefused(t *testing.T) {
	port := freeUDPPort(t)
	events := make(chan protocol.Event, 16)
	startProtocolService(t, "dns", port, events)

	conn, err := net.Dial("udp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

	sendQuery := func(name string, qtype uint16) []byte {
		q := []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
		q = append(q, encodeDNSName(name)...)
		q = append(q, byte(qtype>>8), byte(qtype), 0x00, 0x01)
		if _, err := conn.Write(q); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 512)
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatalf("DNS query %s type %d read err: %v", name, qtype, err)
		}
		return buf[:n]
	}

	for _, tc := range []struct {
		name  string
		qtype uint16
	}{
		{"db.corp.local", 28},             // AAAA
		{"corp.local", 16},                // TXT
		{"10.1.16.172.in-addr.arpa", 12},  // PTR (RFC 1918)
		{"corp.local", 15},                // MX
		{"corp.local", 2},                 // NS
	} {
		resp := sendQuery(tc.name, tc.qtype)
		if binary.BigEndian.Uint16(resp[6:8]) != 1 {
			t.Fatalf("DNS %s type %d expected 1 answer, got %x", tc.name, tc.qtype, resp)
		}
		if rcode := resp[3] & 0x0f; rcode != 0 {
			t.Fatalf("DNS %s type %d expected NOERROR, got rcode=%d", tc.name, tc.qtype, rcode)
		}
		assertNoForbiddenWireLeak(t, "dns "+tc.name, resp)
	}

	extPTR := sendQuery("8.8.8.8.in-addr.arpa", 12)
	if rcode := extPTR[3] & 0x0f; rcode != 5 {
		t.Fatalf("external PTR query expected REFUSED (5), got rcode=%d", rcode)
	}
}

func TestKafkaVersionedFramingAndZooKeeperSessionPing(t *testing.T) {
	// Kafka ApiVersions v3 (flexible) + Metadata v2 (includes cluster_id & rack & controller_id)
	kEvents := make(chan protocol.Event, 8)
	kPort := freePort(t)
	startProtocolService(t, "kafka", kPort, kEvents)
	kConn := dialProtocolTCP(t, kPort)
	defer kConn.Close()

	sendKafka := func(apiKey, apiVer int16, corrID int32) []byte {
		body := make([]byte, 10)
		binary.BigEndian.PutUint16(body[0:2], uint16(apiKey))
		binary.BigEndian.PutUint16(body[2:4], uint16(apiVer))
		binary.BigEndian.PutUint32(body[4:8], uint32(corrID))
		binary.BigEndian.PutUint16(body[8:10], 0)
		frame := make([]byte, 4+len(body))
		binary.BigEndian.PutUint32(frame[0:4], uint32(len(body)))
		copy(frame[4:], body)
		if _, err := kConn.Write(frame); err != nil {
			t.Fatal(err)
		}
		var sz [4]byte
		if _, err := io.ReadFull(kConn, sz[:]); err != nil {
			t.Fatal(err)
		}
		resp := make([]byte, binary.BigEndian.Uint32(sz[:]))
		if _, err := io.ReadFull(kConn, resp); err != nil {
			t.Fatal(err)
		}
		return resp
	}

	apiV3 := sendKafka(18, 3, 99)
	if binary.BigEndian.Uint32(apiV3[0:4]) != 99 || binary.BigEndian.Uint16(apiV3[4:6]) != 0 {
		t.Fatalf("Kafka ApiVersions v3 unexpected header: %x", apiV3)
	}
	countPlusOne, n := binary.Uvarint(apiV3[6:])
	if n <= 0 || countPlusOne < 2 {
		t.Fatalf("Kafka ApiVersions v3 invalid compact array length: %x", apiV3)
	}

	metaV2 := sendKafka(3, 2, 100)
	if binary.BigEndian.Uint32(metaV2[0:4]) != 100 {
		t.Fatalf("Kafka Metadata v2 wrong correlation id: %x", metaV2)
	}
	if binary.BigEndian.Uint32(metaV2[4:8]) != 1 {
		t.Fatalf("Kafka Metadata v2 expected 1 broker: %x", metaV2)
	}
	if len(metaV2) < 30 {
		t.Fatalf("Kafka Metadata v2 response unexpectedly short (%d bytes): %x", len(metaV2), metaV2)
	}

	// ZooKeeper live build date + actual clientPort + PING/CLOSE_SESSION keep-alive
	prof := resolveZKProfileAt("seed-zk", nil, 12181, time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC))
	if !strings.HasPrefix(prof.builtOn, "2026-") {
		t.Fatalf("expected live recent ZK builtOn in 2026, got %q", prof.builtOn)
	}
	confOut, ok := zooKeeperCommandResponseFor("conf", prof)
	if !ok || !strings.Contains(confOut, "clientPort=12181") {
		t.Fatalf("unexpected ZK conf output: %q", confOut)
	}

	zEvents := make(chan protocol.Event, 8)
	zPort := freePort(t)
	startProtocolService(t, "zookeeper", zPort, zEvents)
	zConn := dialProtocolTCP(t, zPort)
	defer zConn.Close()

	// ConnectRequest (44 bytes payload)
	connectPayload := make([]byte, 44)
	connectReq := make([]byte, 4+len(connectPayload))
	binary.BigEndian.PutUint32(connectReq[0:4], uint32(len(connectPayload)))
	copy(connectReq[4:], connectPayload)
	_, _ = zConn.Write(connectReq)
	var lenBuf [4]byte
	if _, err := io.ReadFull(zConn, lenBuf[:]); err != nil {
		t.Fatalf("read ZK ConnectResponse length: %v", err)
	}
	connectResp := make([]byte, binary.BigEndian.Uint32(lenBuf[:]))
	if _, err := io.ReadFull(zConn, connectResp); err != nil {
		t.Fatalf("read ZK ConnectResponse body: %v", err)
	}

	// Follow up with OpCode.ping (11) with xid=-2
	var pingReq [12]byte
	pingXID := int32(-2)
	binary.BigEndian.PutUint32(pingReq[0:4], 8)
	binary.BigEndian.PutUint32(pingReq[4:8], uint32(pingXID))
	binary.BigEndian.PutUint32(pingReq[8:12], 11)
	if _, err := zConn.Write(pingReq[:]); err != nil {
		t.Fatal(err)
	}
	var pingResp [20]byte
	if _, err := io.ReadFull(zConn, pingResp[:]); err != nil {
		t.Fatalf("read ZK PING ReplyHeader: %v", err)
	}
	if int32(binary.BigEndian.Uint32(pingResp[4:8])) != -2 || binary.BigEndian.Uint32(pingResp[16:20]) != 0 {
		t.Fatalf("unexpected ZK PING ReplyHeader: %x", pingResp)
	}

	// Follow up with OpCode.closeSession (-11)
	var closeReq [12]byte
	closeOp := int32(-11)
	binary.BigEndian.PutUint32(closeReq[0:4], 8)
	binary.BigEndian.PutUint32(closeReq[4:8], 7)
	binary.BigEndian.PutUint32(closeReq[8:12], uint32(closeOp))
	_, _ = zConn.Write(closeReq[:])
	var closeResp [20]byte
	if _, err := io.ReadFull(zConn, closeResp[:]); err != nil {
		t.Fatalf("read ZK CLOSE_SESSION ReplyHeader: %v", err)
	}
	if binary.BigEndian.Uint32(closeResp[4:8]) != 7 {
		t.Fatalf("unexpected ZK CLOSE_SESSION ReplyHeader: %x", closeResp)
	}
}
