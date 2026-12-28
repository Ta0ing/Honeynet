package pots

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/honeynet/honeynet/internal/agent/protocol"
	gossh "golang.org/x/crypto/ssh"
)

func TestUploadSpoolMemoryOverflowTempPermAndCleanup(t *testing.T) {
	// 1. Small upload (<= 256 KiB) stays strictly in memory (zero temp file).
	small := append([]byte("\x7fELF\x02\x01\x01\x00"), bytes.Repeat([]byte("A"), 4096)...)
	spSmall := newUploadSpool("sample", "ssh", "scp", "/tmp/drop.elf", "../../../../etc/passwd\x00drop.elf", MaxSpoolMemoryBytes, MaxSpoolFileBytes, true)
	if _, err := spSmall.Write(small); err != nil {
		t.Fatal(err)
	}
	if spSmall.TempPath() != "" {
		t.Fatalf("expected small upload to stay in memory, spilled to %q", spSmall.TempPath())
	}
	stSmall := spSmall.Finalize("/tmp/drop.elf", "evt-1")
	defer stSmall.Cleanup()
	if stSmall.Filename != "passwddrop.elf" {
		t.Fatalf("unexpected sanitized filename: %q", stSmall.Filename)
	}
	if strings.Contains(stSmall.Filename, "..") || strings.Contains(stSmall.Filename, "/") || strings.Contains(stSmall.Filename, "\x00") {
		t.Fatalf("filename was not sanitized: %q", stSmall.Filename)
	}
	sumSmall := sha256.Sum256(small)
	if stSmall.SHA256 != hex.EncodeToString(sumSmall[:]) || stSmall.Size != int64(len(small)) || stSmall.MIME != "application/x-elf" || stSmall.Truncated {
		t.Fatalf("unexpected small stream metadata: %+v", stSmall)
	}

	// 2. Upload > 256 KiB overflows to a restricted 0600 temp file (no attacker name) and unlinks on Cleanup.
	large := append([]byte("MZ\x90\x00"), bytes.Repeat([]byte{0x41, 0x42, 0x43, 0x44}, 100<<10)...) // ~400 KiB
	spLarge := newUploadSpool("sample", "ftp", "stor", "/srv/ftp/evil.exe", "../../evil.exe", MaxSpoolMemoryBytes, MaxSpoolFileBytes, true)
	if _, err := spLarge.Write(large); err != nil {
		t.Fatal(err)
	}
	tmpPath := spLarge.TempPath()
	if tmpPath == "" {
		t.Fatal("expected large upload to overflow to temp file")
	}
	if strings.Contains(tmpPath, "evil") {
		t.Fatalf("attacker filename leaked into host temp path: %q", tmpPath)
	}
	info, err := os.Stat(tmpPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("temp spool perm = %#o, want 0600", info.Mode().Perm())
	}
	stLarge := spLarge.Finalize("/srv/ftp/evil.exe", "evt-2")
	rc, err := stLarge.Open()
	if err != nil {
		t.Fatal(err)
	}
	gotLarge, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil || !bytes.Equal(gotLarge, large) {
		t.Fatalf("large spool readback mismatch: err=%v len=%d", err, len(gotLarge))
	}
	sumLarge := sha256.Sum256(large)
	if stLarge.SHA256 != hex.EncodeToString(sumLarge[:]) || stLarge.MIME != "application/x-dosexec" {
		t.Fatalf("unexpected large stream metadata: %+v", stLarge)
	}
	stLarge.Cleanup()
	stLarge.Cleanup() // idempotent
	if _, err := os.Stat(tmpPath); !os.IsNotExist(err) {
		t.Fatalf("temp spool file was not removed on Cleanup: %v", err)
	}

	// 3. Upload exceeding 16 MiB cap truncates cleanly at MaxSpoolFileBytes.
	spCap := newUploadSpool("sample", "http", "multipart", "/upload", "big.bin", 64<<10, 128<<10, true)
	defer spCap.Cleanup()
	_, _ = spCap.Write(bytes.Repeat([]byte("Z"), 200<<10))
	if !spCap.Truncated() || spCap.Size() != 128<<10 || spCap.TotalSeen() != 200<<10 {
		t.Fatalf("cap enforcement mismatch: truncated=%v size=%d seen=%d", spCap.Truncated(), spCap.Size(), spCap.TotalSeen())
	}
}

func TestMultipartUploadHookAndWebRequestValuesIntegration(t *testing.T) {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("username", "admin")
	_ = mw.WriteField("password", "hunter2")
	fw, err := mw.CreateFormFile("file", "../shells/pwn.php")
	if err != nil {
		t.Fatal(err)
	}
	payload := append([]byte("<?php system($_GET['c']); ?>"), bytes.Repeat([]byte("X"), 300<<10)...)
	if _, err := fw.Write(payload); err != nil {
		t.Fatal(err)
	}
	_ = mw.Close()

	var gotSHA string
	var gotSize int64
	var gotName string
	var gotMIME string
	var gotReadLen int
	prev := SetUploadHandler(func(stream *UploadStream) {
		gotSHA = stream.SHA256
		gotSize = stream.Size
		gotName = stream.Filename
		gotMIME = stream.MIME
		rc, err := stream.Open()
		if err != nil {
			t.Errorf("Open: %v", err)
			return
		}
		b, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Errorf("ReadAll: %v", err)
			return
		}
		gotReadLen = len(b)
	})
	defer SetUploadHandler(prev)

	req := httptest.NewRequest(http.MethodPost, "/api/upload", bytes.NewReader(buf.Bytes()))
	req.Header.Set("Content-Type", mw.FormDataContentType())
	values := webRequestValues(req, buf.Bytes())
	if values["username"][0] != "admin" || values["password"][0] != "hunter2" {
		t.Fatalf("form fields broken by upload hook: %#v", values)
	}
	wantSum := sha256.Sum256(payload)
	if gotSHA != hex.EncodeToString(wantSum[:]) || gotSize != int64(len(payload)) || gotReadLen != len(payload) {
		t.Fatalf("captured multipart mismatch: sha=%s size=%d read=%d", gotSHA, gotSize, gotReadLen)
	}
	if gotName != "pwn.php" || gotMIME != "application/x-httpd-php" {
		t.Fatalf("unexpected multipart metadata: name=%q mime=%q", gotName, gotMIME)
	}

	// Verify standalone helper works independently.
	count := 0
	if n := captureMultipartUploads(mw.FormDataContentType(), "/api/upload", buf.Bytes(), func(*UploadStream) { count++ }); n != 1 || count != 1 {
		t.Fatalf("captureMultipartUploads returned %d count=%d, want 1", n, count)
	}
}

type fakeSSHChannel struct {
	r io.Reader
	w bytes.Buffer
}

func (c *fakeSSHChannel) Read(p []byte) (int, error)         { return c.r.Read(p) }
func (c *fakeSSHChannel) Write(p []byte) (int, error)        { return c.w.Write(p) }
func (c *fakeSSHChannel) Close() error                       { return nil }
func (c *fakeSSHChannel) CloseWrite() error                  { return nil }
func (c *fakeSSHChannel) SendRequest(string, bool, []byte) (bool, error) { return true, nil }
func (c *fakeSSHChannel) Stderr() io.ReadWriter              { return &bytes.Buffer{} }

var _ gossh.Channel = (*fakeSSHChannel)(nil)

func TestSCPSFTPAndFTPLargeUploadSpooling(t *testing.T) {
	payload := append([]byte("\x7fELF\x02\x01\x01\x00"), bytes.Repeat([]byte("M"), 300<<10)...) // ~300 KiB > 256 KiB
	wantSum := sha256.Sum256(payload)
	wantSHA := hex.EncodeToString(wantSum[:])

	var mu sync.Mutex
	var captured []struct {
		transfer string
		sha      string
		size     int64
		trunc    bool
		eventID  string
	}
	prev := SetUploadHandler(func(stream *UploadStream) {
		rc, err := stream.Open()
		if err != nil {
			t.Errorf("stream.Open(%s): %v", stream.Transfer, err)
			return
		}
		all, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Errorf("ReadAll(%s): %v", stream.Transfer, err)
			return
		}
		if !bytes.Equal(all, payload) {
			t.Errorf("%s payload mismatch: got %d want %d", stream.Transfer, len(all), len(payload))
		}
		mu.Lock()
		captured = append(captured, struct {
			transfer string
			sha      string
			size     int64
			trunc    bool
			eventID  string
		}{stream.Transfer, stream.SHA256, stream.Size, stream.Truncated, stream.EventID})
		mu.Unlock()
	})
	defer SetUploadHandler(prev)

	src := protocol.Endpoint{IP: "198.51.100.10", Port: 44444}
	dst := protocol.Endpoint{IP: "192.0.2.10", Port: 22}

	// 1. SCP -t > 256 KiB
	var scpInput bytes.Buffer
	fmt.Fprintf(&scpInput, "C0755 %d big.elf\n", len(payload))
	scpInput.Write(payload)
	scpInput.WriteByte(0)
	ch := &fakeSSHChannel{r: &scpInput}
	var scpEvents []protocol.Event
	vfs := newVirtualShellSession("ssh", "srv", defaultSSHBanner, newShellSandbox(), src, dst)
	if st := handleSCPSink(ch, "/tmp/big.elf", vfs, src, dst, func(ev protocol.Event) {
		scpEvents = append(scpEvents, ev)
	}); st != 0 {
		t.Fatalf("handleSCPSink status = %d, want 0", st)
	}
	if len(scpEvents) != 1 || scpEvents[0].Payload["captured_size"] != int(maxInMemoryUploadBytes) || scpEvents[0].Payload["truncated"] != true {
		t.Fatalf("unexpected SCP event schema: %#v", scpEvents)
	}

	// 2. SFTP sequential write > 256 KiB
	var sftpIn bytes.Buffer
	var verBody [4]byte
	binary.BigEndian.PutUint32(verBody[:], 3)
	_ = writeSFTPPacket(&sftpIn, sshFXPInit, verBody[:])
	var openBody []byte
	openBody = sftpAppendUint32(openBody, 1)
	openBody = sftpAppendString(openBody, "/tmp/big-sftp.elf")
	openBody = sftpAppendUint32(openBody, sshFXFWrite|sshFXFCreat|sshFXFTrunc)
	openBody = sftpAppendUint32(openBody, 0)
	_ = writeSFTPPacket(&sftpIn, sshFXPOpen, openBody)
	for off, reqID := 0, uint32(2); off < len(payload); off, reqID = off+32768, reqID+1 {
		end := min(off+32768, len(payload))
		var wb []byte
		wb = sftpAppendUint32(wb, reqID)
		wb = sftpAppendString(wb, "f1")
		wb = sftpAppendUint64(wb, uint64(off))
		wb = sftpAppendUint32(wb, uint32(end-off))
		wb = append(wb, payload[off:end]...)
		_ = writeSFTPPacket(&sftpIn, sshFXPWrite, wb)
	}
	var closeBody []byte
	closeBody = sftpAppendUint32(closeBody, 999)
	closeBody = sftpAppendString(closeBody, "f1")
	_ = writeSFTPPacket(&sftpIn, sshFXPClose, closeBody)

	sftpRW := struct {
		io.Reader
		io.Writer
	}{&sftpIn, &bytes.Buffer{}}
	var sftpEvents []protocol.Event
	handleSFTPSubsystem(sftpRW, vfs, src, dst, func(ev protocol.Event) {
		sftpEvents = append(sftpEvents, ev)
	})
	if len(sftpEvents) != 1 || sftpEvents[0].Payload["captured_size"] != int(maxInMemoryUploadBytes) || sftpEvents[0].Payload["truncated"] != true {
		t.Fatalf("unexpected SFTP event schema: %#v", sftpEvents)
	}

	// 3. FTP STOR > 256 KiB over loopback TCP (satisfies anti-bounce IP check)
	ftpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ftpLn.Close()
	ftpSvc := &FTPService{sandbox: newFTPSandbox()}
	var ftpEvents []protocol.Event
	var ftpMu sync.Mutex
	done := make(chan struct{})
	go func() {
		defer close(done)
		ftpServer, acceptErr := ftpLn.Accept()
		if acceptErr != nil {
			t.Errorf("ftpLn.Accept: %v", acceptErr)
			return
		}
		ftpSvc.handle(ftpServer, func(ev protocol.Event) {
			ftpMu.Lock()
			ftpEvents = append(ftpEvents, ev)
			ftpMu.Unlock()
		})
	}()
	ftpClient, err := net.Dial("tcp", ftpLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(ftpClient)
	if line, _ := reader.ReadString('\n'); !strings.HasPrefix(line, "220 ") {
		t.Fatalf("FTP banner = %q", line)
	}
	_, _ = io.WriteString(ftpClient, "USER ops\r\n")
	if line, _ := reader.ReadString('\n'); !strings.HasPrefix(line, "331 ") {
		t.Fatalf("FTP USER = %q", line)
	}
	_, _ = io.WriteString(ftpClient, "PASS secret\r\n")
	if line, _ := reader.ReadString('\n'); !strings.HasPrefix(line, "230 ") {
		t.Fatalf("FTP PASS = %q", line)
	}
	_, _ = io.WriteString(ftpClient, "EPSV\r\n")
	epsvLine, _ := reader.ReadString('\n')
	start := strings.Index(epsvLine, "|||")
	end := strings.Index(epsvLine[start+3:], "|")
	port, err := strconv.Atoi(epsvLine[start+3 : start+3+end])
	if err != nil {
		t.Fatalf("parse EPSV %q: %v", epsvLine, err)
	}
	dataConn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatalf("dial EPSV: %v", err)
	}
	_, _ = io.WriteString(ftpClient, "STOR big-ftp.elf\r\n")
	if line, _ := reader.ReadString('\n'); !strings.HasPrefix(line, "150 ") {
		t.Fatalf("FTP STOR 150 = %q", line)
	}
	if _, err := dataConn.Write(payload); err != nil {
		t.Fatal(err)
	}
	_ = dataConn.Close()
	if line, _ := reader.ReadString('\n'); !strings.HasPrefix(line, "226 ") {
		t.Fatalf("FTP STOR 226 = %q", line)
	}
	_, _ = io.WriteString(ftpClient, "QUIT\r\n")
	_, _ = reader.ReadString('\n')
	_ = ftpClient.Close()
	<-done

	var foundFTPEvent bool
	for _, ev := range ftpEvents {
		if ev.EventType == "ftp.upload" {
			foundFTPEvent = true
			if ev.Payload["captured_size"] != int(maxInMemoryUploadBytes) || ev.Payload["truncated"] != true {
				t.Fatalf("unexpected FTP event schema: %#v", ev.Payload)
			}
		}
	}
	if !foundFTPEvent {
		t.Fatal("missing ftp.upload event")
	}

	if len(captured) != 3 {
		t.Fatalf("expected 3 streamed uploads (scp, sftp, stor), got %+v", captured)
	}
	for _, got := range captured {
		if got.sha != wantSHA || got.size != int64(len(payload)) || got.trunc {
			t.Fatalf("unexpected streamed upload %+v", got)
		}
	}
}

func TestMultipartTruncatedBodyMarksStreamTruncated(t *testing.T) {
	boundary := "hn-trunc-boundary"
	contentType := "multipart/form-data; boundary=" + boundary
	// Cut off mid-part with no closing boundary (triggers io.ErrUnexpectedEOF).
	raw := []byte("--" + boundary + "\r\nContent-Disposition: form-data; name=\"file\"; filename=\"drop.bin\"\r\nContent-Type: application/octet-stream\r\n\r\npartial-payload-bytes")

	var gotTrunc bool
	var gotSize int64
	n := captureMultipartUploads(contentType, "/upload", raw, func(stream *UploadStream) {
		gotTrunc = stream.Truncated
		gotSize = stream.Size
	})
	if n != 1 || !gotTrunc || gotSize != int64(len("partial-payload-bytes")) {
		t.Fatalf("expected truncated multipart upload: n=%d trunc=%v size=%d", n, gotTrunc, gotSize)
	}
}
