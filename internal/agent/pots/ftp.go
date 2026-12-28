package pots

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

type FTPService struct {
	listener net.Listener
	once     sync.Once
	sandbox  *EphemeralSandbox
}

func newFTPSandbox() *EphemeralSandbox {
	return NewEphemeralSandbox(SandboxOptions{
		MaxSources:          DefaultSandboxMaxSources,
		MaxEntriesPerSource: 128,
		MaxValueBytes:       16 << 10,
		TTL:                 DefaultSandboxTTL,
		BaselineKV: map[string]string{
			vfsDirPrefix + "/srv":                          "1",
			vfsDirPrefix + "/srv/ftp":                      "1",
			vfsDirPrefix + "/srv/ftp/pub":                  "1",
			vfsDirPrefix + "/srv/ftp/incoming":             "1",
			vfsFilePrefix + "/srv/ftp/README.txt":          "Authorized enterprise file transfer repository.\r\nAll transfers are logged.\r\n",
			vfsFilePrefix + "/srv/ftp/pub/backup-info.txt": "Nightly archive rotation: 02:00 UTC\r\n",
		},
	})
}

func (s *FTPService) Start(ctx context.Context, target protocol.PotTarget, sink Sink) error {
	listener, err := listenTCP(ctx, target)
	if err != nil {
		return err
	}
	s.listener = listener
	stateful := true
	if raw, ok := target.Config["stateful_sandbox"].(bool); ok {
		stateful = raw
	}
	if stateful {
		s.sandbox = newFTPSandbox()
	}
	go acceptLoop(ctx, listener, func(conn net.Conn) { s.handle(conn, sinkForConn(conn, sink)) })
	return nil
}

func (s *FTPService) Stop() error {
	if s.listener == nil {
		return nil
	}
	var err error
	s.once.Do(func() { err = s.listener.Close() })
	return err
}

func (s *FTPService) handle(conn net.Conn, sink Sink) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Minute))
	reader := bufio.NewReader(io.LimitReader(conn, 64<<10))
	src, dst := endpoint(conn.RemoteAddr()), endpoint(conn.LocalAddr())

	sb := s.sandbox
	if sb == nil {
		sb = newFTPSandbox()
	}
	vfs := newVirtualShellSession("ftp", "ftp-srv", defaultSSHBanner, sb, src, dst)
	vfs.home = "/srv/ftp"
	vfs.cwd = "/srv/ftp"

	var pasvLn *net.TCPListener
	closePasv := func() {
		if pasvLn != nil {
			_ = pasvLn.Close()
			pasvLn = nil
		}
	}
	defer closePasv()

	openPasv := func() (*net.TCPAddr, error) {
		closePasv()
		bindIP := net.ParseIP(dst.IP)
		if bindIP == nil {
			bindIP = net.ParseIP("127.0.0.1")
		}
		ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: bindIP, Port: 0})
		if err != nil {
			return nil, err
		}
		pasvLn = ln
		return ln.Addr().(*net.TCPAddr), nil
	}

	acceptPasv := func() (net.Conn, error) {
		if pasvLn == nil {
			return nil, io.EOF
		}
		ln := pasvLn
		pasvLn = nil
		defer ln.Close()
		_ = ln.SetDeadline(time.Now().Add(10 * time.Second))
		dc, err := ln.Accept()
		if err != nil {
			return nil, err
		}
		// Prevent cross-host FTP bounce hijacking: data peer IP must match control peer IP.
		if dataPeer := endpoint(dc.RemoteAddr()); src.IP != "" && dataPeer.IP != "" && dataPeer.IP != src.IP {
			_ = dc.Close()
			return nil, io.ErrUnexpectedEOF
		}
		_ = dc.SetDeadline(time.Now().Add(15 * time.Second))
		return dc, nil
	}

	_, _ = io.WriteString(conn, "220 (vsFTPd 3.0.5)\r\n")
	username := ""
	authenticated := false
	for range 256 {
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
		cmdPayload := map[string]any{"command": command, "argument": redactedFTPArgument(command, argument)}
		if command != "PASS" {
			attachArtifacts(cmdPayload, "ftp", argument)
		}
		sink(protocol.NewEvent("ftp.command", src, dst, cmdPayload, "session"))

		switch command {
		case "USER":
			username = argument
			_, _ = io.WriteString(conn, "331 Please specify the password.\r\n")

		case "PASS":
			credPayload := map[string]any{"username": username, "password": argument}
			attachAuthAttempt(credPayload, "ftp", "password", username, argument, nil)
			sink(protocol.NewEvent("ftp.credential", src, dst, credPayload, "credential"))
			if username == "" {
				_, _ = io.WriteString(conn, "503 Login with USER first.\r\n")
				continue
			}
			authenticated = true
			_, _ = io.WriteString(conn, "230 Login successful.\r\n")

		case "SYST":
			if !authenticated {
				_, _ = io.WriteString(conn, "530 Please login with USER and PASS.\r\n")
				continue
			}
			_, _ = io.WriteString(conn, "215 UNIX Type: L8\r\n")

		case "FEAT":
			_, _ = io.WriteString(conn, "211-Features:\r\n UTF8\r\n PASV\r\n EPSV\r\n SIZE\r\n211 End\r\n")

		case "PWD", "XPWD":
			if !authenticated {
				_, _ = io.WriteString(conn, "530 Please login with USER and PASS.\r\n")
				continue
			}
			_, _ = fmt.Fprintf(conn, "257 %q is the current directory\r\n", vfs.cwd)

		case "CWD":
			if !authenticated {
				_, _ = io.WriteString(conn, "530 Please login with USER and PASS.\r\n")
				continue
			}
			dest := vfs.home
			if argument != "" {
				dest = vfs.resolvePath(argument)
			}
			if !vfs.isDir(dest) {
				_, _ = io.WriteString(conn, "550 Failed to change directory.\r\n")
				continue
			}
			vfs.cwd = dest
			_, _ = io.WriteString(conn, "250 Directory successfully changed.\r\n")

		case "CDUP", "XCUP":
			if !authenticated {
				_, _ = io.WriteString(conn, "530 Please login with USER and PASS.\r\n")
				continue
			}
			vfs.cwd = path.Dir(vfs.cwd)
			if vfs.cwd == "." || vfs.cwd == "" {
				vfs.cwd = "/"
			}
			_, _ = io.WriteString(conn, "250 Directory successfully changed.\r\n")

		case "MKD", "XMKD":
			if !authenticated {
				_, _ = io.WriteString(conn, "530 Please login with USER and PASS.\r\n")
				continue
			}
			if argument == "" {
				_, _ = io.WriteString(conn, "501 Syntax error in parameters.\r\n")
				continue
			}
			dest := vfs.resolvePath(argument)
			if err := vfs.makeDir(dest, true); err != nil {
				_, _ = io.WriteString(conn, "550 Create directory operation failed.\r\n")
				continue
			}
			_, _ = fmt.Fprintf(conn, "257 %q created\r\n", dest)

		case "DELE":
			if !authenticated {
				_, _ = io.WriteString(conn, "530 Please login with USER and PASS.\r\n")
				continue
			}
			if argument == "" {
				_, _ = io.WriteString(conn, "501 Syntax error in parameters.\r\n")
				continue
			}
			if err := vfs.removePath(vfs.resolvePath(argument), false, false); err != nil {
				_, _ = io.WriteString(conn, "550 Delete operation failed.\r\n")
				continue
			}
			_, _ = io.WriteString(conn, "250 Delete operation successful.\r\n")

		case "RMD", "XRMD":
			if !authenticated {
				_, _ = io.WriteString(conn, "530 Please login with USER and PASS.\r\n")
				continue
			}
			if argument == "" {
				_, _ = io.WriteString(conn, "501 Syntax error in parameters.\r\n")
				continue
			}
			if err := vfs.removePath(vfs.resolvePath(argument), true, false); err != nil {
				_, _ = io.WriteString(conn, "550 Remove directory operation failed.\r\n")
				continue
			}
			_, _ = io.WriteString(conn, "250 Remove directory operation successful.\r\n")

		case "SIZE":
			if !authenticated {
				_, _ = io.WriteString(conn, "530 Please login with USER and PASS.\r\n")
				continue
			}
			if argument == "" {
				_, _ = io.WriteString(conn, "501 Syntax error in parameters.\r\n")
				continue
			}
			content, ok := vfs.readFile(vfs.resolvePath(argument))
			if !ok {
				_, _ = io.WriteString(conn, "550 Could not get file size.\r\n")
				continue
			}
			_, _ = fmt.Fprintf(conn, "213 %d\r\n", len(content))

		case "TYPE":
			if !authenticated {
				_, _ = io.WriteString(conn, "530 Please login with USER and PASS.\r\n")
				continue
			}
			_, _ = io.WriteString(conn, "200 Switching transfer mode.\r\n")

		case "PASV":
			if !authenticated {
				_, _ = io.WriteString(conn, "530 Please login with USER and PASS.\r\n")
				continue
			}
			addr, err := openPasv()
			if err != nil {
				_, _ = io.WriteString(conn, "425 Cannot open data connection.\r\n")
				continue
			}
			ip4 := addr.IP.To4()
			if ip4 == nil {
				if local4 := net.ParseIP(dst.IP).To4(); local4 != nil {
					ip4 = local4
				} else {
					closePasv()
					_, _ = io.WriteString(conn, "522 Network protocol not supported, use EPSV.\r\n")
					continue
				}
			}
			if ip4.IsUnspecified() {
				ip4 = net.IPv4(127, 0, 0, 1).To4()
			}
			p1, p2 := addr.Port>>8, addr.Port&0xff
			_, _ = fmt.Fprintf(conn, "227 Entering Passive Mode (%d,%d,%d,%d,%d,%d).\r\n",
				ip4[0], ip4[1], ip4[2], ip4[3], p1, p2)

		case "EPSV":
			if !authenticated {
				_, _ = io.WriteString(conn, "530 Please login with USER and PASS.\r\n")
				continue
			}
			if strings.EqualFold(argument, "ALL") {
				_, _ = io.WriteString(conn, "200 EPSV ALL ok.\r\n")
				continue
			}
			addr, err := openPasv()
			if err != nil {
				_, _ = io.WriteString(conn, "425 Cannot open data connection.\r\n")
				continue
			}
			_, _ = fmt.Fprintf(conn, "229 Entering Extended Passive Mode (|||%d|).\r\n", addr.Port)

		case "LIST", "NLST":
			if !authenticated {
				_, _ = io.WriteString(conn, "530 Please login with USER and PASS.\r\n")
				continue
			}
			if pasvLn == nil {
				_, _ = io.WriteString(conn, "425 Use PASV or EPSV first.\r\n")
				continue
			}
			targetDir := vfs.cwd
			if argument != "" && !strings.HasPrefix(argument, "-") {
				targetDir = vfs.resolvePath(argument)
			}
			_, _ = io.WriteString(conn, "150 Here comes the directory listing.\r\n")
			dc, err := acceptPasv()
			if err != nil {
				_, _ = io.WriteString(conn, "425 Failed to establish connection.\r\n")
				continue
			}
			if command == "NLST" {
				entries, _ := vfs.listDir(targetDir)
				for _, e := range entries {
					if !strings.HasPrefix(e.Name, ".") {
						_, _ = io.WriteString(dc, e.Name+"\r\n")
					}
				}
			} else {
				_, _ = io.WriteString(dc, vfs.formatFTPDirectoryListing(targetDir))
			}
			_ = dc.Close()
			_, _ = io.WriteString(conn, "226 Directory send OK.\r\n")

		case "RETR":
			if !authenticated {
				_, _ = io.WriteString(conn, "530 Please login with USER and PASS.\r\n")
				continue
			}
			if pasvLn == nil {
				_, _ = io.WriteString(conn, "425 Use PASV or EPSV first.\r\n")
				continue
			}
			content, ok := vfs.readFile(vfs.resolvePath(argument))
			if !ok {
				closePasv()
				_, _ = io.WriteString(conn, "550 Failed to open file.\r\n")
				continue
			}
			_, _ = io.WriteString(conn, "150 Opening BINARY mode data connection.\r\n")
			dc, err := acceptPasv()
			if err != nil {
				_, _ = io.WriteString(conn, "425 Failed to establish connection.\r\n")
				continue
			}
			_, _ = io.WriteString(dc, content)
			_ = dc.Close()
			_, _ = io.WriteString(conn, "226 Transfer complete.\r\n")

		case "STOR", "APPE":
			if !authenticated {
				_, _ = io.WriteString(conn, "530 Please login with USER and PASS.\r\n")
				continue
			}
			if pasvLn == nil {
				_, _ = io.WriteString(conn, "425 Use PASV or EPSV first.\r\n")
				continue
			}
			if argument == "" {
				closePasv()
				_, _ = io.WriteString(conn, "501 Missing filename.\r\n")
				continue
			}
			destPath := vfs.resolvePath(argument)
			if vfs.isDir(destPath) {
				closePasv()
				_, _ = io.WriteString(conn, "553 Could not create file.\r\n")
				continue
			}
			_, _ = io.WriteString(conn, "150 Ok to send data.\r\n")
			dc, err := acceptPasv()
			if err != nil {
				_, _ = io.WriteString(conn, "425 Failed to establish connection.\r\n")
				continue
			}
			handler := currentUploadHandler()
			var raw []byte
			var totalObserved int
			var truncated bool
			var spool *uploadSpool
			if handler != nil {
				spool = newUploadSpool("sample", "ftp", strings.ToLower(command), destPath, path.Base(destPath), maxInMemoryUploadBytes, MaxSpoolFileBytes, true)
				_, _ = io.Copy(spool, io.LimitReader(dc, MaxSpoolFileBytes+1))
				raw = spool.PreviewBytes()
				truncated = spool.Truncated()
				totalObserved = int(spool.TotalSeen())
				if truncated {
					extra, _ := io.CopyN(io.Discard, dc, maxUploadDrainBytes)
					totalObserved += int(extra)
				}
			} else {
				raw, _ = io.ReadAll(io.LimitReader(dc, maxInMemoryUploadBytes+1))
				truncated = len(raw) > maxInMemoryUploadBytes
				totalObserved = len(raw)
				if truncated {
					raw = raw[:maxInMemoryUploadBytes]
					extra, _ := io.CopyN(io.Discard, dc, maxUploadDrainBytes)
					totalObserved += int(extra)
				}
			}
			_ = dc.Close()

			_ = vfs.makeDir(path.Dir(destPath), true)
			_ = vfs.writeFile(destPath, string(raw), command == "APPE")

			previewTruncated := truncated || totalObserved > len(raw)
			upPayload := buildUploadForensicsPayload("ftp", strings.ToLower(command), destPath, path.Base(destPath), raw, totalObserved, previewTruncated)
			if username != "" {
				upPayload["username"] = username
			}
			ev := protocol.NewEvent("ftp.upload", src, dst, upPayload, "session", "upload")
			sink(ev)
			if handler != nil && spool != nil {
				stream := spool.Finalize(destPath, ev.EventID)
				if int64(totalObserved) > stream.TotalSeen {
					stream.TotalSeen = int64(totalObserved)
				}
				dispatchUploadStream(handler, stream)
			} else if spool != nil {
				spool.Cleanup()
			}
			_, _ = io.WriteString(conn, "226 Transfer complete.\r\n")

		case "QUIT":
			_, _ = io.WriteString(conn, "221 Goodbye.\r\n")
			return

		case "NOOP", "OPTS", "ALLO", "REST":
			_, _ = io.WriteString(conn, "200 Command okay.\r\n")

		default:
			_, _ = io.WriteString(conn, "500 Unknown command.\r\n")
		}
	}
}

func redactedFTPArgument(command, argument string) string {
	if command == "PASS" {
		return "***"
	}
	return argument
}

func formatPASVPort(port int) string {
	return strconv.Itoa(port>>8) + "," + strconv.Itoa(port&0xff)
}
