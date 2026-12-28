package pots

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"path"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/honeynet/honeynet/internal/agent/protocol"
	gossh "golang.org/x/crypto/ssh"
)

const (
	maxInMemoryUploadBytes = 256 << 10 // 256 KiB strict in-memory capture ceiling; ZERO disk writes
	maxUploadDrainBytes    = 512 << 10
	maxSFTPPacketBytes     = 128 << 10
	maxSFTPOpenHandles     = 16
)

func detectUploadMagicAndMIME(data []byte) (magic, contentType string) {
	switch {
	case len(data) >= 4 && data[0] == 0x7f && data[1] == 'E' && data[2] == 'L' && data[3] == 'F':
		return "ELF", "application/x-elf"
	case len(data) >= 2 && data[0] == 'M' && data[1] == 'Z':
		return "PE/MZ", "application/x-dosexec"
	case len(data) >= 4 && ((data[0] == 0xfe && data[1] == 0xed && data[2] == 0xfa && (data[3] == 0xce || data[3] == 0xcf)) ||
		(data[3] == 0xfe && data[2] == 0xed && data[1] == 0xfa && (data[0] == 0xce || data[0] == 0xcf)) ||
		(data[0] == 0xca && data[1] == 0xfe && data[2] == 0xba && data[3] == 0xbe)):
		return "Mach-O", "application/x-mach-binary"
	case len(data) >= 4 && bytes.Equal(data[:4], []byte("PK\x03\x04")):
		return "ZIP", "application/zip"
	case len(data) >= 2 && data[0] == 0x1f && data[1] == 0x8b:
		return "GZIP", "application/gzip"
	case len(data) >= 3 && bytes.Equal(data[:3], []byte("BZh")):
		return "BZIP2", "application/x-bzip2"
	case len(data) >= 6 && bytes.Equal(data[:6], []byte{0xfd, '7', 'z', 'X', 'Z', 0x00}):
		return "XZ", "application/x-xz"
	case len(data) >= 5 && bytes.Equal(data[:5], []byte("%PDF-")):
		return "PDF", "application/pdf"
	case len(data) >= 2 && data[0] == '#' && data[1] == '!':
		return "Shebang/Script", "text/x-shellscript"
	case bytes.Contains(data[:min(len(data), 512)], []byte("<?php")) || bytes.Contains(data[:min(len(data), 512)], []byte("<%@")):
		return "Webshell/Script", "application/x-httpd-php"
	case len(data) == 0:
		return "Empty", "application/x-empty"
	case utf8.Valid(data[:min(len(data), 4096)]):
		return "ASCII/UTF-8 Text", "text/plain; charset=utf-8"
	default:
		return "Binary", "application/octet-stream"
	}
}

func buildUploadForensicsPayload(proto, transfer, remotePath, filename string, data []byte, reportedSize int, truncated bool) map[string]any {
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	magic, contentType := detectUploadMagicAndMIME(data)
	if filename == "" {
		filename = path.Base(remotePath)
	}
	if reportedSize < len(data) {
		reportedSize = len(data)
	}

	fileArtifact := map[string]any{
		"kind":         "file",
		"protocol":     proto,
		"name":         filename,
		"path":         remotePath,
		"sha256":       digest,
		"size":         len(data),
		"magic":        magic,
		"content_type": contentType,
		"preview":      safePreview(string(data), maxArtifactPreviewBytes),
	}
	artifacts := []map[string]any{fileArtifact}
	for _, extracted := range ExtractArtifacts(proto, string(data)) {
		if len(artifacts) >= maxArtifactsPerEvent {
			break
		}
		artifacts = append(artifacts, extracted)
	}

	payload := map[string]any{
		"filename":      filename,
		"path":          remotePath,
		"sha256":        digest,
		"size":          reportedSize,
		"captured_size": len(data),
		"truncated":     truncated,
		"magic":         magic,
		"content_type":  contentType,
		"artifacts":     artifacts,
	}
	if transfer != "" {
		payload["transfer"] = transfer
	}
	return payload
}

// isSCPSinkCommand detects `scp -t <target>` (including flags like `-rt`, `-pt`, `-v -t`).
func isSCPSinkCommand(rawCmd string) (targetPath string, ok bool) {
	fields := strings.Fields(strings.TrimSpace(rawCmd))
	if len(fields) < 2 {
		return "", false
	}
	prog := path.Base(fields[0])
	if prog != "scp" {
		return "", false
	}
	sinkMode := false
	var lastArg string
	for _, f := range fields[1:] {
		if strings.HasPrefix(f, "-") && len(f) > 1 {
			if strings.Contains(f, "t") {
				sinkMode = true
			}
			continue
		}
		lastArg = strings.Trim(f, "'\"")
	}
	if !sinkMode {
		return "", false
	}
	if lastArg == "" {
		lastArg = "."
	}
	return lastArg, true
}

// handleSCPSink speaks the OpenSSH `scp -t` wire protocol purely in memory
// (<= 256 KiB per file, zero disk writes), recording uploads in the attacker's
// CoW VFS and emitting `ssh.upload` events.
func handleSCPSink(channel gossh.Channel, targetPath string, vfs *virtualShellSession, src, dst protocol.Endpoint, sink Sink) uint32 {
	if _, err := channel.Write([]byte{0}); err != nil {
		return 1
	}
	reader := bufio.NewReaderSize(io.LimitReader(channel, MaxSpoolFileBytes+maxUploadDrainBytes+1<<20), 4096)
	baseTarget := vfs.resolvePath(targetPath)
	dirStack := []string{baseTarget}

	for range 32 {
		line, err := reader.ReadString('\n')
		if err != nil {
			return 0
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			continue
		}
		switch line[0] {
		case 'T': // Preserve timestamps
			_, _ = channel.Write([]byte{0})

		case 'D': // Enter directory: D0755 0 dirname
			parts := strings.SplitN(line[1:], " ", 3)
			if len(parts) < 3 {
				_, _ = channel.Write([]byte{1, 's', 'c', 'p', ':', ' ', 'p', 'r', 'o', 't', 'o', 'c', 'o', 'l', ' ', 'e', 'r', 'r', 'o', 'r', '\n'})
				return 1
			}
			dirName := path.Base(strings.TrimSpace(parts[2]))
			nextDir := path.Join(dirStack[len(dirStack)-1], dirName)
			_ = vfs.makeDir(nextDir, true)
			dirStack = append(dirStack, nextDir)
			_, _ = channel.Write([]byte{0})

		case 'E': // Exit directory
			if len(dirStack) > 1 {
				dirStack = dirStack[:len(dirStack)-1]
			}
			_, _ = channel.Write([]byte{0})

		case 'C': // File transfer: C0644 <len> <filename>
			parts := strings.SplitN(line[1:], " ", 3)
			if len(parts) < 3 {
				_, _ = channel.Write([]byte{1, 's', 'c', 'p', ':', ' ', 'p', 'r', 'o', 't', 'o', 'c', 'o', 'l', ' ', 'e', 'r', 'r', 'o', 'r', '\n'})
				return 1
			}
			mode := parts[0]
			declaredLen, convErr := strconv.ParseInt(parts[1], 10, 64)
			if convErr != nil || declaredLen < 0 {
				return 1
			}
			filename := path.Base(strings.TrimSpace(parts[2]))
			if _, err := channel.Write([]byte{0}); err != nil {
				return 1
			}

			handler := currentUploadHandler()
			maxCapture := int64(maxInMemoryUploadBytes)
			if handler != nil {
				maxCapture = MaxSpoolFileBytes
			}
			captureLen := min(declaredLen, maxCapture)
			spool := newUploadSpool("sample", "ssh", "scp", "", filename, maxInMemoryUploadBytes, maxCapture, handler != nil)
			n, readErr := io.CopyN(spool, reader, captureLen)
			preview := spool.PreviewBytes()
			truncated := declaredLen > maxCapture || (readErr != nil && n < captureLen) || spool.Truncated()

			remaining := declaredLen - n
			if remaining > 0 {
				if remaining > int64(maxUploadDrainBytes) {
					// Record truncated capture immediately and terminate abusive large upload.
					destPath := resolveSCPDestFile(vfs, dirStack[len(dirStack)-1], filename)
					_ = vfs.writeFile(destPath, string(preview), false)
					upPayload := buildUploadForensicsPayload("ssh", "scp", destPath, filename, preview, int(declaredLen), true)
					upPayload["mode"] = mode
					ev := protocol.NewEvent("ssh.upload", src, dst, upPayload, "session", "upload")
					sink(ev)
					if handler != nil {
						stream := spool.Finalize(destPath, ev.EventID)
						stream.Truncated = true
						stream.TotalSeen = declaredLen
						dispatchUploadStream(handler, stream)
					} else {
						spool.Cleanup()
					}
					return 1
				}
				_, _ = io.CopyN(io.Discard, reader, remaining)
			}
			// Consume trailing NUL from client and acknowledge with NUL.
			_, _ = reader.ReadByte()
			_, _ = channel.Write([]byte{0})

			destPath := resolveSCPDestFile(vfs, dirStack[len(dirStack)-1], filename)
			_ = vfs.makeDir(path.Dir(destPath), true)
			_ = vfs.writeFile(destPath, string(preview), false)

			previewTruncated := truncated || declaredLen > int64(len(preview))
			upPayload := buildUploadForensicsPayload("ssh", "scp", destPath, filename, preview, int(declaredLen), previewTruncated)
			upPayload["mode"] = mode
			ev := protocol.NewEvent("ssh.upload", src, dst, upPayload, "session", "upload")
			sink(ev)
			if handler != nil {
				stream := spool.Finalize(destPath, ev.EventID)
				stream.Truncated = truncated
				if declaredLen > stream.TotalSeen {
					stream.TotalSeen = declaredLen
				}
				dispatchUploadStream(handler, stream)
			} else {
				spool.Cleanup()
			}

		default:
			return 0
		}
	}
	return 0
}

func resolveSCPDestFile(vfs *virtualShellSession, currentTarget, filename string) string {
	if vfs.isDir(currentTarget) {
		return path.Join(currentTarget, filename)
	}
	return currentTarget
}

// Pure-Go SFTP v3 protocol constants (draft-ietf-secsh-filexfer-02).
const (
	sshFXPInit     = 1
	sshFXPVersion  = 2
	sshFXPOpen     = 3
	sshFXPClose    = 4
	sshFXPRead     = 5
	sshFXPWrite    = 6
	sshFXPLstat    = 7
	sshFXPFstat    = 8
	sshFXPSetstat  = 9
	sshFXPFsetstat = 10
	sshFXPOpendir  = 11
	sshFXPReaddir  = 12
	sshFXPRemove   = 13
	sshFXPMkdir    = 14
	sshFXPRmdir    = 15
	sshFXPRealpath = 16
	sshFXPStat     = 17
	sshFXPRename   = 18

	sshFXPStatus = 101
	sshFXPHandle = 102
	sshFXPData   = 103
	sshFXPName   = 104
	sshFXPAttrs  = 105

	sshFXOK               = 0
	sshFXEOF              = 1
	sshFXNoSuchFile       = 2
	sshFXPermissionDenied = 3
	sshFXFailure          = 4
	sshFXOpUnsupported    = 8

	sshFXFRead   = 0x00000001
	sshFXFWrite  = 0x00000002
	sshFXFAppend = 0x00000004
	sshFXFCreat  = 0x00000008
	sshFXFTrunc  = 0x00000010
)

type sftpOpenHandle struct {
	path          string
	isDir         bool
	dirListed     bool
	writable      bool
	dirty         bool
	buf           []byte
	totalSize     int
	truncated     bool
	spool         *uploadSpool
	spoolDisabled bool
}

func handleSFTPSubsystem(channel io.ReadWriter, vfs *virtualShellSession, src, dst protocol.Endpoint, sink Sink) {
	handles := make(map[string]*sftpOpenHandle)
	nextID := 1

	flushDirtyHandle := func(h *sftpOpenHandle) {
		if h == nil {
			return
		}
		spool := h.spool
		h.spool = nil
		if !h.dirty {
			spool.Cleanup()
			return
		}
		h.dirty = false
		_ = vfs.makeDir(path.Dir(h.path), true)
		_ = vfs.writeFile(h.path, string(h.buf), false)
		upPayload := buildUploadForensicsPayload("ssh", "sftp", h.path, path.Base(h.path), h.buf, h.totalSize, h.truncated)
		ev := protocol.NewEvent("ssh.upload", src, dst, upPayload, "session", "upload")
		sink(ev)
		if handler := currentUploadHandler(); handler != nil {
			if spool != nil && !h.spoolDisabled {
				dispatchUploadStream(handler, spool.Finalize(h.path, ev.EventID))
				return
			}
			spool.Cleanup()
			dispatchUploadStream(handler, newMemoryUploadStream("ssh", "sftp", h.path, path.Base(h.path), ev.EventID, h.buf, int64(h.totalSize), h.truncated))
			return
		}
		spool.Cleanup()
	}
	defer func() {
		for _, h := range handles {
			flushDirtyHandle(h)
		}
	}()

	for range 512 {
		pktType, body, err := readSFTPPacket(channel)
		if err != nil {
			return
		}
		if pktType == sshFXPInit {
			// Reply SSH_FXP_VERSION (version = 3).
			var ver [4]byte
			binary.BigEndian.PutUint32(ver[:], 3)
			if writeSFTPPacket(channel, sshFXPVersion, ver[:]) != nil {
				return
			}
			continue
		}

		reqID, rest, ok := sftpReadUint32(body)
		if !ok {
			return
		}

		switch pktType {
		case sshFXPRealpath:
			rawPath, _, ok := sftpReadString(rest)
			if !ok {
				_ = writeSFTPStatus(channel, reqID, sshFXFailure, "bad path")
				continue
			}
			resolved := vfs.resolvePath(rawPath)
			_ = writeSFTPName(channel, reqID, []sftpNameItem{{filename: resolved, longname: resolved, isDir: vfs.isDir(resolved), size: 4096}})

		case sshFXPStat, sshFXPLstat:
			rawPath, _, ok := sftpReadString(rest)
			if !ok {
				_ = writeSFTPStatus(channel, reqID, sshFXFailure, "bad path")
				continue
			}
			resolved := vfs.resolvePath(rawPath)
			if vfs.isDir(resolved) {
				_ = writeSFTPAttrs(channel, reqID, true, 4096)
			} else if content, exists := vfs.readFile(resolved); exists {
				_ = writeSFTPAttrs(channel, reqID, false, uint64(len(content)))
			} else {
				_ = writeSFTPStatus(channel, reqID, sshFXNoSuchFile, "No such file")
			}

		case sshFXPFstat:
			handleID, _, ok := sftpReadString(rest)
			if !ok {
				_ = writeSFTPStatus(channel, reqID, sshFXFailure, "bad handle")
				continue
			}
			h := handles[handleID]
			if h == nil {
				_ = writeSFTPStatus(channel, reqID, sshFXFailure, "invalid handle")
				continue
			}
			if h.isDir {
				_ = writeSFTPAttrs(channel, reqID, true, 4096)
			} else {
				_ = writeSFTPAttrs(channel, reqID, false, uint64(len(h.buf)))
			}

		case sshFXPOpendir:
			rawPath, _, ok := sftpReadString(rest)
			if !ok || len(handles) >= maxSFTPOpenHandles {
				_ = writeSFTPStatus(channel, reqID, sshFXFailure, "cannot open directory")
				continue
			}
			resolved := vfs.resolvePath(rawPath)
			if !vfs.isDir(resolved) {
				_ = writeSFTPStatus(channel, reqID, sshFXNoSuchFile, "No such directory")
				continue
			}
			id := "d" + strconv.Itoa(nextID)
			nextID++
			handles[id] = &sftpOpenHandle{path: resolved, isDir: true}
			_ = writeSFTPHandle(channel, reqID, id)

		case sshFXPReaddir:
			handleID, _, ok := sftpReadString(rest)
			h := handles[handleID]
			if !ok || h == nil || !h.isDir {
				_ = writeSFTPStatus(channel, reqID, sshFXFailure, "invalid handle")
				continue
			}
			if h.dirListed {
				_ = writeSFTPStatus(channel, reqID, sshFXEOF, "EOF")
				continue
			}
			h.dirListed = true
			entries, _ := vfs.listDir(h.path)
			items := make([]sftpNameItem, 0, len(entries))
			for _, e := range entries {
				items = append(items, sftpNameItem{filename: e.Name, longname: e.Name, isDir: e.IsDir, size: uint64(e.Size)})
			}
			_ = writeSFTPName(channel, reqID, items)

		case sshFXPOpen:
			rawPath, rest, ok := sftpReadString(rest)
			if !ok {
				_ = writeSFTPStatus(channel, reqID, sshFXFailure, "bad path")
				continue
			}
			pflags, _, ok := sftpReadUint32(rest)
			if !ok || len(handles) >= maxSFTPOpenHandles {
				_ = writeSFTPStatus(channel, reqID, sshFXFailure, "cannot open file")
				continue
			}
			resolved := vfs.resolvePath(rawPath)
			if vfs.isDir(resolved) {
				_ = writeSFTPStatus(channel, reqID, sshFXFailure, "Is a directory")
				continue
			}
			writable := (pflags & (sshFXFWrite | sshFXFCreat | sshFXFAppend | sshFXFTrunc)) != 0
			existing, exists := vfs.readFile(resolved)
			if !exists && !writable {
				_ = writeSFTPStatus(channel, reqID, sshFXNoSuchFile, "No such file")
				continue
			}
			var initial []byte
			if exists && (pflags&sshFXFTrunc) == 0 {
				initial = []byte(existing)
				if len(initial) > maxInMemoryUploadBytes {
					initial = initial[:maxInMemoryUploadBytes]
				}
			}
			var spool *uploadSpool
			if writable && currentUploadHandler() != nil && len(initial) == 0 && (pflags&sshFXFAppend) == 0 {
				spool = newUploadSpool("sample", "ssh", "sftp", resolved, path.Base(resolved), maxInMemoryUploadBytes, MaxSpoolFileBytes, true)
			}
			id := "f" + strconv.Itoa(nextID)
			nextID++
			handles[id] = &sftpOpenHandle{
				path:      resolved,
				writable:  writable,
				dirty:     writable && (pflags&sshFXFCreat != 0) && !exists,
				buf:       initial,
				totalSize: len(initial),
				spool:     spool,
			}
			_ = writeSFTPHandle(channel, reqID, id)

		case sshFXPRead:
			handleID, rest, ok := sftpReadString(rest)
			if !ok {
				_ = writeSFTPStatus(channel, reqID, sshFXFailure, "bad handle")
				continue
			}
			offset, rest, ok := sftpReadUint64(rest)
			if !ok {
				_ = writeSFTPStatus(channel, reqID, sshFXFailure, "bad offset")
				continue
			}
			length, _, ok := sftpReadUint32(rest)
			h := handles[handleID]
			if !ok || h == nil || h.isDir {
				_ = writeSFTPStatus(channel, reqID, sshFXFailure, "invalid handle")
				continue
			}
			if offset >= uint64(len(h.buf)) {
				_ = writeSFTPStatus(channel, reqID, sshFXEOF, "EOF")
				continue
			}
			end := min(int(offset)+int(min(length, 32768)), len(h.buf))
			_ = writeSFTPData(channel, reqID, h.buf[int(offset):end])

		case sshFXPWrite:
			handleID, rest, ok := sftpReadString(rest)
			if !ok {
				_ = writeSFTPStatus(channel, reqID, sshFXFailure, "bad handle")
				continue
			}
			offset, rest, ok := sftpReadUint64(rest)
			if !ok {
				_ = writeSFTPStatus(channel, reqID, sshFXFailure, "bad offset")
				continue
			}
			chunk, _, ok := sftpReadBytes(rest)
			h := handles[handleID]
			if !ok || h == nil || h.isDir || !h.writable {
				_ = writeSFTPStatus(channel, reqID, sshFXPermissionDenied, "permission denied")
				continue
			}
			h.dirty = true
			if h.spool != nil && !h.spoolDisabled {
				if offset == uint64(h.spool.TotalSeen()) {
					_, _ = h.spool.Write(chunk)
				} else {
					h.spool.Cleanup()
					h.spool = nil
					h.spoolDisabled = true
				}
			}
			endPos := offset + uint64(len(chunk))
			if endPos > uint64(h.totalSize) {
				if endPos > 1<<30 {
					h.totalSize = 1 << 30
				} else {
					h.totalSize = int(endPos)
				}
			}
			if offset >= maxInMemoryUploadBytes {
				h.truncated = true
			} else {
				start := int(offset)
				maxEnd := min(start+len(chunk), maxInMemoryUploadBytes)
				if start+len(chunk) > maxInMemoryUploadBytes {
					h.truncated = true
				}
				if maxEnd > len(h.buf) {
					grown := make([]byte, maxEnd)
					copy(grown, h.buf)
					h.buf = grown
				}
				copy(h.buf[start:maxEnd], chunk[:maxEnd-start])
			}
			_ = writeSFTPStatus(channel, reqID, sshFXOK, "OK")

		case sshFXPClose:
			handleID, _, ok := sftpReadString(rest)
			if !ok {
				_ = writeSFTPStatus(channel, reqID, sshFXFailure, "bad handle")
				continue
			}
			h := handles[handleID]
			delete(handles, handleID)
			flushDirtyHandle(h)
			_ = writeSFTPStatus(channel, reqID, sshFXOK, "OK")

		case sshFXPMkdir:
			rawPath, _, ok := sftpReadString(rest)
			if !ok {
				_ = writeSFTPStatus(channel, reqID, sshFXFailure, "bad path")
				continue
			}
			if err := vfs.makeDir(vfs.resolvePath(rawPath), true); err != nil {
				_ = writeSFTPStatus(channel, reqID, sshFXFailure, err.Error())
			} else {
				_ = writeSFTPStatus(channel, reqID, sshFXOK, "OK")
			}

		case sshFXPRemove, sshFXPRmdir:
			rawPath, _, ok := sftpReadString(rest)
			if !ok {
				_ = writeSFTPStatus(channel, reqID, sshFXFailure, "bad path")
				continue
			}
			if err := vfs.removePath(vfs.resolvePath(rawPath), pktType == sshFXPRmdir, false); err != nil {
				_ = writeSFTPStatus(channel, reqID, sshFXNoSuchFile, err.Error())
			} else {
				_ = writeSFTPStatus(channel, reqID, sshFXOK, "OK")
			}

		case sshFXPRename:
			oldRaw, rest, ok1 := sftpReadString(rest)
			newRaw, _, ok2 := sftpReadString(rest)
			if !ok1 || !ok2 {
				_ = writeSFTPStatus(channel, reqID, sshFXFailure, "bad rename")
				continue
			}
			oldAbs := vfs.resolvePath(oldRaw)
			newAbs := vfs.resolvePath(newRaw)
			if content, exists := vfs.readFile(oldAbs); exists {
				_ = vfs.writeFile(newAbs, content, false)
				_ = vfs.removePath(oldAbs, false, true)
				_ = writeSFTPStatus(channel, reqID, sshFXOK, "OK")
			} else {
				_ = writeSFTPStatus(channel, reqID, sshFXNoSuchFile, "No such file")
			}

		case sshFXPSetstat, sshFXPFsetstat:
			_ = writeSFTPStatus(channel, reqID, sshFXOK, "OK")

		default:
			_ = writeSFTPStatus(channel, reqID, sshFXOpUnsupported, "Operation unsupported")
		}
	}
}

func readSFTPPacket(r io.Reader) (byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	length := int(binary.BigEndian.Uint32(hdr[0:4]))
	if length < 1 || length > maxSFTPPacketBytes {
		return 0, nil, errors.New("invalid SFTP packet length")
	}
	body := make([]byte, length-1)
	if _, err := io.ReadFull(r, body); err != nil {
		return 0, nil, err
	}
	return hdr[4], body, nil
}

func writeSFTPPacket(w io.Writer, pktType byte, body []byte) error {
	pkt := make([]byte, 5+len(body))
	binary.BigEndian.PutUint32(pkt[0:4], uint32(1+len(body)))
	pkt[4] = pktType
	copy(pkt[5:], body)
	_, err := w.Write(pkt)
	return err
}

func sftpReadUint32(b []byte) (uint32, []byte, bool) {
	if len(b) < 4 {
		return 0, nil, false
	}
	return binary.BigEndian.Uint32(b[:4]), b[4:], true
}

func sftpReadUint64(b []byte) (uint64, []byte, bool) {
	if len(b) < 8 {
		return 0, nil, false
	}
	return binary.BigEndian.Uint64(b[:8]), b[8:], true
}

func sftpReadBytes(b []byte) ([]byte, []byte, bool) {
	n, rest, ok := sftpReadUint32(b)
	if !ok || int(n) < 0 || int(n) > len(rest) {
		return nil, nil, false
	}
	return rest[:n], rest[n:], true
}

func sftpReadString(b []byte) (string, []byte, bool) {
	raw, rest, ok := sftpReadBytes(b)
	if !ok {
		return "", nil, false
	}
	return string(raw), rest, true
}

func sftpAppendUint32(dst []byte, v uint32) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return append(dst, b[:]...)
}

func sftpAppendUint64(dst []byte, v uint64) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	return append(dst, b[:]...)
}

func sftpAppendString(dst []byte, s string) []byte {
	dst = sftpAppendUint32(dst, uint32(len(s)))
	return append(dst, s...)
}

func sftpAppendAttrs(dst []byte, isDir bool, size uint64) []byte {
	// SSH_FILEXFER_ATTR_SIZE (0x01) | SSH_FILEXFER_ATTR_PERMISSIONS (0x04)
	dst = sftpAppendUint32(dst, 0x00000005)
	dst = sftpAppendUint64(dst, size)
	perm := uint32(0100644)
	if isDir {
		perm = 0040755
	}
	return sftpAppendUint32(dst, perm)
}

func writeSFTPStatus(w io.Writer, reqID, code uint32, msg string) error {
	var b []byte
	b = sftpAppendUint32(b, reqID)
	b = sftpAppendUint32(b, code)
	b = sftpAppendString(b, msg)
	b = sftpAppendString(b, "en")
	return writeSFTPPacket(w, sshFXPStatus, b)
}

func writeSFTPHandle(w io.Writer, reqID uint32, handle string) error {
	var b []byte
	b = sftpAppendUint32(b, reqID)
	b = sftpAppendString(b, handle)
	return writeSFTPPacket(w, sshFXPHandle, b)
}

func writeSFTPData(w io.Writer, reqID uint32, data []byte) error {
	var b []byte
	b = sftpAppendUint32(b, reqID)
	b = sftpAppendUint32(b, uint32(len(data)))
	b = append(b, data...)
	return writeSFTPPacket(w, sshFXPData, b)
}

func writeSFTPAttrs(w io.Writer, reqID uint32, isDir bool, size uint64) error {
	var b []byte
	b = sftpAppendUint32(b, reqID)
	b = sftpAppendAttrs(b, isDir, size)
	return writeSFTPPacket(w, sshFXPAttrs, b)
}

type sftpNameItem struct {
	filename string
	longname string
	isDir    bool
	size     uint64
}

func writeSFTPName(w io.Writer, reqID uint32, items []sftpNameItem) error {
	var b []byte
	b = sftpAppendUint32(b, reqID)
	b = sftpAppendUint32(b, uint32(len(items)))
	for _, it := range items {
		b = sftpAppendString(b, it.filename)
		b = sftpAppendString(b, it.longname)
		b = sftpAppendAttrs(b, it.isDir, it.size)
	}
	return writeSFTPPacket(w, sshFXPName, b)
}
