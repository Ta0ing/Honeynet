package pots

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"os"
	"path"
	"strings"
	"sync"
	"sync/atomic"
)

const (
	// MaxSpoolMemoryBytes is the in-memory spool ceiling before overflowing to
	// a restricted 0600 temporary file (256 KiB).
	MaxSpoolMemoryBytes int64 = maxInMemoryUploadBytes
	// MaxSpoolFileBytes is the hard per-upload spool ceiling (16 MiB).
	MaxSpoolFileBytes int64 = 16 << 20
)

// UploadStream exposes a bounded captured upload (in memory up to 256 KiB, or
// backed by an unlinked-on-Cleanup 0600 temporary file up to 16 MiB) for
// deduplicated streaming upload to the server HNVAULT1 artifact vault.
type UploadStream struct {
	Kind       string // "sample" | "pcap"
	Protocol   string // "ssh" | "ftp" | "http"
	Transfer   string // "scp" | "sftp" | "stor" | "appe" | "multipart"
	Filename   string // sanitized basename only; never used in host file paths
	RemotePath string // virtual honeypot path for forensic context
	EventID    string // correlating protocol event ID when available
	SHA256     string // lowercase 64-hex SHA-256 of captured bytes
	Size       int64  // captured bytes (<= MaxSpoolFileBytes)
	TotalSeen  int64  // total bytes observed on wire (may exceed Size if truncated)
	Truncated  bool
	MIME       string // static magic-byte sniffed MIME
	Magic      string // short magic label ("ELF", "PE/MZ", etc.)

	openFunc    func() (io.ReadCloser, error)
	cleanupFunc func()
	cleanupOnce sync.Once
}

// Open returns a fresh reader positioned at byte 0 of the captured upload.
func (u *UploadStream) Open() (io.ReadCloser, error) {
	if u == nil || u.openFunc == nil {
		return nil, errors.New("upload stream unavailable")
	}
	return u.openFunc()
}

// Cleanup releases any backing temporary file. It is safe to call multiple times.
func (u *UploadStream) Cleanup() {
	if u == nil {
		return
	}
	u.cleanupOnce.Do(func() {
		if u.cleanupFunc != nil {
			u.cleanupFunc()
		}
	})
}

// UploadHandler receives captured upload streams synchronously during upload
// completion. Implementations MUST consume the stream before returning because
// Cleanup runs automatically once the callback returns.
type UploadHandler func(*UploadStream)

var activeUploadHandler atomic.Pointer[UploadHandler]

// SetUploadHandler installs an optional thread-safe callback for captured
// uploads and returns the previous handler (nil if none was registered).
// Passing nil restores the default zero-disk-write 256 KiB in-memory mode.
func SetUploadHandler(fn UploadHandler) UploadHandler {
	prevPtr := activeUploadHandler.Swap(wrapHandler(fn))
	if prevPtr == nil {
		return nil
	}
	return *prevPtr
}

func wrapHandler(fn UploadHandler) *UploadHandler {
	if fn == nil {
		return nil
	}
	return &fn
}

func currentUploadHandler() UploadHandler {
	ptr := activeUploadHandler.Load()
	if ptr == nil {
		return nil
	}
	return *ptr
}

// sanitizeSpoolFilename strips directory traversal, separators, control bytes,
// and NULs, keeping only a bounded display basename safe for forensic metadata.
func sanitizeSpoolFilename(raw string) string {
	s := strings.ReplaceAll(raw, `\`, "/")
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	base := strings.TrimSpace(path.Base(strings.TrimSpace(s)))
	base = strings.TrimLeft(base, ".")
	if base == "" || base == "/" {
		return "upload.bin"
	}
	if len(base) > 128 {
		base = base[:128]
	}
	return base
}

type uploadSpool struct {
	kind       string
	proto      string
	transfer   string
	remotePath string
	filename   string

	maxMem    int64
	maxTotal  int64
	allowDisk bool

	mem         bytes.Buffer
	preview     []byte
	sniff       []byte
	hasher      hash.Hash
	tmpFile     *os.File
	tmpPath     string
	diskFailed  bool
	size        int64
	totalSeen   int64
	truncated   bool
	cleaned     bool
	cleanupOnce sync.Once
}

func newUploadSpool(kind, proto, transfer, remotePath, filename string, maxMem, maxTotal int64, allowDisk bool) *uploadSpool {
	if kind == "" {
		kind = "sample"
	}
	if maxMem <= 0 {
		maxMem = MaxSpoolMemoryBytes
	}
	if maxTotal < maxMem {
		maxTotal = maxMem
	}
	return &uploadSpool{
		kind:       kind,
		proto:      proto,
		transfer:   transfer,
		remotePath: remotePath,
		filename:   sanitizeSpoolFilename(filename),
		maxMem:     maxMem,
		maxTotal:   maxTotal,
		allowDisk:  allowDisk,
		hasher:     sha256.New(),
	}
}

func (s *uploadSpool) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	origLen := len(p)
	s.totalSeen += int64(origLen)

	if len(s.preview) < int(s.maxMem) {
		take := min(int(s.maxMem)-len(s.preview), len(p))
		s.preview = append(s.preview, p[:take]...)
	}

	remainingCap := s.maxTotal - s.size
	if remainingCap <= 0 {
		s.truncated = true
		return origLen, nil
	}
	writeChunk := p
	if int64(len(writeChunk)) > remainingCap {
		writeChunk = writeChunk[:remainingCap]
		s.truncated = true
	}

	if len(s.sniff) < 512 {
		take := min(512-len(s.sniff), len(writeChunk))
		s.sniff = append(s.sniff, writeChunk[:take]...)
	}

	if s.tmpFile == nil {
		if s.size+int64(len(writeChunk)) <= s.maxMem {
			_, _ = s.mem.Write(writeChunk)
			_, _ = s.hasher.Write(writeChunk)
			s.size += int64(len(writeChunk))
			return origLen, nil
		}
		if !s.allowDisk || s.diskFailed || !s.spillToTempFile() {
			// Graceful fallback: keep only up to maxMem in memory without failing the pot.
			room := s.maxMem - s.size
			if room > 0 {
				take := writeChunk[:min(int64(len(writeChunk)), room)]
				_, _ = s.mem.Write(take)
				_, _ = s.hasher.Write(take)
				s.size += int64(len(take))
			}
			s.truncated = true
			return origLen, nil
		}
	}

	n, err := s.tmpFile.Write(writeChunk)
	if n > 0 {
		_, _ = s.hasher.Write(writeChunk[:n])
		s.size += int64(n)
	}
	if err != nil {
		s.truncated = true
		// Do not abort honeypot protocol handling on spool disk failure.
		return origLen, nil
	}
	return origLen, nil
}

// spillToTempFile creates a restricted 0600 host temporary file whose name
// never contains any attacker-supplied filename or path.
func (s *uploadSpool) spillToTempFile() bool {
	f, err := os.CreateTemp("", "hn-spool-*")
	if err != nil {
		s.diskFailed = true
		return false
	}
	if err := f.Chmod(0600); err != nil {
		name := f.Name()
		_ = f.Close()
		_ = os.Remove(name)
		s.diskFailed = true
		return false
	}
	if s.mem.Len() > 0 {
		if _, err := io.Copy(f, &s.mem); err != nil {
			name := f.Name()
			_ = f.Close()
			_ = os.Remove(name)
			s.diskFailed = true
			return false
		}
	}
	s.mem.Reset()
	s.tmpFile = f
	s.tmpPath = f.Name()
	return true
}

func (s *uploadSpool) Size() int64       { return s.size }
func (s *uploadSpool) TotalSeen() int64  { return s.totalSeen }
func (s *uploadSpool) Truncated() bool   { return s.truncated }
func (s *uploadSpool) TempPath() string  { return s.tmpPath }
func (s *uploadSpool) PreviewBytes() []byte {
	return s.preview
}

func (s *uploadSpool) Cleanup() {
	if s == nil {
		return
	}
	s.cleanupOnce.Do(func() {
		s.cleaned = true
		if s.tmpFile != nil {
			_ = s.tmpFile.Close()
			s.tmpFile = nil
		}
		if s.tmpPath != "" {
			_ = os.Remove(s.tmpPath)
			s.tmpPath = ""
		}
		s.mem.Reset()
	})
}

func (s *uploadSpool) Finalize(remotePath, eventID string) *UploadStream {
	if remotePath != "" {
		s.remotePath = remotePath
	}
	digest := hex.EncodeToString(s.hasher.Sum(nil))
	magic, mimeType := detectUploadMagicAndMIME(s.sniff)
	if s.tmpFile != nil {
		_ = s.tmpFile.Sync()
		_ = s.tmpFile.Close()
		s.tmpFile = nil
	}

	var openFn func() (io.ReadCloser, error)
	if s.tmpPath != "" {
		fp := s.tmpPath
		openFn = func() (io.ReadCloser, error) {
			return os.Open(fp)
		}
	} else {
		snapshot := append([]byte(nil), s.mem.Bytes()...)
		openFn = func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(snapshot)), nil
		}
	}

	return &UploadStream{
		Kind:        s.kind,
		Protocol:    s.proto,
		Transfer:    s.transfer,
		Filename:    s.filename,
		RemotePath:  s.remotePath,
		EventID:     eventID,
		SHA256:      digest,
		Size:        s.size,
		TotalSeen:   s.totalSeen,
		Truncated:   s.truncated,
		MIME:        mimeType,
		Magic:       magic,
		openFunc:    openFn,
		cleanupFunc: s.Cleanup,
	}
}

func dispatchUploadStream(handler UploadHandler, stream *UploadStream) {
	if stream == nil {
		return
	}
	defer stream.Cleanup()
	if handler != nil {
		handler(stream)
	}
}

func newMemoryUploadStream(proto, transfer, remotePath, filename, eventID string, data []byte, totalSeen int64, truncated bool) *UploadStream {
	sum := sha256.Sum256(data)
	magic, mimeType := detectUploadMagicAndMIME(data)
	snapshot := append([]byte(nil), data...)
	if totalSeen < int64(len(snapshot)) {
		totalSeen = int64(len(snapshot))
	}
	return &UploadStream{
		Kind:       "sample",
		Protocol:   proto,
		Transfer:   transfer,
		Filename:   sanitizeSpoolFilename(filename),
		RemotePath: remotePath,
		EventID:    eventID,
		SHA256:     hex.EncodeToString(sum[:]),
		Size:       int64(len(snapshot)),
		TotalSeen:  totalSeen,
		Truncated:  truncated,
		MIME:       mimeType,
		Magic:      magic,
		openFunc: func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(snapshot)), nil
		},
	}
}
