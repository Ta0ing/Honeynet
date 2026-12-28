package vault

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/klauspost/compress/zstd"
	"golang.org/x/crypto/chacha20poly1305"
)

var (
	ErrInvalidSHA256  = errors.New("invalid sha256 digest")
	ErrInvalidKind    = errors.New("invalid artifact kind")
	ErrObjectNotFound = errors.New("vault object not found")
	ErrObjectTooLarge = errors.New("vault object exceeds max size")
	ErrDigestMismatch = errors.New("artifact sha256 digest mismatch")
	ErrSizeMismatch   = errors.New("artifact size mismatch")
	ErrQuotaExceeded  = errors.New("vault quota or free disk ratio exceeded")
	ErrCorruptObject  = errors.New("vault object is corrupt")
)

// Config configures a Vault instance.
type Config struct {
	RootDir          string
	MasterKey        []byte
	MaxVaultBytes    int64   // Defaults to 10 GiB
	MaxObjectSize    int64   // Defaults to 16 MiB
	MinFreeDiskRatio float64 // Defaults to 0.10 (10%)
	Backend          BlobBackend
}

// ObjectInfo summarizes a stored object returned by List.
type ObjectInfo struct {
	SHA256     string `json:"sha256"`
	Key        string `json:"key"`
	StoredSize int64  `json:"stored_size"`
}

// Stats reports current vault capacity and disk health metrics.
type Stats struct {
	UsedBytes     int64   `json:"used_bytes"`
	QuotaBytes    int64   `json:"quota_bytes"`
	ObjectCount   int64   `json:"object_count"`
	FreeDiskRatio float64 `json:"free_disk_ratio"`
}

const maxConcurrentPuts = 4

// Vault stores malware samples and PCAP slices in inert HNVAULT1 armored CAS form.
type Vault struct {
	backend          BlobBackend
	masterKey        []byte
	maxVaultBytes    int64
	maxObjectSize    int64
	minFreeDiskRatio float64
	putSem           chan struct{}

	mu            sync.Mutex
	usedBytes     int64
	reservedBytes int64
	objectCount   int64
}

// LoadOrCreateKey loads a 32-byte master key (raw 32B or 64-hex) from path,
// generating and atomically persisting one with mode 0600 if it does not exist.
func LoadOrCreateKey(path string) ([]byte, error) {
	if raw, err := os.ReadFile(path); err == nil {
		if len(raw) == chacha20poly1305.KeySize {
			return append([]byte(nil), raw...), nil
		}
		trimmed := strings.TrimSpace(string(raw))
		if len(trimmed) == chacha20poly1305.KeySize*2 {
			decoded, decErr := hex.DecodeString(trimmed)
			if decErr == nil && len(decoded) == chacha20poly1305.KeySize {
				return decoded, nil
			}
		}
		return nil, fmt.Errorf("invalid vault master key length at %s", path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	key := make([]byte, chacha20poly1305.KeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if errors.Is(err, os.ErrExist) {
		return LoadOrCreateKey(path)
	}
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(0600); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return nil, err
	}
	if _, err := f.Write(key); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return nil, err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return nil, err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return nil, err
	}
	return key, nil
}

// New initializes a Vault backed by cfg.Backend (or LocalFSBackend at cfg.RootDir).
func New(cfg Config) (*Vault, error) {
	if len(cfg.MasterKey) != chacha20poly1305.KeySize {
		return nil, fmt.Errorf("vault master key must be %d bytes", chacha20poly1305.KeySize)
	}
	backend := cfg.Backend
	if backend == nil {
		local, err := NewLocalFSBackend(cfg.RootDir)
		if err != nil {
			return nil, err
		}
		backend = local
	}
	maxVault := cfg.MaxVaultBytes
	if maxVault <= 0 {
		maxVault = DefaultMaxVaultBytes
	}
	maxObj := cfg.MaxObjectSize
	if maxObj <= 0 {
		maxObj = DefaultMaxObjectSize
	}
	minFree := cfg.MinFreeDiskRatio
	if minFree <= 0 {
		minFree = DefaultMinFreeRatio
	}
	v := &Vault{
		backend:          backend,
		masterKey:        append([]byte(nil), cfg.MasterKey...),
		maxVaultBytes:    maxVault,
		maxObjectSize:    maxObj,
		minFreeDiskRatio: minFree,
		putSem:           make(chan struct{}, maxConcurrentPuts),
	}
	existing, err := backend.List(context.Background())
	if err != nil {
		return nil, err
	}
	for _, obj := range existing {
		v.usedBytes += obj.Size
		v.objectCount++
	}
	return v, nil
}

// Exists checks whether an object with the given canonical SHA-256 exists.
func (v *Vault) Exists(ctx context.Context, sha256Hex string) (bool, error) {
	key, err := ObjectKey(sha256Hex)
	if err != nil {
		return false, err
	}
	return v.backend.Exists(ctx, key)
}

func (v *Vault) checkQuotaLocked(ctx context.Context, projectedBytes int64) error {
	if v.usedBytes+v.reservedBytes+projectedBytes > v.maxVaultBytes {
		return ErrQuotaExceeded
	}
	ratio, err := v.backend.FreeSpaceRatio(ctx)
	if err != nil {
		return fmt.Errorf("%w: free disk check failed: %v", ErrQuotaExceeded, err)
	}
	if ratio < v.minFreeDiskRatio {
		return fmt.Errorf("%w: free disk ratio %.4f below %.4f", ErrQuotaExceeded, ratio, v.minFreeDiskRatio)
	}
	return nil
}

// PutStream ingests plaintext from r, verifies its SHA-256 digest and size,
// compresses with zstd, encrypts in 64 KiB XChaCha20-Poly1305 frames with an
// inert HNVAULT1 header, and stores atomically at the CAS key.
//
// If the object already exists, PutStream performs zero rewrite and returns
// deduped=true. When meta.OriginalSHA256 is empty (unknown digest), bytes are
// zstd-compressed in memory (never written to disk unencrypted) prior to AEAD
// framing.
func (v *Vault) PutStream(ctx context.Context, meta ObjectHeader, r io.Reader) (ObjectHeader, bool, error) {
	kind, err := ValidateKind(meta.ArtifactKind)
	if err != nil {
		return ObjectHeader{}, false, err
	}
	meta.ArtifactKind = kind
	if meta.CapturedAtUnix <= 0 {
		meta.CapturedAtUnix = time.Now().UTC().Unix()
	}

	var expectedSHA string
	if strings.TrimSpace(meta.OriginalSHA256) != "" {
		expectedSHA, err = ValidateSHA256(meta.OriginalSHA256)
		if err != nil {
			return ObjectHeader{}, false, err
		}
		meta.OriginalSHA256 = expectedSHA
		exists, err := v.Exists(ctx, expectedSHA)
		if err != nil {
			return ObjectHeader{}, false, err
		}
		if exists {
			existingHdr, inspectErr := v.InspectHeader(ctx, expectedSHA)
			if inspectErr == nil {
				return existingHdr, true, nil
			}
			return meta, true, nil
		}
	}

	if meta.OriginalSize > v.maxObjectSize {
		return ObjectHeader{}, false, ErrObjectTooLarge
	}

	if v.putSem != nil {
		select {
		case v.putSem <- struct{}{}:
			defer func() { <-v.putSem }()
		case <-ctx.Done():
			return ObjectHeader{}, false, ctx.Err()
		}
	}

	// Read bounded plaintext, hash SHA-256, sniff magic MIME, and zstd-compress
	// without ever writing raw plaintext malware bytes to disk.
	hasher := sha256.New()
	var sniffBuf []byte
	var compressed bytes.Buffer
	zw, err := zstd.NewWriter(&compressed, zstd.WithEncoderLevel(zstd.SpeedDefault))
	if err != nil {
		return ObjectHeader{}, false, err
	}

	buf := make([]byte, 32<<10)
	var totalPlain int64
	limited := io.LimitReader(r, v.maxObjectSize+1)
	for {
		n, readErr := limited.Read(buf)
		if n > 0 {
			totalPlain += int64(n)
			if totalPlain > v.maxObjectSize {
				_ = zw.Close()
				return ObjectHeader{}, false, ErrObjectTooLarge
			}
			chunk := buf[:n]
			if len(sniffBuf) < 512 {
				take := min(512-len(sniffBuf), len(chunk))
				sniffBuf = append(sniffBuf, chunk[:take]...)
			}
			_, _ = hasher.Write(chunk)
			if _, werr := zw.Write(chunk); werr != nil {
				_ = zw.Close()
				return ObjectHeader{}, false, werr
			}
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			_ = zw.Close()
			return ObjectHeader{}, false, readErr
		}
	}
	if err := zw.Close(); err != nil {
		return ObjectHeader{}, false, err
	}

	actualSHA := hex.EncodeToString(hasher.Sum(nil))
	if expectedSHA != "" && actualSHA != expectedSHA {
		return ObjectHeader{}, false, ErrDigestMismatch
	}
	if meta.OriginalSize > 0 && totalPlain != meta.OriginalSize {
		return ObjectHeader{}, false, ErrSizeMismatch
	}
	if expectedSHA != "" && meta.OriginalSize == 0 && expectedSHA == emptySHA256Hex && totalPlain != 0 {
		return ObjectHeader{}, false, ErrSizeMismatch
	}

	key, err := ObjectKey(actualSHA)
	if err != nil {
		return ObjectHeader{}, false, err
	}
	if exists, err := v.backend.Exists(ctx, key); err != nil {
		return ObjectHeader{}, false, err
	} else if exists {
		existingHdr, inspectErr := v.InspectHeader(ctx, actualSHA)
		if inspectErr == nil {
			return existingHdr, true, nil
		}
		meta.OriginalSHA256 = actualSHA
		meta.OriginalSize = totalPlain
		return meta, true, nil
	}

	meta.Version = FormatVersion
	meta.Compression = CompressionZstd
	meta.Cipher = CipherXChaCha20Poly1305
	meta.OriginalSHA256 = actualSHA
	meta.OriginalSize = totalPlain
	if strings.TrimSpace(meta.DetectedMIME) == "" {
		meta.DetectedMIME = DetectMIME(sniffBuf)
	}
	if _, err := rand.Read(meta.BaseNonce[:]); err != nil {
		return ObjectHeader{}, false, err
	}

	prefix, err := encodeHeaderPrefix(meta)
	if err != nil {
		return ObjectHeader{}, false, err
	}
	objKey, err := deriveObjectKey(v.masterKey, meta.BaseNonce, actualSHA)
	if err != nil {
		return ObjectHeader{}, false, err
	}

	var envelope bytes.Buffer
	envelope.Write(prefix)
	aeadWriter, err := newChunkedAEADWriter(&envelope, objKey, meta.BaseNonce, prefix)
	if err != nil {
		return ObjectHeader{}, false, err
	}
	if _, err := aeadWriter.Write(compressed.Bytes()); err != nil {
		return ObjectHeader{}, false, err
	}
	if err := aeadWriter.Close(); err != nil {
		return ObjectHeader{}, false, err
	}
	envelopeSize := int64(envelope.Len())

	v.mu.Lock()
	if err := v.checkQuotaLocked(ctx, envelopeSize); err != nil {
		v.mu.Unlock()
		return ObjectHeader{}, false, err
	}
	v.reservedBytes += envelopeSize
	v.mu.Unlock()

	written, created, err := v.backend.Put(ctx, key, bytes.NewReader(envelope.Bytes()), envelopeSize)
	v.mu.Lock()
	v.reservedBytes -= envelopeSize
	if err == nil && created {
		v.usedBytes += written
		v.objectCount++
	}
	v.mu.Unlock()
	if err != nil {
		return ObjectHeader{}, false, err
	}
	if !created {
		return meta, true, nil
	}
	return meta, false, nil
}

// InspectHeader reads and validates only the HNVAULT1 prefix and JSON metadata.
func (v *Vault) InspectHeader(ctx context.Context, sha256Hex string) (ObjectHeader, error) {
	key, err := ObjectKey(sha256Hex)
	if err != nil {
		return ObjectHeader{}, err
	}
	rc, err := v.backend.Open(ctx, key)
	if err != nil {
		return ObjectHeader{}, err
	}
	defer rc.Close()
	hdr, _, err := readHeaderPrefix(rc)
	if err != nil {
		return ObjectHeader{}, err
	}
	norm, _ := ValidateSHA256(sha256Hex)
	if hdr.OriginalSHA256 != norm {
		return ObjectHeader{}, ErrDigestMismatch
	}
	return hdr, nil
}

// OpenPlain decrypts, decompresses, and verifies frame integrity, size, and
// SHA-256 digest of the stored object.
func (v *Vault) OpenPlain(ctx context.Context, sha256Hex string) (io.ReadCloser, ObjectHeader, error) {
	norm, err := ValidateSHA256(sha256Hex)
	if err != nil {
		return nil, ObjectHeader{}, err
	}
	key, err := ObjectKey(norm)
	if err != nil {
		return nil, ObjectHeader{}, err
	}
	rc, err := v.backend.Open(ctx, key)
	if err != nil {
		return nil, ObjectHeader{}, err
	}
	hdr, prefix, err := readHeaderPrefix(rc)
	if err != nil {
		_ = rc.Close()
		return nil, ObjectHeader{}, err
	}
	if hdr.OriginalSHA256 != norm {
		_ = rc.Close()
		return nil, ObjectHeader{}, ErrDigestMismatch
	}
	objKey, err := deriveObjectKey(v.masterKey, hdr.BaseNonce, norm)
	if err != nil {
		_ = rc.Close()
		return nil, ObjectHeader{}, err
	}
	aeadReader, err := newChunkedAEADReader(rc, objKey, hdr.BaseNonce, prefix)
	if err != nil {
		_ = rc.Close()
		return nil, ObjectHeader{}, err
	}
	maxMem := uint64(max(int64(8<<20), min(v.maxObjectSize*2, int64(64<<20))))
	zr, err := zstd.NewReader(aeadReader, zstd.WithDecoderMaxMemory(maxMem), zstd.WithDecoderConcurrency(1))
	if err != nil {
		_ = rc.Close()
		return nil, ObjectHeader{}, err
	}
	return &verifiedPlainReader{
		src:       rc,
		zr:        zr,
		expected:  norm,
		wantSize:  hdr.OriginalSize,
		hasher:    sha256.New(),
		maxOutput: v.maxObjectSize,
	}, hdr, nil
}

type verifiedPlainReader struct {
	src       io.ReadCloser
	zr        *zstd.Decoder
	expected  string
	wantSize  int64
	hasher    interface{ Write([]byte) (int, error); Sum([]byte) []byte }
	readBytes int64
	maxOutput int64
	verified  bool
	verifyErr error
	closed    bool
}

func (r *verifiedPlainReader) Read(p []byte) (int, error) {
	if r.verifyErr != nil {
		return 0, r.verifyErr
	}
	if r.verified {
		return 0, io.EOF
	}
	n, err := r.zr.Read(p)
	if n > 0 {
		r.readBytes += int64(n)
		if r.readBytes > r.wantSize || r.readBytes > r.maxOutput {
			r.verifyErr = ErrSizeMismatch
			return 0, r.verifyErr
		}
		_, _ = r.hasher.Write(p[:n])
	}
	if errors.Is(err, io.EOF) {
		if r.readBytes != r.wantSize {
			r.verifyErr = ErrSizeMismatch
			return n, r.verifyErr
		}
		got := hex.EncodeToString(r.hasher.Sum(nil))
		if got != r.expected {
			r.verifyErr = ErrDigestMismatch
			return n, r.verifyErr
		}
		r.verified = true
		return n, io.EOF
	}
	if err != nil {
		r.verifyErr = err
	}
	return n, err
}

func (r *verifiedPlainReader) Close() error {
	if r.closed {
		return r.verifyErr
	}
	r.closed = true
	r.zr.Close()
	closeErr := r.src.Close()
	if r.verifyErr != nil {
		return r.verifyErr
	}
	return closeErr
}

// List enumerates all canonical HNVAULT1 objects currently stored in the backend.
func (v *Vault) List(ctx context.Context) ([]ObjectInfo, error) {
	blobs, err := v.backend.List(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]ObjectInfo, 0, len(blobs))
	for _, b := range blobs {
		parts := strings.Split(b.Key, "/")
		sha := strings.TrimSuffix(parts[len(parts)-1], ".hnv")
		out = append(out, ObjectInfo{
			SHA256:     sha,
			Key:        b.Key,
			StoredSize: b.Size,
		})
	}
	return out, nil
}

// Stats returns used ciphertext bytes, configured quota, object count, and free disk ratio.
func (v *Vault) Stats(ctx context.Context) Stats {
	v.mu.Lock()
	used := v.usedBytes
	count := v.objectCount
	v.mu.Unlock()
	ratio, err := v.backend.FreeSpaceRatio(ctx)
	if err != nil {
		ratio = 0
	}
	return Stats{
		UsedBytes:     used,
		QuotaBytes:    v.maxVaultBytes,
		ObjectCount:   count,
		FreeDiskRatio: ratio,
	}
}
