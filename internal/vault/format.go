package vault

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/chacha20poly1305"
)

// MagicHeader is the 9-byte inert, non-executable prefix written to every
// HNVAULT1 object file. OS loaders reject it as PE, ELF, Mach-O, and scripts.
var MagicHeader = [9]byte{'H', 'N', 'V', 'A', 'U', 'L', 'T', '1', 0x00}

const (
	FormatVersion            uint8 = 1
	CompressionZstd          uint8 = 1
	CipherXChaCha20Poly1305  uint8 = 1
	ChunkSize                      = 64 << 10 // 64 KiB plaintext (post-zstd) AEAD frames
	maxHeaderJSONBytes             = 16 << 10 // 16 KiB safety cap on JSON metadata
	fixedPrefixBytes               = 9 + 1 + 1 + 1 + chacha20poly1305.NonceSizeX + 4
	frameFlagData            byte  = 0x00
	frameFlagFinal           byte  = 0x01
	frameHeaderBytes               = 1 + 4 // [1B flag][4B ciphertext length]

	ArtifactKindSample = "sample"
	ArtifactKindPCAP   = "pcap"

	DefaultMaxObjectSize int64 = 16 << 20 // 16 MiB
	DefaultMaxVaultBytes int64 = 10 << 30 // 10 GiB
	DefaultMinFreeRatio        = 0.10     // 10% free disk required

	emptySHA256Hex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

// ObjectHeader describes an inert armored artifact stored in HNVAULT1 format.
type ObjectHeader struct {
	Version        uint8    `json:"version"`     // 1
	Compression    uint8    `json:"compression"` // 1 = zstd
	Cipher         uint8    `json:"cipher"`      // 1 = XChaCha20-Poly1305 (64KiB chunked AEAD)
	ArtifactKind   string   `json:"kind"`        // "sample" | "pcap"
	OriginalSHA256 string   `json:"sha256"`      // 64-hex canonical lowercase digest
	OriginalSize   int64    `json:"size"`        // <= MaxObjectSize (16 MiB default)
	DetectedMIME   string   `json:"mime"`        // static magic-byte sniffed MIME
	FirstNodeID    string   `json:"first_node_id"`
	FirstEventID   string   `json:"first_event_id"`
	CapturedAtUnix int64    `json:"captured_at"`
	BaseNonce      [24]byte `json:"-"` // per-object CSPRNG nonce stored in binary prefix
}

// ValidateSHA256 checks and normalizes a canonical 64-character lowercase hex SHA-256 digest.
func ValidateSHA256(digest string) (string, error) {
	norm := strings.ToLower(strings.TrimSpace(digest))
	if len(norm) != 64 {
		return "", ErrInvalidSHA256
	}
	if _, err := hex.DecodeString(norm); err != nil {
		return "", ErrInvalidSHA256
	}
	return norm, nil
}

// ValidateKind verifies and normalizes artifact kinds, accepting both internal
// object header names ("sample"|"pcap") and HTTP wire header aliases
// ("malware_sample"|"pcap_slice").
func ValidateKind(kind string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "", ArtifactKindSample, "malware_sample":
		return ArtifactKindSample, nil
	case ArtifactKindPCAP, "pcap_slice":
		return ArtifactKindPCAP, nil
	default:
		return "", ErrInvalidKind
	}
}

// ObjectKey returns the canonical sharded CAS path "<sha[0:2]>/<sha[2:4]>/<sha>.hnv".
func ObjectKey(sha256Hex string) (string, error) {
	norm, err := ValidateSHA256(sha256Hex)
	if err != nil {
		return "", err
	}
	return norm[0:2] + "/" + norm[2:4] + "/" + norm + ".hnv", nil
}

// DetectMIME performs static magic-byte MIME classification without executing content.
func DetectMIME(data []byte) string {
	switch {
	case len(data) == 0:
		return "application/x-empty"
	case len(data) >= 4 && data[0] == 0x7f && data[1] == 'E' && data[2] == 'L' && data[3] == 'F':
		return "application/x-elf"
	case len(data) >= 2 && data[0] == 'M' && data[1] == 'Z':
		return "application/x-dosexec"
	case len(data) >= 4 && ((data[0] == 0xfe && data[1] == 0xed && data[2] == 0xfa && (data[3] == 0xce || data[3] == 0xcf)) ||
		(data[3] == 0xfe && data[2] == 0xed && data[1] == 0xfa && (data[0] == 0xce || data[0] == 0xcf)) ||
		(data[0] == 0xca && data[1] == 0xfe && data[2] == 0xba && data[3] == 0xbe)):
		return "application/x-mach-binary"
	case len(data) >= 4 && (bytes.Equal(data[:4], []byte{0xd4, 0xc3, 0xb2, 0xa1}) ||
		bytes.Equal(data[:4], []byte{0xa1, 0xb2, 0xc3, 0xd4}) ||
		bytes.Equal(data[:4], []byte{0x4d, 0x3c, 0xb2, 0xa1}) ||
		bytes.Equal(data[:4], []byte{0xa1, 0xb2, 0x3c, 0x4d})):
		return "application/vnd.tcpdump.pcap"
	case len(data) >= 4 && bytes.Equal(data[:4], []byte{0x0a, 0x0d, 0x0d, 0x0a}):
		return "application/x-pcapng"
	case len(data) >= 4 && bytes.Equal(data[:4], []byte("PK\x03\x04")):
		return "application/zip"
	case len(data) >= 2 && data[0] == 0x1f && data[1] == 0x8b:
		return "application/gzip"
	case len(data) >= 3 && bytes.Equal(data[:3], []byte("BZh")):
		return "application/x-bzip2"
	case len(data) >= 6 && bytes.Equal(data[:6], []byte{0xfd, '7', 'z', 'X', 'Z', 0x00}):
		return "application/x-xz"
	case len(data) >= 5 && bytes.Equal(data[:5], []byte("%PDF-")):
		return "application/pdf"
	case len(data) >= 2 && data[0] == '#' && data[1] == '!':
		return "text/x-shellscript"
	case bytes.Contains(data[:min(len(data), 512)], []byte("<?php")) || bytes.Contains(data[:min(len(data), 512)], []byte("<%@")):
		return "application/x-httpd-php"
	case utf8.Valid(data[:min(len(data), 4096)]):
		return "text/plain; charset=utf-8"
	default:
		return "application/octet-stream"
	}
}

func deriveObjectKey(masterKey []byte, baseNonce [24]byte, sha256Hex string) ([]byte, error) {
	info := "HNVAULT1-obj-key-v1|" + sha256Hex
	return hkdf.Key(sha256.New, masterKey, baseNonce[:], info, chacha20poly1305.KeySize)
}

func frameNonce(base [24]byte, index uint64) [24]byte {
	var nonce [24]byte
	nonce = base
	var ctr [8]byte
	binary.BigEndian.PutUint64(ctr[:], index)
	for i := range 8 {
		nonce[16+i] ^= ctr[i]
	}
	return nonce
}

func frameAAD(prefix []byte, index uint64, flag byte) []byte {
	aad := make([]byte, len(prefix)+8+1)
	copy(aad, prefix)
	binary.BigEndian.PutUint64(aad[len(prefix):len(prefix)+8], index)
	aad[len(prefix)+8] = flag
	return aad
}

func encodeHeaderPrefix(hdr ObjectHeader) ([]byte, error) {
	hdr.Version = FormatVersion
	hdr.Compression = CompressionZstd
	hdr.Cipher = CipherXChaCha20Poly1305
	jsonBytes, err := json.Marshal(hdr)
	if err != nil {
		return nil, err
	}
	if len(jsonBytes) == 0 || len(jsonBytes) > maxHeaderJSONBytes {
		return nil, fmt.Errorf("%w: header length %d out of bounds", ErrCorruptObject, len(jsonBytes))
	}
	prefix := make([]byte, fixedPrefixBytes+len(jsonBytes))
	copy(prefix[0:9], MagicHeader[:])
	prefix[9] = hdr.Version
	prefix[10] = hdr.Compression
	prefix[11] = hdr.Cipher
	copy(prefix[12:36], hdr.BaseNonce[:])
	binary.BigEndian.PutUint32(prefix[36:40], uint32(len(jsonBytes)))
	copy(prefix[40:], jsonBytes)
	return prefix, nil
}

func readHeaderPrefix(r io.Reader) (ObjectHeader, []byte, error) {
	var fixed [fixedPrefixBytes]byte
	if _, err := io.ReadFull(r, fixed[:]); err != nil {
		return ObjectHeader{}, nil, fmt.Errorf("%w: read header prefix: %v", ErrCorruptObject, err)
	}
	if !bytes.Equal(fixed[0:9], MagicHeader[:]) {
		return ObjectHeader{}, nil, fmt.Errorf("%w: invalid magic header", ErrCorruptObject)
	}
	ver, comp, cipher := fixed[9], fixed[10], fixed[11]
	if ver != FormatVersion || comp != CompressionZstd || cipher != CipherXChaCha20Poly1305 {
		return ObjectHeader{}, nil, fmt.Errorf("%w: unsupported format tuple (%d,%d,%d)", ErrCorruptObject, ver, comp, cipher)
	}
	jsonLen := binary.BigEndian.Uint32(fixed[36:40])
	if jsonLen == 0 || jsonLen > maxHeaderJSONBytes {
		return ObjectHeader{}, nil, fmt.Errorf("%w: invalid header JSON length %d", ErrCorruptObject, jsonLen)
	}
	jsonBytes := make([]byte, jsonLen)
	if _, err := io.ReadFull(r, jsonBytes); err != nil {
		return ObjectHeader{}, nil, fmt.Errorf("%w: read header JSON: %v", ErrCorruptObject, err)
	}
	var hdr ObjectHeader
	if err := json.Unmarshal(jsonBytes, &hdr); err != nil {
		return ObjectHeader{}, nil, fmt.Errorf("%w: decode header JSON: %v", ErrCorruptObject, err)
	}
	// Binary envelope fields are authoritative for AEAD validation.
	if hdr.Version != ver || hdr.Compression != comp || hdr.Cipher != cipher {
		return ObjectHeader{}, nil, fmt.Errorf("%w: header field mismatch", ErrCorruptObject)
	}
	normSHA, err := ValidateSHA256(hdr.OriginalSHA256)
	if err != nil {
		return ObjectHeader{}, nil, fmt.Errorf("%w: invalid header digest", ErrCorruptObject)
	}
	if _, err := ValidateKind(hdr.ArtifactKind); err != nil {
		return ObjectHeader{}, nil, fmt.Errorf("%w: invalid header kind", ErrCorruptObject)
	}
	if hdr.OriginalSize < 0 {
		return ObjectHeader{}, nil, fmt.Errorf("%w: negative original size", ErrCorruptObject)
	}
	hdr.OriginalSHA256 = normSHA
	copy(hdr.BaseNonce[:], fixed[12:36])

	prefix := make([]byte, fixedPrefixBytes+len(jsonBytes))
	copy(prefix[:fixedPrefixBytes], fixed[:])
	copy(prefix[fixedPrefixBytes:], jsonBytes)
	return hdr, prefix, nil
}

// chunkedAEADWriter encrypts a byte stream into bounded 64 KiB XChaCha20-Poly1305
// frames bound to prefix, frame index, and a final-frame flag.
type chunkedAEADWriter struct {
	dst        io.Writer
	aead       interface{ Seal(dst, nonce, plaintext, additionalData []byte) []byte }
	baseNonce  [24]byte
	prefix     []byte
	buf        []byte
	frameIndex uint64
	written    int64
	closed     bool
}

func newChunkedAEADWriter(dst io.Writer, key []byte, baseNonce [24]byte, prefix []byte) (*chunkedAEADWriter, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	return &chunkedAEADWriter{
		dst:       dst,
		aead:      aead,
		baseNonce: baseNonce,
		prefix:    prefix,
		buf:       make([]byte, 0, ChunkSize),
	}, nil
}

func (w *chunkedAEADWriter) Write(p []byte) (int, error) {
	if w.closed {
		return 0, errors.New("chunked AEAD writer already closed")
	}
	total := 0
	for len(p) > 0 {
		space := ChunkSize - len(w.buf)
		if len(p) < space {
			w.buf = append(w.buf, p...)
			total += len(p)
			break
		}
		w.buf = append(w.buf, p[:space]...)
		p = p[space:]
		total += space
		// Flush full chunk only when more data remains or defer final flag to Close.
		if len(p) > 0 {
			if err := w.flushFrame(frameFlagData); err != nil {
				return total, err
			}
		}
	}
	return total, nil
}

func (w *chunkedAEADWriter) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true
	return w.flushFrame(frameFlagFinal)
}

func (w *chunkedAEADWriter) flushFrame(flag byte) error {
	nonce := frameNonce(w.baseNonce, w.frameIndex)
	aad := frameAAD(w.prefix, w.frameIndex, flag)
	ciphertext := w.aead.Seal(nil, nonce[:], w.buf, aad)
	var hdr [frameHeaderBytes]byte
	hdr[0] = flag
	binary.BigEndian.PutUint32(hdr[1:5], uint32(len(ciphertext)))
	n1, err := w.dst.Write(hdr[:])
	w.written += int64(n1)
	if err != nil {
		return err
	}
	n2, err := w.dst.Write(ciphertext)
	w.written += int64(n2)
	if err != nil {
		return err
	}
	w.frameIndex++
	w.buf = w.buf[:0]
	return nil
}

// chunkedAEADReader decrypts and authenticates frames written by chunkedAEADWriter,
// rejecting truncation, reordering, trailing garbage, and header tampering.
type chunkedAEADReader struct {
	src        io.Reader
	aead       interface{ Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) }
	baseNonce  [24]byte
	prefix     []byte
	frameIndex uint64
	pending    []byte
	seenFinal  bool
}

func newChunkedAEADReader(src io.Reader, key []byte, baseNonce [24]byte, prefix []byte) (*chunkedAEADReader, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	return &chunkedAEADReader{
		src:       src,
		aead:      aead,
		baseNonce: baseNonce,
		prefix:    prefix,
	}, nil
}

func (r *chunkedAEADReader) Read(p []byte) (int, error) {
	for len(r.pending) == 0 {
		if r.seenFinal {
			return 0, io.EOF
		}
		var hdr [frameHeaderBytes]byte
		if _, err := io.ReadFull(r.src, hdr[:]); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return 0, fmt.Errorf("%w: truncated before final AEAD frame", ErrCorruptObject)
			}
			return 0, err
		}
		flag := hdr[0]
		if flag != frameFlagData && flag != frameFlagFinal {
			return 0, fmt.Errorf("%w: invalid frame flag %#x", ErrCorruptObject, flag)
		}
		ctLen := binary.BigEndian.Uint32(hdr[1:5])
		maxCT := uint32(ChunkSize + chacha20poly1305.Overhead)
		if ctLen < uint32(chacha20poly1305.Overhead) || ctLen > maxCT {
			return 0, fmt.Errorf("%w: invalid ciphertext frame length %d", ErrCorruptObject, ctLen)
		}
		ciphertext := make([]byte, ctLen)
		if _, err := io.ReadFull(r.src, ciphertext); err != nil {
			return 0, fmt.Errorf("%w: truncated ciphertext frame: %v", ErrCorruptObject, err)
		}
		nonce := frameNonce(r.baseNonce, r.frameIndex)
		aad := frameAAD(r.prefix, r.frameIndex, flag)
		plain, err := r.aead.Open(nil, nonce[:], ciphertext, aad)
		if err != nil {
			return 0, fmt.Errorf("%w: AEAD authentication failed at frame %d", ErrCorruptObject, r.frameIndex)
		}
		r.frameIndex++
		r.pending = plain
		if flag == frameFlagFinal {
			// Reject any trailing bytes appended after the authenticated final frame.
			var extra [1]byte
			n, err := r.src.Read(extra[:])
			if n > 0 || (err != nil && !errors.Is(err, io.EOF)) {
				return 0, fmt.Errorf("%w: unexpected trailing data after final frame", ErrCorruptObject)
			}
			r.seenFinal = true
			if len(r.pending) == 0 {
				return 0, io.EOF
			}
		}
	}
	n := copy(p, r.pending)
	r.pending = r.pending[n:]
	return n, nil
}
