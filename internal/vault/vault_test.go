package vault

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

func testKey(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, chacha20poly1305.KeySize)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return k
}

func shaHex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestVaultArmoredRoundTripDedupAndZeroPlaintextMagic(t *testing.T) {
	root := t.TempDir()
	keyPath := filepath.Join(t.TempDir(), "vault.key")
	key, err := LoadOrCreateKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	keyInfo, err := os.Stat(keyPath)
	if err != nil || keyInfo.Mode().Perm() != 0600 {
		t.Fatalf("vault.key perm = %v err=%v, want 0600", keyInfo.Mode().Perm(), err)
	}

	v, err := New(Config{RootDir: root, MasterKey: key})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	samples := []struct {
		name string
		data []byte
		mime string
		kind string
	}{
		{"elf", append([]byte("\x7fELF\x02\x01\x01\x00"), bytes.Repeat([]byte{0x90, 0xCC, 0x41, 0x42}, 30000)...), "application/x-elf", ArtifactKindSample},
		{"pe", append([]byte("MZ\x90\x00\x03\x00"), bytes.Repeat([]byte("This program cannot be run in DOS mode."), 500)...), "application/x-dosexec", ArtifactKindSample},
		{"script", []byte("#!/bin/sh\necho never-execute\n"), "text/x-shellscript", ArtifactKindSample},
		{"pcap", append([]byte{0xd4, 0xc3, 0xb2, 0xa1, 0x02, 0x00, 0x04, 0x00}, bytes.Repeat([]byte{0x01, 0x02}, 4096)...), "application/vnd.tcpdump.pcap", ArtifactKindPCAP},
	}

	for _, tc := range samples {
		t.Run(tc.name, func(t *testing.T) {
			digest := shaHex(tc.data)
			hdr, deduped, err := v.PutStream(ctx, ObjectHeader{
				ArtifactKind:   tc.kind,
				OriginalSHA256: digest,
				OriginalSize:   int64(len(tc.data)),
				FirstNodeID:    "node-1",
				FirstEventID:   "evt-" + tc.name,
			}, bytes.NewReader(tc.data))
			if err != nil {
				t.Fatalf("PutStream: %v", err)
			}
			if deduped {
				t.Fatal("first put should not report deduped=true")
			}
			if hdr.DetectedMIME != tc.mime || hdr.OriginalSHA256 != digest || hdr.OriginalSize != int64(len(tc.data)) {
				t.Fatalf("unexpected header: %+v", hdr)
			}

			// Verify inert file header, 0600 permissions, 0700 dirs, and zero raw magic on disk.
			objKey, err := ObjectKey(digest)
			if err != nil {
				t.Fatal(err)
			}
			fullPath := filepath.Join(root, filepath.FromSlash(objKey))
			fi, err := os.Stat(fullPath)
			if err != nil {
				t.Fatal(err)
			}
			if fi.Mode().Perm() != 0600 {
				t.Fatalf("object perm = %#o, want 0600", fi.Mode().Perm())
			}
			if dirInfo, err := os.Stat(filepath.Dir(fullPath)); err != nil || dirInfo.Mode().Perm() != 0700 {
				t.Fatalf("shard dir perm = %#o err=%v, want 0700", dirInfo.Mode().Perm(), err)
			}
			diskBytes, err := os.ReadFile(fullPath)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.HasPrefix(diskBytes, MagicHeader[:]) {
				t.Fatalf("missing HNVAULT1 magic prefix")
			}
			// Check payload region after header JSON contains no raw MZ / \x7fELF / #! executable magic.
			for _, forbidden := range [][]byte{[]byte("\x7fELF"), []byte("This program cannot be run"), []byte("#!/bin/sh")} {
				if bytes.Contains(diskBytes, forbidden) {
					t.Fatalf("forbidden plaintext bytes %q appeared in on-disk vault file", forbidden)
				}
			}
			if tc.name == "pe" && bytes.Contains(diskBytes[len(MagicHeader):], []byte("MZ\x90\x00")) {
				t.Fatal("raw PE header appeared on disk")
			}

			// Second PutStream with identical digest deduplicates with zero rewrite.
			beforeMod := fi.ModTime()
			_, deduped2, err := v.PutStream(ctx, ObjectHeader{
				ArtifactKind:   tc.kind,
				OriginalSHA256: digest,
			}, bytes.NewReader([]byte("should-never-be-read")))
			if err != nil || !deduped2 {
				t.Fatalf("expected deduped=true err=nil, got deduped=%v err=%v", deduped2, err)
			}
			fiAfter, _ := os.Stat(fullPath)
			if !fiAfter.ModTime().Equal(beforeMod) {
				t.Fatal("deduped PutStream rewrote existing object")
			}

			// OpenPlain decrypts, decompresses, and verifies digest & size.
			rc, gotHdr, err := v.OpenPlain(ctx, digest)
			if err != nil {
				t.Fatal(err)
			}
			plain, err := io.ReadAll(rc)
			closeErr := rc.Close()
			if err != nil || closeErr != nil {
				t.Fatalf("OpenPlain read=%v close=%v", err, closeErr)
			}
			if !bytes.Equal(plain, tc.data) || gotHdr.OriginalSHA256 != digest {
				t.Fatal("decrypted plaintext mismatch")
			}
		})
	}

	// Verify List and Stats.
	objs, err := v.List(ctx)
	if err != nil || len(objs) != len(samples) {
		t.Fatalf("List() len=%d err=%v, want %d", len(objs), err, len(samples))
	}
	stats := v.Stats(ctx)
	if stats.ObjectCount != int64(len(samples)) || stats.UsedBytes <= 0 || stats.QuotaBytes != DefaultMaxVaultBytes {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}

func TestVaultMultiFrameTamperingAndTruncationRejected(t *testing.T) {
	// High-entropy random payload forces multiple 64 KiB AEAD frames after zstd.
	data := make([]byte, 200<<10)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	digest := shaHex(data)
	root := t.TempDir()
	v, err := New(Config{RootDir: root, MasterKey: testKey(t)})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, _, err := v.PutStream(ctx, ObjectHeader{ArtifactKind: ArtifactKindSample, OriginalSHA256: digest}, bytes.NewReader(data)); err != nil {
		t.Fatal(err)
	}

	objKey, _ := ObjectKey(digest)
	fp := filepath.Join(root, filepath.FromSlash(objKey))
	original, err := os.ReadFile(fp)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Truncated file (drops final frame flag).
	if err := os.WriteFile(fp, original[:len(original)-100], 0600); err != nil {
		t.Fatal(err)
	}
	if rc, _, err := v.OpenPlain(ctx, digest); err == nil {
		_, readErr := io.ReadAll(rc)
		_ = rc.Close()
		if !errors.Is(readErr, ErrCorruptObject) {
			t.Fatalf("expected ErrCorruptObject on truncated vault object, got %v", readErr)
		}
	}

	// 2. Trailing garbage appended after final frame.
	if err := os.WriteFile(fp, append(append([]byte(nil), original...), 0x42), 0600); err != nil {
		t.Fatal(err)
	}
	if rc, _, err := v.OpenPlain(ctx, digest); err == nil {
		_, readErr := io.ReadAll(rc)
		_ = rc.Close()
		if !errors.Is(readErr, ErrCorruptObject) {
			t.Fatalf("expected ErrCorruptObject on trailing bytes, got %v", readErr)
		}
	}

	// 3. Ciphertext bit flip.
	flipped := append([]byte(nil), original...)
	flipped[len(flipped)-10] ^= 0x01
	if err := os.WriteFile(fp, flipped, 0600); err != nil {
		t.Fatal(err)
	}
	if rc, _, err := v.OpenPlain(ctx, digest); err == nil {
		_, readErr := io.ReadAll(rc)
		_ = rc.Close()
		if !errors.Is(readErr, ErrCorruptObject) {
			t.Fatalf("expected ErrCorruptObject on bit flip, got %v", readErr)
		}
	}

	// 4. Digest mismatch rejected during PutStream.
	wrongSHA := strings.Repeat("a", 64)
	if _, _, err := v.PutStream(ctx, ObjectHeader{ArtifactKind: ArtifactKindSample, OriginalSHA256: wrongSHA}, bytes.NewReader([]byte("nope"))); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("expected ErrDigestMismatch, got %v", err)
	}
}

func TestVaultWriteInfectedZipDecryptableByUnzipAndZipCrypto(t *testing.T) {
	payload := append([]byte("\x7fELF\x02\x01\x01\x00"), []byte("inert-forensic-sample-content-1234567890")...)
	digest := shaHex(payload)

	v, err := New(Config{RootDir: t.TempDir(), MasterKey: testKey(t)})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, _, err := v.PutStream(ctx, ObjectHeader{ArtifactKind: ArtifactKindSample}, bytes.NewReader(payload)); err != nil {
		t.Fatal(err)
	}

	var zipBuf bytes.Buffer
	if _, err := v.WriteInfectedZip(ctx, digest, &zipBuf); err != nil {
		t.Fatal(err)
	}

	// Verify with pure-Go ZipCrypto reader matching internal/threatintel/manager.go.
	zr, err := zip.NewReader(bytes.NewReader(zipBuf.Bytes()), int64(zipBuf.Len()))
	if err != nil {
		t.Fatalf("zip.NewReader: %v", err)
	}
	if len(zr.File) != 1 || zr.File[0].Name != digest+".bin" || zr.File[0].Flags&1 == 0 {
		t.Fatalf("unexpected zip entry: %+v", zr.File)
	}
	f := zr.File[0]
	raw, err := f.OpenRaw()
	if err != nil {
		t.Fatal(err)
	}
	dec := newTestZipCryptoReader(raw, []byte(InfectedZipPassword))
	var encHdr [12]byte
	if _, err := io.ReadFull(dec, encHdr[:]); err != nil {
		t.Fatal(err)
	}
	wantCheck := byte(f.ModifiedTime >> 8)
	if encHdr[11] != wantCheck {
		t.Fatalf("ZipCrypto check byte got %02x want %02x", encHdr[11], wantCheck)
	}
	fr := flate.NewReader(dec)
	got, err := io.ReadAll(fr)
	_ = fr.Close()
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("ZipCrypto decrypt mismatch: err=%v len=%d", err, len(got))
	}

	// Also verify end-to-end compatibility with system `unzip -P infected` if available.
	if unzipBin, err := exec.LookPath("unzip"); err == nil {
		zipPath := filepath.Join(t.TempDir(), "sample.zip")
		if err := os.WriteFile(zipPath, zipBuf.Bytes(), 0600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(unzipBin, "-p", "-P", InfectedZipPassword, zipPath)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("unzip -p -P infected failed: %v (out=%q)", err, out)
		}
		if !bytes.Equal(out, payload) {
			t.Fatalf("unzip output mismatch: got %d want %d bytes", len(out), len(payload))
		}
	}
}

type testZipCryptoReader struct {
	r    io.Reader
	keys [3]uint32
}

func newTestZipCryptoReader(r io.Reader, password []byte) *testZipCryptoReader {
	z := &testZipCryptoReader{r: r, keys: [3]uint32{0x12345678, 0x23456789, 0x34567890}}
	for _, b := range password {
		z.update(b)
	}
	return z
}

func (z *testZipCryptoReader) update(v byte) {
	tbl := crc32.MakeTable(crc32.IEEE)
	z.keys[0] = tbl[byte(z.keys[0])^v] ^ (z.keys[0] >> 8)
	z.keys[1] += z.keys[0] & 0xff
	z.keys[1] = z.keys[1]*134775813 + 1
	z.keys[2] = tbl[byte(z.keys[2])^byte(z.keys[1]>>24)] ^ (z.keys[2] >> 8)
}

func (z *testZipCryptoReader) Read(p []byte) (int, error) {
	n, err := z.r.Read(p)
	for i := range n {
		tmp := z.keys[2] | 2
		plain := p[i] ^ byte((tmp*(tmp^1))>>8)
		p[i] = plain
		z.update(plain)
	}
	return n, err
}

type mockFreeRatioBackend struct {
	*LocalFSBackend
	ratio float64
}

func (m *mockFreeRatioBackend) FreeSpaceRatio(context.Context) (float64, error) {
	return m.ratio, nil
}

func TestVaultQuotaAndFreeDiskCircuitBreaker(t *testing.T) {
	ctx := context.Background()
	local, err := NewLocalFSBackend(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	// Low free disk ratio (< 10%) fails closed with ErrQuotaExceeded.
	lowDisk, err := New(Config{
		MasterKey:        testKey(t),
		Backend:          &mockFreeRatioBackend{LocalFSBackend: local, ratio: 0.05},
		MinFreeDiskRatio: 0.10,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := lowDisk.PutStream(ctx, ObjectHeader{ArtifactKind: ArtifactKindSample}, bytes.NewReader([]byte("x"))); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded on low disk ratio, got %v", err)
	}

	// Byte quota cap fails closed with ErrQuotaExceeded.
	tinyQuota, err := New(Config{
		MasterKey:        testKey(t),
		RootDir:          t.TempDir(),
		MaxVaultBytes:    100,
		MinFreeDiskRatio: 0.01,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := tinyQuota.PutStream(ctx, ObjectHeader{ArtifactKind: ArtifactKindSample}, bytes.NewReader(bytes.Repeat([]byte("A"), 256))); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded on byte quota, got %v", err)
	}

	// Object exceeding MaxObjectSize fails with ErrObjectTooLarge.
	tinyObj, err := New(Config{
		MasterKey:        testKey(t),
		RootDir:          t.TempDir(),
		MaxObjectSize:    16,
		MinFreeDiskRatio: 0.01,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := tinyObj.PutStream(ctx, ObjectHeader{ArtifactKind: ArtifactKindSample}, bytes.NewReader(bytes.Repeat([]byte("B"), 32))); !errors.Is(err, ErrObjectTooLarge) {
		t.Fatalf("expected ErrObjectTooLarge, got %v", err)
	}

	// Path traversal key rejected.
	if _, err := ObjectKey("../../etc/passwd"); !errors.Is(err, ErrInvalidSHA256) {
		t.Fatalf("expected ErrInvalidSHA256 on traversal key, got %v", err)
	}
}

func TestVaultAcceptsWireArtifactKindAliases(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"", ArtifactKindSample, false},
		{"sample", ArtifactKindSample, false},
		{"malware_sample", ArtifactKindSample, false},
		{"MALWARE_SAMPLE", ArtifactKindSample, false},
		{"pcap", ArtifactKindPCAP, false},
		{"pcap_slice", ArtifactKindPCAP, false},
		{"executable", "", true},
	}
	for _, tc := range cases {
		got, err := ValidateKind(tc.in)
		if (err != nil) != tc.wantErr || got != tc.want {
			t.Errorf("ValidateKind(%q) = (%q, %v), want (%q, err=%v)", tc.in, got, err, tc.want, tc.wantErr)
		}
	}

	v, err := New(Config{RootDir: t.TempDir(), MasterKey: testKey(t)})
	if err != nil {
		t.Fatal(err)
	}
	hdr, _, err := v.PutStream(context.Background(), ObjectHeader{ArtifactKind: "malware_sample"}, bytes.NewReader([]byte("x")))
	if err != nil || hdr.ArtifactKind != ArtifactKindSample {
		t.Fatalf("PutStream malware_sample: hdr=%+v err=%v", hdr, err)
	}
	hdr2, _, err := v.PutStream(context.Background(), ObjectHeader{ArtifactKind: "pcap_slice"}, bytes.NewReader([]byte("y")))
	if err != nil || hdr2.ArtifactKind != ArtifactKindPCAP {
		t.Fatalf("PutStream pcap_slice: hdr=%+v err=%v", hdr2, err)
	}
}

func TestVaultS3HTTPBackend(t *testing.T) {
	var mu sync.Mutex
	objects := make(map[string][]byte)
	var authSeen string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authSeen = r.Header.Get("Authorization")
		if r.URL.Query().Get("list-type") == "2" {
			var sb strings.Builder
			sb.WriteString(`<?xml version="1.0" encoding="UTF-8"?><ListBucketResult>`)
			mu.Lock()
			for k, v := range objects {
				k = strings.TrimPrefix(k, "/hn-bucket/")
				fmt.Fprintf(&sb, `<Contents><Key>%s</Key><Size>%d</Size></Contents>`, k, len(v))
			}
			mu.Unlock()
			sb.WriteString(`<IsTruncated>false</IsTruncated></ListBucketResult>`)
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(sb.String()))
			return
		}
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case http.MethodHead:
			if _, ok := objects[r.URL.Path]; !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
		case http.MethodPut:
			body, _ := io.ReadAll(r.Body)
			objects[r.URL.Path] = body
			w.WriteHeader(http.StatusCreated)
		case http.MethodGet:
			body, ok := objects[r.URL.Path]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write(body)
		case http.MethodDelete:
			if _, ok := objects[r.URL.Path]; !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			delete(objects, r.URL.Path)
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer srv.Close()

	backend, err := NewS3HTTPBackend(S3HTTPConfig{
		Endpoint:    srv.URL,
		Bucket:      "hn-bucket",
		Prefix:      "artifacts",
		BearerToken: "secret-tok",
		Client:      srv.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	v, err := New(Config{MasterKey: testKey(t), Backend: backend})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	data := []byte("s3-backend-payload-bytes")
	digest := shaHex(data)
	if _, deduped, err := v.PutStream(ctx, ObjectHeader{ArtifactKind: ArtifactKindPCAP, OriginalSHA256: digest}, bytes.NewReader(data)); err != nil || deduped {
		t.Fatalf("S3 PutStream: deduped=%v err=%v", deduped, err)
	}
	if authSeen != "Bearer secret-tok" {
		t.Fatalf("unexpected Authorization header: %q", authSeen)
	}
	if exists, err := v.Exists(ctx, digest); err != nil || !exists {
		t.Fatalf("S3 Exists: %v %v", exists, err)
	}
	rc, _, err := v.OpenPlain(ctx, digest)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("S3 OpenPlain mismatch: %v", err)
	}
	items, err := v.List(ctx)
	if err != nil || len(items) != 1 || items[0].SHA256 != digest {
		t.Fatalf("S3 List mismatch: %+v err=%v", items, err)
	}
}
