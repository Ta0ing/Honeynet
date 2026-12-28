package client

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"
)

const (
	maxWebBundleArchiveBytes      int64 = 25 << 20
	maxWebBundleUncompressedBytes int64 = 32 << 20
	maxWebBundleFileBytes         int64 = 10 << 20
	maxWebBundleEntries                 = 2048
	webBundleZstdMaxMem                 = 64 << 20
)

func (c *Client) webBundleRoot() string {
	dir := strings.TrimSpace(c.cfg.WebBundleDir)
	if dir == "" {
		dir = filepath.Join(c.cfg.StateDir, "web-bundles")
	}
	if abs, err := filepath.Abs(dir); err == nil {
		return abs
	}
	return filepath.Clean(dir)
}

// ensureWebBundle verifies the local CAS cache at <webBundleDir>/<sha256>/ and,
// on miss, downloads GET /agent/v1/web-bundles/:sha256, verifies SHA-256, and
// atomically extracts the bounded symlink-free .tar.zst archive.
func (c *Client) ensureWebBundle(ctx context.Context, rawSHA string) (string, error) {
	sha := strings.ToLower(strings.TrimSpace(rawSHA))
	if !isCanonicalSHA256(sha) {
		return "", fmt.Errorf("invalid web_bundle_sha256 %q", rawSHA)
	}
	root := c.webBundleRoot()
	if err := os.MkdirAll(root, 0700); err != nil {
		return "", err
	}
	targetDir := filepath.Join(root, sha)
	if isValidCachedWebBundle(root, targetDir) {
		return targetDir, nil
	}

	hc := c.artifactHTTPClient()
	if hc == nil {
		return "", errArtifactClientUnavailable
	}
	reqCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	endpoint := strings.TrimRight(c.cfg.AgentURL, "/") + "/agent/v1/web-bundles/" + sha
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, http.NoBody)
	if err != nil {
		return "", err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return "", fmt.Errorf("fetch web bundle %s: %w", sha[:12], err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return "", fmt.Errorf("fetch web bundle %s: status %d", sha[:12], resp.StatusCode)
	}
	archive, err := io.ReadAll(io.LimitReader(resp.Body, maxWebBundleArchiveBytes+1))
	if err != nil {
		return "", fmt.Errorf("read web bundle %s: %w", sha[:12], err)
	}
	if int64(len(archive)) > maxWebBundleArchiveBytes {
		return "", fmt.Errorf("web bundle %s exceeds archive limit %d", sha[:12], maxWebBundleArchiveBytes)
	}
	sum := sha256.Sum256(archive)
	if !subtleHexEqual(hex.EncodeToString(sum[:]), sha) {
		return "", fmt.Errorf("web bundle %s sha256 mismatch", sha[:12])
	}

	tmpDir, err := os.MkdirTemp(root, ".tmp-"+sha[:12]+"-*")
	if err != nil {
		return "", err
	}
	committed := false
	defer func() {
		if !committed {
			_ = os.RemoveAll(tmpDir)
		}
	}()
	if err := extractWebBundleArchive(archive, tmpDir); err != nil {
		return "", fmt.Errorf("extract web bundle %s: %w", sha[:12], err)
	}
	if err := os.Rename(tmpDir, targetDir); err != nil {
		if isValidCachedWebBundle(root, targetDir) {
			return targetDir, nil
		}
		return "", err
	}
	committed = true
	return targetDir, nil
}

func isValidCachedWebBundle(root, targetDir string) bool {
	info, err := os.Lstat(targetDir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return false
	}
	rel, err := filepath.Rel(root, targetDir)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	for _, name := range []string{"config.json", "manifest.json"} {
		mf, err := os.Lstat(filepath.Join(targetDir, name))
		if err == nil && mf.Mode().IsRegular() && mf.Mode()&os.ModeSymlink == 0 {
			return true
		}
	}
	return false
}

func extractWebBundleArchive(archive []byte, destRoot string) error {
	if len(archive) == 0 {
		return errors.New("empty archive")
	}
	absRoot, err := filepath.Abs(destRoot)
	if err != nil {
		return err
	}
	zr, err := zstd.NewReader(bytes.NewReader(archive), zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(webBundleZstdMaxMem))
	if err != nil {
		return fmt.Errorf("invalid zstd stream: %w", err)
	}
	defer zr.Close()

	tr := tar.NewReader(io.LimitReader(zr, maxWebBundleUncompressedBytes+1))
	var (
		totalBytes  int64
		entryCount  int
		hasManifest bool
	)

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read tar entry: %w", err)
		}
		entryCount++
		if entryCount > maxWebBundleEntries {
			return fmt.Errorf("archive exceeds entry limit %d", maxWebBundleEntries)
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeDir {
			return fmt.Errorf("forbidden tar entry type %q for %q", hdr.Typeflag, hdr.Name)
		}
		cleanRel, err := validateBundleEntryPath(hdr.Name)
		if err != nil {
			return err
		}
		destPath := filepath.Join(absRoot, filepath.FromSlash(cleanRel))
		if err := ensurePathWithin(absRoot, destPath); err != nil {
			return err
		}
		if hdr.Typeflag == tar.TypeDir {
			if err := mkdirAllNoSymlink(absRoot, destPath, 0755); err != nil {
				return err
			}
			continue
		}
		if isForbiddenBundleFile(cleanRel) {
			return fmt.Errorf("forbidden bundle file %q", cleanRel)
		}
		if hdr.Size < 0 || hdr.Size > maxWebBundleFileBytes {
			return fmt.Errorf("oversized bundle file %q (%d bytes)", cleanRel, hdr.Size)
		}
		totalBytes += hdr.Size
		if totalBytes > maxWebBundleUncompressedBytes {
			return fmt.Errorf("uncompressed bundle exceeds %d bytes", maxWebBundleUncompressedBytes)
		}
		if err := mkdirAllNoSymlink(absRoot, filepath.Dir(destPath), 0755); err != nil {
			return err
		}
		data, err := io.ReadAll(io.LimitReader(tr, maxWebBundleFileBytes+1))
		if err != nil {
			return fmt.Errorf("read %q: %w", cleanRel, err)
		}
		if int64(len(data)) > maxWebBundleFileBytes || int64(len(data)) != hdr.Size {
			return fmt.Errorf("invalid body size for %q", cleanRel)
		}
		if err := rejectBundleExecutableMagic(cleanRel, data); err != nil {
			return err
		}
		if cleanRel == "config.json" || cleanRel == "manifest.json" {
			var doc map[string]any
			if err := json.Unmarshal(data, &doc); err != nil || len(doc) == 0 {
				return fmt.Errorf("invalid %s in web bundle", cleanRel)
			}
			hasManifest = true
		}
		f, err := os.OpenFile(destPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
		if err != nil {
			return fmt.Errorf("create %q: %w", cleanRel, err)
		}
		if _, err := f.Write(data); err != nil {
			_ = f.Close()
			return fmt.Errorf("write %q: %w", cleanRel, err)
		}
		if err := f.Close(); err != nil {
			return fmt.Errorf("close %q: %w", cleanRel, err)
		}
	}
	if !hasManifest {
		return errors.New("bundle missing config.json or manifest.json")
	}
	return nil
}

func validateBundleEntryPath(raw string) (string, error) {
	if raw == "" || strings.ContainsRune(raw, '\x00') || strings.ContainsRune(raw, '\\') {
		return "", fmt.Errorf("unsafe bundle path %q", raw)
	}
	if strings.HasPrefix(raw, "/") {
		return "", fmt.Errorf("absolute bundle path %q", raw)
	}
	if len(raw) >= 2 && raw[1] == ':' && ((raw[0] >= 'a' && raw[0] <= 'z') || (raw[0] >= 'A' && raw[0] <= 'Z')) {
		return "", fmt.Errorf("drive-prefixed bundle path %q", raw)
	}
	trimmed := strings.TrimSuffix(raw, "/")
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("path traversal segment in %q", raw)
		}
		if strings.EqualFold(seg, ".git") || strings.EqualFold(seg, "WEB-INF") {
			return "", fmt.Errorf("forbidden bundle segment %q in %q", seg, raw)
		}
	}
	cleaned := path.Clean(trimmed)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", fmt.Errorf("unsafe cleaned bundle path %q", raw)
	}
	return cleaned, nil
}

func ensurePathWithin(root, target string) error {
	rel, err := filepath.Rel(root, target)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("path escapes bundle root: %q", target)
	}
	return nil
}

func mkdirAllNoSymlink(root, dir string, mode os.FileMode) error {
	if filepath.Clean(dir) == filepath.Clean(root) {
		return nil
	}
	rel, err := filepath.Rel(root, dir)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("directory escapes bundle root: %q", dir)
	}
	cursor := root
	for _, seg := range strings.Split(rel, string(filepath.Separator)) {
		if seg == "" || seg == "." {
			continue
		}
		cursor = filepath.Join(cursor, seg)
		info, statErr := os.Lstat(cursor)
		if errors.Is(statErr, os.ErrNotExist) {
			if mkErr := os.Mkdir(cursor, mode); mkErr != nil {
				return mkErr
			}
			continue
		}
		if statErr != nil {
			return statErr
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("non-directory or symlink path component %q", cursor)
		}
	}
	return nil
}

func isForbiddenBundleFile(cleanRel string) bool {
	lower := strings.ToLower(cleanRel)
	for _, suffix := range []string{".agekey", ".key", ".pem", ".p12", ".pfx", ".db", ".ipdb", ".gguf", ".log", ".req", ".pcap", ".pcapng", ".har"} {
		if strings.HasSuffix(lower, suffix) {
			return true
		}
	}
	base := path.Base(lower)
	return base == ".env" || (strings.HasPrefix(base, ".env.") && base != ".env.example")
}

func rejectBundleExecutableMagic(name string, data []byte) error {
	if len(data) >= 2 && data[0] == 'M' && data[1] == 'Z' {
		return fmt.Errorf("executable PE magic rejected in %q", name)
	}
	if len(data) >= 4 && data[0] == 0x7f && data[1] == 'E' && data[2] == 'L' && data[3] == 'F' {
		return fmt.Errorf("executable ELF magic rejected in %q", name)
	}
	if len(data) >= 4 {
		magic := binary.BigEndian.Uint32(data[:4])
		switch magic {
		case 0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe, 0xcafebabe:
			return fmt.Errorf("executable Mach-O magic rejected in %q", name)
		}
	}
	return nil
}
