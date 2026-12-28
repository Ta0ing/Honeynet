package webclone

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/klauspost/compress/zstd"
	"golang.org/x/net/html"
)

const (
	// MaxValidatedFileBytes matches scripts/lib/public-assets.py per-file limit (10 MiB).
	MaxValidatedFileBytes = 10 * 1024 * 1024
	// MaxValidatedBundleBytes caps uncompressed bundle payload accepted by ValidateBundle.
	MaxValidatedBundleBytes = 32 * 1024 * 1024
	// MaxArchiveEntries caps total tar/zip/HAR entries (including directories) to prevent entry-count bombs.
	MaxArchiveEntries = 4096
	// MaxBundleDecoderMemoryBytes bounds zstd decoder memory per WebBundle stream (16 MiB).
	MaxBundleDecoderMemoryBytes = 16 << 20
)

var (
	reServiceName         = regexp.MustCompile(`^[a-z0-9-]+$`)
	reForbiddenAssetExt   = regexp.MustCompile(`(?i)\.(?:agekey|key|pem|p12|pfx|db|ipdb|gguf|log|req|pcap|pcapng|har)$`)
	retiredTemplateMarker = []string{"Last reporting interval", "Document register", "AvailableDocument"}
)

func isForbiddenAssetPath(clean string) bool {
	if reForbiddenAssetExt.MatchString(clean) {
		return true
	}
	base := strings.ToLower(path.Base(clean))
	if base == ".env" || (strings.HasPrefix(base, ".env.") && base != ".env.example") {
		return true
	}
	return false
}

type manifestEntry struct {
	Root  string `json:"root"`
	Index string `json:"index"`
	HTTPS bool   `json:"https"`
}

// PackBundle deterministically packs files rooted at service "<name>/root/..."
// plus config.json into a canonical CAS .tar.zst archive and returns its bytes
// and SHA-256 hex digest.
func PackBundle(serviceName, indexRelPath string, files map[string][]byte) ([]byte, string, error) {
	if !reServiceName.MatchString(serviceName) {
		return nil, "", fmt.Errorf("webclone: invalid service name %q", serviceName)
	}
	if !isSafeBundleRelPath(indexRelPath) {
		return nil, "", fmt.Errorf("webclone: unsafe index path %q", indexRelPath)
	}

	manifest := map[string]manifestEntry{
		serviceName: {
			Root:  "root",
			Index: indexRelPath,
			HTTPS: true,
		},
	}
	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, "", fmt.Errorf("webclone: marshal config.json: %w", err)
	}

	entries := make(map[string][]byte, len(files)+1)
	entries["config.json"] = manifestBytes
	if len(files)+1 > MaxArchiveEntries {
		return nil, "", fmt.Errorf("webclone: bundle exceeds max entry count %d", MaxArchiveEntries)
	}

	prefix := serviceName + "/root/"
	for rel, data := range files {
		if !isSafeBundleRelPath(rel) {
			return nil, "", fmt.Errorf("webclone: unsafe asset path %q", rel)
		}
		entries[prefix+rel] = data
	}

	paths := make([]string, 0, len(entries))
	for p := range entries {
		paths = append(paths, p)
	}
	slices.Sort(paths)

	var compressed bytes.Buffer
	zw, err := zstd.NewWriter(&compressed, zstd.WithEncoderConcurrency(1), zstd.WithEncoderLevel(zstd.SpeedDefault))
	if err != nil {
		return nil, "", fmt.Errorf("webclone: init zstd writer: %w", err)
	}
	tw := tar.NewWriter(zw)

	fixedTime := time.Unix(0, 0).UTC()
	for _, p := range paths {
		data := entries[p]
		hdr := &tar.Header{
			Name:     p,
			Typeflag: tar.TypeReg,
			Mode:     0o644,
			Size:     int64(len(data)),
			ModTime:  fixedTime,
			Uid:      0,
			Gid:      0,
			Uname:    "",
			Gname:    "",
		}
		if err := tw.WriteHeader(hdr); err != nil {
			_ = tw.Close()
			_ = zw.Close()
			return nil, "", fmt.Errorf("webclone: tar write header %q: %w", p, err)
		}
		if _, err := tw.Write(data); err != nil {
			_ = tw.Close()
			_ = zw.Close()
			return nil, "", fmt.Errorf("webclone: tar write body %q: %w", p, err)
		}
	}
	if err := tw.Close(); err != nil {
		_ = zw.Close()
		return nil, "", fmt.Errorf("webclone: close tar: %w", err)
	}
	if err := zw.Close(); err != nil {
		return nil, "", fmt.Errorf("webclone: close zstd: %w", err)
	}

	raw := compressed.Bytes()
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:]), nil
}

// ValidateBundle verifies a .tar.zst WebBundle using Pure-Go checks mirroring
// scripts/lib/public-assets.py: blocks symlinks/hardlinks, traversal, forbidden
// dirs/extensions, PE/ELF/Mach-O binaries, invalid or non-relative .res headers,
// retired template markers, and residual external tracking beacons.
func ValidateBundle(tarZstBytes []byte) error {
	if len(tarZstBytes) == 0 {
		return errors.New("webclone: empty bundle")
	}
	zr, err := zstd.NewReader(bytes.NewReader(tarZstBytes), zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(MaxBundleDecoderMemoryBytes))
	if err != nil {
		return fmt.Errorf("webclone: invalid zstd stream: %w", err)
	}
	defer zr.Close()

	limited := io.LimitReader(zr, MaxValidatedBundleBytes+1)
	tr := tar.NewReader(limited)

	var (
		totalBytes int64
		entryCount int
		manifest   map[string]manifestEntry
		fileSet    = make(map[string]struct{})
	)

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("webclone: tar read error: %w", err)
		}
		entryCount++
		if entryCount > MaxArchiveEntries {
			return fmt.Errorf("webclone: bundle exceeds max entry count %d", MaxArchiveEntries)
		}

		// Block symlinks, hardlinks, devices, FIFOs, and non-regular/dir entries.
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeDir {
			return fmt.Errorf("webclone: forbidden tar entry type %q for %q", hdr.Typeflag, hdr.Name)
		}
		if err := validateEntryPath(hdr.Name); err != nil {
			return err
		}
		if hdr.Typeflag == tar.TypeDir {
			continue
		}
		if hdr.Size > MaxValidatedFileBytes {
			return fmt.Errorf("webclone: oversized asset %q (%d bytes)", hdr.Name, hdr.Size)
		}
		totalBytes += hdr.Size
		if totalBytes > MaxValidatedBundleBytes {
			return fmt.Errorf("webclone: bundle exceeds uncompressed limit of %d bytes", MaxValidatedBundleBytes)
		}

		data, err := io.ReadAll(io.LimitReader(tr, MaxValidatedFileBytes+1))
		if err != nil {
			return fmt.Errorf("webclone: read asset %q: %w", hdr.Name, err)
		}
		if len(data) > MaxValidatedFileBytes {
			return fmt.Errorf("webclone: oversized asset body %q", hdr.Name)
		}

		if err := rejectExecutableMagic(hdr.Name, data); err != nil {
			return err
		}
		if strings.HasSuffix(strings.ToLower(hdr.Name), ".res") {
			if err := validateResMetadata(hdr.Name, data); err != nil {
				return err
			}
		}
		if err := validateAssetText(hdr.Name, data); err != nil {
			return err
		}

		if hdr.Name == "config.json" {
			var parsed map[string]manifestEntry
			if err := json.Unmarshal(data, &parsed); err != nil {
				return fmt.Errorf("webclone: invalid config.json: %w", err)
			}
			if len(parsed) == 0 {
				return errors.New("webclone: config.json must declare at least one service")
			}
			for svc, entry := range parsed {
				if !reServiceName.MatchString(svc) {
					return fmt.Errorf("webclone: invalid service name %q in config.json", svc)
				}
				if entry.Root != "root" || !isSafeBundleRelPath(entry.Index) {
					return fmt.Errorf("webclone: invalid manifest entry for %q", svc)
				}
			}
			manifest = parsed
		}
		fileSet[hdr.Name] = struct{}{}
	}

	if manifest == nil {
		return errors.New("webclone: bundle missing config.json")
	}
	for p := range fileSet {
		if p == "config.json" {
			continue
		}
		parts := strings.Split(p, "/")
		if len(parts) < 3 || parts[1] != "root" {
			return fmt.Errorf("webclone: unscoped asset outside <service>/root/: %q", p)
		}
		if _, ok := manifest[parts[0]]; !ok {
			return fmt.Errorf("webclone: asset %q references undeclared service %q", p, parts[0])
		}
	}
	for svc, entry := range manifest {
		indexPath := svc + "/" + entry.Root + "/" + entry.Index
		if _, ok := fileSet[indexPath]; !ok {
			return fmt.Errorf("webclone: missing declared entrypoint %q", indexPath)
		}
	}
	return nil
}

func validateEntryPath(raw string) error {
	if raw == "" || strings.ContainsRune(raw, '\x00') || strings.ContainsRune(raw, '\\') {
		return fmt.Errorf("webclone: invalid path %q", raw)
	}
	if strings.HasPrefix(raw, "/") {
		return fmt.Errorf("webclone: absolute path forbidden: %q", raw)
	}
	clean := path.Clean(strings.TrimSuffix(raw, "/"))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return fmt.Errorf("webclone: path traversal forbidden: %q", raw)
	}
	for _, part := range strings.Split(clean, "/") {
		if part == ".." || part == "" {
			return fmt.Errorf("webclone: path traversal segment forbidden: %q", raw)
		}
		if part == "WEB-INF" || part == "META-INF" || part == ".DS_Store" || part == "._.DS_Store" || strings.HasPrefix(part, "._") {
			return fmt.Errorf("webclone: forbidden metadata/container path %q", raw)
		}
		if strings.EqualFold(part, "meta.json") {
			return fmt.Errorf("webclone: forbidden meta.json in bundle: %q", raw)
		}
	}
	if isForbiddenAssetPath(clean) {
		return fmt.Errorf("webclone: forbidden file extension or secret path: %q", raw)
	}
	return nil
}

func isSafeBundleRelPath(rel string) bool {
	if rel == "" || strings.HasPrefix(rel, "/") || strings.ContainsAny(rel, "\\\x00\r\n") {
		return false
	}
	clean := path.Clean(rel)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || clean != rel {
		return false
	}
	return validateEntryPath("svc/root/"+clean) == nil
}

func rejectExecutableMagic(name string, raw []byte) error {
	if len(raw) >= 2 && raw[0] == 'M' && raw[1] == 'Z' {
		return fmt.Errorf("webclone: Win32 PE executable rejected: %q", name)
	}
	if len(raw) >= 4 && raw[0] == 0x7f && raw[1] == 'E' && raw[2] == 'L' && raw[3] == 'F' {
		return fmt.Errorf("webclone: ELF executable rejected: %q", name)
	}
	if len(raw) >= 4 {
		be := binary.BigEndian.Uint32(raw[:4])
		switch be {
		case 0xfeedface, 0xcefaedfe, 0xfeedfacf, 0xcffaedfe:
			return fmt.Errorf("webclone: Mach-O executable rejected: %q", name)
		case 0xcafebabe, 0xbebafeca:
			// Distinguish Mach-O universal fat binary (small nfat_arch count) from other formats.
			if len(raw) >= 8 {
				nArch := binary.BigEndian.Uint32(raw[4:8])
				if nArch >= 1 && nArch <= 20 {
					return fmt.Errorf("webclone: Mach-O fat binary rejected: %q", name)
				}
			}
		}
	}
	return nil
}

func validateResMetadata(name string, raw []byte) error {
	if !utf8.Valid(raw) {
		return fmt.Errorf("webclone: .res file is not valid UTF-8: %q", name)
	}
	var meta map[string]any
	if err := json.Unmarshal(raw, &meta); err != nil {
		return fmt.Errorf("webclone: invalid JSON in .res %q: %w", name, err)
	}
	if len(meta) == 0 {
		return fmt.Errorf("webclone: empty .res metadata object: %q", name)
	}
	for k, v := range meta {
		if !reHeaderName.MatchString(k) {
			return fmt.Errorf("webclone: invalid header name %q in %q", k, name)
		}
		if strings.EqualFold(k, "status-code") {
			code, ok := parseStatusCode(v)
			if !ok || code < 200 || code > 599 {
				return fmt.Errorf("webclone: invalid status-code %v in %q", v, name)
			}
			continue
		}
		str, ok := v.(string)
		if !ok || strings.ContainsAny(str, "\r\n\x00") {
			return fmt.Errorf("webclone: unsafe header value for %q in %q", k, name)
		}
		if strings.EqualFold(k, "location") {
			loc := strings.TrimSpace(str)
			if !strings.HasPrefix(loc, "/") || strings.HasPrefix(loc, "//") || strings.Contains(loc, "://") {
				return fmt.Errorf("webclone: non-relative Location header %q in %q", str, name)
			}
		}
	}
	return nil
}

func parseStatusCode(v any) (int, bool) {
	switch t := v.(type) {
	case float64:
		if t != float64(int(t)) {
			return 0, false
		}
		return int(t), true
	case int:
		return t, true
	case string:
		n, err := strconv.Atoi(t)
		if err != nil {
			return 0, false
		}
		return n, true
	default:
		return 0, false
	}
}

func validateAssetText(name string, raw []byte) error {
	text := string(raw)
	for _, marker := range retiredTemplateMarker {
		if strings.Contains(text, marker) {
			return fmt.Errorf("webclone: retired placeholder marker %q in %q", marker, name)
		}
	}
	if beacon, found := HasResidualBeacon(raw); found {
		return fmt.Errorf("webclone: residual external beacon %q in %q", beacon, name)
	}
	lowerName := strings.ToLower(name)
	switch {
	case strings.HasSuffix(lowerName, ".html") || strings.HasSuffix(lowerName, ".htm"):
		if err := rejectExternalHTMLRefs(name, raw); err != nil {
			return err
		}
	case strings.HasSuffix(lowerName, ".css"):
		if err := rejectExternalCSSRefs(name, raw); err != nil {
			return err
		}
	}
	return nil
}

func rejectExternalHTMLRefs(name string, raw []byte) error {
	doc, err := html.Parse(bytes.NewReader(raw))
	if err != nil {
		return nil
	}
	var foundErr error
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if foundErr != nil {
			return
		}
		if n.Type == html.ElementNode {
			tag := strings.ToLower(n.Data)
			switch tag {
			case "script", "img", "iframe", "embed":
				if src := strings.TrimSpace(getAttr(n, "src")); isExternalURL(src, nil) {
					foundErr = fmt.Errorf("webclone: residual external <%s src> %q in %q", tag, src, name)
					return
				}
			case "link":
				if href := strings.TrimSpace(getAttr(n, "href")); isExternalURL(href, nil) {
					foundErr = fmt.Errorf("webclone: residual external <link href> %q in %q", href, name)
					return
				}
			case "object":
				if data := strings.TrimSpace(getAttr(n, "data")); isExternalURL(data, nil) {
					foundErr = fmt.Errorf("webclone: residual external <object data> %q in %q", data, name)
					return
				}
			case "form":
				if act := strings.TrimSpace(getAttr(n, "action")); isExternalURL(act, nil) {
					foundErr = fmt.Errorf("webclone: residual external <form action> %q in %q", act, name)
					return
				}
			case "meta":
				if strings.EqualFold(strings.TrimSpace(getAttr(n, "http-equiv")), "refresh") {
					content := getAttr(n, "content")
					if idx := strings.Index(strings.ToLower(content), "url="); idx >= 0 {
						target := strings.Trim(strings.TrimSpace(content[idx+4:]), `"'`)
						if isExternalURL(target, nil) {
							foundErr = fmt.Errorf("webclone: residual external <meta refresh> %q in %q", target, name)
							return
						}
					}
				}
			case "style":
				if err := rejectExternalCSSRefs(name, []byte(collectText(n))); err != nil {
					foundErr = err
					return
				}
			}
			if st := getAttr(n, "style"); st != "" {
				if err := rejectExternalCSSRefs(name, []byte(st)); err != nil {
					foundErr = err
					return
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	return foundErr
}

func rejectExternalCSSRefs(name string, raw []byte) error {
	for _, m := range reCSSImport.FindAllSubmatch(raw, -1) {
		if u := firstSubmatch(m[1:]); isExternalURL(u, nil) {
			return fmt.Errorf("webclone: residual external CSS @import %q in %q", u, name)
		}
	}
	for _, m := range reCSSURL.FindAllSubmatch(raw, -1) {
		if u := firstSubmatch(m[1:]); isExternalURL(u, nil) {
			return fmt.Errorf("webclone: residual external CSS url() %q in %q", u, name)
		}
	}
	return nil
}
