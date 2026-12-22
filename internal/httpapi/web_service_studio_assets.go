package httpapi

import (
	"io"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

// The helpers in this file mirror the Agent's WebTemplateService asset
// resolution (internal/agent/pots/web_asset_resolve.go) so the sandboxed
// Preview Studio renders template packs exactly like a deployed pot.

const (
	studioCharsetSniffLimit  = 4 << 20
	studioMaxCaseFoldSegment = 32
)

// studioRequestPathVariants returns the decoded preview sub-path followed by
// the raw escaped sub-path when they differ and the raw form is safe.
func studioRequestPathVariants(decoded, escaped string) []string {
	decoded = strings.ReplaceAll(decoded, "\\", "/")
	out := []string{decoded}
	if escaped == "" || escaped == decoded || !studioSafeRawPath(escaped) {
		return out
	}
	return append(out, escaped)
}

func studioSafeRawPath(raw string) bool {
	lower := strings.ToLower(raw)
	for _, banned := range []string{"%00", "%2f", "%5c", "\\", "\x00"} {
		if strings.Contains(lower, banned) {
			return false
		}
	}
	for part := range strings.SplitSeq(raw, "/") {
		if part == ".." {
			return false
		}
	}
	return true
}

// studioPreviewRawSubPath extracts the escaped asset sub-path from
// /api/v1/pot-services/:code/preview-site/:ticket/<sub-path>.
func studioPreviewRawSubPath(escaped string) string {
	parts := strings.SplitN(escaped, "/", 8)
	if len(parts) < 8 || parts[5] != "preview-site" {
		return ""
	}
	return "/" + parts[7]
}

// studioPreviewCurrentDir returns the virtual directory a browser uses to
// resolve relative references found in the asset served at subPath.
func studioPreviewCurrentDir(subPath string) string {
	if subPath == "" {
		return "/"
	}
	if strings.HasSuffix(subPath, "/") {
		return path.Clean("/" + subPath)
	}
	return path.Dir(path.Clean("/" + subPath))
}

func studioQueryVariants(rawQuery string) []string {
	if rawQuery == "" {
		return nil
	}
	out := []string{rawQuery}
	add := func(candidate string) {
		if candidate == "" || strings.ContainsRune(candidate, '\x00') || strings.Contains(candidate, "\\") {
			return
		}
		for part := range strings.SplitSeq(candidate, "/") {
			if part == ".." {
				return
			}
		}
		for _, existing := range out {
			if existing == candidate {
				return
			}
		}
		out = append(out, candidate)
	}
	if unescaped, err := url.QueryUnescape(rawQuery); err == nil {
		add(unescaped)
	}
	if strings.ContainsAny(rawQuery, "[]") {
		add(strings.NewReplacer("[", "%5B", "]", "%5D").Replace(rawQuery))
	}
	return out
}

func studioIndexAncestorDirs(index string) []string {
	var out []string
	for dir := path.Dir(strings.ReplaceAll(index, "\\", "/")); dir != "." && dir != "/" && dir != ""; dir = path.Dir(dir) {
		out = append(out, dir)
	}
	return out
}

func studioResolveCaseInsensitive(rootDir, candidate string) (string, bool) {
	parts := strings.Split(strings.Trim(path.Clean("/"+candidate), "/"), "/")
	if len(parts) == 0 || len(parts) > studioMaxCaseFoldSegment {
		return "", false
	}
	current := rootDir
	resolved := make([]string, 0, len(parts))
	changed := false
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return "", false
		}
		entries, err := os.ReadDir(current)
		if err != nil {
			return "", false
		}
		match := ""
		for _, entry := range entries {
			if entry.Name() == part {
				match = part
				break
			}
			if match == "" && strings.EqualFold(entry.Name(), part) {
				match = entry.Name()
			}
		}
		if match == "" {
			return "", false
		}
		if match == part {
			current = filepath.Join(current, part)
			resolved = append(resolved, part)
			continue
		}
		changed = true
		current = filepath.Join(current, match)
		resolved = append(resolved, match)
	}
	if !changed {
		return "", false
	}
	return strings.Join(resolved, "/"), true
}

func studioReadCharsetSample(r io.Reader, head []byte) []byte {
	if len(head) >= studioCharsetSniffLimit {
		return head
	}
	more, _ := io.ReadAll(io.LimitReader(r, int64(studioCharsetSniffLimit-len(head))))
	out := make([]byte, 0, len(head)+len(more))
	out = append(out, head...)
	return append(out, more...)
}

func studioValidUTF8Sample(sample []byte, complete bool) bool {
	if !complete {
		for k := len(sample) - 1; k >= 0 && k >= len(sample)-utf8.UTFMax; k-- {
			if utf8.RuneStart(sample[k]) {
				if !utf8.FullRune(sample[k:]) {
					sample = sample[:k]
				}
				break
			}
		}
	}
	return utf8.Valid(sample)
}

// studioApplyLegacyCharset swaps an inferred "charset=utf-8" for GB18030 when
// the payload is not valid UTF-8 (legacy GBK/GB2312 appliance assets).
func studioApplyLegacyCharset(contentType string, sample []byte, complete bool) string {
	lower := strings.ToLower(contentType)
	idx := strings.Index(lower, "charset=utf-8")
	if idx < 0 || studioValidUTF8Sample(sample, complete) {
		return contentType
	}
	return contentType[:idx] + "charset=gb18030" + contentType[idx+len("charset=utf-8"):]
}

// studioIsDotRelative reports whether ref is a "./" or "../" style relative
// reference that may climb out of the preview ticket directory.
func studioIsDotRelative(ref string) bool {
	return ref == "." || ref == ".." || strings.HasPrefix(ref, "./") || strings.HasPrefix(ref, "../")
}

// studioClampRelativeRef resolves a dot-relative reference against the
// asset's virtual directory, clamping at the template root exactly like a
// browser does at a site root, and returns the prefixed preview URL. Query
// strings and fragments are preserved.
func studioClampRelativeRef(ref, prefix, currentDir string) string {
	if !studioIsDotRelative(ref) {
		return ref
	}
	pathPart, suffix := ref, ""
	if cut := strings.IndexAny(ref, "?#"); cut >= 0 {
		pathPart, suffix = ref[:cut], ref[cut:]
	}
	if currentDir == "" || currentDir[0] != '/' {
		currentDir = "/" + currentDir
	}
	joined := path.Clean("/" + path.Join(currentDir, pathPart))
	if joined != "/" && (pathPart == "." || pathPart == ".." || strings.HasSuffix(pathPart, "/")) {
		joined += "/"
	}
	return prefix + joined + suffix
}
