package pots

import (
	"io"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

// webCharsetSniffLimit bounds how much of a text asset is inspected before
// choosing between UTF-8 and GB18030. Assets up to this size are checked in
// full; larger assets are checked on a rune-aligned prefix of this size.
const webCharsetSniffLimit = 4 << 20

// maxCaseFoldSegments bounds the per-request directory scans performed by the
// case-insensitive fallback.
const maxCaseFoldSegments = 32

// webRequestPathVariants returns the decoded request path followed by the raw
// escaped request path when the two differ. Template packs captured from real
// sites sometimes keep literal percent sequences (for example "%20") in file
// and directory names, which only the raw form can address. Raw variants that
// encode NUL bytes, path separators, or traversal segments are rejected.
func webRequestPathVariants(decoded, escaped string) []string {
	decoded = strings.ReplaceAll(decoded, "\\", "/")
	out := []string{decoded}
	if escaped == "" || escaped == decoded || !safeRawWebPath(escaped) {
		return out
	}
	return append(out, escaped)
}

func safeRawWebPath(raw string) bool {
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

// webQueryVariants returns the raw query followed by alternative spellings that
// captured template packs commonly use on disk: the percent-decoded form and
// the form with literal brackets percent-encoded ("scripts[]=" vs
// "scripts%5B%5D=").
func webQueryVariants(rawQuery string) []string {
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

// indexAncestorDirs lists the ancestor directories of a nested index file, from
// the closest to the outermost (e.g. "core/auth/login/index.html" yields
// "core/auth/login", "core/auth", "core"). Relative references inside such an
// index climb above the served root, so the original site layout is restored by
// retrying misses beneath each ancestor.
func indexAncestorDirs(index string) []string {
	var out []string
	for dir := path.Dir(strings.ReplaceAll(index, "\\", "/")); dir != "." && dir != "/" && dir != ""; dir = path.Dir(dir) {
		out = append(out, dir)
	}
	return out
}

// resolveCaseInsensitive maps candidate to an existing path beneath root by
// matching each missing segment case-insensitively against directory entries.
// Captured sites were frequently hosted on case-insensitive file systems, so
// references such as "images/" may point at an "Images/" directory. Results
// are returned as slash-separated relative paths and must still pass the
// caller's containment checks.
func resolveCaseInsensitive(root, candidate string) (string, bool) {
	parts := strings.Split(strings.Trim(path.Clean("/"+candidate), "/"), "/")
	if len(parts) == 0 || len(parts) > maxCaseFoldSegments {
		return "", false
	}
	current := root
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

// readCharsetSample extends head with up to webCharsetSniffLimit bytes from r
// so callers can inspect text encoding before headers are written. The
// returned slice always begins with head and must be written before the rest
// of r is streamed.
func readCharsetSample(r io.Reader, head []byte) []byte {
	if len(head) >= webCharsetSniffLimit {
		return head
	}
	more, _ := io.ReadAll(io.LimitReader(r, int64(webCharsetSniffLimit-len(head))))
	out := make([]byte, 0, len(head)+len(more))
	out = append(out, head...)
	return append(out, more...)
}

// validUTF8Sample reports whether sample is valid UTF-8, ignoring a rune that
// was split by truncation at the end of a partial sample.
func validUTF8Sample(sample []byte, complete bool) bool {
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

// applyLegacyCharset replaces an inferred "charset=utf-8" with GB18030 when the
// payload is not valid UTF-8. GB18030 is a superset of GBK and GB2312, the
// encodings used by legacy Chinese appliance consoles.
func applyLegacyCharset(contentType string, sample []byte, complete bool) string {
	lower := strings.ToLower(contentType)
	idx := strings.Index(lower, "charset=utf-8")
	if idx < 0 || validUTF8Sample(sample, complete) {
		return contentType
	}
	return contentType[:idx] + "charset=gb18030" + contentType[idx+len("charset=utf-8"):]
}
