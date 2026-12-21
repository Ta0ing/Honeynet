package pots

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"strings"
	"unicode/utf8"
)

const (
	maxArtifactPreviewBytes = 512
	maxArtifactsPerEvent    = 16
	maxBase64DecodeBytes    = 64 << 10
)

var (
	artifactURLRe       = regexp.MustCompile(`(?i)\b(?:https?|ftp|tftp)://[^\s"'<>` + "`" + `|;)\]]+`)
	artifactHexEscapeRe = regexp.MustCompile(`(?:\\x[0-9a-fA-F]{2}){8,}`)
	artifactBase64CmdRe = regexp.MustCompile(`(?i)(?:base64\s+(?:-d|--decode)|-(?:e|enc|encodedcommand)\s+)([A-Za-z0-9+/=_-]{16,})`)
	artifactBase64RawRe = regexp.MustCompile(`\b[A-Za-z0-9+/]{40,}={0,2}\b`)
	artifactCronLineRe  = regexp.MustCompile(`(?m)(?:^|\s)(?:\*(?:/\d+)?|\d+(?:-\d+)?(?:/\d+)?)\s+(?:\*(?:/\d+)?|\d+)\s+(?:\*(?:/\d+)?|\d+)\s+(?:\*(?:/\d+)?|\d+)\s+(?:\*(?:/\d+)?|\d+)\s+\S+`)
	artifactSSHKeyRe    = regexp.MustCompile(`(?i)\b(?:ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-nistp(?:256|384|521))\s+[A-Za-z0-9+/=]{20,}`)
	artifactWebshellRe  = regexp.MustCompile(`(?i)(?:<\?php[\s\S]{0,512}(?:eval|system|passthru|shell_exec|exec|assert|base64_decode)\s*\(|<%@[\s\S]{0,256}Runtime\.getRuntime\(\)\.exec|<script[^>]+runat\s*=\s*["']?server["']?)`)
)

// ExtractArtifacts deterministically inspects attacker-supplied text for
// second-stage download URLs, base64/hex stagers, cron/authorized_keys
// persistence writes, and webshell payloads. It NEVER executes anything.
func ExtractArtifacts(protocol string, inputs ...string) []map[string]any {
	seen := make(map[string]struct{})
	var out []map[string]any

	add := func(kind, raw string, extra map[string]any) {
		if len(out) >= maxArtifactsPerEvent {
			return
		}
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return
		}
		sum := sha256.Sum256([]byte(trimmed))
		digest := hex.EncodeToString(sum[:])
		dedupKey := kind + "|" + digest
		if _, exists := seen[dedupKey]; exists {
			return
		}
		seen[dedupKey] = struct{}{}

		item := map[string]any{
			"kind":     kind,
			"protocol": protocol,
			"sha256":   digest,
			"size":     len(trimmed),
			"preview":  safePreview(trimmed, maxArtifactPreviewBytes),
		}
		for k, v := range extra {
			if v != nil && v != "" {
				item[k] = v
			}
		}
		out = append(out, item)
	}

	for _, input := range inputs {
		if len(input) == 0 {
			continue
		}
		// Bound regex scanning work on huge uploads while still hashing full candidate segments.
		scanText := input
		if len(scanText) > 128<<10 {
			scanText = scanText[:128<<10]
		}

		// 1. Download URLs (http/https/ftp/tftp).
		for _, match := range artifactURLRe.FindAllString(scanText, maxArtifactsPerEvent) {
			u := strings.TrimRight(match, ".,;:'\"")
			add("download_url", u, map[string]any{"url": u, "urls": []string{u}})
		}

		// 2. Base64 stagers (explicit decode/encodedcommand invocations first).
		for _, sub := range artifactBase64CmdRe.FindAllStringSubmatch(scanText, maxArtifactsPerEvent) {
			if len(sub) < 2 {
				continue
			}
			if decoded, ok := safeDecodeBase64(sub[1]); ok {
				add("base64_stager", sub[1], map[string]any{
					"decoded_size":    len(decoded),
					"decoded_preview": safePreview(string(decoded), maxArtifactPreviewBytes),
				})
			}
		}
		// Standalone high-confidence base64 blobs that decode to printable script/command/binary headers.
		for _, candidate := range artifactBase64RawRe.FindAllString(scanText, 8) {
			if strings.Contains(scanText, "ssh-rsa "+candidate) || strings.Contains(scanText, "ssh-ed25519 "+candidate) {
				continue
			}
			if decoded, ok := safeDecodeBase64(candidate); ok && looksLikeStagerPayload(decoded) {
				add("base64_stager", candidate, map[string]any{
					"decoded_size":    len(decoded),
					"decoded_preview": safePreview(string(decoded), maxArtifactPreviewBytes),
				})
			}
		}

		// 3. Hex stagers (\x.. sequences).
		for _, match := range artifactHexEscapeRe.FindAllString(scanText, 8) {
			add("hex_stager", match, nil)
		}

		// 4. Cron persistence writes.
		lower := strings.ToLower(scanText)
		if strings.Contains(lower, "/var/spool/cron") || strings.Contains(lower, "/etc/cron") || artifactCronLineRe.MatchString(scanText) {
			add("cron_persistence", scanText, nil)
		}

		// 5. SSH authorized_keys persistence writes.
		if strings.Contains(lower, "authorized_keys") || artifactSSHKeyRe.MatchString(scanText) {
			add("authorized_keys", scanText, nil)
		}

		// 6. Webshell writes.
		if match := artifactWebshellRe.FindString(scanText); match != "" {
			add("webshell", match, nil)
		}
	}

	return out
}

func safeDecodeBase64(token string) ([]byte, bool) {
	if len(token) < 16 || len(token) > maxBase64DecodeBytes {
		return nil, false
	}
	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, enc := range encodings {
		decoded, err := enc.DecodeString(token)
		if err == nil && len(decoded) >= 8 {
			return decoded, true
		}
	}
	return nil, false
}

func looksLikeStagerPayload(data []byte) bool {
	if len(data) < 8 {
		return false
	}
	// ELF, PE, Mach-O, shebang, or shell/script indicators.
	if len(data) >= 4 && ((data[0] == 0x7f && data[1] == 'E' && data[2] == 'L' && data[3] == 'F') ||
		(data[0] == 'M' && data[1] == 'Z')) {
		return true
	}
	if !utf8.Valid(data) {
		return false
	}
	printable := 0
	for _, b := range data {
		if (b >= 0x20 && b <= 0x7e) || b == '\n' || b == '\r' || b == '\t' {
			printable++
		}
	}
	if printable*100/len(data) < 85 {
		return false
	}
	lower := strings.ToLower(string(data))
	for _, indicator := range []string{"#!/", "curl ", "wget ", "bash", "/bin/sh", "powershell", "http://", "https://", "python", "perl ", "nc ", "eval(", "<?php", "chmod +x"} {
		if strings.Contains(lower, indicator) {
			return true
		}
	}
	return false
}

func safePreview(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	var b strings.Builder
	b.Grow(min(len(s), maxBytes))
	for _, r := range s {
		var chunk string
		switch {
		case r == '\n':
			chunk = `\n`
		case r == '\r':
			chunk = `\r`
		case r == '\t':
			chunk = `\t`
		case r < 0x20 || r == 0x7f:
			chunk = "."
		default:
			chunk = string(r)
		}
		if b.Len()+len(chunk) > maxBytes {
			break
		}
		b.WriteString(chunk)
	}
	return b.String()
}

func attachArtifacts(payload map[string]any, proto string, inputs ...string) {
	if payload == nil {
		return
	}
	if artifacts := ExtractArtifacts(proto, inputs...); len(artifacts) > 0 {
		payload["artifacts"] = artifacts
	}
}

func attachAuthAttempt(payload map[string]any, proto, mechanism, username, password string, extras map[string]any) {
	if payload == nil {
		return
	}
	attempt := map[string]any{
		"protocol":  proto,
		"mechanism": mechanism,
	}
	if username != "" {
		attempt["username"] = username
	}
	if password != "" {
		attempt["password"] = password
	}
	for k, v := range extras {
		if v != nil && v != "" {
			attempt[k] = v
		}
	}
	payload["auth_attempt"] = attempt
}
