package detection

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

const (
	maxHexPatternBytes    = 2048
	maxDecodedFieldBytes  = 256 << 10
	minBase64CandidateLen = 8
)

type compiledHexPattern struct {
	want        []byte
	mask        []byte
	anchorIndex int
	anchorByte  byte
}

func compileHexPattern(raw string) (*compiledHexPattern, error) {
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(trimmed, "{") && strings.HasSuffix(trimmed, "}") && len(trimmed) >= 2 {
		trimmed = strings.TrimSpace(trimmed[1 : len(trimmed)-1])
	}
	if trimmed == "" {
		return nil, errors.New("hex pattern cannot be empty")
	}

	nibbles := make([]byte, 0, len(trimmed))
	nibbleMasks := make([]byte, 0, len(trimmed))
	for i := 0; i < len(trimmed); i++ {
		ch := trimmed[i]
		switch {
		case ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n':
			continue
		case ch == '?':
			nibbles = append(nibbles, 0)
			nibbleMasks = append(nibbleMasks, 0)
		case ch >= '0' && ch <= '9':
			nibbles = append(nibbles, ch-'0')
			nibbleMasks = append(nibbleMasks, 0x0F)
		case ch >= 'a' && ch <= 'f':
			nibbles = append(nibbles, ch-'a'+10)
			nibbleMasks = append(nibbleMasks, 0x0F)
		case ch >= 'A' && ch <= 'F':
			nibbles = append(nibbles, ch-'A'+10)
			nibbleMasks = append(nibbleMasks, 0x0F)
		default:
			return nil, fmt.Errorf("invalid character %q in hex pattern", string(ch))
		}
	}
	if len(nibbles) == 0 || len(nibbles)%2 != 0 {
		return nil, errors.New("hex pattern must contain an even number of hex digits or '?' wildcards")
	}
	byteLen := len(nibbles) / 2
	if byteLen > maxHexPatternBytes {
		return nil, fmt.Errorf("hex pattern exceeds %d bytes", maxHexPatternBytes)
	}

	want := make([]byte, byteLen)
	mask := make([]byte, byteLen)
	hasFixedNibble := false
	anchorIndex := -1
	var anchorByte byte

	for idx := 0; idx < byteLen; idx++ {
		hiVal, hiMask := nibbles[2*idx], nibbleMasks[2*idx]
		loVal, loMask := nibbles[2*idx+1], nibbleMasks[2*idx+1]
		bWant := (hiVal << 4) | loVal
		bMask := (hiMask << 4) | loMask
		want[idx] = bWant & bMask
		mask[idx] = bMask
		if bMask != 0 {
			hasFixedNibble = true
		}
		if anchorIndex < 0 && bMask == 0xFF {
			anchorIndex = idx
			anchorByte = want[idx]
		}
	}
	if !hasFixedNibble {
		return nil, errors.New("hex pattern must include at least one non-wildcard nibble")
	}
	return &compiledHexPattern{
		want:        want,
		mask:        mask,
		anchorIndex: anchorIndex,
		anchorByte:  anchorByte,
	}, nil
}

func (p *compiledHexPattern) countMatches(data []byte) int {
	if p == nil || len(p.want) == 0 || len(data) < len(p.want) {
		return 0
	}
	patLen := len(p.want)
	limit := len(data) - patLen
	count := 0
	pos := 0
	for pos <= limit {
		if p.anchorIndex >= 0 {
			rel := bytes.IndexByte(data[pos+p.anchorIndex:limit+p.anchorIndex+1], p.anchorByte)
			if rel < 0 {
				break
			}
			pos += rel
		}
		if p.matchesAt(data, pos) {
			count++
			pos += patLen
		} else {
			pos++
		}
	}
	return count
}

func (p *compiledHexPattern) matchesAt(data []byte, offset int) bool {
	for i := 0; i < len(p.want); i++ {
		if (data[offset+i] & p.mask[i]) != p.want[i] {
			return false
		}
	}
	return true
}

func matchHexPatternOnEventField(hp *compiledHexPattern, event Event, field string) int {
	if hp == nil {
		return 0
	}
	candidates := collectHexCandidateBuffers(event, field)
	best := 0
	for _, buf := range candidates {
		if c := hp.countMatches(buf); c > best {
			best = c
		}
	}
	return best
}

func collectHexCandidateBuffers(event Event, field string) [][]byte {
	out := make([][]byte, 0, 4)
	addBuf := func(b []byte) {
		if len(b) == 0 {
			return
		}
		if len(b) > maxDecodedFieldBytes {
			b = b[:maxDecodedFieldBytes]
		}
		for _, existing := range out {
			if bytes.Equal(existing, b) {
				return
			}
		}
		out = append(out, b)
	}

	var primary string
	switch field {
	case "body":
		if rawBytes, ok := event.Payload["body"].([]byte); ok {
			addBuf(rawBytes)
			primary = string(rawBytes)
		} else {
			primary = fieldValue(event, field)
			addBuf([]byte(primary))
		}
	case "raw":
		primary = fieldValue(event, field)
		addBuf([]byte(primary))
		if idx := strings.Index(event.RawPacket, "\r\n\r\n"); idx >= 0 && idx+4 < len(event.RawPacket) {
			httpBody := event.RawPacket[idx+4:]
			addBuf([]byte(httpBody))
			appendDecodedRepresentations(httpBody, addBuf)
		}
	default:
		if strings.HasPrefix(field, "payload.") {
			rawVal := payloadPath(event.Payload, strings.TrimPrefix(field, "payload."))
			if rawBytes, ok := rawVal.([]byte); ok {
				addBuf(rawBytes)
				primary = string(rawBytes)
			}
		}
		if primary == "" {
			primary = fieldValue(event, field)
			addBuf([]byte(primary))
		}
	}

	appendDecodedRepresentations(primary, addBuf)

	if (field == "raw" || field == "body") && len(event.Payload) > 0 {
		for _, b64Key := range []string{"body_base64", "raw_base64", "payload_base64", "content_base64", "data_base64"} {
			if s, ok := event.Payload[b64Key].(string); ok && s != "" {
				if decoded, ok := tryDecodeBase64Bytes(s); ok {
					addBuf(decoded)
				}
			}
		}
		for _, hexKey := range []string{"body_hex", "raw_hex", "payload_hex", "data_hex"} {
			if s, ok := event.Payload[hexKey].(string); ok && s != "" {
				if decoded, ok := tryDecodeHexStringBytes(s); ok {
					addBuf(decoded)
				}
			}
		}
		if field == "raw" {
			if bodyVal, ok := event.Payload["body"].(string); ok && bodyVal != "" {
				addBuf([]byte(bodyVal))
				appendDecodedRepresentations(bodyVal, addBuf)
			} else if bodyBytes, ok := event.Payload["body"].([]byte); ok && len(bodyBytes) > 0 {
				addBuf(bodyBytes)
			}
		}
	}
	return out
}

func appendDecodedRepresentations(text string, addBuf func([]byte)) {
	if text == "" || len(text) > maxDecodedFieldBytes*2 {
		return
	}
	trimmed := strings.TrimSpace(text)
	if decoded, ok := tryDecodeBase64Bytes(trimmed); ok {
		addBuf(decoded)
	}
	if decoded, ok := tryDecodeHexStringBytes(trimmed); ok {
		addBuf(decoded)
	}
	if decoded, ok := tryDecodeEscapedHexBytes(trimmed); ok {
		addBuf(decoded)
	}
	if decoded, ok := tryDecodePercentBytes(trimmed); ok {
		addBuf(decoded)
	}
}

func tryDecodeBase64Bytes(s string) ([]byte, bool) {
	compact := stripASCIIWhitespace(s)
	if len(compact) < minBase64CandidateLen || len(compact) > maxDecodedFieldBytes*2 {
		return nil, false
	}
	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, enc := range encodings {
		decoded, err := enc.DecodeString(compact)
		if err == nil && len(decoded) > 0 {
			return decoded, true
		}
	}
	return nil, false
}

func tryDecodeHexStringBytes(s string) ([]byte, bool) {
	trimmed := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(s), "0x"), "0X")
	compact := stripASCIIWhitespace(trimmed)
	if len(compact) < 2 || len(compact)%2 != 0 || len(compact) > maxDecodedFieldBytes*2 {
		return nil, false
	}
	decoded, err := hex.DecodeString(compact)
	if err != nil || len(decoded) == 0 {
		return nil, false
	}
	return decoded, true
}

func tryDecodeEscapedHexBytes(s string) ([]byte, bool) {
	if !strings.Contains(s, `\x`) && !strings.Contains(s, `\X`) {
		return nil, false
	}
	out := make([]byte, 0, len(s))
	changed := false
	for i := 0; i < len(s) && len(out) < maxDecodedFieldBytes; {
		if i+3 < len(s) && s[i] == '\\' && (s[i+1] == 'x' || s[i+1] == 'X') {
			hi, ok1 := fromHexChar(s[i+2])
			lo, ok2 := fromHexChar(s[i+3])
			if ok1 && ok2 {
				out = append(out, (hi<<4)|lo)
				i += 4
				changed = true
				continue
			}
		}
		out = append(out, s[i])
		i++
	}
	if !changed {
		return nil, false
	}
	return out, true
}

func tryDecodePercentBytes(s string) ([]byte, bool) {
	if strings.IndexByte(s, '%') < 0 {
		return nil, false
	}
	out := make([]byte, 0, len(s))
	changed := false
	for i := 0; i < len(s) && len(out) < maxDecodedFieldBytes; {
		if i+2 < len(s) && s[i] == '%' {
			hi, ok1 := fromHexChar(s[i+1])
			lo, ok2 := fromHexChar(s[i+2])
			if ok1 && ok2 {
				out = append(out, (hi<<4)|lo)
				i += 3
				changed = true
				continue
			}
		}
		out = append(out, s[i])
		i++
	}
	if !changed {
		return nil, false
	}
	return out, true
}

func stripASCIIWhitespace(s string) string {
	if !strings.ContainsAny(s, " \t\r\n") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ' ', '\t', '\r', '\n':
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func fromHexChar(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}
