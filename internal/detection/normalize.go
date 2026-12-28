package detection

import (
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

const (
	defaultURLDecodeRounds = 3
	maxURLDecodeRounds     = 8
	maxNormalizedBytes     = 256 * 1024
)

var (
	shellIFSRe          = regexp.MustCompile(`\$\{IFS\}|\$IFS(?:\$[0-9]+)?`)
	contractionRe       = regexp.MustCompile(`(?i)\b[a-z]+'(?:s|t|re|ve|ll|d|m)\b`)
	sqliUnionRe         = regexp.MustCompile(`(?i)\bunion\s+(?:(?:all|distinct)\s+)?select\b`)
	sqliStackedRe       = regexp.MustCompile(`(?i);\s*(?:select|insert|update|delete|drop|alter|create|truncate|exec|execute|waitfor|shutdown|grant|xp_cmdshell)\b`)
	sqliCommentMarkerRe = regexp.MustCompile(`(?m)(?:/\*|\*/|--(?:[ \t]|$)|;[^\r\n]{0,32}#)`)
	sqliCondCommentRe   = regexp.MustCompile(`/\*!\d{0,6}`)
	sqliTimeOrOOBRe     = regexp.MustCompile(`(?i)(?:\b(?:sleep|benchmark|pg_sleep|extractvalue|updatexml|load_file|dbms_pipe\.receive_message|utl_http\.request)\s*\(|\bwaitfor\s+delay\b|\binto\s+(?:outfile|dumpfile)\b)`)
	sqliMetaSchemaRe    = regexp.MustCompile(`(?i)\b(?:information_schema|pg_catalog|mysql\.user|sys\.objects|xp_cmdshell)\b`)
	sqliBoolOpRe        = regexp.MustCompile(`(?i)\b(?:or|and)\b`)

	uuidTokenRe   = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	ipv4TokenRe   = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	hexLiteralRe  = regexp.MustCompile(`(?i)\b(?:0x[0-9a-f]+|[0-9a-f]{16,})\b`)
	decimalNumRe  = regexp.MustCompile(`\b\d+(?:\.\d+)?\b`)
	multiSpaceRe  = regexp.MustCompile(`[ \t]+`)
	placeholderRe = regexp.MustCompile(`<(?:STR|UUID|IP|HEX|NUM)>`)
)

// DecodeURLLoop iteratively decodes URL-encoded payloads (including nested
// %25xx double/triple encodings and partial malformed sequences) up to
// maxRounds passes or until the string stabilizes.
func DecodeURLLoop(s string, maxRounds int) string {
	if s == "" {
		return ""
	}
	if maxRounds <= 0 {
		maxRounds = defaultURLDecodeRounds
	} else if maxRounds > maxURLDecodeRounds {
		maxRounds = maxURLDecodeRounds
	}
	cur := s
	if len(cur) > maxNormalizedBytes {
		cur = cur[:maxNormalizedBytes]
	}
	for range maxRounds {
		if !strings.ContainsAny(cur, "%+") {
			break
		}
		next, err := url.QueryUnescape(cur)
		if err != nil {
			next = decodePercentLenient(cur)
		}
		if len(next) > maxNormalizedBytes {
			next = next[:maxNormalizedBytes]
		}
		if next == cur {
			break
		}
		cur = next
	}
	return cur
}

func decodePercentLenient(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '+' {
			b.WriteByte(' ')
			continue
		}
		if s[i] == '%' && i+2 < len(s) {
			hi, ok1 := hexNibble(s[i+1])
			lo, ok2 := hexNibble(s[i+2])
			if ok1 && ok2 {
				b.WriteByte((hi << 4) | lo)
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func hexNibble(c byte) (byte, bool) {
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

// StripComments removes block comments (/* ... */), unwraps MySQL conditional
// comment bodies (/*!50000 ... */), and strips SQL line comments (-- ..., # ...)
// so obfuscated keywords normalize cleanly.
func StripComments(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	n := len(s)
	for i := 0; i < n; {
		if i+1 < n && s[i] == '/' && s[i+1] == '*' {
			end := strings.Index(s[i+2:], "*/")
			if end < 0 {
				// Unterminated block comment truncates remainder.
				b.WriteByte(' ')
				break
			}
			inner := s[i+2 : i+2+end]
			if strings.HasPrefix(inner, "!") {
				// Unwrap MySQL versioned conditional comment (e.g. /*!50000SELECT*/).
				j := 1
				for j < len(inner) && inner[j] >= '0' && inner[j] <= '9' {
					j++
				}
				b.WriteByte(' ')
				b.WriteString(strings.TrimSpace(inner[j:]))
				b.WriteByte(' ')
			} else {
				b.WriteByte(' ')
			}
			i = i + 2 + end + 2
			continue
		}
		if i+1 < n && s[i] == '-' && s[i+1] == '-' && (i+2 >= n || s[i+2] == ' ' || s[i+2] == '\t' || s[i+2] == '\r' || s[i+2] == '\n') {
			nl := strings.IndexByte(s[i:], '\n')
			if nl < 0 {
				break
			}
			i += nl
			continue
		}
		if s[i] == '#' {
			nl := strings.IndexByte(s[i:], '\n')
			if nl < 0 {
				break
			}
			i += nl
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return strings.TrimSpace(multiSpaceRe.ReplaceAllString(b.String(), " "))
}

// NormalizeShell removes common Unix shell evasion tricks (line continuations,
// $IFS/${IFS} word splitters, empty quotes ''/"", and intra-word backslash
// escapes like c\url) while preserving case and semantic arguments.
func NormalizeShell(s string) string {
	if s == "" {
		return ""
	}
	// Strip line continuations (backslash followed by newline).
	out := strings.ReplaceAll(s, "\\\r\n", "")
	out = strings.ReplaceAll(out, "\\\n", "")
	// Replace $IFS / ${IFS} / $IFS$9 separators with single space.
	out = shellIFSRe.ReplaceAllString(out, " ")

	var b strings.Builder
	b.Grow(len(out))
	n := len(out)
	for i := 0; i < n; i++ {
		c := out[i]
		// Drop empty quote pairs (c''u""rl -> curl).
		if (c == '\'' || c == '"') && i+1 < n && out[i+1] == c {
			i++
			continue
		}
		// Remove single backslash escaping a literal ASCII letter inside a token (c\url -> curl).
		if c == '\\' && i+1 < n && isASCIIAlpha(out[i+1]) {
			b.WriteByte(out[i+1])
			i++
			continue
		}
		// Drop single-char quote insertion glued directly between identifier/path chars (b'i'n -> bin).
		if (c == '\'' || c == '"') && i > 0 && i+2 < n && out[i+2] == c && isShellWordChar(out[i-1]) && isShellWordChar(out[i+1]) {
			b.WriteByte(out[i+1])
			i += 2
			continue
		}
		b.WriteByte(c)
	}
	res := strings.ReplaceAll(b.String(), "\t", " ")
	res = multiSpaceRe.ReplaceAllString(res, " ")
	return strings.TrimSpace(res)
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isShellWordChar(b byte) bool {
	return isASCIIAlpha(b) || (b >= '0' && b <= '9') || b == '/' || b == '_' || b == '-' || b == '.'
}

// SQLiStructuralRisk scores SQL injection likelihood using structural signals
// (unbalanced quote breakout, comment truncation, UNION SELECT chains, stacked
// statements, tautologies, time/OOB functions, and system schema references)
// instead of brittle literal substring checks.
func SQLiStructuralRisk(s string) (int, []string) {
	if strings.TrimSpace(s) == "" {
		return 0, nil
	}
	decoded := DecodeURLLoop(s, defaultURLDecodeRounds)
	stripped := StripComments(decoded)

	score := 0
	signals := make([]string, 0, 5)
	add := func(sig string, pts int) {
		if slices.Contains(signals, sig) {
			return
		}
		signals = append(signals, sig)
		score += pts
	}

	if hasUnbalancedSingleQuote(decoded) {
		add("unbalanced_single_quote", 20)
	}
	if sqliCommentMarkerRe.MatchString(decoded) || sqliCondCommentRe.MatchString(decoded) {
		add("comment_truncation", 20)
	}
	if sqliUnionRe.MatchString(stripped) {
		add("union_select_chain", 30)
	}
	if sqliStackedRe.MatchString(stripped) {
		add("stacked_statement", 25)
	}
	if hasBooleanTautology(stripped) {
		add("boolean_tautology", 25)
	}
	if sqliTimeOrOOBRe.MatchString(stripped) {
		add("time_or_oob_function", 30)
	}
	if sqliMetaSchemaRe.MatchString(stripped) {
		add("meta_schema_reference", 20)
	}

	if score > 100 {
		score = 100
	}
	slices.Sort(signals)
	return score, signals
}

// hasUnbalancedSingleQuote returns true when s contains an odd number of
// unescaped single quotes after discounting ordinary English contractions
// (such as "don't", "it's", "user's").
func hasUnbalancedSingleQuote(s string) bool {
	cleaned := contractionRe.ReplaceAllStringFunc(s, func(m string) string {
		return strings.ReplaceAll(m, "'", "")
	})
	count := 0
	for i := 0; i < len(cleaned); i++ {
		if cleaned[i] == '\\' && i+1 < len(cleaned) {
			i++
			continue
		}
		if cleaned[i] == '\'' {
			if i+1 < len(cleaned) && cleaned[i+1] == '\'' {
				i++
				continue
			}
			count++
		}
	}
	return count%2 == 1
}

// hasBooleanTautology checks pure-Go equality comparisons following OR/AND
// (avoiding RE2 backreference limitations), e.g. "OR 1=1", "OR 'a'='a'", "AND 2=2".
func hasBooleanTautology(s string) bool {
	locs := sqliBoolOpRe.FindAllStringIndex(s, -1)
	for _, loc := range locs {
		rest := strings.TrimLeft(s[loc[1]:], " \t(")
		if rest == "" {
			continue
		}
		// Require SQL predicate context immediately before OR/AND (quote, digit, or ')').
		prefix := strings.TrimRight(s[:loc[0]], " \t")
		if prefix == "" {
			continue
		}
		last := prefix[len(prefix)-1]
		if last != '\'' && last != '"' && last != ')' && (last < '0' || last > '9') {
			continue
		}
		lhs, afterLHS, ok := readComparisonToken(rest)
		if !ok {
			continue
		}
		afterLHS = strings.TrimLeft(afterLHS, " \t")
		if strings.HasPrefix(afterLHS, "=") {
			afterOp := strings.TrimLeft(afterLHS[1:], " \t=")
			rhs, _, ok := readComparisonToken(afterOp)
			if ok && strings.EqualFold(lhs, rhs) && lhs != "" {
				return true
			}
		}
		if strings.EqualFold(lhs, "true") && (afterLHS == "" || strings.HasPrefix(afterLHS, "--") || strings.HasPrefix(afterLHS, ";") || strings.HasPrefix(afterLHS, "#") || strings.HasPrefix(afterLHS, ")")) {
			return true
		}
	}
	return false
}

func readComparisonToken(s string) (token string, rest string, ok bool) {
	if s == "" {
		return "", s, false
	}
	if s[0] == '\'' || s[0] == '"' {
		q := s[0]
		for i := 1; i < len(s); i++ {
			if s[i] == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if s[i] == q {
				return s[1:i], s[i+1:], true
			}
		}
		return "", s, false
	}
	i := 0
	for i < len(s) && (isASCIIAlpha(s[i]) || (s[i] >= '0' && s[i] <= '9') || s[i] == '_') {
		i++
	}
	if i == 0 {
		return "", s, false
	}
	return s[:i], s[i:], true
}

// ComputeStructuralPayloadHash canonicalizes variable literals (quoted strings,
// UUIDs, IPv4 addresses, hex literals/hashes, and decimal numbers) into fixed
// structural placeholders and returns the SHA-256 hex digest for polymorphic
// attack clustering. Returns "" when input is empty or whitespace-only.
func ComputeStructuralPayloadHash(s string) string {
	if strings.TrimSpace(s) == "" {
		return ""
	}
	norm := NormalizeShell(DecodeURLLoop(s, defaultURLDecodeRounds))
	if norm == "" {
		return ""
	}
	// 1. Replace quoted string literals in one linear pass.
	norm = replaceQuotedLiterals(norm, "<STR>")
	// 2. Replace structured variable tokens in specificity order.
	norm = uuidTokenRe.ReplaceAllString(norm, "<UUID>")
	norm = ipv4TokenRe.ReplaceAllStringFunc(norm, func(tok string) string {
		if addr, err := netip.ParseAddr(tok); err == nil && addr.Is4() {
			return "<IP>"
		}
		return tok
	})
	norm = hexLiteralRe.ReplaceAllString(norm, "<HEX>")
	norm = decimalNumRe.ReplaceAllString(norm, "<NUM>")
	norm = strings.TrimSpace(multiSpaceRe.ReplaceAllString(norm, " "))
	// Lowercase surrounding syntax while preserving uppercase <PLACEHOLDER> tags.
	norm = lowercaseOutsidePlaceholders(norm)

	sum := sha256.Sum256([]byte(norm))
	return hex.EncodeToString(sum[:])
}

func replaceQuotedLiterals(s, placeholder string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '\'' && c != '"' {
			b.WriteByte(c)
			continue
		}
		j := i + 1
		closed := false
		for j < len(s) {
			if s[j] == '\\' && j+1 < len(s) {
				j += 2
				continue
			}
			if s[j] == c {
				closed = true
				break
			}
			j++
		}
		if !closed {
			// Preserve unbalanced quote as structural syntax (important for SQLi clustering).
			b.WriteByte(c)
			continue
		}
		b.WriteString(placeholder)
		i = j
	}
	return b.String()
}

func lowercaseOutsidePlaceholders(s string) string {
	locs := placeholderRe.FindAllStringIndex(s, -1)
	if len(locs) == 0 {
		return strings.ToLower(s)
	}
	var b strings.Builder
	b.Grow(len(s))
	pos := 0
	for _, loc := range locs {
		b.WriteString(strings.ToLower(s[pos:loc[0]]))
		b.WriteString(s[loc[0]:loc[1]])
		pos = loc[1]
	}
	b.WriteString(strings.ToLower(s[pos:]))
	return b.String()
}
