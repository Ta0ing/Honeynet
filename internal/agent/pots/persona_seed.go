package pots

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

// processBootTime anchors monotonic in-process uptime progression so persona
// uptimes advance steadily across requests while differing per instance seed.
var processBootTime = time.Now()

func personaSeedDigest(seed string) [32]byte {
	return sha256.Sum256([]byte("honeynet-persona-v1|" + seed))
}

func personaSeedUint64(seed, salt string) uint64 {
	sum := sha256.Sum256([]byte("honeynet-persona-v1|" + salt + "|" + seed))
	return binary.BigEndian.Uint64(sum[:8])
}

func personaSeedHex(seed, salt string, byteLen int) string {
	if byteLen <= 0 {
		return ""
	}
	var out []byte
	for counter := 0; len(out) < byteLen; counter++ {
		sum := sha256.Sum256([]byte(fmt.Sprintf("honeynet-persona-v1|%s|%s|%d", salt, seed, counter)))
		out = append(out, sum[:]...)
	}
	return hex.EncodeToString(out[:byteLen])
}

// personaUptimeSeconds returns a deterministic, monotonically increasing uptime
// in seconds with a realistic seeded initial offset between 3 and 180 days.
func personaUptimeSeconds(seed, serviceSalt string, now time.Time) int64 {
	const (
		minOffset = 3 * 86400
		span      = 177 * 86400
	)
	offset := int64(minOffset) + int64(personaSeedUint64(seed, serviceSalt)%uint64(span))
	elapsed := int64(now.Sub(processBootTime).Seconds())
	if elapsed < 0 {
		elapsed = 0
	}
	return offset + elapsed
}

func personaUptimeCenti(seed, serviceSalt string, now time.Time) (int64, int) {
	secs := personaUptimeSeconds(seed, serviceSalt, now)
	centi := int(now.Nanosecond() / 1e7)
	if centi < 0 || centi > 99 {
		centi = 0
	}
	return secs, centi
}

func personaHostnameFromPool(seed, salt string, prefixes []string) string {
	if len(prefixes) == 0 {
		prefixes = []string{"srv", "app", "node"}
	}
	h := personaSeedDigest(salt + "|" + seed)
	prefix := prefixes[int(binary.BigEndian.Uint16(h[0:2]))%len(prefixes)]
	num := 1 + int(binary.BigEndian.Uint16(h[2:4]))%32
	return fmt.Sprintf("%s-%02d", prefix, num)
}

func personaSeedFromConfig(base string, cfg map[string]any) string {
	var parts []string
	if base != "" {
		parts = append(parts, base)
	}
	for _, key := range []string{"persona_seed", "host_key_seed", "hostname", "target_id", "id", "name", "server_header"} {
		if val := strings.TrimSpace(configString(cfg, key, "")); val != "" {
			parts = append(parts, key+"="+val)
		}
	}
	if bind := strings.TrimSpace(configString(cfg, "bind", "")); bind != "" {
		if norm, ok := normalizeBindIP(bind); ok {
			if addr := parseCanonicalAddr(norm); addr.IsValid() && !addr.IsUnspecified() {
				parts = append(parts, "bind="+addr.String())
			}
		}
	}
	if port := personaConfigInt(cfg, "port", 0); port > 0 {
		parts = append(parts, fmt.Sprintf("port=%d", port))
	}
	return strings.Join(parts, "|")
}

func personaConfigInt(cfg map[string]any, key string, fallback int) int {
	if cfg == nil {
		return fallback
	}
	switch v := cfg[key].(type) {
	case int:
		return v
	case int64:
		return int(v)
	case uint:
		return int(v)
	case float64:
		return int(v)
	default:
		return fallback
	}
}

func capJitterDuration(rawMS int) time.Duration {
	if rawMS <= 0 {
		return 0
	}
	if rawMS < 5 {
		return 5 * time.Millisecond
	}
	if rawMS > 35 {
		return 35 * time.Millisecond
	}
	return time.Duration(rawMS) * time.Millisecond
}

func personaUUID(seed, salt string) string {
	h := personaSeedDigest(salt + "|" + seed)
	h[6] = (h[6] & 0x0f) | 0x40
	h[8] = (h[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", h[0:4], h[4:6], h[6:8], h[8:10], h[10:16])
}
