package store

import (
	"crypto/sha1" // #nosec G505 -- MySQL mysql_native_password protocol verifier
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"math/bits"
	"strings"
	"time"
	"unicode/utf16"

	"gorm.io/gorm"
)

const (
	// EmptyMySQLNativeHashHex is SHA1(SHA1("")) and must never match a challenge.
	EmptyMySQLNativeHashHex = "be1bdec0aa74b4dcb079943e70528096cca985f8"
	// EmptyNTHashHex is MD4(UTF16LE("")) and must never match a challenge.
	EmptyNTHashHex = "31d6cfe0d16ae931b73c59d7e0c089c0"
)

// CanaryBreadcrumb tracks a synthetic node-bound credential or token planted
// inside a decoy file and correlates lateral-movement authentication attempts
// back to the compromised Patient-Zero host. Plaintext secrets are never
// persisted; matching uses one-way SHA-256 SecretHash, MySQLNativeHash
// (SHA1(SHA1(secret))), NTHash (MD4(UTF16LE(secret))), SSHKeyFingerprint,
// URLPath, or unique synthetic Username.
type CanaryBreadcrumb struct {
	Base
	Name              string     `json:"name" gorm:"size:128;not null"`
	DomainID          string     `json:"network_domain_id" gorm:"column:domain_id;type:char(36);not null;index;index:idx_canary_domain_status_trig,priority:1"`
	TokenKind         string     `json:"token_kind" gorm:"size:32;not null;index"`
	TemplateFormat    string     `json:"template_format,omitempty" gorm:"size:32"`
	Username          string     `json:"username" gorm:"size:256;index"`
	SecretHash        string     `json:"token_sha256" gorm:"column:secret_hash;size:64;not null;index"`
	MySQLNativeHash   string     `json:"-" gorm:"column:mysql_native_hash;size:40;not null;default:'';index"`
	NTHash            string     `json:"-" gorm:"column:nt_hash;size:32;not null;default:'';index"`
	TokenPrefix       string     `json:"token_prefix" gorm:"size:16"`
	SSHKeyFingerprint string     `json:"ssh_key_fp,omitempty" gorm:"column:ssh_key_fingerprint;size:128;index"`
	URLPath           string     `json:"url_path,omitempty" gorm:"size:256;index"`
	DecoyID           string     `json:"decoy_id,omitempty" gorm:"type:char(36);index"`
	SourceNodeID      string     `json:"source_node_id,omitempty" gorm:"type:char(36);index"`
	SourceNodeName    string     `json:"source_node_name,omitempty" gorm:"size:128"`
	SourceIP          string     `json:"source_ip,omitempty" gorm:"size:64"`
	TargetPotID       string     `json:"target_pot_id,omitempty" gorm:"type:char(36);index"`
	TargetHost        string     `json:"target_host,omitempty" gorm:"size:128"`
	TargetPort        int        `json:"target_port,omitempty"`
	TargetService     string     `json:"target_service,omitempty" gorm:"size:64"`
	DeployedPath      string     `json:"deployed_path,omitempty" gorm:"size:1024"`
	Status            string     `json:"status" gorm:"size:32;not null;default:active;index;index:idx_canary_domain_status_trig,priority:2;index:idx_canary_status_expires,priority:1"`
	HitCount          int64      `json:"hit_count" gorm:"not null;default:0"`
	FirstTriggeredAt  *time.Time `json:"first_triggered_at,omitempty"`
	LastTriggeredAt   *time.Time `json:"last_triggered_at,omitempty" gorm:"index:idx_canary_domain_status_trig,priority:3"`
	LastAttackerIP    string     `json:"last_attacker_ip,omitempty" gorm:"size:64"`
	LastEventID       string     `json:"last_event_id,omitempty" gorm:"type:char(36)"`
	ExpiresAt         *time.Time `json:"expires_at,omitempty" gorm:"index;index:idx_canary_status_expires,priority:2"`
	RevokedAt         *time.Time `json:"revoked_at,omitempty"`
	RevokedBy         string     `json:"revoked_by,omitempty" gorm:"type:char(36)"`
	RevokeReason      string     `json:"revoke_reason,omitempty" gorm:"size:512"`
	Notes             string     `json:"notes,omitempty" gorm:"size:512"`
	Revision          int64      `json:"revision" gorm:"not null;default:1"`
}

// MD4Sum computes the RFC 1320 MD4 128-bit digest in 100% Pure-Go with zero
// external dependencies, used exclusively for one-way NTLMv2 NTHash verifiers.
func MD4Sum(msg []byte) [16]byte {
	var a, b, c, d uint32 = 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476
	bitLen := uint64(len(msg)) * 8
	rem := (len(msg) + 1) % 64
	padZeros := (56 - rem + 64) % 64
	padded := make([]byte, len(msg)+1+padZeros+8)
	copy(padded, msg)
	padded[len(msg)] = 0x80
	binary.LittleEndian.PutUint64(padded[len(padded)-8:], bitLen)

	r1 := func(p *uint32, u, v, w, xk uint32, s int) {
		*p = bits.RotateLeft32(*p+((u&v)|(^u&w))+xk, s)
	}
	r2 := func(p *uint32, u, v, w, xk uint32, s int) {
		*p = bits.RotateLeft32(*p+((u&v)|(u&w)|(v&w))+xk+0x5a827999, s)
	}
	r3 := func(p *uint32, u, v, w, xk uint32, s int) {
		*p = bits.RotateLeft32(*p+(u^v^w)+xk+0x6ed9eba1, s)
	}

	var x [16]uint32
	for off := 0; off < len(padded); off += 64 {
		for i := 0; i < 16; i++ {
			x[i] = binary.LittleEndian.Uint32(padded[off+i*4 : off+i*4+4])
		}
		aa, bb, cc, dd := a, b, c, d

		r1(&a, b, c, d, x[0], 3)
		r1(&d, a, b, c, x[1], 7)
		r1(&c, d, a, b, x[2], 11)
		r1(&b, c, d, a, x[3], 19)
		r1(&a, b, c, d, x[4], 3)
		r1(&d, a, b, c, x[5], 7)
		r1(&c, d, a, b, x[6], 11)
		r1(&b, c, d, a, x[7], 19)
		r1(&a, b, c, d, x[8], 3)
		r1(&d, a, b, c, x[9], 7)
		r1(&c, d, a, b, x[10], 11)
		r1(&b, c, d, a, x[11], 19)
		r1(&a, b, c, d, x[12], 3)
		r1(&d, a, b, c, x[13], 7)
		r1(&c, d, a, b, x[14], 11)
		r1(&b, c, d, a, x[15], 19)

		r2(&a, b, c, d, x[0], 3)
		r2(&d, a, b, c, x[4], 5)
		r2(&c, d, a, b, x[8], 9)
		r2(&b, c, d, a, x[12], 13)
		r2(&a, b, c, d, x[1], 3)
		r2(&d, a, b, c, x[5], 5)
		r2(&c, d, a, b, x[9], 9)
		r2(&b, c, d, a, x[13], 13)
		r2(&a, b, c, d, x[2], 3)
		r2(&d, a, b, c, x[6], 5)
		r2(&c, d, a, b, x[10], 9)
		r2(&b, c, d, a, x[14], 13)
		r2(&a, b, c, d, x[3], 3)
		r2(&d, a, b, c, x[7], 5)
		r2(&c, d, a, b, x[11], 9)
		r2(&b, c, d, a, x[15], 13)

		r3(&a, b, c, d, x[0], 3)
		r3(&d, a, b, c, x[8], 9)
		r3(&c, d, a, b, x[4], 11)
		r3(&b, c, d, a, x[12], 15)
		r3(&a, b, c, d, x[2], 3)
		r3(&d, a, b, c, x[10], 9)
		r3(&c, d, a, b, x[6], 11)
		r3(&b, c, d, a, x[14], 15)
		r3(&a, b, c, d, x[1], 3)
		r3(&d, a, b, c, x[9], 9)
		r3(&c, d, a, b, x[5], 11)
		r3(&b, c, d, a, x[13], 15)
		r3(&a, b, c, d, x[3], 3)
		r3(&d, a, b, c, x[11], 9)
		r3(&c, d, a, b, x[7], 11)
		r3(&b, c, d, a, x[15], 15)

		a += aa
		b += bb
		c += cc
		d += dd
	}

	var out [16]byte
	binary.LittleEndian.PutUint32(out[0:4], a)
	binary.LittleEndian.PutUint32(out[4:8], b)
	binary.LittleEndian.PutUint32(out[8:12], c)
	binary.LittleEndian.PutUint32(out[12:16], d)
	return out
}

// EncodeUTF16LE encodes s as UTF-16 little-endian bytes for NTLM digesting.
func EncodeUTF16LE(s string) []byte {
	u16 := utf16.Encode([]rune(s))
	out := make([]byte, len(u16)*2)
	for i, v := range u16 {
		out[i*2] = byte(v)
		out[i*2+1] = byte(v >> 8)
	}
	return out
}

// NTLMHashHex computes MD4(UTF16LE(secret)) as lowercase 32-char hex.
// Returns "" for empty or multi-line secrets so empty hashes can never match.
func NTLMHashHex(secret string) string {
	if secret == "" || strings.ContainsAny(secret, "\r\n") {
		return ""
	}
	sum := MD4Sum(EncodeUTF16LE(secret))
	return hex.EncodeToString(sum[:])
}

// MySQLNativePasswordHashHex computes SHA1(SHA1(secret)) as lowercase 40-char hex.
// Returns "" for empty or multi-line secrets so empty hashes can never match.
func MySQLNativePasswordHashHex(secret string) string {
	if secret == "" || strings.ContainsAny(secret, "\r\n") {
		return ""
	}
	stage1 := sha1.Sum([]byte(secret)) // #nosec G401 -- MySQL protocol verifier
	stage2 := sha1.Sum(stage1[:])      // #nosec G401 -- MySQL protocol verifier
	return hex.EncodeToString(stage2[:])
}

// migrateCanaryChallengeHashes normalizes NULL legacy columns to ” and backfills
// MySQLNativeHash / NTHash on pre-v0.32.0 CanaryBreadcrumb rows whose linked
// Decoy config still holds the matching single-line secret (verified against SecretHash).
func migrateCanaryChallengeHashes(db *gorm.DB) error {
	if db == nil {
		return nil
	}
	if err := ensureCompositeIndexes(db); err != nil {
		return err
	}
	if !db.Migrator().HasTable(&CanaryBreadcrumb{}) {
		return nil
	}
	if err := db.Exec("UPDATE canary_breadcrumbs SET mysql_native_hash = '' WHERE mysql_native_hash IS NULL").Error; err != nil {
		return err
	}
	if err := db.Exec("UPDATE canary_breadcrumbs SET nt_hash = '' WHERE nt_hash IS NULL").Error; err != nil {
		return err
	}
	if !db.Migrator().HasTable(&Decoy{}) {
		return nil
	}
	var legacy []CanaryBreadcrumb
	if err := db.Unscoped().
		Select("id", "decoy_id", "secret_hash", "mysql_native_hash", "nt_hash").
		Where("decoy_id <> '' AND secret_hash <> '' AND (mysql_native_hash = '' OR nt_hash = '')").
		Find(&legacy).Error; err != nil || len(legacy) == 0 {
		return err
	}

	decoyIDs := make([]string, 0, len(legacy))
	seen := make(map[string]struct{}, len(legacy))
	for _, bc := range legacy {
		if _, ok := seen[bc.DecoyID]; !ok {
			seen[bc.DecoyID] = struct{}{}
			decoyIDs = append(decoyIDs, bc.DecoyID)
		}
	}
	var decoys []Decoy
	if err := db.Unscoped().Select("id", "config").Where("id IN ?", decoyIDs).Find(&decoys).Error; err != nil {
		return err
	}
	cfgByDecoy := make(map[string][]byte, len(decoys))
	for _, d := range decoys {
		cfgByDecoy[d.ID] = d.Config
	}

	for _, bc := range legacy {
		rawCfg := cfgByDecoy[bc.DecoyID]
		if len(rawCfg) == 0 {
			continue
		}
		var cfgMap map[string]any
		if json.Unmarshal(rawCfg, &cfgMap) != nil || len(cfgMap) == 0 {
			continue
		}
		wantSHA := strings.ToLower(strings.TrimSpace(bc.SecretHash))
		var matchedSecret string
		for _, key := range []string{"canary_secret", "canary_token", "password"} {
			cand, _ := cfgMap[key].(string)
			cand = strings.TrimSpace(cand)
			if cand == "" || cand == "********" || strings.ContainsAny(cand, "\r\n") {
				continue
			}
			sum := sha256.Sum256([]byte(cand))
			if hex.EncodeToString(sum[:]) == wantSHA {
				matchedSecret = cand
				break
			}
		}
		if matchedSecret == "" {
			continue
		}
		updates := map[string]any{}
		if strings.TrimSpace(bc.MySQLNativeHash) == "" {
			updates["mysql_native_hash"] = MySQLNativePasswordHashHex(matchedSecret)
		}
		if strings.TrimSpace(bc.NTHash) == "" {
			updates["nt_hash"] = NTLMHashHex(matchedSecret)
		}
		if len(updates) > 0 {
			if err := db.Unscoped().Model(&CanaryBreadcrumb{}).Where("id = ?", bc.ID).Updates(updates).Error; err != nil {
				return err
			}
		}
	}
	return nil
}

// ensureCompositeIndexes installs MySQL 8 and SQLite-safe composite indexes
// that involve embedded Base columns (deleted_at, created_at, id) without
// duplicating Base or altering unrelated tables. All indexed utf8mb4 key widths
// stay well under InnoDB's 3072-byte limit (max 288 bytes here).
func ensureCompositeIndexes(db *gorm.DB) error {
	if db == nil {
		return nil
	}
	specs := []struct {
		model any
		name  string
		ddl   string
	}{
		{
			model: &Alert{},
			name:  "idx_alert_del_status_created_id",
			ddl:   "CREATE INDEX idx_alert_del_status_created_id ON alerts (deleted_at, status, created_at, id)",
		},
		{
			model: &Alert{},
			name:  "idx_alert_status_level_created",
			ddl:   "CREATE INDEX idx_alert_status_level_created ON alerts (status, level, created_at)",
		},
		{
			model: &Alert{},
			name:  "idx_alert_level_created",
			ddl:   "CREATE INDEX idx_alert_level_created ON alerts (level, created_at)",
		},
		{
			model: &AuditLog{},
			name:  "idx_audit_del_created",
			ddl:   "CREATE INDEX idx_audit_del_created ON audit_logs (deleted_at, created_at)",
		},
	}
	for _, spec := range specs {
		if !db.Migrator().HasTable(spec.model) || db.Migrator().HasIndex(spec.model, spec.name) {
			continue
		}
		if err := db.Exec(spec.ddl).Error; err != nil {
			// Guard against concurrent replica startup races.
			if !db.Migrator().HasIndex(spec.model, spec.name) {
				return err
			}
		}
	}
	return nil
}
