package protocol

import (
	"encoding/json"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// Cross-platform pure-Go decoy file monitor capabilities advertised by Agents.
const (
	DecoyMonitorInotifyCapability = "decoy.monitor.inotify"
	DecoyMonitorKqueueCapability  = "decoy.monitor.kqueue"
	DecoyMonitorWin32Capability   = "decoy.monitor.win32_fs"
)

// Dark-IP catch-all capability and probe event type.
const (
	DarkIPCatchAllCapability = "darkip.catchall"
	DarkIPCatchAllEventType  = "darkip_catchall_probe"
)

// Event.Payload keys and canonical tags for v0.30.0 Canary & Artifact pipelines.
const (
	AuthAttemptKey       = "auth_attempt"
	ArtifactsKey         = "artifacts"
	CanaryAttributionKey = "canary_attribution"

	TagCanaryPivot = "canary-pivot"

	ArtifactKindPayload         = "payload"
	ArtifactKindURL             = "url"
	ArtifactKindCommand         = "command"
	ArtifactKindFile            = "file"
	ArtifactKindBase64Stager    = "base64_stager"
	ArtifactKindHexStager       = "hex_stager"
	ArtifactKindCronPersistence = "cron_persistence"
	ArtifactKindAuthorizedKeys  = "authorized_keys"
	ArtifactKindWebshell        = "webshell"

	MaxArtifactsPerEvent    = 8
	MaxArtifactPreviewBytes = 512
	MaxArtifactURLs         = 16
)

// Persona-driven TLS de-fingerprinting profiles and PotTarget.Config keys.
const (
	TLSProfileNginxModern     = "nginx-modern"
	TLSProfileIISWindows      = "iis-windows"
	TLSProfileTomcatJava      = "tomcat-java"
	TLSProfileApplianceLegacy = "appliance-legacy"

	PotConfigTLSProfile      = "tls_profile"
	PotConfigSSHBanner       = "ssh_banner"
	PotConfigServerHeader    = "server_header"
	PotConfigStatefulSandbox = "stateful_sandbox"
)

// Coherent Host Persona identifiers.
const (
	PersonaWindowsDomain     = "windows-domain-server"
	PersonaLinuxApp          = "linux-app-node"
	PersonaK8sWorker         = "k8s-worker-node"
	PersonaEdgeAppliance     = "edge-gateway-appliance"
	PersonaIndustrialGateway = "industrial-plc-gateway"
)

// ValidateTLSProfile reports whether profile names a supported TLS persona profile.
func ValidateTLSProfile(profile string) bool {
	switch strings.TrimSpace(profile) {
	case TLSProfileNginxModern, TLSProfileIISWindows, TLSProfileTomcatJava, TLSProfileApplianceLegacy:
		return true
	default:
		return false
	}
}

// ValidatePersona reports whether persona names a built-in coherent host persona.
func ValidatePersona(persona string) bool {
	switch strings.TrimSpace(persona) {
	case PersonaWindowsDomain, PersonaLinuxApp, PersonaK8sWorker, PersonaEdgeAppliance, PersonaIndustrialGateway:
		return true
	default:
		return false
	}
}

// IsDecoyMonitorCapability reports whether capability identifies a native decoy monitor.
func IsDecoyMonitorCapability(capability string) bool {
	switch strings.TrimSpace(capability) {
	case DecoyMonitorInotifyCapability, DecoyMonitorKqueueCapability, DecoyMonitorWin32Capability:
		return true
	default:
		return false
	}
}

// AuthAttempt normalizes authentication attempts captured across SSH, HTTP,
// Redis, MySQL, PostgreSQL, FTP, Telnet, SMB, and LDAP honey-pots.
type AuthAttempt struct {
	Protocol          string `json:"protocol,omitempty"`
	Username          string `json:"username,omitempty"`
	Password          string `json:"password,omitempty"`
	Token             string `json:"token,omitempty"`
	SSHKeyFingerprint string `json:"ssh_key_fp,omitempty"`
	Domain            string `json:"domain,omitempty"`
	URI               string `json:"uri,omitempty"`
	Method            string `json:"method,omitempty"`
}

func sanitizeAuthAttempt(a AuthAttempt) AuthAttempt {
	a.Protocol = strings.ToLower(strings.TrimSpace(a.Protocol))
	a.Username = strings.TrimSpace(a.Username)
	// Preserve exact Password and Token bytes so Canary secrets with significant
	// leading/trailing characters match deterministically.
	a.SSHKeyFingerprint = strings.TrimSpace(a.SSHKeyFingerprint)
	a.Domain = strings.TrimSpace(a.Domain)
	a.URI = strings.TrimSpace(a.URI)
	a.Method = strings.ToUpper(strings.TrimSpace(a.Method))
	return a
}

func (a AuthAttempt) hasIdentityOrSecret() bool {
	return a.Username != "" || a.Password != "" || a.Token != "" || a.SSHKeyFingerprint != ""
}

func (a AuthAttempt) isEmpty() bool {
	return !a.hasIdentityOrSecret() && a.Protocol == "" && a.Domain == "" && a.URI == "" && a.Method == ""
}

// AttachAuthAttempt writes normalized structured authentication metadata into
// ev.Payload["auth_attempt"] as a JSON-compatible map[string]any.
func AttachAuthAttempt(ev *Event, a AuthAttempt) {
	if ev == nil {
		return
	}
	a = sanitizeAuthAttempt(a)
	if a.isEmpty() {
		return
	}
	if ev.Payload == nil {
		ev.Payload = map[string]any{}
	}
	doc := map[string]any{}
	putNonEmpty(doc, "protocol", a.Protocol)
	putNonEmpty(doc, "username", a.Username)
	putNonEmpty(doc, "password", a.Password)
	putNonEmpty(doc, "token", a.Token)
	putNonEmpty(doc, "ssh_key_fp", a.SSHKeyFingerprint)
	putNonEmpty(doc, "domain", a.Domain)
	putNonEmpty(doc, "uri", a.URI)
	putNonEmpty(doc, "method", a.Method)
	ev.Payload[AuthAttemptKey] = doc
}

// ReadAuthAttempt extracts structured authentication metadata from
// payload["auth_attempt"] and falls back gracefully to legacy top-level
// credential fields (e.g. payload["username"], payload["password"], payload["token"])
// so existing pots and v0.30+ pots both match Canary tokens seamlessly.
func ReadAuthAttempt(payload map[string]any) (AuthAttempt, bool) {
	if len(payload) == 0 {
		return AuthAttempt{}, false
	}
	var out AuthAttempt
	hasStructured := false
	if raw, exists := payload[AuthAttemptKey]; exists && raw != nil {
		switch typed := raw.(type) {
		case AuthAttempt:
			out = typed
			hasStructured = true
		case *AuthAttempt:
			if typed != nil {
				out = *typed
				hasStructured = true
			}
		case map[string]any:
			out = authAttemptFromMap(typed)
			hasStructured = true
		case json.RawMessage:
			var m map[string]any
			if json.Unmarshal(typed, &m) == nil {
				out = authAttemptFromMap(m)
				hasStructured = true
			}
		case []byte:
			var m map[string]any
			if json.Unmarshal(typed, &m) == nil {
				out = authAttemptFromMap(m)
				hasStructured = true
			}
		default:
			if encoded, err := json.Marshal(typed); err == nil {
				var m map[string]any
				if json.Unmarshal(encoded, &m) == nil {
					out = authAttemptFromMap(m)
					hasStructured = true
				}
			}
		}
	}
	out = sanitizeAuthAttempt(out)

	// Fill missing fields from legacy top-level payload keys.
	if out.Username == "" {
		out.Username = firstString(payload, "username", "user")
	}
	if out.Password == "" {
		out.Password = firstExactString(payload, "password", "pass", "passwd")
	}
	if out.Token == "" {
		out.Token = firstExactString(payload, "token", "api_key", "bearer_token")
	}
	if out.SSHKeyFingerprint == "" {
		out.SSHKeyFingerprint = firstString(payload, "ssh_key_fp", "ssh_key_fingerprint", "public_key_fingerprint", "key_fingerprint")
	}
	if !hasStructured && !out.hasIdentityOrSecret() {
		return AuthAttempt{}, false
	}
	if out.Protocol == "" {
		out.Protocol = firstString(payload, "protocol")
	}
	if out.Domain == "" {
		out.Domain = firstString(payload, "domain")
	}
	if out.URI == "" {
		out.URI = firstString(payload, "uri", "path")
	}
	if out.Method == "" {
		out.Method = firstString(payload, "method")
	}
	out = sanitizeAuthAttempt(out)
	if out.isEmpty() {
		return AuthAttempt{}, false
	}
	return out, true
}

func authAttemptFromMap(m map[string]any) AuthAttempt {
	return AuthAttempt{
		Protocol:          firstString(m, "protocol"),
		Username:          firstString(m, "username", "user"),
		Password:          firstExactString(m, "password", "pass", "passwd"),
		Token:             firstExactString(m, "token", "api_key", "bearer_token"),
		SSHKeyFingerprint: firstString(m, "ssh_key_fp", "ssh_key_fingerprint", "public_key_fingerprint", "key_fingerprint"),
		Domain:            firstString(m, "domain"),
		URI:               firstString(m, "uri", "path"),
		Method:            firstString(m, "method"),
	}
}

// CapturedArtifact describes one bounded second-stage URL, command, file, or
// payload sample extracted deterministically without execution.
type CapturedArtifact struct {
	Kind        string   `json:"kind"`
	Name        string   `json:"name,omitempty"`
	SHA256      string   `json:"sha256,omitempty"`
	Size        int      `json:"size"`
	Preview     string   `json:"preview,omitempty"`
	URLs        []string `json:"urls,omitempty"`
	ContentType string   `json:"content_type,omitempty"`
}

// NormalizeArtifactKind maps aliases or unknown/empty artifact kinds to canonical values.
func NormalizeArtifactKind(kind string) string {
	k := strings.ToLower(strings.TrimSpace(kind))
	switch k {
	case "download_url":
		return ArtifactKindURL
	case ArtifactKindPayload, ArtifactKindURL, ArtifactKindCommand, ArtifactKindFile,
		ArtifactKindBase64Stager, ArtifactKindHexStager, ArtifactKindCronPersistence,
		ArtifactKindAuthorizedKeys, ArtifactKindWebshell:
		return k
	default:
		return ArtifactKindPayload
	}
}

// TruncateUTF8Safe enforces a strict byte ceiling without splitting multi-byte
// UTF-8 runes and replaces invalid byte sequences with U+FFFD if they fit.
func TruncateUTF8Safe(s string, maxBytes int) string {
	if maxBytes <= 0 || s == "" {
		return ""
	}
	clean := strings.ToValidUTF8(s, "\uFFFD")
	if len(clean) <= maxBytes {
		return clean
	}
	end := 0
	for idx := range clean {
		_, width := utf8.DecodeRuneInString(clean[idx:])
		if idx+width > maxBytes {
			break
		}
		end = idx + width
	}
	return clean[:end]
}

func sanitizeCapturedArtifact(item CapturedArtifact) (CapturedArtifact, bool) {
	rawKind := strings.TrimSpace(item.Kind)
	item.Name = strings.TrimSpace(item.Name)
	item.SHA256 = strings.ToLower(strings.TrimSpace(item.SHA256))
	if item.Size < 0 {
		item.Size = 0
	}
	item.Preview = TruncateUTF8Safe(item.Preview, MaxArtifactPreviewBytes)
	item.ContentType = strings.TrimSpace(item.ContentType)

	if len(item.URLs) > 0 {
		urls := make([]string, 0, min(len(item.URLs), MaxArtifactURLs))
		for _, u := range item.URLs {
			u = strings.TrimSpace(u)
			if u == "" || slices.Contains(urls, u) {
				continue
			}
			urls = append(urls, u)
			if len(urls) == MaxArtifactURLs {
				break
			}
		}
		item.URLs = urls
	} else {
		item.URLs = nil
	}

	if rawKind == "" && len(item.URLs) > 0 && item.SHA256 == "" && item.Preview == "" {
		item.Kind = ArtifactKindURL
	} else {
		item.Kind = NormalizeArtifactKind(rawKind)
	}

	if item.Name == "" && item.SHA256 == "" && item.Size == 0 && item.Preview == "" && len(item.URLs) == 0 {
		return CapturedArtifact{}, false
	}
	return item, true
}

// AttachArtifacts writes up to MaxArtifactsPerEvent (8) sanitized artifacts
// with UTF-8-safe <= 512-byte previews into ev.Payload["artifacts"].
func AttachArtifacts(ev *Event, list []CapturedArtifact) {
	if ev == nil || len(list) == 0 {
		return
	}
	docs := make([]map[string]any, 0, min(len(list), MaxArtifactsPerEvent))
	for _, rawItem := range list {
		item, ok := sanitizeCapturedArtifact(rawItem)
		if !ok {
			continue
		}
		doc := map[string]any{
			"kind": item.Kind,
			"size": item.Size,
		}
		putNonEmpty(doc, "name", item.Name)
		putNonEmpty(doc, "sha256", item.SHA256)
		putNonEmpty(doc, "preview", item.Preview)
		if len(item.URLs) > 0 {
			doc["urls"] = item.URLs
		}
		putNonEmpty(doc, "content_type", item.ContentType)
		docs = append(docs, doc)
		if len(docs) == MaxArtifactsPerEvent {
			break
		}
	}
	if len(docs) == 0 {
		return
	}
	if ev.Payload == nil {
		ev.Payload = map[string]any{}
	}
	ev.Payload[ArtifactsKey] = docs
}

// ReadArtifacts reconstructs and bounds Event.Payload["artifacts"] across
// in-memory maps and JSON-round-tripped payloads (max 8 items, <= 512B UTF-8 preview).
func ReadArtifacts(payload map[string]any) []CapturedArtifact {
	if len(payload) == 0 {
		return nil
	}
	raw, exists := payload[ArtifactsKey]
	if !exists || raw == nil {
		return nil
	}
	var parsed []CapturedArtifact
	switch typed := raw.(type) {
	case []CapturedArtifact:
		parsed = typed
	case []map[string]any:
		parsed = make([]CapturedArtifact, 0, len(typed))
		for _, m := range typed {
			parsed = append(parsed, artifactFromMap(m))
		}
	case []any:
		parsed = make([]CapturedArtifact, 0, len(typed))
		for _, elem := range typed {
			switch entry := elem.(type) {
			case CapturedArtifact:
				parsed = append(parsed, entry)
			case map[string]any:
				parsed = append(parsed, artifactFromMap(entry))
			default:
				if encoded, err := json.Marshal(entry); err == nil {
					var item CapturedArtifact
					if json.Unmarshal(encoded, &item) == nil {
						parsed = append(parsed, item)
					}
				}
			}
		}
	case json.RawMessage:
		var maps []map[string]any
		if json.Unmarshal(typed, &maps) == nil {
			parsed = make([]CapturedArtifact, 0, len(maps))
			for _, m := range maps {
				parsed = append(parsed, artifactFromMap(m))
			}
		} else {
			_ = json.Unmarshal(typed, &parsed)
		}
	case []byte:
		var maps []map[string]any
		if json.Unmarshal(typed, &maps) == nil {
			parsed = make([]CapturedArtifact, 0, len(maps))
			for _, m := range maps {
				parsed = append(parsed, artifactFromMap(m))
			}
		} else {
			_ = json.Unmarshal(typed, &parsed)
		}
	default:
		if encoded, err := json.Marshal(typed); err == nil {
			var maps []map[string]any
			if json.Unmarshal(encoded, &maps) == nil {
				parsed = make([]CapturedArtifact, 0, len(maps))
				for _, m := range maps {
					parsed = append(parsed, artifactFromMap(m))
				}
			} else {
				_ = json.Unmarshal(encoded, &parsed)
			}
		}
	}
	if len(parsed) == 0 {
		return nil
	}
	out := make([]CapturedArtifact, 0, min(len(parsed), MaxArtifactsPerEvent))
	for _, rawItem := range parsed {
		item, ok := sanitizeCapturedArtifact(rawItem)
		if !ok {
			continue
		}
		out = append(out, item)
		if len(out) == MaxArtifactsPerEvent {
			break
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func artifactFromMap(m map[string]any) CapturedArtifact {
	var size int
	switch v := m["size"].(type) {
	case int:
		size = v
	case int64:
		size = int(v)
	case float64:
		size = int(v)
	case json.Number:
		if n, err := v.Int64(); err == nil {
			size = int(n)
		}
	}
	var urls []string
	if singleURL, ok := m["url"].(string); ok && strings.TrimSpace(singleURL) != "" {
		urls = append(urls, strings.TrimSpace(singleURL))
	}
	switch v := m["urls"].(type) {
	case []string:
		urls = append(urls, v...)
	case []any:
		for _, elem := range v {
			if s, ok := elem.(string); ok {
				urls = append(urls, s)
			}
		}
	}
	name := firstExactString(m, "name")
	preview := firstExactString(m, "preview")
	if decodedPreview := firstExactString(m, "decoded_preview"); preview == "" && decodedPreview != "" {
		preview = decodedPreview
	}
	return CapturedArtifact{
		Kind:        firstExactString(m, "kind"),
		Name:        name,
		SHA256:      firstExactString(m, "sha256"),
		Size:        size,
		Preview:     preview,
		URLs:        urls,
		ContentType: firstExactString(m, "content_type"),
	}
}

// CanaryAttribution links a honey-pot interaction back to the planted Canary
// breadcrumb / decoy file where the attacker harvested the synthetic credential.
type CanaryAttribution struct {
	BreadcrumbID   string     `json:"breadcrumb_id"`
	TokenKind      string     `json:"token_kind,omitempty"`
	MatchedField   string     `json:"matched_field,omitempty"`
	DecoyID        string     `json:"decoy_id,omitempty"`
	DecoyName      string     `json:"decoy_name,omitempty"`
	SourceNodeID   string     `json:"source_node_id,omitempty"`
	SourceNodeName string     `json:"source_node_name,omitempty"`
	SourceIP       string     `json:"source_ip,omitempty"`
	DomainID       string     `json:"domain_id,omitempty"`
	DeployedPath   string     `json:"deployed_path,omitempty"`
	DecoyLastHitAt *time.Time `json:"decoy_last_hit_at,omitempty"`
}

func sanitizeCanaryAttribution(c CanaryAttribution) CanaryAttribution {
	c.BreadcrumbID = strings.TrimSpace(c.BreadcrumbID)
	c.TokenKind = strings.TrimSpace(c.TokenKind)
	c.MatchedField = strings.TrimSpace(c.MatchedField)
	c.DecoyID = strings.TrimSpace(c.DecoyID)
	c.DecoyName = strings.TrimSpace(c.DecoyName)
	c.SourceNodeID = strings.TrimSpace(c.SourceNodeID)
	c.SourceNodeName = strings.TrimSpace(c.SourceNodeName)
	c.SourceIP = strings.TrimSpace(c.SourceIP)
	c.DomainID = strings.TrimSpace(c.DomainID)
	c.DeployedPath = strings.TrimSpace(c.DeployedPath)
	if c.DecoyLastHitAt != nil {
		utc := c.DecoyLastHitAt.UTC()
		c.DecoyLastHitAt = &utc
	}
	return c
}

// AttachCanaryAttribution writes causal Canary breadcrumb attribution into
// ev.Payload["canary_attribution"] and adds TagCanaryPivot ("canary-pivot") to ev.Tags.
func AttachCanaryAttribution(ev *Event, c CanaryAttribution) {
	if ev == nil {
		return
	}
	c = sanitizeCanaryAttribution(c)
	if c.BreadcrumbID == "" && c.DecoyID == "" {
		return
	}
	if ev.Payload == nil {
		ev.Payload = map[string]any{}
	}
	doc := map[string]any{}
	putNonEmpty(doc, "breadcrumb_id", c.BreadcrumbID)
	putNonEmpty(doc, "token_kind", c.TokenKind)
	putNonEmpty(doc, "matched_field", c.MatchedField)
	putNonEmpty(doc, "decoy_id", c.DecoyID)
	putNonEmpty(doc, "decoy_name", c.DecoyName)
	putNonEmpty(doc, "source_node_id", c.SourceNodeID)
	putNonEmpty(doc, "source_node_name", c.SourceNodeName)
	putNonEmpty(doc, "source_ip", c.SourceIP)
	putNonEmpty(doc, "domain_id", c.DomainID)
	putNonEmpty(doc, "deployed_path", c.DeployedPath)
	if c.DecoyLastHitAt != nil {
		doc["decoy_last_hit_at"] = c.DecoyLastHitAt.UTC().Format(time.RFC3339Nano)
	}
	ev.Payload[CanaryAttributionKey] = doc

	tags := make([]string, 0, len(ev.Tags)+1)
	for _, tag := range ev.Tags {
		tag = strings.TrimSpace(tag)
		if tag == "" || slices.Contains(tags, tag) {
			continue
		}
		tags = append(tags, tag)
	}
	if !slices.Contains(tags, TagCanaryPivot) {
		tags = append(tags, TagCanaryPivot)
	}
	ev.Tags = tags
}

// ReadCanaryAttribution reconstructs CanaryAttribution from Event.Payload across
// in-memory maps and JSON-round-tripped payloads.
func ReadCanaryAttribution(payload map[string]any) (CanaryAttribution, bool) {
	if len(payload) == 0 {
		return CanaryAttribution{}, false
	}
	raw, exists := payload[CanaryAttributionKey]
	if !exists || raw == nil {
		return CanaryAttribution{}, false
	}
	var parsed CanaryAttribution
	switch typed := raw.(type) {
	case CanaryAttribution:
		parsed = typed
	case *CanaryAttribution:
		if typed != nil {
			parsed = *typed
		}
	case map[string]any:
		parsed = canaryAttributionFromMap(typed)
	case json.RawMessage:
		_ = json.Unmarshal(typed, &parsed)
	case []byte:
		_ = json.Unmarshal(typed, &parsed)
	default:
		if encoded, err := json.Marshal(typed); err == nil {
			_ = json.Unmarshal(encoded, &parsed)
		}
	}
	parsed = sanitizeCanaryAttribution(parsed)
	if parsed.BreadcrumbID == "" && parsed.DecoyID == "" {
		return CanaryAttribution{}, false
	}
	return parsed, true
}

func canaryAttributionFromMap(m map[string]any) CanaryAttribution {
	var hitAt *time.Time
	switch v := m["decoy_last_hit_at"].(type) {
	case time.Time:
		t := v.UTC()
		hitAt = &t
	case *time.Time:
		if v != nil {
			t := v.UTC()
			hitAt = &t
		}
	case string:
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			if parsed, err := time.Parse(time.RFC3339Nano, trimmed); err == nil {
				utc := parsed.UTC()
				hitAt = &utc
			}
		}
	}
	return CanaryAttribution{
		BreadcrumbID:   firstString(m, "breadcrumb_id"),
		TokenKind:      firstString(m, "token_kind"),
		MatchedField:   firstString(m, "matched_field"),
		DecoyID:        firstString(m, "decoy_id"),
		DecoyName:      firstString(m, "decoy_name"),
		SourceNodeID:   firstString(m, "source_node_id"),
		SourceNodeName: firstString(m, "source_node_name"),
		SourceIP:       firstString(m, "source_ip"),
		DomainID:       firstString(m, "domain_id"),
		DeployedPath:   firstString(m, "deployed_path"),
		DecoyLastHitAt: hitAt,
	}
}

func firstString(m map[string]any, keys ...string) string {
	for _, key := range keys {
		if val, ok := m[key].(string); ok {
			if trimmed := strings.TrimSpace(val); trimmed != "" {
				return trimmed
			}
		}
	}
	return ""
}

func firstExactString(m map[string]any, keys ...string) string {
	for _, key := range keys {
		if val, ok := m[key].(string); ok && val != "" {
			return val
		}
	}
	return ""
}
