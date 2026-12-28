package detection

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

const (
	PatternContains = "contains"
	PatternRegexp   = "regexp"
	PatternHex      = "hex"
)

var (
	mitreTechniquePattern = regexp.MustCompile(`^T[0-9]{4}(?:\.[0-9]{3})?$`)
	mitreTacticPattern    = regexp.MustCompile(`^TA[0-9]{4}$`)
	engageActivityPattern = regexp.MustCompile(`^EA[A-Z][0-9]{4}$`)
)

// Rule is the portable, deliberately restricted rule format shared by Server
// and Agent. Boolean conditions are parsed by a bounded Pure-Go AST evaluator.
type Rule struct {
	ID               string    `json:"id"`
	Key              string    `json:"key"`
	Name             string    `json:"name"`
	Description      string    `json:"description,omitempty"`
	Category         string    `json:"category,omitempty"`
	Severity         string    `json:"severity"`
	Source           string    `json:"source,omitempty"`
	ExternalID       string    `json:"external_id,omitempty"`
	Revision         int64     `json:"revision"`
	Condition        string    `json:"condition,omitempty"`
	MITRETactics     []string  `json:"mitre_tactics,omitempty"`
	MITRETechniques  []string  `json:"mitre_techniques,omitempty"`
	EngageActivities []string  `json:"engage_activities,omitempty"`
	Patterns         []Pattern `json:"patterns"`
}

type Pattern struct {
	ID       string `json:"id"`
	Field    string `json:"field"`
	Operator string `json:"operator"`
	Value    string `json:"value"`
	NoCase   bool   `json:"nocase,omitempty"`
	MinCount int    `json:"min_count,omitempty"`
}

type Event struct {
	EventType string
	Service   string
	RawPacket string
	Payload   map[string]any
}

type Hit struct {
	RuleID           string   `json:"rule_id"`
	RuleKey          string   `json:"rule_key"`
	Name             string   `json:"name"`
	Category         string   `json:"category,omitempty"`
	Severity         string   `json:"severity"`
	Description      string   `json:"description,omitempty"`
	Source           string   `json:"source,omitempty"`
	ExternalID       string   `json:"external_id,omitempty"`
	Revision         int64    `json:"revision,omitempty"`
	Stage            string   `json:"stage"`
	Evidence         []string `json:"evidence,omitempty"`
	Confirmed        bool     `json:"confirmed,omitempty"`
	MITRETactics     []string `json:"mitre_tactics,omitempty"`
	MITRETechniques  []string `json:"mitre_techniques,omitempty"`
	EngageActivities []string `json:"engage_activities,omitempty"`
}

type Matcher struct {
	rules []compiledRule
}

// Count reports the number of compiled portable YARA-compatible rules.
func (m *Matcher) Count() int {
	if m == nil {
		return 0
	}
	return len(m.rules)
}

type compiledRule struct {
	rule     Rule
	patterns []compiledPattern
	cond     condNode
}

type compiledPattern struct {
	pattern Pattern
	regexp  *regexp.Regexp
	hexPat  *compiledHexPattern
}

// NormalizeTaxonomyTags canonicalizes and deduplicates MITRE ATT&CK technique
// IDs (e.g. "T1190", "T1059.004") or MITRE Engage activity IDs (e.g. "EAC0005").
func NormalizeTaxonomyTags(tags []string) []string {
	if len(tags) == 0 {
		return nil
	}
	out := make([]string, 0, len(tags))
	for _, raw := range tags {
		tag := strings.ToUpper(strings.TrimSpace(raw))
		if tag == "" || slices.Contains(out, tag) {
			continue
		}
		out = append(out, tag)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func Compile(rules []Rule) (*Matcher, error) {
	if len(rules) > 2048 {
		return nil, errors.New("too many detection rules")
	}
	result := &Matcher{rules: make([]compiledRule, 0, len(rules))}
	for _, rule := range rules {
		if err := ValidateRule(rule); err != nil {
			return nil, fmt.Errorf("rule %q: %w", rule.Key, err)
		}
		rule.MITRETactics = NormalizeTaxonomyTags(rule.MITRETactics)
		rule.MITRETechniques = NormalizeTaxonomyTags(rule.MITRETechniques)
		rule.EngageActivities = NormalizeTaxonomyTags(rule.EngageActivities)
		condAST, err := parseCondition(rule.Condition, rule.Patterns)
		if err != nil {
			return nil, fmt.Errorf("rule %q condition: %w", rule.Key, err)
		}
		compiled := compiledRule{rule: rule, patterns: make([]compiledPattern, 0, len(rule.Patterns)), cond: condAST}
		for _, pattern := range rule.Patterns {
			item := compiledPattern{pattern: pattern}
			switch pattern.Operator {
			case PatternRegexp:
				expression := pattern.Value
				if pattern.NoCase {
					expression = "(?i:" + expression + ")"
				}
				item.regexp = regexp.MustCompile(expression)
			case PatternHex:
				hp, err := compileHexPattern(pattern.Value)
				if err != nil {
					return nil, fmt.Errorf("rule %q pattern %q: %w", rule.Key, pattern.ID, err)
				}
				item.hexPat = hp
			}
			compiled.patterns = append(compiled.patterns, item)
		}
		result.rules = append(result.rules, compiled)
	}
	return result, nil
}

func ValidateRule(rule Rule) error {
	if strings.TrimSpace(rule.Key) == "" || strings.TrimSpace(rule.Name) == "" {
		return errors.New("key and name are required")
	}
	if len(rule.Key) > 128 || len(rule.Name) > 255 || len(rule.Description) > 16384 || len(rule.Patterns) == 0 || len(rule.Patterns) > 64 {
		return errors.New("rule size is outside allowed limits")
	}
	if len(rule.MITRETactics) > 14 {
		return errors.New("too many mitre_tactics (max 14)")
	}
	for _, rawTactic := range rule.MITRETactics {
		tactic := strings.ToUpper(strings.TrimSpace(rawTactic))
		if !mitreTacticPattern.MatchString(tactic) || !isValidMITRETacticID(tactic) {
			return fmt.Errorf("invalid MITRE ATT&CK tactic ID %q", rawTactic)
		}
	}
	if len(rule.MITRETechniques) > 32 {
		return errors.New("too many mitre_techniques (max 32)")
	}
	for _, rawTech := range rule.MITRETechniques {
		tech := strings.ToUpper(strings.TrimSpace(rawTech))
		if !mitreTechniquePattern.MatchString(tech) {
			return fmt.Errorf("invalid MITRE ATT&CK technique ID %q", rawTech)
		}
	}
	if len(rule.EngageActivities) > 32 {
		return errors.New("too many engage_activities (max 32)")
	}
	for _, rawAct := range rule.EngageActivities {
		act := strings.ToUpper(strings.TrimSpace(rawAct))
		if !engageActivityPattern.MatchString(act) {
			return fmt.Errorf("invalid MITRE Engage activity ID %q", rawAct)
		}
	}
	for _, pattern := range rule.Patterns {
		if strings.TrimSpace(pattern.ID) == "" || len(pattern.ID) > 64 || len(pattern.Value) == 0 || len(pattern.Value) > 4096 {
			return errors.New("pattern id/value is invalid")
		}
		if !validField(pattern.Field) {
			return fmt.Errorf("unsupported field %q", pattern.Field)
		}
		if pattern.Operator != PatternContains && pattern.Operator != PatternRegexp && pattern.Operator != PatternHex {
			return fmt.Errorf("unsupported operator %q", pattern.Operator)
		}
		if pattern.MinCount < 0 || pattern.MinCount > 100 {
			return errors.New("min_count must be between 0 and 100")
		}
		switch pattern.Operator {
		case PatternRegexp:
			expression := pattern.Value
			if pattern.NoCase {
				expression = "(?i:" + expression + ")"
			}
			if _, err := regexp.Compile(expression); err != nil {
				return fmt.Errorf("invalid regular expression in %s: %w", pattern.ID, err)
			}
		case PatternHex:
			if _, err := compileHexPattern(pattern.Value); err != nil {
				return fmt.Errorf("invalid hex pattern in %s: %w", pattern.ID, err)
			}
		}
	}
	if strings.TrimSpace(rule.Condition) != "" {
		if _, err := parseCondition(rule.Condition, rule.Patterns); err != nil {
			return fmt.Errorf("invalid condition: %w", err)
		}
	}
	return nil
}

func validField(field string) bool {
	return field == "raw" || field == "method" || field == "path" || field == "headers" || field == "body" || field == "event_type" || field == "service" || strings.HasPrefix(field, "payload.")
}

func (m *Matcher) Match(event Event, stage string) []Hit {
	if m == nil {
		return nil
	}
	hits := make([]Hit, 0)
	for _, rule := range m.rules {
		if rule.cond == nil {
			evidence := make([]string, 0, len(rule.patterns))
			matched := true
			for _, pattern := range rule.patterns {
				count := evaluateCompiledPatternCount(pattern, event)
				minimum := pattern.pattern.MinCount
				if minimum < 1 {
					minimum = 1
				}
				if count < minimum {
					matched = false
					break
				}
				evidence = append(evidence, fmt.Sprintf("%s 命中 %d 次", pattern.pattern.ID, count))
			}
			if matched {
				hits = append(hits, buildRuleHit(rule.rule, stage, evidence))
			}
			continue
		}

		counts := make([]int, len(rule.patterns))
		evaluated := make([]bool, len(rule.patterns))
		evalCount := func(idx int) int {
			if !evaluated[idx] {
				counts[idx] = evaluateCompiledPatternCount(rule.patterns[idx], event)
				evaluated[idx] = true
			}
			return counts[idx]
		}
		evalMatch := func(idx int) bool {
			c := evalCount(idx)
			minimum := rule.patterns[idx].pattern.MinCount
			if minimum < 1 {
				minimum = 1
			}
			return c >= minimum
		}
		state := &condEvalState{matchFn: evalMatch, countFn: evalCount}
		if !rule.cond.eval(state) {
			continue
		}
		evidence := make([]string, 0, len(rule.patterns))
		for idx, pat := range rule.patterns {
			if !evaluated[idx] {
				continue
			}
			minimum := pat.pattern.MinCount
			if minimum < 1 {
				minimum = 1
			}
			if counts[idx] >= minimum || counts[idx] > 0 {
				evidence = append(evidence, fmt.Sprintf("%s 命中 %d 次", pat.pattern.ID, counts[idx]))
			}
		}
		hits = append(hits, buildRuleHit(rule.rule, stage, evidence))
	}
	return hits
}

func buildRuleHit(r Rule, stage string, evidence []string) Hit {
	var tactics []string
	if len(r.MITRETactics) > 0 {
		tactics = append([]string(nil), r.MITRETactics...)
	}
	var mitre []string
	if len(r.MITRETechniques) > 0 {
		mitre = append([]string(nil), r.MITRETechniques...)
	}
	var engage []string
	if len(r.EngageActivities) > 0 {
		engage = append([]string(nil), r.EngageActivities...)
	}
	return Hit{
		RuleID:           r.ID,
		RuleKey:          r.Key,
		Name:             r.Name,
		Category:         r.Category,
		Severity:         normalizeSeverity(r.Severity),
		Description:      r.Description,
		Source:           r.Source,
		ExternalID:       r.ExternalID,
		Revision:         r.Revision,
		Stage:            stage,
		Evidence:         evidence,
		MITRETactics:     tactics,
		MITRETechniques:  mitre,
		EngageActivities: engage,
	}
}

func evaluateCompiledPatternCount(pattern compiledPattern, event Event) int {
	if pattern.hexPat != nil {
		return matchHexPatternOnEventField(pattern.hexPat, event, pattern.pattern.Field)
	}
	value := fieldValue(event, pattern.pattern.Field)
	return patternCount(pattern, value)
}

func patternCount(pattern compiledPattern, value string) int {
	if value == "" {
		return 0
	}
	if pattern.regexp != nil {
		return len(pattern.regexp.FindAllStringIndex(value, -1))
	}
	needle := pattern.pattern.Value
	if pattern.pattern.NoCase {
		value, needle = strings.ToLower(value), strings.ToLower(needle)
	}
	return strings.Count(value, needle)
}

func fieldValue(event Event, field string) string {
	switch field {
	case "raw":
		if event.RawPacket != "" {
			return event.RawPacket
		}
		return canonicalPayload(event.Payload)
	case "event_type":
		return event.EventType
	case "service":
		return event.Service
	case "method", "path", "body":
		return stringify(event.Payload[field])
	case "headers":
		return canonicalValue(event.Payload["headers"])
	default:
		return stringify(payloadPath(event.Payload, strings.TrimPrefix(field, "payload.")))
	}
}

func canonicalPayload(payload map[string]any) string {
	if payload == nil {
		return ""
	}
	keys := make([]string, 0, len(payload))
	for key := range payload {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var builder strings.Builder
	for _, key := range keys {
		builder.WriteString(key)
		builder.WriteString(": ")
		builder.WriteString(canonicalValue(payload[key]))
		builder.WriteByte('\n')
	}
	return builder.String()
}

func canonicalValue(value any) string {
	data, err := json.Marshal(value)
	if err != nil {
		return stringify(value)
	}
	return string(data)
}

func stringify(value any) string {
	switch typed := value.(type) {
	case nil:
		return ""
	case string:
		return typed
	case []byte:
		return string(typed)
	case json.Number:
		return typed.String()
	default:
		return fmt.Sprint(value)
	}
}

func payloadPath(payload map[string]any, path string) any {
	var current any = payload
	for _, part := range strings.Split(path, ".") {
		values, ok := current.(map[string]any)
		if !ok {
			return nil
		}
		current = values[part]
	}
	return current
}

func normalizeSeverity(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "critical", "严重":
		return "critical"
	case "high", "高危":
		return "high"
	case "low", "低危":
		return "low"
	case "info", "informational", "提示":
		return "info"
	default:
		return "medium"
	}
}

func SetMinCount(patterns []Pattern, id string, count int) bool {
	for index := range patterns {
		if patterns[index].ID == id {
			patterns[index].MinCount = count
			return true
		}
	}
	return false
}

func ParsePositiveInt(value string) (int, bool) {
	parsed, err := strconv.Atoi(strings.TrimSpace(value))
	return parsed, err == nil && parsed > 0
}
