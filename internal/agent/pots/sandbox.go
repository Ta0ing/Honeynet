package pots

import (
	"container/list"
	"errors"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	DefaultSandboxMaxSources          = 256
	DefaultSandboxMaxEntriesPerSource = 64
	DefaultSandboxMaxValueBytes       = 4096
	DefaultSandboxTTL                 = 30 * time.Minute
)

// SandboxOptions configures bounds and Copy-on-Write baseline state for an EphemeralSandbox.
type SandboxOptions struct {
	MaxSources          int
	MaxEntriesPerSource int
	MaxValueBytes       int
	TTL                 time.Duration
	Now                 func() time.Time
	BaselineKV          map[string]string
	BaselineConfig      map[string]string
}

type sandboxKVEntry struct {
	value     string
	expiresAt time.Time // zero means no expiry
}

type sourceSandbox struct {
	source    string
	expiresAt time.Time
	kv        map[string]sandboxKVEntry
	hashes    map[string]map[string]string
	lists     map[string][]string
	deleted   map[string]bool
	config    map[string]string
}

// EphemeralSandbox provides a concurrency-safe, bounded LRU+TTL per-attacker
// Copy-on-Write state store. Writes by one attacker source IP never leak to
// other sources and never persist to disk.
type EphemeralSandbox struct {
	mu                  sync.Mutex
	maxSources          int
	maxEntriesPerSource int
	maxValueBytes       int
	ttl                 time.Duration
	now                 func() time.Time
	baselineKV          map[string]string
	baselineConfig      map[string]string

	lru     *list.List
	entries map[string]*list.Element
}

// NewEphemeralSandbox constructs a bounded per-source CoW sandbox.
func NewEphemeralSandbox(opts SandboxOptions) *EphemeralSandbox {
	if opts.MaxSources <= 0 {
		opts.MaxSources = DefaultSandboxMaxSources
	}
	if opts.MaxEntriesPerSource <= 0 {
		opts.MaxEntriesPerSource = DefaultSandboxMaxEntriesPerSource
	}
	if opts.MaxValueBytes <= 0 {
		opts.MaxValueBytes = DefaultSandboxMaxValueBytes
	}
	if opts.TTL <= 0 {
		opts.TTL = DefaultSandboxTTL
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	baseKV := make(map[string]string, len(opts.BaselineKV))
	for k, v := range opts.BaselineKV {
		baseKV[k] = v
	}
	baseCfg := make(map[string]string, len(opts.BaselineConfig))
	for k, v := range opts.BaselineConfig {
		baseCfg[strings.ToLower(k)] = v
	}
	return &EphemeralSandbox{
		maxSources:          opts.MaxSources,
		maxEntriesPerSource: opts.MaxEntriesPerSource,
		maxValueBytes:       opts.MaxValueBytes,
		ttl:                 opts.TTL,
		now:                 opts.Now,
		baselineKV:          baseKV,
		baselineConfig:      baseCfg,
		lru:                 list.New(),
		entries:             make(map[string]*list.Element),
	}
}

func (s *EphemeralSandbox) clampValue(v string) (string, bool) {
	if len(v) <= s.maxValueBytes {
		return v, false
	}
	return v[:s.maxValueBytes], true
}

func (s *EphemeralSandbox) evictExpiredLocked(now time.Time) {
	for elem := s.lru.Back(); elem != nil; {
		prev := elem.Prev()
		st := elem.Value.(*sourceSandbox)
		if !now.Before(st.expiresAt) {
			s.lru.Remove(elem)
			delete(s.entries, st.source)
		}
		elem = prev
	}
}

func (s *EphemeralSandbox) getOrCreateLocked(src string, create bool) *sourceSandbox {
	now := s.now()
	if elem, ok := s.entries[src]; ok {
		st := elem.Value.(*sourceSandbox)
		if !now.Before(st.expiresAt) {
			s.lru.Remove(elem)
			delete(s.entries, src)
		} else {
			st.expiresAt = now.Add(s.ttl)
			s.lru.MoveToFront(elem)
			return st
		}
	}
	if !create {
		return nil
	}
	s.evictExpiredLocked(now)
	for s.lru.Len() >= s.maxSources {
		oldest := s.lru.Back()
		if oldest == nil {
			break
		}
		st := oldest.Value.(*sourceSandbox)
		s.lru.Remove(oldest)
		delete(s.entries, st.source)
	}
	st := &sourceSandbox{
		source:    src,
		expiresAt: now.Add(s.ttl),
		kv:        make(map[string]sandboxKVEntry),
		hashes:    make(map[string]map[string]string),
		lists:     make(map[string][]string),
		deleted:   make(map[string]bool),
		config:    make(map[string]string),
	}
	elem := s.lru.PushFront(st)
	s.entries[src] = elem
	return st
}

func (st *sourceSandbox) entryCount() int {
	return len(st.kv) + len(st.hashes) + len(st.lists)
}

func (st *sourceSandbox) pruneExpiredKeysLocked(now time.Time) {
	for k, entry := range st.kv {
		if !entry.expiresAt.IsZero() && !now.Before(entry.expiresAt) {
			delete(st.kv, k)
		}
	}
}

func (s *EphemeralSandbox) ensureCapacityLocked(st *sourceSandbox, targetKey string) {
	if _, exists := st.kv[targetKey]; exists {
		return
	}
	if _, exists := st.hashes[targetKey]; exists {
		return
	}
	if _, exists := st.lists[targetKey]; exists {
		return
	}
	for st.entryCount() >= s.maxEntriesPerSource {
		evicted := false
		for k := range st.kv {
			delete(st.kv, k)
			evicted = true
			break
		}
		if evicted {
			continue
		}
		for k := range st.hashes {
			delete(st.hashes, k)
			evicted = true
			break
		}
		if evicted {
			continue
		}
		for k := range st.lists {
			delete(st.lists, k)
			evicted = true
			break
		}
		if !evicted {
			break
		}
	}
}

// SourceCount returns the number of currently tracked non-expired sources.
func (s *EphemeralSandbox) SourceCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.evictExpiredLocked(s.now())
	return len(s.entries)
}

// Set stores a string value in the attacker's CoW view.
func (s *EphemeralSandbox) Set(src, key, value string, ttl time.Duration) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	st := s.getOrCreateLocked(src, true)
	st.pruneExpiredKeysLocked(now)
	delete(st.hashes, key)
	delete(st.lists, key)
	delete(st.deleted, key)
	s.ensureCapacityLocked(st, key)
	clamped, truncated := s.clampValue(value)
	var exp time.Time
	if ttl > 0 {
		exp = now.Add(ttl)
	}
	st.kv[key] = sandboxKVEntry{value: clamped, expiresAt: exp}
	return truncated
}

// Get retrieves a string value from the attacker's CoW view (falling back to baseline).
func (s *EphemeralSandbox) Get(src, key string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if st := s.getOrCreateLocked(src, false); st != nil {
		st.pruneExpiredKeysLocked(now)
		if entry, ok := st.kv[key]; ok {
			return entry.value, true
		}
		if st.deleted[key] {
			return "", false
		}
	}
	val, ok := s.baselineKV[key]
	return val, ok
}

// Del deletes keys from the attacker's CoW view, returning how many existed.
func (s *EphemeralSandbox) Del(src string, keys ...string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	st := s.getOrCreateLocked(src, true)
	st.pruneExpiredKeysLocked(now)
	removed := 0
	for _, key := range keys {
		existed := false
		if _, ok := st.kv[key]; ok {
			delete(st.kv, key)
			existed = true
		}
		if _, ok := st.hashes[key]; ok {
			delete(st.hashes, key)
			existed = true
		}
		if _, ok := st.lists[key]; ok {
			delete(st.lists, key)
			existed = true
		}
		if _, baseOK := s.baselineKV[key]; baseOK && !st.deleted[key] {
			st.deleted[key] = true
			existed = true
		}
		if existed {
			removed++
		}
	}
	return removed
}

// Exists returns the count of specified keys present in the attacker's CoW view.
func (s *EphemeralSandbox) Exists(src string, keys ...string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	st := s.getOrCreateLocked(src, false)
	if st != nil {
		st.pruneExpiredKeysLocked(now)
	}
	count := 0
	for _, key := range keys {
		if s.keyExistsLocked(st, key) {
			count++
		}
	}
	return count
}

func (s *EphemeralSandbox) keyExistsLocked(st *sourceSandbox, key string) bool {
	if st != nil {
		if _, ok := st.kv[key]; ok {
			return true
		}
		if _, ok := st.hashes[key]; ok {
			return true
		}
		if _, ok := st.lists[key]; ok {
			return true
		}
		if st.deleted[key] {
			return false
		}
	}
	_, ok := s.baselineKV[key]
	return ok
}

// Incr increments an integer key in the attacker's CoW view.
func (s *EphemeralSandbox) Incr(src, key string) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	st := s.getOrCreateLocked(src, true)
	st.pruneExpiredKeysLocked(now)

	var current int64
	var exp time.Time
	if entry, ok := st.kv[key]; ok {
		parsed, err := strconv.ParseInt(strings.TrimSpace(entry.value), 10, 64)
		if err != nil {
			return 0, errors.New("ERR value is not an integer or out of range")
		}
		current = parsed
		exp = entry.expiresAt
	} else if !st.deleted[key] {
		if baseVal, ok := s.baselineKV[key]; ok {
			parsed, err := strconv.ParseInt(strings.TrimSpace(baseVal), 10, 64)
			if err != nil {
				return 0, errors.New("ERR value is not an integer or out of range")
			}
			current = parsed
		}
	}
	current++
	delete(st.deleted, key)
	s.ensureCapacityLocked(st, key)
	st.kv[key] = sandboxKVEntry{value: strconv.FormatInt(current, 10), expiresAt: exp}
	return current, nil
}

// Expire sets a per-key TTL in the attacker's CoW view.
func (s *EphemeralSandbox) Expire(src, key string, ttl time.Duration) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	st := s.getOrCreateLocked(src, true)
	st.pruneExpiredKeysLocked(now)

	if entry, ok := st.kv[key]; ok {
		if ttl <= 0 {
			delete(st.kv, key)
			if _, baseOK := s.baselineKV[key]; baseOK {
				st.deleted[key] = true
			}
		} else {
			entry.expiresAt = now.Add(ttl)
			st.kv[key] = entry
		}
		return true
	}
	if !st.deleted[key] {
		if baseVal, ok := s.baselineKV[key]; ok {
			if ttl <= 0 {
				st.deleted[key] = true
			} else {
				s.ensureCapacityLocked(st, key)
				st.kv[key] = sandboxKVEntry{value: baseVal, expiresAt: now.Add(ttl)}
			}
			return true
		}
	}
	return false
}

// TTL returns remaining TTL in seconds, -1 for persistent keys, or -2 if missing.
func (s *EphemeralSandbox) TTL(src, key string) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if st := s.getOrCreateLocked(src, false); st != nil {
		st.pruneExpiredKeysLocked(now)
		if entry, ok := st.kv[key]; ok {
			if entry.expiresAt.IsZero() {
				return -1
			}
			rem := int64(entry.expiresAt.Sub(now).Seconds())
			if rem < 0 {
				return -2
			}
			return rem
		}
		if _, ok := st.hashes[key]; ok {
			return -1
		}
		if _, ok := st.lists[key]; ok {
			return -1
		}
		if st.deleted[key] {
			return -2
		}
	}
	if _, ok := s.baselineKV[key]; ok {
		return -1
	}
	return -2
}

// HSet sets field-value pairs on a hash key in the attacker's CoW view.
func (s *EphemeralSandbox) HSet(src, key string, pairs ...string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	st := s.getOrCreateLocked(src, true)
	st.pruneExpiredKeysLocked(now)
	delete(st.kv, key)
	delete(st.lists, key)
	delete(st.deleted, key)
	s.ensureCapacityLocked(st, key)

	h := st.hashes[key]
	if h == nil {
		h = make(map[string]string)
		st.hashes[key] = h
	}
	added := 0
	for i := 0; i+1 < len(pairs); i += 2 {
		field, val := pairs[i], pairs[i+1]
		if _, exists := h[field]; !exists {
			if len(h) >= s.maxEntriesPerSource {
				continue
			}
			added++
		}
		clamped, _ := s.clampValue(val)
		h[field] = clamped
	}
	return added
}

// HGet retrieves a field from a hash key.
func (s *EphemeralSandbox) HGet(src, key, field string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.getOrCreateLocked(src, false)
	if st == nil {
		return "", false
	}
	h := st.hashes[key]
	if h == nil {
		return "", false
	}
	v, ok := h[field]
	return v, ok
}

// HGetAll returns alternating field, value slices in sorted field order.
func (s *EphemeralSandbox) HGetAll(src, key string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.getOrCreateLocked(src, false)
	if st == nil {
		return nil
	}
	h := st.hashes[key]
	if len(h) == 0 {
		return nil
	}
	fields := make([]string, 0, len(h))
	for f := range h {
		fields = append(fields, f)
	}
	sort.Strings(fields)
	out := make([]string, 0, len(fields)*2)
	for _, f := range fields {
		out = append(out, f, h[f])
	}
	return out
}

// LPush prepends values to a list key (matching Redis LPUSH semantics).
func (s *EphemeralSandbox) LPush(src, key string, values ...string) int {
	return s.pushList(src, key, true, values...)
}

// RPush appends values to a list key.
func (s *EphemeralSandbox) RPush(src, key string, values ...string) int {
	return s.pushList(src, key, false, values...)
}

func (s *EphemeralSandbox) pushList(src, key string, left bool, values ...string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	st := s.getOrCreateLocked(src, true)
	st.pruneExpiredKeysLocked(now)
	delete(st.kv, key)
	delete(st.hashes, key)
	delete(st.deleted, key)
	s.ensureCapacityLocked(st, key)

	cur := st.lists[key]
	for _, raw := range values {
		val, _ := s.clampValue(raw)
		if left {
			cur = append([]string{val}, cur...)
		} else {
			cur = append(cur, val)
		}
		if len(cur) > s.maxEntriesPerSource {
			if left {
				cur = cur[:s.maxEntriesPerSource]
			} else {
				cur = cur[len(cur)-s.maxEntriesPerSource:]
			}
		}
	}
	st.lists[key] = cur
	return len(cur)
}

// LRange returns list elements in inclusive [start, stop] range (supporting negative indices).
func (s *EphemeralSandbox) LRange(src, key string, start, stop int) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.getOrCreateLocked(src, false)
	if st == nil {
		return nil
	}
	cur := st.lists[key]
	n := len(cur)
	if n == 0 {
		return nil
	}
	if start < 0 {
		start = n + start
	}
	if stop < 0 {
		stop = n + stop
	}
	if start < 0 {
		start = 0
	}
	if stop >= n {
		stop = n - 1
	}
	if start > stop || start >= n {
		return nil
	}
	out := make([]string, stop-start+1)
	copy(out, cur[start:stop+1])
	return out
}

// Keys returns all sorted keys matching a Redis-style glob pattern.
func (s *EphemeralSandbox) Keys(src, pattern string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	st := s.getOrCreateLocked(src, false)
	if st != nil {
		st.pruneExpiredKeysLocked(now)
	}
	seen := make(map[string]struct{})
	for k := range s.baselineKV {
		if st == nil || !st.deleted[k] {
			seen[k] = struct{}{}
		}
	}
	if st != nil {
		for k := range st.kv {
			seen[k] = struct{}{}
		}
		for k := range st.hashes {
			seen[k] = struct{}{}
		}
		for k := range st.lists {
			seen[k] = struct{}{}
		}
	}
	if pattern == "" {
		pattern = "*"
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		if globMatch(pattern, k) {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// DBSize returns total keys visible in the attacker's CoW view.
func (s *EphemeralSandbox) DBSize(src string) int {
	return len(s.Keys(src, "*"))
}

// Flush clears all keys in the attacker's CoW view (tombstoning baseline keys).
func (s *EphemeralSandbox) Flush(src string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.getOrCreateLocked(src, true)
	st.kv = make(map[string]sandboxKVEntry)
	st.hashes = make(map[string]map[string]string)
	st.lists = make(map[string][]string)
	for k := range s.baselineKV {
		st.deleted[k] = true
	}
}

// ConfigSet sets a per-attacker CoW config parameter.
func (s *EphemeralSandbox) ConfigSet(src, param, value string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.getOrCreateLocked(src, true)
	key := strings.ToLower(strings.TrimSpace(param))
	if key == "" {
		return
	}
	if _, exists := st.config[key]; !exists && len(st.config) >= s.maxEntriesPerSource {
		for k := range st.config {
			delete(st.config, k)
			break
		}
	}
	clamped, _ := s.clampValue(value)
	st.config[key] = clamped
}

// ConfigGet returns alternating key, value config entries matching pattern.
func (s *EphemeralSandbox) ConfigGet(src, pattern string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.getOrCreateLocked(src, false)
	merged := make(map[string]string, len(s.baselineConfig))
	for k, v := range s.baselineConfig {
		merged[k] = v
	}
	if st != nil {
		for k, v := range st.config {
			merged[k] = v
		}
	}
	if pattern == "" {
		pattern = "*"
	}
	pattern = strings.ToLower(pattern)
	keys := make([]string, 0, len(merged))
	for k := range merged {
		if globMatch(pattern, k) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys)*2)
	for _, k := range keys {
		out = append(out, k, merged[k])
	}
	return out
}

func globMatch(pattern, value string) bool {
	if pattern == "*" {
		return true
	}
	matched, err := path.Match(pattern, value)
	if err != nil {
		return pattern == value
	}
	return matched
}
