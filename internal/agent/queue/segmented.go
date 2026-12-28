package queue

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/honeynet/honeynet/internal/agent/protocol"
)

const (
	// DefaultSegmentBytes is the fixed target size for each append-only queue segment (4 MiB).
	DefaultSegmentBytes int64 = 4 << 20
	// DefaultMaxSegments is the maximum number of live segments (16 * 4 MiB = 64 MiB hard cap).
	DefaultMaxSegments = 16

	frameHeaderBytes = 4 + 4 + 16 // [4B Len][4B CRC32C][16B UUID]
	cursorSizeBytes  = 64
	cursorVersion    = 1
	ackRecordBytes   = 8 + 4 // [8B seq][4B CRC32C]

	cursorFlagHigh     uint32 = 1 << 0
	cursorFlagMigrated uint32 = 1 << 1
)

var (
	cursorMagic     = [8]byte{'H', 'N', 'Q', 'C', 'U', 'R', '1', 0x00}
	castagnoliTable = crc32.MakeTable(crc32.Castagnoli)

	// ErrCorruptSegment indicates non-trailing corruption inside a queue segment.
	// Bytes are preserved on disk and surfaced instead of silently dropping events.
	ErrCorruptSegment = errors.New("segmented event queue contains corrupt frame")
	// ErrFrameTooLarge indicates a single event exceeds the hard total queue byte cap.
	ErrFrameTooLarge = errors.New("event exceeds segmented queue total capacity")
)

// SegmentedOption configures a segmented append-only queue.
type SegmentedOption func(*segmentedConfig)

type segmentedConfig struct {
	segmentBytes int64
	maxSegments  int
}

// WithSegmentSize overrides the per-segment rollover threshold (must be > 0).
func WithSegmentSize(bytes int64) SegmentedOption {
	return func(c *segmentedConfig) {
		if bytes > 0 {
			c.segmentBytes = bytes
		}
	}
}

// WithMaxSegments overrides the maximum live segment count (must be > 0).
func WithMaxSegments(count int) SegmentedOption {
	return func(c *segmentedConfig) {
		if count > 0 {
			c.maxSegments = count
		}
	}
}

// SegmentStats exposes physical disk footprint and recovery diagnostics for a
// segmented append-only queue.
type SegmentStats struct {
	SegmentBytes       int64
	MaxSegments        int
	MaxTotalBytes      int64
	DiskBytes          int64
	SegmentCount       int
	HeadSegment        uint64
	TailSegment        uint64
	CorruptFrames      uint64
	TruncatedTailBytes int64
	MigratedLegacy     bool
}

type cursorState struct {
	flags      uint32
	headSeg    uint64
	headOffset uint64
	tailSeg    uint64
	tailOffset uint64
	headSeq    uint64
}

func (c cursorState) encode() [cursorSizeBytes]byte {
	var buf [cursorSizeBytes]byte
	copy(buf[0:8], cursorMagic[:])
	binary.BigEndian.PutUint32(buf[8:12], cursorVersion)
	binary.BigEndian.PutUint32(buf[12:16], c.flags)
	binary.BigEndian.PutUint64(buf[16:24], c.headSeg)
	binary.BigEndian.PutUint64(buf[24:32], c.headOffset)
	binary.BigEndian.PutUint64(buf[32:40], c.tailSeg)
	binary.BigEndian.PutUint64(buf[40:48], c.tailOffset)
	binary.BigEndian.PutUint64(buf[48:56], c.headSeq)
	// buf[56:60] reserved zero
	checksum := crc32.Checksum(buf[0:60], castagnoliTable)
	binary.BigEndian.PutUint32(buf[60:64], checksum)
	return buf
}

func decodeCursor(raw []byte) (cursorState, error) {
	if len(raw) != cursorSizeBytes {
		return cursorState{}, fmt.Errorf("invalid cursor length %d", len(raw))
	}
	if !bytes.Equal(raw[0:8], cursorMagic[:]) {
		return cursorState{}, errors.New("invalid cursor magic")
	}
	if version := binary.BigEndian.Uint32(raw[8:12]); version != cursorVersion {
		return cursorState{}, fmt.Errorf("unsupported cursor version %d", version)
	}
	want := binary.BigEndian.Uint32(raw[60:64])
	got := crc32.Checksum(raw[0:60], castagnoliTable)
	if want != got {
		return cursorState{}, fmt.Errorf("cursor CRC32C mismatch: got %08x want %08x", got, want)
	}
	c := cursorState{
		flags:      binary.BigEndian.Uint32(raw[12:16]),
		headSeg:    binary.BigEndian.Uint64(raw[16:24]),
		headOffset: binary.BigEndian.Uint64(raw[24:32]),
		tailSeg:    binary.BigEndian.Uint64(raw[32:40]),
		tailOffset: binary.BigEndian.Uint64(raw[40:48]),
		headSeq:    binary.BigEndian.Uint64(raw[48:56]),
	}
	if c.headSeq == 0 {
		c.headSeq = 1
	}
	if c.tailSeg < c.headSeg {
		return cursorState{}, errors.New("cursor tail segment precedes head segment")
	}
	if c.tailSeg == c.headSeg && c.tailOffset < c.headOffset {
		return cursorState{}, errors.New("cursor tail offset precedes head offset")
	}
	return c, nil
}

type segEntry struct {
	seg      uint64
	offset   uint64
	frameLen int64
	jsonSize int64
	seq      uint64
	eventID  string
	event    protocol.Event
	acked    bool
}

type segmentedLog struct {
	dir        string
	segDir     string
	cursorPath string
	acksPath   string
	legacyPath string

	segmentBytes  int64
	maxSegments   int
	maxTotalBytes int64

	cursor      cursorState
	activeFile  *os.File
	activeSeg   uint64
	activeSize  int64
	diskBytes   int64
	logicalJSON int64 // sum of len(json(event)) for live (unacked) events
	liveCount   int
	nextSeq     uint64

	entries        []segEntry
	seqToIdxOffset uint64 // entries[i] corresponds to seq == seqToIdxOffset + uint64(i)
	idIndex        map[string][]uint64
	outOfOrderAcks map[uint64]struct{}
	segSizes       map[uint64]int64

	corruptFrames      uint64
	truncatedTailBytes int64
	migratedLegacy     bool
}

// OpenSegmented opens a Queue backed by a fixed-segment append-only frame log
// (4 MiB x 16 = 64 MiB hard cap by default) with a 64-byte atomic cursor.bin.
// If path points to a legacy pending-events.json file (or one sits in the same
// directory), it is migrated once atomically on first open while preserving
// exact JSON number precision and dead-letter semantics.
func OpenSegmented(path string, opts ...SegmentedOption) (*Queue, error) {
	cfg := segmentedConfig{
		segmentBytes: DefaultSegmentBytes,
		maxSegments:  DefaultMaxSegments,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	dir := filepath.Dir(path)
	if strings.HasSuffix(strings.ToLower(path), ".json") {
		dir = filepath.Dir(path)
	} else {
		dir = path
	}
	legacyPath := path
	if !strings.HasSuffix(strings.ToLower(path), ".json") {
		legacyPath = filepath.Join(dir, "pending-events.json")
	}

	s := &segmentedLog{
		dir:            dir,
		segDir:         filepath.Join(dir, "segments"),
		cursorPath:     filepath.Join(dir, "cursor.bin"),
		acksPath:       filepath.Join(dir, "acks.log"),
		legacyPath:     legacyPath,
		segmentBytes:   cfg.segmentBytes,
		maxSegments:    cfg.maxSegments,
		maxTotalBytes:  cfg.segmentBytes * int64(cfg.maxSegments),
		nextSeq:        1,
		seqToIdxOffset: 1,
		idIndex:        make(map[string][]uint64),
		outOfOrderAcks: make(map[uint64]struct{}),
		segSizes:       make(map[uint64]int64),
	}
	s.cursor.headSeq = 1

	q := &Queue{
		path:           legacyPath,
		deadLetterPath: filepath.Join(dir, "dead-letter-events.jsonl"),
		notify:         make(chan struct{}, 1),
		segmented:      s,
	}

	if err := s.initAndRecover(); err != nil {
		_ = s.close()
		return nil, err
	}
	if file, err := os.Open(q.deadLetterPath); err == nil {
		defer file.Close()
		if err := q.indexDeadLetters(file); err != nil {
			_ = s.close()
			return nil, fmt.Errorf("read dead-letter events: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		_ = s.close()
		return nil, fmt.Errorf("open dead-letter events: %w", err)
	}

	q.events = s.liveEvents()
	q.high = (s.cursor.flags & cursorFlagHigh) != 0
	logicalBytes := s.logicalArrayBytes()
	q.pendingBytes = logicalBytes
	high := protocol.QueueHigh(s.liveCount, logicalBytes, q.high)
	if high != q.high {
		q.high = high
		if high {
			s.cursor.flags |= cursorFlagHigh
		} else {
			s.cursor.flags &^= cursorFlagHigh
		}
		_ = s.writeCursor()
	}
	return q, nil
}

func (s *segmentedLog) initAndRecover() error {
	cursorExists := false
	cursorValid := false
	if raw, err := os.ReadFile(s.cursorPath); err == nil {
		cursorExists = true
		if c, decErr := decodeCursor(raw); decErr == nil {
			s.cursor = c
			cursorValid = true
		} else {
			s.corruptFrames++
			s.quarantineBytes("cursor", 0, 0, raw)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read queue cursor: %w", err)
	}

	if cursorExists && !cursorValid {
		// Reconstruct from surviving segment files; do not trust stale acks.log.
		s.cursor = cursorState{headSeq: 1}
		_ = os.Remove(s.acksPath)
		if err := s.recoverFromSegments(false); err != nil {
			return err
		}
		if err := s.writeCursor(); err != nil {
			return err
		}
		return s.cleanupLegacyIfMigrated()
	}

	if !cursorExists {
		// Check whether a legacy pending-events.json awaits one-shot migration.
		legacyEvents, legacyFound, err := s.readLegacyPending()
		if err != nil {
			return err
		}
		if legacyFound {
			if err := s.ensureDirs(); err != nil {
				return err
			}
			// Remove any partial segments left by a crashed previous migration attempt.
			if existingSegs, listErr := s.listSegments(); listErr == nil {
				for _, seg := range existingSegs {
					_ = os.Remove(s.segmentPath(seg))
				}
			}
			_ = os.Remove(s.acksPath)
			s.cursor = cursorState{flags: cursorFlagMigrated, headSeq: 1}
			s.nextSeq = 1
			s.seqToIdxOffset = 1
			if err := s.openSegment(0); err != nil {
				return err
			}
			for _, ev := range legacyEvents {
				if ev.EventID == "" {
					ev.EventID = uuid.NewString()
				}
				if err := s.appendFrame(ev, true); err != nil {
					return fmt.Errorf("migrate legacy event %s: %w", ev.EventID, err)
				}
			}
			if s.activeFile != nil {
				if err := s.activeFile.Sync(); err != nil {
					return err
				}
			}
			if err := s.writeCursor(); err != nil {
				return err
			}
			s.migratedLegacy = true
			if err := os.Remove(s.legacyPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("remove migrated legacy queue: %w", err)
			}
			return nil
		}

		// Clean empty start (no cursor, no legacy file): do not create directories
		// or segment files until the first Add so empty CheckReady stays clean.
		segs, err := s.listSegments()
		if err != nil {
			return err
		}
		if len(segs) > 0 {
			s.cursor = cursorState{headSeq: 1}
			if err := s.recoverFromSegments(false); err != nil {
				return err
			}
			return s.writeCursor()
		}
		return nil
	}

	// Normal reopen with valid cursor.bin.
	if err := s.recoverFromSegments(true); err != nil {
		return err
	}
	if err := s.cleanupLegacyIfMigrated(); err != nil {
		return err
	}
	return nil
}

func (s *segmentedLog) cleanupLegacyIfMigrated() error {
	if s.cursor.flags&cursorFlagMigrated == 0 {
		return nil
	}
	if err := os.Remove(s.legacyPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove migrated legacy queue: %w", err)
	}
	return nil
}

func (s *segmentedLog) readLegacyPending() ([]protocol.Event, bool, error) {
	file, err := os.Open(s.legacyPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, false, err
	}
	if !info.Mode().IsRegular() {
		return nil, false, fmt.Errorf("invalid pending queue path %s", s.legacyPath)
	}
	if info.Size() == 0 {
		return nil, true, nil
	}
	var events []protocol.Event
	decoder := json.NewDecoder(file)
	decoder.UseNumber()
	if err := decoder.Decode(&events); err != nil {
		return nil, false, err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, false, errors.New("unexpected data after pending event queue")
	}
	return events, true, nil
}

func (s *segmentedLog) ensureDirs() error {
	if err := os.MkdirAll(s.dir, 0700); err != nil {
		return err
	}
	return os.MkdirAll(s.segDir, 0700)
}

func (s *segmentedLog) segmentPath(seg uint64) string {
	return filepath.Join(s.segDir, fmt.Sprintf("seg-%08d.log", seg))
}

func (s *segmentedLog) listSegments() ([]uint64, error) {
	entries, err := os.ReadDir(s.segDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var segs []uint64
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, "seg-") || !strings.HasSuffix(name, ".log") {
			continue
		}
		numStr := strings.TrimSuffix(strings.TrimPrefix(name, "seg-"), ".log")
		num, err := strconv.ParseUint(numStr, 10, 64)
		if err != nil {
			continue
		}
		segs = append(segs, num)
	}
	sort.Slice(segs, func(i, j int) bool { return segs[i] < segs[j] })
	return segs, nil
}

func (s *segmentedLog) openSegment(seg uint64) error {
	if s.activeFile != nil {
		_ = s.activeFile.Close()
		s.activeFile = nil
	}
	if err := s.ensureDirs(); err != nil {
		return err
	}
	file, err := os.OpenFile(s.segmentPath(seg), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return err
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return err
	}
	if _, err := file.Seek(info.Size(), io.SeekStart); err != nil {
		_ = file.Close()
		return err
	}
	s.activeFile = file
	s.activeSeg = seg
	s.activeSize = info.Size()
	if _, exists := s.segSizes[seg]; !exists {
		s.segSizes[seg] = info.Size()
		s.diskBytes += info.Size()
	}
	return nil
}

func (s *segmentedLog) recoverFromSegments(loadAcks bool) error {
	segs, err := s.listSegments()
	if err != nil {
		return err
	}
	// Remove obsolete drained segments strictly older than headSeg.
	var liveSegs []uint64
	for _, seg := range segs {
		if seg < s.cursor.headSeg {
			_ = os.Remove(s.segmentPath(seg))
			continue
		}
		liveSegs = append(liveSegs, seg)
	}

	s.entries = nil
	s.idIndex = make(map[string][]uint64)
	s.segSizes = make(map[uint64]int64)
	s.outOfOrderAcks = make(map[uint64]struct{})
	s.diskBytes = 0
	s.logicalJSON = 0
	s.liveCount = 0
	s.seqToIdxOffset = s.cursor.headSeq
	s.nextSeq = s.cursor.headSeq

	if len(liveSegs) == 0 {
		s.cursor.tailSeg = s.cursor.headSeg
		s.cursor.tailOffset = s.cursor.headOffset
		_ = os.Remove(s.acksPath)
		return nil
	}

	if s.cursor.headSeg < liveSegs[0] {
		s.cursor.headSeg = liveSegs[0]
		s.cursor.headOffset = 0
	}

	var recoveredCursorDirty bool
	for idx, seg := range liveSegs {
		isLastSeg := idx == len(liveSegs)-1
		segPath := s.segmentPath(seg)
		info, err := os.Stat(segPath)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("invalid segment path %s", segPath)
		}
		fileSize := info.Size()
		startOffset := uint64(0)
		if seg == s.cursor.headSeg {
			startOffset = s.cursor.headOffset
		}
		if startOffset > uint64(fileSize) {
			return fmt.Errorf("%w: segment %d size %d smaller than head offset %d", ErrCorruptSegment, seg, fileSize, startOffset)
		}

		file, err := os.OpenFile(segPath, os.O_RDWR, 0600)
		if err != nil {
			return err
		}
		offset := int64(startOffset)
		for offset < fileSize {
			remaining := fileSize - offset
			if remaining < frameHeaderBytes {
				if isLastSeg {
					s.handleTrailingCorruption(file, seg, offset, fileSize, false)
					fileSize = offset
					recoveredCursorDirty = true
					break
				}
				_ = file.Close()
				return fmt.Errorf("%w: truncated header at seg %d offset %d", ErrCorruptSegment, seg, offset)
			}
			var hdr [frameHeaderBytes]byte
			if _, err := file.ReadAt(hdr[:], offset); err != nil {
				_ = file.Close()
				return err
			}
			jsonLen := int64(binary.BigEndian.Uint32(hdr[0:4]))
			wantCRC := binary.BigEndian.Uint32(hdr[4:8])
			totalFrame := int64(frameHeaderBytes) + jsonLen
			if jsonLen == 0 || totalFrame > s.maxTotalBytes || offset+totalFrame > fileSize {
				if isLastSeg {
					s.handleTrailingCorruption(file, seg, offset, fileSize, true)
					fileSize = offset
					recoveredCursorDirty = true
					break
				}
				raw, _ := os.ReadFile(segPath)
				s.quarantineBytes(fmt.Sprintf("seg-%08d", seg), offset, fileSize, raw)
				_ = file.Close()
				return fmt.Errorf("%w: invalid frame length %d at seg %d offset %d", ErrCorruptSegment, jsonLen, seg, offset)
			}
			payload := make([]byte, jsonLen)
			if _, err := file.ReadAt(payload, offset+frameHeaderBytes); err != nil {
				_ = file.Close()
				return err
			}
			crcHash := crc32.New(castagnoliTable)
			_, _ = crcHash.Write(hdr[8:24])
			_, _ = crcHash.Write(payload)
			if gotCRC := crcHash.Sum32(); gotCRC != wantCRC {
				if isLastSeg && offset+totalFrame == fileSize {
					s.handleTrailingCorruption(file, seg, offset, fileSize, true)
					fileSize = offset
					recoveredCursorDirty = true
					break
				}
				raw, _ := os.ReadFile(segPath)
				s.quarantineBytes(fmt.Sprintf("seg-%08d", seg), offset, fileSize, raw)
				_ = file.Close()
				return fmt.Errorf("%w: CRC32C mismatch at seg %d offset %d (got %08x want %08x)", ErrCorruptSegment, seg, offset, gotCRC, wantCRC)
			}
			ev, err := decodeEventExact(payload)
			if err != nil {
				raw, _ := os.ReadFile(segPath)
				s.quarantineBytes(fmt.Sprintf("seg-%08d", seg), offset, fileSize, raw)
				_ = file.Close()
				return fmt.Errorf("%w: invalid frame JSON at seg %d offset %d: %v", ErrCorruptSegment, seg, offset, err)
			}

			seq := s.nextSeq
			s.nextSeq++
			s.entries = append(s.entries, segEntry{
				seg:      seg,
				offset:   uint64(offset),
				frameLen: totalFrame,
				jsonSize: jsonLen,
				seq:      seq,
				eventID:  ev.EventID,
				event:    ev,
			})
			s.idIndex[ev.EventID] = append(s.idIndex[ev.EventID], seq)
			s.logicalJSON += jsonLen
			s.liveCount++
			offset += totalFrame
		}
		if err := file.Close(); err != nil {
			return err
		}
		s.segSizes[seg] = fileSize
		s.diskBytes += fileSize
		s.cursor.tailSeg = seg
		s.cursor.tailOffset = uint64(offset)
	}

	if loadAcks {
		if err := s.loadOutOfOrderAcks(); err != nil {
			return err
		}
		if s.advanceHeadLocked() {
			recoveredCursorDirty = true
		}
	}

	if err := s.openSegment(s.cursor.tailSeg); err != nil {
		return err
	}
	if recoveredCursorDirty {
		if err := s.writeCursor(); err != nil {
			return err
		}
	}
	return nil
}

func (s *segmentedLog) handleTrailingCorruption(file *os.File, seg uint64, validOffset, fileSize int64, countCorrupt bool) {
	tailLen := fileSize - validOffset
	if tailLen > 0 {
		tail := make([]byte, tailLen)
		if _, err := file.ReadAt(tail, validOffset); err == nil {
			// Save non-zero corrupt bytes for forensic inspection before truncating.
			nonZero := false
			for _, b := range tail {
				if b != 0 {
					nonZero = true
					break
				}
			}
			if nonZero && (countCorrupt || tailLen > 0) {
				s.quarantineBytes(fmt.Sprintf("seg-%08d", seg), validOffset, fileSize, tail)
			}
		}
		s.truncatedTailBytes += tailLen
		if countCorrupt {
			s.corruptFrames++
		}
	}
	_ = file.Truncate(validOffset)
	_ = file.Sync()
}

func (s *segmentedLog) quarantineBytes(label string, offset, end int64, data []byte) {
	if len(data) == 0 {
		return
	}
	if err := os.MkdirAll(s.dir, 0700); err != nil {
		return
	}
	name := fmt.Sprintf("corrupt-%s-%d-%d.bin", label, offset, end)
	path := filepath.Join(s.dir, name)
	_ = os.WriteFile(path, data, 0600)
}

func (s *segmentedLog) loadOutOfOrderAcks() error {
	raw, err := os.ReadFile(s.acksPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	validBytes := 0
	for off := 0; off+ackRecordBytes <= len(raw); off += ackRecordBytes {
		rec := raw[off : off+ackRecordBytes]
		want := binary.BigEndian.Uint32(rec[8:12])
		got := crc32.Checksum(rec[0:8], castagnoliTable)
		if got != want {
			break
		}
		validBytes = off + ackRecordBytes
		seq := binary.BigEndian.Uint64(rec[0:8])
		s.markAckedInMemory(seq)
	}
	if validBytes < len(raw) {
		_ = os.WriteFile(s.acksPath, raw[:validBytes], 0600)
	}
	return nil
}

func (s *segmentedLog) markAckedInMemory(seq uint64) bool {
	if seq < s.seqToIdxOffset {
		return false
	}
	idx := int(seq - s.seqToIdxOffset)
	if idx < 0 || idx >= len(s.entries) {
		return false
	}
	entry := &s.entries[idx]
	if entry.acked {
		return false
	}
	entry.acked = true
	s.liveCount--
	s.logicalJSON -= entry.jsonSize
	s.outOfOrderAcks[seq] = struct{}{}
	// Remove this seq from idIndex FIFO list.
	if seqs := s.idIndex[entry.eventID]; len(seqs) > 0 {
		for i, candidate := range seqs {
			if candidate == seq {
				seqs = append(seqs[:i], seqs[i+1:]...)
				break
			}
		}
		if len(seqs) == 0 {
			delete(s.idIndex, entry.eventID)
		} else {
			s.idIndex[entry.eventID] = seqs
		}
	}
	return true
}

func (s *segmentedLog) appendFrame(event protocol.Event, skipCursorWrite bool) error {
	payload, err := json.Marshal(event)
	if err != nil {
		return err
	}
	totalFrame := int64(frameHeaderBytes) + int64(len(payload))
	if totalFrame > s.maxTotalBytes {
		return ErrFrameTooLarge
	}
	if s.diskBytes+totalFrame > s.maxTotalBytes {
		return ErrFull
	}

	// Write frame to segment; roll back file & segment state on any I/O error
	// before mutating in-memory queues so q.events and disk stay consistent.
	rolledFromEmpty := false
	prevTailSeg := s.cursor.tailSeg
	prevActiveSize := s.activeSize
	var newSegNum uint64
	if s.activeFile == nil {
		if err := s.openSegment(s.cursor.tailSeg); err != nil {
			return err
		}
		if prevActiveSize == 0 && len(s.segSizes) == 1 && s.activeSize == 0 {
			rolledFromEmpty = true
			newSegNum = s.activeSeg
		}
	}
	didRollover := false
	if s.activeSize > 0 && s.activeSize+totalFrame > s.segmentBytes {
		if len(s.segSizes) >= s.maxSegments {
			return ErrFull
		}
		nextSeg := s.activeSeg + 1
		if err := s.openSegment(nextSeg); err != nil {
			return err
		}
		didRollover = true
		newSegNum = nextSeg
	}

	idBytes := eventIDToUUID16(event.EventID)
	frame := make([]byte, totalFrame)
	binary.BigEndian.PutUint32(frame[0:4], uint32(len(payload)))
	copy(frame[8:24], idBytes[:])
	copy(frame[24:], payload)
	checksum := crc32.Checksum(frame[8:], castagnoliTable)
	binary.BigEndian.PutUint32(frame[4:8], checksum)

	offset := s.activeSize
	rollbackWrite := func() {
		if didRollover {
			_ = s.activeFile.Close()
			s.activeFile = nil
			_ = os.Remove(s.segmentPath(newSegNum))
			delete(s.segSizes, newSegNum)
			s.activeSeg = prevTailSeg
			s.activeSize = prevActiveSize
			return
		}
		if rolledFromEmpty && offset == 0 {
			_ = s.activeFile.Close()
			s.activeFile = nil
			_ = os.Remove(s.segmentPath(newSegNum))
			delete(s.segSizes, newSegNum)
			s.activeSize = 0
			return
		}
		_ = s.activeFile.Truncate(offset)
		_, _ = s.activeFile.Seek(offset, io.SeekStart)
		_ = s.activeFile.Sync()
	}

	if n, err := s.activeFile.Write(frame); err != nil || int64(n) != totalFrame {
		rollbackWrite()
		if err != nil {
			return err
		}
		return io.ErrShortWrite
	}
	if !skipCursorWrite {
		if err := s.activeFile.Sync(); err != nil {
			rollbackWrite()
			return err
		}
	}

	nextCursor := s.cursor
	nextCursor.tailSeg = s.activeSeg
	nextCursor.tailOffset = uint64(offset + totalFrame)
	if !skipCursorWrite {
		if err := s.writeCursorState(nextCursor); err != nil {
			rollbackWrite()
			return err
		}
	}

	s.activeSize = offset + totalFrame
	s.segSizes[s.activeSeg] = s.activeSize
	s.diskBytes += totalFrame
	s.cursor = nextCursor

	seq := s.nextSeq
	s.nextSeq++
	s.entries = append(s.entries, segEntry{
		seg:      s.activeSeg,
		offset:   uint64(offset),
		frameLen: totalFrame,
		jsonSize: int64(len(payload)),
		seq:      seq,
		eventID:  event.EventID,
		event:    event,
	})
	s.idIndex[event.EventID] = append(s.idIndex[event.EventID], seq)
	s.liveCount++
	s.logicalJSON += int64(len(payload))
	return nil
}

func (s *segmentedLog) ackIDs(ids []string) (bool, error) {
	if len(ids) == 0 {
		return false, nil
	}
	// Resolve FIFO target seqs without mutating in-memory state yet so I/O
	// failures leave s.entries, q.events, and segments untouched.
	consumed := make(map[string]int, len(ids))
	var targetSeqs []uint64
	for _, id := range ids {
		seqs := s.idIndex[id]
		pos := consumed[id]
		if pos >= len(seqs) {
			continue
		}
		consumed[id] = pos + 1
		targetSeqs = append(targetSeqs, seqs[pos])
	}
	if len(targetSeqs) == 0 {
		return false, nil
	}
	if err := s.commitAckSeqs(targetSeqs); err != nil {
		return true, err
	}
	return true, nil
}

// commitAckSeqs durably persists any remaining out-of-order acks and cursor.bin
// BEFORE mutating in-memory entries or unlinking drained segment files.
func (s *segmentedLog) commitAckSeqs(targetSeqs []uint64) error {
	targetSet := make(map[uint64]struct{}, len(targetSeqs))
	for _, seq := range targetSeqs {
		targetSet[seq] = struct{}{}
	}

	popped := 0
	for popped < len(s.entries) {
		entry := s.entries[popped]
		if !entry.acked {
			if _, ackNow := targetSet[entry.seq]; !ackNow {
				break
			}
		}
		popped++
	}

	// Determine whether any out-of-order acks remain beyond the new head.
	var unpoppedNew []uint64
	for _, seq := range targetSeqs {
		if seq >= s.seqToIdxOffset+uint64(popped) {
			unpoppedNew = append(unpoppedNew, seq)
		}
	}
	remainingOOO := len(unpoppedNew) > 0
	if !remainingOOO {
		for seq := range s.outOfOrderAcks {
			if seq >= s.seqToIdxOffset+uint64(popped) {
				remainingOOO = true
				break
			}
		}
	}

	nextCursor := s.cursor
	if popped > 0 {
		if popped == len(s.entries) {
			freshSeg := s.cursor.tailSeg
			if s.activeSize > 0 {
				freshSeg = s.cursor.tailSeg + 1
			}
			nextCursor.headSeq = s.nextSeq
			nextCursor.headSeg = freshSeg
			nextCursor.headOffset = 0
			nextCursor.tailSeg = freshSeg
			nextCursor.tailOffset = 0
		} else {
			nextHead := s.entries[popped]
			nextCursor.headSeq = nextHead.seq
			nextCursor.headSeg = nextHead.seg
			nextCursor.headOffset = nextHead.offset
		}
	}

	// Persist out-of-order ack records first, capturing rollback size in case
	// cursor.bin write fails afterwards.
	var (
		ackExisted  bool
		ackOrigSize int64
		ackAppended bool
	)
	if len(unpoppedNew) > 0 {
		if info, err := os.Stat(s.acksPath); err == nil {
			ackExisted = true
			ackOrigSize = info.Size()
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := s.appendAckLogRaw(unpoppedNew); err != nil {
			if !ackExisted {
				_ = os.Remove(s.acksPath)
			} else {
				_ = os.Truncate(s.acksPath, ackOrigSize)
			}
			return err
		}
		ackAppended = true
	}

	if err := s.writeCursorState(nextCursor); err != nil {
		if ackAppended {
			if !ackExisted {
				_ = os.Remove(s.acksPath)
			} else if f, openErr := os.OpenFile(s.acksPath, os.O_WRONLY, 0600); openErr == nil {
				_ = f.Truncate(ackOrigSize)
				_ = f.Sync()
				_ = f.Close()
			}
		}
		return err
	}

	// Cursor is now durable on disk; commit in-memory state and unlink drained files.
	for _, seq := range targetSeqs {
		s.markAckedInMemory(seq)
	}
	s.advanceHeadLocked()
	if !remainingOOO {
		_ = os.Remove(s.acksPath)
	}
	return nil
}

func (s *segmentedLog) advanceHeadLocked() bool {
	popped := 0
	for popped < len(s.entries) && s.entries[popped].acked {
		entry := s.entries[popped]
		delete(s.outOfOrderAcks, entry.seq)
		popped++
	}
	if popped == 0 {
		return false
	}

	// Compact entries slice safely.
	if popped == len(s.entries) {
		s.entries = nil
		s.seqToIdxOffset = s.nextSeq
		s.cursor.headSeq = s.nextSeq
		// Queue drained: reclaim active segment cleanly by deleting drained files
		// and resetting head/tail to a fresh empty segment.
		oldSegs := make([]uint64, 0, len(s.segSizes))
		for seg := range s.segSizes {
			oldSegs = append(oldSegs, seg)
		}
		freshSeg := s.cursor.tailSeg
		if s.activeSize > 0 {
			freshSeg = s.cursor.tailSeg + 1
		}
		s.cursor.headSeg = freshSeg
		s.cursor.headOffset = 0
		s.cursor.tailSeg = freshSeg
		s.cursor.tailOffset = 0
		if s.activeFile != nil && s.activeSeg != freshSeg {
			_ = s.activeFile.Close()
			s.activeFile = nil
			s.activeSize = 0
		} else if s.activeFile == nil {
			s.activeSize = 0
		}
		for _, seg := range oldSegs {
			if seg < freshSeg {
				_ = os.Remove(s.segmentPath(seg))
				s.diskBytes -= s.segSizes[seg]
				delete(s.segSizes, seg)
			}
		}
		if s.diskBytes < 0 {
			s.diskBytes = 0
		}
		return true
	}

	s.entries = append([]segEntry(nil), s.entries[popped:]...)
	nextHead := s.entries[0]
	s.seqToIdxOffset = nextHead.seq
	s.cursor.headSeq = nextHead.seq
	oldHeadSeg := s.cursor.headSeg
	s.cursor.headSeg = nextHead.seg
	s.cursor.headOffset = nextHead.offset

	// Delete any completely drained segments strictly older than new headSeg.
	for seg := oldHeadSeg; seg < nextHead.seg; seg++ {
		if size, exists := s.segSizes[seg]; exists {
			_ = os.Remove(s.segmentPath(seg))
			s.diskBytes -= size
			delete(s.segSizes, seg)
		}
	}
	if s.diskBytes < 0 {
		s.diskBytes = 0
	}
	return true
}

func (s *segmentedLog) appendAckLogRaw(seqs []uint64) error {
	if err := s.ensureDirs(); err != nil {
		return err
	}
	var buf bytes.Buffer
	for _, seq := range seqs {
		var rec [ackRecordBytes]byte
		binary.BigEndian.PutUint64(rec[0:8], seq)
		crc := crc32.Checksum(rec[0:8], castagnoliTable)
		binary.BigEndian.PutUint32(rec[8:12], crc)
		buf.Write(rec[:])
	}
	if buf.Len() == 0 {
		return nil
	}
	file, err := os.OpenFile(s.acksPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := file.Write(buf.Bytes()); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}

func (s *segmentedLog) writeCursor() error {
	return s.writeCursorState(s.cursor)
}

func (s *segmentedLog) writeCursorState(state cursorState) error {
	if err := s.ensureDirs(); err != nil {
		return err
	}
	encoded := state.encode()
	tmp := s.cursorPath + ".tmp"
	file, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := file.Write(encoded[:]); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, s.cursorPath)
}

func (s *segmentedLog) logicalArrayBytes() int64 {
	if s.liveCount == 0 {
		return 0
	}
	// Exact JSON array framing: '[' + events separated by ',' + ']'
	return 2 + s.logicalJSON + int64(s.liveCount-1)
}

func (s *segmentedLog) liveEvents() []protocol.Event {
	if s.liveCount == 0 {
		return nil
	}
	out := make([]protocol.Event, 0, s.liveCount)
	for i := range s.entries {
		if !s.entries[i].acked {
			out = append(out, s.entries[i].event)
		}
	}
	return out
}

func (s *segmentedLog) stats() SegmentStats {
	return SegmentStats{
		SegmentBytes:       s.segmentBytes,
		MaxSegments:        s.maxSegments,
		MaxTotalBytes:      s.maxTotalBytes,
		DiskBytes:          s.diskBytes,
		SegmentCount:       len(s.segSizes),
		HeadSegment:        s.cursor.headSeg,
		TailSegment:        s.cursor.tailSeg,
		CorruptFrames:      s.corruptFrames,
		TruncatedTailBytes: s.truncatedTailBytes,
		MigratedLegacy:     s.migratedLegacy,
	}
}

func (s *segmentedLog) close() error {
	if s.activeFile == nil {
		return nil
	}
	err := s.activeFile.Close()
	s.activeFile = nil
	return err
}

func (s *segmentedLog) checkReady() error {
	if s.liveCount >= maxPendingEvents || s.diskBytes >= s.maxTotalBytes {
		return ErrFull
	}
	if err := os.MkdirAll(s.dir, 0700); err != nil {
		return err
	}
	probe := s.cursorPath + ".check-" + uuid.NewString()
	file, err := os.OpenFile(probe, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer os.Remove(probe)
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return err
	}
	payload := []byte("HNQCHECK")
	if _, err := file.Write(payload); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	got, err := os.ReadFile(probe)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, payload) {
		return errors.New("segmented queue write verification failed")
	}
	return nil
}

func eventIDToUUID16(eventID string) [16]byte {
	if parsed, err := uuid.Parse(eventID); err == nil {
		return parsed
	}
	return uuid.NewSHA1(uuid.NameSpaceOID, []byte(eventID))
}

func decodeEventExact(data []byte) (protocol.Event, error) {
	var event protocol.Event
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(&event); err != nil {
		return protocol.Event{}, err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return protocol.Event{}, errors.New("unexpected trailing bytes in event frame")
	}
	return event, nil
}

// SegmentStats returns physical segment statistics when the queue is backed by
// the segmented ring log, and ok=false for legacy JSON-array queues.
func (q *Queue) SegmentStats() (SegmentStats, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.segmented == nil {
		return SegmentStats{}, false
	}
	return q.segmented.stats(), true
}

// Close releases any open segment file handle. Safe to call on legacy queues.
func (q *Queue) Close() error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.segmented == nil {
		return nil
	}
	return q.segmented.close()
}

func (q *Queue) segmentedMoveToDeadLetterLocked(requests []DeadLetterRequest) ([]DeadLetterRecord, error) {
	reasons := make(map[string]string, len(requests))
	for _, request := range requests {
		if request.EventID != "" {
			reasons[request.EventID] = request.Reason
		}
	}
	if len(reasons) == 0 {
		return nil, nil
	}
	s := q.segmented
	moved := make([]DeadLetterRecord, 0, len(reasons))
	targetSeqs := make([]uint64, 0, len(reasons))
	seenID := make(map[string]struct{}, len(reasons))
	for i := range s.entries {
		entry := &s.entries[i]
		if entry.acked {
			continue
		}
		reason, rejected := reasons[entry.eventID]
		if !rejected {
			continue
		}
		if _, dup := seenID[entry.eventID]; dup {
			continue
		}
		seenID[entry.eventID] = struct{}{}
		moved = append(moved, DeadLetterRecord{
			Event:      entry.event,
			Reason:     reason,
			RejectedAt: time.Now().UTC(),
		})
		targetSeqs = append(targetSeqs, entry.seq)
	}
	if len(moved) == 0 {
		return nil, nil
	}
	err := q.appendDeadLettersLocked(moved)
	q.deadLetterWriteFailed = err != nil
	if err != nil {
		return nil, err
	}
	err = s.commitAckSeqs(targetSeqs)
	q.pendingWriteFailed = err != nil
	if err != nil {
		return nil, err
	}
	q.events = s.liveEvents()
	q.updateSegmentedWatermarkLocked()
	return moved, nil
}

func (q *Queue) updateSegmentedWatermarkLocked() {
	s := q.segmented
	q.pendingBytes = s.logicalArrayBytes()
	high := protocol.QueueHigh(s.liveCount, q.pendingBytes, q.high)
	if high == q.high {
		return
	}
	q.high = high
	nextCursor := s.cursor
	if high {
		nextCursor.flags |= cursorFlagHigh
	} else {
		nextCursor.flags &^= cursorFlagHigh
	}
	if err := s.writeCursorState(nextCursor); err == nil {
		s.cursor = nextCursor
	}
}
