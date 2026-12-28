package ingest

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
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
	"sync"
	"time"
)

const (
	// DefaultWALMaxTotalBytes bounds total unconsumed bytes retained in the WAL (512 MiB).
	DefaultWALMaxTotalBytes int64 = 512 << 20
	// DefaultWALSegmentBytes bounds each individual WAL segment file (16 MiB).
	DefaultWALSegmentBytes int64 = 16 << 20
	// DefaultWALBackpressureRatio triggers ErrWALBackpressure when unconsumed bytes reach 85%.
	DefaultWALBackpressureRatio = 0.85
	// DefaultWALFlushInterval is the maximum group-commit wait before fsyncing pending frames.
	DefaultWALFlushInterval = 5 * time.Millisecond
	// DefaultWALFlushBatchCount flushes a group-commit batch immediately once 32 frames queue up.
	DefaultWALFlushBatchCount = 32

	walFrameHeaderBytes = 16 // [4B payloadLen][4B crc32c][8B seq]
	walCursorFile       = "cursor.json"
	walSegmentPrefix    = "wal-"
	walSegmentSuffix    = ".seg"
	walCursorVersion    = 1
)

var (
	// ErrWALBackpressure is returned when unconsumed WAL bytes reach the configured backpressure ratio.
	ErrWALBackpressure = errors.New("ingest WAL backpressure threshold reached")
	// ErrWALClosed is returned when appending to or flushing a closed WAL.
	ErrWALClosed = errors.New("ingest WAL closed")
	// ErrWALCorrupt is returned when a WAL segment frame fails length, CRC32C, or JSON integrity checks.
	ErrWALCorrupt = errors.New("ingest WAL frame corrupt")
	// ErrFrameTooLarge is returned when a single serialized batch frame exceeds SegmentBytes.
	ErrFrameTooLarge = errors.New("ingest WAL frame exceeds segment size")

	walCRC32CTable = crc32.MakeTable(crc32.Castagnoli)
)

// EventItem is the self-contained, JSON-serializable event unit persisted in the WAL
// and dispatched to source-affinity shards.
type EventItem struct {
	EventID       string          `json:"event_id"`
	NodeID        string          `json:"node_id"`
	DomainID      string          `json:"domain_id,omitempty"`
	PotID         string          `json:"pot_id,omitempty"`
	DecoyID       string          `json:"decoy_id,omitempty"`
	Service       string          `json:"service,omitempty"`
	EventType     string          `json:"event_type"`
	EventTime     time.Time       `json:"ts"`
	IngestedAt    time.Time       `json:"ingested_at,omitempty"`
	SourceIP      string          `json:"src_ip,omitempty"`
	SourcePort    uint16          `json:"src_port,omitempty"`
	TargetIP      string          `json:"dst_ip,omitempty"`
	TargetPort    uint16          `json:"dst_port,omitempty"`
	Geo           string          `json:"geo,omitempty"`
	ASN           string          `json:"asn,omitempty"`
	SessionID     string          `json:"session_id,omitempty"`
	RawPacket     string          `json:"raw_packet,omitempty"`
	Payload       json.RawMessage `json:"payload,omitempty"`
	Tags          json.RawMessage `json:"tags,omitempty"`
	Detections    json.RawMessage `json:"detections,omitempty"`
	AgentRuleRev  int64           `json:"agent_rule_revision,omitempty"`
	ServerRuleRev int64           `json:"server_rule_revision,omitempty"`
	RecordVersion uint64          `json:"record_version,omitempty"`
}

// FramePos identifies a deterministic item position within the WAL stream.
type FramePos struct {
	Seq    uint64 `json:"seq"`
	Offset int    `json:"offset"`
}

// Compare returns -1 if p < other, 0 if p == other, and +1 if p > other.
func (p FramePos) Compare(other FramePos) int {
	if p.Seq < other.Seq {
		return -1
	}
	if p.Seq > other.Seq {
		return 1
	}
	if p.Offset < other.Offset {
		return -1
	}
	if p.Offset > other.Offset {
		return 1
	}
	return 0
}

// SubBatchBoundary records the exact deterministic slice boundaries of an in-flight
// shard sub-batch so crash replay reproduces identical EventID slices for ClickHouse
// insert_deduplication_token idempotency.
type SubBatchBoundary struct {
	ShardID   int      `json:"shard_id"`
	Start     FramePos `json:"start"`
	End       FramePos `json:"end"`
	ItemCount int      `json:"item_count"`
	BatchHash string   `json:"batch_hash"`
}

// WALCursor is atomically persisted to cursor.json.
type WALCursor struct {
	Version            int                      `json:"version"`
	CommittedSeq       uint64                   `json:"committed_seq"`
	ShardCount         int                      `json:"shard_count,omitempty"`
	ShardCommitted     map[int]FramePos         `json:"shard_committed,omitempty"`
	PendingBoundaries  map[int]SubBatchBoundary `json:"pending_boundaries,omitempty"`
	UpdatedAtUnixMilli int64                    `json:"updated_at_ms"`
}

func (c WALCursor) clone() WALCursor {
	out := WALCursor{
		Version:            c.Version,
		CommittedSeq:       c.CommittedSeq,
		ShardCount:         c.ShardCount,
		UpdatedAtUnixMilli: c.UpdatedAtUnixMilli,
	}
	if len(c.ShardCommitted) > 0 {
		out.ShardCommitted = make(map[int]FramePos, len(c.ShardCommitted))
		for k, v := range c.ShardCommitted {
			out.ShardCommitted[k] = v
		}
	}
	if len(c.PendingBoundaries) > 0 {
		out.PendingBoundaries = make(map[int]SubBatchBoundary, len(c.PendingBoundaries))
		for k, v := range c.PendingBoundaries {
			out.PendingBoundaries[k] = v
		}
	}
	return out
}

// WALFrame represents one decoded WAL frame.
type WALFrame struct {
	Seq   uint64
	Items []EventItem
}

type walFramePayload struct {
	Items []EventItem `json:"items"`
}

// WALRecoveryReport summarizes integrity observations made while opening the WAL.
type WALRecoveryReport struct {
	SegmentsScanned int
	FramesRecovered int
	CorruptSegments int
	CorruptFrames   int
	TruncatedBytes  int64
	LastError       string
}

// WALStats exposes point-in-time capacity and durability counters.
type WALStats struct {
	UnconsumedBytes        int64
	PendingBytes           int64
	MaxTotalBytes          int64
	BackpressureBytes      int64
	BackpressureActive     bool
	BackpressureRejections int64
	TotalDiskBytes         int64
	SegmentCount           int
	CommittedSeq           uint64
	NextSeq                uint64
	GroupCommits           int64
	SyncCount              int64
	CorruptFrames          int
	TruncatedBytes         int64
}

// WALConfig configures a segmented append-only WAL.
type WALConfig struct {
	Dir               string
	MaxTotalBytes     int64
	SegmentBytes      int64
	BackpressureRatio float64
	FlushInterval     time.Duration
	FlushBatchCount   int
	StrictRecovery    bool
	SyncFunc          func(*os.File) error
}

func (c WALConfig) withDefaults() (WALConfig, error) {
	if strings.TrimSpace(c.Dir) == "" {
		return WALConfig{}, errors.New("WAL directory is required")
	}
	if c.MaxTotalBytes <= 0 {
		c.MaxTotalBytes = DefaultWALMaxTotalBytes
	}
	if c.SegmentBytes <= 0 {
		c.SegmentBytes = DefaultWALSegmentBytes
	}
	if c.SegmentBytes > c.MaxTotalBytes {
		c.SegmentBytes = c.MaxTotalBytes
	}
	if c.BackpressureRatio <= 0 || c.BackpressureRatio > 1 {
		c.BackpressureRatio = DefaultWALBackpressureRatio
	}
	if c.FlushInterval <= 0 {
		c.FlushInterval = DefaultWALFlushInterval
	}
	if c.FlushBatchCount <= 0 {
		c.FlushBatchCount = DefaultWALFlushBatchCount
	}
	if c.SyncFunc == nil {
		c.SyncFunc = func(f *os.File) error { return f.Sync() }
	}
	return c, nil
}

type walSegment struct {
	id     uint64
	path   string
	minSeq uint64
	maxSeq uint64
	size   int64
}

type appendResult struct {
	seq uint64
	err error
}

type appendRequest struct {
	payload   []byte
	frameSize int64
	done      chan appendResult
	cancelled bool
	started   bool
}

// WAL is a bounded, segmented, append-only write-ahead log with group-commit fsync,
// CRC32C frame verification, atomic cursor tracking, and backpressure circuit breaking.
type WAL struct {
	cfg               WALConfig
	backpressureBytes int64

	mu                     sync.Mutex
	cond                   *sync.Cond
	closed                 bool
	closing                bool
	queue                  []*appendRequest
	flushRequested         bool
	nextSeq                uint64
	unconsumedBytes        int64
	pendingBytes           int64
	backpressureRejections int64
	frameSizes             map[uint64]int64
	segments               []walSegment
	activeFile             *os.File
	activeSegIdx           int
	cursor                 WALCursor
	report                 WALRecoveryReport
	groupCommits           int64
	syncCount              int64

	cursorMu sync.Mutex
	writerWG sync.WaitGroup
}

// OpenWAL opens or initializes a segmented WAL directory and recovers its durable state.
func OpenWAL(cfg WALConfig) (*WAL, error) {
	cfg, err := cfg.withDefaults()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(cfg.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("create WAL dir: %w", err)
	}
	w := &WAL{
		cfg:               cfg,
		backpressureBytes: int64(float64(cfg.MaxTotalBytes) * cfg.BackpressureRatio),
		frameSizes:        make(map[uint64]int64),
		activeSegIdx:      -1,
		cursor: WALCursor{
			Version: walCursorVersion,
		},
	}
	if w.backpressureBytes <= 0 {
		w.backpressureBytes = 1
	}
	w.cond = sync.NewCond(&w.mu)

	if err := w.loadCursor(); err != nil {
		return nil, err
	}
	if err := w.recoverSegments(); err != nil {
		return nil, err
	}
	if err := w.openActiveSegment(); err != nil {
		return nil, err
	}

	w.writerWG.Add(1)
	go w.runWriter()
	return w, nil
}

func (w *WAL) cursorPath() string {
	return filepath.Join(w.cfg.Dir, walCursorFile)
}

func segmentFileName(id uint64) string {
	return fmt.Sprintf("%s%020d%s", walSegmentPrefix, id, walSegmentSuffix)
}

func parseSegmentID(name string) (uint64, bool) {
	if !strings.HasPrefix(name, walSegmentPrefix) || !strings.HasSuffix(name, walSegmentSuffix) {
		return 0, false
	}
	raw := strings.TrimSuffix(strings.TrimPrefix(name, walSegmentPrefix), walSegmentSuffix)
	if raw == "" {
		return 0, false
	}
	id, err := strconv.ParseUint(raw, 10, 64)
	if err != nil {
		return 0, false
	}
	return id, true
}

func (w *WAL) loadCursor() error {
	data, err := os.ReadFile(w.cursorPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read WAL cursor: %w", err)
	}
	var cursor WALCursor
	if err := json.Unmarshal(data, &cursor); err != nil {
		return fmt.Errorf("%w: invalid cursor JSON: %v", ErrWALCorrupt, err)
	}
	if cursor.Version == 0 {
		cursor.Version = walCursorVersion
	}
	w.cursor = cursor
	if cursor.CommittedSeq > w.nextSeq {
		w.nextSeq = cursor.CommittedSeq
	}
	return nil
}

func (w *WAL) listSegments() ([]walSegment, error) {
	entries, err := os.ReadDir(w.cfg.Dir)
	if err != nil {
		return nil, fmt.Errorf("list WAL dir: %w", err)
	}
	segs := make([]walSegment, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		id, ok := parseSegmentID(entry.Name())
		if !ok {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return nil, fmt.Errorf("stat WAL segment %s: %w", entry.Name(), err)
		}
		segs = append(segs, walSegment{
			id:   id,
			path: filepath.Join(w.cfg.Dir, entry.Name()),
			size: info.Size(),
		})
	}
	sort.Slice(segs, func(i, j int) bool { return segs[i].id < segs[j].id })
	return segs, nil
}

func (w *WAL) recoverSegments() error {
	segs, err := w.listSegments()
	if err != nil {
		return err
	}
	var kept []walSegment
	for i := range segs {
		seg := segs[i]
		isLast := i == len(segs)-1
		w.report.SegmentsScanned++

		validOffset, minSeq, maxSeq, frames, sizes, scanErr := scanSegment(seg.path, w.cfg.SegmentBytes)
		if scanErr != nil {
			w.report.CorruptSegments++
			w.report.CorruptFrames++
			w.report.LastError = scanErr.Error()
			if w.cfg.StrictRecovery || !isLast {
				return fmt.Errorf("%w: segment %d offset %d: %v", ErrWALCorrupt, seg.id, validOffset, scanErr)
			}
			// Truncate only the torn/corrupt tail of the newest segment so prior durable
			// frames remain intact and subsequent appends stay aligned.
			truncated := seg.size - validOffset
			if truncated > 0 {
				if err := truncateAndSync(seg.path, validOffset, w.cfg.SyncFunc); err != nil {
					return fmt.Errorf("truncate corrupt WAL tail %s: %w", seg.path, err)
				}
				w.report.TruncatedBytes += truncated
			}
			seg.size = validOffset
		}

		seg.minSeq = minSeq
		seg.maxSeq = maxSeq
		w.report.FramesRecovered += frames
		if maxSeq > w.nextSeq {
			w.nextSeq = maxSeq
		}

		// Reclaim closed segments that were completely committed before a crash.
		if !isLast && seg.maxSeq > 0 && seg.maxSeq <= w.cursor.CommittedSeq {
			if err := os.Remove(seg.path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("remove committed WAL segment %s: %w", seg.path, err)
			}
			continue
		}
		if !isLast && seg.size == 0 {
			_ = os.Remove(seg.path)
			continue
		}

		for seq, sz := range sizes {
			if seq > w.cursor.CommittedSeq {
				w.frameSizes[seq] = sz
				w.unconsumedBytes += sz
			}
		}
		kept = append(kept, seg)
	}
	w.segments = kept
	return nil
}

func truncateAndSync(path string, offset int64, syncFn func(*os.File) error) error {
	f, err := os.OpenFile(path, os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	if err := f.Truncate(offset); err != nil {
		_ = f.Close()
		return err
	}
	if err := syncFn(f); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func scanSegment(path string, maxSegBytes int64) (validOffset int64, minSeq, maxSeq uint64, frames int, sizes map[uint64]int64, scanErr error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, 0, 0, 0, nil, err
	}
	defer f.Close()

	sizes = make(map[uint64]int64)
	var header [walFrameHeaderBytes]byte
	for {
		_, err := io.ReadFull(f, header[:])
		if errors.Is(err, io.EOF) {
			return validOffset, minSeq, maxSeq, frames, sizes, nil
		}
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return validOffset, minSeq, maxSeq, frames, sizes, errors.New("truncated frame header")
		}
		if err != nil {
			return validOffset, minSeq, maxSeq, frames, sizes, err
		}

		payloadLen := binary.BigEndian.Uint32(header[0:4])
		storedCRC := binary.BigEndian.Uint32(header[4:8])
		seq := binary.BigEndian.Uint64(header[8:16])

		if payloadLen == 0 || int64(payloadLen) > maxSegBytes {
			return validOffset, minSeq, maxSeq, frames, sizes, fmt.Errorf("invalid frame length %d", payloadLen)
		}
		payload := make([]byte, payloadLen)
		if _, err := io.ReadFull(f, payload); err != nil {
			return validOffset, minSeq, maxSeq, frames, sizes, fmt.Errorf("truncated frame payload: %w", err)
		}
		if gotCRC := frameCRC(header[8:16], payload); gotCRC != storedCRC {
			return validOffset, minSeq, maxSeq, frames, sizes, fmt.Errorf("CRC32C mismatch seq=%d want=%08x got=%08x", seq, storedCRC, gotCRC)
		}
		var body walFramePayload
		if err := json.Unmarshal(payload, &body); err != nil {
			return validOffset, minSeq, maxSeq, frames, sizes, fmt.Errorf("invalid frame JSON seq=%d: %w", seq, err)
		}
		frameBytes := int64(walFrameHeaderBytes) + int64(payloadLen)
		validOffset += frameBytes
		frames++
		if minSeq == 0 || seq < minSeq {
			minSeq = seq
		}
		if seq > maxSeq {
			maxSeq = seq
		}
		sizes[seq] = frameBytes
	}
}

func frameCRC(seqBytes, payload []byte) uint32 {
	h := crc32.New(walCRC32CTable)
	_, _ = h.Write(seqBytes)
	_, _ = h.Write(payload)
	return h.Sum32()
}

func encodeFrame(seq uint64, payload []byte) []byte {
	buf := make([]byte, walFrameHeaderBytes+len(payload))
	binary.BigEndian.PutUint32(buf[0:4], uint32(len(payload)))
	binary.BigEndian.PutUint64(buf[8:16], seq)
	crc := frameCRC(buf[8:16], payload)
	binary.BigEndian.PutUint32(buf[4:8], crc)
	copy(buf[walFrameHeaderBytes:], payload)
	return buf
}

func (w *WAL) openActiveSegment() error {
	var segID uint64
	if len(w.segments) > 0 {
		last := w.segments[len(w.segments)-1]
		f, err := os.OpenFile(last.path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
		if err != nil {
			return fmt.Errorf("open active WAL segment %s: %w", last.path, err)
		}
		w.activeFile = f
		w.activeSegIdx = len(w.segments) - 1
		return nil
	}
	segID = 1
	return w.createSegmentLocked(segID)
}

func (w *WAL) createSegmentLocked(id uint64) error {
	path := filepath.Join(w.cfg.Dir, segmentFileName(id))
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("create WAL segment %s: %w", path, err)
	}
	w.segments = append(w.segments, walSegment{id: id, path: path})
	w.activeFile = f
	w.activeSegIdx = len(w.segments) - 1
	return nil
}

func (w *WAL) rotateSegmentLocked() error {
	var nextID uint64 = 1
	if len(w.segments) > 0 {
		nextID = w.segments[len(w.segments)-1].id + 1
	}
	old := w.activeFile
	if err := w.createSegmentLocked(nextID); err != nil {
		return err
	}
	if old != nil {
		_ = old.Close()
	}
	_ = syncDir(w.cfg.Dir)
	return nil
}

// Append durably appends one batch frame via group commit and returns its monotonic sequence ID.
// It returns ErrWALBackpressure when unconsumed bytes reach >= BackpressureRatio * MaxTotalBytes.
func (w *WAL) Append(ctx context.Context, items []EventItem) (uint64, error) {
	if len(items) == 0 {
		return 0, nil
	}
	payload, err := json.Marshal(walFramePayload{Items: items})
	if err != nil {
		return 0, fmt.Errorf("marshal WAL frame: %w", err)
	}
	frameSize := int64(walFrameHeaderBytes) + int64(len(payload))
	if frameSize > w.cfg.SegmentBytes {
		return 0, ErrFrameTooLarge
	}

	req := &appendRequest{
		payload:   payload,
		frameSize: frameSize,
		done:      make(chan appendResult, 1),
	}

	w.mu.Lock()
	if w.closed || w.closing {
		w.mu.Unlock()
		return 0, ErrWALClosed
	}
	if w.unconsumedBytes >= w.backpressureBytes || w.unconsumedBytes+w.pendingBytes+frameSize > w.cfg.MaxTotalBytes {
		w.backpressureRejections++
		w.mu.Unlock()
		return 0, ErrWALBackpressure
	}
	w.pendingBytes += frameSize
	w.queue = append(w.queue, req)
	w.cond.Signal()
	w.mu.Unlock()

	select {
	case res := <-req.done:
		return res.seq, res.err
	case <-ctx.Done():
		w.mu.Lock()
		if !req.started {
			req.cancelled = true
			w.mu.Unlock()
			return 0, ctx.Err()
		}
		w.mu.Unlock()
		// Request was already picked up by the group-commit writer; wait for its outcome
		// so we never falsely report cancellation for a durably committed frame.
		res := <-req.done
		return res.seq, res.err
	}
}

func (w *WAL) runWriter() {
	defer w.writerWG.Done()
	for {
		batch := w.collectGroup()
		if len(batch) == 0 {
			w.mu.Lock()
			done := w.closing && len(w.queue) == 0
			w.mu.Unlock()
			if done {
				return
			}
			continue
		}
		w.commitGroup(batch)
	}
}

func (w *WAL) collectGroup() []*appendRequest {
	w.mu.Lock()
	defer w.mu.Unlock()

	for len(w.queue) == 0 && !w.closing {
		w.cond.Wait()
	}
	if len(w.queue) == 0 {
		return nil
	}

	deadline := time.Now().Add(w.cfg.FlushInterval)
	var timer *time.Timer
	for len(w.queue) < w.cfg.FlushBatchCount && !w.closing && !w.flushRequested {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			break
		}
		if timer == nil {
			timer = time.AfterFunc(remaining, func() {
				w.mu.Lock()
				w.cond.Broadcast()
				w.mu.Unlock()
			})
		}
		w.cond.Wait()
		if time.Now().After(deadline) {
			break
		}
	}
	if timer != nil {
		timer.Stop()
	}
	w.flushRequested = false

	n := len(w.queue)
	if n > w.cfg.FlushBatchCount {
		n = w.cfg.FlushBatchCount
	}
	batch := make([]*appendRequest, n)
	copy(batch, w.queue[:n])
	w.queue = w.queue[n:]
	for _, req := range batch {
		if !req.cancelled {
			req.started = true
		}
	}
	return batch
}

func (w *WAL) commitGroup(batch []*appendRequest) {
	live := make([]*appendRequest, 0, len(batch))
	var cancelledBytes int64
	for _, req := range batch {
		if req.cancelled {
			cancelledBytes += req.frameSize
			req.done <- appendResult{err: context.Canceled}
			continue
		}
		live = append(live, req)
	}
	if cancelledBytes > 0 {
		w.mu.Lock()
		w.pendingBytes -= cancelledBytes
		w.mu.Unlock()
	}
	if len(live) == 0 {
		return
	}

	w.mu.Lock()
	var writeErr error
	var suffixBytes int64
	type writtenMeta struct {
		req  *appendRequest
		seq  uint64
		size int64
	}
	var pending []writtenMeta
	var committed []writtenMeta
	var uncommitted []*appendRequest

	// Track rollback offset for the current active segment only. Once a
	// pre-rotation segment is fsynced, its frames are durably committed and must
	// never be rolled back or have their seq IDs reused.
	origFile := w.activeFile
	origSize := w.segments[w.activeSegIdx].size
	curSeq := w.nextSeq

	commitPrefixLocked := func() {
		if len(pending) == 0 {
			return
		}
		w.nextSeq = curSeq
		w.pendingBytes -= suffixBytes
		for _, meta := range pending {
			w.frameSizes[meta.seq] = meta.size
			w.unconsumedBytes += meta.size
		}
		w.groupCommits++
		committed = append(committed, pending...)
		pending = pending[:0]
		suffixBytes = 0
	}

	for i, req := range live {
		seg := &w.segments[w.activeSegIdx]
		if seg.size > 0 && seg.size+req.frameSize > w.cfg.SegmentBytes {
			if len(pending) > 0 {
				if err := w.cfg.SyncFunc(w.activeFile); err != nil {
					writeErr = fmt.Errorf("sync WAL segment before rotate: %w", err)
					uncommitted = live[i-len(pending):]
					break
				}
				w.syncCount++
				commitPrefixLocked()
				origSize = w.segments[w.activeSegIdx].size
			}
			if err := w.rotateSegmentLocked(); err != nil {
				writeErr = err
				uncommitted = live[i:]
				break
			}
			origFile = w.activeFile
			origSize = 0
			seg = &w.segments[w.activeSegIdx]
		}
		curSeq++
		encoded := encodeFrame(curSeq, req.payload)
		if _, err := w.activeFile.Write(encoded); err != nil {
			writeErr = fmt.Errorf("write WAL frame seq=%d: %w", curSeq, err)
			uncommitted = live[i-len(pending):]
			break
		}
		if seg.minSeq == 0 {
			seg.minSeq = curSeq
		}
		seg.maxSeq = curSeq
		seg.size += req.frameSize
		suffixBytes += req.frameSize
		pending = append(pending, writtenMeta{req: req, seq: curSeq, size: req.frameSize})
	}
	if writeErr == nil && len(pending) > 0 {
		if err := w.cfg.SyncFunc(w.activeFile); err != nil {
			writeErr = fmt.Errorf("sync WAL segment: %w", err)
			uncommitted = live[len(live)-len(pending):]
		} else {
			w.syncCount++
			commitPrefixLocked()
		}
	}
	if writeErr != nil {
		// Roll back only the uncommitted suffix written to the current active segment.
		if origFile != nil && origFile == w.activeFile {
			_ = origFile.Truncate(origSize)
			_, _ = origFile.Seek(origSize, io.SeekEnd)
			w.segments[w.activeSegIdx].size = origSize
			if origSize == 0 {
				w.segments[w.activeSegIdx].minSeq = 0
				w.segments[w.activeSegIdx].maxSeq = 0
			} else {
				w.segments[w.activeSegIdx].maxSeq = w.nextSeq
			}
		}
		var failedBytes int64
		for _, req := range uncommitted {
			failedBytes += req.frameSize
		}
		w.pendingBytes -= failedBytes
		w.mu.Unlock()

		for _, meta := range committed {
			meta.req.done <- appendResult{seq: meta.seq}
		}
		for _, req := range uncommitted {
			req.done <- appendResult{err: writeErr}
		}
		return
	}
	w.mu.Unlock()

	for _, meta := range committed {
		meta.req.done <- appendResult{seq: meta.seq}
	}
}

// Flush forces an immediate group-commit flush of all currently queued append requests.
func (w *WAL) Flush() error {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return ErrWALClosed
	}
	w.flushRequested = true
	w.cond.Broadcast()
	w.mu.Unlock()
	return nil
}

// Cursor returns a snapshot copy of the current committed cursor.
func (w *WAL) Cursor() WALCursor {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.cursor.clone()
}

// SaveCursor atomically persists the cursor (write temp -> sync -> rename -> dir sync),
// never allowing CommittedSeq to regress, and reclaims fully committed closed segments.
func (w *WAL) SaveCursor(cursor WALCursor) error {
	w.cursorMu.Lock()
	defer w.cursorMu.Unlock()

	w.mu.Lock()
	if cursor.CommittedSeq < w.cursor.CommittedSeq {
		cursor.CommittedSeq = w.cursor.CommittedSeq
	}
	if cursor.Version == 0 {
		cursor.Version = walCursorVersion
	}
	cursor.UpdatedAtUnixMilli = time.Now().UTC().UnixMilli()
	snapshot := cursor.clone()
	w.mu.Unlock()

	data, err := json.Marshal(snapshot)
	if err != nil {
		return fmt.Errorf("marshal WAL cursor: %w", err)
	}
	tmpPath := w.cursorPath() + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("open temp WAL cursor: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("write temp WAL cursor: %w", err)
	}
	if err := w.cfg.SyncFunc(f); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("sync temp WAL cursor: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close temp WAL cursor: %w", err)
	}
	if err := os.Rename(tmpPath, w.cursorPath()); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("rename WAL cursor: %w", err)
	}
	_ = syncDir(w.cfg.Dir)

	var toRemove []string
	w.mu.Lock()
	prevCommitted := w.cursor.CommittedSeq
	w.cursor = snapshot
	if snapshot.CommittedSeq > prevCommitted {
		for seq, sz := range w.frameSizes {
			if seq <= snapshot.CommittedSeq {
				w.unconsumedBytes -= sz
				delete(w.frameSizes, seq)
			}
		}
		if w.unconsumedBytes < 0 {
			w.unconsumedBytes = 0
		}
	}
	// Delete closed (non-active) segments whose maxSeq is durably committed.
	kept := make([]walSegment, 0, len(w.segments))
	newActiveIdx := w.activeSegIdx
	for i, seg := range w.segments {
		if i != w.activeSegIdx && seg.maxSeq > 0 && seg.maxSeq <= snapshot.CommittedSeq {
			toRemove = append(toRemove, seg.path)
			if i < w.activeSegIdx {
				newActiveIdx--
			}
			continue
		}
		kept = append(kept, seg)
	}
	w.segments = kept
	w.activeSegIdx = newActiveIdx
	w.mu.Unlock()

	for _, path := range toRemove {
		_ = os.Remove(path)
	}
	if len(toRemove) > 0 {
		_ = syncDir(w.cfg.Dir)
	}
	return nil
}

// Replay reads all frames with Seq > afterSeq in ascending sequence order.
// If a corrupt or truncated frame is encountered, Replay stops at the boundary
// and returns an error wrapping ErrWALCorrupt after invoking fn for all prior valid frames.
func (w *WAL) Replay(afterSeq uint64, fn func(WALFrame) error) (int, error) {
	w.mu.Lock()
	segs := make([]walSegment, len(w.segments))
	copy(segs, w.segments)
	w.mu.Unlock()

	count := 0
	var header [walFrameHeaderBytes]byte
	for _, seg := range segs {
		f, err := os.Open(seg.path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return count, fmt.Errorf("open WAL segment %s for replay: %w", seg.path, err)
		}
		for {
			_, err := io.ReadFull(f, header[:])
			if errors.Is(err, io.EOF) {
				break
			}
			if errors.Is(err, io.ErrUnexpectedEOF) {
				_ = f.Close()
				return count, fmt.Errorf("%w: truncated header in %s", ErrWALCorrupt, seg.path)
			}
			if err != nil {
				_ = f.Close()
				return count, fmt.Errorf("read WAL header %s: %w", seg.path, err)
			}
			payloadLen := binary.BigEndian.Uint32(header[0:4])
			storedCRC := binary.BigEndian.Uint32(header[4:8])
			seq := binary.BigEndian.Uint64(header[8:16])
			if payloadLen == 0 || int64(payloadLen) > w.cfg.SegmentBytes {
				_ = f.Close()
				return count, fmt.Errorf("%w: invalid frame length %d in %s", ErrWALCorrupt, payloadLen, seg.path)
			}
			payload := make([]byte, payloadLen)
			if _, err := io.ReadFull(f, payload); err != nil {
				_ = f.Close()
				return count, fmt.Errorf("%w: truncated payload in %s: %v", ErrWALCorrupt, seg.path, err)
			}
			if gotCRC := frameCRC(header[8:16], payload); gotCRC != storedCRC {
				_ = f.Close()
				return count, fmt.Errorf("%w: CRC32C mismatch seq=%d in %s", ErrWALCorrupt, seq, seg.path)
			}
			if seq <= afterSeq {
				continue
			}
			var body walFramePayload
			if err := json.Unmarshal(payload, &body); err != nil {
				_ = f.Close()
				return count, fmt.Errorf("%w: invalid JSON seq=%d in %s: %v", ErrWALCorrupt, seq, seg.path, err)
			}
			if err := fn(WALFrame{Seq: seq, Items: body.Items}); err != nil {
				_ = f.Close()
				return count, err
			}
			count++
		}
		_ = f.Close()
	}
	return count, nil
}

// RecoveryReport returns integrity observations recorded during OpenWAL.
func (w *WAL) RecoveryReport() WALRecoveryReport {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.report
}

// Stats returns a snapshot of current WAL usage and durability counters.
func (w *WAL) Stats() WALStats {
	w.mu.Lock()
	defer w.mu.Unlock()
	var totalDisk int64
	for _, seg := range w.segments {
		totalDisk += seg.size
	}
	return WALStats{
		UnconsumedBytes:        w.unconsumedBytes,
		PendingBytes:           w.pendingBytes,
		MaxTotalBytes:          w.cfg.MaxTotalBytes,
		BackpressureBytes:      w.backpressureBytes,
		BackpressureActive:     w.unconsumedBytes >= w.backpressureBytes,
		BackpressureRejections: w.backpressureRejections,
		TotalDiskBytes:         totalDisk,
		SegmentCount:           len(w.segments),
		CommittedSeq:           w.cursor.CommittedSeq,
		NextSeq:                w.nextSeq,
		GroupCommits:           w.groupCommits,
		SyncCount:              w.syncCount,
		CorruptFrames:          w.report.CorruptFrames,
		TruncatedBytes:         w.report.TruncatedBytes,
	}
}

// Close flushes all pending group-commit appends and closes the active WAL segment.
func (w *WAL) Close() error {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return nil
	}
	w.closing = true
	w.cond.Broadcast()
	w.mu.Unlock()

	w.writerWG.Wait()

	w.mu.Lock()
	w.closed = true
	file := w.activeFile
	w.activeFile = nil
	w.mu.Unlock()

	if file != nil {
		_ = w.cfg.SyncFunc(file)
		return file.Close()
	}
	return nil
}

// HashEventIDs returns a deterministic SHA-256 hex digest over the ordered EventID slice.
func HashEventIDs(items []EventItem) string {
	h := sha256.New()
	for _, item := range items {
		_, _ = h.Write([]byte(item.EventID))
		_, _ = h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = d.Sync()
	_ = d.Close()
	return err
}
