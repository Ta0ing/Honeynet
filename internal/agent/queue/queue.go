package queue

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/honeynet/honeynet/internal/agent/protocol"
)

const maxPendingEvents = protocol.QueueCapacity

var ErrFull = errors.New("durable event queue is full")

// Stats describes the committed pending queue. Bytes counts the JSON array on
// disk, except that an empty queue counts as zero. Rejected counts only Add
// calls refused at capacity since Open. WriteFailed tracks outstanding failures
// of the pending and dead-letter files independently of readiness probes.
type Stats struct {
	Pending     int
	Bytes       int64
	High        bool
	Rejected    uint64
	WriteFailed bool
}

type Queue struct {
	mu             sync.Mutex
	path           string
	deadLetterPath string
	deadLetters    map[string][]int64 // JSONL offsets by ID, never proof of a match
	deadLetterInfo os.FileInfo
	events         []protocol.Event
	notify         chan struct{}

	pendingBytes          int64
	high                  bool
	rejected              uint64
	pendingWriteFailed    bool
	deadLetterWriteFailed bool
	segmented             *segmentedLog
}

// DeadLetterRequest identifies an event that exceeded a single-event upload
// limit or was permanently rejected by the server.
type DeadLetterRequest struct {
	EventID string
	Reason  string
}

// DeadLetterRecord preserves the complete forensic event together with the
// rejection reason and the time the Agent stopped retrying it.
type DeadLetterRecord struct {
	Event      protocol.Event `json:"event"`
	Reason     string         `json:"reason"`
	RejectedAt time.Time      `json:"rejected_at"`
}

func Open(path string) (*Queue, error) {
	// If this directory already contains a segmented queue cursor, reopen in
	// segmented mode so migrated evidence is never overlooked.
	if _, err := os.Stat(filepath.Join(filepath.Dir(path), "cursor.bin")); err == nil {
		return OpenSegmented(path)
	}
	q := &Queue{
		path:           path,
		deadLetterPath: filepath.Join(filepath.Dir(path), "dead-letter-events.jsonl"),
		notify:         make(chan struct{}, 1),
	}
	size, err := q.loadPending()
	if err != nil {
		return nil, err
	}
	if file, err := os.Open(q.deadLetterPath); err == nil {
		defer file.Close()
		if err := q.indexDeadLetters(file); err != nil {
			return nil, fmt.Errorf("read dead-letter events: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("open dead-letter events: %w", err)
	}
	q.high = q.hasHighMarker()
	q.updateWatermarkLocked(size)
	return q, nil
}

func (q *Queue) loadPending() (int64, error) {
	file, err := os.Open(q.path)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return 0, err
	}
	if !info.Mode().IsRegular() {
		return 0, fmt.Errorf("invalid pending queue path %s", q.path)
	}
	if info.Size() == 0 {
		return 0, nil
	}
	// Rounding a payload number to float64 can make two distinct events
	// identical after a restart.
	decoder := json.NewDecoder(file)
	decoder.UseNumber()
	if err := decoder.Decode(&q.events); err != nil {
		return 0, err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return 0, errors.New("unexpected data after pending event queue")
	}
	return info.Size(), nil
}

func (q *Queue) Add(event protocol.Event) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if event.EventID == "" {
		event.EventID = uuid.NewString()
	}
	if len(q.events) >= maxPendingEvents {
		// Never discard an unacknowledged forensic event silently. Backpressure
		// is preferable to corrupting the evidence trail; the caller logs this
		// condition and the node exposes queue depth in heartbeats.
		q.rejected++
		return ErrFull
	}
	if q.segmented != nil {
		err := q.segmented.appendFrame(event, false)
		if errors.Is(err, ErrFull) {
			q.rejected++
			return ErrFull
		}
		if errors.Is(err, ErrFrameTooLarge) {
			return err
		}
		q.pendingWriteFailed = err != nil
		if err != nil {
			return err
		}
		q.events = append(q.events, event)
		q.updateSegmentedWatermarkLocked()
		select {
		case q.notify <- struct{}{}:
		default:
		}
		return nil
	}
	next := append(append([]protocol.Event(nil), q.events...), event)
	if err := q.persistEventsLocked(next); err != nil {
		return err
	}
	select {
	case q.notify <- struct{}{}:
	default:
	}
	return nil
}

func (q *Queue) Batch(limit int) []protocol.Event {
	q.mu.Lock()
	defer q.mu.Unlock()
	if limit <= 0 || limit > len(q.events) {
		limit = len(q.events)
	}
	return append([]protocol.Event(nil), q.events[:limit]...)
}

func (q *Queue) Ack(ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	// A later, unsent copy of an event ID is not covered by this response.
	remaining := make(map[string]int, len(ids))
	for _, id := range ids {
		remaining[id]++
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.segmented != nil {
		changed, err := q.segmented.ackIDs(ids)
		if !changed {
			return nil
		}
		q.pendingWriteFailed = err != nil
		if err != nil {
			return err
		}
		q.events = q.segmented.liveEvents()
		q.updateSegmentedWatermarkLocked()
		return nil
	}
	kept := make([]protocol.Event, 0, len(q.events))
	for _, event := range q.events {
		if remaining[event.EventID] > 0 {
			remaining[event.EventID]--
			continue
		}
		kept = append(kept, event)
	}
	if len(kept) == len(q.events) {
		return nil
	}
	return q.persistEventsLocked(kept)
}

// MoveToDeadLetter first appends and fsyncs complete events to a mode-0600
// JSONL file. Only after that durable write succeeds are those events removed
// from the pending queue. An identical event is not appended again after a
// crash between these two operations. A reused ID alone is not a match.
func (q *Queue) MoveToDeadLetter(requests []DeadLetterRequest) ([]DeadLetterRecord, error) {
	if len(requests) == 0 {
		return nil, nil
	}
	reasons := make(map[string]string, len(requests))
	for _, request := range requests {
		if request.EventID != "" {
			reasons[request.EventID] = request.Reason
		}
	}
	if len(reasons) == 0 {
		return nil, nil
	}

	q.mu.Lock()
	defer q.mu.Unlock()
	if q.segmented != nil {
		return q.segmentedMoveToDeadLetterLocked(requests)
	}
	moved := make([]DeadLetterRecord, 0, len(reasons))
	remove := make(map[string]struct{}, len(reasons))
	for _, event := range q.events {
		reason, rejected := reasons[event.EventID]
		if !rejected {
			continue
		}
		if _, duplicate := remove[event.EventID]; duplicate {
			continue
		}
		record := DeadLetterRecord{Event: event, Reason: reason, RejectedAt: time.Now().UTC()}
		moved = append(moved, record)
		remove[event.EventID] = struct{}{}
	}
	if len(moved) == 0 {
		return nil, nil
	}
	err := q.appendDeadLettersLocked(moved)
	q.deadLetterWriteFailed = err != nil
	if err != nil {
		return nil, err
	}
	kept := make([]protocol.Event, 0, len(q.events)-len(moved))
	for _, event := range q.events {
		if _, rejected := remove[event.EventID]; rejected {
			delete(remove, event.EventID)
			continue
		}
		kept = append(kept, event)
	}
	if err := q.persistEventsLocked(kept); err != nil {
		return nil, err
	}
	return moved, nil
}

// Stats takes a consistent snapshot without re-encoding events or reading disk.
func (q *Queue) Stats() Stats {
	q.mu.Lock()
	defer q.mu.Unlock()
	return Stats{
		Pending:     len(q.events),
		Bytes:       q.pendingBytes,
		High:        q.high,
		Rejected:    q.rejected,
		WriteFailed: q.pendingWriteFailed || q.deadLetterWriteFailed,
	}
}

func (q *Queue) Len() int                { q.mu.Lock(); defer q.mu.Unlock(); return len(q.events) }
func (q *Queue) Notify() <-chan struct{} { return q.notify }
func (q *Queue) DeadLetterPath() string  { return q.deadLetterPath }

// CheckReady exercises the same staging file, sync and rename as an enqueue.
// The probe never replaces the pending queue or generates an event.
func (q *Queue) CheckReady() error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.segmented != nil {
		return q.segmented.checkReady()
	}
	if len(q.events) >= maxPendingEvents {
		return ErrFull
	}
	info, err := os.Stat(q.path)
	if err != nil && (!errors.Is(err, os.ErrNotExist) || len(q.events) != 0) {
		return err
	}
	if info != nil && !info.Mode().IsRegular() {
		return fmt.Errorf("invalid pending queue path %s", q.path)
	}
	probe := q.path + ".check-" + uuid.NewString()
	if err := q.writeLocked(probe, []byte("[]")); err != nil {
		return err
	}
	defer os.Remove(probe)
	data, err := os.ReadFile(probe)
	if err != nil {
		return err
	}
	if string(data) != "[]" {
		return errors.New("queue write verification failed")
	}
	return nil
}

func (q *Queue) persistEventsLocked(events []protocol.Event) error {
	data, err := json.Marshal(events)
	if err == nil {
		err = q.writeLocked(q.path, data)
	}
	q.pendingWriteFailed = err != nil
	if err != nil {
		return err
	}
	q.events = events
	q.updateWatermarkLocked(int64(len(data)))
	return nil
}

// An empty marker preserves hysteresis across restarts in the intermediate
// band. It is only a hint: failures must never prevent committing evidence or
// turn a successful commit into a retry. The queue itself remains a JSON array.
func (q *Queue) hasHighMarker() bool {
	info, err := os.Lstat(q.path + ".high")
	return err == nil && info.Mode().IsRegular() && info.Size() == 0
}

func (q *Queue) updateWatermarkLocked(size int64) {
	q.pendingBytes = size
	if len(q.events) == 0 {
		q.pendingBytes = 0
	}
	high := protocol.QueueHigh(len(q.events), q.pendingBytes, q.high)
	if high == q.high {
		return
	}
	q.high = high
	if high {
		if marker, err := os.OpenFile(q.path+".high", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600); err == nil {
			_ = marker.Close()
		}
	} else if q.hasHighMarker() {
		_ = os.Remove(q.path + ".high")
	}
}

func (q *Queue) writeLocked(target string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(q.path), 0700); err != nil {
		return err
	}
	tmp := q.path + ".tmp"
	file, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := file.Write(data); err != nil {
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
	return os.Rename(tmp, target)
}

func (q *Queue) appendDeadLettersLocked(records []DeadLetterRecord) (err error) {
	if err := os.MkdirAll(filepath.Dir(q.deadLetterPath), 0700); err != nil {
		return err
	}
	file, err := os.OpenFile(q.deadLetterPath, os.O_CREATE|os.O_APPEND|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer func() {
		err = errors.Join(err, file.Close())
		if err != nil {
			// Even a failed write or sync may have left complete records.
			q.deadLetterInfo = nil
		}
	}()
	if err := q.indexDeadLetters(file); err != nil {
		return err
	}
	if err := file.Chmod(0600); err != nil {
		return err
	}
	size := q.deadLetterInfo.Size()
	var payload bytes.Buffer
	for _, record := range records {
		data, err := json.Marshal(record)
		if err != nil {
			return err
		}
		id := record.Event.EventID
		if offsets := q.deadLetters[id]; len(offsets) > 0 {
			found, err := matchesDeadLetter(file, size, offsets, data)
			if err != nil {
				return err
			}
			if found {
				continue
			}
		}
		if size > 0 && payload.Len() == 0 {
			var last [1]byte
			if _, err := file.ReadAt(last[:], size-1); err != nil {
				return err
			}
			if last[0] != '\n' {
				payload.WriteByte('\n')
			}
		}
		q.deadLetters[id] = append(q.deadLetters[id], size+int64(payload.Len()))
		payload.Write(data)
		payload.WriteByte('\n')
	}
	expectedSize := size + int64(payload.Len())
	if _, err := io.Copy(file, &payload); err != nil {
		return err
	}
	// A retry may have found complete lines left by an unconfirmed sync.
	// Confirm durability even when there is nothing new to append.
	if err := file.Sync(); err != nil {
		return err
	}
	current, err := os.Stat(q.deadLetterPath)
	if err != nil {
		return err
	}
	if !os.SameFile(q.deadLetterInfo, current) || current.Size() != expectedSize {
		return errors.New("dead-letter file changed during append")
	}
	q.deadLetterInfo = current
	return nil
}

// Compare the JSON event values, excluding the rejection reason and time.
// A restart can turn nested structs into maps and reorder their keys. Retain
// exact numbers and all fields, including ones unknown to this Agent.
func matchesDeadLetter(file io.ReaderAt, size int64, offsets []int64, data []byte) (bool, error) {
	readEvent := func(r io.Reader) (map[string]any, error) {
		var record struct {
			Event map[string]any `json:"event"`
		}
		decoder := json.NewDecoder(r)
		decoder.UseNumber()
		err := decoder.Decode(&record)
		return record.Event, err
	}
	want, err := readEvent(bytes.NewReader(data))
	if err != nil {
		return false, err
	}
	for _, offset := range offsets {
		got, err := readEvent(io.NewSectionReader(file, offset, size-offset))
		if err != nil {
			return false, err
		}
		if reflect.DeepEqual(got, want) {
			return true, nil
		}
	}
	return false, nil
}

// Reuse offsets only while the same archive is intact. Scan just IDs at
// startup, then read complete records only when their IDs actually recur.
func (q *Queue) indexDeadLetters(file *os.File) error {
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("invalid dead-letter path %s", q.deadLetterPath)
	}
	if old := q.deadLetterInfo; old != nil && os.SameFile(old, info) &&
		old.Size() == info.Size() && old.ModTime().Equal(info.ModTime()) {
		return nil
	}
	index := make(map[string][]int64)
	reader := bufio.NewReader(io.NewSectionReader(file, 0, info.Size()))
	var offset int64
	for {
		// Oversized events have no fixed JSONL line limit. Ignore torn lines.
		line, err := reader.ReadBytes('\n')
		var record struct {
			Event struct {
				EventID string `json:"event_id"`
			} `json:"event"`
		}
		if json.Unmarshal(line, &record) == nil && record.Event.EventID != "" {
			id := record.Event.EventID
			index[id] = append(index[id], offset)
		}
		offset += int64(len(line))
		if errors.Is(err, io.EOF) {
			q.deadLetters, q.deadLetterInfo = index, info
			return nil
		}
		if err != nil {
			return err
		}
	}
}
