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
	deadLetterIDs  map[string]struct{}
	events         []protocol.Event
	notify         chan struct{}

	pendingBytes          int64
	high                  bool
	rejected              uint64
	pendingWriteFailed    bool
	deadLetterWriteFailed bool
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
	q := &Queue{
		path:           path,
		deadLetterPath: filepath.Join(filepath.Dir(path), "dead-letter-events.jsonl"),
		deadLetterIDs:  make(map[string]struct{}),
		notify:         make(chan struct{}, 1),
	}
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if len(data) > 0 {
		if err := json.Unmarshal(data, &q.events); err != nil {
			return nil, err
		}
	}
	if err := q.loadDeadLetterIDs(); err != nil {
		return nil, fmt.Errorf("read dead-letter events: %w", err)
	}
	q.high = q.hasHighMarker()
	q.updateWatermarkLocked(len(data))
	return q, nil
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
// from the pending queue. Valid records already present in the JSONL file are
// not appended again after a crash between these two operations.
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
	moved := make([]DeadLetterRecord, 0, len(reasons))
	toAppend := make([]DeadLetterRecord, 0, len(reasons))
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
		if _, exists := q.deadLetterIDs[event.EventID]; !exists {
			toAppend = append(toAppend, record)
		}
	}
	if len(moved) == 0 {
		return nil, nil
	}
	if len(toAppend) > 0 {
		err := q.appendDeadLettersLocked(toAppend)
		q.deadLetterWriteFailed = err != nil
		if err != nil {
			return nil, err
		}
		for _, record := range toAppend {
			q.deadLetterIDs[record.Event.EventID] = struct{}{}
		}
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
	q.updateWatermarkLocked(len(data))
	return nil
}

// An empty marker preserves hysteresis across restarts in the intermediate
// band. It is only a hint: failures must never prevent committing evidence or
// turn a successful commit into a retry. The queue itself remains a JSON array.
func (q *Queue) hasHighMarker() bool {
	info, err := os.Lstat(q.path + ".high")
	return err == nil && info.Mode().IsRegular() && info.Size() == 0
}

func (q *Queue) updateWatermarkLocked(size int) {
	q.pendingBytes = int64(size)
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

func (q *Queue) appendDeadLettersLocked(records []DeadLetterRecord) error {
	if err := os.MkdirAll(filepath.Dir(q.deadLetterPath), 0700); err != nil {
		return err
	}
	needsSeparator := false
	if existing, err := os.Open(q.deadLetterPath); err == nil {
		if info, statErr := existing.Stat(); statErr != nil {
			_ = existing.Close()
			return statErr
		} else if info.Size() > 0 {
			last := []byte{0}
			if _, readErr := existing.ReadAt(last, info.Size()-1); readErr != nil {
				_ = existing.Close()
				return readErr
			}
			needsSeparator = last[0] != '\n'
		}
		if err := existing.Close(); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	var payload bytes.Buffer
	if needsSeparator {
		payload.WriteByte('\n')
	}
	encoder := json.NewEncoder(&payload)
	for _, record := range records {
		if err := encoder.Encode(record); err != nil {
			return err
		}
	}
	file, err := os.OpenFile(q.deadLetterPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := io.Copy(file, &payload); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}

func (q *Queue) loadDeadLetterIDs() error {
	file, err := os.Open(q.deadLetterPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer file.Close()
	// Oversized events have no fixed JSONL line limit. Decode only the ID
	// so reopening the queue doesn't also materialize the full payload.
	reader := bufio.NewReader(file)
	for {
		line, err := reader.ReadBytes('\n')
		var record struct {
			Event struct {
				EventID string `json:"event_id"`
			} `json:"event"`
		}
		// A power loss can leave one partial JSONL line. Keep the pending event
		// retryable and ignore only that malformed dead-letter fragment.
		if json.Unmarshal(line, &record) == nil && record.Event.EventID != "" {
			q.deadLetterIDs[record.Event.EventID] = struct{}{}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}
