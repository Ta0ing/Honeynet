package queue

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

func TestQueuePersistsUntilAck(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.json")
	q, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = q.Add(protocol.Event{EventID: "event-1", EventType: "web.request"}); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if reopened.Len() != 1 || reopened.Batch(1)[0].EventID != "event-1" {
		t.Fatalf("reopened queue = %#v", reopened.Batch(10))
	}
	if err = reopened.Ack([]string{"event-1"}); err != nil {
		t.Fatal(err)
	}
	again, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if again.Len() != 0 {
		t.Fatalf("queue length after ack = %d", again.Len())
	}
}

func TestOpenRejectsTrailingPendingData(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.json")
	for _, data := range []string{`[] [{"event_id":"trailing"}]`, `[] !`} {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(path); err == nil {
			t.Fatalf("accepted pending data %q", data)
		}
	}
}

func TestQueueFullPreservesOldestUnacknowledgedEvents(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.json")
	q, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	q.events = make([]protocol.Event, maxPendingEvents)
	for index := range q.events {
		q.events[index] = protocol.Event{EventID: "pending"}
	}
	if err := q.Add(protocol.Event{EventID: "new-event", EventType: "web.request"}); err != ErrFull {
		t.Fatalf("Add error = %v, want ErrFull", err)
	}
	if err := q.CheckReady(); !errors.Is(err, ErrFull) {
		t.Fatalf("full queue reported ready: %v", err)
	}
	if q.Len() != maxPendingEvents || q.Batch(1)[0].EventID != "pending" {
		t.Fatalf("full queue mutated existing evidence")
	}
}

func TestCheckReadyVerifiesPersistenceWithoutChangingEvidence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.json")
	q, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := q.CheckReady(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) || q.Len() != 0 || len(q.Notify()) != 0 {
		t.Fatalf("probe created a pending event or queue: %v", err)
	}
	if err := q.Add(protocol.Event{EventID: "kept"}); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := q.CheckReady(); err != nil {
		t.Fatal(err)
	}
	files, err := os.ReadDir(filepath.Dir(path))
	if err != nil || len(files) != 1 {
		t.Fatalf("probe left files: %v, %v", files, err)
	}
	if err := os.Mkdir(path+".tmp", 0700); err != nil {
		t.Fatal(err)
	}
	if err := q.CheckReady(); err == nil {
		t.Fatal("probe accepted an unusable queue staging file")
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) || q.Len() != 1 || len(q.Notify()) != 1 {
		t.Fatalf("probe changed pending evidence: %v", err)
	}
}

func TestQueueReopensLargeDeadLettersAroundTornLine(t *testing.T) {
	dir := t.TempDir()
	events := []protocol.Event{
		{EventID: "large", RawPacket: strings.Repeat("X", 5<<20)},
		{EventID: "torn"},
		{EventID: "last"},
	}
	path := filepath.Join(dir, "events.json")
	pending, err := json.Marshal(events)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, pending, 0600); err != nil {
		t.Fatal(err)
	}
	line := func(event protocol.Event) string {
		t.Helper()
		data, err := json.Marshal(DeadLetterRecord{Event: event})
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	data := line(events[0]) + "\n" + `{"event":{"event_id":"torn"` + "\n" + line(events[2])
	if err := os.WriteFile(filepath.Join(dir, "dead-letter-events.jsonl"), []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	q := openStatsQueue(t, path)
	_, err = q.MoveToDeadLetter([]DeadLetterRequest{{EventID: "large"}, {EventID: "torn"}, {EventID: "last"}})
	if err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(q.DeadLetterPath())
	if err != nil {
		t.Fatal(err)
	}
	var added DeadLetterRecord
	tail, ok := bytes.CutPrefix(after, []byte(data+"\n"))
	if !ok || json.Unmarshal(tail, &added) != nil || added.Event.EventID != "torn" || q.Len() != 0 {
		t.Fatal("expected to preserve the existing file and append only the torn event")
	}
}

func TestMoveToDeadLetterPersistsCompleteEventBeforeRemoval(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.json")
	q, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	event := protocol.Event{
		EventID: "event-fatal", EventType: "web.request", RawPacket: "GET /secret HTTP/1.1",
		Payload: map[string]any{"path": "/secret", "credential": "evidence"}, Tags: []string{"web"},
	}
	if err := q.Add(event); err != nil {
		t.Fatal(err)
	}
	moved, err := q.MoveToDeadLetter([]DeadLetterRequest{{EventID: event.EventID, Reason: "permanently invalid"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(moved) != 1 || q.Len() != 0 {
		t.Fatalf("moved=%#v pending=%d", moved, q.Len())
	}
	info, err := os.Stat(q.DeadLetterPath())
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("dead-letter mode=%#o, want 0600", info.Mode().Perm())
	}
	file, err := os.Open(q.DeadLetterPath())
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	var record DeadLetterRecord
	if err := json.NewDecoder(file).Decode(&record); err != nil {
		t.Fatal(err)
	}
	if record.Event.EventID != event.EventID || record.Event.RawPacket != event.RawPacket || record.Event.Payload["credential"] != "evidence" || record.Reason != "permanently invalid" || record.RejectedAt.IsZero() {
		t.Fatalf("dead-letter record=%#v", record)
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if reopened.Len() != 0 {
		t.Fatalf("reopened pending=%d", reopened.Len())
	}
}

func TestMoveToDeadLetterFailureKeepsPendingEvent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.json")
	q, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := q.Add(protocol.Event{EventID: "event-kept", EventType: "web.request", Payload: map[string]any{}}); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(q.DeadLetterPath(), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := q.MoveToDeadLetter([]DeadLetterRequest{{EventID: "event-kept", Reason: "fatal"}}); err == nil {
		t.Fatal("expected dead-letter write failure")
	}
	if q.Len() != 1 || q.Batch(1)[0].EventID != "event-kept" {
		t.Fatalf("pending evidence was removed: %#v", q.Batch(10))
	}
	reopened, err := Open(path)
	if err == nil {
		// A directory at the dead-letter path is itself an invalid state; remove
		// it to prove the still-persisted main queue can be reopened.
		t.Fatalf("Open unexpectedly accepted invalid dead-letter path: %#v", reopened)
	}
	if err := os.Remove(q.DeadLetterPath()); err != nil {
		t.Fatal(err)
	}
	reopened, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if reopened.Len() != 1 {
		t.Fatalf("reopened pending=%d", reopened.Len())
	}
}

func TestMoveToDeadLetterDoesNotDuplicateRecordAfterInterruptedRemoval(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "events.json")
	q, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	// Invalid packet bytes become the Unicode replacement character on disk.
	// After decoding, Go emits that character literally instead of as an escape.
	event := protocol.Event{EventID: "event-recovery", EventType: "web.request", RawPacket: "body\xff", Payload: map[string]any{"path": "/"}}
	if err := q.Add(event); err != nil {
		t.Fatal(err)
	}
	// Simulate a process loss after JSONL fsync but before rewriting the main
	// queue: both files contain the same event when the Agent restarts.
	record := DeadLetterRecord{Event: event, Reason: "fatal", RejectedAt: time.Now().UTC()}
	data, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')
	if err := os.WriteFile(filepath.Join(dir, "dead-letter-events.jsonl"), data, 0600); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.MoveToDeadLetter([]DeadLetterRequest{{EventID: event.EventID, Reason: "fatal"}}); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(reopened.DeadLetterPath())
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	lines := 0
	for scanner.Scan() {
		if len(scanner.Bytes()) > 0 {
			lines++
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	if lines != 1 || reopened.Len() != 0 {
		t.Fatalf("dead-letter lines=%d pending=%d", lines, reopened.Len())
	}
}

func TestDeadLetterPreservesDistinctEventsWithSameID(t *testing.T) {
	for _, restart := range []bool{false, true} {
		name := "in process"
		if restart {
			name = "after restart"
		}
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "events.json")
			q := openStatsQueue(t, path)
			// These two sequence numbers would be identical if rounded to float64.
			first := protocol.Event{EventID: "shared", Payload: map[string]any{"seq": int64(1 << 53)}}
			second := protocol.Event{EventID: "shared", Payload: map[string]any{"seq": int64(1<<53 + 1)}}
			for _, event := range []protocol.Event{first, second, first} {
				if err := q.Add(event); err != nil {
					t.Fatal(err)
				}
			}
			// Interrupt the pending rewrite after the first record is on disk.
			if err := os.Mkdir(path+".tmp", 0700); err != nil {
				t.Fatal(err)
			}
			if _, err := q.MoveToDeadLetter([]DeadLetterRequest{{EventID: "shared", Reason: "initial"}}); err == nil {
				t.Fatal("expected pending rewrite to fail")
			}
			checkStats(t, q, Stats{Pending: 3, WriteFailed: true})
			if err := os.Remove(path + ".tmp"); err != nil {
				t.Fatal(err)
			}
			for remaining := 2; remaining >= 0; remaining-- {
				if restart {
					q = openStatsQueue(t, path)
				}
				moved, err := q.MoveToDeadLetter([]DeadLetterRequest{{EventID: "shared", Reason: "retry"}})
				if err != nil || len(moved) != 1 {
					t.Fatalf("moved=%d err=%v", len(moved), err)
				}
				checkStats(t, q, Stats{Pending: remaining})
			}
			data, err := os.ReadFile(q.DeadLetterPath())
			if err != nil {
				t.Fatal(err)
			}
			lines := bytes.Split(bytes.TrimSpace(data), []byte{'\n'})
			if len(lines) != 2 {
				t.Fatalf("got %d archived records, want one per distinct event", len(lines))
			}
			for i, event := range []protocol.Event{first, second} {
				var record struct {
					Event json.RawMessage `json:"event"`
				}
				if err := json.Unmarshal(lines[i], &record); err != nil {
					t.Fatal(err)
				}
				want, err := json.Marshal(event)
				if err != nil || !bytes.Equal(record.Event, want) {
					t.Fatalf("archived event %d changed: %s, err=%v", i, record.Event, err)
				}
			}
		})
	}
}

func TestDeadLetterRetryVerifiesArchivedEvent(t *testing.T) {
	for _, scenario := range []string{"restart", "truncated", "replaced", "uncertain write"} {
		t.Run(scenario, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "events.json")
			q := openStatsQueue(t, path)
			// Struct field order changes when a restart decodes this as a map.
			event := protocol.Event{EventID: "retry", Payload: map[string]any{
				"nested": struct{ Z, A int }{1, 2},
			}}
			if err := q.Add(event); err != nil {
				t.Fatal(err)
			}
			request := []DeadLetterRequest{{EventID: event.EventID, Reason: "initial"}}
			if err := os.Mkdir(path+".tmp", 0700); err != nil {
				t.Fatal(err)
			}
			if _, err := q.MoveToDeadLetter(request); err == nil {
				t.Fatal("expected pending rewrite to fail")
			}
			if err := os.Remove(path + ".tmp"); err != nil {
				t.Fatal(err)
			}
			archive := q.DeadLetterPath()
			switch scenario {
			case "restart":
				q = openStatsQueue(t, path)
			case "truncated":
				if err := os.Truncate(archive, 0); err != nil {
					t.Fatal(err)
				}
			case "replaced":
				if err := os.Rename(archive, archive+".old"); err != nil {
					t.Fatal(err)
				}
			case "uncertain write":
				// Simulate a failed append that left a complete record on disk
				// without updating the in-memory index.
				if err := os.Rename(archive, archive+".tmp"); err != nil {
					t.Fatal(err)
				}
				q = openStatsQueue(t, path)
				if err := os.Rename(archive+".tmp", archive); err != nil {
					t.Fatal(err)
				}
			}
			request[0].Reason = "retry"
			if _, err := q.MoveToDeadLetter(request); err != nil {
				t.Fatal(err)
			}
			checkStats(t, openStatsQueue(t, path), Stats{})
			data, err := os.ReadFile(archive)
			if err != nil {
				t.Fatal(err)
			}
			var record DeadLetterRecord
			if err := json.Unmarshal(data, &record); err != nil || record.Event.EventID != event.EventID {
				t.Fatalf("expected a single complete record after retry: %v", err)
			}
		})
	}
}
