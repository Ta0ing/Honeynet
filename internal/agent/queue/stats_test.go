package queue

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

func openStatsQueue(t *testing.T, path string) *Queue {
	t.Helper()
	q, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	return q
}

// Seed a legacy array directly to avoid thousands of fsyncs. Repeated IDs also
// check that each ACK removes only one copy.
func seedStatsQueue(t *testing.T, path string, pending int) *Queue {
	t.Helper()
	data := "[" + strings.Repeat(`{"event_id":"p"},`, pending-1) + `{"event_id":"p"}]`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	return openStatsQueue(t, path)
}

func checkStats(t *testing.T, q *Queue, want Stats) {
	t.Helper()
	if want.Pending > 0 {
		info, err := os.Stat(q.path)
		if err != nil {
			t.Fatal(err)
		}
		want.Bytes = info.Size()
	}
	if got := q.Stats(); got != want {
		t.Fatalf("Stats() = %+v, want %+v", got, want)
	}
}

func TestStatsCountHysteresisAndRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.json")
	q := seedStatsQueue(t, path, protocol.QueueHighEvents-1)
	checkStats(t, q, Stats{Pending: protocol.QueueHighEvents - 1})
	if err := q.Add(protocol.Event{EventID: "fatal"}); err != nil {
		t.Fatal(err)
	}
	checkStats(t, q, Stats{Pending: protocol.QueueHighEvents, High: true})
	if err := q.CheckReady(); err != nil {
		t.Fatalf("high queue below capacity must still accept writes: %v", err)
	}
	acks := slices.Repeat([]string{"p"}, protocol.QueueHighEvents-protocol.QueueLowEvents-1)
	if err := q.Ack(acks); err != nil {
		t.Fatal(err)
	}
	q = openStatsQueue(t, path)
	checkStats(t, q, Stats{Pending: protocol.QueueLowEvents + 1, High: true})
	if _, err := q.MoveToDeadLetter([]DeadLetterRequest{{EventID: "fatal", Reason: "invalid"}}); err != nil {
		t.Fatal(err)
	}
	checkStats(t, q, Stats{Pending: protocol.QueueLowEvents})
	if err := q.Add(protocol.Event{EventID: "new"}); err != nil {
		t.Fatal(err)
	}
	checkStats(t, openStatsQueue(t, path), Stats{Pending: protocol.QueueLowEvents + 1})
}

func TestStatsByteHysteresisAndRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.json")
	q := openStatsQueue(t, path)
	checkStats(t, q, Stats{})
	// Target exact JSON sizes, accounting for the array brackets and commas.
	addPacket := func(id string, target int64) {
		t.Helper()
		event := protocol.Event{EventID: id, RawPacket: "x"}
		encoded, err := json.Marshal(event)
		if err != nil {
			t.Fatal(err)
		}
		prefix := max(2, q.Stats().Bytes+1)
		event.RawPacket = strings.Repeat("x", int(target-prefix)-len(encoded)+1)
		if err := q.Add(event); err != nil {
			t.Fatal(err)
		}
		if got := q.Stats().Bytes; got != target {
			t.Fatalf("pending bytes = %d, want %d", got, target)
		}
	}
	addPacket("base", protocol.QueueLowBytes)
	if err := q.Add(protocol.Event{EventID: "middle"}); err != nil {
		t.Fatal(err)
	}
	checkStats(t, q, Stats{Pending: 2})
	addPacket("top", protocol.QueueHighBytes)
	checkStats(t, q, Stats{Pending: 3, High: true})
	// Simulate a crash after the queue rename but before creating the marker.
	if err := os.Remove(path + ".high"); err != nil {
		t.Fatal(err)
	}
	q = openStatsQueue(t, path)
	checkStats(t, q, Stats{Pending: 3, High: true})
	if err := q.Ack([]string{"top"}); err != nil {
		t.Fatal(err)
	}
	q = openStatsQueue(t, path)
	checkStats(t, q, Stats{Pending: 2, High: true})
	if err := q.Ack([]string{"middle"}); err != nil {
		t.Fatal(err)
	}
	checkStats(t, q, Stats{Pending: 1})
	if err := q.Ack([]string{"base"}); err != nil {
		t.Fatal(err)
	}
	checkStats(t, q, Stats{})
	checkStats(t, openStatsQueue(t, path), Stats{})
}

func TestStatsMarkerCannotOverrideQueueOrBlockWrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.json")
	if err := os.WriteFile(path+".high", nil, 0600); err != nil {
		t.Fatal(err)
	}
	checkStats(t, openStatsQueue(t, path), Stats{})
	if err := os.Mkdir(path+".high", 0700); err != nil {
		t.Fatal(err)
	}
	q := seedStatsQueue(t, path, protocol.QueueHighEvents-1)
	if err := q.Add(protocol.Event{EventID: "crossing"}); err != nil {
		t.Fatal(err)
	}
	checkStats(t, openStatsQueue(t, path), Stats{Pending: protocol.QueueHighEvents, High: true})
	if err := q.Ack(slices.Repeat([]string{"p"}, protocol.QueueHighEvents-protocol.QueueLowEvents)); err != nil {
		t.Fatal(err)
	}
	checkStats(t, q, Stats{Pending: protocol.QueueLowEvents})
	if info, err := os.Stat(path + ".high"); err != nil || !info.IsDir() {
		t.Fatalf("unrelated directory was modified: %v", err)
	}
}

func TestStatsCapacityCountsOnlyRejectedAdds(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.json")
	q := seedStatsQueue(t, path, protocol.QueueCapacity)
	if err := os.Mkdir(path+".tmp", 0700); err != nil {
		t.Fatal(err)
	}
	if err := q.Ack([]string{"p"}); err == nil {
		t.Fatal("ACK succeeded with blocked staging file")
	}
	for range 2 {
		if err := q.Add(protocol.Event{EventID: "excess"}); !errors.Is(err, ErrFull) {
			t.Fatalf("Add error = %v, want ErrFull", err)
		}
	}
	if err := q.CheckReady(); !errors.Is(err, ErrFull) {
		t.Fatalf("CheckReady error = %v, want ErrFull", err)
	}
	checkStats(t, q, Stats{Pending: protocol.QueueCapacity, High: true, Rejected: 2, WriteFailed: true})
	if err := os.Remove(path + ".tmp"); err != nil {
		t.Fatal(err)
	}
	if err := q.Ack([]string{"p"}); err != nil {
		t.Fatal(err)
	}
	checkStats(t, q, Stats{Pending: protocol.QueueCapacity - 1, High: true, Rejected: 2})
	checkStats(t, openStatsQueue(t, path), Stats{Pending: protocol.QueueCapacity - 1, High: true})
}

func TestStatsWriteFailuresOnlyRecoverOnMatchingCommit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.json")
	q := openStatsQueue(t, path)
	if err := q.Add(protocol.Event{EventID: "a"}); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path+".tmp", 0700); err != nil {
		t.Fatal(err)
	}
	if err := q.CheckReady(); err == nil {
		t.Fatal("probe succeeded with blocked staging file")
	}
	checkStats(t, q, Stats{Pending: 1})
	if err := q.Add(protocol.Event{EventID: "b"}); err == nil {
		t.Fatal("Add succeeded with blocked staging file")
	}
	if err := os.Remove(path + ".tmp"); err != nil {
		t.Fatal(err)
	}
	if err := q.CheckReady(); err != nil {
		t.Fatal(err)
	}
	if err := q.Ack([]string{"unknown"}); err != nil {
		t.Fatal(err)
	}
	checkStats(t, q, Stats{Pending: 1, WriteFailed: true})
	if err := q.Add(protocol.Event{EventID: "b"}); err != nil {
		t.Fatal(err)
	}
	checkStats(t, q, Stats{Pending: 2})
	if err := os.Mkdir(q.DeadLetterPath(), 0700); err != nil {
		t.Fatal(err)
	}
	move := []DeadLetterRequest{{EventID: "a", Reason: "invalid"}}
	if _, err := q.MoveToDeadLetter(move); err == nil {
		t.Fatal("quarantine succeeded with blocked dead-letter file")
	}
	if err := q.Ack([]string{"b"}); err != nil {
		t.Fatal(err)
	}
	checkStats(t, q, Stats{Pending: 1, WriteFailed: true})
	if err := os.Remove(q.DeadLetterPath()); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path+".tmp", 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := q.MoveToDeadLetter(move); err == nil {
		t.Fatal("quarantine succeeded with blocked pending queue")
	}
	checkStats(t, q, Stats{Pending: 1, WriteFailed: true})
	if err := os.Remove(path + ".tmp"); err != nil {
		t.Fatal(err)
	}
	if _, err := q.MoveToDeadLetter(move); err != nil {
		t.Fatal(err)
	}
	checkStats(t, q, Stats{})
}

func TestStatsConcurrentCommits(t *testing.T) {
	q := openStatsQueue(t, filepath.Join(t.TempDir(), "events.json"))
	encoded, err := json.Marshal(protocol.Event{EventID: "0-0"})
	if err != nil {
		t.Fatal(err)
	}
	var workers sync.WaitGroup
	for worker := range 4 {
		workers.Go(func() {
			for i := range 6 {
				id := fmt.Sprintf("%d-%d", worker, i)
				if err := q.Add(protocol.Event{EventID: id}); err != nil {
					t.Error(err)
					return
				}
				got := q.Stats()
				wantBytes := int64(1 + (len(encoded)+1)*got.Pending)
				if got.Pending < 1 || got.Pending > 4 || got.Bytes != wantBytes || got.WriteFailed {
					t.Errorf("inconsistent snapshot: %+v", got)
				}
				if err := q.Ack([]string{id}); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	workers.Wait()
	checkStats(t, q, Stats{})
}
