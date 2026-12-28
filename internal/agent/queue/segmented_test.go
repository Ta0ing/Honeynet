package queue

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/honeynet/honeynet/internal/agent/protocol"
)

func TestSegmentedQueueFrameFormatCursorAndReopen(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pending-events.json")
	q, err := OpenSegmented(path)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()

	id1 := uuid.NewString()
	id2 := "non-uuid-id"
	if err := q.Add(protocol.Event{EventID: id1, EventType: "ssh.login", Payload: map[string]any{"n": json.Number("9007199254740993")}}); err != nil {
		t.Fatal(err)
	}
	if err := q.Add(protocol.Event{EventID: id2, EventType: "web.request", Payload: map[string]any{"k": "v"}}); err != nil {
		t.Fatal(err)
	}

	// Verify cursor.bin is exactly 64 bytes with mode 0600.
	curPath := filepath.Join(dir, "cursor.bin")
	curInfo, err := os.Stat(curPath)
	if err != nil {
		t.Fatal(err)
	}
	if curInfo.Size() != 64 {
		t.Fatalf("cursor.bin size = %d, want 64", curInfo.Size())
	}
	if curInfo.Mode().Perm() != 0600 {
		t.Fatalf("cursor.bin perm = %#o, want 0600", curInfo.Mode().Perm())
	}

	// Verify segment frame header layout: [4B Len][4B CRC32C][16B UUID][JSON Bytes].
	segPath := filepath.Join(dir, "segments", "seg-00000000.log")
	segData, err := os.ReadFile(segPath)
	if err != nil {
		t.Fatal(err)
	}
	firstLen := binary.BigEndian.Uint32(segData[0:4])
	parsedUUID, err := uuid.Parse(id1)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(segData[8:24], parsedUUID[:]) {
		t.Fatalf("frame UUID mismatch: got %x want %x", segData[8:24], parsedUUID[:])
	}
	if int(24+firstLen) >= len(segData) {
		t.Fatalf("expected two frames in segment, firstLen=%d total=%d", firstLen, len(segData))
	}

	if err := q.Close(); err != nil {
		t.Fatal(err)
	}

	// Reopening via standard Open(path) must detect cursor.bin and load segmented queue.
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if reopened.Len() != 2 {
		t.Fatalf("reopened Len() = %d, want 2", reopened.Len())
	}
	batch := reopened.Batch(10)
	if batch[0].EventID != id1 || batch[1].EventID != id2 {
		t.Fatalf("unexpected batch order: %#v", batch)
	}
	if gotNum, ok := batch[0].Payload["n"].(json.Number); !ok || gotNum.String() != "9007199254740993" {
		t.Fatalf("lost JSON number precision: %#v (%T)", batch[0].Payload["n"], batch[0].Payload["n"])
	}

	// Out-of-order ack persists across restart without replaying acked item.
	if err := reopened.Ack([]string{id2}); err != nil {
		t.Fatal(err)
	}
	_ = reopened.Close()

	afterOOO, err := OpenSegmented(path)
	if err != nil {
		t.Fatal(err)
	}
	defer afterOOO.Close()
	if afterOOO.Len() != 1 || afterOOO.Batch(1)[0].EventID != id1 {
		t.Fatalf("out-of-order ack lost across restart: %#v", afterOOO.Batch(10))
	}

	if err := afterOOO.Ack([]string{id1}); err != nil {
		t.Fatal(err)
	}
	if afterOOO.Len() != 0 {
		t.Fatalf("expected empty queue after ack, got %d", afterOOO.Len())
	}
	if _, err := os.Stat(filepath.Join(dir, "acks.log")); !os.IsNotExist(err) {
		t.Fatalf("acks.log should be cleaned up once drained: %v", err)
	}
	segStats, ok := afterOOO.SegmentStats()
	if !ok || segStats.DiskBytes != 0 || segStats.SegmentCount != 0 {
		t.Fatalf("expected drained segments reclaimed: ok=%v stats=%+v", ok, segStats)
	}
}

func TestSegmentedQueueMigratesLegacyPendingEventsAtomically(t *testing.T) {
	dir := t.TempDir()
	legacyPath := filepath.Join(dir, "pending-events.json")

	// Include distinct events sharing an ID whose numbers collapse if rounded to float64.
	raw := `[{"event_id":"shared","payload":{"seq":9007199254740992}},{"event_id":"shared","payload":{"seq":9007199254740993}}]`
	if err := os.WriteFile(legacyPath, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}

	q, err := OpenSegmented(legacyPath)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	if _, err := os.Stat(legacyPath); !os.IsNotExist(err) {
		t.Fatalf("legacy pending-events.json should be removed after migration, err=%v", err)
	}
	st, ok := q.SegmentStats()
	if !ok || !st.MigratedLegacy {
		t.Fatalf("expected MigratedLegacy=true, got ok=%v stats=%+v", ok, st)
	}
	if q.Len() != 2 {
		t.Fatalf("migrated Len() = %d, want 2", q.Len())
	}

	// Dead-letter migration semantics preserve distinct events with the same ID.
	if _, err := q.MoveToDeadLetter([]DeadLetterRequest{{EventID: "shared", Reason: "fatal-1"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := q.MoveToDeadLetter([]DeadLetterRequest{{EventID: "shared", Reason: "fatal-2"}}); err != nil {
		t.Fatal(err)
	}
	if q.Len() != 0 {
		t.Fatalf("expected 0 pending after dead-letter, got %d", q.Len())
	}
	dlData, err := os.ReadFile(q.DeadLetterPath())
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSpace(dlData), []byte{'\n'})
	if len(lines) != 2 {
		t.Fatalf("expected 2 distinct dead-letter records, got %d: %s", len(lines), dlData)
	}
	if !bytes.Contains(lines[0], []byte("9007199254740992")) || !bytes.Contains(lines[1], []byte("9007199254740993")) {
		t.Fatalf("lost JSON number precision in dead-letter archive: %s", dlData)
	}

	// Trailing garbage in legacy file must fail closed on migration.
	badDir := t.TempDir()
	badLegacy := filepath.Join(badDir, "pending-events.json")
	if err := os.WriteFile(badLegacy, []byte(`[] [{"event_id":"bad"}]`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenSegmented(badLegacy); err == nil {
		t.Fatal("expected trailing legacy data to be rejected")
	}
}

func TestSegmentedQueueRolloverReclamationAndHardCap(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pending-events.json")
	q, err := OpenSegmented(path, WithSegmentSize(1024), WithMaxSegments(4))
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()

	payload := strings.Repeat("A", 600)
	var ids []string
	for i := range 4 {
		id := fmt.Sprintf("evt-%d", i)
		if err := q.Add(protocol.Event{EventID: id, RawPacket: payload}); err != nil {
			t.Fatalf("Add(%d): %v", i, err)
		}
		ids = append(ids, id)
	}
	st, _ := q.SegmentStats()
	if st.SegmentCount != 4 {
		t.Fatalf("expected 4 segments, got %+v", st)
	}

	// 5th event must fail with ErrFull (hard cap reached).
	if err := q.Add(protocol.Event{EventID: "evt-overflow", RawPacket: payload}); !errors.Is(err, ErrFull) {
		t.Fatalf("expected ErrFull at hard cap, got %v", err)
	}
	if q.Stats().Rejected != 1 {
		t.Fatalf("expected Rejected=1, got %+v", q.Stats())
	}

	// Ack first two events -> oldest two segments deleted, capacity reclaimed.
	if err := q.Ack(ids[:2]); err != nil {
		t.Fatal(err)
	}
	st, _ = q.SegmentStats()
	if st.SegmentCount != 2 {
		t.Fatalf("expected 2 segments after reclaiming head, got %+v", st)
	}
	if err := q.Add(protocol.Event{EventID: "evt-after-reclaim", RawPacket: payload}); err != nil {
		t.Fatalf("Add after reclaim failed: %v", err)
	}
	if q.Len() != 3 {
		t.Fatalf("expected 3 live events, got %d", q.Len())
	}
}

func TestSegmentedQueueHandlesCorruptionSafely(t *testing.T) {
	t.Run("trailing torn header and CRC mismatch", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "pending-events.json")
		q, err := OpenSegmented(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := q.Add(protocol.Event{EventID: "good-1", RawPacket: "alpha"}); err != nil {
			t.Fatal(err)
		}
		if err := q.Add(protocol.Event{EventID: "bad-tail", RawPacket: "beta"}); err != nil {
			t.Fatal(err)
		}
		_ = q.Close()

		// Flip last byte of second frame to corrupt its CRC32C.
		segPath := filepath.Join(dir, "segments", "seg-00000000.log")
		data, err := os.ReadFile(segPath)
		if err != nil {
			t.Fatal(err)
		}
		data[len(data)-2] ^= 0xFF
		if err := os.WriteFile(segPath, data, 0600); err != nil {
			t.Fatal(err)
		}

		reopened, err := OpenSegmented(path)
		if err != nil {
			t.Fatalf("trailing CRC corruption should recover safely without panic: %v", err)
		}
		defer reopened.Close()
		if reopened.Len() != 1 || reopened.Batch(1)[0].EventID != "good-1" {
			t.Fatalf("expected good-1 preserved after tail corruption, got %#v", reopened.Batch(10))
		}
		st, _ := reopened.SegmentStats()
		if st.CorruptFrames != 1 || st.TruncatedTailBytes == 0 {
			t.Fatalf("expected corruption diagnostics recorded, got %+v", st)
		}
		// Sidecar quarantine file must preserve the corrupt bytes.
		entries, _ := os.ReadDir(dir)
		foundQuarantine := false
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), "corrupt-seg-") {
				foundQuarantine = true
			}
		}
		if !foundQuarantine {
			t.Fatal("expected corrupt tail bytes to be preserved in quarantine sidecar")
		}
		// Appending after recovery must still work cleanly.
		if err := reopened.Add(protocol.Event{EventID: "good-2", RawPacket: "gamma"}); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("mid-segment CRC mismatch fails loud without silent loss", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "pending-events.json")
		q, err := OpenSegmented(path)
		if err != nil {
			t.Fatal(err)
		}
		_ = q.Add(protocol.Event{EventID: "first", RawPacket: "one"})
		_ = q.Add(protocol.Event{EventID: "second", RawPacket: "two"})
		_ = q.Close()

		segPath := filepath.Join(dir, "segments", "seg-00000000.log")
		data, _ := os.ReadFile(segPath)
		// Corrupt first frame payload byte (not EOF).
		data[30] ^= 0xFF
		if err := os.WriteFile(segPath, data, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenSegmented(path); !errors.Is(err, ErrCorruptSegment) {
			t.Fatalf("expected ErrCorruptSegment on mid-segment corruption, got %v", err)
		}
	})

	t.Run("corrupt cursor recovers from valid segments", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "pending-events.json")
		q, err := OpenSegmented(path)
		if err != nil {
			t.Fatal(err)
		}
		_ = q.Add(protocol.Event{EventID: "survives", RawPacket: "ok"})
		_ = q.Close()

		if err := os.WriteFile(filepath.Join(dir, "cursor.bin"), bytes.Repeat([]byte{0xAA}, 64), 0600); err != nil {
			t.Fatal(err)
		}
		reopened, err := OpenSegmented(path)
		if err != nil {
			t.Fatalf("cursor corruption recovery failed: %v", err)
		}
		defer reopened.Close()
		if reopened.Len() != 1 || reopened.Batch(1)[0].EventID != "survives" {
			t.Fatalf("expected segment event preserved across corrupt cursor, got %#v", reopened.Batch(10))
		}
	})
}

func TestSegmentedQueueConcurrentAddAndAck(t *testing.T) {
	q, err := OpenSegmented(filepath.Join(t.TempDir(), "pending-events.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()

	var wg sync.WaitGroup
	for worker := range 4 {
		wg.Go(func() {
			for i := range 20 {
				id := fmt.Sprintf("w%d-%d", worker, i)
				if err := q.Add(protocol.Event{EventID: id, RawPacket: "pkt"}); err != nil {
					t.Error(err)
					return
				}
				if err := q.Ack([]string{id}); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	wg.Wait()
	if q.Len() != 0 {
		t.Fatalf("expected 0 remaining after concurrent add/ack, got %d", q.Len())
	}
}

func TestSegmentedQueueFaultInjectionPreservesStateAndSegments(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pending-events.json")
	cursorTmp := filepath.Join(dir, "cursor.bin.tmp")
	acksPath := filepath.Join(dir, "acks.log")

	q, err := OpenSegmented(path, WithSegmentSize(512), WithMaxSegments(8))
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()

	blockCursor := func() {
		t.Helper()
		if err := os.Mkdir(cursorTmp, 0700); err != nil {
			t.Fatal(err)
		}
	}
	unblockCursor := func() {
		t.Helper()
		if err := os.Remove(cursorTmp); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Add fails on empty queue -> no orphan segment left, Len stays 0, WriteFailed=true.
	blockCursor()
	if err := q.Add(protocol.Event{EventID: "e1", RawPacket: strings.Repeat("a", 300)}); err == nil {
		t.Fatal("expected Add to fail when cursor.bin.tmp is blocked")
	}
	if q.Len() != 0 || !q.Stats().WriteFailed {
		t.Fatalf("after failed Add: Len=%d Stats=%+v", q.Len(), q.Stats())
	}
	if st, _ := q.SegmentStats(); st.SegmentCount != 0 || st.DiskBytes != 0 {
		t.Fatalf("orphan segment left after failed empty Add: %+v", st)
	}
	unblockCursor()

	// Succeed e1 (seg-0) and e2 (rolls over to seg-1).
	if err := q.Add(protocol.Event{EventID: "e1", RawPacket: strings.Repeat("a", 300)}); err != nil {
		t.Fatal(err)
	}
	if err := q.Add(protocol.Event{EventID: "e2", RawPacket: strings.Repeat("b", 300)}); err != nil {
		t.Fatal(err)
	}
	seg0 := filepath.Join(dir, "segments", "seg-00000000.log")
	seg0Before, err := os.Stat(seg0)
	if err != nil {
		t.Fatal(err)
	}

	// 2. Rollover Add (e3 -> seg-2) fails -> seg-2 removed, Len=2, Batch intact.
	blockCursor()
	if err := q.Add(protocol.Event{EventID: "e3", RawPacket: strings.Repeat("c", 300)}); err == nil {
		t.Fatal("expected rollover Add to fail")
	}
	if q.Len() != 2 || !q.Stats().WriteFailed {
		t.Fatalf("after failed rollover Add: Len=%d Stats=%+v", q.Len(), q.Stats())
	}
	if _, err := os.Stat(filepath.Join(dir, "segments", "seg-00000002.log")); !os.IsNotExist(err) {
		t.Fatalf("rolled segment was not cleaned up on failure: %v", err)
	}

	// 3. Out-of-order Ack(e2) fails -> acks.log rolled back, e2 still live.
	if err := q.Ack([]string{"e2"}); err == nil {
		t.Fatal("expected out-of-order Ack to fail")
	}
	if _, err := os.Stat(acksPath); !os.IsNotExist(err) {
		t.Fatalf("acks.log was not rolled back on cursor failure: %v", err)
	}
	if q.Len() != 2 || q.Batch(2)[0].EventID != "e1" || q.Batch(2)[1].EventID != "e2" {
		t.Fatalf("failed out-of-order Ack mutated queue: %#v", q.Batch(10))
	}

	// 4. Head Ack(e1) fails -> seg-0 MUST NOT be deleted, Len stays 2.
	if err := q.Ack([]string{"e1"}); err == nil {
		t.Fatal("expected head Ack to fail")
	}
	if _, err := os.Stat(seg0); err != nil {
		t.Fatalf("seg-0 was prematurely deleted before cursor commit: %v", err)
	}
	if info, err := os.Stat(seg0); err != nil || info.Size() != seg0Before.Size() {
		t.Fatalf("seg-0 mutated on failed Ack: err=%v size=%v want=%d", err, info, seg0Before.Size())
	}
	if q.Len() != 2 || !q.Stats().WriteFailed {
		t.Fatalf("after failed head Ack: Len=%d Stats=%+v", q.Len(), q.Stats())
	}

	// 5. MoveToDeadLetter(e1) fails on cursor commit -> e1 stays in queue, retry deduplicates JSONL.
	if _, err := q.MoveToDeadLetter([]DeadLetterRequest{{EventID: "e1", Reason: "fatal"}}); err == nil {
		t.Fatal("expected MoveToDeadLetter to fail on cursor commit")
	}
	if _, err := os.Stat(seg0); err != nil {
		t.Fatalf("seg-0 was prematurely deleted on failed MoveToDeadLetter: %v", err)
	}
	if q.Len() != 2 || !q.Stats().WriteFailed {
		t.Fatalf("after failed MoveToDeadLetter: Len=%d Stats=%+v", q.Len(), q.Stats())
	}
	unblockCursor()

	// Retry MoveToDeadLetter(e1) -> succeeds cleanly, seg-0 deleted, no duplicate dead-letter record.
	moved, err := q.MoveToDeadLetter([]DeadLetterRequest{{EventID: "e1", Reason: "fatal-retry"}})
	if err != nil || len(moved) != 1 {
		t.Fatalf("retry MoveToDeadLetter: moved=%d err=%v", len(moved), err)
	}
	if q.Len() != 1 || q.Batch(1)[0].EventID != "e2" || q.Stats().WriteFailed {
		t.Fatalf("after retry MoveToDeadLetter: Len=%d Stats=%+v", q.Len(), q.Stats())
	}
	if _, err := os.Stat(seg0); !os.IsNotExist(err) {
		t.Fatalf("expected seg-0 deleted after committed MoveToDeadLetter: %v", err)
	}
	dlRaw, err := os.ReadFile(q.DeadLetterPath())
	if err != nil {
		t.Fatal(err)
	}
	if lines := bytes.Split(bytes.TrimSpace(dlRaw), []byte{'\n'}); len(lines) != 1 {
		t.Fatalf("expected 1 deduplicated dead-letter line, got %d: %s", len(lines), dlRaw)
	}

	// Final Ack(e2) and reopen check.
	if err := q.Ack([]string{"e2"}); err != nil {
		t.Fatal(err)
	}
	_ = q.Close()
	reopened, err := OpenSegmented(path, WithSegmentSize(512), WithMaxSegments(8))
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if reopened.Len() != 0 {
		t.Fatalf("expected 0 events after reopen, got %d", reopened.Len())
	}
}
