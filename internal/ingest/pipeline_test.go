package ingest

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestShardForEventDeterministicAndScopedByDomain(t *testing.T) {
	s1 := ShardForEvent("dom-a", "2001:db8::1", 8)
	s2 := ShardForEvent("dom-a", "2001:db8::1", 8)
	if s1 != s2 {
		t.Fatalf("shard routing not deterministic: %d != %d", s1, s2)
	}
	if s1 < 0 || s1 >= 8 {
		t.Fatalf("shard out of range: %d", s1)
	}
	// Verify distribution across shards.
	seen := make(map[int]bool)
	for i := 0; i < 64; i++ {
		seen[ShardForEvent("dom-a", fmt.Sprintf("192.0.2.%d", i), 4)] = true
	}
	if len(seen) < 4 {
		t.Fatalf("expected all 4 shards used, got %v", seen)
	}
	if ShardForEvent("dom-a", "192.0.2.1", 1) != 0 {
		t.Fatal("single shard must always route to 0")
	}
}

func TestPipelinePreservesStrictSourceOrderAndDrainsConcurrently(t *testing.T) {
	dir := t.TempDir()
	var mu sync.Mutex
	perSource := make(map[string][]int)
	perSourceShard := make(map[string]int)

	p, err := OpenPipeline(PipelineConfig{
		WAL: WALConfig{
			Dir:             dir,
			MaxTotalBytes:   16 << 20,
			SegmentBytes:    2 << 20,
			FlushInterval:   2 * time.Millisecond,
			FlushBatchCount: 16,
		},
		ShardCount:    4,
		MaxBatch:      16,
		FlushInterval: 20 * time.Millisecond,
		Processor: BatchProcessorFunc(func(_ context.Context, shardID int, items []EventItem) error {
			mu.Lock()
			defer mu.Unlock()
			for _, item := range items {
				key := item.DomainID + "|" + item.SourceIP
				if prev, ok := perSourceShard[key]; ok && prev != shardID {
					return fmt.Errorf("source %s changed shard from %d to %d", key, prev, shardID)
				}
				perSourceShard[key] = shardID
				parts := strings.Split(item.EventID, ":")
				seq, _ := strconv.Atoi(parts[len(parts)-1])
				perSource[key] = append(perSource[key], seq)
			}
			return nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	sources := []struct {
		domain string
		ip     string
	}{
		{"dom-a", "192.0.2.1"},
		{"dom-a", "192.0.2.2"},
		{"dom-b", "192.0.2.1"},
		{"dom-b", "2001:db8::42"},
	}
	const perSourceEvents = 80
	var wg sync.WaitGroup
	for _, src := range sources {
		wg.Add(1)
		go func(domain, ip string) {
			defer wg.Done()
			for i := 0; i < perSourceEvents; i++ {
				id := fmt.Sprintf("%s:%s:%d", domain, ip, i)
				if _, err := p.Submit(context.Background(), []EventItem{makeTestEvent(id, domain, ip)}); err != nil {
					t.Errorf("submit %s failed: %v", id, err)
					return
				}
			}
		}(src.domain, src.ip)
	}
	wg.Wait()

	if err := p.Drain(context.Background()); err != nil {
		t.Fatalf("drain failed: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	for _, src := range sources {
		key := src.domain + "|" + src.ip
		got := perSource[key]
		if len(got) != perSourceEvents {
			t.Fatalf("source %s received %d events, want %d", key, len(got), perSourceEvents)
		}
		for i, v := range got {
			if v != i {
				t.Fatalf("source %s order violated at index %d: got %d", key, i, v)
			}
		}
	}
	stats := p.Stats()
	if stats.ItemsProcessed != int64(len(sources)*perSourceEvents) {
		t.Fatalf("items processed = %d, want %d", stats.ItemsProcessed, len(sources)*perSourceEvents)
	}
	if stats.WAL.CommittedSeq != stats.WAL.NextSeq {
		t.Fatalf("WAL cursor did not catch up: committed=%d next=%d", stats.WAL.CommittedSeq, stats.WAL.NextSeq)
	}
}

func TestPipelineRetriesWithBackoffAndNeverAdvancesCursorOnFailure(t *testing.T) {
	dir := t.TempDir()
	var attempts atomic.Int32
	var seenHashesMu sync.Mutex
	var seenHashes []string

	p, err := OpenPipeline(PipelineConfig{
		WAL: WALConfig{
			Dir:           dir,
			MaxTotalBytes: 1 << 20,
			SegmentBytes:  256 << 10,
			FlushInterval: 2 * time.Millisecond,
		},
		ShardCount:          2,
		MaxBatch:            4,
		FlushInterval:       15 * time.Millisecond,
		RetryInitialBackoff: 10 * time.Millisecond,
		RetryMaxBackoff:     40 * time.Millisecond,
		Processor: BatchProcessorFunc(func(_ context.Context, _ int, items []EventItem) error {
			n := attempts.Add(1)
			seenHashesMu.Lock()
			seenHashes = append(seenHashes, HashEventIDs(items))
			seenHashesMu.Unlock()
			if n <= 3 {
				return errors.New("simulated transient ClickHouse outage")
			}
			return nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	items := []EventItem{
		makeTestEvent("retry-1", "dom-a", "192.0.2.9"),
		makeTestEvent("retry-2", "dom-a", "192.0.2.9"),
		makeTestEvent("retry-3", "dom-a", "192.0.2.9"),
	}
	if _, err := p.Submit(context.Background(), items); err != nil {
		t.Fatal(err)
	}
	if err := p.Drain(context.Background()); err != nil {
		t.Fatalf("drain failed: %v", err)
	}

	if attempts.Load() < 4 {
		t.Fatalf("expected at least 4 attempts, got %d", attempts.Load())
	}
	if p.Stats().Retries < 3 {
		t.Fatalf("expected retries >= 3, got %d", p.Stats().Retries)
	}
	seenHashesMu.Lock()
	firstHash := seenHashes[0]
	for i, h := range seenHashes {
		if h != firstHash {
			seenHashesMu.Unlock()
			t.Fatalf("retry %d mutated EventID slice hash: %s != %s", i, h, firstHash)
		}
	}
	seenHashesMu.Unlock()
	if p.Stats().WAL.CommittedSeq != 1 {
		t.Fatalf("committed seq = %d, want 1", p.Stats().WAL.CommittedSeq)
	}
}

func TestPipelineCrashReplayReproducesDeterministicSubBatchBoundaries(t *testing.T) {
	dir := t.TempDir()

	// Phase 1: submit 6 events in one frame, fail persistently on processor,
	// drain with short timeout (simulating crash/forced shutdown during DB outage).
	var firstAttemptBatch []string
	var mu1 sync.Mutex
	p1, err := OpenPipeline(PipelineConfig{
		WAL: WALConfig{
			Dir:           dir,
			MaxTotalBytes: 1 << 20,
			SegmentBytes:  256 << 10,
			FlushInterval: 1 * time.Millisecond,
		},
		ShardCount:          2,
		MaxBatch:            3,
		FlushInterval:       20 * time.Millisecond,
		RetryInitialBackoff: 200 * time.Millisecond,
		RetryMaxBackoff:     200 * time.Millisecond,
		Processor: BatchProcessorFunc(func(_ context.Context, _ int, items []EventItem) error {
			mu1.Lock()
			if len(firstAttemptBatch) == 0 {
				for _, it := range items {
					firstAttemptBatch = append(firstAttemptBatch, it.EventID)
				}
			}
			mu1.Unlock()
			return errors.New("persistent outage before crash")
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := p1.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Route all 6 events to same source so one shard splits into [3, 3].
	frame := make([]EventItem, 6)
	for i := 0; i < 6; i++ {
		frame[i] = makeTestEvent(fmt.Sprintf("crash-%d", i), "dom-a", "198.51.100.77")
	}
	if _, err := p1.Submit(context.Background(), frame); err != nil {
		t.Fatal(err)
	}
	// Wait briefly until first attempt has fired and recorded pending boundary.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu1.Lock()
		n := len(firstAttemptBatch)
		mu1.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	drainCtx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_ = p1.Drain(drainCtx)

	mu1.Lock()
	if len(firstAttemptBatch) != 3 {
		t.Fatalf("expected first sub-batch size 3, got %v", firstAttemptBatch)
	}
	wantFirst := append([]string(nil), firstAttemptBatch...)
	mu1.Unlock()

	// Phase 2: restart pipeline against same WAL dir with healthy processor.
	// First replayed batch must contain the exact same EventID slice for ClickHouse deduplication.
	var replayedBatches [][]string
	var mu2 sync.Mutex
	p2, err := OpenPipeline(PipelineConfig{
		WAL: WALConfig{
			Dir:           dir,
			MaxTotalBytes: 1 << 20,
			SegmentBytes:  256 << 10,
			FlushInterval: 1 * time.Millisecond,
		},
		ShardCount:    2,
		MaxBatch:      1024, // intentionally different MaxBatch to prove persisted boundary drives replay!
		FlushInterval: 1 * time.Second,
		Processor: BatchProcessorFunc(func(_ context.Context, _ int, items []EventItem) error {
			ids := make([]string, len(items))
			for i, it := range items {
				ids[i] = it.EventID
			}
			mu2.Lock()
			replayedBatches = append(replayedBatches, ids)
			mu2.Unlock()
			return nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := p2.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := p2.Drain(context.Background()); err != nil {
		t.Fatal(err)
	}

	mu2.Lock()
	defer mu2.Unlock()
	if len(replayedBatches) != 2 {
		t.Fatalf("expected 2 deterministic replayed batches ([3, 3]), got %v", replayedBatches)
	}
	if !reflect.DeepEqual(replayedBatches[0], wantFirst) {
		t.Fatalf("first replayed EventID slice = %v, want identical %v", replayedBatches[0], wantFirst)
	}
	wantSecond := []string{"crash-3", "crash-4", "crash-5"}
	if !reflect.DeepEqual(replayedBatches[1], wantSecond) {
		t.Fatalf("second replayed EventID slice = %v, want %v", replayedBatches[1], wantSecond)
	}
	if p2.Stats().WAL.CommittedSeq != 1 {
		t.Fatalf("after replay committed seq = %d, want 1", p2.Stats().WAL.CommittedSeq)
	}
}

func TestPipelineRecoveryAfterTailTruncationDoesNotStall(t *testing.T) {
	dir := t.TempDir()
	const shards = 2
	const srcDomain = "dom-a"
	const srcIP = "198.51.100.88"
	targetShard := ShardForEvent(srcDomain, srcIP, shards)

	// Prepare WAL with 2 frames (3 items each), then save a PendingBoundary whose End
	// points into frame 2, and corrupt frame 2 so non-strict recovery truncates it.
	w, err := OpenWAL(WALConfig{
		Dir:           dir,
		MaxTotalBytes: 1 << 20,
		SegmentBytes:  256 << 10,
		FlushInterval: 1 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	f1 := []EventItem{
		makeTestEvent("trunc-1", srcDomain, srcIP),
		makeTestEvent("trunc-2", srcDomain, srcIP),
		makeTestEvent("trunc-3", srcDomain, srcIP),
	}
	f2 := []EventItem{
		makeTestEvent("trunc-4", srcDomain, srcIP),
		makeTestEvent("trunc-5", srcDomain, srcIP),
		makeTestEvent("trunc-6", srcDomain, srcIP),
	}
	seq1, err := w.Append(context.Background(), f1)
	if err != nil {
		t.Fatal(err)
	}
	seq2, err := w.Append(context.Background(), f2)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.SaveCursor(WALCursor{
		CommittedSeq: 0,
		ShardCount:   shards,
		PendingBoundaries: map[int]SubBatchBoundary{
			targetShard: {
				ShardID:   targetShard,
				Start:     FramePos{Seq: seq1, Offset: 0},
				End:       FramePos{Seq: seq2, Offset: 2},
				ItemCount: 6,
				BatchHash: HashEventIDs(append(append([]EventItem(nil), f1...), f2...)),
			},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	// Corrupt the tail byte of frame 2 so OpenWAL truncates frame 2 on recovery.
	segPath := filepath.Join(dir, segmentFileName(1))
	data, err := os.ReadFile(segPath)
	if err != nil {
		t.Fatal(err)
	}
	data[len(data)-1] ^= 0xFF
	if err := os.WriteFile(segPath, data, 0o600); err != nil {
		t.Fatal(err)
	}

	var gotMu sync.Mutex
	var gotIDs []string
	p, err := OpenPipeline(PipelineConfig{
		WAL: WALConfig{
			Dir:           dir,
			MaxTotalBytes: 1 << 20,
			SegmentBytes:  256 << 10,
			FlushInterval: 1 * time.Millisecond,
		},
		ShardCount:    shards,
		MaxBatch:      1024,
		FlushInterval: 5 * time.Second, // deliberately long to prove replay-done barrier flushes immediately
		Processor: BatchProcessorFunc(func(_ context.Context, _ int, items []EventItem) error {
			gotMu.Lock()
			for _, it := range items {
				gotIDs = append(gotIDs, it.EventID)
			}
			gotMu.Unlock()
			return nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Start(context.Background()); err != nil {
		t.Fatalf("pipeline Start failed: %v", err)
	}

	// Wait WITHOUT sending any new traffic or calling Drain — must not stall!
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		gotMu.Lock()
		n := len(gotIDs)
		gotMu.Unlock()
		cur := p.WAL().Cursor()
		if n >= 3 && cur.CommittedSeq == seq1 {
			if _, stillPending := cur.PendingBoundaries[targetShard]; !stillPending {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	gotMu.Lock()
	want := []string{"trunc-1", "trunc-2", "trunc-3"}
	if !reflect.DeepEqual(gotIDs, want) {
		gotMu.Unlock()
		t.Fatalf("recovered items stalled or mismatched: got=%v want=%v", gotIDs, want)
	}
	gotMu.Unlock()

	if _, stillPending := p.WAL().Cursor().PendingBoundaries[targetShard]; stillPending {
		t.Fatalf("stale PendingBoundary was not cleared after truncated tail recovery: %+v", p.WAL().Cursor().PendingBoundaries)
	}
	if err := p.Drain(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestPipelinePreInsertHookRunsOnceAndPreservesBoundaryIDs(t *testing.T) {
	dir := t.TempDir()
	var hookCalls atomic.Int32
	var procCalls atomic.Int32
	var mu sync.Mutex
	var seenIDs []string
	var seenPayloads []string

	p, err := OpenPipeline(PipelineConfig{
		WAL: WALConfig{
			Dir:           dir,
			MaxTotalBytes: 2 << 20,
			SegmentBytes:  512 << 10,
			FlushInterval: 2 * time.Millisecond,
		},
		ShardCount:          1,
		MaxBatch:            8,
		FlushInterval:       15 * time.Millisecond,
		RetryInitialBackoff: 5 * time.Millisecond,
		RetryMaxBackoff:     20 * time.Millisecond,
		PreInsertHook: func(_ context.Context, _ int, items []EventItem) error {
			n := hookCalls.Add(1)
			if n == 1 {
				return errors.New("transient correlation error")
			}
			for i := range items {
				items[i].EventID = "mutated-" + items[i].EventID // must be reverted for boundary idempotency
				items[i].Payload = []byte(`{"episode_id":"ep-hook-1"}`)
			}
			return nil
		},
		Processor: BatchProcessorFunc(func(_ context.Context, _ int, items []EventItem) error {
			n := procCalls.Add(1)
			if n == 1 {
				return errors.New("transient clickhouse error")
			}
			mu.Lock()
			defer mu.Unlock()
			for _, it := range items {
				seenIDs = append(seenIDs, it.EventID)
				seenPayloads = append(seenPayloads, string(it.Payload))
			}
			return nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Submit(context.Background(), []EventItem{
		makeTestEvent("hook-1", "dom-a", "192.0.2.10"),
		makeTestEvent("hook-2", "dom-a", "192.0.2.10"),
	}); err != nil {
		t.Fatal(err)
	}
	if err := p.Drain(context.Background()); err != nil {
		t.Fatal(err)
	}

	if got := hookCalls.Load(); got != 2 {
		t.Fatalf("PreInsertHook calls = %d, want 2 (1 failed + 1 succeeded; must not re-run on processor retry)", got)
	}
	if got := procCalls.Load(); got != 2 {
		t.Fatalf("Processor calls = %d, want 2", got)
	}
	if !reflect.DeepEqual(seenIDs, []string{"hook-1", "hook-2"}) {
		t.Fatalf("EventIDs were not preserved across PreInsertHook: %v", seenIDs)
	}
	if !reflect.DeepEqual(seenPayloads, []string{`{"episode_id":"ep-hook-1"}`, `{"episode_id":"ep-hook-1"}`}) {
		t.Fatalf("PreInsertHook payload mutations lost on retry: %v", seenPayloads)
	}
}
