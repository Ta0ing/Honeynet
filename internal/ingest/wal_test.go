package ingest

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func makeTestEvent(id, domainID, srcIP string) EventItem {
	return EventItem{
		EventID:   id,
		NodeID:    "node-1",
		DomainID:  domainID,
		Service:   "ssh",
		EventType: "ssh.credential",
		EventTime: time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC),
		SourceIP:  srcIP,
		Payload:   []byte(`{"username":"root"}`),
	}
}

func TestWALSegmentRotationGroupCommitAndReplay(t *testing.T) {
	dir := t.TempDir()
	var syncCalls atomic.Int64
	wal, err := OpenWAL(WALConfig{
		Dir:             dir,
		MaxTotalBytes:   64 << 10,
		SegmentBytes:    2048,
		FlushInterval:   5 * time.Millisecond,
		FlushBatchCount: 32,
		SyncFunc: func(f *os.File) error {
			syncCalls.Add(1)
			return f.Sync()
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Concurrent appends should be coalesced by group commit.
	const total = 24
	seqs := make([]uint64, total)
	errs := make([]error, total)
	var wg sync.WaitGroup
	for i := 0; i < total; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ev := makeTestEvent(fmt.Sprintf("evt-%03d", idx), "dom-a", "192.0.2.10")
			seq, err := wal.Append(context.Background(), []EventItem{ev})
			seqs[idx] = seq
			errs[idx] = err
		}(i)
	}
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("append %d failed: %v", i, err)
		}
		if seqs[i] == 0 {
			t.Fatalf("append %d returned seq 0", i)
		}
	}
	stats := wal.Stats()
	if stats.SegmentCount < 2 {
		t.Fatalf("expected segment rotation, got %d segments", stats.SegmentCount)
	}
	if stats.NextSeq != total {
		t.Fatalf("nextSeq = %d, want %d", stats.NextSeq, total)
	}
	if stats.GroupCommits >= total {
		t.Fatalf("expected group commit coalescing, got %d group commits for %d appends", stats.GroupCommits, total)
	}
	if err := wal.Close(); err != nil {
		t.Fatal(err)
	}

	// Reopen and verify full durable recovery and replay order.
	wal2, err := OpenWAL(WALConfig{
		Dir:           dir,
		MaxTotalBytes: 64 << 10,
		SegmentBytes:  2048,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer wal2.Close()

	var replayed []uint64
	count, err := wal2.Replay(0, func(frame WALFrame) error {
		replayed = append(replayed, frame.Seq)
		return nil
	})
	if err != nil {
		t.Fatalf("replay failed: %v", err)
	}
	if count != total {
		t.Fatalf("replayed %d frames, want %d", count, total)
	}
	for i := 1; i < len(replayed); i++ {
		if replayed[i] != replayed[i-1]+1 {
			t.Fatalf("non-contiguous replay seq: %v", replayed)
		}
	}

	// Committing cursor reclaims closed segments and reduces unconsumed bytes.
	prevDisk := wal2.Stats().SegmentCount
	if err := wal2.SaveCursor(WALCursor{CommittedSeq: total}); err != nil {
		t.Fatal(err)
	}
	after := wal2.Stats()
	if after.UnconsumedBytes != 0 {
		t.Fatalf("unconsumed bytes after full commit = %d, want 0", after.UnconsumedBytes)
	}
	if after.SegmentCount >= prevDisk {
		t.Fatalf("expected closed segments reclaimed: before=%d after=%d", prevDisk, after.SegmentCount)
	}
	// Cursor must never regress.
	if err := wal2.SaveCursor(WALCursor{CommittedSeq: 3}); err != nil {
		t.Fatal(err)
	}
	if wal2.Cursor().CommittedSeq != total {
		t.Fatalf("cursor regressed to %d, want %d", wal2.Cursor().CommittedSeq, total)
	}
}

func TestWALBackpressureAt85PercentAndRecovery(t *testing.T) {
	dir := t.TempDir()
	const maxBytes int64 = 4096
	wal, err := OpenWAL(WALConfig{
		Dir:               dir,
		MaxTotalBytes:     maxBytes,
		SegmentBytes:      maxBytes,
		BackpressureRatio: 0.85,
		FlushInterval:     1 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer wal.Close()

	// Append events until backpressure triggers.
	var lastSeq uint64
	var hitBackpressure bool
	var usedBeforeReject int64
	for i := 0; i < 100; i++ {
		ev := makeTestEvent(fmt.Sprintf("bp-%03d", i), "dom-a", "198.51.100.5")
		ev.Payload = []byte(`{"pad":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}`)
		seq, err := wal.Append(context.Background(), []EventItem{ev})
		if errors.Is(err, ErrWALBackpressure) {
			hitBackpressure = true
			usedBeforeReject = wal.Stats().UnconsumedBytes
			break
		}
		if err != nil {
			t.Fatalf("unexpected append error at %d: %v", i, err)
		}
		lastSeq = seq
	}
	if !hitBackpressure {
		t.Fatal("expected ErrWALBackpressure before filling 100 frames")
	}
	threshold := int64(maxBytes * 85 / 100)
	if usedBeforeReject < threshold && usedBeforeReject+200 < maxBytes {
		t.Fatalf("backpressure triggered too early: used=%d threshold=%d", usedBeforeReject, threshold)
	}
	if wal.Stats().BackpressureRejections == 0 {
		t.Fatal("expected BackpressureRejections counter > 0")
	}

	// Committing cursor clears backpressure and allows new appends.
	if err := wal.SaveCursor(WALCursor{CommittedSeq: lastSeq}); err != nil {
		t.Fatal(err)
	}
	if wal.Stats().BackpressureActive {
		t.Fatal("backpressure should clear after committing all frames")
	}
	if _, err := wal.Append(context.Background(), []EventItem{makeTestEvent("bp-after", "dom-a", "198.51.100.5")}); err != nil {
		t.Fatalf("append after cursor commit failed: %v", err)
	}
}

func TestWALDetectsCRCCorruptionAndRecoversValidPrefix(t *testing.T) {
	dir := t.TempDir()
	wal, err := OpenWAL(WALConfig{
		Dir:           dir,
		MaxTotalBytes: 64 << 10,
		SegmentBytes:  64 << 10,
		FlushInterval: 1 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 5; i++ {
		if _, err := wal.Append(context.Background(), []EventItem{makeTestEvent(fmt.Sprintf("ok-%d", i), "dom-a", "203.0.113.1")}); err != nil {
			t.Fatal(err)
		}
	}
	if err := wal.Close(); err != nil {
		t.Fatal(err)
	}

	segPath := filepath.Join(dir, segmentFileName(1))
	data, err := os.ReadFile(segPath)
	if err != nil {
		t.Fatal(err)
	}
	// Flip a byte inside frame 4's payload while keeping frames 1..3 intact.
	offset := 0
	for frameIdx := 0; frameIdx < 3; frameIdx++ {
		pLen := int(binary.BigEndian.Uint32(data[offset : offset+4]))
		offset += walFrameHeaderBytes + pLen
	}
	data[offset+walFrameHeaderBytes+5] ^= 0xFF
	if err := os.WriteFile(segPath, data, 0o600); err != nil {
		t.Fatal(err)
	}

	// StrictRecovery rejects corrupt WAL.
	if _, err := OpenWAL(WALConfig{Dir: dir, MaxTotalBytes: 64 << 10, SegmentBytes: 64 << 10, StrictRecovery: true}); !errors.Is(err, ErrWALCorrupt) {
		t.Fatalf("StrictRecovery error = %v, want ErrWALCorrupt", err)
	}

	// Default crash recovery truncates the corrupt tail and preserves frames 1..3.
	recovered, err := OpenWAL(WALConfig{Dir: dir, MaxTotalBytes: 64 << 10, SegmentBytes: 64 << 10})
	if err != nil {
		t.Fatalf("recovery OpenWAL failed: %v", err)
	}
	defer recovered.Close()

	rep := recovered.RecoveryReport()
	if rep.CorruptFrames != 1 || rep.TruncatedBytes == 0 {
		t.Fatalf("unexpected recovery report: %+v", rep)
	}

	var gotIDs []string
	if _, err := recovered.Replay(0, func(f WALFrame) error {
		for _, item := range f.Items {
			gotIDs = append(gotIDs, item.EventID)
		}
		return nil
	}); err != nil {
		t.Fatalf("replay after tail truncation failed: %v", err)
	}
	if len(gotIDs) != 3 || gotIDs[0] != "ok-1" || gotIDs[2] != "ok-3" {
		t.Fatalf("recovered IDs = %v, want [ok-1 ok-2 ok-3]", gotIDs)
	}

	// Subsequent appends stay aligned and replay cleanly.
	if _, err := recovered.Append(context.Background(), []EventItem{makeTestEvent("post-repair", "dom-a", "203.0.113.1")}); err != nil {
		t.Fatalf("append after recovery failed: %v", err)
	}
	var allIDs []string
	if _, err := recovered.Replay(0, func(f WALFrame) error {
		for _, item := range f.Items {
			allIDs = append(allIDs, item.EventID)
		}
		return nil
	}); err != nil {
		t.Fatalf("replay after new append failed: %v", err)
	}
	if len(allIDs) != 4 || allIDs[3] != "post-repair" {
		t.Fatalf("post-repair IDs = %v", allIDs)
	}
}

func TestWALCorruptMiddleSegmentFailsOpen(t *testing.T) {
	dir := t.TempDir()
	wal, err := OpenWAL(WALConfig{
		Dir:           dir,
		MaxTotalBytes: 64 << 10,
		SegmentBytes:  512,
		FlushInterval: 1 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		ev := makeTestEvent(fmt.Sprintf("mid-%02d", i), "dom-a", "203.0.113.2")
		ev.Payload = []byte(`{"pad":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}`)
		if _, err := wal.Append(context.Background(), []EventItem{ev}); err != nil {
			t.Fatal(err)
		}
	}
	if err := wal.Close(); err != nil {
		t.Fatal(err)
	}
	if wal.Stats().SegmentCount < 2 {
		t.Fatalf("expected >= 2 segments, got %d", wal.Stats().SegmentCount)
	}
	seg1 := filepath.Join(dir, segmentFileName(1))
	data, err := os.ReadFile(seg1)
	if err != nil {
		t.Fatal(err)
	}
	data[len(data)-1] ^= 0x55
	if err := os.WriteFile(seg1, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenWAL(WALConfig{Dir: dir, MaxTotalBytes: 64 << 10, SegmentBytes: 512}); !errors.Is(err, ErrWALCorrupt) {
		t.Fatalf("corrupt non-tail segment error = %v, want ErrWALCorrupt", err)
	}
}

func TestWALCursorPermissionsAre0600(t *testing.T) {
	dir := t.TempDir()
	wal, err := OpenWAL(WALConfig{Dir: dir, MaxTotalBytes: 64 << 10, SegmentBytes: 64 << 10})
	if err != nil {
		t.Fatal(err)
	}
	defer wal.Close()
	if _, err := wal.Append(context.Background(), []EventItem{makeTestEvent("perm-1", "dom-a", "192.0.2.1")}); err != nil {
		t.Fatal(err)
	}
	if err := wal.SaveCursor(WALCursor{CommittedSeq: 1}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{segmentFileName(1), walCursorFile} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("stat %s: %v", name, err)
		}
		if mode := info.Mode().Perm(); mode != 0o600 {
			t.Fatalf("%s mode = %o, want 0600", name, mode)
		}
	}
}

func TestWALGroupCommitPartialRotationFailureCommitsPrefixOnly(t *testing.T) {
	dir := t.TempDir()
	var syncCalls atomic.Int32
	var failSecondSync atomic.Bool
	wal, err := OpenWAL(WALConfig{
		Dir:             dir,
		MaxTotalBytes:   64 << 10,
		SegmentBytes:    520, // ~2 frames per segment so a 4-frame group spans rotation
		FlushInterval:   40 * time.Millisecond,
		FlushBatchCount: 4,
		SyncFunc: func(f *os.File) error {
			n := syncCalls.Add(1)
			if failSecondSync.Load() && n == 2 {
				return errors.New("injected post-rotation sync failure")
			}
			return f.Sync()
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	failSecondSync.Store(true)
	const count = 4
	seqs := make([]uint64, count)
	errs := make([]error, count)
	var wg sync.WaitGroup
	for i := 0; i < count; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ev := makeTestEvent(fmt.Sprintf("rot-%d", idx), "dom-a", "192.0.2.55")
			ev.Payload = []byte(`{"pad":"0123456789abcdef0123456789abcdef0123456789abcdef"}`)
			seqs[idx], errs[idx] = wal.Append(context.Background(), []EventItem{ev})
		}(i)
	}
	wg.Wait()

	var okSeqs []uint64
	var failCount int
	for i := 0; i < count; i++ {
		if errs[i] == nil {
			okSeqs = append(okSeqs, seqs[i])
		} else {
			failCount++
		}
	}
	if len(okSeqs) == 0 || failCount == 0 {
		t.Fatalf("expected split prefix success + suffix failure, got ok=%v failCount=%d errs=%v", okSeqs, failCount, errs)
	}
	wantNext := wal.Stats().NextSeq + 1
	if wantNext != uint64(len(okSeqs))+1 {
		t.Fatalf("nextSeq mismatch after partial rotation failure: stats.NextSeq=%d ok=%v", wal.Stats().NextSeq, okSeqs)
	}

	// Next append after recovery must continue strictly monotonically without reusing seq IDs.
	nextSeq, err := wal.Append(context.Background(), []EventItem{makeTestEvent("rot-after", "dom-a", "192.0.2.55")})
	if err != nil {
		t.Fatalf("append after partial rotation failure failed: %v", err)
	}
	if nextSeq != wantNext {
		t.Fatalf("nextSeq = %d, want %d (duplicate seq risk!)", nextSeq, wantNext)
	}
	if err := wal.Close(); err != nil {
		t.Fatal(err)
	}

	// Reopen and verify all committed frames have unique contiguous seqs.
	wal2, err := OpenWAL(WALConfig{Dir: dir, MaxTotalBytes: 64 << 10, SegmentBytes: 520})
	if err != nil {
		t.Fatalf("reopen failed: %v", err)
	}
	defer wal2.Close()
	var gotSeqs []uint64
	if _, err := wal2.Replay(0, func(f WALFrame) error {
		gotSeqs = append(gotSeqs, f.Seq)
		return nil
	}); err != nil {
		t.Fatalf("replay failed: %v", err)
	}
	if len(gotSeqs) != len(okSeqs)+1 {
		t.Fatalf("replayed %d frames (%v), want %d", len(gotSeqs), gotSeqs, len(okSeqs)+1)
	}
	for i := 1; i < len(gotSeqs); i++ {
		if gotSeqs[i] != gotSeqs[i-1]+1 {
			t.Fatalf("non-contiguous/duplicate seqs after reopen: %v", gotSeqs)
		}
	}
}
