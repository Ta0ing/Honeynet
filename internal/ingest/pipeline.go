package ingest

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"log"
	"runtime"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// DefaultShardMaxBatch caps each shard's deterministic flush batch size.
	DefaultShardMaxBatch = 1024
	// DefaultShardFlushInterval bounds per-shard buffering latency before flush.
	DefaultShardFlushInterval = 100 * time.Millisecond
	// DefaultRetryInitialBackoff is the initial backoff on transient processor failures.
	DefaultRetryInitialBackoff = 50 * time.Millisecond
	// DefaultRetryMaxBackoff caps exponential backoff on persistent downstream outages.
	DefaultRetryMaxBackoff = 5 * time.Second
)

// BatchProcessor consumes a deterministically ordered sub-batch for one source-affinity shard.
// Returning a non-nil error causes the shard to retry the exact same batch with bounded backoff
// without advancing the WAL committed cursor.
type BatchProcessor interface {
	ProcessBatch(ctx context.Context, shardID int, items []EventItem) error
}

// BatchProcessorFunc adapts a function to BatchProcessor.
type BatchProcessorFunc func(ctx context.Context, shardID int, items []EventItem) error

func (f BatchProcessorFunc) ProcessBatch(ctx context.Context, shardID int, items []EventItem) error {
	return f(ctx, shardID, items)
}

// DefaultShardCount returns min(8, max(2, GOMAXPROCS)).
func DefaultShardCount() int {
	n := runtime.GOMAXPROCS(0)
	if n < 2 {
		return 2
	}
	if n > 8 {
		return 8
	}
	return n
}

// ShardForEvent deterministically routes (domain_id, src_ip) to [0, shardCount)
// using stdlib FNV-1a 64-bit hashing.
func ShardForEvent(domainID, srcIP string, shardCount int) int {
	if shardCount <= 1 {
		return 0
	}
	h := fnv.New64a()
	_, _ = h.Write([]byte(domainID))
	_, _ = h.Write([]byte{'|'})
	_, _ = h.Write([]byte(srcIP))
	return int(h.Sum64() % uint64(shardCount))
}

// PipelineConfig configures the WAL-backed source-affinity sharded ingest pipeline.
type PipelineConfig struct {
	WAL                 WALConfig
	ShardCount          int
	MaxBatch            int
	FlushInterval       time.Duration
	ShardQueueSize      int
	RetryInitialBackoff time.Duration
	RetryMaxBackoff     time.Duration
	// PreInsertHook runs once per shard sub-batch synchronously before
	// Processor.ProcessBatch so callers (e.g. correlation) can enrich event
	// metadata such as episode_id before ClickHouse insertion. Original
	// EventIDs are enforced afterward so SubBatchBoundary idempotency holds
	// across retries and replays.
	PreInsertHook func(ctx context.Context, shardID int, items []EventItem) error
	Processor     BatchProcessor
}

func (c PipelineConfig) withDefaults() (PipelineConfig, error) {
	if c.Processor == nil {
		return PipelineConfig{}, errors.New("ingest BatchProcessor is required")
	}
	if c.ShardCount <= 0 {
		c.ShardCount = DefaultShardCount()
	}
	if c.MaxBatch <= 0 {
		c.MaxBatch = DefaultShardMaxBatch
	}
	if c.FlushInterval <= 0 {
		c.FlushInterval = DefaultShardFlushInterval
	}
	if c.ShardQueueSize <= 0 {
		c.ShardQueueSize = c.MaxBatch * 2
	}
	if c.RetryInitialBackoff <= 0 {
		c.RetryInitialBackoff = DefaultRetryInitialBackoff
	}
	if c.RetryMaxBackoff <= 0 {
		c.RetryMaxBackoff = DefaultRetryMaxBackoff
	}
	if c.RetryMaxBackoff < c.RetryInitialBackoff {
		c.RetryMaxBackoff = c.RetryInitialBackoff
	}
	return c, nil
}

// PipelineStats reports live WAL and shard processor telemetry.
type PipelineStats struct {
	WAL              WALStats
	ShardCount       int
	BatchesProcessed int64
	ItemsProcessed   int64
	Retries          int64
	ReplayedFrames   int64
	Draining         bool
}

type shardItem struct {
	pos          FramePos
	item         EventItem
	isReplayDone bool
}

type frameWatermark struct {
	// shardLastOffset tracks the final frame-local offset dispatched to each shard.
	shardLastOffset map[int]int
}

// watermarkCoordinator tracks per-frame completion across shards and persists
// atomic WALCursor checkpoints strictly after ProcessBatch succeeds.
type watermarkCoordinator struct {
	wal        *WAL
	shardCount int

	mu             sync.Mutex
	cursor         WALCursor
	frames         map[uint64]frameWatermark
	lastDispatched uint64
}

func newWatermarkCoordinator(wal *WAL, shardCount int) *watermarkCoordinator {
	cur := wal.Cursor()
	if cur.ShardCount != shardCount {
		// Shard layout changed across restarts; safely fall back to global CommittedSeq
		// and replay uncommitted frames (downstream EventID deduplication remains exact).
		cur.ShardCount = shardCount
		cur.ShardCommitted = make(map[int]FramePos)
		cur.PendingBoundaries = make(map[int]SubBatchBoundary)
	} else {
		if cur.ShardCommitted == nil {
			cur.ShardCommitted = make(map[int]FramePos)
		}
		if cur.PendingBoundaries == nil {
			cur.PendingBoundaries = make(map[int]SubBatchBoundary)
		}
	}
	return &watermarkCoordinator{
		wal:            wal,
		shardCount:     shardCount,
		cursor:         cur,
		frames:         make(map[uint64]frameWatermark),
		lastDispatched: cur.CommittedSeq,
	}
}

func (w *watermarkCoordinator) pendingBoundary(shardID int) (SubBatchBoundary, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	b, ok := w.cursor.PendingBoundaries[shardID]
	return b, ok
}

func (w *watermarkCoordinator) shouldSkipReplayItem(shardID int, pos FramePos) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if pos.Seq <= w.cursor.CommittedSeq {
		return true
	}
	committed, ok := w.cursor.ShardCommitted[shardID]
	return ok && pos.Compare(committed) <= 0
}

func (w *watermarkCoordinator) registerFrame(seq uint64, shardLastOffset map[int]int) error {
	w.mu.Lock()
	if seq > w.lastDispatched {
		w.lastDispatched = seq
	}
	if len(shardLastOffset) == 0 {
		// Empty frame can complete immediately once prior frames commit.
		w.frames[seq] = frameWatermark{}
		return w.advanceAndSaveLocked()
	}
	w.frames[seq] = frameWatermark{shardLastOffset: shardLastOffset}
	w.mu.Unlock()
	return nil
}

func (w *watermarkCoordinator) recordPendingBoundary(b SubBatchBoundary) error {
	w.mu.Lock()
	w.cursor.PendingBoundaries[b.ShardID] = b
	snapshot := w.cursor.clone()
	w.mu.Unlock()
	return w.wal.SaveCursor(snapshot)
}

func (w *watermarkCoordinator) clearPendingBoundary(shardID int) error {
	w.mu.Lock()
	if _, ok := w.cursor.PendingBoundaries[shardID]; !ok {
		w.mu.Unlock()
		return nil
	}
	delete(w.cursor.PendingBoundaries, shardID)
	snapshot := w.cursor.clone()
	w.mu.Unlock()
	return w.wal.SaveCursor(snapshot)
}

func (w *watermarkCoordinator) markShardCommitted(shardID int, end FramePos) error {
	w.mu.Lock()
	if prev, ok := w.cursor.ShardCommitted[shardID]; !ok || end.Compare(prev) > 0 {
		w.cursor.ShardCommitted[shardID] = end
	}
	delete(w.cursor.PendingBoundaries, shardID)
	return w.advanceAndSaveLocked()
}

func (w *watermarkCoordinator) advanceAndSaveLocked() error {
	advanced := w.cursor.CommittedSeq
	for {
		next := advanced + 1
		fw, ok := w.frames[next]
		if !ok {
			// If a frame was already skipped because every shard committed it before restart,
			// only advance past contiguous frames known to this coordinator.
			break
		}
		complete := true
		for sh, lastOff := range fw.shardLastOffset {
			committed, seen := w.cursor.ShardCommitted[sh]
			if !seen || committed.Compare(FramePos{Seq: next, Offset: lastOff}) < 0 {
				complete = false
				break
			}
		}
		if !complete {
			break
		}
		delete(w.frames, next)
		advanced = next
	}
	if advanced > w.cursor.CommittedSeq {
		w.cursor.CommittedSeq = advanced
	}
	snapshot := w.cursor.clone()
	w.mu.Unlock()
	return w.wal.SaveCursor(snapshot)
}

// Pipeline pairs a bounded segmented WAL with K source-affinity shard workers.
// All events with the same (domain_id, src_ip) are routed to the same shard so
// ordering is preserved without cross-shard locking.
type Pipeline struct {
	cfg PipelineConfig
	wal *WAL
	wm  *watermarkCoordinator

	mu             sync.Mutex
	dispatchMu     sync.Mutex
	submitWG       sync.WaitGroup
	started        bool
	draining       bool
	closed         bool
	nextDispatch   uint64
	reorderBuf     map[uint64][]EventItem
	replayedFrames int64

	shards  []chan shardItem
	flushCh []chan struct{}
	workerCtx context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup

	batchesProcessed atomic.Int64
	itemsProcessed   atomic.Int64
	retries          atomic.Int64
}

// OpenPipeline opens the WAL and constructs a Pipeline. Call Start to begin replay and workers.
func OpenPipeline(cfg PipelineConfig) (*Pipeline, error) {
	cfg, err := cfg.withDefaults()
	if err != nil {
		return nil, err
	}
	wal, err := OpenWAL(cfg.WAL)
	if err != nil {
		return nil, err
	}
	wm := newWatermarkCoordinator(wal, cfg.ShardCount)
	p := &Pipeline{
		cfg:          cfg,
		wal:          wal,
		wm:           wm,
		nextDispatch: wm.cursor.CommittedSeq + 1,
		reorderBuf:   make(map[uint64][]EventItem),
		shards:       make([]chan shardItem, cfg.ShardCount),
		flushCh:      make([]chan struct{}, cfg.ShardCount),
	}
	for i := 0; i < cfg.ShardCount; i++ {
		p.shards[i] = make(chan shardItem, cfg.ShardQueueSize)
		p.flushCh[i] = make(chan struct{}, 1)
	}
	return p, nil
}

// Start launches the K source-affinity shard workers and replays all uncommitted WAL frames.
func (p *Pipeline) Start(ctx context.Context) error {
	p.mu.Lock()
	if p.started {
		p.mu.Unlock()
		return nil
	}
	if p.closed {
		p.mu.Unlock()
		return ErrWALClosed
	}
	p.workerCtx, p.cancel = context.WithCancel(context.Background())
	p.started = true
	p.mu.Unlock()

	for i := 0; i < p.cfg.ShardCount; i++ {
		p.wg.Add(1)
		go p.runShard(i)
	}

	afterSeq := p.wm.cursor.CommittedSeq
	replayed, err := p.wal.Replay(afterSeq, func(frame WALFrame) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		p.mu.Lock()
		p.nextDispatch = frame.Seq + 1
		p.replayedFrames++
		p.mu.Unlock()
		return p.dispatchFrame(ctx, frame, true)
	})
	if err != nil {
		// Allow caller to inspect error while stopping workers cleanly without advancing cursor.
		p.cancel()
		p.wg.Wait()
		p.mu.Lock()
		p.started = false
		p.mu.Unlock()
		return fmt.Errorf("replay WAL after seq %d (recovered %d frames): %w", afterSeq, replayed, err)
	}
	// Release any shard waiting on a PendingBoundary whose End frame was truncated during recovery.
	for i := 0; i < p.cfg.ShardCount; i++ {
		select {
		case p.shards[i] <- shardItem{isReplayDone: true}:
		case <-ctx.Done():
			p.cancel()
			p.wg.Wait()
			p.mu.Lock()
			p.started = false
			p.mu.Unlock()
			return ctx.Err()
		}
	}
	return nil
}

// Submit durably appends items to the WAL via group commit and schedules them onto
// their source-affinity shards in strict sequence order.
// Returns ErrWALBackpressure when the WAL unconsumed bytes reach >= 85% of capacity.
func (p *Pipeline) Submit(ctx context.Context, items []EventItem) (uint64, error) {
	if len(items) == 0 {
		return 0, nil
	}
	p.mu.Lock()
	if !p.started {
		p.mu.Unlock()
		return 0, errors.New("ingest pipeline not started")
	}
	if p.draining || p.closed {
		p.mu.Unlock()
		return 0, ErrWALClosed
	}
	p.submitWG.Add(1)
	p.mu.Unlock()
	defer p.submitWG.Done()

	// Copy caller slice so subsequent mutation cannot affect async marshaling or dispatch.
	copied := make([]EventItem, len(items))
	copy(copied, items)

	seq, err := p.wal.Append(ctx, copied)
	if err != nil {
		return 0, err
	}

	// Ensure concurrent group-commit wakeups enter shards strictly in ascending seq order.
	p.mu.Lock()
	p.reorderBuf[seq] = copied
	p.mu.Unlock()

	p.dispatchMu.Lock()
	defer p.dispatchMu.Unlock()
	for {
		p.mu.Lock()
		batch, ok := p.reorderBuf[p.nextDispatch]
		if !ok {
			p.mu.Unlock()
			break
		}
		frame := WALFrame{Seq: p.nextDispatch, Items: batch}
		delete(p.reorderBuf, p.nextDispatch)
		p.nextDispatch++
		p.mu.Unlock()

		if err := p.dispatchFrame(p.workerCtx, frame, false); err != nil {
			return seq, err
		}
	}
	return seq, nil
}

func (p *Pipeline) dispatchFrame(ctx context.Context, frame WALFrame, isReplay bool) error {
	shardLastOffset := make(map[int]int)
	routed := make([]shardItem, 0, len(frame.Items))
	routedShard := make([]int, 0, len(frame.Items))
	for idx, item := range frame.Items {
		sh := ShardForEvent(item.DomainID, item.SourceIP, p.cfg.ShardCount)
		pos := FramePos{Seq: frame.Seq, Offset: idx}
		if isReplay && p.wm.shouldSkipReplayItem(sh, pos) {
			continue
		}
		shardLastOffset[sh] = idx
		routed = append(routed, shardItem{pos: pos, item: item})
		routedShard = append(routedShard, sh)
	}
	if err := p.wm.registerFrame(frame.Seq, shardLastOffset); err != nil {
		return err
	}
	for i, si := range routed {
		select {
		case p.shards[routedShard[i]] <- si:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

func (p *Pipeline) runShard(shardID int) {
	defer p.wg.Done()
	defer func() {
		if r := recover(); r != nil {
			log.Printf("panic recovered in ingest shard %d: %v\n%s", shardID, r, debug.Stack())
		}
	}()

	var buf []shardItem
	pending, hasPending := p.wm.pendingBoundary(shardID)
	timer := time.NewTimer(p.cfg.FlushInterval)
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	timerActive := false
	stopTimer := func() {
		if !timerActive {
			return
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timerActive = false
	}
	resetTimer := func() {
		stopTimer()
		timer.Reset(p.cfg.FlushInterval)
		timerActive = true
	}

	flush := func(count int) bool {
		if count <= 0 || len(buf) == 0 {
			return true
		}
		if count > len(buf) {
			count = len(buf)
		}
		batch := make([]EventItem, count)
		for i := 0; i < count; i++ {
			batch[i] = buf[i].item
		}
		boundary := SubBatchBoundary{
			ShardID:   shardID,
			Start:     buf[0].pos,
			End:       buf[count-1].pos,
			ItemCount: count,
			BatchHash: HashEventIDs(batch),
		}
		if err := p.wm.recordPendingBoundary(boundary); err != nil {
			// Cannot safely persist boundary before commit; keep items buffered and retry on context.
			return p.retryProcess(shardID, batch, boundary)
		}
		if !p.retryProcess(shardID, batch, boundary) {
			return false
		}
		if err := p.wm.markShardCommitted(shardID, boundary.End); err != nil {
			// Processor already succeeded; leave boundary for retry/idempotency rather than losing track.
			return false
		}
		p.batchesProcessed.Add(1)
		p.itemsProcessed.Add(int64(count))

		remaining := len(buf) - count
		if remaining > 0 {
			copy(buf, buf[count:])
			buf = buf[:remaining]
		} else {
			buf = buf[:0]
			stopTimer()
		}
		return true
	}

	appendItem := func(si shardItem) bool {
		if si.isReplayDone {
			if hasPending {
				hasPending = false
				if len(buf) == 0 {
					_ = p.wm.clearPendingBoundary(shardID)
					return true
				}
				for len(buf) > 0 {
					n := len(buf)
					if n > p.cfg.MaxBatch {
						n = p.cfg.MaxBatch
					}
					if !flush(n) {
						return false
					}
				}
			}
			return true
		}
		buf = append(buf, si)
		if hasPending && si.pos.Compare(pending.End) >= 0 {
			// Replay exact boundary length recorded before crash so ClickHouse
			// insert_deduplication_token receives the identical EventID slice.
			target := len(buf)
			hasPending = false
			return flush(target)
		}
		if len(buf) == 1 && !hasPending {
			resetTimer()
		}
		if len(buf) >= p.cfg.MaxBatch && !hasPending {
			return flush(p.cfg.MaxBatch)
		}
		return true
	}

	ch := p.shards[shardID]
	flushSig := p.flushCh[shardID]
	for {
		select {
		case si, ok := <-ch:
			if !ok {
				for len(buf) > 0 {
					n := len(buf)
					if n > p.cfg.MaxBatch {
						n = p.cfg.MaxBatch
					}
					if !flush(n) {
						stopTimer()
						return
					}
				}
				stopTimer()
				return
			}
			if !appendItem(si) {
				stopTimer()
				return
			}
		case <-flushSig:
			for len(buf) > 0 && !hasPending {
				n := len(buf)
				if n > p.cfg.MaxBatch {
					n = p.cfg.MaxBatch
				}
				if !flush(n) {
					stopTimer()
					return
				}
			}
		case <-timer.C:
			timerActive = false
			if len(buf) > 0 && !hasPending {
				if !flush(len(buf)) {
					return
				}
			}
		case <-p.workerCtx.Done():
			stopTimer()
			return
		}
	}
}

func (p *Pipeline) retryProcess(shardID int, items []EventItem, boundary SubBatchBoundary) bool {
	backoff := p.cfg.RetryInitialBackoff
	prepared := items
	hookDone := p.cfg.PreInsertHook == nil
	var origIDs []string
	if !hookDone {
		origIDs = make([]string, len(items))
		for i := range items {
			origIDs[i] = items[i].EventID
		}
	}

	nextBackoff := func() bool {
		p.retries.Add(1)
		_ = boundary // preserved identically across retries for downstream deduplication
		t := time.NewTimer(backoff)
		select {
		case <-t.C:
		case <-p.workerCtx.Done():
			t.Stop()
			return false
		}
		backoff *= 2
		if backoff > p.cfg.RetryMaxBackoff {
			backoff = p.cfg.RetryMaxBackoff
		}
		return true
	}

	for !hookDone {
		attempt := make([]EventItem, len(items))
		copy(attempt, items)
		if err := p.cfg.PreInsertHook(p.workerCtx, shardID, attempt); err != nil {
			if p.workerCtx.Err() != nil {
				return false
			}
			if !nextBackoff() {
				return false
			}
			continue
		}
		// Enforce original EventIDs so SubBatchBoundary and downstream
		// ClickHouse insert_deduplication_token remain deterministic.
		for i := range attempt {
			attempt[i].EventID = origIDs[i]
		}
		prepared = attempt
		hookDone = true
		backoff = p.cfg.RetryInitialBackoff
	}

	for {
		// Pass a fresh slice view so a misbehaving processor cannot mutate retries.
		attempt := make([]EventItem, len(prepared))
		copy(attempt, prepared)
		err := p.cfg.Processor.ProcessBatch(p.workerCtx, shardID, attempt)
		if err == nil {
			return true
		}
		if p.workerCtx.Err() != nil {
			return false
		}
		if !nextBackoff() {
			return false
		}
	}
}

// Drain stops accepting new submissions, flushes the WAL and all shards, and waits
// until all committed frames are processed or ctx expires. If ctx expires during a
// persistent downstream outage, retries are cancelled WITHOUT advancing uncommitted
// WAL cursors so restart replays them with zero silent drops.
func (p *Pipeline) Drain(ctx context.Context) error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	wasStarted := p.started
	p.draining = true
	p.mu.Unlock()

	if wasStarted {
		_ = p.wal.Flush()
		submitsDone := make(chan struct{})
		go func() {
			p.submitWG.Wait()
			close(submitsDone)
		}()
		select {
		case <-submitsDone:
		case <-ctx.Done():
			p.cancel()
			<-submitsDone
		}
		for i := range p.shards {
			close(p.shards[i])
		}
		done := make(chan struct{})
		go func() {
			p.wg.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-ctx.Done():
			p.cancel()
			<-done
			p.mu.Lock()
			p.closed = true
			p.mu.Unlock()
			_ = p.wal.Close()
			return ctx.Err()
		}
		p.cancel()
	}

	p.mu.Lock()
	p.closed = true
	p.mu.Unlock()
	return p.wal.Close()
}

// Close gracefully drains with a bounded 30-second timeout.
func (p *Pipeline) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return p.Drain(ctx)
}

// WAL returns the underlying WAL for diagnostics or direct recovery inspection.
func (p *Pipeline) WAL() *WAL { return p.wal }

// Stats returns a point-in-time telemetry snapshot.
func (p *Pipeline) Stats() PipelineStats {
	p.mu.Lock()
	draining := p.draining
	replayed := p.replayedFrames
	p.mu.Unlock()
	return PipelineStats{
		WAL:              p.wal.Stats(),
		ShardCount:       p.cfg.ShardCount,
		BatchesProcessed: p.batchesProcessed.Load(),
		ItemsProcessed:   p.itemsProcessed.Load(),
		Retries:          p.retries.Load(),
		ReplayedFrames:   replayed,
		Draining:         draining,
	}
}
