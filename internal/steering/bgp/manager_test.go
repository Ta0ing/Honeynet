package bgp

import (
	"context"
	"runtime"
	"testing"
	"time"
)

func TestManagerStartIdempotentAcrossLeadershipFlips(t *testing.T) {
	mgr := NewManager(nil)
	defer mgr.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	before := runtime.NumGoroutine()
	for range 10 {
		mgr.Start(ctx)
	}
	time.Sleep(30 * time.Millisecond)
	after := runtime.NumGoroutine()
	if after-before > 2 {
		t.Fatalf("expected idempotent Start to spawn at most 1 watcher goroutine, grew from %d to %d", before, after)
	}
}
