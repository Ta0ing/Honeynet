package vault

import (
	"bytes"
	"context"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type blockingReader struct {
	started chan struct{}
	release <-chan struct{}
	data    []byte
	once    sync.Once
	read    bool
}

func (b *blockingReader) Read(p []byte) (int, error) {
	b.once.Do(func() { close(b.started) })
	<-b.release
	if b.read {
		return 0, io.EOF
	}
	n := copy(p, b.data)
	b.read = true
	return n, io.EOF
}

func TestPutStreamCapsConcurrentUploads(t *testing.T) {
	v, err := New(Config{RootDir: t.TempDir(), MasterKey: testKey(t)})
	if err != nil {
		t.Fatal(err)
	}
	if cap(v.putSem) != maxConcurrentPuts {
		t.Fatalf("putSem cap = %d, want %d", cap(v.putSem), maxConcurrentPuts)
	}

	release := make(chan struct{})
	var active atomic.Int32
	var maxSeen atomic.Int32
	var wg sync.WaitGroup
	const total = maxConcurrentPuts + 3
	started := make([]chan struct{}, total)
	for i := range total {
		started[i] = make(chan struct{})
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			payload := bytes.Repeat([]byte{byte(idx + 1)}, 16)
			br := &blockingReader{started: started[idx], release: release, data: payload}
			wrapped := &concurrencyCountingReader{r: br, active: &active, maxSeen: &maxSeen}
			if _, _, err := v.PutStream(context.Background(), ObjectHeader{ArtifactKind: ArtifactKindSample}, wrapped); err != nil {
				t.Errorf("PutStream %d failed: %v", idx, err)
			}
		}(i)
	}

	// Exactly maxConcurrentPuts uploads may enter their reader concurrently.
	time.Sleep(100 * time.Millisecond)
	if got := maxSeen.Load(); got > maxConcurrentPuts {
		t.Fatalf("concurrent uploads = %d exceeded cap %d", got, maxConcurrentPuts)
	}
	if got := active.Load(); got != maxConcurrentPuts {
		t.Fatalf("expected %d active uploads blocked on semaphore, got %d", maxConcurrentPuts, got)
	}
	close(release)
	wg.Wait()
	if got := maxSeen.Load(); got != maxConcurrentPuts {
		t.Fatalf("peak concurrent uploads = %d, want %d", got, maxConcurrentPuts)
	}
}

type concurrencyCountingReader struct {
	r       io.Reader
	active  *atomic.Int32
	maxSeen *atomic.Int32
	entered sync.Once
	done    bool
}

func (c *concurrencyCountingReader) Read(p []byte) (int, error) {
	c.entered.Do(func() {
		cur := c.active.Add(1)
		for {
			prev := c.maxSeen.Load()
			if cur <= prev || c.maxSeen.CompareAndSwap(prev, cur) {
				break
			}
		}
	})
	n, err := c.r.Read(p)
	if err == io.EOF && !c.done {
		c.done = true
		c.active.Add(-1)
	}
	return n, err
}
