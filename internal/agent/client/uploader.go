package client

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptrace"
	"slices"
	"sync"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/agent/queue"
)

var (
	errEventTooLarge = errors.New("single event exceeds batch limit")
	errUploadPending = errors.New("events awaiting confirmation")
	uploadWriters    = sync.Pool{New: func() any { return gzip.NewWriter(io.Discard) }}
)

func (c *Client) runUploader(ctx context.Context) {
	for ctx.Err() == nil {
		// Idle queues wake only on new events, independently of heartbeats.
		if c.queue.Len() == 0 {
			select {
			case <-ctx.Done():
				return
			case <-c.queue.Notify():
			}
		}
		if err := c.flush(ctx); err != nil && ctx.Err() == nil {
			c.upload.backoff(ctx, err)
		}
	}
}

func (c *Client) flush(ctx context.Context) error {
	events := c.queue.Batch(protocol.MaxBatchEvents)
	for len(events) > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		body, count, err := encodeBatch(events)
		if errors.Is(err, errEventTooLarge) {
			if err := c.quarantine([]queue.DeadLetterRequest{{EventID: events[0].EventID, Reason: err.Error()}}); err != nil {
				c.upload.failed(false)
				return err
			}
			c.upload.confirmed(0, c.queue.Stats())
			events = events[1:]
			continue
		}
		if err != nil {
			c.upload.failed(false)
			return err
		}
		if err := c.uploadBatch(ctx, events[:count], body); err != nil {
			return err
		}
		events = events[count:]
	}
	return nil
}

// encodeBatch first fits a JSON array, then shrinks its prefix until the
// complete gzip stream fits. Only a failed singleton proves a permanent limit.
func encodeBatch(events []protocol.Event) ([]byte, int, error) {
	events = events[:min(len(events), protocol.MaxBatchEvents)]
	data := []byte{'['}
	ends := make([]int, 0, len(events))
	seen := make(map[string]struct{}, len(events))
	for _, event := range events {
		// Receipts identify events only by ID. The server rejects a second
		// occurrence in one request, so leave it at the head of the next batch.
		if _, duplicate := seen[event.EventID]; duplicate {
			break
		}
		seen[event.EventID] = struct{}{}
		raw, err := json.Marshal(event)
		if err != nil {
			return nil, 0, err
		}
		if len(ends) != 0 {
			data = append(data, ',')
		}
		if size := len(data) + len(raw) + 1; size > protocol.MaxBatchJSONBytes {
			if len(ends) == 0 {
				return nil, 0, fmt.Errorf("%w: JSON %d > %d bytes", errEventTooLarge, size, protocol.MaxBatchJSONBytes)
			}
			break
		}
		if len(ends) == 0 {
			data = slices.Grow(data, min((len(raw)+1)*len(events), protocol.MaxBatchJSONBytes-1))
		}
		data = append(data, raw...)
		ends = append(ends, len(data))
	}

	var body bytes.Buffer
	writer := uploadWriters.Get().(*gzip.Writer)
	defer func() {
		writer.Reset(io.Discard)
		uploadWriters.Put(writer)
	}()
	for count := len(ends); count > 0; {
		body.Reset()
		writer.Reset(&body)
		batch := append(data[:ends[count-1]], ']')
		if _, err := writer.Write(batch); err != nil {
			return nil, 0, err
		}
		if err := writer.Close(); err != nil {
			return nil, 0, err
		}
		if body.Len() <= protocol.MaxBatchWireBytes {
			return body.Bytes(), count, nil
		}
		if count == 1 {
			return nil, 0, fmt.Errorf("%w: gzip %d > %d bytes", errEventTooLarge, body.Len(), protocol.MaxBatchWireBytes)
		}
		// Estimate a prefix by compression ratio. Shrink at least a quarter
		// by bytes so a large first event can't force repeated near-full runs.
		target := min(len(batch)*3/4, int(int64(len(batch))*protocol.MaxBatchWireBytes/int64(body.Len())))
		next, _ := slices.BinarySearch(ends[:count], target)
		count = max(1, next)
	}
	return nil, 0, nil
}

func (c *Client) uploadBatch(ctx context.Context, events []protocol.Event, body []byte) (err error) {
	var ack time.Duration
	var congested bool
	defer func() {
		if err == nil {
			c.upload.confirmed(ack, c.queue.Stats())
		} else if ctx.Err() == nil {
			c.upload.failed(congested)
		}
	}()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.AgentURL+"/agent/v1/events:batch", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	req = req.WithContext(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			if !info.Reused {
				c.upload.newConnection()
			}
		},
	}))
	start, err := c.upload.wait(ctx)
	if err != nil {
		return err
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		congested = true
		return err
	}
	defer resp.Body.Close()
	// Lost or incomplete receipts and overload responses warrant slowing
	// down. A proxy's 413, for instance, only needs the regular retry.
	congested = resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusRequestTimeout ||
		resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500
	data, err := io.ReadAll(io.LimitReader(resp.Body, protocol.MaxBatchJSONBytes+1))
	if err != nil {
		return err
	}
	if len(data) > protocol.MaxBatchJSONBytes {
		return errors.New("upload response too large")
	}
	var result apiEnvelope[struct {
		AckIDs []string `json:"ack_ids"`
		Reject []struct {
			EventID string `json:"event_id"`
			Reason  string `json:"reason"`
			Fatal   bool   `json:"fatal"`
		} `json:"reject"`
	}]
	err = json.Unmarshal(data, &result)
	if resp.StatusCode != http.StatusOK || result.Code != "" {
		return fmt.Errorf("status %d: %s", resp.StatusCode, result.Message)
	}
	if err != nil {
		return err
	}

	// Validate the entire response against this request before changing the
	// queue. Later split batches and concurrent enqueues are still unsent.
	expected := make(map[string]int, len(events))
	for _, event := range events {
		expected[event.EventID]++
	}
	for _, id := range result.Data.AckIDs {
		if expected[id] == 0 {
			return errors.New("unexpected event acknowledgement")
		}
		expected[id]--
	}
	fatal := make([]queue.DeadLetterRequest, 0, len(result.Data.Reject))
	for _, rejected := range result.Data.Reject {
		if expected[rejected.EventID] == 0 {
			return errors.New("unexpected event rejection")
		}
		expected[rejected.EventID]--
		if rejected.Fatal {
			fatal = append(fatal, queue.DeadLetterRequest{EventID: rejected.EventID, Reason: rejected.Reason})
		}
	}
	// Stop measuring before local persistence. A disk error on a complete
	// receipt warrants retry but is not evidence of network congestion.
	pending := len(events) - len(result.Data.AckIDs) - len(fatal)
	congested = pending != 0
	if len(result.Data.AckIDs) > 0 {
		ack = max(time.Millisecond, time.Since(start))
	}
	if len(fatal) > 0 {
		if err := c.quarantine(fatal); err != nil {
			return err
		}
	}
	if err := c.queue.Ack(result.Data.AckIDs); err != nil {
		return err
	}
	if pending != 0 {
		return fmt.Errorf("%w: %d of %d", errUploadPending, pending, len(events))
	}
	return nil
}

func (c *Client) quarantine(rejected []queue.DeadLetterRequest) error {
	moved, err := c.queue.MoveToDeadLetter(rejected)
	if err != nil {
		return fmt.Errorf("persist permanently rejected events: %w", err)
	}
	if len(moved) == 0 {
		return errors.New("no rejected event persisted")
	}
	for _, record := range moved {
		log.Printf("event %s permanently rejected (%s); preserved in %s", record.Event.EventID, record.Reason, c.queue.DeadLetterPath())
	}
	return nil
}
