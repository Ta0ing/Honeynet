package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/honeynet/honeynet/internal/agent/pots"
	"github.com/honeynet/honeynet/internal/agent/protocol"
)

const maxConcurrentArtifactUploads = 8

var (
	errVaultQuotaExceeded        = errors.New("artifact vault quota exceeded (507)")
	errArtifactClientUnavailable = errors.New("mTLS HTTP client is not configured for artifact upload")
)

func (c *Client) artifactSemaphore() chan struct{} {
	c.artifactSemOnce.Do(func() {
		if c.artifactSem == nil {
			c.artifactSem = make(chan struct{}, maxConcurrentArtifactUploads)
		}
	})
	return c.artifactSem
}

func isCanonicalSHA256(raw string) bool {
	if len(raw) != 64 {
		return false
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func canonicalArtifactKind(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "pcap", "pcap_slice":
		return "pcap_slice"
	default:
		return "malware_sample"
	}
}

func (c *Client) artifactHTTPClient() *http.Client {
	base := c.httpClient()
	if base == nil {
		return nil
	}
	copied := *base
	copied.Timeout = 60 * time.Second
	return &copied
}

func (c *Client) uploadBaseContext() context.Context {
	c.clientMu.RLock()
	ctx := c.uploadCtx
	c.clientMu.RUnlock()
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

func (c *Client) handleCapturedUpload(stream *pots.UploadStream) {
	defer stream.Cleanup()
	if stream == nil || stream.Size <= 0 || stream.Size > protocol.ResponsePCAPMaxBytes {
		return
	}
	sha := strings.ToLower(strings.TrimSpace(stream.SHA256))
	if !isCanonicalSHA256(sha) {
		return
	}
	sem := c.artifactSemaphore()
	select {
	case sem <- struct{}{}:
		defer func() { <-sem }()
	default:
		log.Printf("artifact %s skipped: upload concurrency limit (%d) reached", sha[:12], cap(sem))
		return
	}
	ctx, cancel := context.WithTimeout(c.uploadBaseContext(), 45*time.Second)
	defer cancel()
	if _, err := c.uploadArtifactStream(ctx, stream.Kind, sha, stream.Size, stream.EventID, stream.Open); err != nil {
		if errors.Is(err, errVaultQuotaExceeded) {
			log.Printf("artifact %s skipped: vault quota exceeded (507)", sha[:12])
			return
		}
		if ctx.Err() == nil {
			log.Printf("artifact %s upload degraded: %v", sha[:12], err)
		}
	}
}

func (c *Client) uploadPCAPArtifact(ctx context.Context, lease protocol.ResponseLease, sha256Hex string, r io.Reader) error {
	sha := strings.ToLower(strings.TrimSpace(sha256Hex))
	if !isCanonicalSHA256(sha) {
		return fmt.Errorf("invalid pcap sha256 %q", sha256Hex)
	}
	if r == nil {
		return errors.New("nil pcap stream")
	}

	var (
		size   int64
		openFn func() (io.ReadCloser, error)
	)
	switch src := r.(type) {
	case *os.File:
		info, err := src.Stat()
		if err != nil {
			return err
		}
		pos, err := src.Seek(0, io.SeekCurrent)
		if err != nil {
			return err
		}
		size = info.Size() - pos
		openFn = func() (io.ReadCloser, error) {
			if _, err := src.Seek(pos, io.SeekStart); err != nil {
				return nil, err
			}
			return io.NopCloser(src), nil
		}
	case io.ReadSeeker:
		start, err := src.Seek(0, io.SeekCurrent)
		if err != nil {
			return err
		}
		end, err := src.Seek(0, io.SeekEnd)
		if err != nil {
			return err
		}
		if _, err := src.Seek(start, io.SeekStart); err != nil {
			return err
		}
		size = end - start
		openFn = func() (io.ReadCloser, error) {
			if _, err := src.Seek(start, io.SeekStart); err != nil {
				return nil, err
			}
			return io.NopCloser(src), nil
		}
	default:
		data, err := io.ReadAll(io.LimitReader(r, protocol.ResponsePCAPMaxBytes+1))
		if err != nil {
			return err
		}
		size = int64(len(data))
		openFn = func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(data)), nil
		}
	}
	if size <= 0 || size > protocol.ResponsePCAPMaxBytes {
		return fmt.Errorf("pcap size %d out of bounds (1..%d)", size, protocol.ResponsePCAPMaxBytes)
	}
	_, err := c.uploadArtifactStream(ctx, "pcap_slice", sha, size, lease.EpisodeID, openFn)
	if errors.Is(err, errVaultQuotaExceeded) {
		log.Printf("pcap artifact %s skipped: vault quota exceeded (507)", sha[:12])
		return err
	}
	if err != nil && ctx.Err() == nil {
		log.Printf("pcap artifact %s upload degraded: %v", sha[:12], err)
	}
	return err
}

func (c *Client) uploadArtifactStream(
	ctx context.Context,
	kind string,
	sha string,
	size int64,
	sourceEventID string,
	openReader func() (io.ReadCloser, error),
) (bool, error) {
	sha = strings.ToLower(strings.TrimSpace(sha))
	if !isCanonicalSHA256(sha) {
		return false, fmt.Errorf("invalid artifact sha256 %q", sha)
	}
	if size < 0 || size > protocol.ResponsePCAPMaxBytes {
		return false, fmt.Errorf("artifact size %d exceeds limit %d", size, protocol.ResponsePCAPMaxBytes)
	}
	if openReader == nil {
		return false, errors.New("nil artifact reader factory")
	}
	hc := c.artifactHTTPClient()
	if hc == nil {
		return false, errArtifactClientUnavailable
	}
	endpoint := strings.TrimRight(c.cfg.AgentURL, "/") + "/agent/v1/artifacts/" + sha

	// Step 1: Zero-byte CAS deduplication check.
	headReq, err := http.NewRequestWithContext(ctx, http.MethodHead, endpoint, http.NoBody)
	if err != nil {
		return false, err
	}
	headResp, err := hc.Do(headReq)
	if err != nil {
		return false, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(headResp.Body, 4096))
	_ = headResp.Body.Close()

	switch headResp.StatusCode {
	case http.StatusOK:
		return true, nil
	case http.StatusInsufficientStorage:
		return false, errVaultQuotaExceeded
	case http.StatusNotFound:
		// Proceed to streaming PUT below.
	default:
		return false, fmt.Errorf("HEAD artifact %s: status %d", sha[:12], headResp.StatusCode)
	}

	// Step 2: Streaming upload on 404 miss.
	body, err := openReader()
	if err != nil {
		return false, err
	}
	defer body.Close()

	putReq, err := http.NewRequestWithContext(ctx, http.MethodPut, endpoint, body)
	if err != nil {
		return false, err
	}
	putReq.ContentLength = size
	putReq.Header.Set("Content-Type", "application/octet-stream")
	putReq.Header.Set("X-Artifact-Kind", canonicalArtifactKind(kind))
	putReq.Header.Set("X-Artifact-Size", strconv.FormatInt(size, 10))
	if trimmed := strings.TrimSpace(sourceEventID); trimmed != "" {
		putReq.Header.Set("X-Source-Event-ID", trimmed)
	}

	putResp, err := hc.Do(putReq)
	if err != nil {
		return false, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(putResp.Body, 4096))
	_ = putResp.Body.Close()

	switch putResp.StatusCode {
	case http.StatusOK, http.StatusCreated, http.StatusNoContent:
		return false, nil
	case http.StatusInsufficientStorage:
		return false, errVaultQuotaExceeded
	default:
		return false, fmt.Errorf("PUT artifact %s: status %d", sha[:12], putResp.StatusCode)
	}
}
