package tunnel

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/honeynet/honeynet/internal/nodepki"
)

const brokerCopyBufSize = 32 << 10

var brokerBufPool = sync.Pool{
	New: func() any {
		buf := make([]byte, brokerCopyBufSize)
		return &buf
	},
}

var (
	ErrBrokerUnauthorizedPeer = errors.New("broker bridge peer failed SPIFFE authentication")
	ErrBrokerCapacity         = errors.New("broker bridge capacity exhausted")
)

// BrokerBridgeConfig bounds server_brokered SPIFFE byte relays.
type BrokerBridgeConfig struct {
	MaxActiveBridges int
	IdleTimeout      time.Duration
}

// BrokerBridge performs authenticated, pooled-buffer bidirectional byte relay
// between one edge_lite SPIFFE connection and one sandbox SPIFFE connection.
type BrokerBridge struct {
	maxActive   int
	idleTimeout time.Duration
	active      atomic.Int64
	edgeToSbx   atomic.Int64
	sbxToEdge   atomic.Int64
}

// NewBrokerBridge creates a BrokerBridge with bounded concurrency and idle timeout.
func NewBrokerBridge(cfg BrokerBridgeConfig) *BrokerBridge {
	if cfg.MaxActiveBridges <= 0 {
		cfg.MaxActiveBridges = DefaultMaxStreams
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = DefaultIdleTimeout
	}
	return &BrokerBridge{
		maxActive:   cfg.MaxActiveBridges,
		idleTimeout: cfg.IdleTimeout,
	}
}

// ActiveBridges returns the number of currently active brokered relays.
func (b *BrokerBridge) ActiveBridges() int64 { return b.active.Load() }

// BytesRelayed returns cumulative (edge->sandbox, sandbox->edge) byte counts.
func (b *BrokerBridge) BytesRelayed() (int64, int64) {
	return b.edgeToSbx.Load(), b.sbxToEdge.Load()
}

// Bridge verifies both peers' SPIFFE identities (spiffe://honeynet/node/<edgeID>
// and spiffe://honeynet/sandbox/<sandboxID>) and relays raw bytes in both
// directions until either side closes, times out, or ctx is cancelled.
func (b *BrokerBridge) Bridge(
	ctx context.Context,
	edgeConn net.Conn,
	expectedEdgeID string,
	sandboxConn net.Conn,
	expectedSandboxID string,
) error {
	defer edgeConn.Close()
	defer sandboxConn.Close()

	if _, err := verifyBrokerEdgeConn(ctx, edgeConn, expectedEdgeID); err != nil {
		return err
	}
	if _, err := verifyBrokerSandboxConn(ctx, sandboxConn, expectedSandboxID); err != nil {
		return err
	}

	if b.active.Add(1) > int64(b.maxActive) {
		b.active.Add(-1)
		return ErrBrokerCapacity
	}
	defer b.active.Add(-1)

	stop := context.AfterFunc(ctx, func() {
		_ = edgeConn.Close()
		_ = sandboxConn.Close()
	})
	defer stop()

	var wg sync.WaitGroup
	wg.Add(2)
	var errE2S, errS2E error

	go func() {
		defer wg.Done()
		n, err := copyWithIdle(sandboxConn, edgeConn, b.idleTimeout)
		b.edgeToSbx.Add(n)
		errE2S = err
		closeWriteOrClose(sandboxConn)
	}()
	go func() {
		defer wg.Done()
		n, err := copyWithIdle(edgeConn, sandboxConn, b.idleTimeout)
		b.sbxToEdge.Add(n)
		errS2E = err
		closeWriteOrClose(edgeConn)
	}()
	wg.Wait()

	if errE2S != nil && !errors.Is(errE2S, net.ErrClosed) {
		return errE2S
	}
	if errS2E != nil && !errors.Is(errS2E, net.ErrClosed) {
		return errS2E
	}
	return nil
}

func verifyBrokerEdgeConn(ctx context.Context, conn net.Conn, expectedEdgeID string) (string, error) {
	tc, ok := conn.(*tls.Conn)
	if !ok {
		return "", fmt.Errorf("%w: edge connection is not TLS", ErrBrokerUnauthorizedPeer)
	}
	if err := tc.HandshakeContext(ctx); err != nil {
		return "", fmt.Errorf("%w: edge handshake: %v", ErrBrokerUnauthorizedPeer, err)
	}
	cs := tc.ConnectionState()
	if len(cs.VerifiedChains) == 0 || len(cs.VerifiedChains[0]) == 0 {
		return "", fmt.Errorf("%w: missing edge certificate chain", ErrBrokerUnauthorizedPeer)
	}
	edgeID := ExtractStrictEdgeNodeID(cs.VerifiedChains[0][0])
	if edgeID == "" {
		return "", fmt.Errorf("%w: edge cert missing spiffe://honeynet/node/ URI", ErrBrokerUnauthorizedPeer)
	}
	if expectedEdgeID != "" && edgeID != expectedEdgeID {
		return "", fmt.Errorf("%w: edge SPIFFE %q != %q", ErrBrokerUnauthorizedPeer, edgeID, expectedEdgeID)
	}
	return edgeID, nil
}

func verifyBrokerSandboxConn(ctx context.Context, conn net.Conn, expectedSandboxID string) (string, error) {
	tc, ok := conn.(*tls.Conn)
	if !ok {
		return "", fmt.Errorf("%w: sandbox connection is not TLS", ErrBrokerUnauthorizedPeer)
	}
	if err := tc.HandshakeContext(ctx); err != nil {
		return "", fmt.Errorf("%w: sandbox handshake: %v", ErrBrokerUnauthorizedPeer, err)
	}
	cs := tc.ConnectionState()
	if len(cs.VerifiedChains) == 0 || len(cs.VerifiedChains[0]) == 0 {
		return "", fmt.Errorf("%w: missing sandbox certificate chain", ErrBrokerUnauthorizedPeer)
	}
	sbxID := nodepki.CertificateSandboxID(cs.VerifiedChains[0][0])
	if sbxID == "" {
		return "", fmt.Errorf("%w: sandbox cert missing spiffe://honeynet/sandbox/ URI", ErrBrokerUnauthorizedPeer)
	}
	if expectedSandboxID != "" && sbxID != expectedSandboxID {
		return "", fmt.Errorf("%w: sandbox SPIFFE %q != %q", ErrBrokerUnauthorizedPeer, sbxID, expectedSandboxID)
	}
	return sbxID, nil
}

func relayBidirectional(ctx context.Context, a, b net.Conn, idle time.Duration) error {
	stop := context.AfterFunc(ctx, func() {
		_ = a.Close()
		_ = b.Close()
	})
	defer stop()

	var wg sync.WaitGroup
	wg.Add(2)
	var errAB, errBA error
	go func() {
		defer wg.Done()
		_, errAB = copyWithIdle(b, a, idle)
		closeWriteOrClose(b)
	}()
	go func() {
		defer wg.Done()
		_, errBA = copyWithIdle(a, b, idle)
		closeWriteOrClose(a)
	}()
	wg.Wait()
	if errAB != nil && !errors.Is(errAB, net.ErrClosed) && !errors.Is(errAB, io.EOF) {
		return errAB
	}
	if errBA != nil && !errors.Is(errBA, net.ErrClosed) && !errors.Is(errBA, io.EOF) {
		return errBA
	}
	return nil
}

func copyWithIdle(dst, src net.Conn, idle time.Duration) (int64, error) {
	bufPtr := brokerBufPool.Get().(*[]byte)
	defer brokerBufPool.Put(bufPtr)
	buf := *bufPtr
	var written int64
	for {
		if idle > 0 {
			_ = src.SetReadDeadline(time.Now().Add(idle))
		}
		nr, rErr := src.Read(buf)
		if nr > 0 {
			if idle > 0 {
				_ = dst.SetWriteDeadline(time.Now().Add(idle))
			}
			nw, wErr := dst.Write(buf[:nr])
			if nw > 0 {
				written += int64(nw)
			}
			if wErr != nil {
				return written, wErr
			}
			if nr != nw {
				return written, io.ErrShortWrite
			}
		}
		if rErr != nil {
			if errors.Is(rErr, io.EOF) {
				return written, nil
			}
			return written, rErr
		}
	}
}

func closeWriteOrClose(conn net.Conn) {
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = conn.Close()
}
