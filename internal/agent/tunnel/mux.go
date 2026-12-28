package tunnel

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

const (
	// ALPN identifies the Honeynet multiplexed L4 deception tunnel over mTLS 1.3.
	ALPN = protocol.EdgeTunnelALPN

	// DefaultMaxStreams caps concurrent multiplexed streams per tunnel session.
	DefaultMaxStreams = 1024
	// DefaultStreamQueueBytes caps per-stream receive buffering and initial window.
	DefaultStreamQueueBytes = 64 << 10 // 64 KiB
	// DefaultDialTimeout bounds mTLS tunnel establishment and stream open.
	DefaultDialTimeout = 5 * time.Second
	// DefaultIdleTimeout bounds idle forwarded connections/flows.
	DefaultIdleTimeout = 60 * time.Second

	maxFramePayload     = 32 << 10 // 32 KiB per DATA frame for fair interleaving
	maxOpenFramePayload = 4096
	frameHeaderLen      = 12
	muxVersion          = 1
	acceptQueueSize     = 128

	frameOpen   uint8 = 1
	frameData   uint8 = 2
	frameFin    uint8 = 3
	frameRst    uint8 = 4
	frameWindow uint8 = 5
	framePing   uint8 = 6
	framePong   uint8 = 7
)

var (
	frameMagic = [2]byte{'H', 'T'}

	ErrSessionClosed   = errors.New("tunnel session closed")
	ErrMaxStreams      = errors.New("tunnel max concurrent streams reached")
	ErrStreamReset     = errors.New("tunnel stream reset by peer")
	ErrWindowViolation = errors.New("tunnel stream flow-control window exceeded")
	ErrInvalidFrame    = errors.New("invalid tunnel frame")
	ErrInvalidOpenMeta = errors.New("invalid edge stream open metadata")
)

// MuxConfig bounds concurrency, per-stream buffering, and timeouts on a Mux.
type MuxConfig struct {
	IsClient         bool
	MaxStreams       int
	StreamQueueBytes int
}

func (c MuxConfig) normalize() MuxConfig {
	if c.MaxStreams <= 0 || c.MaxStreams > DefaultMaxStreams {
		c.MaxStreams = DefaultMaxStreams
	}
	if c.StreamQueueBytes <= 0 || c.StreamQueueBytes > DefaultStreamQueueBytes {
		c.StreamQueueBytes = DefaultStreamQueueBytes
	}
	return c
}

// Mux multiplexes bounded, flow-controlled bidirectional L4 byte streams over
// a single reliable connection (typically SPIFFE mTLS 1.3).
type Mux struct {
	conn net.Conn
	cfg  MuxConfig

	nextSID atomic.Uint32
	writeMu sync.Mutex

	mu          sync.Mutex
	streams     map[uint32]*Stream
	closed      bool
	closeErr    error
	doneCh      chan struct{}
	closeOnce   sync.Once
	acceptCh    chan *Stream
	acceptCount atomic.Int64
}

// NewMux wraps conn in a framed stream multiplexer and starts its read loop.
func NewMux(conn net.Conn, cfg MuxConfig) *Mux {
	cfg = cfg.normalize()
	m := &Mux{
		conn:     conn,
		cfg:      cfg,
		streams:  make(map[uint32]*Stream),
		doneCh:   make(chan struct{}),
		acceptCh: make(chan *Stream, acceptQueueSize),
	}
	if cfg.IsClient {
		// Client streams use odd IDs; server streams use even IDs.
		m.nextSID.Store(1)
	} else {
		m.nextSID.Store(2)
	}
	go m.readLoop()
	return m
}

// OpenStream allocates a new stream ID, transmits EdgeStreamOpen, and returns
// the ready bidirectional Stream.
func (m *Mux) OpenStream(ctx context.Context, meta protocol.EdgeStreamOpen) (*Stream, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	m.mu.Lock()
	if m.closed {
		err := m.closeErr
		if err == nil {
			err = ErrSessionClosed
		}
		m.mu.Unlock()
		return nil, err
	}
	if len(m.streams) >= m.cfg.MaxStreams {
		m.mu.Unlock()
		return nil, ErrMaxStreams
	}
	sid := m.nextSID.Add(2) - 2
	meta.Version = muxVersion
	meta.StreamID = sid
	if meta.OpenedAtUnixMilli == 0 {
		meta.OpenedAtUnixMilli = time.Now().UnixMilli()
	}
	payload, err := json.Marshal(meta)
	if err != nil {
		m.mu.Unlock()
		return nil, err
	}
	if len(payload) > maxOpenFramePayload {
		m.mu.Unlock()
		return nil, ErrInvalidOpenMeta
	}
	s := newStream(m, sid, meta, m.cfg.StreamQueueBytes)
	m.streams[sid] = s
	m.mu.Unlock()

	deadline := time.Time{}
	if d, ok := ctx.Deadline(); ok {
		deadline = d
	}
	if err := m.writeFrame(frameOpen, sid, payload, deadline); err != nil {
		m.removeStream(sid)
		s.abort(err)
		return nil, err
	}
	return s, nil
}

// AcceptStream blocks until the peer opens a new stream or the mux closes.
func (m *Mux) AcceptStream(ctx context.Context) (*Stream, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case s := <-m.acceptCh:
		return s, nil
	case <-m.doneCh:
		return nil, m.err()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// ActiveStreams returns the current number of tracked streams.
func (m *Mux) ActiveStreams() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.streams)
}

// Done returns a channel closed when the mux session terminates.
func (m *Mux) Done() <-chan struct{} {
	return m.doneCh
}

// Close closes the underlying transport and aborts every active stream.
func (m *Mux) Close() error {
	return m.closeWithErr(ErrSessionClosed)
}

func (m *Mux) closeWithErr(err error) error {
	var closeConnErr error
	m.closeOnce.Do(func() {
		if err == nil {
			err = ErrSessionClosed
		}
		m.mu.Lock()
		m.closed = true
		m.closeErr = err
		active := make([]*Stream, 0, len(m.streams))
		for id, s := range m.streams {
			active = append(active, s)
			delete(m.streams, id)
		}
		m.mu.Unlock()

		closeConnErr = m.conn.Close()
		close(m.doneCh)
		for _, s := range active {
			s.abort(err)
		}
	})
	return closeConnErr
}

func (m *Mux) err() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closeErr != nil {
		return m.closeErr
	}
	return ErrSessionClosed
}

func (m *Mux) removeStream(sid uint32) {
	m.mu.Lock()
	delete(m.streams, sid)
	m.mu.Unlock()
}

func (m *Mux) getStream(sid uint32) *Stream {
	m.mu.Lock()
	s := m.streams[sid]
	m.mu.Unlock()
	return s
}

func (m *Mux) writeFrame(frameType uint8, sid uint32, payload []byte, deadline time.Time) error {
	if len(payload) > maxFramePayload {
		return fmt.Errorf("%w: payload %d exceeds %d", ErrInvalidFrame, len(payload), maxFramePayload)
	}
	var hdr [frameHeaderLen]byte
	hdr[0] = frameMagic[0]
	hdr[1] = frameMagic[1]
	hdr[2] = muxVersion
	hdr[3] = frameType
	binary.BigEndian.PutUint32(hdr[4:8], sid)
	binary.BigEndian.PutUint32(hdr[8:12], uint32(len(payload)))

	m.writeMu.Lock()
	defer m.writeMu.Unlock()

	if !deadline.IsZero() {
		_ = m.conn.SetWriteDeadline(deadline)
		defer func() { _ = m.conn.SetWriteDeadline(time.Time{}) }()
	}
	if err := writeFull(m.conn, hdr[:]); err != nil {
		_ = m.closeWithErr(err)
		return err
	}
	if len(payload) > 0 {
		if err := writeFull(m.conn, payload); err != nil {
			_ = m.closeWithErr(err)
			return err
		}
	}
	return nil
}

func writeFull(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func (m *Mux) readLoop() {
	var hdr [frameHeaderLen]byte
	for {
		if _, err := io.ReadFull(m.conn, hdr[:]); err != nil {
			_ = m.closeWithErr(err)
			return
		}
		if hdr[0] != frameMagic[0] || hdr[1] != frameMagic[1] || hdr[2] != muxVersion {
			_ = m.closeWithErr(ErrInvalidFrame)
			return
		}
		frameType := hdr[3]
		sid := binary.BigEndian.Uint32(hdr[4:8])
		length := binary.BigEndian.Uint32(hdr[8:12])

		var payload []byte
		if length > 0 {
			maxAllowed := uint32(maxFramePayload)
			if frameType == frameOpen {
				maxAllowed = maxOpenFramePayload
			} else if frameType == frameWindow {
				maxAllowed = 4
			}
			if length > maxAllowed {
				_ = m.closeWithErr(ErrInvalidFrame)
				return
			}
			payload = make([]byte, length)
			if _, err := io.ReadFull(m.conn, payload); err != nil {
				_ = m.closeWithErr(err)
				return
			}
		}

		switch frameType {
		case frameOpen:
			m.handleOpen(sid, payload)
		case frameData:
			if s := m.getStream(sid); s != nil {
				if err := s.pushData(payload); err != nil {
					_ = m.writeFrame(frameRst, sid, nil, time.Now().Add(time.Second))
					m.removeStream(sid)
					s.abort(err)
				}
			} else if sid != 0 {
				_ = m.writeFrame(frameRst, sid, nil, time.Now().Add(time.Second))
			}
		case frameFin:
			if s := m.getStream(sid); s != nil {
				s.markPeerFin()
			}
		case frameRst:
			if s := m.getStream(sid); s != nil {
				m.removeStream(sid)
				s.abort(ErrStreamReset)
			}
		case frameWindow:
			if len(payload) != 4 {
				_ = m.closeWithErr(ErrInvalidFrame)
				return
			}
			delta := binary.BigEndian.Uint32(payload)
			if s := m.getStream(sid); s != nil {
				s.addSendWindow(int(delta))
			}
		case framePing:
			_ = m.writeFrame(framePong, sid, payload, time.Now().Add(time.Second))
		case framePong:
			// Keepalive response accepted.
		default:
			_ = m.closeWithErr(ErrInvalidFrame)
			return
		}
	}
}

func (m *Mux) handleOpen(sid uint32, payload []byte) {
	if sid == 0 || len(payload) == 0 {
		_ = m.writeFrame(frameRst, sid, nil, time.Now().Add(time.Second))
		return
	}
	var meta protocol.EdgeStreamOpen
	if err := json.Unmarshal(payload, &meta); err != nil || meta.Version != muxVersion {
		_ = m.writeFrame(frameRst, sid, nil, time.Now().Add(time.Second))
		return
	}
	meta.StreamID = sid

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	if _, dup := m.streams[sid]; dup || len(m.streams) >= m.cfg.MaxStreams {
		m.mu.Unlock()
		_ = m.writeFrame(frameRst, sid, nil, time.Now().Add(time.Second))
		return
	}
	s := newStream(m, sid, meta, m.cfg.StreamQueueBytes)
	m.streams[sid] = s
	m.mu.Unlock()

	select {
	case m.acceptCh <- s:
		m.acceptCount.Add(1)
	default:
		// Accept queue saturated: fail closed by resetting immediately rather
		// than stalling the session readLoop.
		m.removeStream(sid)
		s.abort(ErrMaxStreams)
		_ = m.writeFrame(frameRst, sid, nil, time.Now().Add(time.Second))
	}
}

// Stream is one bounded, flow-controlled bidirectional stream over a Mux.
type Stream struct {
	mux       *Mux
	id        uint32
	meta      protocol.EdgeStreamOpen
	maxWindow int

	mu          sync.Mutex
	buf         []byte
	pendingAck  int
	sendWindow  int
	peerFin     bool
	writeClosed bool
	readClosed  bool
	abortErr    error
	readDL      time.Time
	writeDL     time.Time
	readNotify  chan struct{}
	writeNotify chan struct{}
}

func newStream(m *Mux, id uint32, meta protocol.EdgeStreamOpen, maxWindow int) *Stream {
	return &Stream{
		mux:         m,
		id:          id,
		meta:        meta,
		maxWindow:   maxWindow,
		sendWindow:  maxWindow,
		readNotify:  make(chan struct{}),
		writeNotify: make(chan struct{}),
	}
}

// ID returns the stream identifier within its Mux session.
func (s *Stream) ID() uint32 { return s.id }

// OpenMeta returns the EdgeStreamOpen metadata carried when the stream opened.
func (s *Stream) OpenMeta() protocol.EdgeStreamOpen { return s.meta }

// Read copies bytes from the bounded receive buffer, issuing WINDOW updates as
// data is drained.
func (s *Stream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		s.mu.Lock()
		if len(s.buf) > 0 {
			n := copy(p, s.buf)
			// Compact in-place when consumed completely or past half capacity to keep cap bounded.
			if n == len(s.buf) {
				s.buf = s.buf[:0]
			} else {
				remaining := copy(s.buf, s.buf[n:])
				s.buf = s.buf[:remaining]
			}
			s.pendingAck += n
			var ack uint32
			threshold := s.maxWindow / 4
			if threshold < 1 {
				threshold = 1
			}
			if !s.peerFin && !s.readClosed && s.abortErr == nil && (s.pendingAck >= threshold || len(s.buf) == 0) {
				ack = uint32(s.pendingAck)
				s.pendingAck = 0
			}
			s.mu.Unlock()
			if ack > 0 {
				var wb [4]byte
				binary.BigEndian.PutUint32(wb[:], ack)
				_ = s.mux.writeFrame(frameWindow, s.id, wb[:], time.Now().Add(2*time.Second))
			}
			return n, nil
		}
		if s.abortErr != nil {
			err := s.abortErr
			s.mu.Unlock()
			return 0, err
		}
		if s.peerFin {
			s.mu.Unlock()
			return 0, io.EOF
		}
		if s.readClosed {
			s.mu.Unlock()
			return 0, net.ErrClosed
		}
		dl := s.readDL
		ch := s.readNotify
		s.mu.Unlock()

		if err := waitNotifyOrDeadline(ch, dl); err != nil {
			return 0, err
		}
	}
}

// Write sends bytes respecting peer flow-control windows and write deadlines.
func (s *Stream) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		s.mu.Lock()
		if s.abortErr != nil {
			err := s.abortErr
			s.mu.Unlock()
			return total, err
		}
		if s.writeClosed {
			s.mu.Unlock()
			return total, net.ErrClosed
		}
		if s.sendWindow <= 0 {
			dl := s.writeDL
			ch := s.writeNotify
			s.mu.Unlock()
			if err := waitNotifyOrDeadline(ch, dl); err != nil {
				return total, err
			}
			continue
		}
		chunk := len(p)
		if chunk > s.sendWindow {
			chunk = s.sendWindow
		}
		if chunk > maxFramePayload {
			chunk = maxFramePayload
		}
		s.sendWindow -= chunk
		dl := s.writeDL
		s.mu.Unlock()

		if err := s.mux.writeFrame(frameData, s.id, p[:chunk], dl); err != nil {
			return total, err
		}
		total += chunk
		p = p[chunk:]
	}
	return total, nil
}

// CloseWrite sends a FIN frame signalling EOF to the remote reader while
// allowing inbound bytes to continue draining.
func (s *Stream) CloseWrite() error {
	s.mu.Lock()
	if s.writeClosed || s.abortErr != nil {
		err := s.abortErr
		s.mu.Unlock()
		return err
	}
	s.writeClosed = true
	bothDone := s.peerFin && s.readClosed
	notifyLocked(&s.writeNotify)
	s.mu.Unlock()

	err := s.mux.writeFrame(frameFin, s.id, nil, time.Now().Add(2*time.Second))
	if bothDone {
		s.mux.removeStream(s.id)
	}
	return err
}

// Close performs a graceful write half-close (FIN) and marks local reading closed.
func (s *Stream) Close() error {
	s.mu.Lock()
	sendFin := !s.writeClosed && s.abortErr == nil
	s.writeClosed = true
	s.readClosed = true
	s.buf = nil
	s.pendingAck = 0
	remove := s.peerFin || s.abortErr != nil
	notifyLocked(&s.readNotify)
	notifyLocked(&s.writeNotify)
	s.mu.Unlock()

	if sendFin {
		_ = s.mux.writeFrame(frameFin, s.id, nil, time.Now().Add(2*time.Second))
	}
	if remove {
		s.mux.removeStream(s.id)
	}
	return nil
}

// Reset immediately aborts the stream on both sides with a RST frame.
func (s *Stream) Reset() error {
	s.abort(ErrStreamReset)
	s.mux.removeStream(s.id)
	return s.mux.writeFrame(frameRst, s.id, nil, time.Now().Add(time.Second))
}

func (s *Stream) LocalAddr() net.Addr  { return s.mux.conn.LocalAddr() }
func (s *Stream) RemoteAddr() net.Addr { return s.mux.conn.RemoteAddr() }

func (s *Stream) SetDeadline(t time.Time) error {
	_ = s.SetReadDeadline(t)
	return s.SetWriteDeadline(t)
}

func (s *Stream) SetReadDeadline(t time.Time) error {
	s.mu.Lock()
	s.readDL = t
	notifyLocked(&s.readNotify)
	s.mu.Unlock()
	return nil
}

func (s *Stream) SetWriteDeadline(t time.Time) error {
	s.mu.Lock()
	s.writeDL = t
	notifyLocked(&s.writeNotify)
	s.mu.Unlock()
	return nil
}

func (s *Stream) pushData(data []byte) error {
	if len(data) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.abortErr != nil {
		return s.abortErr
	}
	if s.readClosed || s.peerFin {
		return ErrStreamReset
	}
	if len(s.buf)+len(data) > s.maxWindow {
		return ErrWindowViolation
	}
	s.buf = append(s.buf, data...)
	notifyLocked(&s.readNotify)
	return nil
}

func (s *Stream) markPeerFin() {
	s.mu.Lock()
	s.peerFin = true
	remove := s.writeClosed && s.readClosed
	notifyLocked(&s.readNotify)
	s.mu.Unlock()
	if remove {
		s.mux.removeStream(s.id)
	}
}

func (s *Stream) addSendWindow(delta int) {
	if delta <= 0 {
		return
	}
	s.mu.Lock()
	next := s.sendWindow + delta
	if next > s.maxWindow {
		next = s.maxWindow
	}
	s.sendWindow = next
	notifyLocked(&s.writeNotify)
	s.mu.Unlock()
}

func (s *Stream) abort(err error) {
	s.mu.Lock()
	if s.abortErr == nil {
		s.abortErr = err
	}
	s.readClosed = true
	s.writeClosed = true
	s.buf = nil
	notifyLocked(&s.readNotify)
	notifyLocked(&s.writeNotify)
	s.mu.Unlock()
}

func notifyLocked(ch *chan struct{}) {
	close(*ch)
	*ch = make(chan struct{})
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

var errTimeout net.Error = timeoutErr{}

func waitNotifyOrDeadline(ch <-chan struct{}, deadline time.Time) error {
	if deadline.IsZero() {
		<-ch
		return nil
	}
	wait := time.Until(deadline)
	if wait <= 0 {
		return errTimeout
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ch:
		return nil
	case <-timer.C:
		return errTimeout
	}
}

// WriteDatagram writes one length-prefixed UDP datagram frame onto w.
func WriteDatagram(w io.Writer, payload []byte) error {
	if len(payload) > 65507 {
		return fmt.Errorf("UDP datagram %d exceeds 65507 bytes", len(payload))
	}
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(payload)))
	if err := writeFull(w, lenBuf[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		return writeFull(w, payload)
	}
	return nil
}

// ReadDatagram reads one length-prefixed UDP datagram frame from r.
func ReadDatagram(r io.Reader, maxSize int) ([]byte, error) {
	var lenBuf [2]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(lenBuf[:]))
	if maxSize > 0 && n > maxSize {
		return nil, fmt.Errorf("UDP datagram %d exceeds limit %d", n, maxSize)
	}
	if n == 0 {
		return nil, nil
	}
	out := make([]byte, n)
	if _, err := io.ReadFull(r, out); err != nil {
		return nil, err
	}
	return out, nil
}
