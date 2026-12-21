// Package relay provides a stateless, zero-PKI L4 TCP / HTTP CONNECT relay so
// Agents inside isolated DMZ, OT, or VLAN segments can reach the Server's mTLS
// gateway without exposing the Server directly or terminating TLS on the relay.
package relay

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	ModeAuto    = "auto"
	ModeTCP     = "tcp"
	ModeConnect = "connect"

	defaultMaxConns    = 256
	defaultDialTimeout = 10 * time.Second
	defaultIdleTimeout = 5 * time.Minute
)

// Config configures a stateless Agent gateway relay.
type Config struct {
	ListenAddr  string
	Upstream    string // host:port of the Honeynet Agent mTLS gateway
	Mode        string // auto | tcp | connect
	AllowCIDRs  []string
	MaxConns    int
	DialTimeout time.Duration
	IdleTimeout time.Duration
}

// Server forwards opaque TLS 1.3 mTLS byte streams to a single configured
// upstream gateway. It holds no certificates or keys and never inspects TLS.
type Server struct {
	cfg          Config
	allow        []netip.Prefix
	upstreamHost string
	upstreamPort string
	listener     net.Listener
	mu           sync.Mutex
	closed       bool
}

// New validates cfg and constructs a Server ready to Listen/Serve.
func New(cfg Config) (*Server, error) {
	cfg.ListenAddr = strings.TrimSpace(cfg.ListenAddr)
	cfg.Upstream = strings.TrimSpace(cfg.Upstream)
	if cfg.ListenAddr == "" {
		return nil, errors.New("relay listen address is required")
	}
	if cfg.Upstream == "" {
		return nil, errors.New("relay upstream host:port is required")
	}
	host, port, err := net.SplitHostPort(cfg.Upstream)
	if err != nil || strings.TrimSpace(host) == "" || strings.TrimSpace(port) == "" {
		return nil, fmt.Errorf("invalid relay upstream %q: must be host:port", cfg.Upstream)
	}
	mode := strings.ToLower(strings.TrimSpace(cfg.Mode))
	if mode == "" {
		mode = ModeAuto
	}
	switch mode {
	case ModeAuto, ModeTCP, ModeConnect:
	default:
		return nil, fmt.Errorf("invalid relay mode %q", cfg.Mode)
	}
	cfg.Mode = mode
	if cfg.MaxConns <= 0 {
		cfg.MaxConns = defaultMaxConns
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = defaultDialTimeout
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = defaultIdleTimeout
	}
	allow := make([]netip.Prefix, 0, len(cfg.AllowCIDRs))
	for _, raw := range cfg.AllowCIDRs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if pfx, err := netip.ParsePrefix(raw); err == nil {
			allow = append(allow, pfx.Masked())
			continue
		}
		if addr, err := netip.ParseAddr(raw); err == nil {
			bits := 128
			if addr.Is4() {
				bits = 32
			}
			allow = append(allow, netip.PrefixFrom(addr.Unmap(), bits))
			continue
		}
		return nil, fmt.Errorf("invalid allow CIDR %q", raw)
	}
	return &Server{
		cfg:          cfg,
		allow:        allow,
		upstreamHost: strings.Trim(host, "[]"),
		upstreamPort: port,
	}, nil
}

// Listen binds the relay socket and returns its bound address.
func (s *Server) Listen(ctx context.Context) (net.Addr, error) {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", s.cfg.ListenAddr)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.listener = ln
	s.mu.Unlock()
	return ln.Addr(), nil
}

// Serve accepts connections until ctx is cancelled or Close is called.
func (s *Server) Serve(ctx context.Context) error {
	s.mu.Lock()
	ln := s.listener
	s.mu.Unlock()
	if ln == nil {
		if _, err := s.Listen(ctx); err != nil {
			return err
		}
		s.mu.Lock()
		ln = s.listener
		s.mu.Unlock()
	}
	stop := context.AfterFunc(ctx, func() { _ = s.Close() })
	defer stop()

	slots := make(chan struct{}, s.cfg.MaxConns)
	var wg sync.WaitGroup
	defer wg.Wait()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || s.isClosed() {
				return nil
			}
			return err
		}
		if !s.allowedPeer(conn.RemoteAddr()) {
			_ = conn.Close()
			continue
		}
		select {
		case slots <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}
		wg.Go(func() {
			defer func() { <-slots }()
			s.handleConn(ctx, conn)
		})
	}
}

// Run listens and serves until ctx is cancelled.
func (s *Server) Run(ctx context.Context) error {
	if _, err := s.Listen(ctx); err != nil {
		return err
	}
	return s.Serve(ctx)
}

// Close stops accepting new connections.
func (s *Server) Close() error {
	s.mu.Lock()
	s.closed = true
	ln := s.listener
	s.mu.Unlock()
	if ln != nil {
		return ln.Close()
	}
	return nil
}

func (s *Server) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

func (s *Server) allowedPeer(addr net.Addr) bool {
	if len(s.allow) == 0 {
		return true
	}
	if addr == nil {
		return false
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return false
	}
	ip = ip.Unmap().WithZone("")
	for _, pfx := range s.allow {
		if pfx.Contains(ip) {
			return true
		}
	}
	return false
}

func (s *Server) handleConn(ctx context.Context, client net.Conn) {
	defer client.Close()
	stop := context.AfterFunc(ctx, func() { _ = client.Close() })
	defer stop()

	reader := bufio.NewReaderSize(client, 4096)
	useConnect := s.cfg.Mode == ModeConnect
	if s.cfg.Mode == ModeAuto {
		_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
		peek, err := reader.Peek(8)
		_ = client.SetReadDeadline(time.Time{})
		if err != nil && !errors.Is(err, io.EOF) && len(peek) == 0 {
			return
		}
		useConnect = strings.HasPrefix(string(peek), "CONNECT ")
	}
	if useConnect {
		_ = client.SetReadDeadline(time.Now().Add(10 * time.Second))
		req, err := http.ReadRequest(reader)
		_ = client.SetReadDeadline(time.Time{})
		if err != nil || req.Method != http.MethodConnect {
			_, _ = io.WriteString(client, "HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n")
			return
		}
		if !s.matchUpstream(req.Host) {
			_, _ = io.WriteString(client, "HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
			return
		}
	}

	dialer := &net.Dialer{Timeout: s.cfg.DialTimeout}
	upstream, err := dialer.DialContext(ctx, "tcp", s.cfg.Upstream)
	if err != nil {
		if useConnect {
			_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
		}
		return
	}
	defer upstream.Close()
	stopUp := context.AfterFunc(ctx, func() { _ = upstream.Close() })
	defer stopUp()

	if useConnect {
		if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
	}

	errCh := make(chan error, 2)
	go func() {
		errCh <- copyIdle(upstream, reader, s.cfg.IdleTimeout)
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		errCh <- copyIdle(client, upstream, s.cfg.IdleTimeout)
		if tc, ok := client.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	<-errCh
}

func (s *Server) matchUpstream(authority string) bool {
	host, port, err := net.SplitHostPort(strings.TrimSpace(authority))
	if err != nil {
		return false
	}
	return strings.EqualFold(strings.Trim(host, "[]"), s.upstreamHost) && port == s.upstreamPort
}

func copyIdle(dst net.Conn, src io.Reader, idle time.Duration) error {
	buf := make([]byte, 32<<10)
	for {
		if conn, ok := src.(net.Conn); ok && idle > 0 {
			_ = conn.SetReadDeadline(time.Now().Add(idle))
		}
		n, rerr := src.Read(buf)
		if n > 0 {
			if idle > 0 {
				_ = dst.SetWriteDeadline(time.Now().Add(idle))
			}
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return werr
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return nil
			}
			return rerr
		}
	}
}
