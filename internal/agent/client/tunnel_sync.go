package client

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/honeynet/honeynet/internal/agent/netinfo"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/agent/tunnel"
	"golang.org/x/net/proxy"
)

func (c *Client) setServerPeerIP(raw string) {
	trimmed := strings.Trim(strings.TrimSpace(raw), "[]")
	addr, err := netip.ParseAddr(trimmed)
	if err != nil || !addr.IsValid() {
		return
	}
	addr = addr.Unmap().WithZone("")
	c.clientMu.Lock()
	c.serverPeer = addr
	c.clientMu.Unlock()
	if c.response != nil {
		c.response.SetServerPeerIP(addr.String())
	}
}

func (c *Client) hostAndServerProtectedAddrs() []netip.Addr {
	addrs := netinfo.HostProtectedAddrs()
	c.clientMu.RLock()
	peer := c.serverPeer
	c.clientMu.RUnlock()
	if peer.IsValid() {
		addrs = append(addrs, peer)
	}
	return addrs
}

func (c *Client) applyEdgeCommand(ctx context.Context, session *wsSession, envelope wsEnvelope) error {
	var cmd protocol.EdgeForwardApply
	if err := json.Unmarshal(envelope.Payload, &cmd); err != nil || envelope.ID == "" {
		return errors.New("invalid edge forward command envelope")
	}
	if c.edge == nil {
		return session.write(protocol.EdgeReceiptType, protocol.EdgeReceipt{
			NodeID:          c.cfg.NodeID,
			AppliedRevision: cmd.Revision,
			ActiveRouteIDs:  []string{},
			Status:          protocol.EdgeReceiptStatusError,
			Error:           fmt.Sprintf("node role %s does not support %s", c.cfg.Role, protocol.EdgeForwardCapability),
		})
	}
	receipt := c.edge.Apply(ctx, cmd)
	if receipt.Status == protocol.EdgeReceiptStatusSynced {
		addrs := make([]string, 0, len(cmd.Tunnels))
		for _, route := range cmd.Tunnels {
			if addr := strings.TrimSpace(route.SandboxAddr); addr != "" {
				addrs = append(addrs, addr)
			}
		}
		c.setEdgeSandboxAddrs(addrs)
		c.refreshSenseControlEndpoints(ctx)
	}
	return session.write(protocol.EdgeReceiptType, receipt)
}

func (c *Client) dialEdgeSandbox(ctx context.Context, route protocol.EdgeTunnelRoute) (net.Conn, error) {
	if strings.TrimSpace(route.SandboxAddr) == "" {
		return c.dialBrokeredSandbox(ctx, route)
	}
	c.clientMu.RLock()
	baseTLS := c.tls
	c.clientMu.RUnlock()
	if baseTLS == nil || len(baseTLS.Certificates) == 0 || baseTLS.RootCAs == nil {
		return nil, errors.New("direct_sandbox route requires enrolled mTLS certificate and root CA")
	}
	host, _, err := net.SplitHostPort(route.SandboxAddr)
	if err != nil {
		host = route.SandboxAddr
	}
	tlsCfg := tunnel.NewSandboxTLSConfig(baseTLS.Certificates[0], baseTLS.RootCAs, route.SandboxNodeID, host)
	return tunnel.DialDirectSandbox(ctx, route.SandboxAddr, tlsCfg, tunnel.DefaultDialTimeout)
}

func (c *Client) dialBrokeredSandbox(ctx context.Context, route protocol.EdgeTunnelRoute) (net.Conn, error) {
	c.clientMu.RLock()
	baseTLS := c.tls
	c.clientMu.RUnlock()
	if baseTLS == nil {
		return nil, errors.New("server_brokered route requires enrolled mTLS credentials")
	}
	parsed, err := url.Parse(c.cfg.AgentURL)
	if err != nil || parsed.Host == "" {
		return nil, errors.New("invalid agent_url for brokered edge tunnel")
	}
	host := parsed.Hostname()
	port := parsed.Port()
	if port == "" {
		port = "8443"
	}
	targetAddr := net.JoinHostPort(host, port)

	tlsCfg := baseTLS.Clone()
	tlsCfg.MinVersion = tls.VersionTLS13
	if tlsCfg.ServerName == "" {
		tlsCfg.ServerName = host
	}

	dialCtx, cancel := context.WithTimeout(ctx, tunnel.DefaultDialTimeout)
	defer cancel()
	rawConn, err := dialTCPWithProxy(dialCtx, c.cfg.ProxyURL, targetAddr)
	if err != nil {
		return nil, fmt.Errorf("dial brokered edge tunnel: %w", err)
	}
	conn := tls.Client(rawConn, tlsCfg)
	if err := conn.HandshakeContext(dialCtx); err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("handshake brokered edge tunnel: %w", err)
	}

	q := url.Values{}
	q.Set("edge_node_id", c.cfg.NodeID)
	q.Set("sandbox_node_id", route.SandboxNodeID)
	q.Set("route_id", route.RouteID)
	reqLine := fmt.Sprintf(
		"GET /agent/v1/tunnel/edge?%s HTTP/1.1\r\nHost: %s\r\nUpgrade: %s\r\nConnection: Upgrade\r\n\r\n",
		q.Encode(), parsed.Host, protocol.EdgeTunnelALPN,
	)
	_ = conn.SetDeadline(time.Now().Add(tunnel.DefaultDialTimeout))
	if _, err := conn.Write([]byte(reqLine)); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("send brokered tunnel upgrade: %w", err)
	}
	br := bufio.NewReader(conn)
	req := &http.Request{Method: http.MethodGet}
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("read brokered tunnel upgrade response: %w", err)
	}
	_ = resp.Body.Close()
	_ = conn.SetDeadline(time.Time{})
	if resp.StatusCode != http.StatusSwitchingProtocols || !strings.EqualFold(resp.Header.Get("Upgrade"), protocol.EdgeTunnelALPN) {
		_ = conn.Close()
		return nil, fmt.Errorf("brokered tunnel rejected: status %d upgrade=%q", resp.StatusCode, resp.Header.Get("Upgrade"))
	}
	if br.Buffered() > 0 {
		return &bufferedEdgeConn{Conn: conn, br: br}, nil
	}
	return conn, nil
}

func dialTCPWithProxy(ctx context.Context, proxyRaw, targetAddr string) (net.Conn, error) {
	var proxyURL *url.URL
	if trimmed := strings.TrimSpace(proxyRaw); trimmed != "" {
		parsed, err := url.Parse(trimmed)
		if err != nil {
			return nil, fmt.Errorf("invalid proxy URL: %w", err)
		}
		proxyURL = parsed
	} else if envProxy, err := http.ProxyFromEnvironment(&http.Request{URL: &url.URL{Scheme: "https", Host: targetAddr}}); err == nil && envProxy != nil {
		proxyURL = envProxy
	}
	netDialer := &net.Dialer{Timeout: tunnel.DefaultDialTimeout, KeepAlive: 30 * time.Second}
	if proxyURL == nil {
		return netDialer.DialContext(ctx, "tcp", targetAddr)
	}

	switch strings.ToLower(proxyURL.Scheme) {
	case "socks5", "socks5h":
		socksDialer, err := proxy.FromURL(proxyURL, netDialer)
		if err != nil {
			return nil, err
		}
		return dialContextForProxy(socksDialer)(ctx, "tcp", targetAddr)
	case "http", "https":
		proxyPort := proxyURL.Port()
		if proxyPort == "" {
			if strings.EqualFold(proxyURL.Scheme, "https") {
				proxyPort = "443"
			} else {
				proxyPort = "80"
			}
		}
		proxyAddr := net.JoinHostPort(proxyURL.Hostname(), proxyPort)
		rawConn, err := netDialer.DialContext(ctx, "tcp", proxyAddr)
		if err != nil {
			return nil, fmt.Errorf("connect proxy %s: %w", proxyAddr, err)
		}
		if strings.EqualFold(proxyURL.Scheme, "https") {
			tlsProxy := tls.Client(rawConn, &tls.Config{
				MinVersion: tls.VersionTLS13,
				ServerName: proxyURL.Hostname(),
			})
			if err := tlsProxy.HandshakeContext(ctx); err != nil {
				_ = rawConn.Close()
				return nil, fmt.Errorf("proxy TLS handshake: %w", err)
			}
			rawConn = tlsProxy
		}
		if deadline, ok := ctx.Deadline(); ok {
			_ = rawConn.SetDeadline(deadline)
		}
		var reqBuf strings.Builder
		fmt.Fprintf(&reqBuf, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", targetAddr, targetAddr)
		if proxyURL.User != nil {
			pw, _ := proxyURL.User.Password()
			creds := base64.StdEncoding.EncodeToString([]byte(proxyURL.User.Username() + ":" + pw))
			fmt.Fprintf(&reqBuf, "Proxy-Authorization: Basic %s\r\n", creds)
		}
		reqBuf.WriteString("\r\n")
		if _, err := rawConn.Write([]byte(reqBuf.String())); err != nil {
			_ = rawConn.Close()
			return nil, fmt.Errorf("send proxy CONNECT: %w", err)
		}
		br := bufio.NewReader(rawConn)
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if err != nil {
			_ = rawConn.Close()
			return nil, fmt.Errorf("read proxy CONNECT response: %w", err)
		}
		_ = resp.Body.Close()
		_ = rawConn.SetDeadline(time.Time{})
		if resp.StatusCode != http.StatusOK {
			_ = rawConn.Close()
			return nil, fmt.Errorf("proxy CONNECT rejected: status %d", resp.StatusCode)
		}
		if br.Buffered() > 0 {
			return &bufferedEdgeConn{Conn: rawConn, br: br}, nil
		}
		return rawConn, nil
	default:
		return nil, fmt.Errorf("unsupported proxy scheme %q", proxyURL.Scheme)
	}
}

type bufferedEdgeConn struct {
	net.Conn
	br *bufio.Reader
}

func (c *bufferedEdgeConn) Read(p []byte) (int, error) { return c.br.Read(p) }

func (c *Client) loadSandboxServerTLSConfig() (*tls.Config, error) {
	if !c.cfg.HasCertificate() {
		return nil, errors.New("sandbox receiver requires enrolled node mTLS certificate")
	}
	caPEM, err := os.ReadFile(c.cfg.CACertPath)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("sandbox CA certificate is invalid")
	}
	cert, err := tls.LoadX509KeyPair(c.cfg.ClientCertPath, c.cfg.ClientKeyPath)
	if err != nil {
		return nil, err
	}
	return tunnel.NewEdgeServerTLSConfig(cert, pool, c.cfg.AllowedEdgeNodeIDs), nil
}

func (c *Client) startSandboxReceiver(ctx context.Context) (func(), error) {
	if c.sandbox == nil || strings.TrimSpace(c.cfg.SandboxListenAddr) == "" {
		return func() {}, nil
	}
	serverTLS, err := c.loadSandboxServerTLSConfig()
	if err != nil {
		return nil, fmt.Errorf("configure sandbox receiver TLS: %w", err)
	}
	ln, err := tls.Listen("tcp", c.cfg.SandboxListenAddr, serverTLS)
	if err != nil {
		return nil, fmt.Errorf("listen sandbox receiver %s: %w", c.cfg.SandboxListenAddr, err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = c.sandbox.ListenAndServe(ctx, ln, func(sCtx context.Context, conn *tunnel.EdgeAttributedConn) {
			_ = c.runtime.HandleSandboxStream(sCtx, conn)
		})
	}()
	return func() {
		_ = ln.Close()
		<-done
	}, nil
}
