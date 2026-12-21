package client

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/net/proxy"
)

func buildHTTPTransport(proxyRaw string, tlsConfig *tls.Config) (*http.Transport, error) {
	transport := &http.Transport{
		TLSClientConfig: tlsConfig,
		Proxy:           http.ProxyFromEnvironment,
	}
	proxyRaw = strings.TrimSpace(proxyRaw)
	if proxyRaw == "" {
		return transport, nil
	}
	parsed, err := url.Parse(proxyRaw)
	if err != nil {
		return nil, err
	}
	switch strings.ToLower(parsed.Scheme) {
	case "http", "https":
		transport.Proxy = http.ProxyURL(parsed)
	case "socks5", "socks5h":
		dialer, err := proxy.FromURL(parsed, &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second})
		if err != nil {
			return nil, err
		}
		transport.Proxy = nil
		transport.DialContext = dialContextForProxy(dialer)
	}
	return transport, nil
}

func buildWebsocketDialer(proxyRaw string, tlsConfig *tls.Config) (*websocket.Dialer, error) {
	dialer := &websocket.Dialer{
		HandshakeTimeout: 15 * time.Second,
		TLSClientConfig:  tlsConfig,
		Proxy:            http.ProxyFromEnvironment,
	}
	proxyRaw = strings.TrimSpace(proxyRaw)
	if proxyRaw == "" {
		return dialer, nil
	}
	parsed, err := url.Parse(proxyRaw)
	if err != nil {
		return nil, err
	}
	switch strings.ToLower(parsed.Scheme) {
	case "http", "https":
		dialer.Proxy = http.ProxyURL(parsed)
	case "socks5", "socks5h":
		socksDialer, err := proxy.FromURL(parsed, &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second})
		if err != nil {
			return nil, err
		}
		dialer.Proxy = nil
		dialer.NetDialContext = dialContextForProxy(socksDialer)
	}
	return dialer, nil
}

func dialContextForProxy(dialer proxy.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if cd, ok := dialer.(proxy.ContextDialer); ok {
		return cd.DialContext
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		type result struct {
			conn net.Conn
			err  error
		}
		ch := make(chan result, 1)
		go func() {
			conn, err := dialer.Dial(network, addr)
			ch <- result{conn, err}
		}()
		select {
		case <-ctx.Done():
			go func() {
				if res := <-ch; res.conn != nil {
					_ = res.conn.Close()
				}
			}()
			return nil, ctx.Err()
		case res := <-ch:
			return res.conn, res.err
		}
	}
}
