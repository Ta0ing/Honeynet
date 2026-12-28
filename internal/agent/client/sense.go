package client

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/agent/sense"
)

func (c *Client) senseConfigPath() string {
	return filepath.Join(c.cfg.StateDir, "sense-config.json")
}

func (c *Client) setEdgeSandboxAddrs(addrs []string) {
	c.controlMu.Lock()
	c.edgeSandboxAddrs = append([]string(nil), addrs...)
	c.controlMu.Unlock()
}

func (c *Client) setBGPPeerIPs(peers []string) {
	c.controlMu.Lock()
	c.bgpPeerIPs = append([]string(nil), peers...)
	c.controlMu.Unlock()
}

func (c *Client) platformControlEndpoints() sense.PlatformControlEndpoints {
	endpoints := sense.PlatformControlEndpoints{}
	if strings.TrimSpace(c.cfg.ServerURL) != "" {
		endpoints.ServerURLs = append(endpoints.ServerURLs, c.cfg.ServerURL)
	}
	if strings.TrimSpace(c.cfg.AgentURL) != "" {
		endpoints.ServerURLs = append(endpoints.ServerURLs, c.cfg.AgentURL)
	}
	if proxyRaw := strings.TrimSpace(c.cfg.ProxyURL); proxyRaw != "" {
		if parsed, err := url.Parse(proxyRaw); err == nil && parsed.Host != "" {
			endpoints.RelayEndpoints = append(endpoints.RelayEndpoints, parsed.Host)
		} else {
			endpoints.RelayEndpoints = append(endpoints.RelayEndpoints, proxyRaw)
		}
	}
	c.clientMu.RLock()
	peer := c.serverPeer
	c.clientMu.RUnlock()
	if peer.IsValid() {
		endpoints.RelayEndpoints = append(endpoints.RelayEndpoints, peer.String())
	}
	if addr := strings.TrimSpace(c.cfg.SandboxListenAddr); addr != "" {
		endpoints.EdgeTunnelAddrs = append(endpoints.EdgeTunnelAddrs, addr)
	}
	c.controlMu.RLock()
	endpoints.EdgeTunnelAddrs = append(endpoints.EdgeTunnelAddrs, c.edgeSandboxAddrs...)
	endpoints.BGPPeerIPs = append(endpoints.BGPPeerIPs, c.bgpPeerIPs...)
	c.controlMu.RUnlock()
	return endpoints
}

func (c *Client) mergeSenseControlEndpoints(cfg protocol.SenseConfig) (protocol.SenseConfig, error) {
	return sense.MergeControlEndpoints(cfg, c.platformControlEndpoints())
}

func (c *Client) applySenseConfig(ctx context.Context, raw protocol.SenseConfig) (protocol.SenseConfig, protocol.SenseStatus, error) {
	normalized, err := sense.NormalizeConfig(raw)
	if err != nil {
		return protocol.SenseConfig{}, c.sense.Status(), err
	}
	merged, err := c.mergeSenseControlEndpoints(normalized)
	if err != nil {
		return normalized, c.sense.Status(), err
	}
	c.controlMu.Lock()
	copyCfg := normalized
	c.lastSenseConfig = &copyCfg
	c.controlMu.Unlock()
	status, err := c.sense.Apply(ctx, merged)
	return normalized, status, err
}

func (c *Client) refreshSenseControlEndpoints(ctx context.Context) {
	if c.sense == nil {
		return
	}
	c.controlMu.RLock()
	last := c.lastSenseConfig
	c.controlMu.RUnlock()
	if last == nil || !last.Enabled {
		return
	}
	if merged, err := c.mergeSenseControlEndpoints(*last); err == nil {
		_, _ = c.sense.Apply(ctx, merged)
	}
}

func (c *Client) loadSenseConfig() (protocol.SenseConfig, bool, error) {
	data, err := os.ReadFile(c.senseConfigPath())
	if errors.Is(err, os.ErrNotExist) {
		return protocol.SenseConfig{}, false, nil
	}
	if err != nil {
		return protocol.SenseConfig{}, false, err
	}
	var config protocol.SenseConfig
	if err := json.Unmarshal(data, &config); err != nil {
		return protocol.SenseConfig{}, false, err
	}
	return config, true, nil
}

func (c *Client) saveSenseConfig(config protocol.SenseConfig) error {
	data, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(c.cfg.StateDir, 0700); err != nil {
		return err
	}
	path := c.senseConfigPath()
	temporary := path + ".tmp"
	if err := os.WriteFile(temporary, data, 0600); err != nil {
		return err
	}
	if err := os.Chmod(temporary, 0600); err != nil {
		return err
	}
	return os.Rename(temporary, path)
}
