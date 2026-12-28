package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/honeynet/honeynet/internal/nodepki"
	"gopkg.in/yaml.v3"
)

type activateOptions struct {
	NodeIP             string
	ConfigPath         string
	BuiltinAgentConfig string
	InstallStatePath   string
	PublicURL          string
	AgentPublicURL     string
	Restart            bool
	SystemdUnit        string
	VerifyTimeout      time.Duration
	StabilityWindow    time.Duration
	WALDrainTimeout    time.Duration
}

type activateResult struct {
	NodeIP             string   `json:"node_ip"`
	ConfigPath         string   `json:"config_path"`
	BuiltinAgentPath   string   `json:"builtin_agent_config,omitempty"`
	InstallStatePath   string   `json:"install_state_path,omitempty"`
	PublicURL          string   `json:"public_url"`
	AgentPublicURL     string   `json:"agent_public_url"`
	CORSOriginsUpdated int      `json:"cors_origins_updated,omitempty"`
	PKIDir             string   `json:"pki_dir"`
	CAFingerprint      string   `json:"ca_sha256"`
	ServerCertUpdated  bool     `json:"server_cert_updated"`
	TLSNames           []string `json:"tls_names"`
	WALDrainStatus     string   `json:"wal_drain_status,omitempty"`
	Restarted          bool     `json:"restarted,omitempty"`
	ReadinessVerified  bool     `json:"readiness_verified,omitempty"`
	Warnings           []string `json:"warnings,omitempty"`
}

func runActivateCLI(args []string) error {
	fs := flag.NewFlagSet("activate", flag.ContinueOnError)
	var opts activateOptions
	fs.StringVar(&opts.NodeIP, "node-ip", "", "new appliance node IPv4 or IPv6 address")
	fs.StringVar(&opts.ConfigPath, "config", os.Getenv("HONEYPOT_CONFIG"), "path to server YAML configuration")
	fs.StringVar(&opts.BuiltinAgentConfig, "builtin-agent-config", "", "optional path to builtin-agent.json")
	fs.StringVar(&opts.InstallStatePath, "install-state", "", "optional path to install-state.json")
	fs.StringVar(&opts.PublicURL, "public-url", "", "optional override for server.public_url")
	fs.StringVar(&opts.AgentPublicURL, "agent-public-url", "", "optional override for agent.public_url")
	fs.BoolVar(&opts.Restart, "restart", false, "gracefully restart systemd unit and verify continuous /healthz readiness")
	fs.StringVar(&opts.SystemdUnit, "systemd-unit", "honeynet-server.service", "systemd unit to restart when --restart is set")
	fs.DurationVar(&opts.VerifyTimeout, "verify-timeout", 45*time.Second, "maximum timeout waiting for continuous readiness verification")
	fs.DurationVar(&opts.StabilityWindow, "stability-window", 20*time.Second, "continuous healthy window required after restart")
	fs.DurationVar(&opts.WALDrainTimeout, "wal-drain-timeout", 10*time.Second, "time to wait for pending ingest WAL frames before restart")
	if err := fs.Parse(args); err != nil {
		return err
	}
	res, err := activateAppliance(opts)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(res)
}

func activateAppliance(opts activateOptions) (activateResult, error) {
	nodeIP := strings.TrimSpace(opts.NodeIP)
	parsedIP := net.ParseIP(nodeIP)
	if parsedIP == nil {
		return activateResult{}, fmt.Errorf("invalid --node-ip %q: must be a valid IPv4 or IPv6 address", nodeIP)
	}
	if parsedIP.IsUnspecified() || parsedIP.IsMulticast() {
		return activateResult{}, fmt.Errorf("invalid --node-ip %q: unspecified or multicast address is not allowed", nodeIP)
	}
	canonIP := parsedIP.String()

	cfgPath := strings.TrimSpace(opts.ConfigPath)
	if cfgPath == "" {
		cfgPath = "/etc/honeynet/server.yaml"
	}
	absCfgPath, err := filepath.Abs(cfgPath)
	if err != nil {
		return activateResult{}, fmt.Errorf("resolve config path: %w", err)
	}
	lockPath := filepath.Join(filepath.Dir(absCfgPath), "activate.lock")
	unlock, err := acquireActivateLock(lockPath)
	if err != nil {
		return activateResult{}, fmt.Errorf("acquire activate lock %q: %w", lockPath, err)
	}
	defer unlock()

	cfgInfo, err := os.Stat(absCfgPath)
	if err != nil {
		return activateResult{}, fmt.Errorf("stat server config %q: %w", absCfgPath, err)
	}
	rawYAML, err := os.ReadFile(absCfgPath)
	if err != nil {
		return activateResult{}, fmt.Errorf("read server config %q: %w", absCfgPath, err)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(rawYAML, &doc); err != nil {
		return activateResult{}, fmt.Errorf("parse server config %q: %w", absCfgPath, err)
	}
	root := ensureYAMLMappingRoot(&doc)

	oldPublicURL := getYAMLScalar(root, "server", "public_url")
	oldAgentURL := getYAMLScalar(root, "agent", "public_url")
	agentAddr := getYAMLScalar(root, "agent", "addr")
	serverAddr := getYAMLScalar(root, "server", "addr")
	tlsEnabled := strings.EqualFold(getYAMLScalar(root, "server", "tls_enabled"), "true")

	newPublicURL := strings.TrimRight(strings.TrimSpace(opts.PublicURL), "/")
	if newPublicURL == "" {
		scheme := "http"
		if tlsEnabled {
			scheme = "https"
		}
		newPublicURL, err = rewriteURLHost(oldPublicURL, canonIP, scheme, listenPortOrDefault(serverAddr, "8080"))
		if err != nil {
			return activateResult{}, fmt.Errorf("rewrite server.public_url: %w", err)
		}
	} else if err := validateAbsoluteHTTPURL(newPublicURL, false); err != nil {
		return activateResult{}, fmt.Errorf("invalid --public-url: %w", err)
	}

	newAgentURL := strings.TrimRight(strings.TrimSpace(opts.AgentPublicURL), "/")
	if newAgentURL == "" {
		newAgentURL, err = rewriteURLHost(oldAgentURL, canonIP, "https", listenPortOrDefault(agentAddr, "8443"))
		if err != nil {
			return activateResult{}, fmt.Errorf("rewrite agent.public_url: %w", err)
		}
	} else if err := validateAbsoluteHTTPURL(newAgentURL, true); err != nil {
		return activateResult{}, fmt.Errorf("invalid --agent-public-url: %w", err)
	}

	// Build SAN list preserving loopback + existing hostnames + new IP & URL hosts.
	tlsNames := getYAMLStringSlice(root, "agent", "tls_names")
	for _, candidate := range []string{canonIP, "localhost", "127.0.0.1", "::1"} {
		tlsNames = appendUniqueFold(tlsNames, candidate)
	}
	if u, err := url.Parse(newAgentURL); err == nil && u.Hostname() != "" {
		tlsNames = appendUniqueFold(tlsNames, u.Hostname())
	}
	if u, err := url.Parse(newPublicURL); err == nil && u.Hostname() != "" {
		tlsNames = appendUniqueFold(tlsNames, u.Hostname())
	}

	// Resolve PKI directory and verify existing CA anchor BEFORE mutating any config file.
	pkiDir := strings.TrimSpace(getYAMLScalar(root, "agent", "pki_dir"))
	if pkiDir == "" {
		pkiDir = filepath.Join("data", "pki")
	}
	if !filepath.IsAbs(pkiDir) {
		cand := filepath.Join(filepath.Dir(absCfgPath), pkiDir)
		if _, statErr := os.Stat(cand); statErr == nil {
			pkiDir = cand
		} else if abs, absErr := filepath.Abs(pkiDir); absErr == nil {
			pkiDir = abs
		}
	}
	caCertPath := filepath.Join(pkiDir, "ca.crt")
	caKeyPath := filepath.Join(pkiDir, "ca.key")
	origCAPEM, err := os.ReadFile(caCertPath)
	if err != nil {
		return activateResult{}, fmt.Errorf("existing CA certificate required at %q (refusing to break trust anchor): %w", caCertPath, err)
	}
	if _, err := os.Stat(caKeyPath); err != nil {
		return activateResult{}, fmt.Errorf("existing CA private key required at %q (refusing to break trust anchor): %w", caKeyPath, err)
	}
	caBlock, _ := pem.Decode(origCAPEM)
	if caBlock == nil || caBlock.Type != "CERTIFICATE" {
		return activateResult{}, errors.New("existing ca.crt is not a valid PEM certificate")
	}
	caCert, err := x509.ParseCertificate(caBlock.Bytes)
	if err != nil || !caCert.IsCA {
		return activateResult{}, errors.New("existing ca.crt is not a valid CA certificate")
	}
	origCAFP := sha256.Sum256(caCert.Raw)

	// Regenerate server.crt / server.key SANs under the existing CA without breaking ca.crt.
	certValidity := 400 * 24 * time.Hour
	if rawVal := strings.TrimSpace(getYAMLScalar(root, "agent", "certificate_validity")); rawVal != "" {
		if d, parseErr := time.ParseDuration(rawVal); parseErr == nil && d >= 24*time.Hour {
			certValidity = d
		}
	}
	oldServerCert, _ := os.ReadFile(filepath.Join(pkiDir, "server.crt"))
	authority, err := nodepki.LoadOrCreate(pkiDir, tlsNames, certValidity)
	if err != nil {
		return activateResult{}, fmt.Errorf("regenerate server certificate under existing CA: %w", err)
	}
	afterCAPEM, err := os.ReadFile(caCertPath)
	if err != nil || !bytes.Equal(origCAPEM, afterCAPEM) {
		return activateResult{}, errors.New("CA trust anchor invariant violated during certificate regeneration")
	}
	if err := verifyServerCertSAN(filepath.Join(pkiDir, "server.crt"), caCert, canonIP); err != nil {
		return activateResult{}, fmt.Errorf("verify regenerated server certificate: %w", err)
	}
	newServerCert, _ := os.ReadFile(filepath.Join(pkiDir, "server.crt"))
	certUpdated := !bytes.Equal(oldServerCert, newServerCert)

	// Update server YAML atomically while keeping all unrelated sections and comments intact.
	var warnings []string
	oldHosts := collectOldHosts(oldPublicURL, oldAgentURL)
	corsOrigins := getYAMLStringSlice(root, "cors", "origins")
	corsUpdated := 0
	if len(corsOrigins) > 0 {
		rewrittenCORS := make([]string, 0, len(corsOrigins))
		for _, origin := range corsOrigins {
			nextOrigin, changed := rewriteOriginIfMatches(origin, oldHosts, canonIP)
			if changed {
				corsUpdated++
			}
			rewrittenCORS = appendUniqueFold(rewrittenCORS, nextOrigin)
		}
		if corsUpdated > 0 {
			setYAMLStringSlice(root, rewrittenCORS, "cors", "origins")
		}
	}

	// Handle external console TLS certificates cleanly: never clobber operator-CA certs.
	extCertFile := strings.TrimSpace(getYAMLScalar(root, "server", "tls_cert_file"))
	extKeyFile := strings.TrimSpace(getYAMLScalar(root, "server", "tls_key_file"))
	if extCertFile != "" || extKeyFile != "" {
		if msg := inspectExternalConsoleCert(extCertFile, caCert, canonIP); msg != "" {
			warnings = append(warnings, msg)
			fmt.Fprintf(os.Stderr, "warning: %s\n", msg)
		}
	}

	setYAMLScalar(root, newPublicURL, "server", "public_url")
	setYAMLScalar(root, newAgentURL, "agent", "public_url")
	setYAMLStringSlice(root, tlsNames, "agent", "tls_names")
	var outYAML bytes.Buffer
	enc := yaml.NewEncoder(&outYAML)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		return activateResult{}, fmt.Errorf("encode updated server config: %w", err)
	}
	if err := enc.Close(); err != nil {
		return activateResult{}, fmt.Errorf("finalize updated server config: %w", err)
	}
	if err := atomicWriteFile(absCfgPath, outYAML.Bytes(), cfgInfo.Mode().Perm()); err != nil {
		return activateResult{}, fmt.Errorf("write updated server config: %w", err)
	}

	// Update install-state.json node_ip when present.
	installStatePath := resolveInstallStatePath(opts.InstallStatePath, absCfgPath, pkiDir)
	rewrittenStatePath := ""
	if installStatePath != "" {
		if err := rewriteInstallStateNodeIP(installStatePath, canonIP); err != nil {
			warnings = append(warnings, fmt.Sprintf("failed to update install-state.json at %s: %v", installStatePath, err))
		} else {
			rewrittenStatePath = installStatePath
		}
	}

	// Atomically rewrite builtin-agent.json if present.
	builtinPath := strings.TrimSpace(opts.BuiltinAgentConfig)
	if builtinPath == "" {
		builtinPath = filepath.Join(filepath.Dir(absCfgPath), "builtin-agent.json")
	}
	rewrittenBuiltin := ""
	if info, statErr := os.Stat(builtinPath); statErr == nil && !info.IsDir() {
		rawJSON, err := os.ReadFile(builtinPath)
		if err != nil {
			return activateResult{}, fmt.Errorf("read builtin agent config %q: %w", builtinPath, err)
		}
		var agentCfg map[string]any
		if err := json.Unmarshal(rawJSON, &agentCfg); err != nil {
			return activateResult{}, fmt.Errorf("parse builtin agent config %q: %w", builtinPath, err)
		}
		agentCfg["server_url"] = newPublicURL
		agentCfg["agent_url"] = newAgentURL
		agentCfg["tls_server_name"] = canonIP
		agentCfg["ca_sha256"] = authority.CAFingerprint()
		encoded, err := json.MarshalIndent(agentCfg, "", "  ")
		if err != nil {
			return activateResult{}, fmt.Errorf("encode builtin agent config: %w", err)
		}
		encoded = append(encoded, '\n')
		if err := atomicWriteFile(builtinPath, encoded, info.Mode().Perm()); err != nil {
			return activateResult{}, fmt.Errorf("write builtin agent config: %w", err)
		}
		rewrittenBuiltin = builtinPath
	} else if strings.TrimSpace(opts.BuiltinAgentConfig) != "" {
		return activateResult{}, fmt.Errorf("builtin agent config not found at %q", builtinPath)
	}

	walDrainStatus := ""
	restarted := false
	readinessVerified := false
	if opts.Restart {
		walDir := strings.TrimSpace(getYAMLScalar(root, "ingest", "wal_dir"))
		if walDir == "" && strings.EqualFold(filepath.Base(filepath.Clean(pkiDir)), "pki") {
			walDir = filepath.Join(filepath.Dir(filepath.Clean(pkiDir)), "ingest-wal")
		}
		drainTimeout := opts.WALDrainTimeout
		if drainTimeout <= 0 {
			drainTimeout = 10 * time.Second
		}
		walDrainStatus = waitForWALDrain(walDir, drainTimeout)
		unit := strings.TrimSpace(opts.SystemdUnit)
		if unit == "" {
			unit = "honeynet-server.service"
		}
		if err := exec.Command("systemctl", "restart", unit).Run(); err != nil {
			return activateResult{}, fmt.Errorf("restart systemd unit %q: %w", unit, err)
		}
		restarted = true
		verifyTimeout := opts.VerifyTimeout
		if verifyTimeout <= 0 {
			verifyTimeout = 45 * time.Second
		}
		stabilityWindow := opts.StabilityWindow
		if stabilityWindow <= 0 {
			stabilityWindow = 20 * time.Second
		}
		healthURL := strings.TrimRight(newPublicURL, "/") + "/healthz"
		if err := waitForContinuousReadiness(context.Background(), healthURL, tlsEnabled && extCertFile == "", verifyTimeout, stabilityWindow); err != nil {
			return activateResult{}, fmt.Errorf("post-restart readiness check failed: %w", err)
		}
		readinessVerified = true
	}

	return activateResult{
		NodeIP:             canonIP,
		ConfigPath:         absCfgPath,
		BuiltinAgentPath:   rewrittenBuiltin,
		InstallStatePath:   rewrittenStatePath,
		PublicURL:          newPublicURL,
		AgentPublicURL:     newAgentURL,
		CORSOriginsUpdated: corsUpdated,
		PKIDir:             pkiDir,
		CAFingerprint:      hex.EncodeToString(origCAFP[:]),
		ServerCertUpdated:  certUpdated,
		TLSNames:           tlsNames,
		WALDrainStatus:     walDrainStatus,
		Restarted:          restarted,
		ReadinessVerified:  readinessVerified,
		Warnings:           warnings,
	}, nil
}

func collectOldHosts(urls ...string) []string {
	var out []string
	for _, raw := range urls {
		if u, err := url.Parse(strings.TrimSpace(raw)); err == nil && u.Hostname() != "" {
			out = appendUniqueFold(out, u.Hostname())
		}
	}
	return out
}

func rewriteOriginIfMatches(origin string, oldHosts []string, newIP string) (string, bool) {
	u, err := url.Parse(strings.TrimSpace(origin))
	if err != nil || u.Scheme == "" || u.Hostname() == "" {
		return origin, false
	}
	for _, old := range oldHosts {
		if strings.EqualFold(u.Hostname(), old) && !strings.EqualFold(old, newIP) {
			if port := u.Port(); port != "" {
				u.Host = net.JoinHostPort(newIP, port)
			} else {
				u.Host = formatURLHost(newIP)
			}
			return strings.TrimRight(u.String(), "/"), true
		}
	}
	return origin, false
}

func inspectExternalConsoleCert(certPath string, managedCA *x509.Certificate, newIP string) string {
	if certPath == "" {
		return "server.tls_key_file is configured without tls_cert_file; external console TLS certificate was not modified"
	}
	raw, err := os.ReadFile(certPath)
	if err != nil {
		return fmt.Sprintf("external console TLS certificate %q could not be read (%v); reissue it with SAN %s if needed", certPath, err, newIP)
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		return fmt.Sprintf("external console TLS certificate %q is not valid PEM; verify it manually for %s", certPath, newIP)
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Sprintf("external console TLS certificate %q could not be parsed (%v); verify it manually for %s", certPath, err, newIP)
	}
	if managedCA != nil && leaf.CheckSignatureFrom(managedCA) == nil {
		return fmt.Sprintf("console tls_cert_file %q is issued by the managed Honeynet CA; point server.tls_cert_file to cleared empty value or regenerate it to include SAN %s", certPath, newIP)
	}
	if err := leaf.VerifyHostname(newIP); err != nil {
		return fmt.Sprintf("external console TLS certificate %q does not cover new node IP %s (%v); please reissue or reload your external certificate", certPath, newIP, err)
	}
	return ""
}

func resolveInstallStatePath(explicit, absCfgPath, pkiDir string) string {
	if p := strings.TrimSpace(explicit); p != "" {
		return p
	}
	candidates := []string{
		filepath.Join(filepath.Dir(absCfgPath), "install-state.json"),
		filepath.Join(filepath.Dir(filepath.Clean(pkiDir)), "install-state.json"),
		"/var/lib/honeynet/install-state.json",
	}
	for _, cand := range candidates {
		if info, err := os.Stat(cand); err == nil && !info.IsDir() {
			return cand
		}
	}
	return ""
}

func rewriteInstallStateNodeIP(path, newIP string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return err
	}
	doc["node_ip"] = newIP
	encoded, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')
	return atomicWriteFile(path, encoded, info.Mode().Perm())
}

func waitForWALDrain(walDir string, timeout time.Duration) string {
	if strings.TrimSpace(walDir) == "" {
		return "no_wal_dir"
	}
	deadline := time.Now().Add(timeout)
	for {
		entries, err := os.ReadDir(walDir)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return "empty"
			}
			return "unreadable"
		}
		segCount := 0
		for _, e := range entries {
			if !e.IsDir() && strings.HasPrefix(e.Name(), "wal-") && strings.HasSuffix(e.Name(), ".seg") {
				if info, iErr := e.Info(); iErr == nil && info.Size() > 0 {
					segCount++
				}
			}
		}
		if segCount == 0 {
			return "drained"
		}
		if time.Now().After(deadline) {
			return fmt.Sprintf("pending_segments:%d", segCount)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func waitForContinuousReadiness(ctx context.Context, healthURL string, insecureSkipVerify bool, timeout, stabilityWindow time.Duration) error {
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: insecureSkipVerify}, // #nosec G402 -- local self-signed loopback readiness check
		},
	}
	deadline := time.Now().Add(timeout)
	var healthySince time.Time
	var lastErr error
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, healthURL, nil)
		if err != nil {
			return err
		}
		resp, err := client.Do(req)
		if err == nil {
			_ = resp.Body.Close()
		}
		if err == nil && resp.StatusCode == http.StatusOK {
			if healthySince.IsZero() {
				healthySince = time.Now()
			}
			if time.Since(healthySince) >= stabilityWindow {
				return nil
			}
		} else {
			healthySince = time.Time{}
			if err != nil {
				lastErr = err
			} else {
				lastErr = fmt.Errorf("unexpected status %d", resp.StatusCode)
			}
		}
		if time.Now().After(deadline) {
			if lastErr == nil {
				lastErr = fmt.Errorf("continuous stability window %s not reached within %s", stabilityWindow, timeout)
			}
			return lastErr
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func verifyServerCertSAN(certPath string, caCert *x509.Certificate, ipStr string) error {
	raw, err := os.ReadFile(certPath)
	if err != nil {
		return err
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		return errors.New("server.crt is not valid PEM")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:     pool,
		DNSName:   ipStr,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		return err
	}
	return nil
}

func rewriteURLHost(existing, newIP, defaultScheme, defaultPort string) (string, error) {
	if strings.TrimSpace(existing) == "" {
		return defaultScheme + "://" + net.JoinHostPort(newIP, defaultPort), nil
	}
	parsed, err := url.Parse(strings.TrimSpace(existing))
	if err != nil || parsed.Scheme == "" {
		return "", fmt.Errorf("cannot parse existing URL %q", existing)
	}
	port := parsed.Port()
	if port == "" {
		parsed.Host = formatURLHost(newIP)
	} else {
		parsed.Host = net.JoinHostPort(newIP, port)
	}
	parsed.RawQuery = ""
	parsed.Fragment = ""
	return strings.TrimRight(parsed.String(), "/"), nil
}

func formatURLHost(host string) string {
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return "[" + host + "]"
	}
	return host
}

func listenPortOrDefault(addr, fallback string) string {
	if _, port, err := net.SplitHostPort(strings.TrimSpace(addr)); err == nil && port != "" {
		return port
	}
	return fallback
}

func validateAbsoluteHTTPURL(raw string, httpsOnly bool) error {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" || parsed.Hostname() == "" || parsed.User != nil {
		return errors.New("must be an absolute HTTP URL without user information")
	}
	if httpsOnly && parsed.Scheme != "https" {
		return errors.New("must use https")
	}
	if !httpsOnly && parsed.Scheme != "http" && parsed.Scheme != "https" {
		return errors.New("must use http or https")
	}
	return nil
}

func appendUniqueFold(items []string, value string) []string {
	value = strings.TrimSpace(value)
	if value == "" {
		return items
	}
	for _, existing := range items {
		if strings.EqualFold(strings.TrimSpace(existing), value) {
			return items
		}
	}
	return append(items, value)
}

func atomicWriteFile(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".activate-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func ensureYAMLMappingRoot(doc *yaml.Node) *yaml.Node {
	if doc.Kind != yaml.DocumentNode {
		doc.Kind = yaml.DocumentNode
		doc.Content = []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		doc.Content = []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}
	}
	return doc.Content[0]
}

func findYAMLMapValue(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func ensureYAMLChildMap(m *yaml.Node, key string) *yaml.Node {
	if v := findYAMLMapValue(m, key); v != nil && v.Kind == yaml.MappingNode {
		return v
	}
	child := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			m.Content[i+1] = child
			return child
		}
	}
	m.Content = append(m.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
		child,
	)
	return child
}

func getYAMLScalar(root *yaml.Node, section, key string) string {
	sec := findYAMLMapValue(root, section)
	val := findYAMLMapValue(sec, key)
	if val == nil || val.Kind != yaml.ScalarNode {
		return ""
	}
	return val.Value
}

func setYAMLScalar(root *yaml.Node, value, section, key string) {
	sec := ensureYAMLChildMap(root, section)
	for i := 0; i+1 < len(sec.Content); i += 2 {
		if sec.Content[i].Value == key {
			sec.Content[i+1] = &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value}
			return
		}
	}
	sec.Content = append(sec.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value},
	)
}

func getYAMLStringSlice(root *yaml.Node, section, key string) []string {
	sec := findYAMLMapValue(root, section)
	val := findYAMLMapValue(sec, key)
	if val == nil || val.Kind != yaml.SequenceNode {
		return nil
	}
	out := make([]string, 0, len(val.Content))
	for _, elem := range val.Content {
		if elem.Kind == yaml.ScalarNode {
			out = appendUniqueFold(out, elem.Value)
		}
	}
	return slices.Clone(out)
}

func setYAMLStringSlice(root *yaml.Node, values []string, section, key string) {
	sec := ensureYAMLChildMap(root, section)
	seq := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	for _, v := range values {
		seq.Content = append(seq.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: v})
	}
	for i := 0; i+1 < len(sec.Content); i += 2 {
		if sec.Content[i].Value == key {
			sec.Content[i+1] = seq
			return
		}
	}
	sec.Content = append(sec.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
		seq,
	)
}
