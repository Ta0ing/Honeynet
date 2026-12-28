package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/rand"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"
	"github.com/honeynet/honeynet/internal/agent/config"
	"github.com/honeynet/honeynet/internal/agent/darkip"
	"github.com/honeynet/honeynet/internal/agent/decoy"
	"github.com/honeynet/honeynet/internal/agent/netinfo"
	"github.com/honeynet/honeynet/internal/agent/potcert"
	"github.com/honeynet/honeynet/internal/agent/pots"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/agent/queue"
	"github.com/honeynet/honeynet/internal/agent/response"
	agentruntime "github.com/honeynet/honeynet/internal/agent/runtime"
	"github.com/honeynet/honeynet/internal/agent/sense"
	"github.com/honeynet/honeynet/internal/agent/tunnel"
	"github.com/honeynet/honeynet/internal/agentupdate"
	"github.com/honeynet/honeynet/internal/detection"
)

type Client struct {
	cfg        *config.Config
	version    string
	clientMu   sync.RWMutex
	http       *http.Client
	tls        *tls.Config
	serverPeer      netip.Addr
	uploadCtx       context.Context
	artifactSemOnce sync.Once
	artifactSem     chan struct{}
	queue           *queue.Queue
	upload     uploadController
	runtime    *agentruntime.Runtime
	potMu      sync.Mutex
	decoys     *decoy.Manager
	sense      *sense.Manager
	darkip     *darkip.Manager
	response   *response.Manager
	edge       *tunnel.EdgeForwarder
	sandbox    *tunnel.SandboxReceiver
	updater    *agentupdate.Manager
	// Active control session for async notifications (e.g. L2 conflict yield).
	sessionMu     sync.RWMutex
	activeSession *wsSession
	// Control-endpoint cache merged into passive sensing rules.
	controlMu        sync.RWMutex
	edgeSandboxAddrs []string
	bgpPeerIPs       []string
	lastSenseConfig  *protocol.SenseConfig
	// Owned by the serial control reader. Heartbeat senders see a per-session copy.
	pendingCheck *versionCheck
	rulesMu      sync.RWMutex
	matcher      *detection.Matcher
	ruleRevision int64
	// serverSilenceTimeout bounds a half-open control channel. It is configurable
	// internally so the watchdog can be exercised without a 90-second test.
	serverSilenceTimeout time.Duration
}

type apiEnvelope[T any] struct {
	Data    T      `json:"data"`
	Code    string `json:"code"`
	Message string `json:"message"`
}
type wsEnvelope struct {
	ID      string          `json:"id"`
	Type    string          `json:"type"`
	TS      int64           `json:"ts"`
	Payload json.RawMessage `json:"payload"`
}
type wsSession struct {
	readiness       upgradeReadiness
	heartbeatID     string
	heartbeatReport *agentupdate.Report
	heartbeatNow    chan struct{}
	conn            *websocket.Conn
	mu              sync.Mutex
	// Bound to this connection, protected by Client.potMu.
	potRevision int64
	potRefID    string
}

const (
	agentHeartbeatInterval = 30 * time.Second
	agentServerSilence     = 90 * time.Second
)

func (c *Client) effectiveRole() string {
	if c == nil || c.cfg == nil {
		return protocol.AgentRoleFull
	}
	role := strings.ToLower(strings.TrimSpace(c.cfg.Role))
	if role == "" {
		return protocol.AgentRoleFull
	}
	return role
}

func (c *Client) buildHelloMessage() protocol.HelloMessage {
	ruleRevision, ruleCount := c.detectionRuleStatus()
	queued := 0
	if c.queue != nil {
		queued = c.queue.Len()
	}
	return protocol.HelloMessage{
		Version:           c.version,
		Role:              c.effectiveRole(),
		Hostname:          hostname(),
		OS:                runtime.GOOS,
		Arch:              runtime.GOARCH,
		Interfaces:        netinfo.CollectInterfaces(),
		TransportMode:     c.cfg.TransportMode(),
		Capabilities:      c.capabilities(),
		RuleRevision:      ruleRevision,
		RuleCount:         ruleCount,
		QueuedEvents:      queued,
		NetworkDomainHint: c.cfg.NetworkDomainHint,
	}
}

func (c *Client) buildHeartbeatMessage(
	pending int,
	delivery protocol.DeliveryStatus,
	healthy bool,
	upgrade *agentupdate.Report,
	potRevision int64,
	potRefID string,
	potStatuses []map[string]string,
	decoyStatuses []protocol.DecoyStatus,
	responseRev int64,
	ruleRevision int64,
	ruleCount int,
) protocol.HeartbeatMessage {
	addresses := localIPs()
	var senseStatus protocol.SenseStatus
	if c.sense != nil {
		senseStatus = c.sense.Status()
	}
	var darkIPRev int64
	var darkIPStatuses []protocol.DarkIPObservation
	if c.darkip != nil {
		darkIPRev = c.darkip.Revision()
		darkIPStatuses = c.darkip.Statuses()
	}
	var upgradeAny any
	if upgrade != nil {
		upgradeAny = upgrade
	}
	return protocol.HeartbeatMessage{
		Version:           c.version,
		Role:              c.effectiveRole(),
		IP:                firstLocalIP(addresses),
		IPs:               addresses,
		Interfaces:        netinfo.CollectInterfaces(),
		TransportMode:     c.cfg.TransportMode(),
		OS:                runtime.GOOS,
		Arch:              runtime.GOARCH,
		Capabilities:      c.capabilities(),
		Healthy:           healthy,
		Upgrade:           upgradeAny,
		QueuedEvents:      pending,
		Delivery:          delivery,
		PotRevision:       potRevision,
		PotRefID:          potRefID,
		Pots:              potStatuses,
		Decoys:            decoyStatuses,
		Sense:             senseStatus,
		DarkIPRevision:    darkIPRev,
		DarkIP:            darkIPStatuses,
		ResponseRevision:  responseRev,
		RuleRevision:      ruleRevision,
		RuleCount:         ruleCount,
		NetworkDomainHint: c.cfg.NetworkDomainHint,
	}
}

func New(cfg *config.Config, version string) (*Client, error) {
	role := strings.ToLower(strings.TrimSpace(cfg.Role))
	if role == "" {
		role = protocol.AgentRoleFull
	}
	switch role {
	case protocol.AgentRoleFull, protocol.AgentRoleEdgeLite, protocol.AgentRoleSandbox:
	default:
		return nil, fmt.Errorf("unsupported agent role %q", cfg.Role)
	}
	if role == protocol.AgentRoleEdgeLite {
		if err := tunnel.ValidateEdgeLiteConfig(false, cfg.TemplateRoot); err != nil {
			return nil, err
		}
		if strings.TrimSpace(cfg.WebBundleDir) != "" {
			return nil, tunnel.ErrEdgeLiteAssetViolation
		}
	}

	client := &Client{
		cfg:                  cfg,
		version:              version,
		serverSilenceTimeout: agentServerSilence,
		artifactSem:          make(chan struct{}, maxConcurrentArtifactUploads),
	}
	client.updater = &agentupdate.Manager{StateDir: cfg.StateDir, CurrentVersion: version, PublicKey: cfg.UpdatePublicKey, DownloadBaseURL: cfg.AgentURL, ServiceName: "HoneynetAgent", Disabled: cfg.DisableSelfUpdate}
	if err := client.updater.CheckStartup(); err != nil {
		return nil, err
	}
	queuePath := filepath.Join(cfg.StateDir, "pending-events.json")
	var (
		q   *queue.Queue
		err error
	)
	if cfg.SegmentedQueue {
		q, err = queue.OpenSegmented(queuePath)
	} else {
		q, err = queue.Open(queuePath)
	}
	if err != nil {
		_ = client.updater.ObserveHealth(agentupdate.Health{}, time.Time{}, fmt.Errorf("open local event queue: %w", err))
		return nil, err
	}
	closeQueue := true
	defer func() {
		if closeQueue {
			_ = q.Close()
		}
	}()
	client.queue = q
	if cfg.HasCertificate() {
		if err := client.configureMTLS(); err != nil {
			return nil, fmt.Errorf("load node certificate: %w", err)
		}
	}
	client.sense = sense.New(func(event protocol.Event) {
		client.enqueueEvent(event)
	})
	client.darkip, err = darkip.New(cfg.StateDir, cfg.NodeID, func(event protocol.Event) {
		client.enqueueEvent(event)
	}, client.handleAsyncDarkIPYield)
	if err != nil {
		return nil, fmt.Errorf("initialize dark-IP manager: %w", err)
	}
	client.response, err = response.New(cfg.StateDir, cfg.NodeID, response.ManagerOptions{
		ExcludeControlPort: controlPortFromAgentURL(cfg.AgentURL),
		PCAPUpload:         client.uploadPCAPArtifact,
		OnReceipt:          client.handleAsyncResponseReceipt,
	})
	if err != nil {
		return nil, fmt.Errorf("initialize active response manager: %w", err)
	}

	if role == protocol.AgentRoleEdgeLite {
		if cfg.EdgeFileDecoys {
			client.decoys, err = decoy.New(cfg.StateDir, func(event protocol.Event) {
				client.enqueueEvent(event)
			})
			if err != nil {
				return nil, fmt.Errorf("initialize decoy manager: %w", err)
			}
		}
		client.edge, err = tunnel.NewEdgeForwarder(tunnel.EdgeConfig{
			NodeID:             cfg.NodeID,
			LocalPotsEnabled:   false,
			TemplateRoot:       cfg.TemplateRoot,
			DialSandbox:        client.dialEdgeSandbox,
			BrokerDial:         client.dialBrokeredSandbox,
			HostProtectedAddrs: client.hostAndServerProtectedAddrs,
		})
		if err != nil {
			return nil, fmt.Errorf("initialize edge forwarder: %w", err)
		}
		closeQueue = false
		return client, nil
	}

	potCertificates, err := potcert.New(cfg.StateDir)
	if err != nil {
		return nil, fmt.Errorf("initialize pot TLS certificates: %w", err)
	}
	client.runtime = agentruntime.NewWithOptions(client.enqueueEvent, agentruntime.Options{
		TLS:          potCertificates,
		TemplateRoot: cfg.TemplateRoot,
		WebBundleDir: client.webBundleRoot(),
		StateDir:     cfg.StateDir,
	})
	client.runtime.SetDarkIPLookup(client.darkip.Lookup)
	client.decoys, err = decoy.New(cfg.StateDir, func(event protocol.Event) {
		client.enqueueEvent(event)
	})
	if err != nil {
		return nil, fmt.Errorf("initialize decoy manager: %w", err)
	}
	if role == protocol.AgentRoleSandbox {
		if strings.TrimSpace(cfg.SandboxListenAddr) != "" && len(cfg.AllowedEdgeNodeIDs) == 0 {
			return nil, errors.New("sandbox role requires allowed_edge_node_ids when sandbox_listen_addr is set")
		}
		if len(cfg.AllowedEdgeNodeIDs) > 0 {
			client.sandbox, err = tunnel.NewSandboxReceiver(tunnel.SandboxConfig{
				AllowedEdgeNodeIDs: cfg.AllowedEdgeNodeIDs,
			})
			if err != nil {
				return nil, fmt.Errorf("initialize sandbox receiver: %w", err)
			}
		}
	}
	closeQueue = false
	return client, nil
}

func (c *Client) enqueueEvent(event protocol.Event) {
	c.rulesMu.RLock()
	matcher := c.matcher
	ruleRevision := c.ruleRevision
	c.rulesMu.RUnlock()
	event.RuleRevision = ruleRevision
	if matcher != nil {
		hits := matcher.Match(detection.Event{EventType: event.EventType, Service: event.Service, RawPacket: event.RawPacket, Payload: event.Payload}, "agent")
		if len(hits) > 0 {
			event.Detections = append(event.Detections, hits...)
			event.Tags = appendUnique(event.Tags, "detected", "agent-matched")
		}
	}
	if err := c.queue.Add(event); err != nil {
		log.Printf("queue event: %v", err)
	}
}

func appendUnique(values []string, additions ...string) []string {
	seen := make(map[string]bool, len(values)+len(additions))
	for _, value := range values {
		seen[value] = true
	}
	for _, value := range additions {
		if value != "" && !seen[value] {
			values = append(values, value)
			seen[value] = true
		}
	}
	return values
}

func (c *Client) Run(ctx context.Context) error {
	if err := c.Enroll(ctx); err != nil {
		return err
	}
	if time.Until(c.cfg.CertificateExpiry) <= c.cfg.RenewBefore {
		if err := c.RenewCertificate(ctx); err != nil {
			return fmt.Errorf("renew node certificate: %w", err)
		}
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer func() { _ = c.queue.Close() }()
	c.clientMu.Lock()
	c.uploadCtx = runCtx
	c.clientMu.Unlock()
	if c.effectiveRole() != protocol.AgentRoleEdgeLite {
		prevUploadHandler := pots.SetUploadHandler(c.handleCapturedUpload)
		defer pots.SetUploadHandler(prevUploadHandler)
	}
	stopSandbox, err := c.startSandboxReceiver(runCtx)
	if err != nil {
		return err
	}
	defer stopSandbox()
	healthErrors := make(chan error, 1)
	go func() {
		defer recoverAgentBackground("updater.WaitForHealth")
		if err := c.updater.WaitForHealth(runCtx); err != nil {
			healthErrors <- err
			cancel()
		}
	}()
	go func() {
		defer recoverAgentBackground("runUploader")
		c.runUploader(runCtx)
	}()
	go func() {
		defer recoverAgentBackground("runCertificateRenewal")
		c.runCertificateRenewal(runCtx)
	}()
	c.darkip.Start(runCtx)
	if c.response != nil {
		c.response.Start(runCtx)
		defer c.response.Shutdown()
	}
	if c.edge != nil {
		defer c.edge.Shutdown()
	}
	defer func() {
		if c.runtime != nil {
			c.runtime.Shutdown()
		}
	}()
	defer func() {
		if c.decoys != nil {
			c.decoys.Shutdown()
		}
	}()
	defer c.sense.Shutdown()
	defer c.darkip.Shutdown()
	if saved, exists, err := c.loadSenseConfig(); err != nil {
		log.Printf("load passive sensing config: %v", err)
	} else if exists {
		if _, _, err := c.applySenseConfig(runCtx, saved); err != nil {
			log.Printf("start passive sensing: %v", err)
		}
	}
	delay := time.Second
	for {
		if ctx.Err() != nil {
			return nil
		}
		established, err := c.connect(runCtx)
		if established {
			// A healthy handshake resets outage backoff. Without this, a node
			// that had several historical disconnects could wait a full minute
			// after every later transient network break.
			delay = time.Second
		}
		if err != nil {
			select {
			case healthErr := <-healthErrors:
				return healthErr
			default:
			}
			if errors.Is(err, agentupdate.ErrRestartRequired) || errors.Is(err, agentupdate.ErrRollbackRequired) {
				return err
			}
			if !errors.Is(err, context.Canceled) {
				log.Printf("control connection closed: %v", err)
			}
		}
		jitter := time.Duration(rand.Int63n(int64(delay/3 + 1)))
		select {
		case <-ctx.Done():
			return nil
		case err := <-healthErrors:
			return err
		case <-time.After(delay + jitter):
		}
		if delay < time.Minute {
			delay *= 2
		}
		if delay > time.Minute {
			delay = time.Minute
		}
	}
}

func (c *Client) Enroll(ctx context.Context) error {
	if c.cfg.HasCertificate() {
		return nil
	}
	return c.register(ctx)
}

func (c *Client) register(ctx context.Context) error {
	if c.cfg.RegistrationToken == "" {
		return errors.New("registration_token is required for first connection")
	}
	addresses := localIPs()
	regPayload := map[string]any{
		"version":        c.version,
		"ip":             firstLocalIP(addresses),
		"ips":            addresses,
		"interfaces":     netinfo.CollectInterfaces(),
		"transport_mode": c.cfg.TransportMode(),
		"os":             runtime.GOOS,
		"arch":           runtime.GOARCH,
	}
	if c.cfg.NetworkDomainHint != "" {
		regPayload["network_domain_hint"] = c.cfg.NetworkDomainHint
	}
	body, _ := json.Marshal(regPayload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.AgentURL+"/agent/v1/register", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Node-ID", c.cfg.NodeID)
	req.Header.Set("X-Node-Token", c.cfg.RegistrationToken)
	bootstrapClient, err := c.bootstrapHTTPClient()
	if err != nil {
		return fmt.Errorf("prepare registration TLS: %w", err)
	}
	resp, err := bootstrapClient.Do(req)
	if err != nil {
		return fmt.Errorf("register node: %w", err)
	}
	defer resp.Body.Close()
	var result apiEnvelope[struct {
		AgentURL           string    `json:"agent_url"`
		CACertificate      string    `json:"ca_certificate"`
		ClientCertificate  string    `json:"client_certificate"`
		ClientKey          string    `json:"client_key"`
		CertificateExpires time.Time `json:"certificate_expires_at"`
		RenewBeforeSeconds int64     `json:"renew_before_seconds"`
		UpdatePublicKey    string    `json:"update_public_key"`
		UpdateKeyID        string    `json:"update_key_id"`
	}]
	if json.NewDecoder(resp.Body).Decode(&result) != nil || resp.StatusCode != http.StatusOK || result.Data.ClientCertificate == "" || result.Data.ClientKey == "" || result.Data.CACertificate == "" {
		return fmt.Errorf("register node: status %d: %s", resp.StatusCode, result.Message)
	}
	c.cfg.UpdatePublicKey = result.Data.UpdatePublicKey
	c.cfg.UpdateKeyID = result.Data.UpdateKeyID
	c.updater.PublicKey = result.Data.UpdatePublicKey
	if err := c.cfg.SaveEnrollment(c.cfg.AgentURL, []byte(result.Data.CACertificate), []byte(result.Data.ClientCertificate), []byte(result.Data.ClientKey), result.Data.CertificateExpires, time.Duration(result.Data.RenewBeforeSeconds)*time.Second); err != nil {
		return fmt.Errorf("save node credential: %w", err)
	}
	if err := c.configureMTLS(); err != nil {
		return fmt.Errorf("activate node certificate: %w", err)
	}
	log.Printf("node %s registered", c.cfg.NodeID)
	return nil
}

func (c *Client) bootstrapHTTPClient() (*http.Client, error) {
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS13, ServerName: c.cfg.TLSServerName}
	if c.cfg.CACertPath != "" {
		certificate, err := os.ReadFile(c.cfg.CACertPath)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(certificate) {
			return nil, errors.New("CA certificate is invalid")
		}
		tlsConfig.RootCAs = pool
	} else {
		expected := c.cfg.CAFingerprint
		if expected == "" && !c.cfg.InsecureTLS {
			return nil, errors.New("ca_sha256 or ca_cert_path is required for secure enrollment")
		}
		tlsConfig.InsecureSkipVerify = true // Verification is replaced by the pinned-CA callback below.
		tlsConfig.VerifyConnection = func(state tls.ConnectionState) error {
			if expected == "" && c.cfg.InsecureTLS {
				return nil
			}
			return verifyPinnedCA(state, expected, c.cfg.TLSServerName, c.cfg.AgentURL)
		}
	}
	transport, err := buildHTTPTransport(c.cfg.ProxyURL, tlsConfig)
	if err != nil {
		return nil, err
	}
	return &http.Client{Timeout: 20 * time.Second, Transport: transport}, nil
}

func verifyPinnedCA(state tls.ConnectionState, expected, serverName, agentURL string) error {
	var authority *x509.Certificate
	for _, certificate := range state.PeerCertificates {
		sum := sha256.Sum256(certificate.Raw)
		if subtleHexEqual(hex.EncodeToString(sum[:]), expected) {
			authority = certificate
			break
		}
	}
	if authority == nil || !authority.IsCA {
		return errors.New("Agent gateway CA fingerprint mismatch")
	}
	if serverName == "" {
		parsed, err := url.Parse(agentURL)
		if err != nil {
			return err
		}
		serverName = parsed.Hostname()
	}
	roots := x509.NewCertPool()
	roots.AddCert(authority)
	intermediates := x509.NewCertPool()
	for _, certificate := range state.PeerCertificates[1:] {
		if !certificate.Equal(authority) {
			intermediates.AddCert(certificate)
		}
	}
	if len(state.PeerCertificates) == 0 {
		return errors.New("Agent gateway did not present a certificate")
	}
	_, err := state.PeerCertificates[0].Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: intermediates, DNSName: serverName,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	return err
}

func subtleHexEqual(left, right string) bool {
	leftBytes, leftErr := hex.DecodeString(left)
	rightBytes, rightErr := hex.DecodeString(right)
	if leftErr != nil || rightErr != nil || len(leftBytes) != len(rightBytes) {
		return false
	}
	var different byte
	for i := range leftBytes {
		different |= leftBytes[i] ^ rightBytes[i]
	}
	return different == 0
}

func (c *Client) configureMTLS() error {
	caPEM, err := os.ReadFile(c.cfg.CACertPath)
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return errors.New("node CA certificate is invalid")
	}
	certificate, err := tls.LoadX509KeyPair(c.cfg.ClientCertPath, c.cfg.ClientKeyPath)
	if err != nil {
		return err
	}
	tlsConfig := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		RootCAs:      pool,
		Certificates: []tls.Certificate{certificate},
		ServerName:   c.cfg.TLSServerName,
	}
	transport, err := buildHTTPTransport(c.cfg.ProxyURL, tlsConfig)
	if err != nil {
		return err
	}
	httpClient := &http.Client{Timeout: 20 * time.Second, Transport: transport}
	c.clientMu.Lock()
	oldClient := c.http
	c.http = httpClient
	c.tls = tlsConfig
	c.clientMu.Unlock()
	if oldClient != nil {
		oldClient.CloseIdleConnections()
	}
	return nil
}

func (c *Client) httpClient() *http.Client {
	c.clientMu.RLock()
	defer c.clientMu.RUnlock()
	return c.http
}

func (c *Client) RenewCertificate(ctx context.Context) error {
	c.clientMu.RLock()
	ready := c.http != nil && c.tls != nil
	c.clientMu.RUnlock()
	if !ready {
		return errors.New("node mTLS client is not configured")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.AgentURL+"/agent/v1/certificates/renew", http.NoBody)
	if err != nil {
		return err
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var result apiEnvelope[struct {
		AgentURL           string    `json:"agent_url"`
		CACertificate      string    `json:"ca_certificate"`
		ClientCertificate  string    `json:"client_certificate"`
		ClientKey          string    `json:"client_key"`
		CertificateExpires time.Time `json:"certificate_expires_at"`
		RenewBeforeSeconds int64     `json:"renew_before_seconds"`
		UpdatePublicKey    string    `json:"update_public_key"`
		UpdateKeyID        string    `json:"update_key_id"`
	}]
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d: %s", resp.StatusCode, result.Message)
	}
	if result.Data.UpdatePublicKey != "" {
		c.cfg.UpdatePublicKey = result.Data.UpdatePublicKey
		c.cfg.UpdateKeyID = result.Data.UpdateKeyID
		c.updater.PublicKey = result.Data.UpdatePublicKey
	}
	if err := c.cfg.SaveEnrollment(c.cfg.AgentURL, []byte(result.Data.CACertificate), []byte(result.Data.ClientCertificate), []byte(result.Data.ClientKey), result.Data.CertificateExpires, time.Duration(result.Data.RenewBeforeSeconds)*time.Second); err != nil {
		return err
	}
	if err := c.configureMTLS(); err != nil {
		return err
	}
	if err := c.activateCertificate(ctx); err != nil {
		return fmt.Errorf("activate renewed certificate: %w", err)
	}
	log.Printf("node %s certificate renewed until %s", c.cfg.NodeID, c.cfg.CertificateExpiry.Format(time.RFC3339))
	return nil
}

func (c *Client) activateCertificate(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.AgentURL+"/agent/v1/certificates/activate", http.NoBody)
	if err != nil {
		return err
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}

func (c *Client) runCertificateRenewal(ctx context.Context) {
	for {
		wait := time.Until(c.cfg.CertificateExpiry.Add(-c.cfg.RenewBefore))
		if wait > 6*time.Hour {
			wait = 6 * time.Hour
		}
		if wait < time.Minute {
			wait = time.Minute
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		if time.Until(c.cfg.CertificateExpiry) > c.cfg.RenewBefore {
			continue
		}
		if err := c.RenewCertificate(ctx); err != nil && ctx.Err() == nil {
			log.Printf("renew node certificate: %v", err)
		}
	}
}

func (c *Client) connect(ctx context.Context) (bool, error) {
	wsURL, err := url.Parse(c.cfg.AgentURL)
	if err != nil {
		return false, err
	}
	if wsURL.Scheme == "https" {
		wsURL.Scheme = "wss"
	} else {
		wsURL.Scheme = "ws"
	}
	wsURL.Path = "/agent/v1/ws"
	wsURL.RawQuery = ""
	c.clientMu.RLock()
	tlsConfig := c.tls.Clone()
	c.clientMu.RUnlock()
	dialer, err := buildWebsocketDialer(c.cfg.ProxyURL, tlsConfig)
	if err != nil {
		return false, err
	}
	conn, response, err := dialer.DialContext(ctx, wsURL.String(), nil)
	if err != nil {
		if response != nil {
			return false, fmt.Errorf("websocket handshake: status %d", response.StatusCode)
		}
		return false, err
	}
	established := true
	if rawConn := conn.UnderlyingConn(); rawConn != nil && rawConn.RemoteAddr() != nil {
		if peerHost, _, splitErr := net.SplitHostPort(rawConn.RemoteAddr().String()); splitErr == nil {
			c.setServerPeerIP(peerHost)
		}
	}
	session := &wsSession{conn: conn, heartbeatNow: make(chan struct{}, 1)}
	session.resumeCheck(c.pendingCheck)
	c.sessionMu.Lock()
	c.activeSession = session
	c.sessionMu.Unlock()
	defer func() {
		c.sessionMu.Lock()
		if c.activeSession == session {
			c.activeSession = nil
		}
		c.sessionMu.Unlock()
		_ = conn.Close()
	}()
	silenceTimeout := c.serverSilenceTimeout
	if silenceTimeout <= 0 {
		silenceTimeout = agentServerSilence
	}
	refreshReadDeadline := func() error { return conn.SetReadDeadline(time.Now().Add(silenceTimeout)) }
	if err := refreshReadDeadline(); err != nil {
		return established, err
	}
	conn.SetPongHandler(func(string) error { return refreshReadDeadline() })
	log.Printf("control channel connected to %s", wsURL.Redacted())
	helloPayload := c.buildHelloMessage()
	if err := session.write("hello", helloPayload); err != nil {
		return established, err
	}
	done := make(chan struct{})
	defer close(done)
	go func() {
		defer recoverAgentBackground("wsConnCloseWatcher")
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-done:
		}
	}()
	heartbeatErrors := make(chan error, 1)
	go func() {
		defer recoverAgentBackground("heartbeats")
		c.heartbeats(done, session, heartbeatErrors)
	}()
	for {
		select {
		case err := <-heartbeatErrors:
			return established, err
		default:
		}
		var envelope wsEnvelope
		if err := conn.ReadJSON(&envelope); err != nil {
			return established, err
		}
		if err := refreshReadDeadline(); err != nil {
			return established, err
		}
		switch envelope.Type {
		case "heartbeat.ack":
			if c.acceptHeartbeat(session, envelope.Payload) {
				c.observeUpgrade(session)
			}
		case "hello.ack":
			var hello struct {
				NodeID          string `json:"node_id"`
				UpdatePublicKey string `json:"update_public_key"`
				UpdateKeyID     string `json:"update_key_id"`
			}
			if json.Unmarshal(envelope.Payload, &hello) != nil || hello.NodeID != c.cfg.NodeID {
				return established, errors.New("invalid control handshake acknowledgement")
			}
			session.readiness.mu.Lock()
			session.readiness.connected = true
			session.readiness.mu.Unlock()
			if hello.UpdatePublicKey != "" && (hello.UpdatePublicKey != c.cfg.UpdatePublicKey || hello.UpdateKeyID != c.cfg.UpdateKeyID) {
				c.cfg.UpdatePublicKey = hello.UpdatePublicKey
				c.cfg.UpdateKeyID = hello.UpdateKeyID
				c.updater.PublicKey = hello.UpdatePublicKey
				if err := c.cfg.Save(); err != nil {
					log.Printf("save Agent update trust: %v", err)
				}
			}
			if state := c.updater.Status(); state != nil && (state.Status == "rolled_back" || state.Status == "rollback_failed") {
				errorText := state.LastError
				if errorText == "" {
					errorText = "Agent reverted to the previous version"
				}
				if err := session.write("result", map[string]any{"operation": "upgrade", "task_id": state.TaskID, "rollout_id": state.RolloutID, "attempt": state.Attempt, "version": c.version, "status": state.Status, "success": false, "error": errorText}); err != nil {
					return established, err
				}
			}
		case protocol.ObservationCommand:
			if uuid.Validate(envelope.ID) == nil {
				if err := session.write(protocol.ObservationReply, c.observation(session, envelope.ID)); err != nil {
					return established, err
				}
			}
		case "cmd.pot.apply":
			if err := c.applyPotCommand(ctx, session, envelope); err != nil {
				return established, err
			}
			// Publish initial readiness and changes without waiting a full interval.
			session.requestHeartbeat()
		case protocol.DarkIPApplyCommand:
			if err := c.applyDarkIPCommand(ctx, session, envelope); err != nil {
				return established, err
			}
			session.requestHeartbeat()
		case protocol.ResponseApplyCommand:
			if err := c.applyResponseCommand(ctx, session, envelope); err != nil {
				return established, err
			}
			session.requestHeartbeat()
		case protocol.EdgeApplyCommand:
			if err := c.applyEdgeCommand(ctx, session, envelope); err != nil {
				return established, err
			}
			session.requestHeartbeat()
		case "cmd.decoy.apply":
			var payload struct {
				Decoys []protocol.DecoyTarget `json:"decoys"`
			}
			if json.Unmarshal(envelope.Payload, &payload) != nil {
				continue
			}
			if c.decoys == nil {
				for _, target := range payload.Decoys {
					value := map[string]any{
						"ref_id": envelope.ID, "operation": "decoy", "decoy_id": target.ID,
						"status": "error", "success": false, "error": "host file decoys disabled on edge_lite",
					}
					if err := session.write("result", value); err != nil {
						return established, err
					}
				}
				continue
			}
			decoys := applyDefaultMaintenanceSuppression(payload.Decoys, c.cfg.SuppressMaintenanceActors)
			for _, result := range c.decoys.Apply(ctx, decoys) {
				value := map[string]any{
					"ref_id": envelope.ID, "operation": "decoy", "decoy_id": result.DecoyID,
					"status": result.Status, "success": result.Success, "error": result.LastError,
					"managed_path": result.ManagedPath,
				}
				if err := session.write("result", value); err != nil {
					return established, err
				}
			}
		case "cmd.sense.apply":
			var payload struct {
				Config protocol.SenseConfig `json:"config"`
			}
			if err := json.Unmarshal(envelope.Payload, &payload); err != nil {
				continue
			}
			normalized, err := sense.NormalizeConfig(payload.Config)
			if err == nil {
				err = c.saveSenseConfig(normalized)
			}
			status := c.sense.Status()
			if err == nil {
				_, status, err = c.applySenseConfig(ctx, normalized)
			}
			result := map[string]any{"ref_id": envelope.ID, "operation": "sense", "status": status.ActualStatus, "success": err == nil, "sense": status}
			if err != nil {
				result["error"] = err.Error()
			}
			if writeErr := session.write("result", result); writeErr != nil {
				return established, writeErr
			}
		case "cmd.rules.apply":
			if err := c.applyRules(session, envelope); err != nil {
				return established, err
			}
			// Initial synchronization already sends a heartbeat after the pot
			// snapshot. Later rule changes need their own fresh observation.
			c.potMu.Lock()
			haveSnapshot := session.potRefID != ""
			c.potMu.Unlock()
			if haveSnapshot {
				session.requestHeartbeat()
			}
		case "cmd.agent.upgrade":
			var command agentupdate.Command
			if err := json.Unmarshal(envelope.Payload, &command); err != nil {
				continue
			}
			err := c.beginUpgrade(ctx, session, command)
			restart := errors.Is(err, agentupdate.ErrRestartRequired)
			success := err == nil || restart
			result := map[string]any{"operation": "upgrade", "task_id": command.TaskID, "rollout_id": command.RolloutID, "attempt": command.Attempt, "version": c.version, "success": success}
			if err != nil && !success {
				result["error"] = err.Error()
			}
			writeErr := session.write("result", result)
			if restart {
				// The executable has already changed, even if the result was lost.
				return established, agentupdate.ErrRestartRequired
			}
			if writeErr != nil {
				return established, writeErr
			}
		case "cmd.revoke":
			if c.edge != nil {
				c.edge.Shutdown()
			}
			return established, errors.New("node credential revoked")
		}
	}
}

// Explicit observations use a separate frame so they cannot consume or
// replace the normal heartbeat ACK that advances an upgrade.
func (c *Client) observation(s *wsSession, ref string) map[string]any {
	pending, delivery := c.deliveryStatus()
	ruleRevision, ruleCount := c.detectionRuleStatus()
	var responseRev int64
	if c.response != nil {
		responseRev = c.response.Revision()
	}
	c.potMu.Lock()
	defer c.potMu.Unlock()
	healthy, _ := c.readinessReport(s, false)
	potStatuses := []map[string]string{}
	if c.runtime != nil {
		potStatuses = c.runtime.Statuses()
	}
	return map[string]any{
		"observation_ref": ref, "healthy": healthy, "queued_events": pending, "delivery": delivery,
		"role": c.effectiveRole(),
		"pot_revision": s.potRevision, "pot_ref_id": s.potRefID, "pots": potStatuses,
		"darkip_revision": c.darkip.Revision(), "darkip": c.darkip.Statuses(),
		"response_revision": responseRev,
		"rule_revision": ruleRevision, "rule_count": ruleCount,
	}
}

func (s *wsSession) requestHeartbeat() {
	select {
	case s.heartbeatNow <- struct{}{}:
	default:
	}
}

func recoverAgentBackground(name string) {
	if r := recover(); r != nil {
		log.Printf("panic recovered in agent %s: %v\n%s", name, r, debug.Stack())
	}
}

func (c *Client) heartbeats(done <-chan struct{}, session *wsSession, errs chan<- error) {
	ticker := time.NewTicker(agentHeartbeatInterval)
	defer ticker.Stop()
	// Coalesce short bursts locally. Neither new events nor individual ACKs
	// should turn into a stream of control messages during an outage.
	changes := time.NewTicker(2 * time.Second)
	defer changes.Stop()
	var previous protocol.DeliveryStatus
	send := func(changesOnly bool) error {
		pending, delivery := c.deliveryStatus()
		if changesOnly && !deliveryChanged(previous, delivery) {
			return nil
		}
		previous = delivery
		ruleRevision, ruleCount := c.detectionRuleStatus()
		c.potMu.Lock()
		healthy, upgrade := c.checkReadiness(session)
		revision, ref := session.potRevision, session.potRefID
		statuses := []map[string]string{}
		if c.runtime != nil {
			statuses = c.runtime.Statuses()
		}
		c.potMu.Unlock()
		decoyStatuses := []protocol.DecoyStatus{}
		if c.decoys != nil {
			decoyStatuses = c.decoys.Statuses()
		}
		var responseRev int64
		if c.response != nil {
			responseRev = c.response.Revision()
		}
		beatPayload := c.buildHeartbeatMessage(pending, delivery, healthy, upgrade, revision, ref, statuses, decoyStatuses, responseRev, ruleRevision, ruleCount)
		// Heartbeat always transmits queued_events (including 0) on the wire so
		// the server gateway accepts DeliveryStatus updates after a queue drains.
		wire := struct {
			protocol.HeartbeatMessage
			QueuedEvents int `json:"queued_events"`
		}{
			HeartbeatMessage: beatPayload,
			QueuedEvents:     beatPayload.QueuedEvents,
		}
		return session.writeMessage("heartbeat", wire, upgrade)
	}
	for changesOnly := false; ; {
		if err := send(changesOnly); err != nil {
			_ = session.conn.Close()
			select {
			case errs <- err:
			default:
			}
			return
		}
		changesOnly = false
		select {
		case <-done:
			return
		case <-session.heartbeatNow:
		case <-ticker.C:
		case <-changes.C:
			changesOnly = true
		}
	}
}

func deliveryChanged(before, after protocol.DeliveryStatus) bool {
	return before.High != after.High || before.WriteFailed != after.WriteFailed ||
		(before.Failures >= protocol.UploadFailureThreshold) != (after.Failures >= protocol.UploadFailureThreshold) ||
		before.QueuedBytes > 0 && after.QueuedBytes == 0
}

func (c *Client) deliveryStatus() (int, protocol.DeliveryStatus) {
	queue, upload := c.queue.Stats(), c.upload.snapshot()
	return queue.Pending, protocol.DeliveryStatus{
		QueuedBytes: queue.Bytes, High: queue.High, Rejected: queue.Rejected, WriteFailed: queue.WriteFailed,
		Rate: upload.Rate, AckMS: upload.AckMS, Failures: upload.Failures, RetryAfterMS: upload.RetryAfterMS,
	}
}

func (c *Client) detectionRuleStatus() (int64, int) {
	c.rulesMu.RLock()
	defer c.rulesMu.RUnlock()
	return c.ruleRevision, c.matcher.Count()
}

func applyDefaultMaintenanceSuppression(targets []protocol.DecoyTarget, suppress bool) []protocol.DecoyTarget {
	if !suppress || len(targets) == 0 {
		return targets
	}
	out := make([]protocol.DecoyTarget, len(targets))
	for i, target := range targets {
		if _, exists := target.Config["suppress_maintenance_actors"]; !exists {
			cloned := make(map[string]any, len(target.Config)+1)
			for k, v := range target.Config {
				cloned[k] = v
			}
			cloned["suppress_maintenance_actors"] = true
			target.Config = cloned
		}
		out[i] = target
	}
	return out
}

func (c *Client) capabilities() []string {
	role := c.effectiveRole()
	var caps []string
	if role == protocol.AgentRoleEdgeLite {
		caps = []string{
			protocol.EdgeForwardCapability,
			protocol.ObservationCapability,
			protocol.DarkIPReceiptCapability,
			"decoy.network.passive",
			"network.ipv6",
		}
		if c.cfg.EdgeFileDecoys {
			caps = appendUnique(caps, "decoy.file", "decoy.credential")
			if monitorCap := decoy.MonitorCapability(); monitorCap != "" {
				caps = appendUnique(caps, monitorCap)
			}
		}
		if runtime.GOOS == "linux" {
			caps = appendUnique(caps, "sense.passive")
		}
	} else {
		caps = agentCapabilities(c.cfg.TemplateRoot)
		if role == protocol.AgentRoleSandbox {
			caps = appendUnique(caps, protocol.SandboxReceiverCapability)
		}
	}
	if c.darkip != nil {
		caps = appendUnique(caps, c.darkip.Capabilities()...)
	}
	if c.response != nil {
		caps = appendUnique(caps, c.response.Capabilities()...)
	}
	if !c.cfg.DisableSelfUpdate {
		caps = appendUnique(caps, "control.self_upgrade", "upgrade.self_update")
	}
	return caps
}

func agentCapabilities(templateRoots ...string) []string {
	codes := pots.SupportedCodesAt("")
	if len(templateRoots) > 0 {
		codes = pots.SupportedCodesAt(templateRoots[0])
	}
	capabilities := make([]string, 0, len(codes)+14)
	for _, code := range codes {
		capabilities = append(capabilities, "pot."+code)
	}
	capabilities = append(capabilities, "decoy.file", "decoy.credential", "decoy.network.passive", "network.ipv6",
		protocol.AIDefenseCapability, protocol.AIInteractionCapability, protocol.AIChatCapability,
		protocol.AITerminalCapability, protocol.PotReceiptCapability, protocol.ObservationCapability,
		protocol.DarkIPReceiptCapability, pots.DecoyModelCapability())
	if monitorCap := decoy.MonitorCapability(); monitorCap != "" {
		capabilities = append(capabilities, monitorCap)
	}
	if runtime.GOOS == "linux" {
		capabilities = append(capabilities, "sense.passive")
	}
	return capabilities
}
func (s *wsSession) write(messageType string, payload any) error {
	return s.writeMessage(messageType, payload, nil)
}

func (s *wsSession) writeMessage(messageType string, payload any, report *agentupdate.Report) error {
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	envelope := wsEnvelope{ID: uuid.NewString(), Type: messageType, TS: time.Now().Unix(), Payload: data}
	s.mu.Lock()
	defer s.mu.Unlock()
	if messageType == "heartbeat" {
		s.heartbeatID, s.heartbeatReport = envelope.ID, report
	}
	_ = s.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	return s.conn.WriteJSON(envelope)
}
func localIPs() []string {
	return netinfo.LocalIPs()
}

func firstLocalIP(addresses []string) string {
	if len(addresses) == 0 {
		return ""
	}
	return addresses[0]
}
func hostname() string {
	value, err := os.Hostname()
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(value)
}
