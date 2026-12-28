package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	agentclient "github.com/honeynet/honeynet/internal/agent/client"
	agentconfig "github.com/honeynet/honeynet/internal/agent/config"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/agent/relay"
	"github.com/honeynet/honeynet/internal/agent/tunnel"
	"github.com/honeynet/honeynet/internal/agentupdate"
	"github.com/honeynet/honeynet/internal/platformservice"
)

var version = "1.0.0"

func main() {
	if len(os.Args) > 1 && os.Args[1] == "relay" {
		runRelay(os.Args[2:])
		return
	}
	configPath := flag.String("config", agentconfig.DefaultPath(), "path to agent configuration")
	server := flag.String("server", "", "Honeynet Server URL")
	agentURL := flag.String("agent-url", "", "mTLS Agent gateway URL")
	nodeID := flag.String("node-id", "", "node ID")
	registrationToken := flag.String("registration-token", "", "one-time registration token")
	forceEnroll := flag.Bool("force-enroll", false, "discard an existing node certificate and use the supplied registration token")
	agentToken := flag.String("agent-token", "", "existing agent credential")
	caSHA256 := flag.String("ca-sha256", "", "Agent gateway CA SHA-256 fingerprint")
	caCert := flag.String("ca-cert", "", "path to trusted Agent gateway CA certificate")
	tlsServerName := flag.String("tls-server-name", "", "override Agent gateway TLS server name")
	proxyURL := flag.String("proxy", "", "HTTP/HTTPS/SOCKS5 proxy URL for control and upload connections")
	domainHint := flag.String("domain", "", "network domain slug or ID hint for node registration")
	disableSelfUpdate := flag.Bool("disable-self-update", false, "disable in-place Agent self-updates (recommended for immutable containers)")
	stateDir := flag.String("state-dir", "", "state directory")
	templateRoot := flag.String("template-root", "", "honeypot-templates-server services directory")
	webBundleDir := flag.String("web-bundle-dir", "", "directory for dynamically synced WebBundles (defaults to <state-dir>/web-bundles)")
	role := flag.String("role", "", "agent runtime role: full, edge_lite, or sandbox")
	segmentedQueue := flag.Bool("segmented-queue", true, "use append-only segmented disk queue (pending events)")
	suppressMaintenance := flag.Bool("suppress-maintenance-actors", false, "suppress benign OS maintenance actor alerts on existing-file decoys")
	sandboxListen := flag.String("sandbox-listen", "", "sandbox mTLS L4 tunnel listen host:port (role=sandbox)")
	allowedEdgeNodes := flag.String("allowed-edge-nodes", "", "comma-separated allowlisted edge_lite node IDs (role=sandbox)")
	edgeFileDecoys := flag.Bool("edge-file-decoys", false, "enable host file decoys on edge_lite nodes (retains file-read capabilities)")
	insecureTLS := flag.Bool("insecure-tls", false, "allow an untrusted Server TLS certificate (development only)")
	initOnly := flag.Bool("init-only", false, "write configuration and exit")
	enrollOnly := flag.Bool("enroll-only", false, "enroll the node certificate and exit")
	renewCertificate := flag.Bool("renew-certificate", false, "renew the current node certificate and exit")
	showVersion := flag.Bool("version", false, "print version")
	updateHelper := flag.Bool("update-helper", false, "internal Windows update helper")
	updateSource := flag.String("update-source", "", "internal update source")
	updateTarget := flag.String("update-target", "", "internal update target")
	updateState := flag.String("update-state", "", "internal update state")
	updateService := flag.String("update-service", "HoneynetAgent", "internal update service")
	updateParent := flag.Int("update-parent", 0, "internal update parent process")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}
	if *updateHelper {
		if err := agentupdate.RunUpdateHelper(*updateSource, *updateTarget, *updateState, *updateService, *updateParent); err != nil {
			log.Fatalf("apply Agent update: %v", err)
		}
		return
	}
	cfg, err := agentconfig.Load(*configPath)
	if err != nil {
		log.Fatalf("load config: %v", err)
	}
	if *server != "" {
		cfg.ServerURL = *server
	}
	if *agentURL != "" {
		cfg.AgentURL = *agentURL
	}
	if *nodeID != "" {
		cfg.NodeID = *nodeID
	}
	if *registrationToken != "" {
		if *forceEnroll {
			cfg.ClientCertPath = ""
			cfg.ClientKeyPath = ""
			cfg.CertificateExpiry = time.Time{}
		}
		if !cfg.HasCertificate() {
			cfg.RegistrationToken = *registrationToken
		}
	}
	if cfg.HasCertificate() {
		cfg.RegistrationToken = ""
	}
	if *agentToken != "" {
		cfg.AgentToken = *agentToken
	}
	if *caSHA256 != "" {
		cfg.CAFingerprint = *caSHA256
	}
	if *caCert != "" {
		cfg.CACertPath = *caCert
	}
	if *tlsServerName != "" {
		cfg.TLSServerName = *tlsServerName
	}
	if *proxyURL != "" {
		cfg.ProxyURL = *proxyURL
	}
	if *domainHint != "" {
		cfg.NetworkDomainHint = *domainHint
	}
	if *disableSelfUpdate {
		cfg.DisableSelfUpdate = true
	}
	if *stateDir != "" {
		cfg.StateDir = *stateDir
	}
	if *templateRoot != "" {
		cfg.TemplateRoot = *templateRoot
	}
	if *webBundleDir != "" {
		cfg.WebBundleDir = *webBundleDir
	}
	if *role != "" {
		cfg.Role = *role
	}
	segmentedQueueSet := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "segmented-queue" {
			segmentedQueueSet = true
		}
	})
	if segmentedQueueSet {
		cfg.SegmentedQueue = *segmentedQueue
	}
	if *suppressMaintenance {
		cfg.SuppressMaintenanceActors = true
	}
	if *sandboxListen != "" {
		cfg.SandboxListenAddr = *sandboxListen
	}
	if *allowedEdgeNodes != "" {
		var ids []string
		for part := range strings.SplitSeq(*allowedEdgeNodes, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				ids = append(ids, trimmed)
			}
		}
		cfg.AllowedEdgeNodeIDs = ids
	}
	if *edgeFileDecoys {
		cfg.EdgeFileDecoys = true
	}
	if *insecureTLS {
		cfg.InsecureTLS = true
	}
	cfg.ConfigPath = *configPath
	if err := cfg.Normalize(); err != nil {
		log.Fatalf("config: %v", err)
	}
	if cfg.Role == protocol.AgentRoleEdgeLite {
		if err := tunnel.ValidateEdgeLiteConfig(false, cfg.TemplateRoot); err != nil {
			log.Fatalf("edge_lite config rejected: %v", err)
		}
		if strings.TrimSpace(cfg.WebBundleDir) != "" {
			log.Fatalf("edge_lite config rejected: web_bundle_dir is forbidden on edge_lite")
		}
	}
	if err := cfg.Save(); err != nil {
		log.Fatalf("save config: %v", err)
	}
	if *initOnly {
		log.Printf("Honeynet Agent configuration initialized at %s", cfg.ConfigPath)
		return
	}
	client, err := agentclient.New(&cfg, version)
	if err != nil {
		log.Fatalf("initialize agent: %v", err)
	}
	if *enrollOnly {
		if err := client.Enroll(context.Background()); err != nil {
			log.Fatalf("enroll agent: %v", err)
		}
		log.Printf("Honeynet Agent certificate enrolled at %s", cfg.ClientCertPath)
		return
	}
	if *renewCertificate {
		if err := client.RenewCertificate(context.Background()); err != nil {
			log.Fatalf("renew certificate: %v", err)
		}
		return
	}
	if cfg.Role == protocol.AgentRoleEdgeLite {
		if err := tunnel.DropEdgeLiteCaps(cfg.EdgeFileDecoys); err != nil {
			log.Fatalf("drop edge_lite capabilities: %v", err)
		}
		if !cfg.EdgeFileDecoys {
			log.Printf("edge_lite dropped capabilities: %s", strings.Join(tunnel.DroppedEdgeLiteCapabilities(), ", "))
		}
	}
	log.Printf("Honeynet Agent %s starting for node %s (role=%s)", version, cfg.NodeID, cfg.Role)
	if err := platformservice.Run("HoneynetAgent", client.Run); err != nil {
		log.Fatalf("agent stopped: %v", err)
	}
}

func runRelay(args []string) {
	fs := flag.NewFlagSet("relay", flag.ExitOnError)
	listenAddr := fs.String("listen", ":8443", "relay listen host:port")
	upstream := fs.String("upstream", "", "upstream Honeynet Agent gateway host:port")
	mode := fs.String("mode", relay.ModeAuto, "relay mode: auto, tcp, or connect")
	allowCIDRs := fs.String("allow-cidrs", "", "comma-separated allowed source CIDRs (empty allows all)")
	maxConns := fs.Int("max-conns", 256, "maximum concurrent relayed connections")
	_ = fs.Parse(args)
	var cidrs []string
	for part := range strings.SplitSeq(*allowCIDRs, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			cidrs = append(cidrs, trimmed)
		}
	}
	srv, err := relay.New(relay.Config{
		ListenAddr: *listenAddr,
		Upstream:   *upstream,
		Mode:       *mode,
		AllowCIDRs: cidrs,
		MaxConns:   *maxConns,
	})
	if err != nil {
		log.Fatalf("configure agent relay: %v", err)
	}
	log.Printf("Honeynet Agent relay %s listening on %s -> %s (mode=%s)", version, *listenAddr, *upstream, *mode)
	if err := platformservice.Run("HoneynetAgentRelay", srv.Run); err != nil {
		log.Fatalf("agent relay stopped: %v", err)
	}
}
