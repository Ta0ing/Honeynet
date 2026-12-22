# Honeynet

[简体中文](README.md) · [繁體中文](README.zh-TW.md) · **English**

**Honeynet** is an active deception and honeynet defense platform for Linux, macOS (Darwin), Windows, and Containers — transforming passive, flat-network decoys into domain-isolated L7/L3/L2 traffic steering, zero-scan dark-IP migration, and receipt-verified forensic attribution.

[Download v0.31.2](https://github.com/Ta0ing/Honeynet/releases/tag/v0.31.2) · [Architecture](#architectural-essence) · [Visual Tour (27 Screens)](#visual-console-tour) · [Invariants](#engineering-and-security-invariants) · [Platform Matrix](#components-and-platform-matrix) · [Try It on Linux](#try-it-on-linux) · [Operator Guide](docs/guide.md) · [Changelog](CHANGELOG.md)

> **Authorization & Safety Notice**: Deploy Honeynet only on networks and hosts you own or have explicit written authorization to defend, in compliance with the [PolyForm Noncommercial License 1.0.0](LICENSE). Isolate management planes from deception traffic. Captured events store raw payloads and display unredacted by default — review [access controls and event redaction](docs/guide.md#规则与敏感数据) prior to deployment.

---

## Architectural Essence

Conventional static honeypots fail on two structural fronts: **passive waiting** (relying on attackers stumbling onto fixed ports while active reconnaissance hits production gateways or unused address space) and **flat-network ambiguity** (overlapping RFC 1918 subnets across VLANs, VRFs, VPCs, and DMZs corrupt attribution and risk colliding with production IPs).

From first principles, Honeynet decouples deception defense into **three orthogonal planes** (see the [Multi-Domain & Traffic Steering Control Contract](docs/reviews/2026-12-21-traffic-steering-and-domains.md)):

1. **Topology & Multi-Platform Runtime Plane**: Elevates the `(network_domain, ip)` tuple to a first-class primitive, eliminating overlapping private-IP collisions across `flat`, `vlan`, `vrf`, `vpc`, `dmz`, and `ot` segments. A `100% Pure-Go` (`CGO_ENABLED=0`) Agent spans **10 native OS/architecture targets** plus immutable containers, hosting **67 authentic production-captured multi-asset Web service trees** (~3,000 real HTML, CSS, JS, font, captcha image, `favicon.ico`, and `.res` files preserving authentic DOM structure, static sub-resource & query-string paths, `mmh3` icon hashes, and `.res` server response headers with zero synthetic CSP fingerprinting, plus multi-protocol `Form` / `JSON` / `Multipart` / `Basic` / `Bearer` credential capture feeding Server-side Canary attribution) alongside 36 native multi-protocol services, native lock-free decoy watchers (`inotify`, `kqueue`, `ReadDirectoryChanges`), host persona de-fingerprinting (`tls_profile`, `ssh_banner`, bounded CoW `stateful_sandbox`), multi-NIC domain bindings, `HTTP/HTTPS/SOCKS5` egress proxies, and a Zero-PKI L4 TCP / HTTP `CONNECT` TLS 1.3 mTLS passthrough relay (`honeynet-agent relay`).
2. **Unified Traffic Steering & BGP Plane**: Combines **L7 Source-Oriented Traction** (integrating OpenResty, Nginx, Envoy, and SafeLine WAFs with a two-gate `trusted_proxies` CIDR + `X-Honeynet-Traction-Sig` HMAC-SHA256 timestamp check and one-click Kill-Switch) with **L3/L2 Destination-Oriented Migration & BGP `/32` Sinkholing** (identifying unused dark IPs via zero-scan offline set difference, announcing `/32` routes via a 100% Pure-Go RFC 4271 BGP-4 speaker with `COMMUNITIES` and instant `withdraw-all`, rendering paired apply/rollback scripts with SHA-256 receipts for Huawei VRP, H3C Comware, Cisco IOS-XE, VyOS, and Linux PBR, and terminating traffic on Agents via Netlink `RT_TABLE_LOCAL`, `IP_FREEBIND`, optional `darkip.catchall` port responder, and RFC 5227 `<50ms` L2 conflict yielding).
3. **Forensics & Receipt-Driven Operations Plane**: A modularized control plane guarded by an automated zero-drift API route contract gate (`TestFrontendAPIRoutesMatchRegisteredServerContract`), tracking monotonically increasing `revision` receipts alongside an **HMAC-ticketed multi-asset `<iframe sandbox="allow-scripts">` Service Preview & Clone Studio**, **Server-side Canary Breadcrumb Patient-Zero Causal Graph**, and static **Second-Stage Artifact Vault**. Honeynet **runs completely offline without any LLM by default**, while supporting opt-in local Web probe rate-limiting, [dynamic business interactions](docs/reviews/2026-12-12-ai-interaction.md), [bilingual chat](docs/reviews/2026-12-12-chat.md), and read-only [simulated SSH/Telnet terminals](docs/reviews/2026-12-12-simulated-terminal.md) across `Direct Hit`, `WAF Traction`, `Dark-IP Migration`, and `Canary Pivot` trails.

```mermaid
flowchart LR
  subgraph Steering["1. Unified Traffic Steering & BGP Plane"]
    Direct["Direct Reconnaissance & Lateral Probes"]
    WAF["L7 WAF Source Traction (OpenResty / Nginx / Envoy / SafeLine)"]
    Router["L3/L2 Dark-IP Migration · Pure-Go BGP-4 /32 Sinkhole"]
  end

  subgraph Runtime["2. Topology & Multi-Platform Runtime Plane"]
    Verify["HMAC Two-Gate · Netlink RT_TABLE_LOCAL · Catch-All · RFC 5227 Yield"]
    Pots["103 Honeypots · 67 Authentic Web Asset Trees · Multi-Protocol Capture · CoW Sandbox"]
    Transport["Direct / HTTP(S) & SOCKS5 Proxy / Zero-PKI TLS 1.3 mTLS Relay"]
  end

  subgraph Control["3. Forensics & Causal Operations Plane"]
    Gateway["mTLS 1.3 Node Gateway (:8443 SPIFFE Identity)"]
    Engine["Modular Control Loop (:8080 Revision Receipts · Canary Causal Graph · Artifact Vault)"]
    Storage["Dual Storage (MySQL 8 Control State + Optional ClickHouse Analytics)"]
  end

  Direct --> Pots
  WAF -->|"Trusted CIDR + HMAC-SHA256"| Verify
  Router -->|"Protected-IP Bypass + /32 NLRI + Digest Receipt"| Verify
  Verify --> Pots
  Pots --> Transport
  Transport <-->|"mTLS 1.3 (Resilient Queue / Config & Breadcrumb Sync)"| Gateway
  Gateway <--> Engine
  Engine <--> Storage
  Engine -.->|"ETag Pull Feed / Webhook / Kill-Switch"| WAF
  Engine -.->|"Offline Set-Diff / BGP UPDATE / PBR Scripts"| Router
```

---

## Visual Console Tour

All 27 `16:10 @2x` screenshots below are captured from an isolated lab environment (using only RFC 5737 / RFC 3849 documentation addresses and sanitized lab telemetry), walking through traffic steering, BGP sinkholing, multi-asset sandboxed Web service previews & production-captured portals, host persona coherence, canary causal attribution, forensic evidence, and shift handover. *(Note: The web console UI, bundled operator guide, and in-package README are localized in Simplified Chinese.)*

![Honeynet Console Overview](docs/screenshots/overview.png)
<sub>**Global Operations Overview (`overview`)** — Unifies pending high-severity alerts, 24-hour attack velocity, domain-scoped steering posture, node delivery health, and authorized coverage checks on a single screen.</sub>

### Chapter 1: Active Traffic Steering, BGP Sinkhole & Multi-Network Domains

| Traffic Steering, BGP & Domain Control Plane | Snippets, PBR Scripts, Coverage & Node Health |
| --- | --- |
| ![WAF Traffic Steering](docs/screenshots/steering-waf.png)<br><sub>**WAF Source Traction Workbench** — Manage domain-scoped OpenResty, Nginx, Envoy, and SafeLine connectors, steering policies, active leases, and instant Kill-Switch bypass.</sub> | ![WAF Integration Snippets](docs/screenshots/steering-waf-snippets.png)<br><sub>**WAF Integration Snippets & HMAC Templates** — Generate ready-to-deploy gateway snippets featuring HMAC-SHA256 `v1` timestamp signing, `ETag` conditional feeds, and fail-open bypass.</sub> |
| ![Dark-IP Migration Workbench](docs/screenshots/steering-darkip.png)<br><sub>**Dark-IP Migration & Catch-All Probes** — Preview unused dark-IP candidates via zero-scan offline set difference with optional `catch_all_ports` handshake capture and Netlink / L2 receipts.</sub> | ![Multi-Vendor PBR Commands](docs/screenshots/steering-pbr-commands.png)<br><sub>**Multi-Vendor Routing / PBR Scripts & Digest Receipts** — Render paired apply/rollback commands for Huawei VRP, H3C Comware, Cisco IOS-XE, VyOS, and Linux PBR with SHA-256 receipt verification.</sub> |
| ![BGP /32 Sinkhole Peers](docs/screenshots/steering-bgp.png)<br><sub>**Pure-Go RFC 4271 BGP-4 `/32` Sinkhole Peers** — Monitor `Established` peer sessions, ASN & Communities (`65000:666`), advertised `/32` prefix counts, and instant `withdraw-all`.</sub> | ![Network Domains & Protected Addresses](docs/screenshots/network-domains.png)<br><sub>**Multi-Network Domains & Protected Ledgers** — Isolate `flat`, `vlan`, `vrf`, `vpc`, `dmz`, and `ot` CIDRs, protected production IPs, known active asset imports, and domain proxy/relay metadata.</sub> |
| ![Authorized Coverage Scopes](docs/screenshots/coverage-scopes.png)<br><sub>**Domain-Scoped Coverage Verification** — Reconcile authorized address inventories against explicit listener bindings and live heartbeats per `(network_domain, ip)` without overlapping-subnet ambiguity.</sub> | ![Agent Health & Queue Watermarks](docs/screenshots/agent-health.png)<br><sub>**Node Health & Adaptive Delivery** — Inspect per-node NIC inventories, config/rule revision receipts, pending queue depth, ACK latency, and high-watermark pressure forecasts.</sub> |

### Chapter 2: Host Personas, Honeypot Catalog & Canary Causal Graph

| Node Onboarding, Instances & Decoy Lifecycle | Service Matrix, Personas, Causal Graph & Scan Sense |
| --- | --- |
| ![Cross-Platform Node Onboarding](docs/screenshots/node-onboarding.png)<br><sub>**One-Click Multi-Platform Onboarding** — Issue one-time mTLS enrollment commands for Linux, macOS (`launchd`), Windows Service, and Docker containers with automatic domain proxy/relay injection.</sub> | ![Honeypot Service Matrix](docs/screenshots/pots-matrix.png)<br><sub>**103-Service Honeypot Catalog** — Span Web portals, SSH/Telnet, relational & NoSQL databases, message brokers, mail/directory protocols, and ICS/OT protocols (Modbus, S7comm, BACnet).</sub> |
| ![Honeypot Instance Configuration](docs/screenshots/instances.png)<br><sub>**Instance Bindings & Anti-Fingerprinting** — Bind listeners to explicit NIC addresses, TLS profiles, SSH banners, and bounded CoW stateful sandboxes, reconciled against node receipts.</sub> | ![Host Persona Profiles & Coherence](docs/screenshots/host-personas.png)<br><sub>**5 Host Personas & Cross-OS Coherence Check** — Provision Windows Domain, Linux App, K8s Worker, Edge Gateway, or Industrial PLC personas and detect cross-OS fingerprint contradictions.</sub> |
| ![Decoy Management](docs/screenshots/decoys.png)<br><sub>**Cross-OS File & Credential Decoys** — Monitor `env`, `ssh_config`, `kubeconfig`, `git_credentials`, `db_profile`, and `rdp_profile` decoys natively across Linux, macOS, and Windows without file locking.</sub> | ![Canary Patient-Zero Causal Graph](docs/screenshots/canary-causal-graph.png)<br><sub>**Canary Patient-Zero Causal Graph** — Trace unique high-entropy breadcrumbs from `Source Node -> Decoy Path -> Attacker Pivot IP -> Target Honeypot` with instant revocation.</sub> |
| ![Multi-Asset Sandboxed Web Service Preview & Clone Drawer](docs/screenshots/service-preview.png)<br><sub>**Multi-Asset Sandboxed Service Preview & Clone** — Render real multi-asset Web portals inside an HMAC-ticketed `<iframe sandbox="allow-scripts">` 780px drawer, inspect routes & capture fields, and clone into custom YAML.</sub> | ![Two-Pane Live Sandboxed YAML Studio](docs/screenshots/templates.png)<br><sub>**Two-Pane YAML & Live Sandboxed Preview Studio** — Author multi-route (`GET /`, `POST /login`) deception portals with instant `<iframe sandbox="">` rendering and automatic mTLS hot-reload across bound instances.</sub> |
| ![Authentic Production-Captured Web Honeypot Portals](docs/screenshots/web-persona-portal.png)<br><sub>**67 Production-Captured Multi-Asset Web Portals** — Serve ~3,000 real HTML/CSS/JS/font/captcha/`favicon.ico` assets with authentic `.res` headers, `mmh3` icon hashes, and Form/JSON/Multipart/Basic/Bearer capture feeding Server-side Canary attribution.</sub> | ![Passive Scan Awareness](docs/screenshots/scan-awareness.png)<br><sub>**Passive AF_PACKET Scan Awareness** — Detect TCP SYN and UDP sweep bursts directly from interface traffic with zero extra open ports and zero host firewall modifications.</sub> |

### Chapter 3: Alert Triage, Artifact Vault & Session Replay

| Alert Incidents, Raw Evidence & Timeline | Provenance Events, Artifact Vault & Source Profiles |
| --- | --- |
| ![Alerts & Incident Archives](docs/screenshots/alerts-incidents.png)<br><sub>**Alert Triage & Incident Archiving** — Prioritize unacknowledged high-risk alerts and canary pivot escalations, group correlated hits into incident cases, and audit SOAR deliveries.</sub> | ![Provenance-Filtered Attack Events](docs/screenshots/attack-events.png)<br><sub>**Provenance-Aware Attack Event Stream** — Filter telemetry across network domains, ingress provenance (`Direct Hit`, `WAF Traction`, `Dark-IP Migration`), canary hits, and captured artifacts.</sub> |
| ![Raw Payload & Attribution Evidence](docs/screenshots/event-evidence.png)<br><sub>**Forensic Payload & Verification Evidence** — Audit raw request bytes, cryptographic WAF traction proofs, original target Host/URI, offline threat-intel tags, and audited sensitive-reveal logs.</sub> | ![Canary Attribution & Artifact Vault](docs/screenshots/artifact-vault.png)<br><sub>**Canary Attribution & Artifact Vault** — Inspect Patient-Zero breadcrumb lineage alongside deduplicated SHA-256 second-stage stagers, extracted URLs, and safe static command previews.</sub> |
| ![Session Interaction Timeline](docs/screenshots/interaction-timeline.png)<br><sub>**64-Step Session Interaction Timeline** — Replay Web status pages, bilingual chat, and read-only SSH/Telnet terminal turns with classified intent, response source, and fallback reasons.</sub> | ![Attack Source Intelligence](docs/screenshots/attack-sources.png)<br><sub>**Attack Source Profiles & Cross-Service Footprint** — Aggregate per-source activity over 24h / 7d windows across network domains, targeted services, WAF traction hits, and dark-IP touches.</sub> |

### Chapter 4: Shift Handover Briefing & Live Posture Monitor

| Pi Operations Briefing & Follow-Up Baselines | Real-Time Security Posture Screen |
| --- | --- |
| ![Pi Shift Handover Briefing](docs/screenshots/pi-review.png)<br><sub>**Pi Operations Briefing & Follow-Ups** — Generate local shift snapshots without requiring an LLM, separating deployment receipts, model status, and live responses into trackable recovery baselines.</sub> | ![Real-Time Security Monitor](docs/screenshots/monitor.png)<br><sub>**SOC Real-Time Posture Monitor** — Visualize live capture velocity, cross-domain attack distribution, top targeted decoy services, and node fleet readiness on a dedicated wallboard.</sub> |

---

## Engineering and Security Invariants

Honeynet enforces strict runtime invariants so deception infrastructure never endangers production networks:

| Invariant | Engineering Enforcement & Fail-Closed Mechanism |
| --- | --- |
| **Protected-IP Union Fail-Closed Guard** | Automatically unions domain `protected_addrs`, gateways, BGP peers, and node management IPs: WAF traction leases fail with `HTTP 409 PROTECTED_ADDRESS`; BGP speakers enforce `/32`-only NLRI and block protected IPs; PBR scripts prepend highest-priority `return/permit` bypasses; Agents refuse to bind or claim protected IPs. |
| **Zero Subnet Scanning & Static Artifacts** | Dark-IP candidate previews and [authorized coverage checks](docs/reviews/2026-12-12-coverage.md) compute pure offline ledger set differences; second-stage payloads and extracted URLs are parsed statically without ever executing commands or fetching external URLs. |
| **Two-Gate Zero-Spoofing Attribution** | An Agent records `waf_traction` provenance only when the TCP peer matches `trusted_proxies` CIDRs **and** `X-Honeynet-Traction-Sig` passes HMAC-SHA256 `v1` timestamp verification, stripping signature headers before storage; any failure falls back to `direct` peer attribution. |
| **Instant `<50ms` L2 Yield & Crash Self-Healing** | L2 dark-IP claims passively monitor ARP/NDP per RFC 5227 and yield within `<50ms` (`conflict_yielded`) if a real host claims the IP. Before every launch, `honeynet-agent-guard` sweeps orphaned `RT_TABLE_LOCAL (255) + proto 190` sinkhole routes left by `SIGKILL` or power loss without touching kernel routes. |
| **Zero-Synthetic Listener Headers & Ticketed Preview Sandbox** | Honeypot ports emit zero synthetic CSP or security headers — preserving authentic `.res` server headers, magic-byte MIME types, and `404` isolation on `.req`/`.res`/`meta.json`/`WEB-INF` — while console previews isolate multi-asset trees inside 10-minute HMAC-SHA256 tickets, offline CSP, and opaque-origin `<iframe sandbox="allow-scripts">`. Runs end-to-end without external LLMs; `ai.enabled: false` and `send_raw_packet: false` default to off, and [simulated terminals](docs/reviews/2026-12-12-simulated-terminal.md) / [local models](docs/reviews/2026-12-13-model.md) never spawn host shells. |
| **Dual-Listener SPIFFE mTLS 1.3 & Dual-Storage** | Physically separates the Web console (`:8080`) from the node gateway (`:8443`), enforcing mutual TLS 1.3 with `spiffe://honeynet/node/<id>` URI identities. MySQL 8 stores authoritative control state and receipts; optional [ClickHouse](docs/guide.md#配置-clickhouse) scales high-volume event analytics. |

---

## Components and Platform Matrix

| Component | Role & Capabilities | Supported OS & Architectures |
| --- | --- | --- |
| **`honeynet-server`**<br>(Full / `server-only` package) | Hosts the Web console, REST/WebSocket API (`:8080`), mTLS 1.3 node gateway (`:8443`), detection review, traffic steering control plane, alerting, and Pi briefings. Requires [MySQL 8](docs/guide.md#准备数据库); [ClickHouse](docs/guide.md#配置-clickhouse) is optional. Full packages bundle a local Agent, 67 production-captured Web service asset trees, and all 10 platform Agent downloads. | **Linux**: `amd64`, `arm64` (`.tar.gz`)<br>**Windows**: `amd64`, `386` (`.zip`) |
| **`honeynet-agent`**<br>(100% Pure-Go `CGO_ENABLED=0`) | Requires no local database or Docker. Runs 103 honeypot services, [decoy watchers](docs/guide.md#蜜饵与被动感知), AF_PACKET scan sensing, WAF two-gate HMAC verification, Netlink / RFC 5227 dark-IP termination, and resilient store-and-forward event queues. Paired with `honeynet-agent-guard` on Linux and macOS for A/B rollback and route cleanup. | **Linux**: `amd64`, `arm64`, `386`, `arm` (ARMv7), `loong64` (`systemd`)<br>**macOS (Darwin)**: `amd64`, `arm64` (`launchd`)<br>**Windows**: `amd64`, `arm64`, `386` (Windows Service)<br>**Docker**: Immutable container ([`deploy/docker/Dockerfile.agent`](deploy/docker/Dockerfile.agent)) |
| **`honeynet-agent relay`**<br>(Zero-PKI mTLS Relay) | Built directly into the `honeynet-agent` binary. Forwards opaque TLS 1.3 mTLS streams over stateless L4 TCP or HTTP `CONNECT` **without holding any keys/certificates or terminating TLS**, bridging isolated DMZ / VLAN / OT segments to the Server `:8443` gateway. | Identical to `honeynet-agent` (all **10 native OS/architecture targets** plus Docker containers) |

> **Prebuilt Binary Releases & Source Builds ([`v0.31.2`](https://github.com/Ta0ing/Honeynet/releases/tag/v0.31.2))**:
> - **Official GitHub Release ([`v0.31.2`](https://github.com/Ta0ing/Honeynet/releases/tag/v0.31.2))**: Prebuilt packages for all **4 Server targets** (Linux `amd64`/`arm64` `.tar.gz`, Windows `amd64`/`386` `.zip`) and all **10 standalone Pure-Go Agent targets** (Linux `386`/`amd64`/`arm`/`arm64`/`loong64`, macOS Darwin `amd64`/`arm64`, Windows `386`/`amd64`/`arm64`), accompanied by per-archive `.sha256` digests and `SHA256SUMS`.
> - **Reproducible Source Builds**: You can also build the full archive matrix from source via `make release-server VERSION=0.31.2 ...` and `make release-agents VERSION=0.31.2` (see [Development and Verification](#development-and-verification)), or build immutable container nodes from [`deploy/docker/Dockerfile.agent`](deploy/docker/Dockerfile.agent).

---

## Deployment and Operations

To evaluate event delivery, queue backpressure, and crash recovery without installing system services, run the self-contained [isolated demo](docs/isolated-demo.md). For existing installations, jump to [Upgrades and Recovery](#upgrades-and-recovery).

### Try It on Linux

**Start on a fresh, isolated Linux `amd64` host** (the installer registers `systemd` units and initializes the database; the built-in Agent runs as `root` by default):

- Ensure `systemd`, `sudo`, `bash`, `tar`, `sha256sum`, `curl`, and `python3` (3.11+ recommended) are installed with TLS 1.3 support.
- [Create a dedicated empty MySQL 8 database](docs/guide.md#准备数据库) and grant schema creation and migration privileges to the application account.
- Download `honeynet-server-0.31.2-linux-amd64.tar.gz` and its matching `.sha256` file from the [v0.31.2 release page](https://github.com/Ta0ing/Honeynet/releases/tag/v0.31.2) into an empty directory (or use a source-built archive; do not use GitHub's auto-generated source tarballs).

This walkthrough skips ClickHouse (no Docker required) and binds the console, node gateway, and five initial honeypots strictly to `127.0.0.1` loopback. Review [network planning](docs/guide.md#规划网络) before exposing multi-node endpoints.

**1. Verify checksums, install services, and run the first-boot check** (execution halts on checksum mismatch; store the initial `admin` password printed by the installer securely):

```bash
(
  set -eu
  archive=honeynet-server-0.31.2-linux-amd64.tar.gz
  sha256sum --check "$archive.sha256"
  tar -xzf "$archive"
  cd "${archive%.tar.gz}"
  sudo bash -c '
    set -eu
    read -r -s -p "MySQL DSN " HONEYPOT_DATABASE_DSN
    echo
    export HONEYPOT_DATABASE_DSN
    exec ./scripts/install-server.sh --local-builtin --skip-clickhouse \
      --console-tls --listen 127.0.0.1:8080 --public-url https://127.0.0.1:8080 \
      --agent-listen 127.0.0.1:8443 --agent-public-url https://127.0.0.1:8443
  '
  sudo python3 scripts/check-first-boot.py --version 0.31.2 --console-port 8080
)
```

**2. Verify your first captured event**: Once `check-first-boot.py` prints `PASS`, [verify the CA fingerprint and trust only the public CA certificate](docs/guide.md#证书与登录) (`/var/lib/honeynet/pki/ca.crt`). Sign in at `https://127.0.0.1:8080`, browse to `http://127.0.0.1:18080/`, and inspect the captured hit under **调查 → 攻击事件** (Investigation → Attack Events).

### Cross-Platform Nodes and Segmented Networks

When you register a node under **蜜网 → 节点管理 → 增加节点** (Honeynet → Nodes → Add Node), Server generates platform-specific enrollment commands pinned to the gateway CA SHA-256 fingerprint and pre-populated with the [network domain's](docs/guide.md#网络域与多平台节点) proxy or relay endpoints (see [Connecting Remote Nodes](docs/guide.md#接入远程节点)):

- **Linux (`systemd`) / macOS (`launchd`) / Windows Service**: Standalone packages enroll and register system services via `scripts/install-agent.sh`, `scripts/install-agent-darwin.sh` (configuring `com.honeynet.agent` and `honeynet-agent-guard`), and Administrator PowerShell `scripts/install-agent.ps1`.
- **Immutable Docker Container Nodes**: Build [`deploy/docker/Dockerfile.agent`](deploy/docker/Dockerfile.agent), mount a persistent `/var/lib/honeynet-agent` state volume, and run with `--disable-self-update` for container orchestrators and read-only root filesystems.
- **Domain Hints, Egress Proxies & Zero-PKI mTLS Relay**: Bridge isolated VLAN, DMZ, or OT segments by running a stateless passthrough relay on a bastion host and enrolling Agents via `--domain` and `--proxy` (or domain `agent_public_url`):

```bash
# Start a stateless Zero-PKI TLS 1.3 mTLS relay on a DMZ boundary host (supports auto, tcp, or connect mode)
honeynet-agent relay --listen 0.0.0.0:8443 --upstream 192.0.2.10:8443 --mode auto --allow-cidrs 198.51.100.0/24

# Enroll an isolated Agent pinned to a network domain through an HTTP(S) or SOCKS5 proxy
honeynet-agent --config /etc/honeynet/agent.json \
  --server https://honeynet.example.invalid:8080 \
  --agent-url https://relay.example.invalid:8443 \
  --ca-sha256 "<CA_SHA256>" --node-id "<NODE_ID>" --registration-token "<TOKEN>" \
  --domain dmz-vlan10 --proxy socks5://198.51.100.2:1080
```

### Windows Setup

Prepare MySQL 8 on a fresh Windows host with TLS 1.3 support and open PowerShell as Administrator. Download `honeynet-server-0.31.2-windows-amd64.zip` (or a source-built archive) alongside its `.zip.sha256` file, verify the digest via `Get-FileHash -Algorithm SHA256` before extracting, and follow the [Windows installation guide](docs/guide.md#windows-安装). For a local trial, run `.\scripts\install-server.ps1` with loopback addresses, `-ConsoleTLS`, and `-LocalBuiltin`.

### Upgrades and Recovery

1. **Back Up & Precheck Migrations**: [Back up and test recovery](docs/guide.md#备份与迁移) first — retain previous release archives, MySQL dumps, configuration files, PKI keys, signed release snapshots, and Agent state directories (plus ClickHouse backups if enabled). Run read-only `scripts/check-migration.sh` prechecks on existing databases and halt immediately on `BLOCK`.
2. **Upgrade Server Before Agents**: Preserve your existing installation flags when upgrading Server, then update standalone Agents. Linux nodes support Ed25519-signed [staged remote rollouts](docs/guide.md#agent-灰度升级) supervised by `agent-guard`; Windows and macOS nodes upgrade via offline packages, and container nodes roll forward by image replacement.
3. **Verify Receipts & Downgrade Boundaries**: Confirm live versions, configuration and steering receipts, rule digests, listeners, and queue drain health. Restoring binaries does not reverse schema migrations — review [downgrade compatibility checks](docs/guide.md#退回旧版本) before rolling back.

### Development and Verification

Run from the repository root with Go `1.26.12`, Node.js `22.19.0+`, npm, Python `3.8+` (`3.11+` recommended for integration suites), and GNU Make. SQLite-backed unit tests require CGO and a C compiler.

```bash
npm --prefix web ci --ignore-scripts
make test
make release-server VERSION=0.31.2 TARGET_OS=linux TARGET_ARCH=amd64
make release-agents VERSION=0.31.2
```

Release archives and `.sha256` files are emitted to `dist/`. See [Development and verification](docs/guide.md#开发与验证) (including `make test-agent-cross` and `make test-release`) and [Contributing](CONTRIBUTING.md) for full validation workflows.

---

## License and Security

- **Noncommercial License & Required Notice**: Original Honeynet source code is licensed under the [PolyForm Noncommercial License 1.0.0](LICENSE) for noncommercial research, education, charitable, public-research, and government uses permitted by its terms. Any redistribution of copies or derivative works must include the license terms (or their canonical URL) and retain `Required Notice: Copyright 2026 Ta0ing`. Third-party components are governed by [their respective notices](THIRD_PARTY_NOTICES.md); verify redistribution rights for each [passive detection rule](THIRD_PARTY_NOTICES.md#passive-detection-rules) prior to repackaging.
- **Data Handling & Private Vulnerability Reporting**: UI display redaction never alters raw payloads stored on disk. Restrict access to databases, dead-letter queues, logs, and backups, and never execute captured commands or open untrusted attachments on host systems. Open [GitHub Issues](https://github.com/Ta0ing/Honeynet/issues) for general questions, and report suspected vulnerabilities privately under our [Security Policy](SECURITY.md) without disclosing live captures, configs, or credentials.
