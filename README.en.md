# Honeynet

[简体中文](README.md) · [繁體中文](README.zh-TW.md) · **English**

**Honeynet** is an active deception and honeynet defense platform for Linux, macOS (Darwin), Windows, and Containers — transforming passive, flat-network decoys into domain-isolated L7/L3/L2 traffic steering, zero-scan dark-IP migration, and receipt-verified forensic attribution.

[Download v0.28.2](https://github.com/Ta0ing/Honeynet/releases/tag/v0.28.2) · [Architecture](#architectural-essence) · [Visual Tour (21 Screens)](#visual-console-tour) · [Invariants](#engineering-and-security-invariants) · [Platform Matrix](#components-and-platform-matrix) · [Try It on Linux](#try-it-on-linux) · [Operator Guide](docs/guide.md) · [Changelog](CHANGELOG.md)

> **Authorization & Safety Notice**: Deploy Honeynet only on networks and hosts you own or have explicit written authorization to defend, in compliance with the [PolyForm Noncommercial License 1.0.0](LICENSE). Isolate management planes from deception traffic. Captured events store raw payloads and display unredacted by default — review [access controls and event redaction](docs/guide.md#规则与敏感数据) prior to deployment.

---

## Architectural Essence

Conventional static honeypots fail on two structural fronts: **passive waiting** (relying on attackers stumbling onto fixed ports while active reconnaissance hits production gateways or unused address space) and **flat-network ambiguity** (overlapping RFC 1918 subnets across VLANs, VRFs, VPCs, and DMZs corrupt attribution and risk colliding with production IPs).

From first principles, Honeynet decouples deception defense into **three orthogonal planes** (see the [Multi-Domain & Traffic Steering Control Contract](docs/reviews/2026-12-21-traffic-steering-and-domains.md)):

1. **Topology & Multi-Platform Runtime Plane**: Elevates the `(network_domain, ip)` tuple to a first-class primitive, eliminating overlapping private-IP collisions across `flat`, `vlan`, `vrf`, `vpc`, `dmz`, and `ot` segments. A `100% Pure-Go` (`CGO_ENABLED=0`) Agent spans **10 native OS/architecture targets** plus immutable containers, supporting multi-NIC domain bindings, `HTTP/HTTPS/SOCKS5` egress proxies, and a stateless Zero-PKI L4 TCP / HTTP `CONNECT` TLS 1.3 mTLS passthrough relay (`honeynet-agent relay`).
2. **Unified Traffic Steering Plane**: Combines **L7 Source-Oriented Traction** (integrating OpenResty, Nginx, Envoy, and SafeLine WAFs to transparently steer hostile sources into honeypots, backed by a two-gate `trusted_proxies` CIDR + `X-Honeynet-Traction-Sig` HMAC-SHA256 timestamp check for zero-spoofing attribution, pre-storage signature stripping, and a one-click Kill-Switch) with **L3/L2 Destination-Oriented Migration** (identifying unused dark IPs via pure offline set-difference with **zero active scanning**, generating paired apply/rollback scripts with SHA-256 digest receipts for Huawei VRP, H3C Comware, Cisco IOS-XE, VyOS / FRR, and Linux `iproute2` PBR, and terminating traffic on Agents via Pure-Go Netlink `RT_TABLE_LOCAL` (`proto 190`) + `IP_FREEBIND` or RFC 5227 `<50ms` passive L2 conflict yielding).
3. **Forensics & Receipt-Driven Operations Plane**: Every honeypot instance, steering lease, detection rule, and alert delivery tracks a monotonically increasing `revision` reconciled against observed execution receipts. Honeynet **runs completely offline without any LLM by default**, while supporting opt-in local Web probe rate-limiting, [dynamic business interactions](docs/reviews/2026-12-12-ai-interaction.md), [bilingual chat](docs/reviews/2026-12-12-chat.md), and read-only [simulated SSH/Telnet terminals](docs/reviews/2026-12-12-simulated-terminal.md) — preserving end-to-end provenance across `Direct Hit`, `WAF Traction`, and `Dark-IP Migration`.

```mermaid
flowchart LR
  subgraph Steering["1. Unified Traffic Steering Plane"]
    Direct["Direct Reconnaissance & Lateral Probes"]
    WAF["L7 WAF Source Traction (OpenResty / Nginx / Envoy / SafeLine)"]
    Router["L3/L2 Dark-IP Migration (VRP / Comware / IOS-XE / VyOS / Linux PBR)"]
  end

  subgraph Runtime["2. Topology & Multi-Platform Runtime Plane"]
    Verify["Two-Gate HMAC Check · Netlink RT_TABLE_LOCAL · RFC 5227 L2 Yield"]
    Pots["103 Honeypot Services · Decoys · AF_PACKET Scan Sense · Simulated I/O"]
    Transport["Direct / HTTP(S) & SOCKS5 Proxy / Zero-PKI TLS 1.3 mTLS Relay"]
  end

  subgraph Control["3. Forensics & Receipt-Driven Operations Plane"]
    Gateway["mTLS 1.3 Node Gateway (:8443 SPIFFE Identity)"]
    Engine["Control Loop (:8080 Revision Receipts · Rule Review · Pi · Kill-Switch)"]
    Storage["Dual Storage (MySQL 8 Control State + Optional ClickHouse Analytics)"]
  end

  Direct --> Pots
  WAF -->|"Trusted CIDR + HMAC-SHA256"| Verify
  Router -->|"Protected-IP Bypass + Digest Receipt"| Verify
  Verify --> Pots
  Pots --> Transport
  Transport <-->|"mTLS 1.3 (Resilient Event Queue / Config & Lease Sync)"| Gateway
  Gateway <--> Engine
  Engine <--> Storage
  Engine -.->|"ETag Pull Feed / Webhook / Kill-Switch"| WAF
  Engine -.->|"Offline Set-Diff Candidates / PBR Apply & Rollback"| Router
```

---

## Visual Console Tour

All 21 `16:10 @2x` screenshots below are captured from an isolated lab environment (using only RFC 5737 / RFC 3849 documentation addresses and synthetic assets), walking through traffic steering, multi-platform node fleet governance, forensic attribution, and shift handover. *(Note: The web console UI, bundled operator guide, and in-package README are localized in Simplified Chinese.)*

![Honeynet Console Overview](docs/screenshots/overview.png)
<sub>**Global Operations Overview (`overview`)** — Unifies pending high-severity alerts, 24-hour attack velocity, domain-scoped steering posture, node delivery health, and authorized coverage checks on a single screen.</sub>

### Chapter 1: Active Traffic Steering & Multi-Network Domain Orchestration

| Traffic Steering & Domain Control Plane | Integration Snippets, PBR Scripts & Coverage Checks |
| --- | --- |
| ![WAF Traffic Steering](docs/screenshots/steering-waf.png)<br><sub>**WAF Source Traction Workbench** — Manage domain-scoped OpenResty, Nginx, Envoy, and SafeLine connectors, steering policies, active leases, and instant Kill-Switch bypass.</sub> | ![WAF Integration Snippets](docs/screenshots/steering-waf-snippets.png)<br><sub>**WAF Integration Snippets & HMAC Templates** — Generate ready-to-deploy gateway snippets featuring HMAC-SHA256 `v1` timestamp signing, `ETag` conditional feeds, and fail-open bypass.</sub> |
| ![Dark-IP Migration Workbench](docs/screenshots/steering-darkip.png)<br><sub>**Dark-IP Destination Migration** — Preview unused dark-IP candidates via zero-scan offline set difference and monitor Agent Netlink / L2 sync status and conflict-yield receipts.</sub> | ![Multi-Vendor PBR Commands](docs/screenshots/steering-pbr-commands.png)<br><sub>**Multi-Vendor Routing / PBR Scripts & Digest Receipts** — Render paired apply/rollback commands for Huawei VRP, H3C Comware, Cisco IOS-XE, VyOS, and Linux PBR with SHA-256 receipt verification.</sub> |
| ![Network Domains & Protected Addresses](docs/screenshots/network-domains.png)<br><sub>**Multi-Network Domains & Protected Ledgers** — Isolate `flat`, `vlan`, `vrf`, `vpc`, `dmz`, and `ot` CIDRs, protected production IPs, known active asset imports, and domain proxy/relay metadata.</sub> | ![Authorized Coverage Scopes](docs/screenshots/coverage-scopes.png)<br><sub>**Domain-Scoped Coverage Verification** — Reconcile authorized address inventories against explicit listener bindings and live heartbeats per `(network_domain, ip)` without overlapping-subnet ambiguity.</sub> |

### Chapter 2: Multi-Platform Node Topology, Honeypots & Decoy Governance

| Node Health, Service Matrix & Decoy Lifecycle | Cross-Platform Onboarding, Instances & Templates |
| --- | --- |
| ![Agent Health & Queue Watermarks](docs/screenshots/agent-health.png)<br><sub>**Node Health & Adaptive Delivery** — Inspect per-node NIC inventories, config/rule revision receipts, pending queue depth, ACK latency, and high-watermark pressure forecasts.</sub> | ![Cross-Platform Node Onboarding](docs/screenshots/node-onboarding.png)<br><sub>**One-Click Multi-Platform Onboarding** — Issue one-time mTLS enrollment commands for Linux, macOS (`launchd`), Windows Service, and Docker containers with automatic domain proxy/relay injection.</sub> |
| ![Honeypot Service Matrix](docs/screenshots/pots-matrix.png)<br><sub>**103-Service Honeypot Catalog** — Span Web portals, SSH/Telnet, relational & NoSQL databases, message brokers, mail/directory protocols, and ICS/OT protocols (Modbus, S7comm, BACnet).</sub> | ![Honeypot Instance Configuration](docs/screenshots/instances.png)<br><sub>**Instance Bindings & Interaction Controls** — Bind listeners to explicit NIC addresses and ports, compare desired state against node receipts, and toggle local probe defense or simulated sessions.</sub> |
| ![Decoy Management](docs/screenshots/decoys.png)<br><sub>**File, Credential & Network Decoys** — Track synthetic decoy ownership manifests and integrity digests; deactivation removes only unmodified self-created files to protect host integrity.</sub> | ![Custom Read-Only Web Templates](docs/screenshots/templates.png)<br><sub>**Synthetic Web Assets & YAML Templates** — Ship 67 link-free synthetic read-only Web profiles and author strictly validated custom YAML routes for tailored deception portals.</sub> |

### Chapter 3: Alert Triage, Forensic Attribution & Session Replay

| Alert Incidents, Raw Evidence & Source Profiles | Provenance Event Stream, Interaction Trail & Scan Sense |
| --- | --- |
| ![Alerts & Incident Archives](docs/screenshots/alerts-incidents.png)<br><sub>**Alert Triage & Incident Archiving** — Prioritize unacknowledged high-risk alerts, group correlated multi-service hits into structured incident cases, and audit SOAR delivery tasks.</sub> | ![Provenance-Filtered Attack Events](docs/screenshots/attack-events.png)<br><sub>**Provenance-Aware Attack Event Stream** — Filter telemetry across network domains and ingress provenance (`Direct Hit`, `WAF Traction`, `Dark-IP Migration`), protocols, and detection rules.</sub> |
| ![Raw Payload & Attribution Evidence](docs/screenshots/event-evidence.png)<br><sub>**Forensic Payload & Verification Evidence** — Audit raw request bytes, cryptographic WAF traction proofs, original target Host/URI, offline threat-intel tags, and audited sensitive-reveal logs.</sub> | ![Session Interaction Timeline](docs/screenshots/interaction-timeline.png)<br><sub>**64-Step Session Interaction Timeline** — Replay Web status pages, bilingual chat, and read-only SSH/Telnet terminal turns with classified intent, response source, and fallback reasons.</sub> |
| ![Attack Source Intelligence](docs/screenshots/attack-sources.png)<br><sub>**Attack Source Profiles & Cross-Service Footprint** — Aggregate per-source activity over 24h / 7d windows across network domains, targeted services, WAF traction hits, and dark-IP touches.</sub> | ![Passive Scan Awareness](docs/screenshots/scan-awareness.png)<br><sub>**Passive AF_PACKET Scan Awareness** — Detect TCP SYN and UDP sweep bursts directly from interface traffic with zero extra open ports and zero host firewall modifications.</sub> |

### Chapter 4: Shift Handover Briefing & Live Posture Monitor

| Pi Operations Briefing & Follow-Up Baselines | Real-Time Security Posture Screen |
| --- | --- |
| ![Pi Shift Handover Briefing](docs/screenshots/pi-review.png)<br><sub>**Pi Operations Briefing & Follow-Ups** — Generate local shift snapshots without requiring an LLM, separating deployment receipts, model status, and live responses into trackable recovery baselines.</sub> | ![Real-Time Security Monitor](docs/screenshots/monitor.png)<br><sub>**SOC Real-Time Posture Monitor** — Visualize live capture velocity, cross-domain attack distribution, top targeted decoy services, and node fleet readiness on a dedicated wallboard.</sub> |

---

## Engineering and Security Invariants

Honeynet enforces strict runtime invariants so deception infrastructure never endangers production networks:

| Invariant | Engineering Enforcement & Fail-Closed Mechanism |
| --- | --- |
| **Protected-IP Union Fail-Closed Guard** | Automatically unions domain `protected_addrs`, gateways, and node management IPs: WAF traction leases targeting them fail immediately with `HTTP 409 PROTECTED_ADDRESS`; rendered PBR scripts prepend highest-priority `return/permit` bypass rules; Agents refuse to bind or claim any protected IP. |
| **Zero Unauthorized Subnet Scanning** | Both dark-IP candidate previews and [authorized coverage checks](docs/reviews/2026-12-12-coverage.md) compute pure offline ledger set differences (`CIDR \ (Protected IPs ∪ Known Active Assets ∪ Active Bindings)`), never emitting ICMP, ARP, or port probes onto your network. |
| **Two-Gate Zero-Spoofing Attribution** | An Agent records `waf_traction` provenance only when the TCP peer matches `trusted_proxies` CIDRs **and** `X-Honeynet-Traction-Sig` passes HMAC-SHA256 `v1` timestamp verification, stripping signature headers before storage; any failure falls back to `direct` peer attribution. |
| **Instant `<50ms` L2 Yield & Crash Self-Healing** | L2 dark-IP claims passively monitor ARP/NDP per RFC 5227 and yield within `<50ms` (`conflict_yielded`) if a real host claims the IP. Before every launch, `honeynet-agent-guard` sweeps orphaned `RT_TABLE_LOCAL (255) + proto 190` sinkhole routes left by `SIGKILL` or power loss without touching kernel routes. |
| **Offline-First & Default-Off AI** | Runs end-to-end with zero external cloud or LLM dependencies. `ai.enabled: false`, `send_raw_packet: false`, probe rate-limiting, and interactive features default to off. [Simulated terminals](docs/reviews/2026-12-12-simulated-terminal.md) and [dedicated local models](docs/reviews/2026-12-13-model.md) never spawn system shells or read host business files. |
| **Dual-Listener SPIFFE mTLS 1.3 & Dual-Storage** | Physically separates the Web console (`:8080`) from the node gateway (`:8443`), enforcing mutual TLS 1.3 with `spiffe://honeynet/node/<id>` URI identities. MySQL 8 stores authoritative control state and receipts; optional [ClickHouse](docs/guide.md#配置-clickhouse) scales high-volume event analytics. |

---

## Components and Platform Matrix

| Component | Role & Capabilities | Supported OS & Architectures |
| --- | --- | --- |
| **`honeynet-server`**<br>(Full / `server-only` package) | Hosts the Web console, REST/WebSocket API (`:8080`), mTLS 1.3 node gateway (`:8443`), detection review, traffic steering control plane, alerting, and Pi briefings. Requires [MySQL 8](docs/guide.md#准备数据库); [ClickHouse](docs/guide.md#配置-clickhouse) is optional. Full packages bundle a local Agent, synthetic Web assets, and all 10 platform Agent downloads. | **Linux**: `amd64`, `arm64` (`.tar.gz`)<br>**Windows**: `amd64`, `386` (`.zip`) |
| **`honeynet-agent`**<br>(100% Pure-Go `CGO_ENABLED=0`) | Requires no local database or Docker. Runs 103 honeypot services, [decoy watchers](docs/guide.md#蜜饵与被动感知), AF_PACKET scan sensing, WAF two-gate HMAC verification, Netlink / RFC 5227 dark-IP termination, and resilient store-and-forward event queues. Paired with `honeynet-agent-guard` on Linux and macOS for A/B rollback and route cleanup. | **Linux**: `amd64`, `arm64`, `386`, `arm` (ARMv7), `loong64` (`systemd`)<br>**macOS (Darwin)**: `amd64`, `arm64` (`launchd`)<br>**Windows**: `amd64`, `arm64`, `386` (Windows Service)<br>**Docker**: Immutable container ([`deploy/docker/Dockerfile.agent`](deploy/docker/Dockerfile.agent)) |
| **`honeynet-agent relay`**<br>(Zero-PKI mTLS Relay) | Built directly into the `honeynet-agent` binary. Forwards opaque TLS 1.3 mTLS streams over stateless L4 TCP or HTTP `CONNECT` **without holding any keys/certificates or terminating TLS**, bridging isolated DMZ / VLAN / OT segments to the Server `:8443` gateway. | Identical to `honeynet-agent` (all **10 native OS/architecture targets** plus Docker containers) |

> **`master` Source Branch vs. Prebuilt Binary Releases**:
> - **`master` branch (`v0.29.0`)**: Tracks the full 10-platform Pure-Go Agent matrix (including macOS Darwin, Windows `arm64`, Docker container runtime, and `honeynet-agent relay`), Multi-Network Domains, WAF Traffic Traction, and Network Device Dark-IP Migration. Build complete release archives directly from source via `make release-server VERSION=0.29.0 ...` and `make release-agents VERSION=0.29.0` (see [Development and Verification](#development-and-verification)).
> - **Latest prebuilt binary release ([`v0.28.2`](https://github.com/Ta0ing/Honeynet/releases))**: The [v0.28.2 release page](https://github.com/Ta0ing/Honeynet/releases/tag/v0.28.2) provides prebuilt Linux (`amd64`, `arm64`) `.tar.gz` and Windows (`amd64`, `386`) `.zip` archives with `.sha256` checksums. When downloading prebuilt binaries, always use the exact version published on GitHub Releases; build from `master` to deploy `v0.29.0` capabilities today.

---

## Deployment and Operations

To evaluate event delivery, queue backpressure, and crash recovery without installing system services, run the self-contained [isolated demo](docs/isolated-demo.md). For existing installations, jump to [Upgrades and Recovery](#upgrades-and-recovery).

### Try It on Linux

**Start on a fresh, isolated Linux `amd64` host** (the installer registers `systemd` units and initializes the database; the built-in Agent runs as `root` by default):

- Ensure `systemd`, `sudo`, `bash`, `tar`, `sha256sum`, `curl`, and `python3` (3.11+ recommended) are installed with TLS 1.3 support.
- [Create a dedicated empty MySQL 8 database](docs/guide.md#准备数据库) and grant schema creation and migration privileges to the application account.
- Download `honeynet-server-0.28.2-linux-amd64.tar.gz` and its matching `.sha256` file from the [v0.28.2 release page](https://github.com/Ta0ing/Honeynet/releases/tag/v0.28.2) into an empty directory (or substitute your `0.29.0` archive built from `master`; do not use GitHub's auto-generated source tarballs).

This walkthrough skips ClickHouse (no Docker required) and binds the console, node gateway, and five initial honeypots strictly to `127.0.0.1` loopback. Review [network planning](docs/guide.md#规划网络) before exposing multi-node endpoints.

**1. Verify checksums, install services, and run the first-boot check** (execution halts on checksum mismatch; store the initial `admin` password printed by the installer securely):

```bash
(
  set -eu
  archive=honeynet-server-0.28.2-linux-amd64.tar.gz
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
  sudo python3 scripts/check-first-boot.py --version 0.28.2 --console-port 8080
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

Prepare MySQL 8 on a fresh Windows host with TLS 1.3 support and open PowerShell as Administrator. Download `honeynet-server-0.28.2-windows-amd64.zip` (or a source-built archive) alongside its `.zip.sha256` file, verify the digest via `Get-FileHash -Algorithm SHA256` before extracting, and substitute your package version in the [Windows installation guide](docs/guide.md#windows-安装). For a local trial, run `.\scripts\install-server.ps1` with loopback addresses, `-ConsoleTLS`, and `-LocalBuiltin`.

### Upgrades and Recovery

1. **Back Up & Precheck Migrations**: [Back up and test recovery](docs/guide.md#备份与迁移) first — retain previous release archives, MySQL dumps, configuration files, PKI keys, signed release snapshots, and Agent state directories (plus ClickHouse backups if enabled). Run read-only `scripts/check-migration.sh` prechecks on existing databases and halt immediately on `BLOCK`.
2. **Upgrade Server Before Agents**: Preserve your existing installation flags when upgrading Server, then update standalone Agents. Linux nodes support Ed25519-signed [staged remote rollouts](docs/guide.md#agent-灰度升级) supervised by `agent-guard`; Windows and macOS nodes upgrade via offline packages, and container nodes roll forward by image replacement.
3. **Verify Receipts & Downgrade Boundaries**: Confirm live versions, configuration and steering receipts, rule digests, listeners, and queue drain health. Restoring binaries does not reverse schema migrations — review [downgrade compatibility checks](docs/guide.md#退回旧版本) before rolling back.

### Development and Verification

Run from the repository root with Go `1.26.12`, Node.js `22.19.0+`, npm, Python `3.8+` (`3.11+` recommended for integration suites), and GNU Make. SQLite-backed unit tests require CGO and a C compiler.

```bash
npm --prefix web ci --ignore-scripts
make test
make release-server VERSION=0.29.0 TARGET_OS=linux TARGET_ARCH=amd64
make release-agents VERSION=0.29.0
```

Release archives and `.sha256` files are emitted to `dist/`. See [Development and verification](docs/guide.md#开发与验证) (including `make test-agent-cross` and `make test-release`) and [Contributing](CONTRIBUTING.md) for full validation workflows.

---

## License and Security

- **Noncommercial License & Required Notice**: Original Honeynet source code is licensed under the [PolyForm Noncommercial License 1.0.0](LICENSE) for noncommercial research, education, charitable, public-research, and government uses permitted by its terms. Any redistribution of copies or derivative works must include the license terms (or their canonical URL) and retain `Required Notice: Copyright 2026 Ta0ing`. Third-party components are governed by [their respective notices](THIRD_PARTY_NOTICES.md); verify redistribution rights for each [passive detection rule](THIRD_PARTY_NOTICES.md#passive-detection-rules) prior to repackaging.
- **Data Handling & Private Vulnerability Reporting**: UI display redaction never alters raw payloads stored on disk. Restrict access to databases, dead-letter queues, logs, and backups, and never execute captured commands or open untrusted attachments on host systems. Open [GitHub Issues](https://github.com/Ta0ing/Honeynet/issues) for general questions, and report suspected vulnerabilities privately under our [Security Policy](SECURITY.md) without disclosing live captures, configs, or credentials.
