# Honeynet

[简体中文](README.md) · [繁體中文](README.zh-TW.md) · **English**

**Honeynet** is an active deception and honeynet defense platform for Linux, macOS (Darwin), Windows, and Containers — uniting multi-domain isolation, L7/L3/L2 traffic steering, zero-footprint L4 edge projection, 4-stage signal convergence, and receipt-verified response controls into an auditable, rollback-safe defense fabric.

[Build & Release (v1.1.0)](CHANGELOG.md#110---2026-12-28) · [Live Demo](#live-demo) · [Architecture](#architectural-essence) · [Visual Tour (30 Screens)](#visual-console-tour) · [Invariants](#engineering-and-security-invariants) · [Platform Matrix](#components-and-platform-matrix) · [Try It on Linux](#try-it-on-linux) · [Install Guide (ZH)](docs/软件安装指南.md) · [User Manual (ZH)](docs/用户手册.md) · [Whitepaper (ZH)](docs/产品白皮书.md) · [Operator Guide](docs/guide.md) · [Changelog](CHANGELOG.md)

> **Authorization & Safety Notice**: Deploy Honeynet only on networks and hosts you own or have explicit written authorization to defend, in compliance with the [PolyForm Noncommercial License 1.0.0](LICENSE) (**commercial use is strictly prohibited without prior written authorization from Ta0ing**). Isolate management planes from deception traffic. Captured events store raw payloads and display unredacted by default — review [access controls and event redaction](docs/guide.md#规则mitre-v15-矩阵与敏感数据) prior to deployment.

---

## Live Demo

| Item | Value |
| --- | --- |
| Console URL | [https://47.96.80.162/login](https://47.96.80.162/login) (`v1.1.0`, Ubuntu 24.04.4 + MySQL 8.0.46) |
| Username | `admin` |
| Password | `72af62f5283bb6a94effe69b4e3be7fc565677a5989a3422` |
| Quick Tour | After login, use the **上线准备清单（6 步）** (6-step checklist), open **`? 新手引导`** to start **功能导览** (interactive tour), or press **`⌘K` / `Ctrl+K`** to jump and inspect IPs |

> **Demo Notice**: For console evaluation only. Do not connect production assets or upload sensitive data; demo state may be reset periodically. Please avoid changing the account password or disrupting the live instance.

---

## Architectural Essence

Conventional static honeypots fail on two structural fronts: **passive waiting** (relying on attackers stumbling onto fixed ports while active reconnaissance hits production gateways or unused address space) and **flat-network ambiguity** (overlapping RFC 1918 subnets across VLANs, VRFs, VPCs, and DMZs corrupt attribution and risk colliding with production IPs).

From first principles, Honeynet decouples deception defense into **three orthogonal planes** (see the [Multi-Domain & Traffic Steering Control Contract](docs/reviews/2026-12-21-traffic-steering-and-domains.md)):

1. **Topology & Multi-Platform Runtime Plane**: Elevates the `(network_domain, ip)` tuple to a first-class primitive, eliminating overlapping private-IP collisions across `flat`, `vlan`, `vrf`, `vpc`, `dmz`, and `ot` segments. A `100% Pure-Go` (`CGO_ENABLED=0`) Agent spans **10 native OS/architecture targets** plus immutable containers and supports three runtime roles (`--role full|edge_lite|sandbox`): `edge_lite` disables local honeypots and Web template packs, drops filesystem-read Linux capabilities via `AllThreadsSyscall` (paired with `honeynet-edge-agent.service`), and projects raw L4 streams over SPIFFE mTLS 1.3 (`direct_sandbox` or `:8443` `server_brokered` tunnel) to isolated `sandbox` nodes with `edge_forward` provenance and intact client TLS `JA3` / SSH `HASSH`. Full builds serve **67 production-captured multi-asset Web service trees** (~3,000 authentic files), **22 pure-Go cloud-native, enterprise, AI, and SSL-VPN personas** (6 cloud-native `k8s-apiserver`, `docker-registry`, `spring-actuator`, `nacos`, `xxl-job`, `minio-console` plus 16 Wave 7 personas `ollama`, `vllm-gateway`, `dify`, `langflow`, `harbor`, `etcd`, `consul`, `vault`, `grafana`, `prometheus`, `rabbitmq`, `activemq`, `sonarqube`, `nexus`, `keycloak`, `fortigate-sslvpn` with typed `env_schema` contracts and CVE `vulnerability_notes`), and 36 native/custom-template protocols — totaling **125 runnable service catalog entries**, paired with **6 multi-pot scenario blueprints** (non-colliding port allocation + cross-pot Canary auto-wiring) and **9 host personas**. A pure-Go `WebBundle` cloner (`internal/webclone`) snapshots authorized URLs (SSRF-locked via `Dialer.Control` and `409 PROTECTED_ADDRESS`) or offline `.har`/`.zip` archives with `favicon` `mmh3` hashing and hot CAS `.tar.zst` sync. Captured SCP/SFTP/FTP/HTTP uploads buffer up to `<=256 KiB` in memory and overflow to restricted `0600` temp spools (`<=16 MiB` hard cap) for deduplicated streaming to the Server vault; Agents default to an append-only segmented disk queue (`--segmented-queue=true`, `4 MiB × 16 = 64 MiB`), alongside L1–L3 passive bot/human classification (`ClientAssessment`), lock-free file decoys, and the Zero-PKI mTLS relay (`honeynet-agent relay`).
2. **Unified Traffic Steering, BGP & Guarded Response Plane**: Combines **L7 Source-Oriented Traction** (OpenResty, Nginx, Envoy, SafeLine with two-gate `trusted_proxies` + HMAC-SHA256 verification, `hn_tract_sid` session-sticky NAT deception, and Kill-Switch), **L3/L2 Destination Migration & MP-BGP `/32` · IPv6 `/128` Sinkholing** (zero-scan offline & passive-liveness set-difference dark IPs, Pure-Go BGP speaker with `COMMUNITIES`, Multihop TTL, Linux `TCP_MD5SIG`, Netlink `RT_TABLE_LOCAL`, `IP_FREEBIND`, `darkip.catchall` TCP+UDP capture, in-kernel cBPF scan filtering, and RFC 5227 `<50ms` L2 yield), and **Receipt-Driven Guarded Active Response (`response_leases` / `ResponsePolicy`)**: strictly single-host `/32` or `/128` `block_ingress`, `rate_limit`, and `capture_pcap` leases (`60s..86400s` TTL, dual-side `BuildProtectedSet` lock), isolated Linux `inet honeynet_guard_response` (`@protected` first-rule accept + kernel `flags timeout`), macOS `pf` anchor, and `honeynet-agent-guard` crash cleanup (Windows WFP remains explicitly stubbed and routes containment to upstream WAF/EDL), plus pure-Go `AF_PACKET` cBPF attacker-scoped `Ring-PCAP` (`<=16 MiB` into the Server vault).
3. **Forensics, 4-Stage Convergence & Governed Operations Plane**: A modularized control plane guarded by `TestFrontendAPIRoutesMatchRegisteredServerContract`, featuring an **8-phase idempotent install ledger with mandatory pre-upgrade migration & backup gates (including `vault/master.key`)**, zero-migration `honeynet-server activate --node-ip` appliance rebinding, MySQL-backed stateless HA seams (`server_instances`, self-fencing `server_leases`, `250ms` `server_command_outbox`, `console_broadcast_log`), and native zero-SDK Prometheus **`/metrics`** (24 exported metric families, with `deploy/grafana/honeynet-overview.json` and `deploy/prometheus/honeynet-alerts.test.yml`, guarded by loopback or `observability.metrics_token`). Bounded ingest WAL (`429 WAL_BACKPRESSURE`) and source-affinity shards feed a **4-stage Signal Convergence Engine (`Raw -> Alert -> 5-stage AttackEpisode -> Hard-Pivot AttackerDossier`)** and the pure-Go **Report Center (`/reports`)** (HTML/DOCX/PDF/XLSX exports, domain scoping, DoD/WoW/MoM/QoQ/YoY deltas, retention, and scheduled desensitized delivery via non-SOAR `alert_channels`), backed by **85 embedded Pure-Go high-signal rules** across 14 categories (boundary-aware, zero naive FPs) + **54 YARA rule definitions across 46 files (53 portable)**, a **MITRE ATT&CK v15 14-tactic / 93-technique matrix** (56 base + 37 sub-techniques driven by real DB hit counts), **3 ordered kill-chain sequence rules** (`24h`/`6h`/`48h` preserving same-IP continuity across idle rollovers), and **`ComputeStructuralPayloadHash`** polymorphic clustering. It connects to the inert **`HNVAULT1` CAS Vault** (`zstd` + chunked `XChaCha20-Poly1305` AEAD, `admin`-audited `zip_infected`/`hnv_raw` download), `<iframe sandbox="allow-scripts">` `WebBundle` previews, **12 Canary decoy templates + inert stdlib OOXML `.docx` lure generator** (zero macros/external deps), and EDL/STIX 2.1 feeds. Honeynet **requires no LLM and disables MCP by default (`ai.mcp_enabled: false`)**; when enabled, `/api/v1/mcp` restricts `DelegationToken`s (`TTL <= 3600s`, SHA-256 stored only) to 11 redacted read tools and 7 Dry-Run `propose_*` tools across 4 `ActionKind`s, requiring an interactive human session with `confirm: true` and `proposal_sha256` to execute.

```mermaid
flowchart LR
  subgraph Steering["1. Unified Steering, Edge Projection & Guarded Response"]
    Direct["Direct Reconnaissance & Lateral Probes"]
    WAF["L7 WAF Source Traction (OpenResty / Nginx / Envoy / SafeLine)"]
    Router["L3/L2 Dark-IP · Pure-Go MP-BGP /32 · /128 · Guarded Response"]
    Edge["edge_lite L4 mTLS Projection (Zero Local Pots/Templates)"]
  end

  subgraph Runtime["2. Topology & Multi-Platform Runtime Plane"]
    Verify["HMAC Two-Gate · Netlink RT_TABLE_LOCAL · Ring-PCAP · RFC 5227 Yield"]
    Pots["125 Runnable Pots (67 Web + 22 Pure-Go Personas + 36 Base) + 6 Scenarios + WebBundle"]
    Transport["Segmented WAL Queue / Proxy / mTLS Relay / <=16 MiB Streaming Upload"]
  end

  subgraph Control["3. Forensics, Convergence & Governed Operations Plane"]
    Gateway["mTLS 1.3 Gateway (:8443 SPIFFE node/sandbox & Tunnel Bridge)"]
    Engine["Bounded WAL + 85 Rules/MITRE v15/3 Sequences -> Episode / Dossier + HNVAULT1"]
    Ops["MySQL 8 HA Leases + Native/Docker ClickHouse (003) + /metrics + MCP (Off)"]
  end

  Direct --> Pots
  WAF -->|"Trusted CIDR + HMAC-SHA256"| Verify
  Router -->|"Protected-IP Lock + /32·/128 NLRI + Leases"| Verify
  Edge -->|"SPIFFE mTLS 1.3 Preserving 5-Tuple & JA3/HASSH"| Pots
  Verify --> Pots
  Pots --> Transport
  Transport <-->|"mTLS 1.3 (Segmented Queue / HEAD-PUT Dedup / WebBundle CAS)"| Gateway
  Gateway <--> Engine
  Engine <--> Ops
  Ops -.->|"confirm: true Human Approval / Episode Escalation"| Router
```

---

## Visual Console Tour

All 30 `16:10 @2x` screenshots below are captured from an isolated lab environment (using only RFC 5737 / RFC 3849 documentation or RFC 1918 private addresses and sanitized lab telemetry), walking through traffic steering, BGP sinkholing, multi-asset sandboxed Web service previews & production-captured portals, host persona coherence, canary causal attribution, attack episodes, captured credentials, forensic evidence, scheduled reporting, and shift handover. *(Note: The web console UI, bundled operator guide, and in-package README are localized in Simplified Chinese.)*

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
| ![Cross-Platform Node Onboarding](docs/screenshots/node-onboarding.png)<br><sub>**One-Click Multi-Platform Onboarding** — Issue one-time mTLS enrollment commands for Linux, macOS (`launchd`), Windows Service, and Docker containers with automatic domain proxy/relay injection.</sub> | ![Honeypot Service Matrix](docs/screenshots/pots-matrix.png)<br><sub>**125 Runnable Service Catalog Matrix** — Span 67 multi-asset Web trees, 22 pure-Go cloud-native/enterprise/AI/SSL-VPN personas, and 36 native/custom-template protocols (8 unimplemented placeholder seeds retired in Wave 15), plus 6 multi-pot scenario blueprints reconciled live against Agent capabilities.</sub> |
| ![Honeypot Instance Configuration](docs/screenshots/instances.png)<br><sub>**Instance Bindings & Anti-Fingerprinting** — Bind listeners to explicit NIC addresses, TLS profiles, SSH banners, and bounded CoW stateful sandboxes, reconciled against node receipts.</sub> | ![Host Persona Profiles & Coherence](docs/screenshots/host-personas.png)<br><sub>**9 Host Personas & Cross-OS Coherence Check** — Provision Windows Domain, Linux App, K8s Worker, Edge Gateway, Industrial PLC, AI/GPU Inference, DevSecOps CI/CD, Cloud-Native Control Plane, or Enterprise VPN/SSO personas and detect cross-OS fingerprint contradictions.</sub> |
| ![Decoy Management](docs/screenshots/decoys.png)<br><sub>**12 Cross-OS File & Credential Decoy Templates** — Monitor `env`, `ssh_config`, `kubeconfig`, `git_credentials`, `db_profile`, `rdp_profile`, `aws_credentials`, `docker_config`, `spring_application_yml`, `shell_history`, `npmrc`, and `terraform_tfstate` natively without file locking, plus inert `.docx` lure export.</sub> | ![Canary Patient-Zero Causal Graph](docs/screenshots/canary-causal-graph.png)<br><sub>**Canary Patient-Zero Causal Graph** — Trace unique high-entropy breadcrumbs from `Source Node -> Decoy Path -> Attacker Pivot IP -> Target Honeypot` with instant revocation.</sub> |
| ![Multi-Asset Sandboxed Web Service Preview & Clone Drawer](docs/screenshots/service-preview.png)<br><sub>**Multi-Asset Sandboxed Service Preview & Clone** — Render real multi-asset Web portals inside an HMAC-ticketed `<iframe sandbox="allow-scripts">` 780px drawer, inspect routes & capture fields, and clone into custom YAML.</sub> | ![Two-Pane Live Sandboxed YAML Studio](docs/screenshots/templates.png)<br><sub>**Two-Pane YAML & Live Sandboxed Preview Studio** — Author multi-route (`GET /`, `POST /login`) deception portals with instant `<iframe sandbox="">` rendering and automatic mTLS hot-reload across bound instances.</sub> |
| ![Authentic Production-Captured Web Honeypot Portals](docs/screenshots/web-persona-portal.png)<br><sub>**67 Production-Captured Multi-Asset Web Portals** — Serve ~3,000 real HTML/CSS/JS/font/captcha/`favicon.ico` assets with authentic `.res` headers, `mmh3` icon hashes, and Form/JSON/Multipart/Basic/Bearer capture feeding Server-side Canary attribution.</sub> | ![Passive Scan Awareness](docs/screenshots/scan-awareness.png)<br><sub>**Passive AF_PACKET Scan Awareness** — Detect TCP SYN and UDP sweep bursts directly from interface traffic with zero extra open ports and zero host firewall modifications.</sub> |

### Chapter 3: Alert Triage, Artifact Vault & Session Replay

| Alert Incidents, Raw Evidence & Timeline | Provenance Events, Artifact Vault & Source Profiles |
| --- | --- |
| ![Alerts & Incident Archives](docs/screenshots/alerts-incidents.png)<br><sub>**Alert Triage, MITRE v15 Matrix & Incident Archiving** — Prioritize unacknowledged high-risk alerts, 3 ordered kill-chain sequence hits, and canary pivot escalations; inspect the 14-tactic / 93-technique heatmap and group correlated hits into incident cases.</sub> | ![Attack Episodes Timeline List](docs/screenshots/attack-episodes.png)<br><sub>**Attack Episodes (`/alerts?tab=episodes`)** — Top-accented 4-card KPI strip, unified 5-stage proportional kill-chain funnel bar, single-row filter bar, severity left stripe, 5-segment risk progress bar, restrained ATT&CK chips, and single-line actions; click any row to open the hero-score drawer with a 2×2 grid and timeline.</sub> |
| ![Provenance-Filtered Attack Events](docs/screenshots/attack-events.png)<br><sub>**Provenance-Aware Attack Event Stream (`/events`)** — Filter telemetry across network domains, ingress provenance (`Direct Hit`, `WAF Traction`, `Dark-IP Migration`, `Edge Forward`), canary hits, and captured artifacts.</sub> | ![Captured Credentials & Weak Passwords](docs/screenshots/credentials.png)<br><sub>**Captured Credentials (`/credentials`)** — Server-side pagination, debounced search, `?service=` filtering, CSV export, and `/events` deep links; `viewer` is always redacted while `admin`/`operator` follow compliance reveal rules.</sub> |
| ![Raw Payload & Attribution Evidence](docs/screenshots/event-evidence.png)<br><sub>**Forensic Payload & Verification Evidence** — Audit raw request bytes, cryptographic WAF traction proofs, original target Host/URI, offline threat-intel tags, and audited sensitive-reveal logs.</sub> | ![Canary Attribution & Artifact Vault](docs/screenshots/artifact-vault.png)<br><sub>**Canary Attribution & Artifact Vault** — Inspect Patient-Zero breadcrumb lineage alongside deduplicated SHA-256 samples and `Ring-PCAP` slices (`HNVAULT1` armored), extracted URLs, and safe static command previews.</sub> |
| ![Session Interaction Timeline](docs/screenshots/interaction-timeline.png)<br><sub>**64-Step Session Interaction Timeline** — Replay Web status pages, bilingual chat, and read-only SSH/Telnet terminal turns with classified intent, response source, and fallback reasons.</sub> | ![Attack Source Intelligence](docs/screenshots/attack-sources.png)<br><sub>**Attack Source Profiles & Cross-Service Footprint** — Aggregate per-source activity over 24h / 7d windows across network domains, targeted services, WAF traction hits, and dark-IP touches.</sub> |

### Chapter 4: Scheduled Reports, Shift Handover Briefing & Live Posture Monitor

| Report Center & Pi Operations Briefing | Real-Time Security Posture Screen |
| --- | --- |
| ![Report Center](docs/screenshots/reports.png)<br><sub>**Report Center (`/reports`)** — Pure-Go HTML/DOCX/PDF/XLSX reports with period deltas, domain scoping, retention, and desensitized scheduled summaries via configured alert channels.</sub> | ![Pi Shift Handover Briefing](docs/screenshots/pi-review.png)<br><sub>**Pi Operations Briefing & Follow-Ups** — Generate local shift snapshots without requiring an LLM, separating deployment receipts, model status, and live responses into trackable recovery baselines.</sub> |

![Real-Time Security Monitor](docs/screenshots/monitor.png)
<sub>**SOC Real-Time Posture Monitor (`monitor`)** — Visualize live capture velocity, cross-domain attack distribution, top targeted decoy services, and node fleet readiness on a dedicated wallboard.</sub>

---

## Engineering and Security Invariants

Honeynet enforces strict runtime invariants so deception infrastructure never endangers production networks:

| Invariant | Engineering Enforcement & Fail-Closed Mechanism |
| --- | --- |
| **Protected-IP Union Fail-Closed Guard** | Automatically unions domain `protected_addrs`, `known_active_addrs`, gateways, BGP peers, active sinkhole & response leases, and node management IPs: WAF traction, `WebBundle` URL cloning, and `response_leases` return `HTTP 409 PROTECTED_ADDRESS`; active response enforces single `/32` or `/128` IPs with `@protected_v4/@protected_v6 accept` first in `inet honeynet_guard_response`; BGP enforces `/32` & `/128` NLRI; EDL/STIX exclude protected IPs; PBR scripts prepend `return/permit` bypasses. |
| **Zero Subnet Scanning & Inert `HNVAULT1` Storage** | Dark-IP candidate previews and [authorized coverage checks](docs/reviews/2026-12-12-coverage.md) compute pure offline set differences; uploaded payloads (`<=16 MiB`) and `Ring-PCAP` slices (`<=16 MiB`) are stored under inert `HNVAULT1\x00` headers (`zstd` + `XChaCha20-Poly1305` AEAD, `0600` mode, `507` at quota or `<10%` free disk), never executed or fetched outbound. |
| **Two-Gate Attribution & Minimal Edge Privilege** | L7 records `waf_traction` only when TCP peer matches `trusted_proxies` and `X-Honeynet-Traction-Sig` passes HMAC-SHA256 verification; `edge_lite` runs zero local pots/templates, drops file-read Linux caps via `AllThreadsSyscall` (unless `--edge-file-decoys` is set), and projects raw L4 streams over SPIFFE mTLS 1.3 preserving `edge_forward` and raw `JA3`/`HASSH`. |
| **Instant `<50ms` L2 Yield & Kernel-Timeout Recovery** | L2 dark-IP claims yield within `<50ms` per RFC 5227; Linux `nftables` response entries carry kernel `flags timeout` (`60s..86400s`) for automatic release even under total process loss; `honeynet-agent-guard` sweeps `RT_TABLE_LOCAL (255) + proto 190`, `inet honeynet_darkip_catchall`, `inet honeynet_guard_response`, and `<stateDir>/pcap-tmp` across restarts and crashes. |
| **Zero-Synthetic Headers & `confirm: true` MCP Gate** | Listeners emit zero synthetic CSP; Console & `WebBundle` previews render inside HMAC-ticketed `<iframe sandbox="allow-scripts">` isolation. AI and MCP default to off (`ai.enabled: false`, `ai.mcp_enabled: false`, `send_raw_packet: false`); when enabled, `DelegationToken`s (`TTL <= 3600s`) only access redacted reads and Dry-Run `propose_*` tools, while `POST /api/v1/proposals/:id/execute` requires an interactive human JWT + `confirm: true` + `proposal_sha256`. |
| **Dual-Listener SPIFFE mTLS 1.3 & Dual-Storage / HA** | Physically separates the console (`:8080`) from the node gateway (`:8443`), enforcing mutual TLS 1.3 with `spiffe://honeynet/node/<id>` or `spiffe://honeynet/sandbox/<id>`. MySQL 8 stores control state and stateless HA leases (`server_instances`, self-fencing `server_leases`, `server_command_outbox`); optional [ClickHouse](docs/guide.md#配置-clickhouse) (native without Docker or Compose) scales `003` analytics; `/metrics` enforces loopback or Bearer token auth. |

---

## Components and Platform Matrix

| Component | Role & Capabilities | Supported OS & Architectures |
| --- | --- | --- |
| **`honeynet-server`**<br>(Full / `server-only` package) | Hosts the Web console, REST/WebSocket API (`:8080`), mTLS 1.3 node gateway (`:8443`), `/metrics`, bounded ingest WAL & correlation engine, `HNVAULT1` vault, pure-Go `WebBundle` cloner (`webclone` CLI), `activate --node-ip`, and default-off MCP gateway. Requires [MySQL 8](docs/guide.md#准备数据库); [ClickHouse](docs/guide.md#配置-clickhouse) is optional. Full packages bundle a local Agent, 67 Web service trees, and all 10 platform Agent downloads. | **Linux**: `amd64`, `arm64` (`.tar.gz`)<br>**Windows**: `amd64`, `386` (`.zip`) |
| **`honeynet-agent`**<br>(100% Pure-Go `CGO_ENABLED=0`) | Requires no local database or Docker. Supports `full`, `edge_lite`, and `sandbox` roles, running **125 runnable honeypot services**, [12 decoys](docs/guide.md#诱饵与被动感知), AF_PACKET scan sensing, WAF two-gate HMAC verification, Netlink / RFC 5227 dark-IP termination, `response_leases` / `Ring-PCAP`, dynamic `WebBundle` mounting, and default-on segmented event WAL (`--segmented-queue`). Paired with `honeynet-agent-guard` on Linux and macOS. | **Linux**: `amd64`, `arm64`, `386`, `arm` (ARMv7), `loong64` (`systemd`)<br>**macOS (Darwin)**：`amd64`, `arm64` (`launchd`)<br>**Windows**: `amd64`, `arm64`, `386` (Windows Service)<br>**Docker**: Immutable container ([`deploy/docker/Dockerfile.agent`](deploy/docker/Dockerfile.agent)) |
| **`honeynet-agent relay`**<br>(Zero-PKI mTLS Relay) | Built directly into the `honeynet-agent` binary. Forwards opaque TLS 1.3 mTLS streams over stateless L4 TCP or HTTP `CONNECT` **without holding any keys/certificates or terminating TLS**, bridging isolated DMZ / VLAN / OT segments to the Server `:8443` gateway. | Identical to `honeynet-agent` (all **10 native OS/architecture targets** plus Docker containers) |

> **Release & Source Build Status (`v1.1.0`)**:
> - **Prebuilt Matrix & Checksums**: The `v1.1.0` (Waves 6–15) release build matrix spans **4 Server archives** (Linux `amd64`/`arm64` `.tar.gz`, Windows `amd64`/`386` `.zip`) and **10 standalone Pure-Go Agent archives** (Linux `386`/`amd64`/`arm`/`arm64`/`loong64`, macOS Darwin `amd64`/`arm64`, Windows `386`/`amd64`/`arm64`), each embedding `VERSION`, per-archive `.sha256`, and deterministic `SHA256SUMS`.
> - **Reproducible Source Builds**: `Makefile` defaults `VERSION=1.1.0`; run `make release-server VERSION=1.1.0 ...` and `make release-agents VERSION=1.1.0` (see [Development and Verification](#development-and-verification)) to build local `1.1.0` archives, or build immutable container nodes from [`deploy/docker/Dockerfile.agent`](deploy/docker/Dockerfile.agent).

---

## Deployment and Operations

To evaluate event delivery, queue backpressure, and crash recovery without installing system services, run the self-contained [isolated demo](docs/isolated-demo.md). For fresh Linux hosts, `scripts/one-click-deploy.sh` automates DB setup, colliding-port checks, authenticated MySQL verification, and enables `honeynet-backup.timer` + weekly `honeynet-verify-backup.timer` (`verify-status.json`); see the [Install Guide (ZH)](docs/软件安装指南.md) and `scripts/uninstall-server.sh --dry-run`. For existing installations, jump to [Upgrades and Recovery](#upgrades-and-recovery).

### Try It on Linux

**Start on a fresh, isolated Linux `amd64` host** (the installer registers `systemd` units, provisions `/var/lib/honeynet/{vault,ingest-wal,web-bundles}`, and initializes the database; the built-in Agent runs as `root` by default):

- Ensure `systemd`, `sudo`, `bash`, `tar`, `sha256sum`, `curl`, and `python3` (3.11+ recommended) are installed with TLS 1.3 support.
- [Create a dedicated empty MySQL 8 database](docs/guide.md#准备数据库) and grant schema creation and migration privileges to the application account.
- Place your source-built `honeynet-server-1.1.0-linux-amd64.tar.gz` and its `.sha256` file in an empty directory (or download from the release page once tagged; do not use GitHub auto-generated source tarballs).

This walkthrough uses `--clickhouse-mode skip` (equivalent to `--skip-clickhouse`; use `--clickhouse-mode auto|native` to enable native ClickHouse without Docker) and binds the console, node gateway, and five initial honeypots strictly to `127.0.0.1` loopback. Review [network planning](docs/guide.md#规划网络) before exposing multi-node endpoints.

**1. Verify checksums, install services, and run the first-boot check** (Phase 7 waits for a continuous `20s` `/healthz` window by default, and Phase 8 invokes `check-first-boot.py` when applicable; store the initial `admin` password printed by the installer securely):

```bash
(
  set -eu
  archive=honeynet-server-1.1.0-linux-amd64.tar.gz
  sha256sum --check "$archive.sha256"
  tar -xzf "$archive"
  cd "${archive%.tar.gz}"
  sudo bash -c '
    set -eu
    read -r -s -p "MySQL DSN " HONEYPOT_DATABASE_DSN
    echo
    export HONEYPOT_DATABASE_DSN
    exec ./scripts/install-server.sh --local-builtin --clickhouse-mode skip \
      --console-tls --listen 127.0.0.1:8080 --public-url https://127.0.0.1:8080 \
      --agent-listen 127.0.0.1:8443 --agent-public-url https://127.0.0.1:8443
  '
  sudo python3 scripts/check-first-boot.py --version 1.1.0 --console-port 8080
)
```

To rebind an appliance IP on-site without database migrations (preserving the root CA trust anchor and rewriting `server.yaml`, `builtin-agent.json`, `cors.origins`, and `install-state.json`):

```bash
sudo honeynet-server activate --node-ip 192.0.2.10 --config /etc/honeynet/server.yaml --restart
```

**2. Verify your first captured event**: Once `check-first-boot.py` prints `PASS`, [verify the CA fingerprint and trust only the public CA certificate](docs/guide.md#证书与登录) (`/var/lib/honeynet/pki/ca.crt`). Sign in at `https://127.0.0.1:8080`, browse to `http://127.0.0.1:18080/`, and inspect the captured hit under **威胁分析 → 原始日志** (Threat Analysis → Raw Logs).

### Cross-Platform Nodes and Segmented Networks

When you register a node under **蜜罐与防御 → Agent 节点 → 增加节点** (Honeypots & Defense → Agent Nodes → Add Node) and select its role (`full`, `edge_lite`, or `sandbox`), Server generates platform-specific enrollment commands pinned to the gateway CA SHA-256 fingerprint and pre-populated with the [network domain's](docs/guide.md#网络域与多平台节点) proxy or relay endpoints (co-located Agent units isolate `server.yaml` via `InaccessiblePaths=-/etc/honeynet/server.yaml`; see [Connecting Remote Nodes](docs/guide.md#接入远程节点)):

- **Linux (`systemd`) / macOS (`launchd`) / Windows Service**: Standalone packages enroll via `scripts/install-agent.sh` (supports `--role full|edge_lite|sandbox`; `edge_lite` installs `honeynet-edge-agent.service` under `User=honeynet-edge` with `/etc/honeynet-edge/agent.json` and skips the 104 MiB template pack), `scripts/install-agent-darwin.sh`, and Administrator PowerShell `scripts/install-agent.ps1` (`-Role`).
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

Prepare MySQL 8 on a fresh Windows host with TLS 1.3 support and open PowerShell as Administrator. Place your source-built `honeynet-server-1.1.0-windows-amd64.zip` alongside its `.zip.sha256` file, verify the digest via `Get-FileHash -Algorithm SHA256` before extracting, and follow the [Windows installation guide](docs/guide.md#windows-安装). `install-server.ps1` enforces an 8-phase `install-state.json` ledger, `SHA256SUMS` verification, pre-upgrade migration/backup gates (including `vault\master.key`), and `honeynet-agent-guard.exe` staging. For a local trial, run `.\scripts\install-server.ps1` with loopback addresses, `-ConsoleTLS`, and `-LocalBuiltin`.

### Upgrades and Recovery

1. **Mandatory Pre-Upgrade Backup & Migration Prechecks**: Both `install-server.sh` and `install-server.ps1` run fail-closed migration prechecks (`scripts/check-migration.sh`) and verify a full MySQL + PKI + `vault/master.key` snapshot before stopping services or staging binaries ([Back up and test recovery](docs/guide.md#备份与迁移)). **Preserve `vault/master.key` in backups — losing it renders stored `.hnv` objects undecryptable.** Back up ClickHouse separately when enabled and verify `003` columns via `scripts/check-migration.sh clickhouse`.
2. **Upgrade Server Before Agents**: Preserve your existing installation flags when upgrading Server, then update standalone Agents. Linux nodes support Ed25519-signed [staged remote rollouts](docs/guide.md#agent-灰度升级) supervised by `agent-guard`; Windows and macOS nodes upgrade via offline packages, and container nodes roll forward by image replacement.
3. **Verify Receipts & Downgrade Boundaries**: Confirm live versions, configuration/edge/response receipts, rule digests, `/metrics`, and queue drain health. Restoring binaries does not reverse schema migrations — review [downgrade compatibility checks](docs/guide.md#退回旧版本) before rolling back.

### Development and Verification

Run from the repository root with Go `1.26.12`, Node.js `22.19.0+`, npm, Python `3.8+` (`3.11+` recommended for integration suites), and GNU Make. SQLite-backed unit tests require CGO and a C compiler.

```bash
npm --prefix web ci --ignore-scripts
make test
make release-server VERSION=1.1.0 TARGET_OS=linux TARGET_ARCH=amd64
make release-agents VERSION=1.1.0
```

Release archives and `.sha256` files are emitted to `dist/`. See [Development and verification](docs/guide.md#开发与验证) (including `make test-agent-cross` and `make test-release`) and [Contributing](CONTRIBUTING.md) for full validation workflows.

---

## License and Security

- **Noncommercial License & Commercial Use Prohibition**: Original Honeynet source code is licensed under the [PolyForm Noncommercial License 1.0.0](LICENSE) for noncommercial research, education, charitable, public-research, and government uses permitted by its terms; **commercial use is strictly prohibited without prior written authorization from Ta0ing** (including commercial deployment, paid hosting/SaaS, resale, or integration into commercial products). Any redistribution of copies or derivative works must include the license terms (or their canonical URL) and retain `Required Notice: Copyright 2026 Ta0ing`. Third-party components are governed by [their respective notices](THIRD_PARTY_NOTICES.md); verify redistribution rights for each [passive detection rule](THIRD_PARTY_NOTICES.md#passive-detection-rules) prior to repackaging.
- **Data Handling & Private Vulnerability Reporting**: UI display redaction never alters raw payloads stored on disk. Restrict access to databases, `vault/master.key`, WAL dead-letter queues, logs, and backups, and never execute captured commands or open untrusted attachments on host systems. Open [GitHub Issues](https://github.com/Ta0ing/Honeynet/issues) for general questions, and report suspected vulnerabilities privately under our [Security Policy](SECURITY.md) without disclosing live captures, configs, or credentials.
