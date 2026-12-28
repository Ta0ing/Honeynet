# Honeynet

[简体中文](README.md) · [繁體中文](README.zh-TW.md) · **English**

Lightweight active deception and honeynet defense platform — single Pure-Go binary, 10 platform Agents, and 125 runnable honeypots uniting traffic steering, dark-IP redirection, 4-stage convergence, and forensic reporting.

[Download v1.1.0](https://github.com/Ta0ing/Honeynet/releases/tag/v1.1.0) · [Live Demo](#live-demo) · [Core Capabilities](#core-capabilities) · [Visual Tour](#visual-tour) · [Documentation](#documentation) · [License & Security](#license-and-security)

> [PolyForm Noncommercial License 1.0.0](LICENSE) — **Commercial use prohibited without written authorization**; authorized defensive & noncommercial use only.

![Honeynet Console Overview](docs/screenshots/overview.png)
<sub>**Global Operations Overview** — High-risk alerts, attack trends, steering posture, and node health in one view.</sub>

## Core Capabilities

- **Active Traffic Steering & Dark-IP Redirection**: L7 WAF source traction, L3/L2 unused-IP migration, Pure-Go MP-BGP `/32`·`/128` sinkholing, and zero-footprint `edge_lite` L4 projection.
- **125 Runnable Services & Authentic Portals**: 67 production-captured multi-asset Web portals, 22 pure-Go cloud-native/enterprise/AI/SSL-VPN personas, 6 scenario blueprints, 9 host personas, `WebBundle` cloning, and full-stack anti-fingerprinting.
- **Attack Episodes, Credentials & Canary Tracing**: 4-stage convergence (85 built-in rules + 53 portable YARA + MITRE v15), role-redacted credentials, `HNVAULT1` armored vault, and 12 decoys including inert `.docx`.
- **Pure-Go Report Center**: Zero-LLM `HTML / DOCX / PDF / XLSX` periodic reports with domain scoping, period deltas, and scheduled desensitized delivery.
- **Zero-Dependency Binary & 10 Platforms**: `CGO_ENABLED=0` static builds across 10 Linux / macOS / Windows targets plus Docker, with `one-click-deploy.sh`.
- **Fail-Closed Safety & Default-Off AI/MCP**: Dual-side `ProtectedSet` lock (`409`), zero unauthorized scanning, `edge_lite` capability drop; AI & MCP default off with human `confirm: true` gating.

## Visual Tour

All `16:10 @2x` screenshots are captured from an isolated lab using RFC 5737 / RFC 3849 / RFC 1918 addresses and sanitized data. *(Console UI is localized in Simplified Chinese.)*

### Traffic Steering & Network Domains

| | |
| :---: | :---: |
| ![WAF Source Traction](docs/screenshots/steering-waf.png)<br><sub>**WAF Source Traction** — Connectors, leases & Kill-Switch</sub> | ![WAF Integration Snippets](docs/screenshots/steering-waf-snippets.png)<br><sub>**WAF Snippets** — HMAC signing & fail-open bypass</sub> |
| ![Dark-IP Migration](docs/screenshots/steering-darkip.png)<br><sub>**Dark-IP Migration** — Zero-scan candidates & catch-all</sub> | ![Multi-Vendor PBR Scripts](docs/screenshots/steering-pbr-commands.png)<br><sub>**PBR Scripts** — Apply/rollback commands & digests</sub> |
| ![BGP Sinkhole Peers](docs/screenshots/steering-bgp.png)<br><sub>**BGP `/32` Sinkhole** — Sessions, prefixes & withdraw-all</sub> | ![Network Domains](docs/screenshots/network-domains.png)<br><sub>**Network Domains** — Isolated subnets & protected IPs</sub> |
| ![Coverage Scopes](docs/screenshots/coverage-scopes.png)<br><sub>**Coverage Scopes** — Per-domain IP binding checks</sub> | ![Agent Health](docs/screenshots/agent-health.png)<br><sub>**Node Health** — NIC receipts, queue depth & latency</sub> |

### Honeypot Matrix, Decoys & Web Portals

| | |
| :---: | :---: |
| ![Node Onboarding](docs/screenshots/node-onboarding.png)<br><sub>**Node Onboarding** — One-time mTLS & proxy commands</sub> | ![Honeypot Service Matrix](docs/screenshots/pots-matrix.png)<br><sub>**125-Service Matrix** — Capabilities & 6 scenario blueprints</sub> |
| ![Instance Configuration](docs/screenshots/instances.png)<br><sub>**Instance Config** — Bindings, TLS profiles & receipts</sub> | ![Host Personas](docs/screenshots/host-personas.png)<br><sub>**Host Personas** — 9 profiles & coherence checks</sub> |
| ![Decoy Management](docs/screenshots/decoys.png)<br><sub>**Decoy Management** — 12 lock-free decoys & `.docx`</sub> | ![Canary Causal Graph](docs/screenshots/canary-causal-graph.png)<br><sub>**Canary Graph** — Source node to honeypot lineage</sub> |
| ![Web Service Preview](docs/screenshots/service-preview.png)<br><sub>**Service Preview** — Sandboxed view & YAML cloning</sub> | ![YAML Template Studio](docs/screenshots/templates.png)<br><sub>**YAML Studio** — Two-pane live sandboxed preview</sub> |
| ![Web Persona Portal](docs/screenshots/web-persona-portal.png)<br><sub>**Web Portals** — 67 captured sites & raw headers</sub> | ![Passive Scan Awareness](docs/screenshots/scan-awareness.png)<br><sub>**Scan Awareness** — Zero-port SYN/UDP sweep sensing</sub> |

### Threat Analysis, Attack Episodes & Forensics

| | |
| :---: | :---: |
| ![Alerts & Incidents](docs/screenshots/alerts-incidents.png)<br><sub>**Alerts & Cases** — MITRE v15 matrix & chain hits</sub> | ![Attack Episodes](docs/screenshots/attack-episodes.png)<br><sub>**Attack Episodes** — 5-stage funnel & hero drawer</sub> |
| ![Attack Event Stream](docs/screenshots/attack-events.png)<br><sub>**Raw Events** — Filter by domain, path & payload</sub> | ![Captured Credentials](docs/screenshots/credentials.png)<br><sub>**Credentials** — Weak passwords & role redaction</sub> |
| ![Payload Evidence](docs/screenshots/event-evidence.png)<br><sub>**Payload Evidence** — Raw bytes, proofs & audit log</sub> | ![Artifact Vault](docs/screenshots/artifact-vault.png)<br><sub>**Artifact Vault** — Deduped payloads & `Ring-PCAP`</sub> |
| ![Interaction Timeline](docs/screenshots/interaction-timeline.png)<br><sub>**Interaction Replay** — 64-step chat & terminal log</sub> | ![Attack Sources](docs/screenshots/attack-sources.png)<br><sub>**Source Profiles** — Cross-domain & service footprint</sub> |

### Report Center & Live Posture Monitor

| | |
| :---: | :---: |
| ![Report Center](docs/screenshots/reports.png)<br><sub>**Report Center** — 4-format export, deltas & schedules</sub> | ![Pi Operations Briefing](docs/screenshots/pi-review.png)<br><sub>**Shift Briefing** — Zero-LLM snapshot & follow-ups</sub> |

![Real-Time Security Monitor](docs/screenshots/monitor.png)
<sub>**SOC Live Monitor** — Real-time capture velocity, domain heat, and node readiness wallboard.</sub>

## Live Demo

| Item | Value |
| --- | --- |
| Console URL | [https://47.96.80.162/login](https://47.96.80.162/login) (`v1.1.0`, Ubuntu 24.04.4 + MySQL 8.0.46) |
| Username | `admin` |
| Password | `72af62f5283bb6a94effe69b4e3be7fc565677a5989a3422` |

> Evaluation only. Do not connect production assets, upload sensitive data, or change the password; demo state resets periodically.

## Documentation

| Guide | Overview |
| --- | --- |
| [Install Guide (ZH)](docs/软件安装指南.md) | Linux one-click deploy, flags, 8-phase ledger, backup verification & uninstall |
| [User Manual (ZH)](docs/用户手册.md) | Console pages, RBAC, Report Center, workflows & FAQ |
| [Product Whitepaper (ZH)](docs/产品白皮书.md) | 3-plane architecture, anti-fingerprinting, convergence, invariants & SLOs |
| [Operator & Dev Guide (ZH)](docs/guide.md) | Platform matrix, `relay`/`edge_lite`, Windows, ClickHouse, HA, upgrades & builds |
| [Changelog](CHANGELOG.md) | `v1.1.0` and historical release notes |
| [Security Policy](SECURITY.md) | Private vulnerability reporting and handling |
| [Contributing](CONTRIBUTING.md) | Development workflow, tests & conventions |

## Quick Start

- Download the archive and `.sha256` checksum for your target from [Releases v1.1.0](https://github.com/Ta0ing/Honeynet/releases/tag/v1.1.0) (Windows / standalone Agents: see the [Install Guide (ZH)](docs/软件安装指南.md)).
- On a fresh Linux host, verify checksums, extract, and run `sudo ./scripts/one-click-deploy.sh` (details in the [Install Guide (ZH)](docs/软件安装指南.md)).
- To trial event delivery, backpressure, and rollback without installing services, run the [isolated demo](docs/isolated-demo.md).
- For `activate --node-ip`, Zero-PKI `relay`, Windows setup, and source builds, see the [Operator & Dev Guide (ZH)](docs/guide.md).

## License and Security

- **Noncommercial License**: Original Honeynet code is licensed under [PolyForm Noncommercial License 1.0.0](LICENSE) — **commercial use is strictly prohibited without prior written authorization from Ta0ing**. Redistributions must retain `Required Notice: Copyright 2026 Ta0ing`; third-party components follow [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
- **Safety & Reporting**: Run only on networks you own or have explicit authorization to defend. Use [GitHub Issues](https://github.com/Ta0ing/Honeynet/issues) for general questions and [SECURITY.md](SECURITY.md) for private vulnerability reports.
