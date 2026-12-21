# Honeynet

[简体中文](README.md) · [繁體中文](README.zh-TW.md) · **English**

Honeynet is a deception platform for Linux, macOS (Darwin) and Windows. Deploy honeypots, decoys and traffic steering on authorized hosts, trace alerts by network domain and provenance (direct hit, WAF traction, or dark-IP migration), and check which addresses have active listeners and which nodes still have events to send.

[Download v0.28.2](https://github.com/Ta0ing/Honeynet/releases/tag/v0.28.2) · [Try it on Linux](#try-it-on-linux) · [Windows setup](#windows-setup) · [Upgrades and recovery](#upgrades-and-recovery) · [Operator guide](docs/guide.md) · [Changelog](CHANGELOG.md)

**v0.28.2 is available.** The guide, changelog and archived docs still show the pre-release status. Check the release page for the published version. The console, guide and bundled README are in Simplified Chinese. Translations on `master` may differ from your package version.

> Use Honeynet only in environments you own or have explicit permission to protect, subject to the [noncommercial license](LICENSE). Isolate management traffic from honeypot traffic. Events can contain raw requests and appear unredacted by default. Review [access controls and redaction](docs/guide.md#规则与敏感数据) before deployment.

## Console tour

![Honeynet dashboard in an isolated environment showing pending alerts, event distribution and coverage checks](docs/screenshots/overview.png)

## From deployment to investigation

| Task | What to check | Lab screenshot |
| --- | --- | --- |
| [Deploy a honeypot](docs/guide.md#创建蜜罐) | Choose a protocol, web resource or custom template supported by the node. Check that the node applied the configuration and started listening. | [Instance settings](docs/screenshots/instances.png) |
| [Traffic steering](docs/guide.md#流量牵引与空闲-ip-迁移) | Manage domain-scoped WAF traction (OpenResty / Nginx / SafeLine) and dark-IP migration with digest-verified routing receipts and kill-switch bypass. | — |
| [Investigate an alert](docs/guide.md#值班排查) | Open the triggering event and see which services the same source visited and its ingress provenance. | [Monitoring dashboard](docs/screenshots/monitor.png) |
| [Review a session](docs/reviews/2026-12-12-honeynet-interactions.md) | See what generated each response on a web status page, in Chinese or English chat, or in a simulated SSH or Telnet session. | [Interaction timeline](docs/screenshots/interaction-timeline.png) |
| [Diagnose delivery delays](docs/guide.md#投递异常) | Compare heartbeats, pending events and acknowledgment latency to see whether the queue is draining. | [Node health](docs/screenshots/agent-health.png) |
| [Hand over a shift](docs/guide.md#pi-运营简报) | The Pi briefing shows deployment acknowledgments, model configuration and actual responses separately. Add unresolved items to [your follow-ups](docs/reviews/2026-12-12-operations-followup.md). | [Pi briefing](docs/screenshots/pi-review.png) |

[Coverage checks](docs/reviews/2026-12-12-coverage.md) compare your list of authorized addresses with listener bindings and recent heartbeats. Honeynet does not scan subnets. Verify external reachability separately.

**No AI model is required.** AI analysis, forwarding raw packets to models, web probe protection and interactive features are off by default. You can enable [interactions](docs/guide.md#交互与探测防护) per instance and simulate responses locally. The simulated terminal never runs system commands. A [dedicated model](docs/reviews/2026-12-13-model.md) marked as configured may still be unavailable.

## Choose a package

**Server** provides the console, management API and node gateway. It requires [MySQL 8](docs/guide.md#准备数据库). **Agent** listens on the node’s ports, monitors [decoys](docs/guide.md#蜜饵与被动感知) and sends events to Server. The built-in node also runs Agent as a separate service.

| Use case | Package | Linux | Windows |
| --- | --- | --- | --- |
| First installation, including a local Agent and downloads for other nodes | `honeynet-server` | amd64, arm64 | amd64, 386 |
| [Connect a standalone node](docs/guide.md#接入远程节点) without a local database | `honeynet-agent` | amd64, arm64 | amd64, 386 |

These are the v0.28.2 Linux (`.tar.gz`) and Windows (`.zip`) downloads. You can also [build](docs/guide.md#构建发布包) a Server-only package without Agent or node downloads, or standalone Linux Agents for 386, arm (ARMv7) and loong64.

[ClickHouse](docs/guide.md#配置-clickhouse) is optional for event analytics. The Linux installer deploys it by default with Docker Compose v2. On Windows, configure an external instance if needed. Without ClickHouse, MySQL stores events.

## Try it on Linux

To test event delivery and recovery without installing services, start with the [isolated demo](docs/isolated-demo.md). For an existing deployment, go to [Upgrades and recovery](#upgrades-and-recovery).

**Use a fresh, isolated Linux amd64 host.** The installer starts system services and writes to the database. The built-in Agent runs as root by default.

- Have systemd, sudo, Bash, tar, sha256sum, curl and Python 3 available (3.11+ recommended). Both curl and Python need TLS 1.3 support.
- [Create a dedicated empty MySQL 8 database](docs/guide.md#准备数据库). Allow the application account to create tables and migrate the schema.
- Download the full archive named below and its matching `.sha256` file from the [v0.28.2 release](https://github.com/Ta0ing/Honeynet/releases/tag/v0.28.2) into one empty directory. GitHub's automatic source archives omit the binaries.

This example skips ClickHouse, so you do not need Docker. The console, gateway and five initial honeypots bind only to loopback. Remote nodes cannot connect. Choose bind addresses separately for new instances. [Plan your network](docs/guide.md#规划网络) before adding remote nodes.

**Verify and install.** Run the following in an interactive Bash session in the download directory. The commands stop if verification fails. Enter the MySQL DSN when prompted. Store the initial administrator password securely when the installer displays it. The first-boot check will ask for it.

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

**Verify your first event.** When the check prints `PASS`, [verify the CA fingerprint and trust only the public CA certificate](docs/guide.md#证书与登录). On the same host, sign in at `https://127.0.0.1:8080`, then visit `http://127.0.0.1:18080/`. Find that visit under **调查 → 攻击事件** (Investigation → Attack Events).

## Windows setup

Start with a fresh host that supports TLS 1.3, prepare MySQL 8 and open PowerShell as administrator. For a full amd64 installation, download `honeynet-server-0.28.2-windows-amd64.zip` and its matching `.zip.sha256` file.

The [Windows guide](docs/guide.md#windows-安装) uses an older example. Substitute `0.28.2` in both the archive and directory names. Verify the SHA-256 checksum with `Get-FileHash` before extracting the archive. For a local trial, run `scripts/install-server.ps1` with the guide’s loopback addresses, `-ConsoleTLS` and `-LocalBuiltin`.

## Upgrades and recovery

1. [Back up and test recovery](docs/guide.md#备份与迁移). Keep the previous packages, MySQL data, configuration, PKI, signed snapshots and node state. Back up ClickHouse separately if enabled. Run migration prechecks on existing databases. Stop on `BLOCK`.
2. Keep the existing installation mode. Upgrade Server first, then standalone Agents. [Remote staged rollouts](docs/guide.md#agent-灰度升级) are Linux-only. Use offline packages on Windows. Existing nodes need the updated Agent for the v0.28.2 fixes to event delivery, queue recovery and listener shutdown.
3. Verify running versions, configuration acknowledgments, rules, listeners and event delivery. Restoring files does not reverse database migrations. [Check compatibility before downgrading](docs/guide.md#退回旧版本).

## Development and testing

Run these commands from the repository root with Go 1.26.12, Node.js 22.19.0 or later, npm, Python 3.8+ and GNU Make. SQLite tests require CGO and a C compiler.

```bash
npm --prefix web ci --ignore-scripts
make test
make release-server VERSION=0.28.2-dev TARGET_OS=linux TARGET_ARCH=amd64
```

The development package appears in `dist/`. See [Development and verification](docs/guide.md#开发与验证) and [Contributing](CONTRIBUTING.md).

## License and support

Original Honeynet code is available for purposes permitted by the [PolyForm Noncommercial License 1.0.0](LICENSE). When distributing copies, include the terms or their URL and retain the `Required Notice`. [Third-party terms](THIRD_PARTY_NOTICES.md) apply separately. Verify redistribution rights for each [passive detection rule](THIRD_PARTY_NOTICES.md#passive-detection-rules).

Display redaction leaves stored events intact. Restrict access to databases, logs and backups. Never run captured commands or open suspicious attachments. Use [Issues](https://github.com/Ta0ing/Honeynet/issues) for general questions and the [security policy](SECURITY.md) to report vulnerabilities privately. Keep real events, configuration and credentials out of public reports.
