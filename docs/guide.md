# Honeynet 操作手册

适用于 v1.1.0（可通过源码构建生成全套发行包）。[返回首页](../README.md) · [软件安装指南](软件安装指南.md) · [用户手册](用户手册.md) · [产品白皮书](产品白皮书.md) · [版本变更](../CHANGELOG.md) · [安全政策](../SECURITY.md)

| 目标 | 从这里开始 |
| --- | --- |
| 面向新装环境一键部署或查用户操作 | [软件安装指南](软件安装指南.md) · [用户手册](用户手册.md) · [产品白皮书](产品白皮书.md) |
| 用合成数据验证事件投递和回滚 | [隔离演示与排障](isolated-demo.md) · [贡献指南](../CONTRIBUTING.md) |
| 在空白主机上试运行 | [准备数据库](#准备数据库) → [Linux 单机试运行](#linux-单机试运行) 或 [Windows 安装](#windows-安装) → [证书与登录](#证书与登录) |
| 部署多节点与边缘投射环境 | [规划网络](#规划网络) → [网络域与多平台节点](#网络域与多平台节点) → [接入远程节点](#接入远程节点) |
| 部署诱捕、克隆门户与主动响应 | [创建蜜罐](#创建蜜罐) → [流量牵引与空闲 IP 迁移](#流量牵引与空闲-ip-迁移) → [交互与探测防护](#交互与探测防护) |
| 调查攻击事件、画像与交接 | [值班排查](#值班排查) · [投递异常](#投递异常) · [Pi 运营简报](#pi-运营简报) · [通知与处置](#通知与处置) |
| 维护、可观测与 MCP 治理 | [配置 ClickHouse](#配置-clickhouse) · [检测与证据](#检测与证据) · [升级与恢复](#升级与恢复) · [开发与验证](#开发与验证) |

## 安装前的选择

Server 提供 Web 控制台、管理 API、Prometheus `/metrics` 指标端点、分段 WAL 摄取流水线、日志降噪与关联引擎、`HNVAULT1` 加密样本库、纯 Go `WebBundle` 门户克隆器、受控 MCP 网关与 mTLS 节点网关。Agent 支持 `full` / `edge_lite` / `sandbox` 三态运行角色。本机内置节点与远程节点使用相同的控制协议。安装 Agent 无需数据库或 Docker。

| 组件 | 可构建目标 | 交付内容 |
| --- | --- | --- |
| Server 全量包 | Linux amd64、arm64，Windows 386、amd64 | Server、控制台、规则、同机 Agent、Web 资源和 10 平台节点下载文件 |
| Server-only 包 | 同上 | 管理端、控制台、规则与安装资源，省略 Agent 和节点下载文件 |
| 独立 Agent 包 | Linux 386、amd64、arm、arm64、loong64，macOS amd64、arm64，Windows 386、amd64、arm64 | 节点程序、Web 资源和服务安装脚本（含 `honeynet-edge-agent.service`），Linux 与 macOS 另含守护器 `honeynet-agent-guard` |

v1.1.0 可通过[开发与验证](#开发与验证)中的源码构建指令生成各平台安装包（发行归档以发行页实际提供的附件为准）。Linux 与 macOS 包为 `.tar.gz`，Windows 包为 `.zip`，包内均嵌入 `VERSION` 与 `SHA256SUMS`。校验文件名为完整包名追加 `.sha256`（并附汇总 `SHA256SUMS`），校验失败时停止安装，重新核对版本、平台和下载来源。

### 准备数据库

所有部署都需要 MySQL 8。由数据库管理员创建专用库及账号，限定允许连接的主机和库范围。Server 首次启动和升级会自动建表及迁移结构（包含 `attack_episodes`、`attacker_dossiers`、`web_bundles`、`response_leases`、`response_policies`、`action_proposals`、`delegation_tokens` 与 HA 租约表），单纯的读写权限不足。可用以下语句创建空库。

```sql
CREATE DATABASE honeynet CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
```

连接串使用 Go MySQL 驱动格式。例如 `<用户>:<口令>@tcp(<数据库主机>:3306)/honeynet?charset=utf8mb4&parseTime=true`。替换所有尖括号占位符。通过受保护的输入或运行环境提供完整连接串，避免写入终端历史、构建日志和工单。

MySQL 保存账号、节点、实例、规则、告警、处置、攻击事件与攻击者画像、HA 租约与系统设置。未启用 ClickHouse 时，MySQL 还保存事件。启用后，Server 将事件批量写入 ClickHouse，业务记录与状态表仍保存在 MySQL。

### 规划网络

| 用途 | 默认端口 | 规划要点 |
| --- | --- | --- |
| 控制台、管理 API 与 `/metrics` | TCP 8080 | `--listen` 决定监听地址，`--public-url` 决定访问和下载地址。默认 HTTP，跨主机访问时请启用可信 HTTPS。`/metrics` 默认仅放行直接回环访问，远程抓取须配置 `observability.metrics_token`。 |
| 节点网关与隧道桥接 | TCP 8443 | `--agent-listen` 决定监听地址，`--agent-public-url` 必须使用 HTTPS。Agent 主动连接，使用独立的 TLS 1.3 mTLS 网关（支持 `Upgrade: honeynet-tunnel-v1` 桥接）。 |
| 蜜罐与沙箱服务 | 每个实例独立设置 | Agent 直接监听指定的 TCP 或 UDP 端口（`sandbox` 角色可另配置 `--sandbox-listen` 接收 `edge_lite` 直连隧道）。选择已授权的地址，避开真实系统服务。 |
| ClickHouse | TCP 8123、9000 | 随包部署时两个端口默认仅绑定本机地址，供管理端访问。 |

[下方示例](#linux-单机试运行)将两个管理端口都限制到 `127.0.0.1`，远程节点无法接入。分布式安装请提前选好管理网地址和证书名称。节点需要能访问下载地址和网关。控制台可经反向代理提供 HTTPS，网关仍独立验证节点身份。

IPv6 监听地址写作 `[::]:8443`，URL 写作 `https://[2001:db8::10]:8443`。实例的 `config.bind` 使用地址本身，例如 `::1`。通配地址可能覆盖多个接口，保存前检查实际监听范围。

### Linux 安装选项

全量包使用 systemd。正常启动与验收需要 curl，首页脚本另用 Bash、Python 3 和 `sha256sum`。安装器以 root 执行，Server 服务运行在 `honeynet` 低权限账号下（`ProtectSystem=strict` 且仅对 `/var/lib/honeynet` 可写）。内置 Agent 默认以 root 运行，可绑定低端口。

`scripts/install-server.sh` 固化了 **8 阶段幂等状态机账本**（`/var/lib/honeynet/install-state.json`，`0600` 权限）：`verify-archive` → `preflight` → `pre-upgrade-check` → `pre-upgrade-backup` → `clickhouse-runtime` → `stage-files` → `converge-services` → `post-boot-verify`。全新 Linux 主机推荐使用 `scripts/one-click-deploy.sh`（自动初始化数据库、探测空闲端口、校验端口冲突与 MySQL 认证探针并默认启用 `honeynet-backup.timer` 与每周日 `honeynet-verify-backup.timer`）；安全卸载支持 `scripts/uninstall-server.sh`（`--help` / `--dry-run` / `--purge-data` / `--yes`）。同机部署的 Agent 单元保留 `ReadWritePaths=/etc/honeynet` 以保障原子 `os.Rename`，并叠加 `InaccessiblePaths=-/etc/honeynet/server.yaml` 阻断读取或覆盖服务端主配置。

- **单机试运行**时，按[Linux 单机试运行](#linux-单机试运行)校验、解压、安装和验收。`--local-builtin` 只影响首次创建的五个实例。它们监听 `127.0.0.1` 上的 HTTP 18080、SSH 18022、Telnet 18023、MySQL 21306 和 Redis 24379。后续新建实例仍需自己选择绑定地址。
- 需要**单独部署管理端**时，在全量包安装命令中加 `--server-only`，保留下载资源并跳过本机 Agent。精简的 Server-only 包会自动跳过本机 Agent。若主机已有独立 Agent，请保留其服务与状态目录。
- **本机直接提供蜜罐**时，注意端口冲突。省略 `--local-builtin` 时，新建的五个实例使用原服务端口 80、22、23、3306 和 6379，默认绑定 `0.0.0.0`。同机 SSH、MySQL 等服务可能已占用这些端口。请先排查冲突及暴露范围。
- **ClickHouse 部署模式（`--clickhouse-mode`）**：支持 `--clickhouse-mode auto|native|docker|skip`（默认 `auto`）。`auto` 优先检测宿主机已安装的原生 `clickhouse-server` / `clickhouse-client`（免 Docker），若不存在再检测 Docker Engine 与 Compose v2；无分析库需求或使用自管兼容模式时可指定 `--clickhouse-mode skip`（兼容旧参数 `--skip-clickhouse`）。此参数只跳过安装器的部署步骤，已有 `analytics.yaml` 配置仍会生效。
- **状态目录与就绪窗口**：安装器会自动创建 `honeynet:honeynet` `0700` 属主的 `/var/lib/honeynet/{vault,ingest-wal,web-bundles}` 并写入 `/etc/honeynet/server.yaml`。第 7 阶段默认要求控制台与网关 `/healthz` **连续 `20s` 无抖动就绪**（可通过环境变量 `HONEYNET_READY_STABLE_SECONDS` 调整测试窗口）；第 8 阶段在匹配条件时自动调用 `scripts/check-first-boot.py`（可通过 `HONEYNET_SKIP_FIRST_BOOT_CHECK=1` 跳过，或通过 `HONEYNET_FIRST_BOOT_BASELINE` 传入升级基线）。
- 需要**分步安装**时，加 `--no-start` 可暂不启动应用服务，数据库准备与检查步骤仍可能运行。升级已有主机时还需按[升级与恢复](#升级与恢复)处理数据和服务状态。

以下是新建独立管理端的示例。在校验过的全量包目录运行，按提示输入 MySQL 连接串和管理网 IPv4 地址。示例使用 `--clickhouse-mode auto` 优先接入原生 ClickHouse（若无则回落 Docker），并允许该地址上的控制台和网关接入。应通过网络策略限制访问范围。

```bash
sudo bash -c '
  set -eu
  read -r -p "管理网 IPv4 " management_ip
  test -n "$management_ip"
  read -r -s -p "MySQL DSN " HONEYPOT_DATABASE_DSN
  echo
  export HONEYPOT_DATABASE_DSN
  exec ./scripts/install-server.sh --server-only --clickhouse-mode auto --console-tls \
    --listen "$management_ip:8080" --public-url "https://$management_ip:8080" \
    --agent-listen "$management_ip:8443" --agent-public-url "https://$management_ip:8443"
'
```

| Linux 路径 | 作用 |
| --- | --- |
| `/opt/honeynet` | 管理端程序、控制台、规则、下载资源和内置 Agent 程序 |
| `/etc/honeynet/server.yaml` | 管理端配置，首次安装写入，升级时保留 |
| `/etc/honeynet/builtin-agent.json` | 本机内置节点配置，独立节点使用 `/etc/honeynet/agent.json`（`edge_lite` 使用 `/etc/honeynet-edge/agent.json`） |
| `/var/lib/honeynet/pki` | 节点 CA、证书、升级签名材料和已签名的版本快照 |
| `/var/lib/honeynet/vault` | `HNVAULT1` 加密样本与 `Ring-PCAP` 内容寻址保险柜（含关键解密密钥 `master.key`） |
| `/var/lib/honeynet/ingest-wal` | Server 异步事件预写日志（WAL）与确定性分片游标目录 |
| `/var/lib/honeynet/web-bundles` | 纯 Go `WebBundle` 门户克隆 `.tar.zst` 资产包存储目录 |
| `/var/lib/honeynet/install-state.json` | 8 阶段幂等安装/升级状态账本（`0600`） |
| `/var/lib/honeynet-agent` | 节点身份、分段事件队列、监听配置版本、`web-bundles` 缓存与诱饵状态 |

#### 服务端关键配置项（`server.yaml` 与环境变量）

完整样例见 `configs/server.example.yaml`。`vault.dir`、`ingest.wal_dir` 与 `web_bundles.dir` 在未显式配置时，若 `agent.pki_dir` 末尾为 `pki` 则自动解析至其同级目录（如 `/var/lib/honeynet/{vault,ingest-wal,web-bundles}`），保障 `ProtectSystem=strict` 下权限兼容；开发模式默认回落至 `data/*`。

| 配置段 / YAML 键 | 对应环境变量 | 默认值与行为说明 |
| --- | --- | --- |
| `server.id` | `HONEYPOT_SERVER_ID` | 多副本 HA 实例唯一标识；留空则自动生成瞬态 UUID 并写入 `server_instances`。 |
| `observability.metrics_token` | `HONEYPOT_METRICS_TOKEN` | Prometheus `GET /metrics` 访问令牌。直接回环连接（忽略 `X-Forwarded-For`）免密放行；非回环访问未设令牌时闭锁返回 `403`，已设令牌时须携带 `Authorization: Bearer <token>`（错误返回 `401`）。 |
| `vault.dir` / `vault.quota_bytes` | `HONEYPOT_VAULT_DIR` / `HONEYPOT_VAULT_QUOTA_BYTES` | `HNVAULT1` 样本与 PCAP 保险柜目录与配额（默认 `10 GiB` = `10737418240`）。配合挂载分区 `>=10%` 空闲率硬熔断，超限返回 `507 VAULT_QUOTA_EXCEEDED`。 |
| `ingest.wal_dir` / `ingest.wal_max_bytes` | `HONEYPOT_WAL_DIR` / `HONEYPOT_WAL_MAX_BYTES` | Server 有界分段磁盘 WAL 目录与总容量上限（默认 `512 MiB` = `536870912`）。未消费积压达 `85%` 时返回 `HTTP 429 WAL_BACKPRESSURE` 与 `Retry-After: 5`。 |
| `web_bundles.dir` | `HONEYPOT_WEB_BUNDLES_DIR` | 纯 Go 克隆 `WebBundle` `.tar.zst` 归档目录。 |
| `ai.mcp_enabled` | `HONEYPOT_AI_MCP_ENABLED` | 是否开启原生 MCP JSON-RPC 2.0 接口 `POST /api/v1/mcp`（**默认 `false`**，未启用时返回 `403 MCP_DISABLED`）。 |

#### Prometheus 自观测（`/metrics`）与报告管理中心（`/reports`）

Server 在控制台端口暴露零外部 SDK 的原生 OpenMetrics 文本接口 `GET /metrics`（导出 **24 项指标族**，配套可直接导入的 Grafana 看板 `deploy/grafana/honeynet-overview.json` 与 Prometheus 告警规则单测 `deploy/prometheus/honeynet-alerts.test.yml`），采集前自动刷新实时指标，核心家族包括：

- **摄取与队列**：`honeynet_ingest_wal_used_bytes`、`honeynet_ingest_wal_capacity_bytes`、`honeynet_ingest_ack_latency_seconds`（直方图）、`honeynet_node_throttled_events_total`、`honeynet_agent_queued_events`。
- **存储与保险柜**：`honeynet_clickhouse_batch_size`、`honeynet_clickhouse_flush_errors_total`、`honeynet_vault_used_bytes`、`honeynet_vault_quota_bytes`。
- **欺骗与收敛**：`honeynet_episodes_active{stage=...}`、`honeynet_signal_convergence_ratio`、`honeynet_bgp_peers_state{state=...}`、`honeynet_bgp_announced_prefixes`、`honeynet_darkip_leases_active`、`honeynet_response_leases_active{action=...}`。
- **备份、证书与运行健康**：数据库连接池、证书剩余天数、离线节点、RSS 与备份/校验状态（读取 `/var/lib/honeynet/backup-status.json` 与 `/var/lib/honeynet/verify-status.json`）等共计 24 项指标族。

控制台「**威胁分析 → 报告管理**」（`/reports`）提供纯 Go 报告引擎（零 LLM 强制依赖）：支持 `日报`/`周报`/`月报`/`季报`/`年报` 与自定义时间窗、严格 `network_domain_id` 隔离统计、同比/环比涨跌（`deltas`）、`HTML`/`DOCX`/`PDF`/`XLSX` 四格式导出、保留策略（默认最长 `365d`、最多 `500` 份且保留各定时任务最新一份）及 `Asia/Shanghai` 定时任务——定时任务触发后可通过配置的非 SOAR 告警通道（`channel_ids`）自动推送**脱敏**管理摘要与 `/reports` 控制台链接（含单次 2 分钟重试；定时任务强制 `include_sensitive=false`）。

#### 一体机现场 IP 重绑（`honeynet-server activate`）

针对预装一体机或 OVA 交付场景，可使用 `activate` 子命令在现场无迁移重绑管理 IP 与服务器证书 SAN（获取排他 `activate.lock`，保持既有 `ca.crt` / `ca.key` 信任锚完全不变，不触发任何数据库结构迁移）：

```bash
sudo honeynet-server activate --node-ip 192.0.2.10 \
  [--config /etc/honeynet/server.yaml] \
  [--builtin-agent-config /etc/honeynet/builtin-agent.json] \
  [--public-url https://192.0.2.10:8080] \
  [--agent-public-url https://192.0.2.10:8443] \
  [--restart] [--verify-timeout 20s]
```

- 原子重写 `server.yaml` 中的 `server.public_url`、`agent.public_url`、`agent.tls_names` 与匹配的 `cors.origins`，同步更新 `builtin-agent.json` 与 `/var/lib/honeynet/install-state.json` 的 `node_ip`。
- 若配置了外部控制台证书（`server.tls_cert_file` / `tls_key_file`），对自签/托管证书按需更新或在外部 CA 证书场景给出显式告警提示。
- 传入 `--restart` 时先优雅排空本地摄取 WAL、重启服务并在 `--verify-timeout` 内等待控制台与网关通过连续 `20s` 健康门禁。

#### 多副本无中间件高可用（MySQL 8 HA 接缝）

多个 `honeynet-server` 副本可直连同一高可用 MySQL 8 与 ClickHouse（建议为每个副本配置独立的 `server.id`）：

- **实例心跳与孤儿回收**：`server_instances` 每 `5s` 刷新存活时间戳；`nodes` 表记录 `connected_server_id` 与单调递增的 `gateway_epoch`。`AgentGateway` 仅清理归属本机或所属实例心跳超时（`>20s`）的孤儿节点，且 `markOffline` 按 `(id, connected_server_id, gateway_epoch)` 精确限定，绝不误杀已故障转移至兄弟副本的在线节点。
- **CAS 主备租约与失守自退让**：BGP Speaker 与灰度升级控制器通过 `server_leases` 执行 `15s` TTL / `5s` 续租的原子抢占；一旦数据库出错或续租失败，`TryAcquireOrRenewLease` 立即执行自退让（`setLeader(key, false)`），`reconcileDomainBGPPeers` 亦受 `IsLeader` 门控并保证状态机启停幂等，杜绝双主脑裂。
- **跨副本指令与广播同步**：蜜罐配置、Dark-IP、边缘路由、主动响应（含 `response.kill_switch`）等控制指令在目标节点驻留于其他副本时写入 `server_command_outbox`（`250ms` 轮询投递）；`Hub.Broadcast` 统一经 `console_broadcast_log` 带防环标记跨副本扇出。

### Linux 单机试运行

在全新的 Linux `amd64` 隔离主机上准备 MySQL 8 空库，确认具备 `systemd`、`sudo`、`bash`、`tar`、`sha256sum`、`curl` 与 `python3`（建议 3.11+，且支持 TLS 1.3），将全量包 `honeynet-server-1.1.0-linux-amd64.tar.gz` 及同名 `.sha256` 校验文件置于同一空目录后执行（控制台、网关与 5 个初始蜜罐均约束在 `127.0.0.1` 回环地址；请妥善保存终端首次输出的初始 `admin` 口令）：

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

自检输出 `PASS` 后，按[证书与登录](#证书与登录)仅信任 `/var/lib/honeynet/pki/ca.crt` 公有证书，登录 `https://127.0.0.1:8080` 并访问 `http://127.0.0.1:18080/`，即可在「威胁分析 → 原始日志」核对首条捕获记录。

### 证书与登录

1. 使用 `--console-tls` 时，安装器默认采用 Honeynet CA 签发的控制台证书。通过受信任的管理通道核对 CA 指纹，只把 CA **公有证书** `/var/lib/honeynet/pki/ca.crt` 导入管理员浏览器或系统信任库。私钥保留在原主机。不要跳过证书校验。
2. 使用安装时指定的 HTTPS 地址访问控制台。Linux 交互式首装会显示自动生成的初始管理员口令，默认用户名为 `admin`。妥善保管首次安装的凭据。已有用户库不会因重新安装或修改初始化字段而重置口令。
3. 管理员在「系统管理 → 账号与系统」管理账号，按任务分配管理员、运营或只读角色。重置口令会撤销该账号的旧会话。先确认有独立的恢复方式，再按[登录轮换说明](reviews/2026-12-12-credentials.md)操作。
4. 在「蜜罐与防御 → Agent 节点」确认配置、规则和心跳。单机验收通过后，可从本机浏览器打开 `http://127.0.0.1:18080/`，在「威胁分析 → 原始日志」核对测试访问。仅安装 Server 时，先接入节点再创建实例。

如果组织已提供控制台证书，在 `server` 下同时指定 `tls_cert_file` 和 `tls_key_file`，保持 `tls_enabled: true` 和对应的 HTTPS `public_url`。确保服务账号能读取文件，限制私钥访问权限，续期后重启 Server。节点网关和 HTTPS 蜜罐使用各自的证书，更新控制台证书不会替换它们。

### Windows 安装

以 Windows amd64 全量包为例。准备 MySQL 8，在管理员 PowerShell 中核对摘要后解压。通过受控环境为本次安装提供 `HONEYPOT_DATABASE_DSN`。命令使用回环地址，适用于全新单机环境。`install-server.ps1` 已内置 8 阶段 `install-state.json` 账本、`SHA256SUMS` 校验、升级前迁移检查与压缩 `mysqldump` + `state.zip`（含 `vault\master.key`）备份门禁，并会自动部署 `honeynet-agent-guard.exe`（若随包提供）。

```powershell
$archive = 'honeynet-server-1.1.0-windows-amd64.zip'
$expected = ((Get-Content -LiteralPath "$archive.sha256" -Raw).Trim() -split '\s+')[0]
if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ne $expected) {
    throw 'SHA-256 校验失败'
}
Expand-Archive -LiteralPath $archive -DestinationPath .
Set-Location -LiteralPath 'honeynet-server-1.1.0-windows-amd64'
.\scripts\install-server.ps1 -LocalBuiltin -ConsoleTLS `
    -Listen '127.0.0.1:8080' -PublicURL 'https://127.0.0.1:8080' `
    -AgentListen '127.0.0.1:8443' -AgentPublicURL 'https://127.0.0.1:8443'
Get-Service -Name HoneynetServer,HoneynetAgent
```

程序安装在 `%ProgramFiles%\Honeynet`，配置与 CA 公有证书分别位于 `%ProgramData%\Honeynet\server.yaml` 和 `%ProgramData%\Honeynet\pki\ca.crt`。可用 `-ValidateOnly` 检查安装计划，`-ServerOnly` 跳过本机 Agent。Windows 安装器不在本机部署 ClickHouse，需要时另配外部分析库。Linux 首装验收脚本依赖 systemd。

### 配置 ClickHouse

Server 默认从 `server.yaml` 同目录的 `analytics.yaml` 读取分析库设置。外部分析库可参考 `configs/analytics.example.yaml`。`HONEYPOT_ANALYTICS_CONFIG` 可指定配置文件，设置 `HONEYPOT_CLICKHOUSE_DSN` 会启用分析库。单独安装前先备份数据库和现有配置。

在 Linux 安装包根目录按需选择下列脚本。`install-clickhouse.sh` 支持 `--clickhouse-mode auto|native|docker|skip`（默认 `auto`）：原生模式使用宿主机已安装的 `clickhouse-server` + `clickhouse-client`（无需 Docker，自动在 `/etc/clickhouse-server/users.d/90-honeynet-access.xml` 为 `default` 补齐 RBAC `access_management` 权限后执行 `bootstrap.sh` 与迁移 `001`–`003`）；容器模式使用 Docker Compose v2。`install-clickhouse.sh` 已包含迁移与读写检查，单独的迁移和冒烟脚本用于后续维护。

| 操作 | 命令 |
| --- | --- |
| 自动或原生部署引擎（免 Docker） | `sudo ./scripts/install-clickhouse.sh --clickhouse-mode auto`（或 `native` / `docker`） |
| 应用表结构迁移（含 `003` 列式索引） | `sudo ./scripts/migrate-clickhouse.sh` |
| 验证读写、`schema_version >= 3` 与聚合 | `sudo ./scripts/smoke-clickhouse.sh` |
| 核对本机 HTTP 服务 | `curl --fail http://127.0.0.1:8123/ping` |
| 移除容器与项目网络，保留数据卷和配置 | `sudo ./scripts/uninstall-clickhouse.sh` |

`migrations/clickhouse/003_correlation_columns.sql`（要求 `minimumSchemaVersion = 3`）在 `security_events` 上新增提取列 `network_domain_id`、`ingress_mode`、`client_fp`、`stack_hint`、`canary_breadcrumb_id`、`artifact_sha256`、`episode_id` 及对应跳数索引，支持后端事件查询下推与单次 `GROUP BY src_ip` 来源聚合（`AggregateSourceActivity`）。

新配置在 Server 重启后读取。首次启用时会核对连接、表结构并迁移 MySQL 历史事件，迁移进度记录在 MySQL。请预留维护时间和磁盘空间。连接、校验或迁移失败会阻止 Server 正常启动。停用引擎前先规划事件数据的保留和读取方式，核对 `analytics.yaml` 及环境变量。卸载脚本不会将 ClickHouse 数据复制回 MySQL。

容器模式把 Compose 环境保存在 `/etc/honeynet/clickhouse.env`。安装后的 Linux 主机可用以下命令查看容器状态，必要时把末尾的 `ps` 换为 `logs --tail=100 clickhouse`。对外提交日志前先脱敏。

```bash
sudo docker compose --project-name honeynet-analytics \
  --env-file /etc/honeynet/clickhouse.env \
  -f /opt/honeynet/deploy/clickhouse/compose.yaml ps
```

## 接入远程节点

1. 确认管理端的控制台和网关地址从目标节点可达，名称与证书一致。使用私有 CA 的 HTTPS 控制台时，先为目标节点建立下载所需的信任。请勿复用首页的回环地址。
2. 管理员或运营人员在「蜜罐与防御 → Agent 节点 → 增加节点」创建记录并选择角色（`full`、`edge_lite` 或 `sandbox`），选择「安装」查看对应平台命令（支持 Linux、macOS Darwin、Windows 与 Docker 容器；对应接口 `GET /api/v1/nodes/:id/install-command?role=...`）。在获授权的目标主机上执行。安装内容含注册材料，只交给该节点的管理员。
3. 核对目标 OS、架构、角色、传输模式（直连、HTTP/SOCKS5 代理或中继）、多网卡信息、规则、配置修订与 `queued_events` 队列水位，再展开查看最新业务健康、投递和服务。节点在线只说明连接状态，配置仍可能等待回执。
4. 在「地址」中确认访问链接使用的主地址。节点上报本机多网卡地址，Server 也记录网关连接来源。自动模式优先选公网候选，手动选择后，心跳只更新候选。NAT 出口地址未必能访问目标监听端口。

### 网络域与多平台节点

单网段部署默认使用「默认网络域」，控制台自动折叠网络域筛选器，保持界面精简。需要隔离办公网、DMZ、工控网或重叠私网段时，可在「蜜罐与防御 → Agent 节点 → 网络域」或「蜜罐与防御 → 流量牵引 → 网络域与保护地址」新建网络域并配置：

- **网段与隔离标识**：填写 CIDR、VLAN 与 VRF。业务地址覆盖核查与多网卡绑定按 `(network_domain_id, ip)` 隔离，避免跨网段重复私网地址产生误判。
- **受保护地址与活跃资产台账**：`protected_addrs` 用于强制阻止 WAF 牵引、空闲 IP 迁移、`WebBundle` URL 克隆与主动响应占用关键业务 IP；可通过 TXT/CSV/JSON 导入最多 4096 项已知活跃资产（`known-assets:import`），确保离线候选计算不主动扫描网段。
- **中继与代理参数**：配置网络域的 `agent_public_url` 与 `proxy_url` 后，生成节点安装命令时会自动注入中继/代理参数，支持隔离 DMZ/OT 节点接入。
- **多平台节点**：支持 Linux（amd64/arm64/386/arm/loong64）、macOS Darwin（amd64/arm64，launchd）与 Windows（amd64/arm64/386）；节点展开面板展示上报网卡清单与同步回执。

### 独立安装包与边缘投射角色（`--role full|edge_lite|sandbox`）

当目标主机无法从控制台下载文件时，在可联网的受控环境下载或构建独立包，传入目标机并校验。Linux 使用 `scripts/install-agent.sh`（支持 `--role full|edge_lite|sandbox`），macOS 使用 `scripts/install-agent-darwin.sh`，Windows 使用 `scripts/install-agent.ps1`（支持 `-Role full|edge_lite|sandbox`）。离线包免去在线下载，注册和持续上报仍需连接管理端。

- **`--role full`（默认）**：运行全部 125 项可运行蜜罐服务、12 类追踪令牌诱饵模板、感知与封禁响应。
- **`--role edge_lite`（边缘零驻留 L4 投射）**：用于生产或 DMZ 边缘宿主机。安装器自动跳过 104 MiB `templates/web` 资源包，部署专用 `systemd` 单元 `honeynet-edge-agent.service`（运行账号 `User=honeynet-edge`，配置置于 `0700` `/etc/honeynet-edge/agent.json`，绝不触碰 `/etc/honeynet` 权限），进程启动时若未显式传入 `--edge-file-decoys` 即通过 `AllThreadsSyscall` 跨全线程永久剥离文件读取/属主类内核权限，仅保留 `CAP_NET_BIND_SERVICE` / `CAP_NET_ADMIN` / `CAP_NET_RAW`。通过控制台或 `POST /api/v1/nodes/:id/edge-routes` 下发 `cmd.edge.apply`（经 `BuildProtectedSet` 校验），将端口绑定或 Dark-IP TPROXY 捕获的原始 TCP/UDP 字节流经 SPIFFE mTLS 1.3 隧道（直连 `direct_sandbox` 或经 `:8443` `Upgrade: honeynet-tunnel-v1` `server_brokered`）无损投射至 `sandbox` 节点，并在事件中记录 `ingress_mode: "edge_forward"`（`edge_node_id`、`edge_route_id`、`orig_dst_port`）与原始 `JA3`/`HASSH`。
- **`--role sandbox`（隔离沙箱接收端）**：部署于隔离诱捕区。注册与证书续期时签发带 `ExtKeyUsageServerAuth` 与 `spiffe://honeynet/sandbox/<id>` 的沙箱证书，支持通过 `--sandbox-listen <host:port>` 与 `--allowed-edge-nodes <id1,id2>` 接收 `edge_lite` 投射的流量；`WebBundle` 默认缓存至 `<state-dir>/web-bundles`（或 `--web-bundle-dir`）。
- **分段追加队列（`--segmented-queue`，默认 `true`）**：Agent 默认启用追加式分段环形队列（`4 MiB × 16 = 64 MiB` 硬上限、CRC32C 帧校验、`64 B` `cursor.bin` + `acks.log`），启动时一次性迁移旧版 `pending-events.json`；确需退回旧格式时可显式传入 `--segmented-queue=false`。

- **不可变 Docker 容器节点**：通过 [`deploy/docker/Dockerfile.agent`](../deploy/docker/Dockerfile.agent) 构建镜像，挂载 `/var/lib/honeynet-agent` 状态卷并以 `--disable-self-update` 运行，适配容器编排与只读根文件系统。
- **零密钥 mTLS 透传中继与代理接入**：隔离 DMZ / VLAN / OT 网段可由同一 `honeynet-agent` 二进制启动无状态透传中继（不持有私钥/证书、不卸载 TLS），并配合 `--domain` 与 `--proxy` 完成节点注册：

```bash
# 在 DMZ 边界跳板机启动零密钥 TLS 1.3 mTLS 透传中继（支持 auto / tcp / connect 模式与源 CIDR 白名单）
honeynet-agent relay --listen 0.0.0.0:8443 --upstream 192.0.2.10:8443 --mode auto --allow-cidrs 198.51.100.0/24

# 隔离网段节点显式指定所属网络域与 HTTP(S)/SOCKS5 代理完成首次注册
honeynet-agent --config /etc/honeynet/agent.json \
  --server https://honeynet.example.invalid:8080 \
  --agent-url https://relay.example.invalid:8443 \
  --ca-sha256 "<CA_SHA256>" --node-id "<NODE_ID>" --registration-token "<TOKEN>" \
  --domain dmz-vlan10 --proxy socks5://198.51.100.2:1080
```

Linux 安装器可从下列环境变量取得注册信息，变量只应在本次安装进程中提供。管理员在解压后的独立包目录以 root 运行 `./scripts/install-agent.sh [--role ...]`。不要在内置节点所在主机上重复安装独立 Agent。

| 变量 | 应填写的值 |
| --- | --- |
| `HONEYPOT_PUBLIC_URL` | 控制台访问地址 |
| `HONEYPOT_AGENT_PUBLIC_URL` | 节点 HTTPS 网关地址 |
| `HONEYPOT_CA_SHA256` | 从可信管理通道核实的节点 CA 指纹 |
| `HONEYPOT_NODE_ID` | 本次新增节点的 ID |
| `HONEYPOT_REGISTRATION_TOKEN` | 控制台为该节点签发的注册令牌 |
| `HONEYPOT_AGENT_ROLE` | 可选节点角色：`full`（默认）、`edge_lite` 或 `sandbox` |

## 创建蜜罐

1. 进入「蜜罐与防御 → 蜜罐管理 → 创建蜜罐」，先选节点。Agent 在握手和心跳中上报 `pot.<服务代码>` 能力。若选项不可用，先检查节点角色（`edge_lite` 不承载本地蜜罐）、版本、上线情况和资源目录。
2. 选择服务、监听地址与端口。单机验证可填 `127.0.0.1`。通过本机控制台给内置节点新增静态 Web 资源或 `WebBundle` 克隆实例时，界面优先建议 20000–20099 范围内未分配的端口。保存前仍需排除其他程序占用。在「拟真与反指纹高级配置」中可按需指定 `tls_profile`（`nginx-modern`、`iis-windows`、`tomcat-java`、`appliance-legacy`）、`ssh_banner`、`server_header`、`scenario_group`（轻量场景组聚合标签）与 `stateful_sandbox`（有界写时复制状态沙箱）。
3. 可通过「主机指纹配置」一键下发 **9 套内置主机指纹配置**（除原有的 `windows-domain-server`、`linux-app-node`、`k8s-worker-node`、`edge-gateway-appliance`、`industrial-plc-gateway` 外，Wave 7 新增 `ai-gpu-inference-node`、`devsecops-cicd-bastion`、`cloud-native-control-plane` 与 `enterprise-vpn-sso-gateway`），或在「蜜罐与防御 → 蜜罐管理 → 场景蓝图」调用 **`GET /api/v1/scenarios`** 与 **`POST /api/v1/scenarios/:id/deploy`** 一键部署 **6 套多蜜罐场景蓝图**（`corp-edge-dmz`、`cloud-native-control`、`ai-inference-cluster`、`devops-cicd-bastion`、`enterprise-vpn-sso`、`ics-ot-zone`，请求体支持 `{ node_id, prefix?, network_domain_id?, auto_wire_canaries?, start? }`，事务性自动分配节点无冲突端口、打标 `scenario_group` 并在开启 `auto_wire_canaries` 时自动签发跨蜜罐追踪令牌注入支持服务如 `spring-actuator`/`etcd`/`ollama`/`prometheus`/`consul`，响应返回 `{ scenario_id, scenario_group, pots, canary_id? }` 且对 `canary_token` 脱敏不回显）。同步在「指纹一致性」核查跨协议指纹矛盾（例如同一节点混用 Windows IIS 与 Ubuntu OpenSSH）及系统内核特征与服务版本不一致（`KERNEL_TCP_STACK_OS_MISMATCH`）。失陷生产节点可通过 `POST /api/v1/nodes/:id/quarantine` 一键隔离，即时阻断伪造事件投毒并撤回敏感牵引密钥。
4. 启动实例，先看期望状态和实际状态，再看节点回执。停止、删除和修改关联模板也会推进配置版本。离线变更保持待同步，节点重连后接收最新完整清单。
5. 通过实例的实际绑定和端口核对访问，必要时核查路由、NAT 与安全策略。Web 资源的 HTTPS 证书由节点独立生成，请与管理端证书分开核验。

Agent 在状态目录的 `pot-revision.json` 保存节点 ID、已接收版本和清单摘要。相同版本可重试，旧版本或同版本不同内容会被拒绝。数据库恢复后要与节点状态比对，避免用旧目标覆盖新配置。

### 服务目录

v1.1.0 新装目录包含 **125 项全可运行服务目录条目**（67 套实采多资源 Web 服务、**22 项 100% 纯 Go 云原生 / 企业级 / AI / SSL-VPN 人格**与 36 项原生基础协议/自定义模板；Wave 15 已移除 8 项未实现占位种子，仅保留 `honeypot-templates-server/services/config.json` 中第 68 项 `router-cmcc` 预留槽位；`--role edge_lite` 节点不上报本地蜜罐）。`GET /api/v1/pot-services` 对企业人格条目额外返回 `enterprise_persona: true`、CVE 安全风险说明 `vulnerability_notes` 及类型化配置契约 `env_schema`（涵盖 `title`、`version`、`server_header`、`tls`、`ai_defense` 及部分服务支持的 `canary_host`/`canary_username`/`canary_token`）。实际选择以目标节点上报为准。下表列出原生与纯 Go 人格服务及常见事件，供查询时对照。

| 服务 | 可观察的行为 / 代表端点 | 事件示例 |
| --- | --- | --- |
| HTTP、HTTPS、自定义 Web 模板、`WebBundle` | 页面访问、模板/克隆包路由 | `web.request`、`web.credential` |
| 云原生服务模板（6 项：`k8s-apiserver`、`docker-registry`、`spring-actuator`、`nacos`、`xxl-job`、`minio-console`） | `/api` `/v2` `/actuator` `/nacos` 登录与 API 探测 | `web.request`、`web.credential` |
| 企业 AI/LLM 人格（4 项：`ollama` `:11434`、`vllm-gateway` `:8000`、`dify` `:80`、`langflow` `:7860`） | 模型枚举/拉取 `/api/pull`、推理请求 `/v1/chat/completions`、Prompt 捕获与工作流登录（覆盖 `CVE-2024-37032`、`CVE-2024-10256`、`CVE-2025-3248` 攻击面） | `web.request`、`web.credential`、`web.ai_defense` |
| 企业云原生/密钥/可观测人格（6 项：`harbor` `:80`、`etcd` `:2379`、`consul` `:8500`、`vault` `:8200`、`grafana` `:3000`、`prometheus` `:9090`） | OCI `/api/v2.0`、KV `/v3/kv/range`、Vault AppRole/Userpass/`X-Vault-Token`、数据源及 `/api/v1/targets`（覆盖 `CVE-2019-16097`、`CVE-2022-31672`、`CVE-2021-43798`、`CVE-2023-3128` 攻击面；`etcd`/`consul`/`vault`/`prometheus` 支持 Canary 钩子） | `web.request`、`web.credential` |
| 企业 MQ/DevSecOps/IAM/SSL-VPN 人格（6 项：`rabbitmq` `:15672`、`activemq` `:8161`、`sonarqube` `:9000`、`nexus` `:8081`、`keycloak` `:8080`、`fortigate-sslvpn` `:443` 默认 TLS） | AMQP 管理口、Jolokia `/api/jolokia`、代码/制品库查询、OIDC 令牌与干净态 SSL-VPN `/remote/logincheck`（覆盖 `CVE-2023-46604`、`CVE-2022-41678`、`CVE-2020-27986`、`CVE-2019-7238`、`CVE-2020-10199`、`CVE-2024-4956`、`CVE-2023-6927`、`CVE-2023-27997`、`CVE-2024-21762`、`CVE-2018-13379` 攻击面） | `web.request`、`web.credential` |
| SSH、Telnet | 会话、密钥试探与模拟命令（含 `<=16 MiB` 上传） | `ssh.session`、`telnet.command` |
| FTP、TFTP | 命令、传输请求与文件上传（`<=16 MiB`） | `ftp.command`、`tftp.request`、`tftp.data` |
| DNS、SNMP | 名称查询、设备管理请求 | `dns.query`、`snmp.request` |
| SMTP、SMTPS | 邮件命令、受限的邮件内容 | `smtp.command`、`smtp.message` |
| POP3、POP3S、IMAP、IMAPS | 邮箱协议命令 | `pop3.command`、`imap.command` |
| LDAP、LDAPS | 目录绑定和查找 | `ldap.bind`、`ldap.search` |
| SMB、RDP、VNC | 协议协商、远程桌面连接 | `smb.negotiate`、`rdp.connection`、`vnc.connection` |
| MySQL、PostgreSQL、MSSQL、Oracle TNS | 查询或连接协商 | `mysql.query`、`postgresql.query`、`mssql.prelogin`、`oracle.connect` |
| Redis、MongoDB、Memcached | 缓存与文档库命令 | `redis.command`、`mongodb.command`、`memcached.item` |
| Elasticsearch、ZooKeeper、Kafka | 请求、命令和连接 | `elasticsearch.request`、`zookeeper.command`、`kafka.request` |
| MQTT、CoAP、RTSP 摄像头 | 发布、订阅和设备请求 | `mqtt.publish`、`coap.request`、`rtsp.request` |
| Modbus TCP、S7comm、BACnet/IP | 工控协议请求和属性操作 | `modbus.request`、`s7.read`、`bacnet.read_property` |

HTTPS、SMTPS、IMAPS、POP3S 与 LDAPS 复用对应协议的事件类型。Agent 在状态目录维护节点级自签名证书，支持 TLS 1.2 和 1.3。人格/自签证书默认遵循 397 天有效期、到期前 30 天自动轮换。证书管理不可用时，TLS 服务会拒绝启动。

### Web 资源、纯 Go 门户克隆（`WebBundle`）与自定义模板

所有 67 套随包内置 Web 蜜罐服务均以生产级多资源静态站点目录运行（包含完整 HTML、CSS、JavaScript、字体、图形验证码及多路由页面），与真实业务系统严格隔离，并已剔除第三方统计外联、可执行载荷与采集痕迹。目录中的产品名称用于标识模拟场景，相关商标归各自权利人所有。

- **纯 Go 授权门户克隆（`WebBundle` 与 `honeynet-server webclone`）**：
  - **控制台与 REST API**：在「蜜罐与防御 → 蜜罐模板」或服务目录打开 **Web 门户克隆（WebClone）** 面板，支持对授权内网 URL 执行有界在线快照（`POST /api/v1/web-bundles:clone-url`，`admin` 权限，若 `allowed_cidrs` 留空则自动回落至已登记网络域 CIDR；底层通过 DNS 解析后 `Dialer.Control` 硬锁死环回/元数据/管理端地址且禁用跨域跳转，并经 `BuildProtectedSet` 校验命中即返回 `HTTP 409 PROTECTED_ADDRESS`）或导入离线浏览器 `.har` / `.zip` 归档（`POST /api/v1/web-bundles:import-archive`，`admin|operator`）。
  - **CLI 离线/命令行克隆**：支持在 Server 主机或 CI 环境直接运行命令行抓取或打包：
    ```bash
    honeynet-server webclone --url https://portal.example.invalid/login --name corp-sso --allowed-cidr 192.0.2.0/24 --out corp-sso.tar.zst
    honeynet-server webclone --archive ./captured-portal.har --name corp-sso --out corp-sso.tar.zst
    ```
  - **净化、沙箱预览与热部署**：克隆流水线自动剥离外联统计/CSP/HSTS/真实内网 IP、计算 `favicon.ico` 标准有符号 `int32` `mmh3` 哈希、识别主登录表单捕获字段与异构认证失败响应（可通过 `PATCH /api/v1/web-bundles/:id` 调整 `capture_fields` 与 `error_profile`），并打包为通过安全门禁的 `.tar.zst`；控制台通过 `POST /api/v1/web-bundles/:id/preview-ticket` + `GET /api/v1/web-bundles/preview/:ticket/*filepath` 在 `<iframe sandbox="allow-scripts">` 内安全预览（零外网请求）。部署蜜罐时指定 `web_bundle_sha256` 即可经 `GET /agent/v1/web-bundles/:sha256` 热同步至目标 `full`/`sandbox` 节点免重启生效。
- **原始响应头还原、XFF 审计与被动人机鉴别（`ClientAssessment`）**：诱捕监听端口仅输出 `.res` 元数据定义的真实响应头与状态码（不注入合成 CSP 或框架头 `X-Powered-By` / `X-Content-Type-Options`）。即使未通过 WAF 双门禁，Agent 仍会在 `web.request` 中保留 `claimed_client_ip` 与 `forwarded_headers_trusted` 审计字段；内置三级合规被动鉴别器（L1 交叉核对 `JA3`/ALPN/SYN `stack_hint` 与 HTTP 头不变量、L2 可选非渲染陷阱路由、L3 默认关闭的同源微遥测）输出 `client_assessment`（`actor_class`：`mass_scanner` / `spoofed_tool` / `autonomous_crawler` / `headless_browser` / `interactive_human` / `unknown`）。
- **多协议凭据捕获与自然登录反馈**：Agent 自动解析 URL 查询参数、`application/x-www-form-urlencoded`、`multipart/form-data`、`application/json`、`HTTP Basic/Bearer`、`X-API-Key` 与 `X-Auth-Token`，提取 TLS `JA3` 与 SSH `HASSH` 客户端指纹（`client_fp`），联动 Server 端 `attributeCanaryOnIngest` 完成追踪令牌溯源。
- **控制台内置服务多资源沙箱预览与一键派生**：在「蜜罐与防御 → 服务目录」打开内置 Web 服务详情抽屉，Server 签发 10 分钟有效 HMAC-SHA256 票据在 `<iframe sandbox="allow-scripts">` 内隔离预览并支持一键派生自定义 YAML 模板。

源码中的 `honeypot-templates-server/services` 对应全量包的 `templates/web/services`。自定义 YAML 单份限 1 MiB、最多 128 条路由、单条响应正文不超过 512 KiB。

```yaml
name: sample-report
listen:
  port: 18081
pages:
  - path: /report
    method: GET
    response:
      status: 200
      body: "Sample report is queued."
```

### 交互与探测防护

所有开关默认关闭。先升级管理端和 Agent，等节点上报相应能力，再按实例选择。配置字段使用 JSON 布尔值。下表的事件名由系统保留。

| 功能 | 支持的实例及前置条件 | 配置字段 | 事件 |
| --- | --- | --- | --- |
| AI 防御 | 通用 HTTP/HTTPS、自定义模板、静态 Web 资源、云原生服务模板 | `ai_defense` | `web.ai_defense` |
| [动态业务交互](reviews/2026-12-12-ai-interaction.md) | 通用 HTTP/HTTPS，先启用 AI 防御 | `ai_interaction` | `web.ai_interaction` |
| [中英文业务对话](reviews/2026-12-12-chat.md) | 同一实例已启用动态业务交互 | `ai_chat` | `web.ai_chat` |
| [模拟终端](reviews/2026-12-12-simulated-terminal.md) | SSH 或 Telnet，独立于 Web 开关 | `ai_terminal` | `terminal.ai_interaction` |

Agent 在本地观察模型接口、智能体发现、提示操纵及工具协议等**探测信号**。每个实例按连接来源 IP 分开计数。30 秒内第 3 次及后续匹配请求返回 HTTP 429。窗口内前两次观察和首次限流分别记录，后续限流不重复生成防护事件。NAT 或代理可能合并多个来源，信号也可能来自普通脚本。计数不能证明访问者身份或是否使用 AI。

**状态页** `/status` 与问答在同一浏览器会话里共享虚构的报表队列。模拟终端每条连接单独维护进度，不要求登录，不启动系统 Shell，也不读取真实业务文件。普通 Web 门户仍按现有策略取证。聊天问句、模拟终端输入和模型原文不会写入专用交互证据。

使用**可选模型**时，Agent 在本机识别意图，只向[蜜罐专用回环模型](reviews/2026-12-13-model.md)提供限定的意图、阶段与合成数据。未配置、配置无效、超时或结果不符合约束时，可继续本地模拟。帮助等固定回复直接在本机生成。配置专用模型不会自动开启实例交互。

在「威胁分析 → 原始日志」打开一条相关记录，进入「交互轨迹」。按会话查看最近 64 个步骤，逐项核对意图、响应来源、回退原因和关联告警。可参考[交互与复核说明](reviews/2026-12-12-honeynet-interactions.md)。

### 诱饵与被动感知

- 在「蜜罐与防御 → 诱饵管理」按节点选择**文件、凭据、网络或 12 套结构化追踪令牌诱饵模板**（支持通过 **`GET /api/v1/decoys/templates`** 获取按 `endpoint_token` / `cloud_cred` / `devops_config` / `breadcrumb` 分组的完整目录：原有 6 套 `env`、`ssh_config`、`kubeconfig`、`git_credentials`、`db_profile`、`rdp_profile` 与 Wave 7 新增 6 套 `aws_credentials`、`docker_config`、`spring_application_yml`、`shell_history`、`npmrc`、`terraform_tfstate`）。只使用合成标识，选用独立路径。Agent 保存自建文件的所有权清单与摘要。停用或删除时仅清理内容未变的自有文件，修改过的文件保留。网络诱饵由 Server 被动匹配已上报的事件。
- **追踪令牌、惰性 `.docx` 诱饵与泄露源节点定位（Canary Breadcrumbs）与 `HNVAULT1` 保险柜**：创建诱饵时开启「启用追踪令牌联动」或在「追踪令牌与溯源」标签页新建追踪令牌，Server 签发零水印企业级高熵凭据与真实 Ed25519 SSH 密钥对（支持 MySQL `mysql_native_password`、SMB NTLMv2 与 RDP `mstshash` 零明文归因）。针对支持文档诱饵的凭据类型（`db_profile`、`aws_credentials`、`terraform_tfstate`、`rdp_profile`），`admin` 或 `operator` 可通过 **`GET /api/v1/canary-breadcrumbs/:id/docx`**（受审计记录）下载纯 Go 标准库生成的**惰性 OOXML `.docx` 诱饵文档**（零 VBA 宏、XML 严格转义、强制仅允许 `http(s)://` 外部引用关联回传且附带 `Content-Disposition: attachment`、`X-Content-Type-Options: nosniff`、`Content-Security-Policy: sandbox` 响应头）。SCP/SFTP/FTP/HTTP 上传样本在 `<=256 KiB` 时纯内存缓冲，超出部分自动溢写受管 `0600` 临时文件（硬上限 `<=16 MiB`），经 `HEAD /agent/v1/artifacts/:sha256` 秒传去重与 `PUT` 流式上传存入 Server `HNVAULT1\x00` 加密内容寻址保险柜（支持与 `Ring-PCAP` 切片一同在 `GET /api/v1/events/artifacts` 检索，并由 `admin` 经 `GET /api/v1/artifacts/:sha256/download?format=zip_infected|hnv_raw&confirm_inert=1` 审计下载）。
- **文件观测与维护进程过滤**：Linux 通过 `inotify`（支持原子重命名自愈、250ms 预去重与 `/proc` 进程归因，排除 26 类合法维护进程并拒绝 `/tmp`、`/var/tmp`、`/dev/shm` 及 `/bin/sh /tmp/...` 包装器伪造）、macOS 通过 `kqueue`、Windows 通过 `ReadDirectoryChanges`（无锁共享句柄）观察文件访问与变更。
- 管理员可在**云资产与身份标记**中登记合成标识、导入脱敏记录。匹配按事件 ID 去重，生成站内信息告警。功能默认停用，不连接云平台或身份系统。
- 启用**扫描感知**时，在「蜜罐与防御 → Agent 节点 → 感知配置」选择网卡、协议、统计窗口、端口阈值、冷却时间与排除范围（自动并入控制面、网关、沙箱监听与 BGP 对等体 IP 防止自检误报）。Linux Agent 在 `AF_PACKET` 挂载 cBPF 过滤器并提取被动 TCP SYN 协议栈指纹（`stack_hint`）。该功能默认关闭，需要 root 或 `CAP_NET_RAW`。Windows 目前不支持。

### 流量牵引与空闲 IP 迁移

在「蜜罐与防御 → 流量牵引」统一管理 WAF 攻击牵引、空闲 IP 迁移、BGP 动态宣告与封禁与响应（完整契约见[多网络域与流量牵引控制契约](reviews/2026-12-21-traffic-steering-and-domains.md)）：

- **WAF 牵引**：配置 OpenResty / Nginx / 雷池 SafeLine / Envoy 连接器后，在「接入代码」抽屉获取带签名头与 `hn_tract_sid` 会话粘滞 Cookie 的配置片段及 Pull/Webhook 地址。Agent 在取证前先校验可信代理 CIDR 与 HMAC 时间戳签名，再归因为 `waf_traction` 并剥离签名头。可使用「紧急熔断（Kill-Switch）」清空下发集合并吊销活跃租约。
- **空闲 IP 迁移与全端口兜底**：通过「候选空闲 IP 预览」按网段计算排除受保护地址、已知活跃资产与域内被动观测存活主机（`passively_observed_host`）后的安全候选集（零主动扫描）。支持 L3 黑洞路由、多厂商 PBR（华为/H3C/Cisco/VyOS/Linux，前置受保护地址旁路与 SHA-256 回执）及 L2 RFC 5227 `<50ms` 冲突让位；Linux Agent 在 `RT_TABLE_LOCAL (255)` 写入 `proto 190` 路由并可选 `darkip.catchall` 全端口 TCP/UDP（`<=2 KiB` 零反射放大）兜底。
- **BGP `/32` · IPv6 `/128` 黑洞引流对等体**：配置 Pure-Go RFC 4271 / RFC 4760 MP-BGP 对等体（强制硬锁 IPv4 `/32` · IPv6 `/128`，支持 `ebgp_multihop_ttl` 与 Linux `TCP_MD5SIG`，受 HA `server_leases` 主备控制）。
- **回执驱动的封禁与响应（`ResponseLease` / `ResponsePolicy` / `Ring-PCAP`）**：
  - **单主机租约控制**：通过控制台或 `POST /api/v1/response/leases` 下发（`GET /api/v1/response/leases?attacker_ip=...` 支持按源 IP 服务端检索，`POST /api/v1/response/leases/:id/revoke` 与 `POST /api/v1/response/kill-switch` 支持单条吊销或全局一键熔断）。仅接受单个 `/32` 或 `/128` 规范 IP、有限 TTL（`60s..86400s`），双端 `BuildProtectedSet` 命中即返 `409 PROTECTED_ADDRESS`。
  - **自动升级策略（`ResponsePolicy`）**：通过 `GET/POST /api/v1/response/policies`、`PUT/DELETE /api/v1/response/policies/:id` 配置策略，当 `AttackEpisode` 演进达到设定 `TriggerStage`（如 `lateral_pivot` / `payload_staging`）与 `MinRiskScore` 时自动下发 `capture_pcap`、`rate_limit` 或 `block_ingress`（同样严格经 `BuildProtectedSet` 门禁校验）。
  - **跨平台内核执行器与 `Ring-PCAP`**：Linux 使用隔离 `table inet honeynet_guard_response`（链首固定 `@protected_v4/@protected_v6 accept`、元素自带内核原生 `flags timeout`）及 `honeynet-agent-guard` 启动/崩溃清扫；macOS 使用隔离 `pf` 锚点 `com.honeynet.response`（含 `<honeynet_ratelimit>` 持久化表与丢弃规则）；**Windows WFP（`backend_windows.go`）当前为显式存根（`Capabilities() == nil`）**，自动回落至上游 WAF 牵引或 EDL 导出。Linux 节点 `capture_pcap`（`response.ring_pcap`）通过纯 Go `AF_PACKET` + cBPF 仅匹配目标攻击 IP 双向流量（排除 `:8443` 控制端口、零外部 `tcpdump` 进程），在 `60s..300s` 内抓取 `<=16 MiB` 报文并流式存入 `HNVAULT1` 保险柜（临时切片置于 `<stateDir>/pcap-tmp/` 并由 `agent-guard` 清理），完成后将 `pcap_artifact_sha256` 精准回填至对应 `capture_pcap` 租约与 `/api/v1/events/artifacts`。
- **流量来源溯源**：在「威胁分析 → 原始日志」、事件详情抽屉、交互轨迹与「威胁分析 → 来源与情报」中可按 `直连命中`、`WAF 牵引`、`空闲 IP 迁移`、`边缘投射`（`edge_forward`）与网络域筛选并核对归因校验依据。

## 值班排查

从「安全总览」开始，先确定时间范围，再进入相应列表。保留时间条件有助于区分当前异常和历史记录。总览提供**日志降噪与关联概览（`L0 原始日志 -> L1 告警中心 -> L2 攻击事件 -> L3 攻击者画像 / 已确认关联`）**与按 `source_ip` 去重的 **Top-5 优先处置队列**。

| 问题 | 建议操作 |
| --- | --- |
| 哪条告警或攻击事件要先看 | 在「安全总览 → 优先处置」或「待确认告警」筛选高危及紧急记录；在「告警中心 → 攻击事件」查看跨服务 5 阶演进链、**3 条有序杀伤链时序命中（`seq:webshell_to_rce` `24h` / `seq:intrusion_to_exfil` `6h` / `seq:webshell_to_c2` `48h`）** 并一键转立调查工单（`promote-incident`），或在「ATT&CK 矩阵」（`GET /api/v1/mitre/matrix`）按 14 战术 / 93 技术点击跳转到匹配检测规则。 |
| 如何追踪换 IP 攻击者 | 在「攻击者画像」默认查看高置信「已确认关联（`confirmed`）」视图，在「聚类依据」抽屉核对硬锚点（追踪令牌、`hn_tract_sid`、SSH 公钥、罕见样本）与软提示（含基于 `ComputeStructuralPayloadHash` 的多态载荷结构哈希 `payload_hash`）以及聚合后的 `mitre_techniques` / `sequence_hits`。 |
| 同一来源触达了哪里 | 在「来源与情报」选择近 24 小时或 7 天（由 ClickHouse 单次聚合或 SQL 查询驱动），通过「查看事件」保留时间范围和来源 IP。 |
| 哪些告警属于同一次调查 | 从「告警中心」查看关联告警，手工归并或由 `AttackEpisode` 一键 `promote-incident` 固化为结构化调查工单。 |
| 节点是否真正提供服务 | 在「蜜罐与防御 → Agent 节点」核对配置、规则、运行观测和诱饵；查看 `edge_lite` 隧道修订回执与 `queued_events` 水位。 |
| 节点都健康，为什么地址覆盖不足 | 进入「业务地址覆盖」，逐一核对授权清单和明确绑定的地址。 |
| 处置后是否改善 | 在「我的跟进」主动建立基线。系统每 5 分钟复核，也可手动复核。 |

### 业务地址覆盖

管理员登记 CIDR、授权 IP 和可选的 VLAN 标签。每份清单最多 256 个地址，支持粘贴或导入单列 UTF-8 CSV、TXT 文件。系统按明确列出的地址去重，不会展开整个 CIDR 或主动扫描。详见[业务地址核查规则](reviews/2026-12-12-coverage.md)。

节点运行核查以未吊销的纳管节点为分母。地址核查另按授权 IP 计算，要求地址唯一归属、匹配主地址、有运行实例明确绑定且节点观测有效。回环监听、通配监听、候选地址或归属冲突均不足以确认该业务 IP。没有授权清单时不计算地址覆盖率。外部是否可达仍需在授权范围内单独验证。

### 投递异常

在「蜜罐与防御 → Agent 节点」展开节点，查看待上传条数（`queued_events`）和字节数、速率上限、确认延迟、连续失败及本次启动以来的拒收数。

| 现象 | 如何判断 |
| --- | --- |
| 待核实 | 连接断开、重连后缺少有效心跳、观测满 90 秒，或配置、规则、投递证据不完整。先核对连接和最近观测时间。 |
| 异常 | 监听、配置、规则、本地分段队列写入或节点自检明确失败。检查对应服务日志和磁盘。 |
| 承压 | 其他运行证据有效，但队列达到高水位或连续上传失败至少 3 次。区分连接异常和 Server WAL 背压（`429 WAL_BACKPRESSURE`）。 |
| 预计接近高水位 | 连续两个区间增长后才预测，最多前瞻 5 分钟。预测过期时等待新样本，高水位以实测为准。 |

Agent 每次只发送一个批次。每批最多 100 条，gzip 请求体最多 1 MiB，解压后的 JSON 数组最多 2 MiB。Server 接收后先经单节点防投毒滑动窗口限流与 Schema 校验，写入本地分段磁盘 WAL（`Group-Commit` `5ms`/32 批）后**立即向 Agent 返回 `ack_ids`**（积压超过 `85%` 时返回 `429 WAL_BACKPRESSURE` + `Retry-After: 5`）；后台 `min(8, max(2, GOMAXPROCS))` 个源亲和 FNV-1a 分片协程按 `1024 条 / 100ms` 攒批落库（通过 `PreInsertHook` 在写 ClickHouse 前标注 `episode_id` 并执行跨节点 `event_id` 碰撞拦截）。

- 同一批中每个事件 ID 只出现一次。遇到重复 ID，Agent 从该条开始另发一批，按队列顺序分别等待回执。Server 仍按事件 ID 去重，同一节点重传已处理的 ID 不会新增事件。
- 临时故障或回执不全时保留未确认事件，随机退避重试，最长间隔 60 秒。某一批的确认不会移除后续批次中的同 ID 事件。
- 达到 8,000 条或 32 MiB 进入高水位。同时降到不超过 5,000 条和 16 MiB 才退出。达到 10,000 条（或分段日志达到 `64 MiB` 上限）后拒收新事件并保留旧队列。
- 单条超限或被明确判定永久无效的事件，在写入状态目录下的 `dead-letter-events.jsonl` 并同步落盘后才移出队列。该文件含完整事件，请限制访问。若写入失败，先检查可用空间与目录权限。
- 若归档后移出队列前发生中断，Agent 重试隔离时会从死信文件回读同 ID 记录，核对完整事件。JSON 对象的字段顺序、拒收原因和拒收时间不影响匹配。同 ID、内容不同的永久拒收事件分别留存。请勿在 Agent 运行期间手动改写死信文件。

参考[节点健康和自适应上传](reviews/2026-12-12-adaptive-delivery.md)及[投递与配置回执](reviews/2026-12-12-delivery-readiness.md)。

### Pi 运营简报

管理员和运营人员在「安全总览」或「系统管理 → AI 助手」打开简报，选择「值班简报」「运行核查」或「投递排查」。本地快照无需启用模型。只有配置可用且点击「开始研判」时，Pi 才请求模型选择、排序只读主题。Server 校验主题、取证回执和结果，生成数字、建议及站内链接。

有至少一个设为运行且开启交互的实例时，含运行核查的简报会显示「AI 交互核查」。按三个问题阅读。

| 问题 | 统计依据 | 注意事项 |
| --- | --- | --- |
| 实例已部署吗 | 交互开关、当前配置回执、运行心跳与 Agent 能力 | 业务对话包含在动态业务交互中，两行不能相加。 |
| 节点报告了什么配置 | 蜜罐专用模型分为已配置、未配置、配置无效、未核实 | 按开启交互的实例计数。同节点的多个实例分别计数，问答与所属 Web 实例合计一次。旧节点缺少报告、状态冲突、心跳过期或节点离线都归入未核实。 |
| 过去 24 小时如何响应 | 全站交互事件中的模型、回退、本地固定、未知来源和探测记录 | 计数单位是事件。没有事件或统计不可用时无法判断。历史模型响应与当前配置都不能保证现在可用。 |

交互核查仅在本地展示。即使单事件分析允许转发原始请求，Pi 模型也只接收研判目标和所选主题的汇总计数。交互配置、响应来源、地址清单、节点身份和请求原文不进入 Pi 模型。

点击「加入跟进」会保存原快照的基线。交互跟进比较同一范围内的部署待核实数。专用模型配置不写入跟进基线，事件量变化也不会自动判为恢复。复核过程无需调用模型，最终由人记录结论。参阅[简报部署证据](reviews/2026-12-12-pi-honeynet.md)和[跟进机制](reviews/2026-12-12-operations-followup.md)。

### 通知与处置

管理员在「系统管理 → 账号与系统 → 告警通道」配置 SMTP、Syslog、通用 Webhook、企业微信、钉钉或飞书。仅向获授权的接收端发送测试。邮件支持 STARTTLS、隐式 TLS 和无 TLS，Syslog 支持 UDP、TCP 与 TLS。

规则的投递通道留空时，只广播给已启用的普通通道。SOAR 签名通知默认停用，启用后还需在规则中明确选择。如需保留普通通道，请一并勾选。参阅[签名与幂等约定](reviews/2026-12-12-soar.md)和[本地联测](reviews/2026-12-12-soar-integration.md)。

正式投递任务保存在 MySQL，失败后依次等待 5 秒、30 秒、2 分钟重试，每轮最多 4 次。服务重启后恢复未完成任务。管理员和运营人员可核对结果并重试。人工确认和通知送达分别记录，接收端的成功响应不会代替人工处置。

## 检测与证据

### 规则、MITRE v15 矩阵与敏感数据

Server 同时承载两套纯 Go 协同检测能力（均不执行外部脚本或系统命令，自定义正则基于线性安全的 Go RE2）：

1. **85 条内嵌 Pure-Go 高信号检测规则**（`detection.BuiltinRules()`，IDs `hn-builtin-*`，`source="builtin"`）：无需依赖外部规则目录即可自动入库更新，涵盖 **14 个标准分类**（`ai_llm`、`c2_dns_tunnel`、`cloud_native`、`credential_access`、`cryptominer`、`defense_evasion`、`http_cmdi`、`ics_ot`、`middleware_db`、`persistence`、`reverse_shell`、`staging_discovery`、`web_exploit`、`xxl_job`），采用命令/JSON/MBAP 帧边界感知正则与十六进制特征匹配，零朴素 `HTTP GET`/`POST /api`/`' OR 1=1` 误报，且严禁任何攻击性反制载荷；并通过 `ComputeStructuralPayloadHash`（结合 `DecodeURLLoop`、`StripComments`、`NormalizeShell` 与 `SQLiStructuralRisk`）实现跨变种载荷结构软聚类。
2. **54 条 YARA 定义（46 个文件，其中 53 条可移植生效）**：来自 `cve-rules-decrypted/Yara/` 的 54 个规则块（1 条含不支持偏移算术的规则保持 `pending_review` 态）。Server 启动时从 `detection.rules_dir`（Linux 原生为 `/opt/honeynet/rules/builtin`）导入并与内嵌 85 条规则合并生效，原生支持 YARA 布尔条件 AST（`$pat_id`、`any/all/N of ($p*)`、`#pat >= N`、`and`/`or`/`not`）、十六进制半字节通配（`operator: "hex"`，`??` / `4?`）与 `mitre_techniques`/`engage_activities` 映射；发行包已移除旧版原始请求和响应模板示例，规则来源和再分发要求见[第三方声明](../THIRD_PARTY_NOTICES.md#passive-detection-rules)。

- **规则查询过滤与同步审计**：在「系统管理 → 检测规则」或 **`GET /api/v1/detection-rules`** 支持按 `?category=`、`?severity=`（`critical` / `high` / `medium` / `low` / `info`）与 `?mitre=`（支持精确子技术 `T1059.004`、基础技术前缀 `T1059` 或战术 `TA0002`）筛选，返回结构化 `category`、`mitre_tactics`、`mitre_techniques` 与十进制字符串 `revision_text`（防止 JavaScript 舍入纳秒级修订号），且幂等导入时保留管理员对规则 `enabled=false` 的手动停用开关。Agent 上报初筛证据后，Server 用统一规则复核并驱动 `AttackEpisode` 阶段推进（`critical +20`、`high +10`）与 3 条有序杀伤链时序检测。
- **MITRE ATT&CK Enterprise v15 矩阵（`GET /api/v1/mitre/matrix`）**：内置 **14 个标准战术（`TA0043` 侦察 .. `TA0040` 影响）**与 **93 项技术（56 基础技术 + 37 子技术）**目录，自动将 `defense-impairment`/`stealth` 等非标准标签归一化至 `TA0005`（防御规避）。`GET /api/v1/mitre/matrix` 按真实数据库统计（自动排除已停用规则与已归档档案）返回 `{ tactics: [...], total_techniques, covered_techniques }` 及每项技术的 `episode_hits`、`dossier_hits` 与 `rule_count`，零占位填充数值。

普通事件可能包含 HTTP 原始请求、二进制正文和其他敏感字段。默认未启用事件脱敏。需要限制默认披露时，在 `server.yaml` 中配置以下内容，或设置 `HONEYPOT_REDACT_SENSITIVE_EVENTS=true`，重启后验证。

```yaml
security:
  redact_sensitive_events: true
```

启用后，列表、详情和实时推送按策略显示掩码、长度或摘要。管理员和运营人员可通过 `include_sensitive=true` 显式查看原文，系统记录读取审计。响应中的 `sensitive_redaction_enabled`、`evidence_redacted` 和 `sensitive_reveal_audited` 分别表示策略、当前结果和审计状态。展示脱敏不会删除已保存的原始事件，仍需控制数据库、日志及备份访问。

### 离线定位与威胁情报

- **IPIP 城市库需另行部署。** 安装包不含该数据库，构建也不会自动收录本地数据库。请先获得相应授权。首次安装可通过 Linux 的 `--ipip-db` 或 Windows 的 `-IPIPDBPath` 指定文件。在已有部署上，核对 Server 的 `geoip.ipip_db_path` 和 `geoip.language`，或使用 `HONEYPOT_IPIP_DB_PATH`、`HONEYPOT_IPIP_LANGUAGE`。已配置的数据库无法加载时 Server 会拒绝启动。
- 启用 **IPv4 / IPv6 情报**时，在 Server 的 `threat_intelligence` 配置段指定 `enabled` 和 `database_path`。事件可显示情报等级、网络类型和行为标签，历史记录读取时也会查询当前本地库。地址查询在本机完成，未命中不能证明地址安全。
- 需要**定时更新**时，在同一配置段指定 `download_url` 和 `update_interval`，默认周期为 24 小时。另用受保护的环境提供 `HONEYPOT_THREAT_INTEL_ARCHIVE_PASSWORD`。Linux 服务支持 `/etc/honeynet/threat-intelligence.env`。请勿把解压材料写入仓库或公开示例。少于 10 万条的数据库会标注覆盖有限。候选库记录降幅超过一半或导出时间发生倒退时保留原库。
- **零误报威胁情报输出（防火墙 EDL 与 STIX 2.1）**：已认证用户（`viewer+`）可通过 `GET /api/v1/intel/export/edl` 与 `GET /api/v1/intel/export/stix` 导出高置信确认攻击源动态封禁列表（`text/plain`）及含样本 SHA-256、C2 URL、JA3/HASSH 指纹与 MITRE 映射的 OASIS STIX 2.1 `bundle`（`application/stix+json`），导出前自动求并全局 `protected_addrs`、`known_active_addrs`、节点与 BGP 地址并强制闭锁剔除。

### 区分三类模型与受控 MCP 协议

| 作用 | 配置位置与输入范围 |
| --- | --- |
| 通用 AI 研判 | Server 的 AI 设置，兼容 OpenAI Chat Completions。用于事件分析、来源画像与规则建议。默认 `ai.enabled: false`、`send_raw_packet: false`。启用前先核对数据范围和提供方。 |
| Pi 运营简报 | 可为管理端配置[独立本机 Pi](reviews/2026-12-12-pi-operations.md)。未指定专用 Pi 配置时可使用通用 AI 设置。专用配置无效时保留本地统计，不改投其他模型。 |
| 蜜罐交互 | 由运行实例的 Agent 单独配置[本机专用模型](reviews/2026-12-13-model.md)。与 Server 的通用 AI 和 Pi 设置分开。 |
| MCP 协议网关 | 由 `ai.mcp_enabled`（默认 `false`）控制的原生 JSON-RPC 2.0 端点 `POST /api/v1/mcp`（状态查询 `GET /api/v1/mcp/status`）。 |

- **短期访问令牌（`DelegationToken`）**：`admin` 或 `operator` 可在控制台「AI 助手 → MCP 访问令牌」或 `POST /api/v1/auth/delegation-tokens` 签发短期令牌（`hn_dt_...` 前缀，**`TTL <= 3600s`**，服务端仅存储 SHA-256 哈希并在创建时一次性明文显示，严格限定单个 `network_domain_id` 与权限范围 `investigation:read` / `response:propose`），支持随时吊销（`DELETE /api/v1/auth/delegation-tokens/:id`）。
- **脱敏只读工具与两阶段 `Propose -> Confirm` 提案**：`POST /api/v1/mcp`（`internal/httpapi/delegation_mcp.go` `mcpToolDefinitions()`）共注册 **18 项 MCP 工具**——其中 **11 项脱敏只读工具**（`list_episodes`、`get_episode`、`list_dossiers`、`get_dossier`、`recent_security_events`、`attacker_timeline`、`detection_rule_summary`、`list_response_leases`、`get_canary_causal_chain`、`inspect_artifact_summary`、`get_steering_and_response_posture`，严禁跨网络域越权读取且绝不返回凭据或密钥原文）与 **7 项 Dry-Run 提案工具**（`propose_response_lease`、`propose_block_ingress`、`propose_rate_limit`、`propose_capture_pcap`、`propose_traction_lease`、`propose_node_quarantine`、`propose_persona_apply`）。*（注：内置 AI 助手 `internal/httpapi/ai_agent_tools.go` 另注册 6 项只读 `aimodule.Tool` 工具，复用其中 `detection_rule_summary`、`get_canary_causal_chain`、`inspect_artifact_summary`、`get_steering_and_response_posture` 及分析库启用时的 `recent_security_events`、`attacker_timeline`。）* 所有提案均生成持久化的 `ActionProposal`（**`TTL = 10m` / `600s`**，状态 `pending_confirm`），完整覆盖 4 类 `ActionKind`：
  - `response.lease`（`block_ingress` / `rate_limit` / `capture_pcap`）
  - `traction.lease`（WAF 源向牵引租约）
  - `node.quarantine`（节点隔离）
  - `persona.apply`（主机指纹配置原子编排）
- **强制人工确认与拒绝边界**：`POST /api/v1/proposals/:id/execute` 与 `POST /api/v1/proposals/:id/reject` **严格拒绝任何委托令牌（返回 `403 DELEGATION_TOKEN_FORBIDDEN`）**，必须由真实值班人员使用交互式会话 JWT 审阅目标、影响面、`ProtectedCheck` 校验状态与回滚预览，显式传入 `{"confirm": true, "proposal_sha256": "<64-hex>"}`；服务端二次核对 `BuildProtectedSet` 与摘要一致后方可执行并记入不可篡改审计日志。

AI 规则建议使用标注样本和只读工具。Server 保留隐藏评估集，候选需通过静态校验与回放。评估要求包括精准率至少 80%、召回率至少 60%、误报率至多 10%。达到阈值还需检查样本量和既有基线，审批与发布由人分别执行。模型不能直接写入线上规则。

### 账号与品牌

「系统管理 → 账号与系统」管理账号、告警通道和审计记录。管理员可在「系统管理 → 平台配置」更新名称、版本展示、品牌、联系信息和文档链接。Logo 支持不超过 2 MiB 的 PNG、JPEG 或 WebP。提交时发生版本冲突请刷新后重新核对。登录页会读取公开品牌信息，不应填写内部敏感数据。

## 升级与恢复

### 备份与迁移

1. 记录当前 Server 和 Agent 版本、已下发的配置版本、规则摘要、活跃任务及未确认队列。保留已校验的旧安装包。
2. 备份 MySQL、配置、PKI、**`vault/master.key`（以及顶层保险柜元数据；当密文目录不超过 `${BACKUP_MAX_VAULT_MIB:-256}` MiB 或显式设置 `BACKUP_INCLUDE_VAULT_BLOBS=1` 时自动一并打包 `.hnv` 切片，超限时仅跳过海量切片）**、已签名的发布快照、节点状态和必要的系统服务配置。使用 ClickHouse 时需另行备份分析库。**严禁丢失 `/var/lib/honeynet/vault/master.key`——若缺失该密钥，保险柜中已落盘的 `.hnv` 样本与 PCAP 将无法解密。** 备份中可能有私钥、凭据和事件正文，压缩与校验和都不提供加密。
3. 单机 Linux 全量安装、同机 MySQL 与内置 Agent 可参考[备份与隔离恢复](reviews/2026-12-12-backup.md)及[加密异机恢复](reviews/2026-12-12-offsite.md)。`scripts/backup-honeynet.sh` 与 `install-server.sh` / `install-server.ps1` 的升级前备份门禁已自动包含 `vault/master.key` 备份与非空校验（若存在 `<sha[0:2]>` 密文目录却缺少 `master.key` 会立即阻断报错）；TCP-MySQL 主机上的可移植升级前快照（`apply_portable_pre_upgrade_backup`）在存在 `builtin-agent.json` 时会同步归档 `honeynet-agent.service`、`var/lib/honeynet-agent/pki` 与 `*.service.d` drop-in（排除 `segments/` 队列），以对齐 `verify-backup.sh` 校验契约。先验证独立恢复，再设置定时任务。
4. 已有数据库用新包里的 `scripts/check-migration.sh` 做只读预检，出现 `BLOCK` 时先处理原因。以下命令的 `<只读客户端配置>` 替换为已受保护的 MySQL 客户端配置文件路径。新建空库首次启动前没有业务表，只做启动后检查。

```bash
./scripts/check-migration.sh mysql --defaults-extra-file='<只读客户端配置>' honeynet
```

先升级管理端，沿用原来的安装模式，在新包目录运行 `sudo ./scripts/install-server.sh`，根据原环境保留 `--server-only`、`--clickhouse-mode`（或 `--skip-clickhouse`）等参数。安装器会在停止任何服务或替换二进制前**强制阻断式执行 `check-migration.sh` 与完整备份校验（Linux 原生 `verify-backup.sh` 或可移植 `mysqldump` + `SHA256SUMS` + `vault/master.key`；Windows 同样强制迁移预检与备份门禁）**。已有 `server.yaml` 会保留，启动探测也使用已安装的地址和 TLS 选项。若部署方式与随包安装器不同，应先在隔离副本上验证。

Linux 安装器会备份现有程序、配置及相关服务状态。默认启动时，控制台和网关均须通过连续 `20s`（`HONEYNET_READY_STABLE_SECONDS`）稳定健康探测，失败时安装器尝试恢复原文件和服务状态。**文件回滚不会撤销数据库迁移。** 升级成功后执行以下检查。未安装内置节点时，省略 Agent 服务名。

```bash
./scripts/check-migration.sh mysql-after --defaults-extra-file='<只读客户端配置>' honeynet
systemctl status honeynet-server honeynet-agent
sudo journalctl -u honeynet-server -u honeynet-agent --since '15 minutes ago'
```

使用 ClickHouse 时，另用 `scripts/check-migration.sh clickhouse` 配合只读客户端选项和库名核实分析库（校验 `schema_migrations` 已包含 `1,2,3` 且 `003_correlation_columns.sql` 提取列存在）。参阅[迁移演练](reviews/2026-12-12-migration-rehearsal.md)。

### 单机首装与升级验收

`scripts/check-first-boot.py` 适用于 Linux 全量包、单一内置节点、回环 HTTPS、MySQL 兼容模式和默认关闭的 AI 功能。首页示例显式传入 `--console-port 8080`，脚本的默认控制台端口为 443。管理员口令通过交互提示输入。脚本核对版本、控制台、网关、数据库状态、服务稳定性、配置回执和两次心跳。

默认首装检查要求五个预设的回环实例。升级时若需比较现有实例，可在旧版本运行时用 `--capture <新摘要文件>` 保存基线，升级后用 `--baseline <同一摘要文件>` 比对。两次都要传入对应的 `--version` 和控制台端口。有独立本机 Pi 的升级场景可加 `--expect-local-pi`。多节点或启用分析库的环境应分别核实各服务、节点和事件读写。

### Agent 灰度升级

1. 管理员进入「系统管理 → Agent 升级 → 扫描并签名构建」。Server 对 `downloads` 下的各平台程序计算 SHA-256，用 Ed25519 签名清单并保存只读版本快照。保留 PKI 和关联快照，已用于发布任务的版本应使用新版本号重新构建。
2. 「新建灰度发布」按节点或组选择目标，系统去重并优先安排在线节点。先选少量 Linux 节点，设置每批数量和观察时间。Windows 使用离线安装流程，当前无法加入远程灰度任务。
3. Agent 验证签名，通过 mTLS 下载并核对长度与摘要。Linux 守护器监督新程序，重新核对监听、规则和队列（并在启动与退出时清理遗留蜜洞路由、`inet honeynet_guard_response` 与 `<stateDir>/pcap-tmp`）。两次有效心跳至少相隔 30 秒。若新版本不能启动、提前退出或在两分钟内未就绪，守护器尝试恢复旧版本。
4. Server 另核对任务、版本、配置和规则摘要。当前波次全部就绪且观察期结束后才扩批。失败时后续波次暂停。检查原因和实际恢复版本，再决定继续或取消。详见[升级确认与回滚](reviews/2026-12-12-delivery-readiness.md)。

### 退回旧版本

低版本可能无法读取新的交互配置或跟进记录。退回 0.27 系列前，按[降级检查](reviews/2026-12-12-honeynet-interactions.md#升级和降级)先停止相关实例，再关闭所有实例上的 `ai_chat` 与 `ai_terminal`，包括原本已停止的实例。等节点确认当前版本。用新包的 `scripts/check-migration.sh mysql-rollback` 和相同只读连接参数核查。若仍有交互跟进记录，即使已结束也不能直接原地降级。保留记录，在隔离环境恢复升级前备份并核对增量。

## 开发与验证

从[源码仓库](https://github.com/Ta0ing/Honeynet)根目录执行以下命令。源码目录和发布包的内容不同。构建使用 Go 1.26.12、Node.js 22.19.0 或更新版本、npm、GNU Make 和 Python 3。发布打包脚本要求 Python 3.8 或更新版本，部分集成测试需要 Python 3.11。SQLite 测试需要 CGO 和 C 编译器。

### 本地运行

准备隔离的 MySQL 8 开发库。参考 `configs/server.example.yaml` 在仓库外准备本地配置，通过 `HONEYPOT_CONFIG` 指定路径。也可用受控环境提供 `HONEYPOT_DATABASE_DSN`、`HONEYPOT_JWT_SECRET` 和 `HONEYPOT_ADMIN_PASSWORD` 等运行参数。初次启动会迁移所选数据库并生成本地 PKI。请勿连接生产库或复用生产凭据。

```bash
npm --prefix web ci --ignore-scripts
make dev-server
```

另开终端运行 `make dev-web`。Vite 默认使用 5173，代理 API 和 WebSocket 到 `http://localhost:8080`。开发命令监听所有接口，仅限隔离网络。希望只监听本机时，可改用 `(cd web && ./node_modules/.bin/vite --host 127.0.0.1)`。后端也应相应设置 `HONEYPOT_ADDR` 和 `HONEYPOT_AGENT_ADDR`。若需由 Server 直接托管前端，先执行 `npm --prefix web run build`。

需要从开发控制台分发 Agent 时，执行 `make agents VERSION=1.1.0` 生成 `downloads/` 下的各平台程序和模板包。已有隔离节点配置时，可使用 `make dev-agent` 读取 `./tmp/agent.json`。开发配置与节点状态应保留在版本管理之外。

### 构建发布包

当前 `Makefile` 默认 `VERSION=1.1.0`；构建 `v1.1.0` 发行包时可执行（亦可显式传入 `VERSION=1.1.0`）：

```bash
make release-server VERSION=1.1.0 TARGET_OS=linux TARGET_ARCH=amd64
make release-server-only VERSION=1.1.0 TARGET_OS=linux TARGET_ARCH=amd64
make release-server VERSION=1.1.0 TARGET_OS=windows TARGET_ARCH=amd64
make release-agent VERSION=1.1.0 TARGET_OS=linux TARGET_ARCH=arm64
make release-agents VERSION=1.1.0
```

每条命令独立运行。全量 Linux amd64 包为 `dist/honeynet-server-1.1.0-linux-amd64.tar.gz`，摘要文件追加 `.sha256`，归档内部包含 `VERSION` 与 `SHA256SUMS`。`release-agents` 构建全部 10 个节点目标。`make build` 构建当前平台的 `honeynet-server`、`honeynet-agent` 与 `honeynet-agent-guard`，不能替代发行包。

### 测试选择

| 范围 | 命令 | 环境或关注点 |
| --- | --- | --- |
| 常规检查 | `make test` | 脚本语法、Go 单元测试和前端 TypeScript 检查 |
| 静态分析与竞态 | `go vet ./...`、`go test -race ./cmd/... ./internal/...` | 使用支持竞态检测的平台 |
| 发布与安装脚本 | `make test-release`、`make test-agent-cross` | 检查打包内容（含 `003`、`VERSION`/`SHA256SUMS`、`honeynet-edge-agent.service`）、10 平台交叉编译、校验文件与隔离安装用例 |
| 控制台 | `npm --prefix web run test:operations` | 构建前端，使用本机 Chrome 和隔离服务。可通过 `CHROME_CHANNEL` 选择可用通道 |
| 数据迁移与升级 | `./scripts/test-migration-rehearsal.sh`、`WITH_CLICKHOUSE=1 ./scripts/test-linux-upgrade.sh` | 需本机 Docker 和脚本指定的数据库镜像 |
| 节点覆盖与通知 | `make test-coverage`、`make test-soar` | 分别核对多节点隔离环境与本机签名通知 |
| 备份工具 | `make test-backup`、`make test-offsite` | 先核对各脚本所需工具和临时空间 |
| Windows | `make test-windows`、`make test-windows-cross` | 需要 PowerShell，交叉编译检查不能代替目标机的服务验收 |

`make smoke-pot-control` 会在指定运行环境创建、修改、启停并删除测试实例。只在专用的测试 Server 与 Agent 上执行。

### 源码导航

| 目录 | 职责 |
| --- | --- |
| `cmd/server`、`cmd/agent`、`cmd/agent-guard` | 管理端（含 `activate`/`webclone`/`backfill-correlation`）、节点端和 Linux / macOS 守护器入口 |
| `internal/httpapi`、`internal/store`、`internal/analytics` | 管理 API（含 HA/MCP/Response/WebBundle/MITRE/Scenarios）、权限、业务存储与 ClickHouse `003` 分析 |
| `internal/ingest`、`internal/correlation`、`internal/vault`、`internal/observability` | 异步 WAL 分片摄取、四级收敛引擎（含 3 条时序规则）、`HNVAULT1` 加密保险柜与原生 `/metrics` |
| `internal/webclone`、`internal/webtemplate`、`internal/steering` | 纯 Go 门户克隆、自定义模板与 WAF / Dark-IP / BGP 控制逻辑 |
| `internal/agent`、`internal/agentupdate`、`internal/nodepki` | 监听（125 可运行服务）、`edge_lite` 隧道、封禁与响应/PCAP、12 类诱饵、感知、分段队列、升级与证书 |
| `internal/detection`、`internal/decoyconfig`、`internal/alerting`、`internal/ai`、`internal/geoip`、`internal/threatintel` | 85 内置规则 + 54 YARA 定义（46 文件，53 可移植）+ ATT&CK v15 + 结构哈希、12 诱饵与 `.docx` 生成、告警投递、模型调用、地理归属与离线情报 |
| `web`、`configs`、`deploy`、`scripts` | React 控制台、样例配置、服务定义（含 `honeynet-edge-agent.service`）、安装与测试 |
| `honeypot-templates-server`、`cve-rules-decrypted/Yara` | 内置 67 套多资源 Web 诱捕模板与被动检测规则 |

## 许可与反馈

自有代码适用 [PolyForm Noncommercial License 1.0.0](../LICENSE)，**未经版权持有人（Ta0ing）书面授权，禁止任何形式的商业使用**（再分发须保留 `Required Notice: Copyright 2026 Ta0ing`）；第三方软件与资源遵循[各自的授权声明](../THIRD_PARTY_NOTICES.md)。一般问题可在 [GitHub Issues](https://github.com/Ta0ing/Honeynet/issues) 描述版本、平台、复现条件和脱敏结果。请按[安全政策](../SECURITY.md)私下报告潜在漏洞。
