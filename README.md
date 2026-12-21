# Honeynet

**简体中文** · [繁體中文](README.zh-TW.md) · [English](README.en.md)

**Honeynet** 是面向 Linux、macOS (Darwin)、Windows 与容器环境的主动欺骗防御与蜜网运营平台——以多网络域隔离、L7/L3/L2 主动流量牵引与回执驱动的控制闭环，将分散的静态诱捕升级为可证明、可回滚、零伪造归因的企业级欺骗防线。

[发行版下载 (v0.29.0)](https://github.com/Ta0ing/Honeynet/releases/tag/v0.29.0) · [架构本质](#架构本质与三维平面) · [全景导览 (21 图)](#全景控制台导览) · [安全不变量](#核心工程与安全不变量) · [全平台矩阵](#组件与全平台支持矩阵) · [Linux 试运行](#linux-单机试运行) · [操作手册](docs/guide.md) · [更新记录](CHANGELOG.md)

> **合规与安全边界**：仅限在自有或取得明确书面授权的网络中使用，并遵守 [PolyForm 非商业许可 1.0.0](LICENSE)。生产部署须严格隔离管理平面与诱捕平面；攻击事件默认保留原始报文且不开启展示脱敏，上线前请核查[访问权限与敏感数据脱敏设置](docs/guide.md#规则与敏感数据)。

---

## 架构本质与三维平面

传统静态蜜罐受困于两项结构性缺陷：**被动等待**（依赖攻击者偶然扫中固定端口，而针对业务网关与暗网地址空间的试探被白白放过）与**扁平网络歧义**（跨 VLAN / VRF / VPC / DMZ 的重叠私网地址令资产归属失真，甚至潜藏误绑生产 IP 的风险）。

Honeynet 从第一性原理出发，将欺骗防御解耦为**三个正交平面**（详见[多网络域与流量牵引控制契约](docs/reviews/2026-12-21-traffic-steering-and-domains.md)）：

1. **拓扑与多平台运行平面（Topology & Multi-Platform Runtime）**：以 `(network_domain, ip)` 二元组作为全局寻址基石，彻底消除跨 `flat` / `vlan` / `vrf` / `vpc` / `dmz` / `ot` 重叠私网冲突；`100% Pure-Go`（`CGO_ENABLED=0`）Agent 覆盖 **10 种 OS/架构**与不可变容器，支持多网卡精细域绑定、`HTTP/HTTPS/SOCKS5` 出口代理，以及零密钥（Zero-PKI）L4 TCP / HTTP `CONNECT` TLS 1.3 mTLS 透传中继（`honeynet-agent relay`）。
2. **主动流量牵引平面（Unified Traffic Steering）**：统一 **L7 源向牵引**（联动 OpenResty、Nginx、Envoy、雷池 SafeLine 将命中规则的攻击源透明切入蜜罐，凭借「可信代理 CIDR + `X-Honeynet-Traction-Sig` HMAC-SHA256 时间窗验签」双门禁实现零伪造源溯源、落盘前剥离签名头与一键紧急熔断 Kill-Switch）与 **L3/L2 目的向迁移**（基于纯离线台账集合差集**零扫描**识别空闲 IP，成对生成华为 VRP、H3C Comware、Cisco IOS-XE、VyOS / FRR、Linux `iproute2` PBR 下发与回滚脚本并强校验 SHA-256 摘要回执；Agent 侧通过纯 Go Netlink `RT_TABLE_LOCAL`（`proto 190`）+ `IP_FREEBIND` 蜜洞终结流量，或在 L2 模式下遵循 RFC 5227 实现 `<50ms` 实时冲突礼让）。
3. **高保真取证与控制论运营平面（Forensics & Receipt-Driven Ops）**：所有蜜罐实例、牵引租约、检测规则与通知外发均以单调递增 `revision` 对齐实测回执（Receipt），严格区分「目标已下发」与「现场已生效」；平台**默认无需大模型即可完整运行**，可按实例开启本地 Web 探测限流、[动态业务交互](docs/reviews/2026-12-12-ai-interaction.md)、[中英文对话](docs/reviews/2026-12-12-chat.md)与只读 [SSH/Telnet 模拟终端](docs/reviews/2026-12-12-simulated-terminal.md)，全链路还原 `直连命中`、`WAF 牵引` 与 `空闲 IP 迁移` 证据轨迹。

```mermaid
flowchart LR
  subgraph Steering["1. 主动流量牵引平面 (Unified Traffic Steering)"]
    Direct["直连探测与横向访问"]
    WAF["L7 WAF 源向牵引 (OpenResty / Nginx / Envoy / SafeLine)"]
    Router["L3/L2 空闲 IP 迁移 (VRP / Comware / IOS-XE / VyOS / Linux PBR)"]
  end

  subgraph Runtime["2. 拓扑与多平台运行平面 (Domain-Scoped Pure-Go Runtime)"]
    Verify["双门禁 HMAC 验签 · Netlink RT_TABLE_LOCAL · RFC 5227 礼让"]
    Pots["103 项蜜罐服务 · 蜜饵监控 · AF_PACKET 扫描感知 · 只读模拟交互"]
    Transport["直连 / HTTP(S) & SOCKS5 代理 / 零密钥 TLS 1.3 mTLS 透传中继"]
  end

  subgraph Control["3. 高保真取证与控制论运营平面 (Forensics & Receipt-Driven Ops)"]
    Gateway["mTLS 1.3 节点网关 (:8443 SPIFFE 身份隔离)"]
    Engine["控制闭环 (:8080 Revision 回执 · 规则复核 · Pi 简报 · Kill-Switch)"]
    Storage["双存储引擎 (MySQL 8 控制事务 + 可选 ClickHouse 事件分析)"]
  end

  Direct --> Pots
  WAF -->|"Trusted CIDR + HMAC-SHA256"| Verify
  Router -->|"受保护地址旁路 + 摘要回执"| Verify
  Verify --> Pots
  Pots --> Transport
  Transport <-->|"mTLS 1.3 (断点续传队列 / 配置与租约同步)"| Gateway
  Gateway <--> Engine
  Engine <--> Storage
  Engine -.->|"ETag 增量 Feed / Webhook / 熔断"| WAF
  Engine -.->|"离线差集候选 / PBR 下发与回滚命令"| Router
```

---

## 全景控制台导览

以下 21 幅 `16:10 @2x` 界面截图全部采自隔离实验环境（仅使用 RFC 5737 / RFC 3849 文档保留地址与合成样本），完整呈现从流量编排、节点治理到溯源研判与值班交接的运营闭环。

![Honeynet 控制台总览](docs/screenshots/overview.png)
<sub>**全局运营概览（`overview`）** — 一屏聚合待确认高危告警、近 24 小时攻击趋势、多网络域牵引态势、节点投递健康与业务地址覆盖巡检。</sub>

### 篇章一：主动流量牵引与多网络域编排

| 流量牵引与网络域控制面 | 接入代码、路由脚本与覆盖核验 |
| --- | --- |
| ![WAF 攻击流量牵引](docs/screenshots/steering-waf.png)<br><sub>**WAF 源向牵引工作台** — 按网络域管理 OpenResty / Nginx / Envoy / 雷池连接器、牵引策略、活跃租约与一键紧急熔断（Kill-Switch）。</sub> | ![WAF 接入代码片段](docs/screenshots/steering-waf-snippets.png)<br><sub>**WAF 接入代码与验签模板** — 自动生成含 HMAC-SHA256 `v1` 时间窗签名头、`ETag` 增量拉取与故障旁路逻辑的配置片段。</sub> |
| ![空闲 IP 迁移工作台](docs/screenshots/steering-darkip.png)<br><sub>**空闲 IP 目的向迁移** — 纯离线集合差集预览安全候选暗 IP，跟踪节点 Netlink / L2 同步状态与二层冲突自动礼让记录。</sub> | ![多厂商 PBR 下发与回滚脚本](docs/screenshots/steering-pbr-commands.png)<br><sub>**多厂商路由/PBR 脚本与摘要回执** — 成对生成华为 VRP、H3C Comware、Cisco IOS-XE、VyOS 与 Linux PBR 命令（前置受保护地址旁路）并核验 SHA-256 回执。</sub> |
| ![多网络域与保护地址管理](docs/screenshots/network-domains.png)<br><sub>**多网络域与受保护地址台账** — 按 `flat` / `vlan` / `vrf` / `vpc` / `dmz` / `ot` 隔离网段、受保护关键业务 IP、已知活跃资产与域级代理/中继参数。</sub> | ![业务地址覆盖核查](docs/screenshots/coverage-scopes.png)<br><sub>**按域隔离的业务地址覆盖核查** — 基于 `(network_domain, ip)` 比对授权清单、明确监听绑定与有效心跳，消除重叠私网段归属歧义。</sub> |

### 篇章二：多平台节点拓扑、蜜罐与蜜饵治理

| 节点健康、蜜罐矩阵与蜜饵治理 | 跨平台接入、实例与模板配置 |
| --- | --- |
| ![节点运行健康与队列水位](docs/screenshots/agent-health.png)<br><sub>**多平台节点健康与自适应投递** — 逐节点核查多网卡清单、配置与规则修订号回执、待传队列水位、确认延迟与承压趋势预测。</sub> | ![跨平台节点接入向导](docs/screenshots/node-onboarding.png)<br><sub>**跨平台节点一键接入** — 为 Linux、macOS (`launchd`)、Windows Service 与 Docker 容器生成一次性 mTLS 注册命令，自动注入所属域代理或中继地址。</sub> |
| ![蜜罐服务能力矩阵](docs/screenshots/pots-matrix.png)<br><sub>**103 项蜜罐服务能力矩阵** — 覆盖 Web、SSH/Telnet、数据库、消息队列、邮件目录及 Modbus/S7comm/BACnet 工控协议，实时对照节点上报能力。</sub> | ![蜜罐实例精细配置](docs/screenshots/instances.png)<br><sub>**蜜罐实例绑定与交互策略** — 精细指定网卡地址与端口，对照期望状态与节点实测回执，按实例启用本地探测限流或模拟交互。</sub> |
| ![文件与凭据蜜饵治理](docs/screenshots/decoys.png)<br><sub>**文件、凭据与网络蜜饵管理** — 跟踪合成诱饵部署摘要、所有权清单与访问告警；停用时仅清理内容未变的自有文件，严守宿主机安全边界。</sub> | ![只读合成 Web 模板](docs/screenshots/templates.png)<br><sub>**只读合成 Web 资源与 YAML 模板** — 内置 67 套无外链静态合成页面，支持通过严格校验的自定义 YAML 路由快速编排业务诱捕门户。</sub> |

### 篇章三：告警归并、溯源取证与交互回放

| 告警档案、报文证据与来源画像 | 事件溯源流、交互轨迹与扫描感知 |
| --- | --- |
| ![告警研判与事件档案](docs/screenshots/alerts-incidents.png)<br><sub>**告警研判与调查档案归并** — 聚焦高危待确认告警，支持将同来源、同窗口关联告警归并为结构化调查事件档案并追踪 SOAR 外发状态。</sub> | ![多维溯源攻击事件流](docs/screenshots/attack-events.png)<br><sub>**全量攻击事件与路径溯源** — 支持按网络域与来源路径（`直连命中` / `WAF 牵引` / `空闲 IP 迁移`）、协议及检测规则毫秒级检索过滤。</sub> |
| ![原始报文证据与归因凭证](docs/screenshots/event-evidence.png)<br><sub>**高保真报文证据与验签归因** — 完整呈现原始请求载荷、WAF 牵引 HMAC 验签凭证、原始目标 Host/URI、离线情报标签与敏感原文查阅审计。</sub> | ![会话交互时间线](docs/screenshots/interaction-timeline.png)<br><sub>**64 步会话交互回放轨迹** — 按会话还原 Web 状态页、中英文业务问答与只读 SSH/Telnet 模拟终端的意图识别、响应来源及本地回退原因。</sub> |
| ![攻击来源聚合画像](docs/screenshots/attack-sources.png)<br><sub>**攻击来源画像与跨服务轨迹** — 聚合同一攻击源在 24 小时 / 7 天内触达的网络域、目标服务、WAF 牵引命中次数与空闲 IP 触碰频次。</sub> | ![被动端口扫描感知](docs/screenshots/scan-awareness.png)<br><sub>**AF_PACKET 被动扫描感知** — 零额外端口占用、零防火墙改写，被动聚合到达网卡的 TCP SYN / UDP 扫描行为并识别横向探测峰值。</sub> |

### 篇章四：值班交接简报与实时态势大屏

| Pi 值班运营简报与基线跟进 | 实时安全态势监控大屏 |
| --- | --- |
| ![Pi 运营简报与跟进闭环](docs/screenshots/pi-review.png)<br><sub>**Pi 值班简报与「我的跟进」** — 无需大模型即可生成本地值班快照，严格区分部署回执、模型配置与实际响应，支持一键锁定基线持续复核恢复进展。</sub> | ![实时安全态势大屏](docs/screenshots/monitor.png)<br><sub>**实时安全态势监控大屏** — 面向安全运营中心（SOC）展示实时捕获速率、跨网络域攻击热力、高频目标服务与节点在线健康矩阵。</sub> |

---

## 核心工程与安全不变量

Honeynet 将生产网安全边界编码为不可绕过的运行时不变量，杜绝欺骗设施反伤业务网络：

| 安全不变量 | 工程实现与故障闭锁机制 |
| --- | --- |
| **受保护地址并集闭锁**<br>`Protected-IP Fail-Closed` | 自动求并各网络域 `protected_addrs`、网关及节点管理 IP：WAF 牵引命中立即返回 `HTTP 409 PROTECTED_ADDRESS`；多厂商 PBR 脚本强制前置最高优先级 `return/permit` 旁路规则；Agent 底层拒绝绑定或宣告任何受保护地址。 |
| **零未授权网段扫描**<br>`Zero Subnet Scanning` | 空闲 IP 候选推导与[业务地址覆盖核查](docs/reviews/2026-12-12-coverage.md)完全基于离线台账集合差集（`CIDR \ (受保护地址 ∪ 已知活跃资产 ∪ 已绑定监听)`），绝不向生产网段主动发包探测。 |
| **双门禁零伪造源归因**<br>`Two-Gate Zero-Spoofing` | 仅当「连接对端 IP 命中 `trusted_proxies` CIDR」**且**「`X-Honeynet-Traction-Sig` HMAC-SHA256 时间窗验签通过」时才采信 `waf_traction` 攻击源，并在入库前剥离签名头；任一校验失败立即降级为 `direct` 直连取证。 |
| **毫秒级冲突礼让与崩溃自愈**<br>`<50ms Yield & Guard Heal` | L2 模式遵循 RFC 5227 被动监听 ARP/NDP，侦测到真实主机地址声明后 `<50ms` 内主动退让并上报 `conflict_yielded`；`honeynet-agent-guard` 每次启动前按 `RT_TABLE_LOCAL (255) + proto 190` 精确清扫异常断电遗留的蜜洞路由，绝不触碰内核系统路由。 |
| **离线优先与默认静默 AI**<br>`Offline-First Optional AI` | 无任何云服务或大模型即可完整运行；`ai.enabled: false`、`send_raw_packet: false` 与全部交互开关出厂默认关闭。[模拟终端](docs/reviews/2026-12-12-simulated-terminal.md)与[本地专用模型](docs/reviews/2026-12-13-model.md)绝不执行真实系统命令或访问宿主机业务文件。 |
| **双端口 mTLS 1.3 与双存储**<br>`SPIFFE mTLS & Dual-Store` | 控制台（`:8080`）与节点网关（`:8443`）物理分离；节点通信强制 TLS 1.3 双向认证并校验 `spiffe://honeynet/node/<id>` 证书身份。MySQL 8 承载强一致控制事务与回执，可选 [ClickHouse](docs/guide.md#配置-clickhouse) 承载高吞吐事件分析。 |

---

## 组件与全平台支持矩阵

| 组件 | 适用场景与核心职责 | 支持操作系统与架构 |
| --- | --- | --- |
| **`honeynet-server`**<br>（全量包 / `server-only` 包） | 提供 Web 控制台、管理 API（`:8080`）、mTLS 1.3 节点网关（`:8443`）、规则复核、流量牵引控制面、告警与 Pi 简报。依赖 [MySQL 8](docs/guide.md#准备数据库)，可选 [ClickHouse](docs/guide.md#配置-clickhouse)。全量包内置同机 Agent、只读合成 Web 资源与 10 平台节点分发包。 | **Linux**：`amd64`、`arm64`（`.tar.gz`）<br>**Windows**：`amd64`、`386`（`.zip`） |
| **`honeynet-agent`**<br>（100% Pure-Go `CGO_ENABLED=0`） | 无需本地数据库或 Docker。承载 103 项蜜罐服务、[蜜饵监控](docs/guide.md#蜜饵与被动感知)、AF_PACKET 扫描感知、WAF 双门禁验签、Netlink / RFC 5227 空闲 IP 终结与断点续传事件队列；Linux / macOS 配套 `honeynet-agent-guard` 守护回滚与路由自愈。 | **Linux**：`amd64`、`arm64`、`386`、`arm` (ARMv7)、`loong64`（`systemd`）<br>**macOS (Darwin)**：`amd64`、`arm64`（`launchd`）<br>**Windows**：`amd64`、`arm64`、`386`（Windows Service）<br>**Docker**：不可变容器（[`deploy/docker/Dockerfile.agent`](deploy/docker/Dockerfile.agent)） |
| **`honeynet-agent relay`**<br>（零密钥 mTLS 透传中继） | 由同一 `honeynet-agent` 二进制直接提供。以无状态 L4 TCP 或 HTTP `CONNECT` 透传 TLS 1.3 mTLS 字节流，**不持有任何私钥或证书、不卸载 TLS**，安全打通隔离 DMZ / VLAN / OT 网段至 Server `:8443` 网关。 | 与 `honeynet-agent` 相同（覆盖全部 **10 种原生 OS/架构**及 Docker 容器） |

> **预编译发行版与源码构建说明（[`v0.29.0`](https://github.com/Ta0ing/Honeynet/releases/tag/v0.29.0)）**：
> - **官方预编译发行包（GitHub Releases [`v0.29.0`](https://github.com/Ta0ing/Honeynet/releases/tag/v0.29.0)）**：已正式发布全部 **4 个 Server 全量包**（Linux `amd64`/`arm64` `.tar.gz`、Windows `amd64`/`386` `.zip`）与全部 **10 个独立 Pure-Go Agent 包**（Linux `386`/`amd64`/`arm`/`arm64`/`loong64`、macOS Darwin `amd64`/`arm64`、Windows `386`/`amd64`/`arm64`），随附同名 `.sha256` 校验文件与汇总 `SHA256SUMS`。控制台界面、操作手册与包内文档统一使用简体中文。
> - **从源码构建**：也可按下方[开发与验证](#开发与验证)通过 `make release-server VERSION=0.29.0 ...` 与 `make release-agents VERSION=0.29.0` 一键构建全套发行包；不可变容器节点可直接构建 [`deploy/docker/Dockerfile.agent`](deploy/docker/Dockerfile.agent)。

---

## 快速部署与运维闭环

若仅需在无服务环境下快速体验事件投递、队列压测与故障恢复，可直接运行免安装的[隔离演示与排障脚本](docs/isolated-demo.md)。存量环境升级请先阅读[升级与恢复](#升级与恢复)。

### Linux 单机试运行

**准备一台全新的 Linux `amd64` 隔离主机**（安装器将注册 `systemd` 服务并初始化数据库，内置 Agent 默认以 `root` 运行）：

- 确认主机具备 `systemd`、`sudo`、`bash`、`tar`、`sha256sum`、`curl` 与 `python3`（建议 3.11+，且 `curl` 与 Python 均支持 TLS 1.3）。
- 在 MySQL 8 中[创建专用空库](docs/guide.md#准备数据库)，授予应用账号建表与结构迁移权限。
- 从 [`v0.29.0` 发布页](https://github.com/Ta0ing/Honeynet/releases/tag/v0.29.0)下载全量包 `honeynet-server-0.29.0-linux-amd64.tar.gz` 及同名 `.sha256` 校验文件至同一空目录（也可使用源码构建的同版本安装包；勿使用 GitHub 自动生成的源码压缩包）。

以下示例跳过 ClickHouse（无需 Docker），并将控制台、节点网关及 5 个初始蜜罐全部约束在 `127.0.0.1` 回环地址。跨主机分布式部署前请先阅读[规划网络](docs/guide.md#规划网络)。

**1. 校验摘要、安装服务并执行首装自检**（校验失败立即终止；请妥善保存终端首次输出的初始 `admin` 口令）：

```bash
(
  set -eu
  archive=honeynet-server-0.29.0-linux-amd64.tar.gz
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
  sudo python3 scripts/check-first-boot.py --version 0.29.0 --console-port 8080
)
```

**2. 验证首条捕获事件**：当自检输出 `PASS` 后，按[证书与登录说明](docs/guide.md#证书与登录)核对 CA 指纹并仅信任 `/var/lib/honeynet/pki/ca.crt` 公有证书。登录 `https://127.0.0.1:8080`，随后访问本机初始 Web 蜜罐 `http://127.0.0.1:18080/`，即可在「**调查 → 攻击事件**」中核对该次访问记录与回执状态。

### 跨平台节点与复杂网络接入

在控制台「**蜜网 → 节点管理 → 增加节点**」创建节点后，系统会按目标平台与所属[网络域](docs/guide.md#网络域与多平台节点)自动生成带一次性注册令牌与 CA 指纹锁定的接入命令（详见[接入远程节点](docs/guide.md#接入远程节点)）：

- **Linux (`systemd`) / macOS (`launchd`) / Windows Service**：离线或独立包分别通过 `scripts/install-agent.sh`、`scripts/install-agent-darwin.sh`（注册 `com.honeynet.agent` 系统守护进程与 `honeynet-agent-guard`）及管理员 PowerShell `scripts/install-agent.ps1` 完成证书签发与服务托管。
- **不可变 Docker 容器节点**：通过 [`deploy/docker/Dockerfile.agent`](deploy/docker/Dockerfile.agent) 构建镜像，挂载 `/var/lib/honeynet-agent` 状态卷并以 `--disable-self-update` 运行，适配容器编排与只读根文件系统。
- **网络域归属、出口代理与零密钥 mTLS 中继**：跨 VLAN / DMZ / OT 边界接入时，可在边界主机启动无状态透传中继，并让隔离区 Agent 通过 `--domain` 与 `--proxy`（或域级 `agent_public_url`）安全回连：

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

### Windows 安装

在支持 TLS 1.3 的全新 Windows 主机上准备 MySQL 8，以管理员身份启动 PowerShell。下载 `honeynet-server-0.29.0-windows-amd64.zip`（或源码构建包）与对应的 `.zip.sha256`，先使用 `Get-FileHash -Algorithm SHA256` 校验摘要无误后再解压。参照 [Windows 安装手册](docs/guide.md#windows-安装)核对安装参数，单机试运行保留回环地址、`-ConsoleTLS` 与 `-LocalBuiltin` 参数执行 `.\scripts\install-server.ps1`。

### 升级与恢复

1. **备份与迁移预检**：严格执行[备份与恢复验证](docs/guide.md#备份与迁移)，完整保留旧版安装包、MySQL 数据、配置文件、PKI 私钥与签名快照及节点状态目录（启用 ClickHouse 时单独备份）。对存量数据库运行 `scripts/check-migration.sh` 只读预检，出现 `BLOCK` 时立即中止升级。
2. **先 Server 后 Agent 分步演进**：沿用原安装参数先升级 Server，再更新各独立节点。Linux 节点支持控制台 Ed25519 签名校验与 `agent-guard` [远程灰度升级](docs/guide.md#agent-灰度升级)；Windows 与 macOS 节点使用离线安装包升级，容器节点直接滚动替换镜像。
3. **回执核验与降级边界**：升级后逐一核对运行版本号、配置与牵引租约回执、检测规则摘要及队列排空速率。注意文件级回滚不会撤销已执行的数据库结构迁移，退回旧版前须按[降级兼容性说明](docs/guide.md#退回旧版本)核查。

### 开发与验证

从仓库根目录执行。构建依赖 Go `1.26.12`、Node.js `22.19.0+`、npm、Python `3.8+`（部分集成验收脚本建议 `3.11+`）与 GNU Make；运行基于 SQLite 的单元测试需启用 CGO 并配备 C 编译器。

```bash
npm --prefix web ci --ignore-scripts
make test
make release-server VERSION=0.29.0 TARGET_OS=linux TARGET_ARCH=amd64
make release-agents VERSION=0.29.0
```

构建产物与 `.sha256` 校验文件输出至 `dist/`。更多全链路回归、交叉编译与打包校验（如 `make test-agent-cross`、`make test-release`）请参阅[开发与验证手册](docs/guide.md#开发与验证)与[贡献指南](CONTRIBUTING.md)。

---

## 许可与安全反馈

- **非商业授权与保留声明**：Honeynet 自有代码按 [PolyForm Noncommercial License 1.0.0](LICENSE) 授权，仅限非商业研究、教学实验、公益机构、政府机构及条款明确允许的非商业用途。分发软件副本或衍生作品时，必须附上完整许可条款或其官方链接，并原样保留 `LICENSE` 中的 `Required Notice: Copyright 2026 Ta0ing` 声明。第三方组件遵循[各自许可声明](THIRD_PARTY_NOTICES.md)，再分发前须逐项核实[被动检测规则](THIRD_PARTY_NOTICES.md#passive-detection-rules)的授权范围。
- **数据安全与漏洞私密报告**：开启界面展示脱敏不会抹除底层数据库已持久化的原始请求。请严格限制数据库、死信队列、日志与备份文件的访问权限，切勿在宿主机执行捕获到的攻击载荷或打开可疑样本。功能探讨与一般问题欢迎提交 [GitHub Issue](https://github.com/Ta0ing/Honeynet/issues)；潜在安全漏洞请按[安全政策](SECURITY.md)私下报告，切勿在公开工单中附带真实捕获事件、生产配置或凭据。
