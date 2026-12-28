# Honeynet

**简体中文** · [繁體中文](README.zh-TW.md) · [English](README.en.md)

**Honeynet** 是面向 Linux、macOS (Darwin)、Windows 与容器环境的主动欺骗防御与蜜网运营平台——以多网络域隔离、L7/L3/L2 主动流量牵引与边缘零驻留 L4 投射、四级信号自动收敛以及回执驱动的控制闭环，将分散的静态诱捕升级为可证明、可回滚、零伪造归因的企业级欺骗防线。

[构建与发行 (v1.1.0)](CHANGELOG.md#110---2026-12-28) · [在线演示](#在线演示环境) · [架构本质](#架构本质与三维平面) · [全景导览 (30 图)](#全景控制台导览) · [安全不变量](#核心工程与安全不变量) · [全平台矩阵](#组件与全平台支持矩阵) · [Linux 试运行](#linux-单机试运行) · [安装指南](docs/软件安装指南.md) · [用户手册](docs/用户手册.md) · [产品白皮书](docs/产品白皮书.md) · [操作手册](docs/guide.md) · [更新记录](CHANGELOG.md)

> **合规与安全边界**：仅限在自有或取得明确书面授权的网络中使用，并遵守 [PolyForm 非商业许可 1.0.0](LICENSE)（**未经版权持有人书面授权，禁止任何形式的商业使用**）。生产部署须严格隔离管理平面与诱捕平面；攻击事件默认保留原始报文且不开启展示脱敏，上线前请核查[访问权限与敏感数据脱敏设置](docs/guide.md#规则mitre-v15-矩阵与敏感数据)。

---

## 在线演示环境

| 项目 | 值 |
| --- | --- |
| 访问地址 | [https://47.96.80.162/login](https://47.96.80.162/login)（已实机升级至 `v1.1.0`，Ubuntu 24.04.4 + MySQL 8.0.46） |
| 演示账号 | `admin` |
| 演示密码 | `72af62f5283bb6a94effe69b4e3be7fc565677a5989a3422` |
| 快速上手 | 登录后可查看首屏 **上线准备清单（6 步）**、点击顶栏 **`? 新手引导`** 启动 **功能导览**，或按 **`⌘K` / `Ctrl+K`** 全局跳转与直查 IP |

> **演示说明**：该环境仅用于控制台功能评估与体验，请勿接入生产资产或上传敏感数据；演示数据可能定期重置，请勿修改密码或破坏在线服务状态。

---

## 架构本质与三维平面

传统静态蜜罐受困于两项结构性缺陷：**被动等待**（依赖攻击者偶然扫中固定端口，而针对业务网关与暗网地址空间的试探被白白放过）与**扁平网络歧义**（跨 VLAN / VRF / VPC / DMZ 的重叠私网地址令资产归属失真，甚至潜藏误绑生产 IP 的风险）。

Honeynet 从第一性原理出发，将欺骗防御解耦为**三个正交平面**（详见[多网络域与流量牵引控制契约](docs/reviews/2026-12-21-traffic-steering-and-domains.md)）：

1. **拓扑与多平台运行平面（Topology & Multi-Platform Runtime）**：以 `(network_domain, ip)` 二元组作为全局寻址基石，彻底消除跨 `flat` / `vlan` / `vrf` / `vpc` / `dmz` / `ot` 重叠私网冲突；`100% Pure-Go`（`CGO_ENABLED=0`）Agent 覆盖 **10 种 OS/架构**与不可变容器，支持 `--role full|edge_lite|sandbox` 三态运行角色——`edge_lite` 在边缘宿主硬关闭本地蜜罐与模板加载并通过 `AllThreadsSyscall` 永久剥离无关文件权限（配合 `honeynet-edge-agent.service`），经 SPIFFE mTLS 1.3 直连沙箱或 `:8443` 网关桥接将原始 L4 字节流无损投射至隔离 `sandbox` 节点（`edge_forward` 溯源且完整保留 TLS `JA3` / SSH `HASSH`）。完整包承载 **67 套生产级实采多资源 Web 诱捕服务树**（近 3,000 个真实 HTML / CSS / JS / 字体 / 图形验证码 / `favicon.ico` / `.res` 文件）、**22 项纯 Go 云原生 / 企业应用 / AI / SSL-VPN 高频服务模板**（涵盖 6 项云原生 `k8s-apiserver`、`docker-registry`、`spring-actuator`、`nacos`、`xxl-job`、`minio-console` 与 16 项 Wave 7 新增 `ollama`/`vllm-gateway`/`dify`/`langflow`/`harbor`/`etcd`/`consul`/`vault`/`grafana`/`prometheus`/`rabbitmq`/`activemq`/`sonarqube`/`nexus`/`keycloak`/`fortigate-sslvpn`，内建结构化 `env_schema` 参数契约与 CVE `vulnerability_notes`）与 36 项基础多协议/自定义模板蜜罐，共计 **125 项全可运行服务目录条目**；提供 **6 套多蜜罐场景蓝图**（跨服务非冲突端口分配与跨蜜罐追踪令牌自动联动）与 **9 套一致性主机指纹配置**；新增纯 Go 授权门户克隆器（`WebBundle`，支持授权 URL 反 SSRF 抓取、`409 PROTECTED_ADDRESS` 闭锁、`favicon` `mmh3` 计算与离线 `.har`/`.zip` 导入，经 mTLS `.tar.zst` CAS 同步免重启挂载）。SCP/SFTP/FTP/HTTP 上传样本支持 `<=256 KiB` 内存缓冲并自动溢写受管 `0600` 临时文件（硬上限 `<=16 MiB`），经去重流式上传存入 Server 保险柜；Agent 默认启用追加式分段环形队列（`--segmented-queue=true`，`4 MiB × 16 = 64 MiB`），并内置 L1–L3 合规被动人机与自动化扫描鉴别器（`ClientAssessment`）、跨平台无锁诱饵监控及零密钥 L4/CONNECT mTLS 透传中继（`honeynet-agent relay`）。
2. **主动流量牵引与封禁响应平面（Unified Traffic Steering, BGP & Guarded Response）**：统一 **L7 源向牵引**（联动 OpenResty、Nginx、Envoy、雷池 SafeLine，凭借「可信代理 CIDR + `X-Honeynet-Traction-Sig` HMAC-SHA256 时间窗验签」双门禁、`hn_tract_sid` 共享 NAT 会话粘滞欺骗与紧急熔断 Kill-Switch）、**L3/L2 目的向迁移及 BGP `/32` · IPv6 `/128` 动态宣告**（基于离线台账与被动存活观测差集**零扫描**识别空闲 IP；内置 Pure-Go RFC 4271 / RFC 4760 MP-BGP `/32` · `/128` Speaker，支持 `COMMUNITIES`、eBGP Multihop TTL、Linux `TCP_MD5SIG` 与秒级 `withdraw-all`；Agent 通过 Netlink `RT_TABLE_LOCAL`、`IP_FREEBIND`、`darkip.catchall` 全端口兜底、内核态 cBPF 扫描过滤及 RFC 5227 `<50ms` 冲突礼让终结流量），以及**回执驱动的封禁与响应（`response_leases` / `ResponsePolicy`）**（严格单主机 `/32` · `/128`、有限 TTL `60s..86400s` 与 `BuildProtectedSet` 双端闭锁，Linux 隔离表 `inet honeynet_guard_response` 首条豁免受保护集合并附带内核原生 `timeout`、macOS `pf` 锚点及 `honeynet-agent-guard` 崩溃自愈；Windows WFP 当前为显式存根，自动回落至上游 WAF/EDL；支持纯 Go `AF_PACKET` cBPF 按攻击源有界 `Ring-PCAP` 抓包 `<=16 MiB` 存入保险柜）。
3. **高保真取证、日志降噪关联与受控运营平面（Forensics, Correlation & Governed Ops）**：模块化控制面配合 `TestFrontendAPIRoutesMatchRegisteredServerContract` 路由契约门禁、内置 **8 阶段幂等交付账本与强制升级前检查/备份门禁（含 `vault/master.key`）**、`honeynet-server activate --node-ip` 现场无迁移 IP/PKI/CORS 重绑、MySQL 8 租约协调的无中间件多副本 HA 接缝（`server_instances`、`server_leases` 自退让、`250ms` `server_command_outbox`、`console_broadcast_log`）及零依赖原生 Prometheus **`/metrics`**（24 项指标族，附 `deploy/grafana/honeynet-overview.json` 看板与 `deploy/prometheus/honeynet-alerts.test.yml` 规则单测，受 `observability.metrics_token` / 回环门禁保护）。摄取流水线通过有界分段磁盘 WAL（`429 WAL_BACKPRESSURE`）与源亲和分片工作池驱动 **日志降噪与关联引擎（`Raw Event -> Alert -> 5 阶 AttackEpisode -> 强锚点跨 IP AttackerDossier`）**，并内置 **报告管理中心（`/reports`）**（纯 Go 生成 HTML / DOCX / PDF / XLSX，支持按网络域隔离、环比/同比涨跌 `deltas`、保留策略及经非 SOAR 告警通道定时推送脱敏摘要），内置 **85 条内嵌 Pure-Go 高信号检测规则**（14 个分类，边界感知、零朴素误报）与 **54 条 YARA 定义（46 个文件，其中 53 条可移植生效）**、**MITRE ATT&CK v15 14 战术 / 93 技术矩阵**（56 基础技术 + 37 子技术，真实库命中热度）、**3 条有序杀伤链时序规则**（`24h`/`6h`/`48h`，跨空闲翻篇保持同 IP 档案连续性）及 **`ComputeStructuralPayloadHash`** 多态载荷结构哈希；联动 **不可执行 `HNVAULT1` 内容寻址保险柜**（`zstd` + 分块 `XChaCha20-Poly1305` AEAD，`admin` 审计式 `zip_infected`/`hnv_raw` 下载）、`WebBundle` `<iframe sandbox="allow-scripts">` 预览工作台、**12 套追踪令牌诱饵模板与纯 Go 惰性 `.docx` 诱饵生成器**（零宏/零外部依赖，安全外部引用追踪）及 EDL / STIX 2.1 输出；**默认无需大模型且默认关闭 MCP（`ai.mcp_enabled: false`）**，启用后 `/api/v1/mcp` 仅向短期 SHA-256 访问令牌（`TTL <= 3600s`）开放 11 项脱敏只读工具与 7 项 Dry-Run 提案工具，所有变更提案（覆盖 4 类 `ActionKind`）强制人工交互会话携带 `confirm: true` 与 `proposal_sha256` 二次确认方可执行。

```mermaid
flowchart LR
  subgraph Steering["1. 主动牵引、边缘投射与封禁响应平面"]
    Direct["直连探测与横向访问"]
    WAF["L7 WAF 源向牵引 (OpenResty / Nginx / Envoy / SafeLine)"]
    Router["L3/L2 空闲 IP 迁移 · Pure-Go MP-BGP /32 · /128 · Guarded Response"]
    Edge["edge_lite 边缘 L4 mTLS 投射 (零本地蜜罐/模板)"]
  end

  subgraph Runtime["2. 拓扑与多平台运行平面 (Domain-Scoped Pure-Go Runtime)"]
    Verify["HMAC 双门禁 · Netlink RT_TABLE_LOCAL · Ring-PCAP · RFC 5227 礼让"]
    Pots["125 项可运行蜜罐 (67 实采 Web + 22 纯 Go 人格 + 36 基础/模板) + 6 场景蓝图 + WebBundle"]
    Transport["分段 WAL 队列 / 代理 / mTLS 中继 / <=16 MiB 样本流式上传"]
  end

  subgraph Control["3. 高保真取证、四级收敛与受控运营平面"]
    Gateway["mTLS 1.3 网关 (:8443 SPIFFE node/sandbox 隔离 & 隧道桥接)"]
    Engine["分段 WAL + 85 规则/MITRE v15/3 时序 -> AttackEpisode / Dossier + HNVAULT1"]
    Ops["MySQL 8 控制/HA 租约 + 原生/容器 ClickHouse (003) + /metrics + 默认关闭 MCP"]
  end

  Direct --> Pots
  WAF -->|"Trusted CIDR + HMAC-SHA256"| Verify
  Router -->|"受保护地址闭锁 + /32·/128 NLRI + 响应租约"| Verify
  Edge -->|"SPIFFE mTLS 1.3 透传五元组与 JA3/HASSH"| Pots
  Verify --> Pots
  Pots --> Transport
  Transport <-->|"mTLS 1.3 (分段队列 / HEAD-PUT 去重 / WebBundle CAS)"| Gateway
  Gateway <--> Engine
  Engine <--> Ops
  Ops -.->|"confirm: true 人工审批 / Episode 自动升级"| Router
```

---

## 全景控制台导览

以下 30 幅 `16:10 @2x` 界面截图全部采自隔离实验环境（仅使用 RFC 5737 / RFC 3849 文档保留地址或私网保留地址与脱敏实验数据），完整呈现从流量编排、生产级多资源 Web 诱捕门户与沙箱预览工作台到攻击事件、捕获凭据、追踪令牌溯源、周期安全报告与值班交接的运营闭环。

![Honeynet 控制台总览](docs/screenshots/overview.png)
<sub>**全局运营概览（`overview`）** — 一屏聚合待确认高危告警、近 24 小时攻击趋势、多网络域牵引态势、节点投递健康与业务地址覆盖巡检。</sub>

### 篇章一：主动流量牵引、BGP 黑洞与多网络域编排

| 流量牵引、BGP 与网络域控制面 | 接入代码、路由脚本、覆盖核验与节点健康 |
| --- | --- |
| ![WAF 攻击流量牵引](docs/screenshots/steering-waf.png)<br><sub>**WAF 源向牵引工作台** — 按网络域管理 OpenResty / Nginx / Envoy / 雷池连接器、牵引策略、活跃租约与一键紧急熔断（Kill-Switch）。</sub> | ![WAF 接入代码片段](docs/screenshots/steering-waf-snippets.png)<br><sub>**WAF 接入代码与验签模板** — 自动生成含 HMAC-SHA256 `v1` 时间窗签名头、`ETag` 增量拉取与故障旁路逻辑的配置片段。</sub> |
| ![空闲 IP 迁移工作台](docs/screenshots/steering-darkip.png)<br><sub>**空闲 IP 目的向迁移与全端口兜底** — 纯离线集合差集预览安全候选暗 IP，支持 `catch_all_ports` 全端口握手与节点 Netlink / L2 同步回执。</sub> | ![多厂商 PBR 下发与回滚脚本](docs/screenshots/steering-pbr-commands.png)<br><sub>**多厂商路由/PBR 脚本与摘要回执** — 成对生成华为 VRP、H3C Comware、Cisco IOS-XE、VyOS 与 Linux PBR 命令（前置受保护地址旁路）并核验 SHA-256 回执。</sub> |
| ![BGP /32 黑洞引流对等体](docs/screenshots/steering-bgp.png)<br><sub>**Pure-Go RFC 4271 BGP-4 `/32` 黑洞宣告** — 实时观测 `Established` 会话状态、ASN 与 Communities (`65000:666`)、已宣告 `/32` 前缀计数及一键全量撤回。</sub> | ![多网络域与保护地址管理](docs/screenshots/network-domains.png)<br><sub>**多网络域与受保护地址台账** — 按 `flat` / `vlan` / `vrf` / `vpc` / `dmz` / `ot` 隔离网段、受保护关键业务 IP、已知活跃资产与域级代理/中继参数。</sub> |
| ![业务地址覆盖核查](docs/screenshots/coverage-scopes.png)<br><sub>**按域隔离的业务地址覆盖核查** — 基于 `(network_domain, ip)` 比对授权清单、明确监听绑定与有效心跳，消除重叠私网段归属歧义。</sub> | ![节点运行健康与队列水位](docs/screenshots/agent-health.png)<br><sub>**多平台节点健康与自适应投递** — 逐节点核查多网卡清单、配置与规则修订号回执、待传队列水位、确认延迟与承压趋势预测。</sub> |

### 篇章二：主机指纹配置、蜜罐矩阵与追踪令牌溯源图谱

| 节点接入、实例配置与诱饵治理 | 能力矩阵、主机指纹配置、溯源图谱与扫描感知 |
| --- | --- |
| ![跨平台节点接入向导](docs/screenshots/node-onboarding.png)<br><sub>**跨平台节点一键接入** — 为 Linux、macOS (`launchd`)、Windows Service 与 Docker 容器生成一次性 mTLS 注册命令，自动注入所属域代理或中继地址。</sub> | ![蜜罐服务能力矩阵](docs/screenshots/pots-matrix.png)<br><sub>**125 项全可运行服务目录矩阵** — 覆盖 67 套 Web 资产树、22 项纯 Go 云原生/企业/AI/SSL-VPN 人格与 36 项基础协议/模板服务（Wave 15 已移除 8 项未实现占位条目），支持 6 套多蜜罐场景蓝图一键编排与节点能力对照。</sub> |
| ![蜜罐实例精细配置](docs/screenshots/instances.png)<br><sub>**蜜罐实例绑定与反指纹配置** — 精细指定网卡地址、TLS 拟真画像、SSH Banner 与独立会话沙箱，实时核对期望状态与节点回执。</sub> | ![主机指纹配置与一致性巡检](docs/screenshots/host-personas.png)<br><sub>**9 套主机指纹配置与跨 OS 一致性巡检** — 一键编排 Windows 域控、Linux 应用、K8s Worker、边界网关、工控 PLC、AI/GPU 推理、DevSecOps CI/CD、云原生控制面与企业 VPN/SSO 指纹配置，自动识别混用指纹矛盾。</sub> |
| ![文件与凭据诱饵治理](docs/screenshots/decoys.png)<br><sub>**12 套多平台文件与结构化凭据诱饵** — 原生跨平台无锁监控 `env` / `ssh_config` / `kubeconfig` / `git_credentials` / `db_profile` / `rdp_profile` / `aws_credentials` / `docker_config` / `spring_application_yml` / `shell_history` / `npmrc` / `terraform_tfstate`，并支持导出惰性 `.docx` 诱饵，停用时仅清理自有未修改文件。</sub> | ![诱饵泄露溯源图谱](docs/screenshots/canary-causal-graph.png)<br><sub>**诱饵泄露溯源图谱** — 以唯一高熵追踪令牌贯通 `泄露源节点 -> 诱饵路径 -> 攻击跳板 IP -> 目标蜜罐` 完整横向移动链条。</sub> |
| ![内置 Web 服务多资源沙箱预览与一键派生](docs/screenshots/service-preview.png)<br><sub>**内置 Web 服务多资源沙箱预览与一键派生** — 在 780px 抽屉内基于 HMAC 短期签名票据与 `<iframe sandbox="allow-scripts">` 完整还原真实多资源门户样式、脚本与路由，支持一键派生自定义 YAML 模板。</sub> | ![双栏 YAML 实时沙箱模板工作台](docs/screenshots/templates.png)<br><sub>**双栏 YAML 实时沙箱模板工作台** — 支持多路由（`GET /` / `POST /login`）边改 YAML 边在离线隔离沙箱实时预览，保存后经 mTLS 自动热重载到关联实例。</sub> |
| ![生产级高拟真多资源 Web 蜜罐门户](docs/screenshots/web-persona-portal.png)<br><sub>**67 套生产级多资源 Web 蜜罐门户** — 完整保留近 3,000 项真实 HTML / CSS / JS / 字体 / 验证码 / `favicon.ico` 与 `.res` 原始响应头，多协议（Form / JSON / Multipart / Basic / Bearer）凭据捕获联动 Server 端追踪令牌溯源。</sub> | ![被动端口扫描感知](docs/screenshots/scan-awareness.png)<br><sub>**AF_PACKET 被动扫描感知** — 零额外端口占用、零防火墙改写，被动聚合到达网卡的 TCP SYN / UDP 扫描行为并识别横向探测峰值。</sub> |

### 篇章三：告警归并、二阶段样本库与交互回放

| 告警档案、报文证据与会话轨迹 | 事件溯源流、二阶段载荷样本库与来源画像 |
| --- | --- |
| ![告警研判与事件档案](docs/screenshots/alerts-incidents.png)<br><sub>**告警研判、MITRE v15 矩阵与调查工单归并** — 聚焦高危待确认告警、3 条有序杀伤链时序与追踪令牌紧急告警，支持按 14 战术/93 技术矩阵查看真实命中热度并归并为结构化调查工单。</sub> | ![攻击事件列表与杀伤链阶段](docs/screenshots/attack-episodes.png)<br><sub>**攻击事件（`/alerts?tab=episodes`）** — 配备顶部色条 4 卡片 KPI、一体化 5 阶等比杀伤链漏斗条、单行多维筛选栏、风险色左边框、5 段式风险进度条、克制版 ATT&CK 标签与单行操作列，点击行打开 Hero 风险分与 2×2 网格时间线抽屉。</sub> |
| ![多维溯源攻击事件流](docs/screenshots/attack-events.png)<br><sub>**全量原始日志与路径溯源（`/events`）** — 支持按网络域、来源路径（`直连命中` / `WAF 牵引` / `空闲 IP 迁移` / `边缘投射`）、追踪令牌命中标记与含载荷条件检索过滤。</sub> | ![捕获凭据与弱口令统计](docs/screenshots/credentials.png)<br><sub>**捕获凭据与弱口令分布（`/credentials`）** — 支持服务端分页、防抖检索、按服务过滤、CSV 导出与原始事件跳转；`viewer` 始终脱敏，`admin`/`operator` 可按合规开关受审计查阅原文。</sub> |
| ![原始报文证据与归因凭证](docs/screenshots/event-evidence.png)<br><sub>**高保真报文证据与验签归因** — 完整呈现原始请求载荷、WAF 牵引 HMAC 验签凭证、原始目标 Host/URI、离线情报标签与敏感原文查阅审计。</sub> | ![追踪溯源与二阶段载荷样本库](docs/screenshots/artifact-vault.png)<br><sub>**追踪令牌归因与二阶段载荷样本库（Artifact Vault）** — 聚合去重 SHA-256 样本与 `Ring-PCAP` 切片摘要（`HNVAULT1` 加密存储），提取外联 URL 与只读静态命令预览，绝不自动执行或外联。</sub> |
| ![会话交互时间线](docs/screenshots/interaction-timeline.png)<br><sub>**64 步会话交互回放轨迹** — 按会话还原 Web 状态页、中英文业务问答与只读 SSH/Telnet 模拟终端的意图识别、响应来源及本地回退原因。</sub> | ![攻击来源聚合画像](docs/screenshots/attack-sources.png)<br><sub>**攻击来源画像与跨服务轨迹** — 聚合同一攻击源在 24 小时 / 7 天内触达的网络域、目标服务、WAF 牵引命中次数与空闲 IP 触碰频次。</sub> |

### 篇章四：周期报告、值班交接简报与实时态势大屏

| 报告管理中心与值班交接简报 | 实时安全态势监控大屏 |
| --- | --- |
| ![报告管理中心](docs/screenshots/reports.png)<br><sub>**报告管理中心（`/reports`）** — 纯 Go 生成 HTML/DOCX/PDF/XLSX 周期报告，展示环比/同比涨跌（`deltas`）、域隔离统计、保留策略与经告警通道定时推送脱敏摘要。</sub> | ![Pi 运营简报与跟进闭环](docs/screenshots/pi-review.png)<br><sub>**Pi 值班简报与「我的跟进」** — 无需大模型即可生成本地值班快照，严格区分部署回执、模型配置与实际响应，支持一键锁定基线持续复核恢复进展。</sub> |

![实时安全态势大屏](docs/screenshots/monitor.png)
<sub>**实时安全态势监控大屏（`monitor`）** — 面向安全运营中心（SOC）展示实时捕获速率、跨网络域攻击热力、高频目标服务与节点在线健康矩阵。</sub>

---

## 核心工程与安全不变量

Honeynet 将生产网安全边界编码为不可绕过的运行时不变量，杜绝欺骗设施反伤业务网络：

| 安全不变量 | 工程实现与故障闭锁机制 |
| --- | --- |
| **受保护地址并集闭锁**<br>`Protected-IP Fail-Closed` | 自动求并各网络域 `protected_addrs`、`known_active_addrs`、网关、BGP 对等体、活跃蜜洞、响应租约与节点管理 IP：WAF 牵引、`WebBundle` URL 克隆与 `response_leases` 命中立即返回 `HTTP 409 PROTECTED_ADDRESS`；主动响应仅允许单个 `/32` 或 `/128` 且在 Linux `inet honeynet_guard_response` 首条写死 `@protected_v4/@protected_v6 accept`；BGP speaker 硬锁 IPv4 `/32` · IPv6 `/128`；EDL 与 STIX 2.1 强制闭锁剔除受保护 IP；PBR 前置 `return/permit` 旁路。 |
| **零未授权网段扫描与静态惰性样本**<br>`Zero Scan & HNVAULT1` | 空闲 IP 候选推导与[业务地址覆盖核查](docs/reviews/2026-12-12-coverage.md)完全基于离线台账集合差集；上传载荷（`<=16 MiB`）与 `Ring-PCAP`（`<=16 MiB`）在 Server 侧均封装为不可执行 `HNVAULT1\x00` 魔数头（`zstd` + `XChaCha20-Poly1305` AEAD，`0600` 权限，配额/磁盘 10% 空闲熔断 `507`），绝不在 Agent 或 Server 执行样本或访问外联 URL。 |
| **双门禁零伪造源归因与边缘无损透传**<br>`Two-Gate & Edge Projection` | L7 仅当对端 IP 命中 `trusted_proxies` 且 `X-Honeynet-Traction-Sig` HMAC-SHA256 验签通过才采信 `waf_traction`；`edge_lite` 在边缘零本地协议解析、通过 `AllThreadsSyscall` 永久剥离无关权限（除非启用 `--edge-file-decoys`），经 SPIFFE mTLS 1.3 透传原始 L4 字节流并在沙箱侧保留 `edge_forward` 与真实 `JA3`/`HASSH`。 |
| **毫秒级冲突礼让与内核超时自愈**<br>`<50ms Yield & Guard Heal` | L2 模式遵循 RFC 5227 `<50ms` 礼让；Linux `nftables` 主动响应元素自带内核原生 `flags timeout`（`60s..86400s`），进程失联亦可在到期瞬间自动释放；`honeynet-agent-guard` 启动前与异常退出后清扫 `RT_TABLE_LOCAL (255) + proto 190`、`inet honeynet_darkip_catchall`、`inet honeynet_guard_response` 与 `<stateDir>/pcap-tmp`。 |
| **零合成指纹监听与受控 `confirm: true` AI**<br>`Authentic Headers & Governed MCP` | 诱捕端口零合成 CSP，控制台与 `WebBundle` 预览均通过短期 HMAC 票据与 `<iframe sandbox="allow-scripts">` 隔离。AI 与 MCP 均默认关闭（`ai.enabled: false`、`ai.mcp_enabled: false`、`send_raw_packet: false`）；启用 MCP 后委托令牌（`TTL <= 3600s`）仅获脱敏只读与 Dry-Run 提案权，执行端点强制人类操作员 JWT + `confirm: true` + `proposal_sha256` 二次校验。 |
| **双端口 mTLS 1.3 与双存储 / HA 租约**<br>`SPIFFE mTLS & Dual-Store` | 控制台（`:8080`）与节点网关（`:8443`）物理分离并校验 `spiffe://honeynet/node/<id>` 或 `spiffe://honeynet/sandbox/<id>`。MySQL 8 承载强一致控制事务与无中间件多副本 HA 租约，可选 [ClickHouse](docs/guide.md#配置-clickhouse)（支持原生免 Docker 或容器）承载 `003` 列式事件分析；`/metrics` 对非回环访问强制常时 Bearer 校验。 |

---

## 组件与全平台支持矩阵

| 组件 | 适用场景与核心职责 | 支持操作系统与架构 |
| --- | --- | --- |
| **`honeynet-server`**<br>（全量包 / `server-only` 包） | 提供 Web 控制台、管理 API（`:8080`）、mTLS 1.3 节点网关（`:8443`）、Prometheus `/metrics`、分段 WAL + 分片收敛引擎、`HNVAULT1` 保险柜、纯 Go `WebBundle` 克隆器（含 `webclone` 子命令）、`activate --node-ip` 现场重绑与受控 MCP 网关。依赖 [MySQL 8](docs/guide.md#准备数据库)，可选 [ClickHouse](docs/guide.md#配置-clickhouse)。全量包内置同机 Agent、67 套生产级 Web 模板资源树与 10 平台节点分发包。 | **Linux**：`amd64`、`arm64`（`.tar.gz`）<br>**Windows**：`amd64`、`386`（`.zip`） |
| **`honeynet-agent`**<br>（100% Pure-Go `CGO_ENABLED=0`） | 无需本地数据库或 Docker。支持 `full` / `edge_lite` / `sandbox` 三态角色，承载 **125 项可运行蜜罐服务**、[12 类诱饵监控](docs/guide.md#诱饵与被动感知)、AF_PACKET 扫描感知、WAF 双门禁验签、Netlink / RFC 5227 空闲 IP 终结、`response_leases` / `Ring-PCAP` 封禁与响应、动态 `WebBundle` 挂载及默认启用的分段追加队列（`--segmented-queue`）；Linux / macOS 配套 `honeynet-agent-guard` 守护回滚与清理。 | **Linux**：`amd64`、`arm64`、`386`、`arm` (ARMv7)、`loong64`（`systemd`）<br>**macOS (Darwin)**：`amd64`、`arm64`（`launchd`）<br>**Windows**：`amd64`、`arm64`、`386`（Windows Service）<br>**Docker**：不可变容器（[`deploy/docker/Dockerfile.agent`](deploy/docker/Dockerfile.agent)） |
| **`honeynet-agent relay`**<br>（零密钥 mTLS 透传中继） | 由同一 `honeynet-agent` 二进制直接提供。以无状态 L4 TCP 或 HTTP `CONNECT` 透传 TLS 1.3 mTLS 字节流，**不持有任何私钥或证书、不卸载 TLS**，安全打通隔离 DMZ / VLAN / OT 网段至 Server `:8443` 网关。 | 与 `honeynet-agent` 相同（覆盖全部 **10 种原生 OS/架构**及 Docker 容器） |

> **发行与源码构建说明（`v1.1.0`）**：
> - **预编译矩阵与校验**：`v1.1.0`（涵盖 Wave 6–15 演进）发布归档矩阵覆盖 **4 个 Server 全量包**（Linux `amd64`/`arm64` `.tar.gz`、Windows `amd64`/`386` `.zip`）与 **10 个独立 Pure-Go Agent 包**（Linux `386`/`amd64`/`arm`/`arm64`/`loong64`、macOS Darwin `amd64`/`arm64`、Windows `386`/`amd64`/`arm64`），随附 `VERSION`、同名 `.sha256` 校验文件与汇总 `SHA256SUMS`。控制台界面、操作手册与包内文档统一使用简体中文。
> - **从源码构建**：`Makefile` 默认 `VERSION=1.1.0`；按下方[开发与验证](#开发与验证)运行 `make release-server VERSION=1.1.0 ...` 与 `make release-agents VERSION=1.1.0` 即可在 `dist/` 生成全套离线安装归档与 `.sha256` 校验文件；不可变容器节点可直接构建 [`deploy/docker/Dockerfile.agent`](deploy/docker/Dockerfile.agent)。

---

## 快速部署与运维闭环

若仅需在无服务环境下快速体验事件投递、队列压测与故障恢复，可直接运行免安装的[隔离演示与排障脚本](docs/isolated-demo.md)。全新 Linux 主机推荐使用 `scripts/one-click-deploy.sh`（自动初始化本地数据库、探测空闲端口、校验端口冲突与 MySQL 连通性并启用 `honeynet-backup.timer` 与每周 `honeynet-verify-backup.timer`），详情参见[软件安装指南](docs/软件安装指南.md)；安全卸载支持 `scripts/uninstall-server.sh --dry-run`。存量环境升级请先阅读[升级与恢复](#升级与恢复)。

### Linux 单机试运行

**准备一台全新的 Linux `amd64` 隔离主机**（安装器将注册 `systemd` 服务、创建 `/var/lib/honeynet/{vault,ingest-wal,web-bundles}` 并初始化数据库，内置 Agent 默认以 `root` 运行）：

- 确认主机具备 `systemd`、`sudo`、`bash`、`tar`、`sha256sum`、`curl` 与 `python3`（建议 3.11+，且 `curl` 与 Python 均支持 TLS 1.3）。
- 在 MySQL 8 中[创建专用空库](docs/guide.md#准备数据库)，授予应用账号建表与结构迁移权限。
- 将通过 `make release-server VERSION=1.1.0 TARGET_OS=linux TARGET_ARCH=amd64` 构建的全量包 `honeynet-server-1.1.0-linux-amd64.tar.gz` 及同名 `.sha256` 校验文件置于同一空目录（待公开打标后亦可从发行页下载；勿使用源码压缩包）。

以下示例使用 `--clickhouse-mode skip`（等价于 `--skip-clickhouse`；如需启用原生 ClickHouse 而无需 Docker，可使用 `--clickhouse-mode auto|native`），并将控制台、节点网关及 5 个初始蜜罐全部约束在 `127.0.0.1` 回环地址。跨主机分布式部署前请先阅读[规划网络](docs/guide.md#规划网络)。

**1. 校验摘要、安装服务并执行首装自检**（安装器第 7 阶段默认等待连续 `20s` 健康窗口，第 8 阶段在条件匹配时自动触发 `check-first-boot.py`；请妥善保存终端首次输出的初始 `admin` 口令）：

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

若构建或预装一体机后需要现场变更管理 IP，可直接运行无迁移重绑命令（保留根 CA 信任锚并同步重写 `server.yaml`、`builtin-agent.json`、`cors.origins` 与 `install-state.json`）：

```bash
sudo honeynet-server activate --node-ip 192.0.2.10 --config /etc/honeynet/server.yaml --restart
```

**2. 验证首条捕获事件**：当自检输出 `PASS` 后，按[证书与登录说明](docs/guide.md#证书与登录)核对 CA 指纹并仅信任 `/var/lib/honeynet/pki/ca.crt` 公有证书。登录 `https://127.0.0.1:8080`，随后访问本机初始 Web 蜜罐 `http://127.0.0.1:18080/`，即可在「**威胁分析 → 原始日志**」中核对该次访问记录与回执状态。

### 跨平台节点与复杂网络接入

在控制台「**蜜罐与防御 → Agent 节点 → 增加节点**」创建节点并选定角色（`full` / `edge_lite` / `sandbox`）后，系统会按目标平台与所属[网络域](docs/guide.md#网络域与多平台节点)自动生成带一次性注册令牌与 CA 指纹锁定的接入命令（同机部署的 Agent 单元通过 `InaccessiblePaths=-/etc/honeynet/server.yaml` 隔离服务端主配置，详见[接入远程节点](docs/guide.md#接入远程节点)）：

- **Linux (`systemd`) / macOS (`launchd`) / Windows Service**：离线或独立包分别通过 `scripts/install-agent.sh`（支持 `--role full|edge_lite|sandbox`，其中 `edge_lite` 部署 `honeynet-edge-agent.service`、`User=honeynet-edge`、`/etc/honeynet-edge/agent.json` 且跳过 104 MiB 模板包）、`scripts/install-agent-darwin.sh` 及管理员 PowerShell `scripts/install-agent.ps1`（支持 `-Role`）完成证书签发与服务托管。
- **不可变 Docker 容器节点**：通过 [`deploy/docker/Dockerfile.agent`](deploy/docker/Dockerfile.agent) 构建镜像，挂载 `/var/lib/honeynet-agent` 状态卷并以 `--disable-self-update` 运行，适配容器编排与只读根文件系统。
- **边缘零驻留投射、出口代理与零密钥 mTLS 中继**：支持运行无状态透传中继，以及在边缘/隔离区接入 `edge_lite` 与 `sandbox` 节点：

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

在支持 TLS 1.3 的全新 Windows 主机上准备 MySQL 8，以管理员身份启动 PowerShell。使用源码构建生成的 `honeynet-server-1.1.0-windows-amd64.zip` 与对应 `.zip.sha256`，先通过 `Get-FileHash -Algorithm SHA256` 校验摘要无误后再解压。`install-server.ps1` 已内置 8 阶段 `install-state.json` 账本、`SHA256SUMS` 校验、升级前迁移与备份门禁（含 `vault\master.key`）以及 `honeynet-agent-guard.exe` 分发。参照 [Windows 安装手册](docs/guide.md#windows-安装)核对参数，单机试运行保留回环地址、`-ConsoleTLS` 与 `-LocalBuiltin` 执行 `.\scripts\install-server.ps1`。

### 升级与恢复

1. **强制备份与迁移预检**：Linux `install-server.sh` 与 Windows `install-server.ps1` 升级前均以阻断模式运行数据库迁移预检（`scripts/check-migration.sh`）并强制生成经校验的 MySQL、PKI 与 `vault/master.key` 快照（[备份与恢复验证](docs/guide.md#备份与迁移)）。**请务必保存 `vault/master.key`，缺失该密钥将导致已存储的 `.hnv` 样本无法解密。** 启用 ClickHouse 时须另行备份并用 `scripts/check-migration.sh clickhouse` 核验 `003` 列式表结构。
2. **先 Server 后 Agent 分步演进**：沿用原安装参数先升级 Server，再更新各独立节点。Linux 节点支持控制台 Ed25519 签名校验与 `agent-guard` [远程灰度升级](docs/guide.md#agent-灰度升级)；Windows 与 macOS 节点使用离线安装包升级，容器节点直接滚动替换镜像。
3. **回执核验与降级边界**：升级后逐一核对运行版本号、配置/边缘/响应租约回执、检测规则摘要、`/metrics` 指标及队列排空速率。注意文件级回滚不会撤销已执行的数据库结构迁移，退回旧版前须按[降级兼容性说明](docs/guide.md#退回旧版本)核查。

### 开发与验证

从仓库根目录执行。构建依赖 Go `1.26.12`、Node.js `22.19.0+`、npm、Python `3.8+`（部分集成验收脚本建议 `3.11+`）与 GNU Make；运行基于 SQLite 的单元测试需启用 CGO 并配备 C 编译器。

```bash
npm --prefix web ci --ignore-scripts
make test
make release-server VERSION=1.1.0 TARGET_OS=linux TARGET_ARCH=amd64
make release-agents VERSION=1.1.0
```

构建产物与 `.sha256` 校验文件输出至 `dist/`。更多全链路回归、交叉编译与打包校验（如 `make test-agent-cross`、`make test-release`）请参阅[开发与验证手册](docs/guide.md#开发与验证)与[贡献指南](CONTRIBUTING.md)。

---

## 许可与安全反馈

- **非商业授权与禁止未授权商用声明**：Honeynet 自有代码按 [PolyForm Noncommercial License 1.0.0](LICENSE) 授权，仅限非商业研究、教学实验、公益机构、政府机构及条款明确允许的非商业用途；**未经版权持有人（Ta0ing）书面授权，禁止任何形式的商业使用**（含商业部署、收费托管/SaaS、转售或商业产品集成）。分发软件副本或衍生作品时，必须附上完整许可条款或其官方链接，并原样保留 `LICENSE` 中的 `Required Notice: Copyright 2026 Ta0ing` 声明。第三方组件遵循[各自许可声明](THIRD_PARTY_NOTICES.md)，再分发前须逐项核实[被动检测规则](THIRD_PARTY_NOTICES.md#passive-detection-rules)的授权范围。
- **数据安全与漏洞私密报告**：开启界面展示脱敏不会抹除底层数据库已持久化的原始请求。请严格限制数据库、`vault/master.key`、WAL 死信队列、日志与备份文件的访问权限，切勿在宿主机执行捕获到的攻击载荷或打开可疑样本。功能探讨与一般问题欢迎提交 [GitHub Issue](https://github.com/Ta0ing/Honeynet/issues)；潜在安全漏洞请按[安全政策](SECURITY.md)私下报告，切勿在公开工单中附带真实捕获事件、生产配置或凭据。

---

## 友情链接

- [LINUX DO](https://linux.do/) · 技术交流与开源分享社区
