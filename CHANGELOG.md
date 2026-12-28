# 更新记录

## [1.1.0] - 2026-12-28

### Wave 15 后续 · 报告/发行/备份闭环、攻击事件重设计与授权许可收敛
- **PDF 报告趋势图抛光（`b55180b`）**：右对齐年度/长周期趋势图末根 X 轴标签防止超出图表右边框（含相邻标签防碰撞跳过），并将图表标题修正为 `事件趋势（按周聚合，依统计时区）` 消除重复用词。
- **发行包观测资产补齐（`74fb178`）**：更新 `scripts/build-release.sh` 与 `scripts/test-release.py`，确保 `deploy/grafana/honeynet-overview.json` 与 `deploy/prometheus/honeynet-alerts.{rules,test}.yml` 随 Server 发行包完整打包；实机部署（Ubuntu 24.04.4 + MySQL 8.0.46）稳态 RSS `41.62 MiB`。
- **可移植升级前快照契约对齐（`28c1d6e`）**：`scripts/install-server.sh` 的 `apply_portable_pre_upgrade_backup` 在存在 `builtin-agent.json` 时同步归档 `honeynet-agent.service`、`var/lib/honeynet-agent/pki` 与 `*.service.d` drop-in 配置（排除 `segments/` 队列与超限 `.hnv` 切片），确保通过 `verify-backup.sh` 校验契约，并在 `scripts/test-linux-installer.py` 补齐回归断言。
- **攻击事件界面重设计（`dc62803`）**：重构 `/alerts?tab=episodes`（`AttackEpisodesTab.tsx` / `IncidentCenter.css`）：配备顶部色条 4 卡片 KPI、一体化 5 阶等比杀伤链漏斗条、单行多维筛选栏、风险严重度左边框色条、5 段式风险进度条、克制版 ATT&CK 标签、单行操作列以及支持点击行打开的 Hero 风险分 + 2×2 元数据网格时间线抽屉，并同步刷新 `docs/screenshots/attack-episodes.png`。
- **授权许可补充与文档合规同步**：在 `LICENSE` 顶部与底部保留完整 `PolyForm Noncommercial License 1.0.0` 原文及 `Required Notice: Copyright 2026 Ta0ing` 并新增中英双语**商业授权补充声明**（**未经版权持有人书面授权，禁止任何形式的商业使用**）；统一同步三语 README、交付文档及 `THIRD_PARTY_NOTICES.md`（修正至 `v1.1.0` 与 `22` 项纯 Go 人格），消除 `.hnv` 备份阈值描述矛盾，清理历史内部引用与待发布占位标签。

### Wave 15 · 报告闭环、125 全可运行目录、暗 IP/拟真加固、卸载器/隔离与 30 图刷新
- **报告中心与告警推送闭环（`40bd639`）**：严格校验并全链路按 `network_domain_id` 隔离 SQL 与 ClickHouse 统计查询；将全窗口内存扫描替换为 `ONLY_FULL_GROUP_BY` 兼容的 SQL `DATE()` 分组，补齐精确 `COUNT(*)`/`PartialData` 提示与 `ServiceDistribution`；新增 `PreviousPeriod` 与 `Deltas`（环比/同比/周/季涨跌）及领导副本保留策略（`maxAge=365d`、`maxCount=500` 且保留各定时任务最新一份）；废止定时任务死字段 `include_sensitive`（强制 `false`），新增 `channel_ids`（校验非 SOAR 告警通道）在任务触发后自动推送脱敏摘要与 `/reports` 链接（含单次 2 分钟重试）；HTML/PDF/DOCX/XLSX 全格式数据与 CJK 字体回退栈对齐，XLSX 拆分为 10 张定宽工作表，补齐 `credential-resources` `?service=` 筛选。
- **125/125 服务目录、暗 IP/证书加固与协议拟真（`0d48889`）**：移除 `potServiceSeeds()` 中 8 项未实现占位条目（`cisco-router`、`huawei-switch`、`h3c-switch`、`mikrotik`、`upnp`、`dubbo`、`rocketmq`、`cassandra`），实现 **125 项全可运行服务目录**（保留 `router-cmcc` 预留配置槽）；修复空 `src.IP` 沙箱隔离边界与 `stateful_sandbox=false` 清理；加固 IPv6 NDP 扩展头解析、`PACKET_ADD_MEMBERSHIP` 失败闭锁与 watcher 异常退让、atomic `nft -f -` 原子表切换及 UDP 循环退避，移除 `31337` 默认回退端口；`potcert` 持久化有界非回环绑定证书（LRU `128` + `0600` 密钥权限）；升级 Telnet（字节级 IAC 剥离与明显探针口令校验）、TFTP（多块 RRQ/有界 WRQ `tftp.upload`）、Elasticsearch（`/_cat/indices` 文本表与 3 节点 `/_nodes`）、DNS UDP/53（`AAAA`/`TXT`/`PTR`/`MX`/`NS`）、Kafka（`ApiVersions` v0–v4 / `Metadata` v0–v8）与 ZooKeeper 交互拟真度。
- **前端契约、服务端分页、移动体验与首屏瘦身（`a569d48`）**：`/reports` 对接 `channel_ids` / `deltas` / `last_error` / `375px` 移动端卡片与严格沙箱预览，将明文导出勾选迁移至报告库与预览抽屉；`/credentials`、`/scanners`、`/system`、`/ai` 与 `/pots` 补齐服务端分页、防抖搜索、`?service=` URL 过滤与 CSV 公式防注入导出；`/dashboard` 默认折叠 `威胁分析` 侧栏并新增 `报告管理` 按钮，`CommandPalette` 跳转 `/intel?src_ip=`，`AttackEpisodesTab` 改用 `<RiskTag />`；优化亮色模式 WCAG AA 对比度（`--ok-text: #007a20` / `--warn-text: #b45309`）并移除强制 `arco-icons` 预加载分包（`/login` 减少 `121 KB` 全局预载）。
- **运维生命周期、Secret 隔离、自观测与 CI（`b5dcada`）**：新增 `scripts/uninstall-server.sh`（`--dry-run` / `--purge-data` / `--yes`）；在 `honeynet-agent.service`、`honeynet-node-agent.service` 与下载模板中增加 `InaccessiblePaths=-/etc/honeynet/server.yaml`（保留 `ReadWritePaths=/etc/honeynet` 以保障 `os.Rename` 原子写入）；加固 `backup-honeynet.sh`（动态 `vault.dir`/`web_bundles.dir`、小体积 `.hnv` 自动打包、分波次 Schema 组校验）、`verify-backup.sh`（原子写入 `0600` 与公共镜像 `/var/lib/honeynet/verify-status.json`）、`one-click-deploy.sh`（端口冲突与 MySQL 认证探针校验）及动态 `docs/reviews/*.md` 打包规则；新增 `deploy/prometheus/honeynet-alerts.test.yml` 与 `deploy/grafana/honeynet-overview.json`（覆盖全部 24 项 `/metrics` 指标族）；扩展 CI MySQL 8.4 `reports.Collect` 测试与文档/脚本语法检查。
- **文档与 30 幅 Retina 截图全量刷新**：修复三语 README `docs/guide.md#规则与敏感数据` 断链锚点至 `#规则mitre-v15-矩阵与敏感数据`，链接 `docs/软件安装指南.md`、`docs/用户手册.md` 与 `docs/产品白皮书.md`，同步修正 Wave 10 前遗留侧栏路径、125/125 服务目录数及 `docs/用户手册.md` `attack-episodes.png` 配图错位；扩展 `capture-readme-screenshots.mjs` 与 `scripts/lib/public-assets.py`（`27 -> 30`），基于 Wave 15 `web/dist` 全量重采 **30 幅 `2880×1800` Retina 截图**（含新增 `reports.png`、`attack-episodes.png`、`credentials.png`，更新 `运行正常 v1.1.0` 底栏与 `报告管理` 导航）。

### Wave 14 · 一键部署、报告管理中心、底栏重设与三大交付文档（`0f4ad93`、`e9c33bc`、`e531d34`）
- **报告管理中心与导出引擎**：新增纯 Go `internal/reports/`（`日报`/`周报`/`月报`/`季报`/`年报`/自定义窗口，导出 `HTML`/`DOCX`/`PDF`/`XLSX`）与 `/reports` 控制台页面及 `Asia/Shanghai` 定时任务调度，支持 `PDF` 版权符号、孤行标题与 ASCII 字距抛光。
- **部署与定时备份闭环**：新增 `scripts/one-click-deploy.sh` 一键部署脚本，默认安装并启用每日 `honeynet-backup.timer`（`03:15`）与每周日断网隔离 `honeynet-verify-backup.timer`（`04:30`）。
- **控制台体验与三大交付文档**：重构侧栏底部为单行 `运行正常 v1.1.0` 徽章并同步实时构建版本；重做 `攻击事件`（`/alerts?tab=episodes`）KPI 汇总条与时间线抽屉；对齐 `捕获凭据`（`/credentials`）默认权限模型（`admin`/`operator` 可看、`viewer` 始终脱敏）；新增 [软件安装指南](docs/软件安装指南.md)、[用户手册](docs/用户手册.md) 与 [产品白皮书](docs/产品白皮书.md)。

### Wave 13 · 拟真反指纹、加密与认证加固、自观测及文档同步
- **反指纹、L2 IPv6/VLAN 与被动扫描加固**：清理默认证书与主机指纹配置中的真实主机名与固定常量（支持 `caching_sha2_password` 与确定性实例抖动），新增 IPv6 NDP/DAD 冲突礼让、802.1Q VLAN `PACKET_AUXDATA` 检查及被动扫描 O(1) LRU 与 `RecordStackHint` 限流。
- **凭据加密、认证与边界防护**：引入零依赖标准库 AES-256-GCM + HKDF-SHA256 信封加密（兼容历史明文读入）、收紧 `delegation-tokens` 操作员权限隔离、按 `(username, IP)` 限流防全局锁定、修复 WebSocket `CheckOrigin` 精确 Host 匹配、加固边缘隧道与 WAF 可信代理空集合闭锁及保险柜并发上传上限，并补全登录/越权/情报导出审计。
- **自观测、CI/供应链与版本同步**：`/metrics` 增加 5s TTL 缓存、失效 BGP 标签清理、数据库连接池/证书到期/离线节点/RSS/备份状态指标并配套 Prometheus 告警规则与周度备份校验定时器；新增 `.github/dependabot.yml` 与供应链安全检查任务，统一默认版本至 `1.1.0`（`Makefile`、`scripts/build-release.sh`、`deploy/docker/Dockerfile.agent`、`web/package.json`）并清理剩余旧版后端文案。
- **活跃文档与截图 Mock 对齐**：将 `docs/guide.md`、`docs/isolated-demo.md`、`README*.md` 与 `web/scripts/capture-readme-screenshots.mjs` 统一至 Wave 10 规范文案与 `v1.1.0`，补充 `migrations/clickhouse/README.md` 的 `003_correlation_columns.sql` 说明，校正 YARA（`54` 条定义 / `46` 个文件，`53` 条可移植生效）与 MCP 工具计数（`11` 项只读 + `7` 项 Dry-Run 提案，内置 AI 助手另注册 `6` 项只读工具）。

### Wave 12 · 安全闭环、性能与 SQL/前端优化及实机验证
- **安全与牵引闭环（`ce359ed`、`0b79206`、`0e80f45`、`23a479d`）**：空闲 IP 全端口兜底排除活跃蜜罐端口并在礼让/到期时对账；BGP `TCP_MD5SIG` 改为失败闭锁；沙箱预览与 `WebBundle` 强化 CSP、`Origin: null` 仅在票据验签后放行、阻断云元数据 IMDS SSRF 并限制解包体积；修复管理员防护失败闭锁。
- **后端、SQL 与备份/CI 加固（`df54dda`、`5be3c6b`）**：缓存受保护地址集合、收敛关联与限流器内存映射、合并心跳写入并补齐核心表复合索引；保留 Go CI 失败与竞态诊断输出、新增 MySQL 8 兼容 CI、支持 TCP MySQL 备份并清除安装后 `server.yaml` 中的引导口令。
- **前端性能与稳定性（`af164ff`）**：保护 `localStorage` 解析防启动崩溃、合并总览重复轮询、节流 WebSocket 失效刷新、抽离 `<LiveCountdown />` 避免整表 1Hz 重渲染、合并 Arco 图标分包并补齐路由级 `ErrorBoundary`。已通过 `41/41` Go `-race`、`19/19` 浏览器冒烟与 `47.96.80.162` 实机部署验证（Ubuntu 24.04 + MySQL 8.0.46，零错误、RSS `44.90 MiB`）。

### Wave 10 · 前端术语去 AI 味、直觉化信息架构重构与 27 图刷新
- **统一口语化导航与零歧义术语**：侧栏与页面重构为 `安全总览 / 威胁分析 / 蜜罐与防御 / 系统管理` 四大直觉化分组，彻底消除旧版「档案」概念撞车（明确区分 `攻击事件`、`攻击者画像`、`原始日志`），并将漏斗/诱饵/引导文案统一为 `日志降噪与关联概览`、`诱饵管理 / 追踪令牌`、`上线准备清单（6 步）` 与 `功能导览` / `? 新手引导`。
- **界面去噪与可读性收敛**：页面副标题统一收敛为单行说明，剥离裸露的内部英文键名，补齐全部状态枚举的中文翻译，并同步调整 5 个 Go 后端展示文案文件（`canary_breadcrumbs.go`、`delegation_mcp.go`、`personas.go`、`scenarios.go`、`web_service_studio.go`，零 API / 枚举 / 行为变更）。
- **验证与截图刷新**：通过 **`19/19` 项浏览器冒烟测试**、**`39/39` 个 Go 包测试**（零新增依赖），并重采刷新全部 **`27/27` 张 `2880×1800` Retina 截图**。

### Wave 9 · 全量功能与高可用（HA）审计加固
- **并发安全、MySQL 8 兼容与安全响应头**：修复 AB-BA 并发死锁与 MySQL 8 `Error 1055`（`ONLY_FULL_GROUP_BY`）兼容问题，新增 `PORT_RESERVED` 端口保留保护、`/assets` `NoRoute` 静态与 SPA 路由兜底、`/readyz` 就绪探针，以及 `HSTS` / `CSP` / `gzip` 响应优化。
- **部署高可用与零中断保障**：收紧 `SERVER_ONLY` 构建校验与 `systemd` 单元边界，将同机 `honeynet-agent.service` 依赖改为 `Wants=network-online.target honeynet-server.service` 并加固备份恢复脚本；实机验证 **`18/18` 蜜罐持续运行**，Server 重启期间同机 Agent 保持零中断在线。

### Wave 8 · 深度 UI/UX 优化、产品推广新手引导与首屏性能瘦身
- **新手引导与产品推广体验**：新增纯 React/TS/CSS **8 步跨路由聚光灯交互式漫游（`OnboardingTour`）**（支持 `Esc`/`←`/`→`、`prefers-reduced-motion`、移动端居中降级及按用户持久化，不阻塞首屏访问）、真实 API 驱动的 **6 步可折叠新手清单（`QuickStartChecklist`）**（完成后自动收起至顶栏 `? 引导` 随时重开）、**`⌘K` / `Ctrl+K` 全局指令与 IP 直达面板（`CommandPalette`）**、登录页蓝系品牌统一与价值亮点，以及 `AI` **2×2 快捷开始卡** 与 10+ 处带明确行动按钮的结构化空态指引。
- **像素级 UI/对比度/布局修复**：根治 `Events` 目标筛选三栏撑满、`.code-block` 复制按钮压字、`Nodes` `隔离节点` 裁切、7 张核心表格断字/孤立复制图标（`Pots` / `Events` / `Alerts` / `SteeringBgpPanel` / `SteeringWafTab` / `Scanners` / `Decoys`）、补齐侧栏 `/intel`（`来源与情报`）并修复折叠态图标偏左、删除覆盖移动端的死 `.security-screen` 规则（`390px` 零横向溢出）、`EventEvidence` 紧凑双列元数据网格、`Dark-IP` 抽屉底栏固化、`PiBriefing` 吸顶条、`Assets` 可搜分页视图、`已落查` 3 页签详情抽屉，并全面修复深浅双主题 WCAG AA 对比度（`--accent-text`、`--text-3`、`.service-name`、`is-done`）。
- **Vite 首屏瘦身与分包**：懒加载 `Login`（原生表单剥离 `form` 225 kB 依赖）、拆分 `framework` / `arco-core` / `form` / `table` 及 `Steering`/`Alerts` 懒加载子页签，`/login` 冷启动预载 JS **`777.05 kB → 492.02 kB`（`-36.7%`）**，`Steering` **`-89.0%`**、`Events` **`-78.6%`**、`Alerts` **`-67.1%`**，零循环依赖且零 `>500 kB` 告警；零新增 npm 依赖。

> **版本说明**：本版承接 `v1.0.0`，完成 Wave 6 视觉信息架构重塑与 Wave 7 深度检测/企业人格/场景蓝图/诱饵矩阵演进。

本版在保持 100% Pure-Go（`CGO_ENABLED=0`）与零外部运行依赖的前提下，补齐 **85 条高信号内嵌规则 + 53 条可移植 YARA 规则**、**MITRE ATT&CK v15（14 战术 / 93 技术）真实命中矩阵**、**3 条有序杀伤链时序规则与载荷结构哈希**、**16 项企业级/AI/可观测性/MQ/IAM/SSL-VPN 纯 Go 人格**（服务目录扩展至 **133 项条目 / 125 项可运行能力**）、**6 套多蜜罐场景蓝图与 9 套主机人格**、以及 **12 套染色蜜饵模板与纯 Go 惰性 `.docx` 诱饵生成器**，并完成控制台因果导航重构与全部 27 幅 `2880×1800` Retina 截图刷新。

### Wave 6：视觉信息架构（IA）重塑与存量数据回填

- **控制台因果信息架构重构与 27 幅 Retina 截图刷新**：重构因果分组侧栏导航；升级 `Dashboard` 首屏为 6-KPI + 对数同心环信号收敛漏斗 + 按源 IP 去重的「优先处置 Top-5」队列；为 `Alerts` 增加 5 阶杀伤链阶段筛选条、为 `Intel` 升级「已落查」卡片网格、为 `SecurityScreen` 补充 4 节点实时脉络 SVG，并为 `Pots` / `Templates` / `Services` / `Steering` / `AIAnalysis` 统一态势概览条；使用 Chromium 无头渲染重采全部 **27 张 `2880×1800`（`16:10 @2x`）** 隔离环境截图。
- **存量关联回填工具（`honeynet-server backfill-correlation`）**：新增幂等回填子命令（支持 `--dry-run`），可基于 MySQL / ClickHouse 历史事件重建 `AttackEpisode` 与硬锚点 `AttackerDossier`（含受保护地址跳过、单调状态保留与压缩比统计）。

### Wave 7：检测规则、MITRE v15 矩阵、企业人格、场景蓝图与诱饵增强

- **85 条内嵌 Pure-Go 高信号检测规则（14 个分类）+ 载荷归一化**：新增 `internal/detection/builtin_rules.go`（`BuiltinRules()` / `BuiltinRuleCategories()`，IDs `hn-builtin-*`、`source="builtin"`，即使磁盘无 `rules/builtin` 亦自动幂等入库），内置 14 条高信号边界规则（4 条 XXL-JOB、5 条锚定命令/JSON 边界的 HTTP POST 命令注入、Python3 socket 反弹、telnet 管道反弹、`nohup ... /dev/null`、批量敏感文件读取、`/tmp` 隐藏点文件）及 Web 利用、云原生、中间件/DB、AI/LLM/MCP、Modbus/S7 写入（完整 12/13 字节 MBAP+PDU 边界及 `modbus.write`/`s7.write` 兼容）、反弹 Shell/GTFOBins、持久化、凭据窃取、防御规避（`TA0005`）、C2/DNS 隧道、挖矿与驻留探测规则，严格剔除 `HTTP GET`/`POST /api`/`' OR 1=1`/遗留 `__utm.gif` 像素等朴素误报并禁用一切反制载荷；`GET /api/v1/detection-rules` 支持 `?category=`、`?severity=` 与 `?mitre=` 过滤（与 `cve-rules-decrypted/Yara/` 中 **53 条可移植 YARA 规则**协同运行）。新增 `internal/detection/normalize.go`（`DecodeURLLoop`、`StripComments`、`NormalizeShell`、`SQLiStructuralRisk` 与 `ComputeStructuralPayloadHash` `<STR>/<UUID>/<IP>/<HEX>/<NUM>` 结构哈希）用于多态载荷软聚类。
- **MITRE ATT&CK Enterprise v15 矩阵与 3 条有序杀伤链时序规则**：新增 `internal/detection/mitre.go`（**14 个标准战术 `TA0043..TA0040`**、**93 项技术 = 56 基础技术 + 37 子技术**，通过 `NormalizeMITRETactic` 将 `defense-impairment`/`stealth` 严格归一化至 `TA0005`），暴露 `GET /api/v1/mitre/matrix` 返回基于真实数据库统计的 `episode_hits` / `dossier_hits` / `rule_count` 热度矩阵；`internal/correlation` 新增 **`seq:webshell_to_rce`（`24h`）**、**`seq:intrusion_to_exfil`（`6h`）** 与 **`seq:webshell_to_c2`（`48h`）** 三条有序时序规则（单事件禁自触发、逆序禁触发、通过有界 `lastDossierByKey` 在 `<=48h` 内跨 `30m/2h` 空闲翻篇与 `SweepExpired` 保持同 IP 档案连续性；命中时风险评分 `+15` 且保底 `>=85`），并将检测规则 `critical`（`+20`）/ `high`（`+10`）命中纳入阶段推进与风险评分，同时在 `AttackerDossier` 聚合 `MITRETechniques` 与 `SequenceHits`。
- **16 项纯 Go 企业级 / AI / 可观测性 / MQ / IAM / SSL-VPN 人格（`125` 可运行 / `133` 目录条目）**：新增 `ollama`（`:11434`）、`vllm-gateway`（`:8000`）、`dify`（`:80`）、`langflow`（`:7860`）、`harbor`（`:80`）、`etcd`（`:2379`）、`consul`（`:8500`）、`vault`（`:8200`）、`grafana`（`:3000`）、`prometheus`（`:9090`）、`rabbitmq`（`:15672`）、`activemq`（`:8161`）、`sonarqube`（`:9000`）、`nexus`（`:8081`）、`keycloak`（`:8080`）与 `fortigate-sslvpn`（`:443`，默认启用 TLS）；导出 `EnterprisePersonaCatalog()`（含类型化 `env_schema` 与 CVE `vulnerability_notes` 并透传至 `GET /api/v1/pot-services`），所有 22 项纯 Go 人格均接入 `ai_defense`、`ClientAssessment`、右向左 XFF 审计、响应头净化（零 `X-Powered-By` / `nosniff` 泄密）及 `etcd`/`prometheus`/`ollama`/`consul` 安全 Canary 钩子，保持 `honeypot-templates-server/` 零文件改动。
- **6 套多蜜罐场景蓝图与 9 套主机人格**：主机人格由 5 套扩充至 **9 套**（新增 `ai-gpu-inference-node`、`devsecops-cicd-bastion`、`cloud-native-control-plane`、`enterprise-vpn-sso-gateway`）；新增 **`GET /api/v1/scenarios`** 与 **`POST /api/v1/scenarios/:id/deploy`** 提供 6 套跨服务场景蓝图（`corp-edge-dmz`、`cloud-native-control`、`ai-inference-cluster`、`devops-cicd-bastion`、`enterprise-vpn-sso`、`ics-ot-zone`），支持事务性非冲突端口分配、轻量 `scenario_group` 标记与跨蜜罐染色凭据自动注入联动。
- **6 套新染色蜜饵模板与纯 Go 惰性 `.docx` 诱饵生成器**：在原有 6 套模板基础上新增 `aws_credentials`、`docker_config`、`spring_application_yml`、`shell_history`、`npmrc` 与 `terraform_tfstate`（共计 **12 套**，经 `GET /api/v1/decoys/templates` 按 `endpoint_token`/`cloud_cred`/`devops_config`/`breadcrumb` 分类输出）；新增仅依赖 Go 标准库 `archive/zip` + `encoding/xml` 的 `RenderCanaryDOCX` 与审计下载端点 **`GET /api/v1/canary-breadcrumbs/:id/docx`**（零 VBA 宏、严格 XML 转义、强制仅允许 `http(s)://` 外部引用、`Content-Disposition: attachment` + `sandbox` 隔离响应头）。

## [1.0.0] - 2026-12-26

> **版本说明**：本版可通过 `make release-server` / `make release-agents` 从源码构建全套离线发行归档。

本版完成 `v0.33.0 → v0.34.0 → v0.35.0 → v1.0.0` 全链路纯 Go（`CGO_ENABLED=0`）架构演进与 Wave 4/5 工程加固：在零 K8s/Docker/NATS/MinIO/Redis 运行时依赖前提下，交付边缘零驻留 L4 投射、四级信号自动收敛、有界异步 WAL 与 `HNVAULT1` 加密样本/PCAP 保险柜、纯 Go 授权门户克隆、回执驱动主动响应围栏、一体机现场重绑、MySQL 8 无中间件多副本 HA 与受控 `confirm: true` MCP 治理，并将服务目录扩充至 **117 项目录条目 / 109 项可运行蜜罐能力**。

### `v0.33.0 → v1.0.0` 核心演进

- **数据面解耦与 `HNVAULT1` 保险柜（`v0.33.0`）**：Agent 默认启用追加式分段环形队列（`--segmented-queue=true`，`4 MiB × 16 = 64 MiB`，CRC32C 帧与 `64 B` 游标并自动迁移旧版 `pending-events.json`）；Server 新增有界分段磁盘 WAL（`512 MiB`，`>=85%` 返回 `HTTP 429 WAL_BACKPRESSURE` + `Retry-After: 5`）与 `min(8, max(2, GOMAXPROCS))` 源亲和 FNV-1a 分片（`1024 / 100ms`）；SCP/SFTP/FTP/HTTP 上传升级至 `<=256 KiB` 内存缓冲溢写受管 `0600` 临时文件（硬上限 `<=16 MiB`），经 `HEAD`/`PUT /agent/v1/artifacts/:sha256` 去重存入不可执行 `HNVAULT1\x00`（`zstd` + 分块 `XChaCha20-Poly1305` AEAD，`10 GiB` 配额与 `10%` 磁盘空闲熔断 `507`）；新增零外部 SDK 原生 OpenMetrics `/metrics`（受回环或 `observability.metrics_token` 保护）。
- **四级信号收敛与边缘 L4 投射（`v0.34.0`）**：新增 `internal/correlation` 五阶 `AttackEpisode` FSM（`recon -> probing -> credential_access -> lateral_pivot -> payload_staging`，`ActiveSlot *bool` 防重入）与硬锚点跨 IP `AttackerDossier`（`64`-IP 防雪球分裂、`promote-incident` 转立案件）；新增 ClickHouse `003_correlation_columns.sql`（`minimumSchemaVersion = 3`）；Agent 新增三态角色 `--role full|edge_lite|sandbox` 与 SPIFFE mTLS 1.3 隧道（`direct_sandbox` / `:8443` `server_brokered`），`edge_lite` 关闭本地蜜罐/模板并通过 `AllThreadsSyscall` 永久剥离文件读取权限，无损透传五元组与原始 `JA3`/`HASSH`（`edge_forward`）。
- **云原生人格、纯 Go 门户克隆与主动响应围栏（`v0.35.0`）**：新增 6 项纯 Go 云原生靶标服务（`k8s-apiserver`、`docker-registry`、`spring-actuator`、`nacos`、`xxl-job`、`minio-console`，目录种子 `111 -> 117`、可运行服务 `103 -> 109`）；新增 `internal/webclone`（授权 URL 反 SSRF `Dialer.Control` 抓取 + 离线 `.har`/`.zip` 导入、`favicon` `mmh3`、`.tar.zst` CAS 同步）与 L1–L3 被动人机鉴别（`ClientAssessment`）；新增回执驱动 `response_leases`（单主机 `/32`·`/128`、`60s..86400s`、Linux `inet honeynet_guard_response` 首条 `@protected` 放行与内核 `flags timeout`、macOS `pf`、纯 Go `AF_PACKET` cBPF `Ring-PCAP` `<=16 MiB` 存入 `HNVAULT1`、`agent-guard` 崩溃清理与全局 Kill-Switch）。
- **一体机交付、MySQL HA 与受控 MCP（`v1.0.0`）**：新增 `honeynet-server activate --node-ip` 零迁移重绑、`install-server.{sh,ps1}` 8 阶段 `install-state.json` 账本与强制升级前检查/备份门禁；新增 MySQL 8 无中间件 HA 协调（`server_instances`、`server_leases`、`server_command_outbox`、`console_broadcast_log`）；新增默认关闭的 MCP 网关（`ai.mcp_enabled: false`、`/api/v1/mcp`、短期 `<=3600s` SHA-256 `DelegationToken`、脱敏只读工具与 `confirm: true` + `proposal_sha256` 两阶段变更提案）。

### Wave 4 / Wave 5 工程加固与修复

- **并发死锁与服务目录契约修复**：在 `internal/agent/runtime/{runtime,sandbox}.go` 拆分叶锁 `edgeMu` 修复 `Runtime.mu` 与 `httpListener.Stop()` 的 AB-BA 死锁；移除 `internal/agent/pots/service.go` 临时过滤使 `SupportedCodesAt` 如实返回全部 `109` 项可运行服务；完善跨层 `edge_forward` `Provenance` 往返传播。
- **Linux `systemd` `ProtectSystem=strict` 与沙箱 PKI 修复**：`internal/config/config.go` 通过 `resolveDefaultDataDir` 默认将 `vault.dir`、`ingest.wal_dir`、`web_bundles.dir` 解析至 `/var/lib/honeynet/*` 并由 `install-server.sh` 预建 `0700 honeynet:honeynet` 目录与持久化 YAML；`registerAgent` / `renewAgentCertificate` 接入 `IssueSandboxNode` 签发带 `ServerAuth` 与 `spiffe://honeynet/sandbox/<id>` 的沙箱证书，并在 `tunnel_edge.go` 准确区分 `sandbox` 与 `edge` 节点。
- **HA 租约自退让与跨副本广播闭环**：`TryAcquireOrRenewLease` 在任意 DB 错误时立即 `setLeader(key, false)` 实现 Lease-Loss Self-Fencing；为 `reconcileDomainBGPPeers` 增加 `IsLeader` 门控并保证 `bgp.Manager.Start` 幂等；`markOffline` 严格按 `gateway_epoch` 与 `connected_server_id` 作用域更新；`EnqueueCommand` 全量接入 `pot_sync` / `tunnel_edge` / `response_leases`（含 `response.kill_switch`） / `steering_darkip` / `steering_waf` 并以 `250ms` 轮询消费；`Hub.Broadcast` 挂钩 `console_broadcast_log` 实现全主题跨副本同步。
- **战役单调保序、ClickHouse `003` 下推与遥测对齐**：`correlation_api.go` 启动通过 `RestoreEpisode`/`RestoreDossier` 预热活跃库记录、`OnEvict` 回写活跃槽并改用 `UpsertAttackEpisodeMonotonic` 防阶段/计数倒退；`ingest_pipeline.go` 经 `PreInsertHook` 在写 ClickHouse 前标注 `EpisodeID`；`clickhouse/query.go` 下推全部 `003` 关联列过滤，`source_activity.go` 接入单次聚合 `SourceActivityAggregator` 消除 N+1；`refreshMetrics()` 实时刷新 `SetAgentQueuedEvents` 并持久化 `Node.Role` / `Node.QueuedEvents`。
- **MCP 全 4 类 `ActionKind`、域隔离与主动响应闭环**：MCP 补齐 `traction.lease`、`node.quarantine`、`persona.apply` 与 `response.lease` 四类提案及人工执行，`ActionProposal` 统一 `TTL = 10m`、`status = "pending_confirm"`，新增 `POST /api/v1/proposals/:id/reject` 与 `GET /api/v1/mcp/status`，补齐 3 项蓝图只读工具并修复 `list_dossiers`/`get_dossier`/`recent_security_events`/`attacker_timeline` 的 `domScope` 跨域隔离；新增 `ResponsePolicy` CRUD 与 Episode 自动升级钩子、限定 `capture_pcap` 租约回填 `PCAPArtifactSHA`、`/events/artifacts` 聚合 `HNVAULT1` 对象及 `?attacker_ip=` 过滤。
- **WebClone 闭环与 CLI/守护器加固**：新增 `honeynet-server webclone` 子命令、`POST /api/v1/web-bundles/:id/preview-ticket` + `<iframe sandbox="allow-scripts">` 离线预览、`PATCH /api/v1/web-bundles/:id` 编辑与 `409 PROTECTED_ADDRESS` 全量受保护校验；`activate --node-ip` 同步更新 `cors.origins`、`install-state.json` `node_ip` 并补充 `--restart` / WAL 排空 / `--verify-timeout` 就绪助手；macOS `pf` 声明 `<honeynet_ratelimit>` 持久化表与丢弃规则，PCAP 临时目录迁入 `<stateDir>/pcap-tmp` 并由 `agent-guard` 清扫，`proc_actor.go` 拦截 `/bin/sh /tmp/...` 包装器伪造且先做 250ms 去重再扫描 `/proc`。
- **交付脚本、Windows 门禁与 UI/A11y 抛光**：`install-server.sh` / `install-clickhouse.sh` 新增 `--clickhouse-mode auto|native|docker|skip`（原生自动配置 `90-honeynet-access.xml` `access_management`）；`check-migration.sh` 与 `test-release.py` 校验 `003` 列式迁移、`VERSION`、`SHA256SUMS` 与 `20s` 就绪窗；`backup-honeynet.sh` 与升级前备份强制归档并校验 `vault/master.key`；`install-agent.sh` `--role edge_lite` 使用 `/etc/honeynet-edge/agent.json` 与 `honeynet-edge-agent.service` 保护 `/etc/honeynet`；`install-server.ps1` 补齐 8 阶段账本、`SHA256SUMS`、迁移与含 `vault\master.key` 备份门禁及 `honeynet-agent-guard.exe` 部署（注：`internal/agent/response/backend_windows.go` 仍为显式存根，主动阻断回落至上游 WAF/EDL）；前端同步升级 `v1.0.0`、`109+`/`117` 文案、4 类 `ActionKind` 与 `ResponsePolicy` UI、`.web-bundle-panel`/`.dossier-panel` 样式、无障碍 `aria-*` 标签及 `capture-readme-screenshots.mjs` mock 结构修复（注：Wave 5 提交时受限于无浏览器环境未重采，现已于 Wave 15 全面刷新为 30 幅 `v1.1.0` Retina 截图）。

## [v0.32.0](https://github.com/Ta0ing/Honeynet/releases/tag/v0.32.0) · 2026-12-22

本版围绕轻量化主动欺骗防御展开全栈加固：消除染色凭据明文水印并实现 MySQL `mysql_native_password`、SMB NTLMv2 与真实 Ed25519 SSH 密钥对的零明文挑战响应密码学归因；为全部 68 项静态 Web 模板建立按产品生态异构的认证失败与 `404` 画像，深化多协议写时复制（CoW）状态沙箱、纯内存零落盘上传捕获及被动 TLS JA3 / SSH HASSH 指纹提取；扩展 Pure-Go RFC 4760 MP-BGP IPv6 `/128` 宣告、Linux `TCP_MD5SIG` / Multihop TTL 套接字选项、TCP+UDP 空闲 IP 全端口兜底及内核态 cBPF 扫描感知；新增 YARA 布尔与十六进制通配检测引擎、受保护地址闭锁剔除的防火墙 EDL / OASIS STIX 2.1 威胁情报输出以及失陷节点一键隔离（Node Quarantine）。

### 无水印染色蜜饵、挑战响应归因与宿主机空间收敛（P0）

- 彻底移除染色凭据的固定前缀水印，按企业真实凭据形态签发高熵口令、3 段式 RS256 K8s ServiceAccount JWT、`glpat-`/`sk_live_` 令牌及真实 Ed25519 OpenSSH 私钥对；部署 `ssh_config` 染色蜜饵时自动在同目录以 `0600` 权限落盘并同步监控伴随 `_id_ed25519` 私钥文件。
- 新增零明文挑战响应密码学归因：服务端仅持久化单向 `mysql_native_hash`（`SHA1(SHA1(secret))`）与纯 Go RFC 1320 `nt_hash`（`MD4(UTF16LE(secret))`），在未知明文口令前提下精确验证 MySQL `mysql_native_password` 20 字节盐值响应与 SMB NTLMv2 `HMAC-MD5` 挑战响应，并支持 RDP `mstshash` 9 字符截断用户名的无歧义匹配；升级时自动回填关联蜜饵的存量染色信标且严禁空哈希误匹配。
- 强化宿主机蜜饵可见性与进程溯源：Linux `inotify` 与 macOS `kqueue` 支持编辑器原子替换（inode 变更）自动重挂自愈，Linux 蜜饵命中实时采集 `/proc` 访问进程归因（`actor_pid`、`actor_uid`、`actor_comm`、`actor_exe`、`actor_cmdline`）；`systemd` Agent 单元移除私有 `/tmp`/`/home`/`/root` 挂载隔离以保障真实宿主机路径蜜饵可见，并通过 `CapabilityBoundingSet` 收敛最小内核权限；主机人格巡检新增 L3/L4 内核 TCP/IP 协议栈与 L7 服务画像跨层失配检查（`KERNEL_TCP_STACK_OS_MISMATCH`）。

### 多协议高拟真交互、有界 CoW 沙箱与被动 JA3/HASSH 指纹（P0）

- 消除跨产品统一错误响应指纹：为全部 68 项静态 Web 模板建立按产品与框架生态定制的认证失败及未知路由 `404`/`405` 响应画像（如 VMware ESXi SOAP Fault、GitLab Rails、若依 Spring JSON、Exchange OWA、Tomcat/WebLogic/IIS 原生错误页等），非回环绑定 TLS 证书自动剔除 `localhost`/`127.0.0.1` SAN 泄露。
- 被动提取传输层客户端指纹（`client_fp`）：TLS/HTTPS/IMAPS/POP3S/SMTPS/LDAPS/RDP `PROTOCOL_SSL` 监听在握手期零阻塞提取 Salesforce **JA3**（自动过滤 RFC 8701 GREASE），SSH 监听在明文 `SSH_MSG_KEXINIT` 阶段提取 **HASSH**。
- 深化原生协议握手与纯内存零落盘取证：SSH 支持跨重载稳定的确定性多算法主机密钥（RSA-2048 / ECDSA-P256 / Ed25519）、公钥指纹试探捕获、交互式 PTY CoW 虚拟文件系统及纯内存有界（`<=256 KiB`、零宿主机落盘）SCP/SFTP/FTP（`PASV`/`EPSV`/`STOR`）恶意样本上传捕获；补齐 MySQL 真实随机盐握手与元数据 `ResultSet`、PostgreSQL 系统目录查询、SMB2 NTLMv2 `CHALLENGE_MESSAGE` 与 `IPC$` 树连接、RDP `PROTOCOL_SSL` TLS 升级以及 Modbus `0x2B`/MEI `0x0E` 与 Siemens S7 `0x07` SZL 工控状态沙箱。

### MP-BGP IPv6 `/128` 套接字加固、UDP 空闲 IP 兜底与内核态 cBPF 感知（P1）

- 纯 Go BGP Speaker 补齐跨平台底层套接字控制与双栈单主机宣告：支持 `ebgp_multihop_ttl`（`IP_TTL` / `IPV6_UNICAST_HOPS`）、Linux 内核 RFC 2385 `TCP_MD5SIG`（非 Linux 平台如实暴露 `md5_unsupported_reason` 告警绝不静默伪装）及 RFC 4760 MP-BGP IPv6 Unicast（AFI=2 SAFI=1，硬锁 IPv4 `/32` 与 IPv6 `/128` 单主机前缀）。
- 空闲 IP 全端口兜底（`darkip.catchall`）扩展双栈 TCP + UDP 捕获：支持 Linux 独立命名空间表 `inet honeynet_darkip_catchall` 双栈 `TPROXY` 与高危 UDP 端口（`53/69/123/137/161/500/1900/5353/11211/47808`）回退监听，有界截取首包 `<=2 KiB` 载荷且绝不向未验证 UDP 源反射回包；候选空闲 IP 预览新增零主动扫描的被动存活主机排除（`passively_observed_host`）。
- Linux `AF_PACKET` 扫描感知挂载内核态 Classic BPF 过滤器（`SO_ATTACH_FILTER`，兼容 Untagged / 802.1Q / QinQ 与 IPv4/IPv6，内核态直接丢弃已建连业务流量）并提取被动 TCP SYN 协议栈指纹（`ip_ttl`、`tcp_window`、`mss`、`stack_hint`）；WAF 接入代码片段新增 `hn_tract_sid` 会话级粘滞 Cookie 以精准隔离共享 NAT/CGNAT 下的攻击会话。

### YARA 布尔/十六进制引擎、零误报 EDL/STIX 2.1 情报与失陷节点隔离（P1）

- 升级纯 Go 跨端 YARA 规则引擎：支持有界布尔条件 AST（`and`/`or`/`not`、括号、`$pat`、`any/all/N of ($prefix*)`、`#pat >= N`）、十六进制字节与半字节通配匹配（`operator: "hex"`，`??` / `4?`，自动覆盖原始字节与有界 Base64/Hex/URL 解码视图）及 MITRE ATT&CK / Engage 战术标签。
- 新增受保护地址闭锁剔除的零误报威胁情报输出：提供防火墙外部动态封禁列表 `GET /api/v1/intel/export/edl` 与 OASIS STIX 2.1 威胁情报包 `GET /api/v1/intel/export/stix`（涵盖高置信攻击源 IP、捕获样本 SHA-256、C2 URL 与 JA3/HASSH 指纹），在查询与序列化双边界强制求并剔除全部网络域受保护地址、已知活跃资产、节点与 BGP 基础设施 IP。
- 新增失陷节点安全隔离（`POST / DELETE /api/v1/nodes/:id/quarantine`）与单节点滑动窗口防投毒限流：隔离态节点立即阻断事件入库（`HTTP 403 NODE_QUARANTINED`）并清空内存蜜罐配置、WAF 牵引 HMAC 密钥与蜜饵快照；加固 MySQL 8 严格模式字段边界与迁移检查脚本（`scripts/check-migration.sh`），同步更新 `v0.32.0` 三语文档、27 幅 Retina 控制台截图与全部 14 个平台预编译发行包。

## [v0.31.2](https://github.com/Ta0ing/Honeynet/releases/tag/v0.31.2) · 2026-12-22

本版修复真实 Chromium 全量审计（67 套 Web 服务 × 直连 `WebTemplateService` 与 `<iframe sandbox="allow-scripts">` 预览双模式）暴露的资源解析、字符集与沙箱兼容问题，修正控制台内置节点蜜罐访问地址与端口分配，模板资源包 `honeypot-templates-server/` 保持零改动。

### Web 模板资源解析与字符集（P0）

- `WebTemplateService` 同时尝试解码路径与原始转义路径（`r.URL.EscapedPath()`），磁盘目录名含字面 `%20` 的资源（`fw-topsec` `TOPSEC%20TOS%20Web%20User%20Interface_files/` 下 `aaa.png`、`exploerscss.js`、`menu.js`、`mozilla.css`）恢复 `200`；原始路径中的 `%00`、`%2f`、`%5c` 与 `..` 段一律拒绝。
- 查询型资源同时匹配原始、解码与方括号转义三种写法（`phpadmin` `get_scripts.js.php？scripts%5B%5D=...` 兼容 `scripts[]=` 请求）。
- 精确匹配全部落空后，按目录项逐段大小写不敏感回退（保留 `EvalSymlinks` 根目录约束与 `.req`/`.res`/`meta.json`/`WEB-INF`/`META-INF` 屏蔽），修复 Linux ext4 上 `oa` `Main/images/…`→`Main/Images/…`、`esxi` `virtualDiskPmem.png`→`virtualDiskPMem.png` 的 `404`。
- `config.json` 入口位于子目录时（`jumpserver` `core/auth/login/index.html`），未命中的请求依次回退至入口各级父目录，`../../jsi18n` 正确命中 `core/jsi18n`。
- `.res` 未声明 `Content-Type` 的文本类资源先校验 UTF-8 合法性（4 MiB 内全量、超出按符文对齐前缀），非法时输出 `charset=gb18030`，修复 `fw-topsec`、`oa`、`router-h3c`、`router-tplink` 的 GBK 中文乱码。

### 服务沙箱预览工作台（P0）

- 预览站点同步上述四项解析与字符集修复，并按资源虚拟目录解析 HTML 属性与 CSS `url()`/`@import` 中的 `./`、`../` 相对引用（钳制于模板根并保留查询串与片段），消除 `coremail`、`electric`、`iot-hikcam`、`joomla`、`oa-gov` 越出票据目录导致的 `403`。
- 防嵌套脚本中和补全 `self == top`/`top === window`（→ `true`）与 `!=`/`!==`（→ `false`）、`window.parent`、裸 `top.<属性>`/`parent.<属性>`（文件存在同名局部变量时跳过，忽略 `.top`、`.parent()` 与 `top.gif` 等资源名），修复 `phpadmin` 每秒约 70 次的无限重载及 `isport`、`router-ruijie`、`uniaccess-lr` 的沙箱越权。
- 沙箱垫片新增不透明源 `document.cookie` 内存 Cookie 罐，并接管 `setAttribute` 与 `<script>`/`<link>`/`<img>`/`<iframe>`/`<form>` 的 `src`/`href`/`action` 赋值（根路径加前缀、`../` 钳制），修复 `router-ikuai` 白屏与 10 套服务的 `SecurityError`。
- `resolveEventDomainID` 查询暗 IP 租约改用 `Limit(1).Find`，空表时不再每秒输出 GORM `record not found` 日志。

### 控制台访问地址与部署

- 移除遗留 Docker 端口映射表：内置节点蜜罐一律使用实际监听端口生成访问地址（`ac-sangfor` `:9222`、`ruoyi` `:9213`、`:80`、`:8080` 等），远程节点使用 `preferredNodeAddress`，并尊重 `config.bind`；`127.0.0.1`/`::1` 回环监听仅在本机控制台显示链接，其他情况在列表标注“仅本机回环”。
- 远程访问控制台时在内置节点创建 Web 蜜罐同样默认分配 `20000–20099` 空闲端口；服务管理页仅对可访问实例显示“打开”，部署时提交 `bind: 0.0.0.0`、按 200 条加载实例并在数据加载后刷新建议端口。
- 新增解析、字符集、相对路径钳制、防嵌套中和与真实沙箱 iframe（Cookie 罐、动态脚本、访问地址）回归测试，同步 `v0.31.2` 版本标识、三语首页与操作手册，重新采集控制台截图并构建全部 14 个平台发行包。

## [v0.31.1](https://github.com/Ta0ing/Honeynet/releases/tag/v0.31.1) · 2026-12-22

本版将 `honeypot-templates-server/services/` 下全部 67 套内置 Web 服务全面恢复为生产级实采多资源资产树（2,987 个真实 HTML / CSS / JS / 图像 / 字体 / `favicon.ico` / `.res` 文件），彻底移除诱捕端口上的合成 CSP / `X-Content-Type-Options` 头指纹与合成登录后工作台，升级多协议（`Form` / `JSON` / `Multipart` / `Basic` / `Bearer`）凭据提取联动 Server 端染色因果溯源，新增基于 HMAC-SHA256 短期票据的控制台多资源 `<iframe sandbox="allow-scripts">` 服务沙箱预览工作台，并同步刷新三语首页与全部 27 幅 `2880×1800` Retina 控制台全景截图。

### 67 套生产级实采多资源 Web 模板还原与资产安全卫检（P0）

- 完整还原全部 **67 套内置可用生产级 Web 服务资产目录**（共 2,987 个文件，`config.json` 保留 68 项契约含 `router-cmcc` 预留项），100% 保留真实产品 DOM 结构、多级 CSS/JS/字体/背景图与图形验证码静态子资源路径、`mmh3` 网站图标哈希及 `.res` 原始服务端响应头（含 `electric` 与 `isport` 真实 `302` 登录跳转路由、`sangfor-vpn` / `confluence` / `esxi` / `gitlab` / `synology-nas` 等 318 项 `_query.ext` 与 `？query` 版本化查询资源、以及 `esxi` 4.85 MB `main.js` 等大型 SPA 资源）。
- 实施零视觉改动安全净化：剔除全部 `.req` 原始抓取请求文件、`root/meta.json` 目标元数据及未公开的 `WEB-INF/`、`META-INF/` 目录；将 `sangfor-vpn/root/EasyConnectInstaller.exe` 替换为惰性 ASCII 填充字节（全库零 Win32 PE `MZ` 可执行文件）；清理第三方统计外联信标（`pv.sohu.com`、`zhugeio`、`rescdn.qqmail.com` 等）、硬编码目标私网/公网 IP 与 `saved from url=` 抓取注释。
- 升级 `scripts/lib/public-assets.py` 资产门禁：严格校验 68 项 `config.json`、阻断符号链接、`WEB-INF`/`META-INF`、`meta.json`、`.req`、PE `MZ` 魔数、单文件 `>= 10 MiB`、非相对路径 `.res` `Location`、遗留占位符与外部统计信标。

### 零合成头指纹还原、魔数 MIME 推断与多协议凭据捕获（P0）

- 移除诱捕监听端口上的合成 `Content-Security-Policy`（`script-src 'none'`）、合成 `X-Content-Type-Options`、内联告警改写及合成 Canary 登录后 HTML 工作台（`web_portal_workspace.go`），`WebTemplateService` 严格仅输出真实 `.res` 响应头、精确 `Content-Type` 与 `Content-Length`，并对 `.req`、`.res`、`meta.json`、`/WEB-INF/`、`/META-INF/` 强制返回 `404`。
- 升级二进制魔数优先的 `inferWebAssetContentType`（优先识别 PNG / JPEG / GIF / BMP / ICO / WebP 魔数，使 `fw-360/verify.html`、`ruoyi` 图像资源、`coremail/*.jsp` 与 `jumpserver` 验证码等非标准扩展名资源输出精确图像 MIME，同时覆盖 `.css.php`、`.js.php`、`js.jsp`、`js*.csp`、`.cgi`、`jsi18n` 与字体类型），将 HTTP `WriteTimeout` 提升至 `60s` 以稳定承载多 MB 级 SPA 静态包。
- 升级多协议凭据提取与自然失败响应：新增有界 `multipart/form-data` 解析（如 `routos`）、容错 `{...}` JSON 请求体解析（如 `sangfor-fcg`、`router-ikuai`）、`X-Auth-Token` 头提取及 `os_username`/`os_password`、`changeUserName`/`changePwd`、`login_name`/`login_pwd` 等字段别名；未匹配静态路由的 XHR/JSON 认证请求自然返回 `200 OK` JSON 认证失败载荷，标准浏览器 `<form method="post">` 回退返回原始登录页，捕获凭据经 mTLS 上报后 100% 联动 Server 端 `attributeCanaryOnIngest` 染色失陷源（Patient Zero）因果溯源。

### HMAC 票据隔离的多资源 `<iframe sandbox="allow-scripts">` 服务预览工作台（P1）

- 新增 `GET`/`HEAD`/`POST` `/api/v1/pot-services/:code/preview-site/:ticket/*filepath`，采用 10 分钟有效期、绑定服务标识的常量时间 HMAC-SHA256 签名票据（篡改、过期或跨服务复用均返回 `403`），支持无 `Authorization` 头的不透明沙箱源安全加载完整多级 CSS/JS/图片/字体子资源。
- 仅在控制台预览接口施加严格隔离头（`X-Frame-Options: SAMEORIGIN`、离线 `Content-Security-Policy` `connect-src 'self'`、剥离模板 `Set-Cookie`），自动将 HTML/CSS 根相对路径与 `.res` 跳转重写至票据前缀、中和 `window.top`/`parent.location` 防嵌套脚本并注入不透明源 `localStorage`/`history`/`fetch`/`XMLHttpRequest` 兼容垫片；同时为 `POST /api/v1/pot-services/:code/clone-template` 增加单文件 YAML 体积护栏（超限 SPA 返回 `400 TEMPLATE_TOO_LARGE_FOR_YAML`）。

### 文档与公开发行

- 同步更新简中（[README.md](README.md)）、繁中（[README.zh-TW.md](README.zh-TW.md)）与英文（[README.en.md](README.en.md)）旗舰首页及[操作手册](docs/guide.md)，重新采集全部 27 幅统一 `2880×1800`（`16:10 @2x`）Retina 控制台截图（含真实多资源渲染的 `service-preview.png`、`web-persona-portal.png` 与全套 `v0.31.1` 版本标识），并构建发布全部 14 个平台预编译发行包。

## [v0.31.0](https://github.com/Ta0ing/Honeynet/releases/tag/v0.31.0) · 2026-12-22

本版将全部 67 套内置静态 Web 占位资源全面升级为高拟真、零外链的交互式离线诱捕门户，打通「普通口令爆破原位回显留证 + 染色凭据（Canary Breadcrumb）登录会话放行只读工作台」闭环，新增控制台 `<iframe sandbox="">` 服务沙箱预览、一键派生自定义模板与双栏实时 YAML 模板工作台，并同步刷新三语首页与 27 幅 `2880×1800` Retina 控制台全景截图。

### 67 套高拟真离线 Web 诱捕门户与零外链资产卫检（P0）

- 重构 `honeypot-templates-server/services/` 下全部 67 套内置可用 Web 诱捕门户，覆盖政企协同与业务后台（`oa`、`oa-gov`、`oa-tongda`、`oa-yy`、`ruoyi`、`thinkphp`、`isport`）、安全设备与 SSL VPN（`sangfor-vpn`、`sangfor-fcg`、`ac-sangfor`、`edr-sangfor`、`fw-*`、`cisco-vpn`、`qzsec`、`uniaccess-lr`）、路由器与网络网管（`router-h3c`、`router-ruijie`、`router-ikuai`、`router-openwrt`、`router-tplink`、`router-aruba`、`routos`）以及中间件、容器运维、邮件、NAS、CMS 与物联网设备（`gitlab`、`jenkins`、`jira`、`confluence`、`jumpserver`、`kibana`、`phpadmin`、`portainer`、`tomcat`、`weblogic`、`websphere`、`webmin`、`synology-nas`、`nas-qnap`、`coremail`、`exchange`、`mailu`、`poste`、`zimbra`、`wordpress`、`zabbix`、`printer-dell`、`iot-hikcam`、`zhongke-kongzhi` 等）。
- 所有门户采用自包含 UTF-8 HTML5 + CSS3 + 内联 `<svg>` 矢量图形与本地化表单结构（保留 `isport` 302 跳转与查询路由、`phpadmin` 查询参数静态资源、`jumpserver` 深层登录路径、`intel-am` / `jspspy` 扩展名及 `router-cmcc` 预留目录契约），升级 `scripts/lib/public-assets.py` 构建卫检门禁，强制阻断一切外部 URL/协议、`//`、`<script>`、`<iframe>`、内联事件属性、外部 CSS `@import`/`url(...)` 及旧版占位文案。

### 染色凭据会话放行工作台与全产品表单字段提取（P0）

- `WebTemplateService` 默认注入严格离线 `Content-Security-Policy`（`default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'none'; form-action 'self'; frame-ancestors 'self'`）与 `X-Content-Type-Options: nosniff`，消除攻击载荷在管理或访问浏览器中触发反射型脚本执行的风险。
- 扩展 `extractHTTPAuth` 与 `TemplateHTTPService` 通用表单凭据字段提取器，100% 覆盖全部 67 套门户的产品原生字段名（如 `j_username`/`j_password`、`svpn_name`/`svpn_password`、`pma_username`/`pma_password`、`luci_username`/`luci_password`、`log`/`pwd`、`user`/`pass`、`name`/`password`、`email`、`operator` 等），并确保显式口令字段始终优先于双因素动态码 `token`。
- 打通 Web 诱捕认证双分支闭环：提交普通错误凭据时记录 `web.credential` 并原位渲染中/英文认证失败告警；当提交口令或令牌命中由 Server 经 mTLS 通道同步的 `canary_secret_hashes`（仅传 SHA-256 摘要，零明文落盘或传输）时，签发有界 `HttpOnly` 会话 Cookie（`hn_portal_sid`，上限 256 会话、15 分钟空闲过期，支持 `/logout` 吊销），渲染与门户品牌色、标题及语种一致的只读仿真管理工作台，并在事件中标记 `canary_portal_session: true` 联动失陷源因果图谱。

### 控制台服务沙箱预览、一键派生与双栏实时模板工作台（P1）

- 清理内置 Web 服务目录描述（自动迁移旧库遗留的目录名描述）并统一升级为 `中交互`；新增 `GET /api/v1/pot-services/:code/preview`（`viewer+`，自动跟随内部重定向并提取真实表单捕获字段）与 `POST /api/v1/pot-services/:code/clone-template`（`admin|operator`，一键派生保留原生捕获字段的多路由自定义 YAML 模板）。
- 升级控制台「服务管理」780px 详情抽屉（`<iframe sandbox="">` 零脚本隔离预览、「默认登录门户 / 认证失败回显」切换、捕获字段与暴露路由展示、一键派生跳转 `/templates?edit=<id>`）以及「自定义 Web 蜜罐」1040px 双栏 YAML 编辑器 + 实时沙箱路由预览工作台，并新增 Playwright 亮/暗双主题端到端冒烟门禁（`scripts/smoke-web-studio.mjs`）。

### 文档与公开发行

- 同步更新简中（[README.md](README.md)）、繁中（[README.zh-TW.md](README.zh-TW.md)）与英文（[README.en.md](README.en.md)）旗舰首页及[操作手册](docs/guide.md)，将统一 `2880×1800`（`16:10 @2x`）Retina 全景导览画廊扩展至 27 幅（新增内置 Web 服务沙箱预览抽屉、离线门户与染色会话放行工作台实景图，刷新双栏 YAML 实时沙箱模板工作台及全套 `v0.31.0` 版本角标），并发布全部 14 个平台预编译发行包。

## [v0.30.0](https://github.com/Ta0ing/Honeynet/releases/tag/v0.30.0) · 2026-12-21

本版围绕控制面模块化与契约防漂移、染色蜜饵失陷源因果溯源、主机人格反指纹与有界写时复制（CoW）状态沙箱、纯 Go RFC 4271 BGP-4 `/32` 黑洞引流对等体及全端口兜底探针展开演进，并升级三语旗舰首页与 25 幅 `2880×1800` Retina 全景截图画廊。

### 控制面模块化、染色蜜饵因果溯源与跨平台原生监控（P0）

- 将 `internal/httpapi/server.go` 从 3,238 行拆解为 361 行核心装配层与按职责解耦的领域模块，新增前端 `web/src/**` 与 Gin 注册路由零漂移契约门禁（`api_contract_test.go`）。
- 新增染色凭据信标与失陷源（Patient Zero）因果溯源引擎：支持 `env`、`ssh_config`、`kubeconfig`、`git_credentials`、`db_profile`、`rdp_profile` 六类高拟真凭据模板，服务端仅持久化 SHA-256 摘要并在创建时一次性展示明文；入库 `O(1)` 内存哈希匹配攻击认证凭据、HTTP `Authorization` / `X-API-Key` 头与 URL 令牌，自动还原 `失陷源节点 -> 蜜饵路径 -> 攻击跳板 IP -> 命中蜜罐` 因果图谱（`GET /api/v1/canary/graph`）、推送 `canary.triggered` 实时通知并生成 `critical` 级横向移动告警。
- 扩展纯 Go（`CGO_ENABLED=0`）跨平台原生文件蜜饵监控能力，在 Linux `inotify`（`decoy.monitor.inotify`）基础上新增 macOS BSD `kqueue`（`decoy.monitor.kqueue`）与 Windows Win32 `ReadDirectoryChangesW` 无锁共享句柄监控（`decoy.monitor.win32_fs`）。

### 主机人格反指纹、有界 CoW 状态沙箱与二阶段载荷库（P1）

- 内置 5 类一致性主机人格模板（`windows-domain-server`、`linux-app-node`、`k8s-worker-node`、`edge-gateway-appliance`、`industrial-plc-gateway`）与按 `(node_id, bind_ip)` 的跨协议反指纹一致性巡检（`GET /api/v1/personas/coherence`），支持预校验（Dry-Run）与原子化下发蜜罐及联动染色蜜饵。
- 支持蜜罐实例级 TLS 握手画像（`tls_profile`：`nginx-modern`、`iis-windows`、`tomcat-java`、`appliance-legacy`）、HTTP `server_header` 与符合 RFC 4253 的 `ssh_banner` 拟真配置。
- 新增按攻击源隔离、具备严格容量与空闲 TTL 上限的写时复制（`stateful_sandbox`）有界状态沙箱（覆盖 Redis、SSH、FTP、Telnet 与 HTTP 等交互场景），并在零执行、零外联前提下静态提取二阶段下载 URL、Base64/Hex 载荷、Cron / SSH 公钥持久化与 WebShell 样本，提供按 SHA-256 去重的二阶段载荷样本库（`GET /api/v1/events/artifacts`）。

### 纯 Go BGP-4 `/32` 黑洞引流与空闲 IP 全端口兜底（P2）

- 内置 100% 纯 Go RFC 4271 BGP-4 `/32` 黑洞引流对等体（`internal/steering/bgp`），支持 4 字节 ASN（Capability 65）、`LOCAL_PREF`、RFC 1997 `COMMUNITIES`（如 `65000:666`）及报文编码层强制 `/32` 单主机前缀硬锁；宣告前复核网络域受保护地址与已知活跃资产，在二层冲突让位（`conflict_yielded`）、租约撤销或紧急 `withdraw-all` 时立即发送 `Withdrawn Routes`，删除或停机时优雅发送 `NOTIFICATION Cease`。
- 新增空闲 IP 迁移可选全端口兜底握手（`catch_all_ports` / `catch_all_banner`，`darkip.catchall`），Linux 节点通过独立命名空间表 `inet honeynet_darkip_catchall` 仅将活跃租约空闲 IP 的未监听 TCP 端口 `TPROXY` 至本机兜底采集器完成握手与首包取证，消除未监听端口返回 TCP RST 的扫描暴露特征。

### 文档与公开发行

- 升级简中（[README.md](README.md)）、繁中（[README.zh-TW.md](README.zh-TW.md)）与英文（[README.en.md](README.en.md)）旗舰首页并扩展至 25 幅统一 `2880×1800`（`16:10 @2x`）Retina 控制台实景导览截图（新增染色因果溯源图谱、二阶段载荷样本库、主机人格编排与 BGP `/32` 动态宣告实景图），同步更新[操作手册](docs/guide.md)与 14 目标预编译发行归档包。

## [v0.29.0](https://github.com/Ta0ing/Honeynet/releases/tag/v0.29.0) · 2026-12-21

本版新增多平台节点数据面、多网络域隔离管理，以及 WAF 流量牵引与网络设备空闲 IP 迁移控制面，并更新三语首页、全景控制台截图与 14 目标预编译发行矩阵。

### 多平台节点与多网络域

- Agent 交付覆盖 Linux（`amd64`、`arm64`、`386`、`arm`、`loong64`）、macOS（`arm64`、`amd64`，`launchd` 守护与 `honeynet-agent-guard`）、Windows（`amd64`、`386`、`arm64`）与不可变容器运行时，支持 HTTP(S)/SOCKS5 出口代理、零密钥 TLS 1.3 mTLS 透传中继（`honeynet-agent relay`）及多网卡清单上报。
- 新增网络域（`flat`、`vlan`、`vrf`、`vpc`、`dmz`、`ot`）与多网卡域绑定管理，内置默认网络域保持单网段部署零配置兼容；按域隔离受保护关键地址、已知活跃资产（IP / CIDR 台账离线导入）及节点安装网关/代理参数。

### WAF 流量牵引与空闲 IP 迁移

- 支持 OpenResty、Nginx、雷池 SafeLine、Envoy 与通用 Webhook 的 WAF 牵引连接器、策略与租约管理，提供一次性密钥签发/轮换、Pull Feed `ETag`/`304` 增量同步及按连接器或网络域的紧急熔断（Kill-Switch）。
- Agent 蜜罐监听支持可信代理 CIDR 与 `X-Honeynet-Traction-Sig` HMAC-SHA256 `v1` 时间窗验签，入库前自动剥离签名头还原真实攻击源 IP，记录 `waf_traction` 流量来源并抑制重复牵引环路。
- 支持基于纯离线集合差集的零扫描候选空闲 IP 预览，生成华为 VRP、华三 Comware、思科 IOS-XE、VyOS / FRR 与 Linux `iproute2`/`nftables` 的三层黑洞路由及策略路由（PBR，含受保护地址优先旁路规则）命令与回滚命令，支持 SHA-256 摘要回执确认；Agent 侧通过纯 Go Netlink `RT_TABLE_LOCAL (proto 190)` + `IP_FREEBIND` 三层蜜洞终结流量（配套 `honeynet-agent-guard` 启动自愈清理），并在二层模式下遵循 RFC 5227 被动 ARP/NDP 冲突检测实现 `<50ms` 自动让位（`conflict_yielded`）。

### 文档与公开发行

- 重构简中（[README.md](README.md)）、繁中（[README.zh-TW.md](README.zh-TW.md)）与英文（[README.en.md](README.en.md)）旗舰首页与三维正交架构蓝图，新增 21 幅统一 `16:10 @2x`（`2880×1800`）Retina 隔离环境控制台导览截图并同步更新[操作手册](docs/guide.md)。
- 扩展公开发行预编译矩阵至 14 个官方归档包（4 个 Server 全量包：Linux `amd64`/`arm64`、Windows `amd64`/`386`；10 个独立 Pure-Go Agent 包：Linux `386`/`amd64`/`arm`/`arm64`/`loong64`、macOS Darwin `amd64`/`arm64`、Windows `386`/`amd64`/`arm64`），随附单包 `.sha256` 校验文件与汇总 `SHA256SUMS`。

## [v0.28.2](https://github.com/Ta0ing/Honeynet/releases/tag/v0.28.2) · 2026-12-20

本次运行时修复都在 Agent 端。已有节点需更新 Agent 才能生效。

- Agent 上报时遇到批内重复的事件 ID，会将重复 ID 的事件留到后续批次。处理回执时保留尚未上报的同 ID 事件。
- 如果写入死信后、更新待传队列前发生中断，重试时会核对已归档的完整事件，避免重复追加。ID 相同但内容不同的事件仍可分别归档。
- Agent 重启时保留待传事件中 JSON 数字的精度。若队列末尾有多余的非空白数据，读取仍会报错。
- Agent 停止监听时，等待已启动的关闭回调完成后再报告停止，降低 HTTP 服务立即重启时端口仍被占用的风险。
- 补充数据库回执写入失败、升级回滚中断等场景的回归测试，新增[隔离演示与排障](docs/isolated-demo.md)和[贡献指南](CONTRIBUTING.md)。

## [v0.28.1](https://github.com/Ta0ing/Honeynet/releases/tag/v0.28.1) · 2026-12-13

本版将此前发布分支的运营与交互功能合入主线，并更新公开发行内容。

### 运营与交互

- 从告警进入同一会话的[交互轨迹](docs/reviews/2026-12-12-honeynet-interactions.md)，核对 Web 状态页、中英文对话和 SSH、Telnet 只读模拟终端的响应来源、状态变化与回退原因。
- 节点心跳仅携带蜜罐交互模型的配置状态。实例编辑页与 Pi 简报区分未配置、配置异常、已配置及尚未核实，避免将过期或矛盾的报告算作可用。
- Linux Agent 支持[独立的本地模型](docs/reviews/2026-12-13-model.md)。可选服务只使用 Unix 套接字，超时、繁忙或结果不合法时使用本机模拟。AI 防御、自动分析、交互和原始报文外发仍默认关闭。
- 运维侧可跟进业务覆盖、节点健康、投递积压、配置回执和升级后的运行状态。Pi 可将待核实项加入跟进记录。

### 公开发行

- 更新[首页](README.md)、六张隔离环境截图、[操作手册](docs/guide.md)和[安全报告入口](SECURITY.md)。
- 用只读合成页面替换历史网页采集资源。保留 67 个可用静态服务标识，旧页面的外部跳转、下载与登录表单不随新版提供。原始请求、历史捕获、备份、情报库和模型权重均不进入发行包。
- 使用 Go 1.26.12 构建，更新 Go 与 npm 依赖。Linux CI 验证公开文件、脚本、安装器、Go 竞态和前端构建。Windows 分别验证 amd64 和 386 的安装、升级与回滚。

### 升级提示

先备份数据库和主机配置，按[升级验收步骤](docs/reviews/2026-12-12-production-ops.md)比对实例、回执与服务状态。使用源码运行时需自行设置数据库连接和 JWT 签名密钥，空库首次启动还需设置管理员口令。已有登录沿用原数据库记录。独立情报库、私有模型和自定义资源请单独保管。
