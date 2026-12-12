# Honeynet 架构评审与控制闭环

> 本文记录迭代前的评审。后续实现与测试见[事件上传、配置回执与升级验收](2026-12-12-delivery-readiness.md)和[自适应上传与节点健康验收](2026-12-12-adaptive-delivery.md)。

2026-12-12 · 当前工作区的控制台、Server、Agent、Linux 升级守护进程和事件存储。

**保留模块化单体 Server 与独立 Agent。下一轮先解决事件积压和目标回执。** 当前控制台能看出实例目标与最近上报的状态是否一致。若只改监听配置，变更前后都可能显示“运行中”。值班人员仍需要确认节点应用了哪一版配置、事件能否持续入库、升级后服务是否恢复。

## 本轮迭代结果

| 已实现 | 能据此判断什么 | 仍需注意 |
| --- | --- | --- |
| [五个入口](../../web/src/components/ConsoleLayout.tsx#L15-L58)与[概览](../../web/src/pages/Dashboard.tsx) | 从概览、告警、调查、蜜网、设置进入。概览展示待确认告警、近 24 小时事件、在线节点、运行中蜜罐，以及告警列表、部署状态和七日 UTC 趋势。移除了用同一事件数拼出的攻击链 | 一个请求可能形成多条记录。事件数、来源数和受限请求数各有口径 |
| [汇总与趋势查询](../../internal/httpapi/server.go#L1457-L1537) | `metrics_available` 逐项标记汇总指标可用性，查询失败的指标返回空值。近 24 小时事件以服务端 `observed_at` 为终点。趋势查询失败返回 503 | `server_healthy` 仅反映控制面计数查询。`unsettled_pots` 统计目标与最近状态不符或实际状态缺失的实例，无法识别同状态下的旧配置 |
| [实例启停](../../internal/httpapi/server.go#L1157-L1189)与[告警确认](../../internal/httpapi/server.go#L1402-L1455) | 启停写入报错时终止广播和下发。告警查询失败返回错误，确认后回读结果，重复确认保留首次确认人和时间 | 目标保存后仍需节点反馈。告警确认只记录人工确认，后续处置结果另计 |
| [Web 实例防护](../../internal/agent/pots/ai_defense.go#L15-L104)、[开关](../../web/src/pages/Pots.tsx)和[事件筛选](../../web/src/pages/Events.tsx) | AI 防御默认关闭。支持的实例可本地识别相关信号，调查页可筛选 `web.ai_defense` 并区分“已观察”“已限流” | 信号不能证明访问者使用 AI。共享出口可能合并计数。当前没有自动调整阈值 |
| [回滚状态回写](../../cmd/agent-guard/main.go#L166-L209) | 守护进程保留启动时或退出后读到的完整记录，只改状态和错误。任务号、发布批次号、安装时间及未知扩展字段可随回滚状态保留 | 存量节点需单独更新[守护进程](../../cmd/agent-guard/main.go#L1-L5)。常规 Agent 升级只替换 Agent。状态文件写入失败仍可能中断反馈 |

## 从目标到反馈

[服务入口](../../cmd/server/main.go#L60-L126)分开监听控制台和节点网关，节点控制连接使用 mTLS。MySQL 保存目标、任务和业务收据。启用 ClickHouse 时由它保存事件事实，关闭时走 MySQL 兼容路径。以下是现有控制链路。

| 目标与观测 | 控制器如何决策 | 执行器与反馈 |
| --- | --- | --- |
| 实例按目标启停。观测最近一次运行状态 | 网关在变更或[重连](../../internal/httpapi/agent_gateway.go#L116-L126)时发送完整清单，Agent [对比目标和本地实例](../../internal/agent/runtime/runtime.go#L50-L112) | 监听服务启停，逐实例返回结果。后续心跳只列出运行时仍持有的实例 |
| 未确认事件可重试。观测队列深度和逐条结果 | [上传器](../../internal/agent/client/uploader.go#L16-L85)收到通知或每 5 秒尝试发送。服务端用[收据](../../internal/httpapi/server.go#L2303-L2397)识别已处理事件 | [业务事务](../../internal/httpapi/server.go#L2605-L2639)完成告警、投递任务、IOC 和收据更新后确认。Agent 删除已确认事件，永久拒收先[持久隔离](../../internal/agent/queue/queue.go#L125-L184)。[外部通知](../../internal/alerting/dispatcher.go#L38-L64)另行异步投递 |
| 限制本实例上的重复可疑 Web 请求。观测连接来源和命中次数 | 每个监听实例独立计数。30 秒固定窗内第 3 次命中起限流，重试不续期，最多保留 1,024 个来源窗口 | 匹配请求收到 HTTP 429 和重试时间。保留普通请求取证，每个窗口仅前 3 次命中产生额外防护事件，故防护事件条数不能换算为全部限流次数 |
| 升级到指定版本。观测任务状态、回报版本和本地健康记录 | [发布管理器](../../internal/httpapi/upgrades.go#L416-L447)核对升级心跳，[按批推进](../../internal/httpapi/upgrades.go#L486-L534)，失败时暂停 | Agent 安装更新，异常时自身或守护进程恢复备份。恢复后的 Agent [按任务号回报](../../internal/agent/client/client.go#L556-L563) |

## 下一轮优先级与验收

以下均为待实施建议。P0 优先于下一次发布，P1 优先于扩大部署规模。

### P0 · 让合法事件持续通过队首

[上传器](../../internal/agent/client/uploader.go#L31-L68)最多取 100 条。[接入端](../../internal/httpapi/server.go#L2214-L2230)同时限制请求体 1 MiB、gzip 解压体 2 MiB。即使每条编码后仅 24 KiB，100 条也超过解压上限。整批解码失败时没有逐条拒收结果，下轮会重发相同队首。[队列达到 10,000 条](../../internal/agent/queue/queue.go#L69-L86)便拒绝新事件，[调用方只记日志](../../internal/agent/client/client.go#L124-L126)。

**改动。** 两端共用条数和字节预算。按编码后长度拆批，再检查 gzip 大小。仅在确认单条永久超限时持久隔离原文与原因。同步处理[隔离文件读取的 4 MiB 单行上限](../../internal/agent/queue/queue.go#L275-L295)。网络故障、限流和临时存储错误保留原事件，采用有上限、带抖动的退避，新事件通知也遵守重试时间。

**验收。** 分别覆盖压缩和解压超限、单条过大、隔离写盘失败、部分确认及 ACK 丢失。合法后续事件最终入库。无法隔离时原件留在队列并报告异常。重启后隔离文件可读，重复上传不重复触发业务动作。

### P0 · 让“已应用”可验证

[网关](../../internal/httpapi/agent_gateway.go#L467-L483)读取快照后用发送时刻生成版本，离线时直接返回。[Agent](../../internal/agent/client/client.go#L565-L577)只解析实例清单。服务端[处理结果](../../internal/httpapi/agent_gateway.go#L319-L394)时未核对 `ref_id`，迟到的回执可能覆盖新状态。[心跳](../../internal/httpapi/agent_gateway.go#L302-L315)不会根据缺失实例补发。删除最后一个实例后，空清单没有逐实例回执。

**改动。** 在同一事务中提交目标和节点单调版本。按节点串行发送最新完整快照，变更、重连和心跳偏差触发核对。Agent 忽略旧版本，同版本允许重查实际状态。回报节点、版本、实际状态和错误，服务端只接纳当前连接代次与当前目标匹配的结果。清单为空也要回报完成，停止失败必须保留错误。

**验收。** 模拟旧回执晚到、在线发送失败、仅修改配置、删除最后一个实例和停止失败。短暂故障恢复后无需重连即可收敛，旧回执不改变当前状态。未支持版本反馈的旧节点显示“待确认”。

### P1 · 分开观测连接、规则和服务就绪

[心跳](../../internal/agent/client/client.go#L662-L669)固定发送 `healthy: true`，运行时缓存启动结果，[HTTP 服务](../../internal/agent/pots/http.go#L77-L81)未反馈异步退出。[规则集版本](../../internal/httpapi/detection_rules.go#L365-L401)取最大修订号。删除较早的规则后最大值不变，失去同步的节点仍可能显示正常。

**改动与验收。** 单独记录连接存活、监听就绪、规则摘要、投递健康及各自观测时间。为 Agent 和 Server 各自适用的规则集合计算稳定摘要。用服务异常退出、规则删除和停用、磁盘写满及旧节点缺字段验证。过期或缺失的观测显示未知，永久配置错误等待新版本或人工修正。

### P1 · 升级以业务恢复为准

Agent 收到 [`hello.ack`](../../internal/agent/client/client.go#L540-L555) 就[标记健康并尝试删除备份](../../internal/agentupdate/manager.go#L228-L245)，早于规则和实例恢复。守护进程保留任务号只修复了回滚反馈中的一环。

**改动与验收。** 区分进程存活、控制连接建立和业务就绪。对比升级前健康基线，核对必要实例、规则和本地队列，观察通过再释放备份。无流量节点采用本地自检。握手成功但实例启动失败时暂停扩批，核对任务号、失败原因及恢复版本。共享存储异常单独告警，避免整批节点反复回滚。

## 稳定性、时延和资源边界

| 当前约束 | 建议观测与控制 |
| --- | --- |
| [心跳间隔 30 秒](../../internal/agent/client/client.go#L74-L77)、[服务端读超时 90 秒](../../internal/httpapi/agent_gateway.go#L128-L143)、[断线宽限 45 秒](../../internal/httpapi/agent_gateway.go#L62-L68) | 静默断线可能经过读超时和宽限才标离线。保留[连接代次保护](../../internal/httpapi/agent_gateway.go#L147-L183)，单列上次有效观测年龄。对持续积压设置高低两个水位，连续回落后再恢复正常 |
| Agent [HTTP 超时 20 秒](../../internal/agent/client/client.go#L359-L369)。[本地升级健康期限 2 分钟](../../internal/agentupdate/manager.go#L197-L201)，服务端对执行中的升级任务等待 10 分钟 | 分别统计目标提交到就绪、事件入队到 ACK、告警入队到外发的 P95 和 P99。使用同一端的时钟，分离离线等待、执行和重试耗时。超时事件另计，避免只统计成功样本 |
| Agent 入队和确认时持锁[重写整个文件](../../internal/agent/queue/queue.go#L191-L220)，心跳读取队列长度也需同一把锁 | 同时观察条数、字节数、最老事件年龄、拒绝入队数和写盘耗时。净增长为正时，按条数和字节分别估算“剩余容量 ÷ 净增长速率”，取更短时间。恢复期确认速率需高于新增速率 |
| 服务端[逐条写入](../../internal/analytics/clickhouse/repository.go#L42-L44)。MySQL 事务期间可能跨库[统计告警窗口](../../internal/httpapi/server.go#L2683-L2693)和[写入关联事件](../../internal/httpapi/server.go#L2524-L2537) | 实测每批数据库往返、事务耗时与积压清空时间，再决定是否采用分段追加队列和[批量写入](../../internal/analytics/clickhouse/repository.go#L62-L120)。切换前核对同秒阈值、乱序重试、关联事件及部分失败结果 |

**实施顺序。** 先在现有进程内分别收拢上传分批与目标调和逻辑，保留 HTTP 和 WebSocket 的鉴权、编解码和通知职责。先部署兼容旧节点的服务端，再小批部署 Agent。最后用真实双库测量延迟和容量，依据数据决定是否调整存储结构。

## 验证边界

已运行守护进程、升级管理、HTTP API、Agent 客户端、运行时、队列和蜜罐七个包的测试。覆盖[启停写入失败](../../internal/httpapi/pot_config_test.go#L129)、[指标可用性与 UTC 分桶](../../internal/httpapi/dashboard_summary_test.go)、[告警读取和确认](../../internal/httpapi/alerts_test.go)、[防护行为](../../internal/agent/pots/ai_defense_test.go)和[回滚元数据保留](../../cmd/agent-guard/main_test.go#L11-L55)。[收据一致性测试](../../internal/httpapi/ingest_consistency_test.go)使用内存 SQLite 和分析库替身。

守护进程回归测试先复现旧实现丢字段，修复后通过竞态测试、静态检查和 Linux amd64、arm64 交叉编译。在 macOS 临时目录中，实际启动守护进程和模拟异常退出的子进程，分别验证恢复备份成功与备份缺失。两条路径都保留任务号和未知字段。未进行 Linux systemd、真实节点 mTLS 升级或 MySQL 与 ClickHouse 联合压力测试。路线图中的风险来自源码分析，时延和容量预算仍需实测。
