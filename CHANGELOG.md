# 更新记录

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
