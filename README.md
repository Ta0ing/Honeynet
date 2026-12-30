# Honeynet

**简体中文** · [繁體中文](README.zh-TW.md) · [English](README.en.md)

轻量主动欺骗防御与蜜网运营平台——纯 Go 单二进制、10 平台 Agent、125 项可运行蜜罐，集流量牵引、空闲 IP 重定向、四级收敛与取证报告于一体。

[下载 v1.1.0](https://github.com/Ta0ing/Honeynet/releases/tag/v1.1.0) · [在线演示](#在线演示环境) · [核心能力](#核心能力) · [界面预览](#界面预览) · [文档中心](#文档中心) · [社区群](#社区交流) · [授权说明](#授权与安全反馈)

> [PolyForm Noncommercial License 1.0.0](LICENSE) — **禁止未授权商用**（仅限授权网络防御评估与非商业用途）。

![Honeynet 控制台总览](docs/screenshots/overview.png)
<sub>**全局运营概览** — 汇聚高危告警、攻击趋势、牵引与节点健康</sub>

## 核心能力

- **主动流量牵引与暗 IP 重定向**：支持 L7 WAF 源向牵引、L3/L2 空闲 IP 迁移、Pure-Go MP-BGP `/32`·`/128` 宣告与边缘零驻留 `edge_lite` L4 投射。
- **125 项可运行服务与高拟真门户**：涵盖 67 套实采多资源 Web 门户、22 项纯 Go 云原生/企业/AI/SSL-VPN 人格、6 套场景蓝图、9 套主机指纹、`WebBundle` 克隆与全栈反识别。
- **攻击事件、凭据与追踪令牌溯源**：四级信号收敛（85 条内置规则 + 53 条可移植 YARA + MITRE v15）、捕获凭据脱敏保护、`HNVAULT1` 加密样本库与 12 套诱饵（含惰性 `.docx`）。
- **纯 Go 报告中心**：零 LLM 依赖导出 `HTML / DOCX / PDF / XLSX` 周期报告，支持域隔离、涨跌对比与定时脱敏推送。
- **零依赖单二进制与 10 平台支持**：`CGO_ENABLED=0` 静态编译，覆盖 Linux / macOS / Windows 共 10 种架构与 Docker，内置 `one-click-deploy.sh` 一键部署。
- **安全闭锁与默认关闭 AI/MCP**：`ProtectedSet` 受保护地址双端闭锁（`409`）、零未授权扫描、`edge_lite` 权限剥离；AI 与 MCP 默认关闭，变更强制人工 `confirm: true`。

## 界面预览

以下 `16:10 @2x` 截图均采自隔离实验环境（仅使用 RFC 5737 / RFC 3849 / RFC 1918 保留地址与脱敏数据）。

### 流量牵引与多网域

| | |
| :---: | :---: |
| ![WAF 源向牵引](docs/screenshots/steering-waf.png)<br><sub>**WAF 源向牵引** — 连接器管理、租约与一键熔断</sub> | ![WAF 接入代码](docs/screenshots/steering-waf-snippets.png)<br><sub>**WAF 接入代码** — HMAC 验签与故障旁路模板</sub> |
| ![空闲 IP 迁移](docs/screenshots/steering-darkip.png)<br><sub>**空闲 IP 迁移** — 零扫描候选暗 IP 与全端口兜底</sub> | ![多厂商 PBR 脚本](docs/screenshots/steering-pbr-commands.png)<br><sub>**多厂商 PBR 脚本** — 下发/回滚命令与摘要回执</sub> |
| ![BGP 黑洞引流](docs/screenshots/steering-bgp.png)<br><sub>**BGP `/32` 引流** — 会话状态、前缀计数与一键撤回</sub> | ![多网络域管理](docs/screenshots/network-domains.png)<br><sub>**多网络域与保护地址** — 隔离重叠私网与活跃台账</sub> |
| ![业务地址覆盖](docs/screenshots/coverage-scopes.png)<br><sub>**业务地址覆盖** — 按域核查授权 IP 与明确绑定</sub> | ![节点运行健康](docs/screenshots/agent-health.png)<br><sub>**节点运行健康** — 多网卡回执、队列水位与延迟</sub> |

### 蜜罐矩阵、诱饵与门户

| | |
| :---: | :---: |
| ![跨平台节点接入](docs/screenshots/node-onboarding.png)<br><sub>**跨平台节点接入** — 一键生成 mTLS 注册与代理命令</sub> | ![蜜罐服务矩阵](docs/screenshots/pots-matrix.png)<br><sub>**125 项服务矩阵** — 能力对照与 6 套场景蓝图</sub> |
| ![蜜罐实例配置](docs/screenshots/instances.png)<br><sub>**蜜罐实例配置** — 地址绑定、TLS 画像与回执</sub> | ![主机指纹配置](docs/screenshots/host-personas.png)<br><sub>**主机指纹配置** — 9 套模板与跨 OS 一致性巡检</sub> |
| ![诱饵管理](docs/screenshots/decoys.png)<br><sub>**诱饵管理** — 12 套无锁诱饵与惰性 `.docx`</sub> | ![追踪令牌溯源图谱](docs/screenshots/canary-causal-graph.png)<br><sub>**溯源图谱** — 还原泄露源节点至蜜罐链路</sub> |
| ![Web 服务沙箱预览](docs/screenshots/service-preview.png)<br><sub>**Web 服务预览** — 隔离沙箱检视并派生 YAML</sub> | ![YAML 模板工作台](docs/screenshots/templates.png)<br><sub>**YAML 模板工作台** — 双栏编辑与离线实时预览</sub> |
| ![多资源 Web 门户](docs/screenshots/web-persona-portal.png)<br><sub>**多资源 Web 门户** — 67 套实采站点与原始响应头</sub> | ![被动扫描感知](docs/screenshots/scan-awareness.png)<br><sub>**被动扫描感知** — 零占端口聚合 SYN/UDP 探测</sub> |

### 威胁分析、攻击事件与取证

| | |
| :---: | :---: |
| ![告警研判与工单](docs/screenshots/alerts-incidents.png)<br><sub>**告警中心与工单** — MITRE v15 矩阵与杀伤链命中</sub> | ![攻击事件列表](docs/screenshots/attack-episodes.png)<br><sub>**攻击事件** — 5 阶漏斗条与 Hero 评分抽屉</sub> |
| ![原始日志流](docs/screenshots/attack-events.png)<br><sub>**原始日志** — 按网域、接入路径与载荷筛选</sub> | ![捕获凭据](docs/screenshots/credentials.png)<br><sub>**捕获凭据** — 弱口令分布、检索与角色脱敏</sub> |
| ![原始报文证据](docs/screenshots/event-evidence.png)<br><sub>**报文证据** — 原始载荷、验签凭证与审计</sub> | ![二阶段样本库](docs/screenshots/artifact-vault.png)<br><sub>**样本库** — 去重载荷与 `Ring-PCAP` 摘要</sub> |
| ![会话交互轨迹](docs/screenshots/interaction-timeline.png)<br><sub>**交互轨迹** — 64 步对话与模拟终端回放</sub> | ![攻击来源画像](docs/screenshots/attack-sources.png)<br><sub>**攻击来源画像** — 跨网域、跨服务触达聚合</sub> |

### 报告中心与实时大屏

| | |
| :---: | :---: |
| ![报告管理中心](docs/screenshots/reports.png)<br><sub>**报告中心** — 四格式导出、涨跌对比与定时推送</sub> | ![值班运营简报](docs/screenshots/pi-review.png)<br><sub>**值班简报** — 零模型快照与整改跟进闭环</sub> |

![实时安全态势大屏](docs/screenshots/monitor.png)
<sub>**实时态势大屏** — 实时捕获速率、网域热力与节点在线矩阵</sub>

## 在线演示环境

| 项目 | 值 |
| --- | --- |
| 访问地址 | [https://47.96.80.162/login](https://47.96.80.162/login)（已实机升级至 `v1.1.0`，Ubuntu 24.04.4 + MySQL 8.0.46） |
| 演示账号 | `admin` |
| 演示密码 | `72af62f5283bb6a94effe69b4e3be7fc565677a5989a3422` |

> 仅用于控制台评估，请勿接入生产资产、上传敏感数据或修改演示密码；演示数据会定期重置。

## 文档中心

| 文档 | 内容摘要 |
| --- | --- |
| [软件安装指南](docs/软件安装指南.md) | Linux 一键部署、参数说明、8 阶段状态账本、备份验证与卸载 |
| [用户手册](docs/用户手册.md) | 控制台全部页面操作、角色权限、报告中心与 FAQ |
| [产品白皮书](docs/产品白皮书.md) | 三维架构、反指纹体系、四级收敛、安全不变量与性能基准 |
| [进阶操作与运维手册](docs/guide.md) | 多平台矩阵、`relay`/`edge_lite`、Windows、ClickHouse、HA、升级与开发构建 |
| [更新日志](CHANGELOG.md) | `v1.1.0` 及历史版本变更记录 |
| [安全政策](SECURITY.md) | 漏洞私密报告与安全处理规范 |
| [贡献指南](CONTRIBUTING.md) | 开发规范、测试流程与提交约定 |

## 快速开始

- 从 [Releases v1.1.0](https://github.com/Ta0ing/Honeynet/releases/tag/v1.1.0) 下载对应平台归档与 `.sha256` 校验文件（Windows / 独立 Agent 见[安装指南](docs/软件安装指南.md)）。
- 全新 Linux 主机校验解压后运行 `sudo ./scripts/one-click-deploy.sh` 完成自动初始化与部署（详见[软件安装指南](docs/软件安装指南.md)）。
- 无服务快速体验事件投递、背压与回滚，可直接运行[隔离演示](docs/isolated-demo.md)。
- 现场重绑管理 IP、跨网段 `relay` 中继、Windows 安装与源码构建见[进阶操作与运维手册](docs/guide.md)。

## 授权与安全反馈

- **非商业授权**：Honeynet 自有代码遵循 [PolyForm Noncommercial License 1.0.0](LICENSE)，**未经版权持有人（Ta0ing）书面授权，禁止任何形式的商业使用**；再分发须保留 `Required Notice: Copyright 2026 Ta0ing`，第三方组件与规则遵循 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
- **安全与反馈**：仅限在自有或明确授权的网络中运行；一般问题请提 [GitHub Issue](https://github.com/Ta0ing/Honeynet/issues)，潜在安全漏洞请按 [SECURITY.md](SECURITY.md) 私下报告。

## 社区交流

欢迎扫码加入 **Honeynet蜜网-主动防御社区1群**（微信群），交流部署实践、反馈问题与分享经验：

<img src="docs/assets/wechat-community-group.jpg" alt="Honeynet蜜网-主动防御社区1群 微信二维码" width="220" />

> 二维码有效期至 **2027 年 1 月 6 日**（7 天内有效）；若已过期，请通过 [GitHub Issue](https://github.com/Ta0ing/Honeynet/issues) 联系更新。

## 友情链接

- [LINUX DO](https://linux.do/) · 技术交流与开源分享社区
