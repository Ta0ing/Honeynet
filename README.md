# Honeynet

**简体中文** · [繁體中文](README.zh-TW.md) · [English](README.en.md)

Honeynet 是面向 Linux、macOS (Darwin) 和 Windows 的蜜网与欺骗防御平台。在授权节点部署蜜罐、蜜饵或流量牵引后，你可以按网络域与来源路径（直连命中、WAF 牵引、空闲 IP 迁移）追溯每次访问，核对哪些地址有服务监听、哪些节点仍有事件待上传。

[下载 v0.28.2](https://github.com/Ta0ing/Honeynet/releases/tag/v0.28.2) · [Linux 试运行](#linux-单机试运行) · [Windows 安装](#windows-安装) · [升级与恢复](#升级与恢复) · [操作手册](docs/guide.md) · [更新记录](CHANGELOG.md)

**v0.28.2 已发布。** 手册、更新记录和归档文档仍保留发布前的提示，版本状态以发行页为准。控制台、手册和包内 README 使用简体中文。`master` 上的译本随源码更新，可能与安装包版本不同。

> 仅限在自有或明确授权的环境中使用，并遵守[非商业许可](LICENSE)。隔离管理网络与诱捕网络。事件可能包含原始请求，默认不脱敏。部署前请检查[访问权限与脱敏设置](docs/guide.md#规则与敏感数据)。

## 控制台预览

![隔离环境中的 Honeynet 概览，展示待确认告警、事件分布和防护巡检](docs/screenshots/overview.png)

## 从部署到复核

| 任务 | 可以核对的内容 | 隔离环境截图 |
| --- | --- | --- |
| [部署蜜罐](docs/guide.md#创建蜜罐) | 按节点能力选择协议、Web 资源或自定义模板，检查配置回执和监听状态。 | [实例设置](docs/screenshots/instances.png) |
| [流量牵引](docs/guide.md#流量牵引与空闲-ip-迁移) | 按网络域管理 WAF 牵引（OpenResty / Nginx / 雷池）与空闲 IP 迁移，核对路由摘要回执与紧急熔断。 | — |
| [调查告警](docs/guide.md#值班排查) | 打开触发告警的事件，核对同一来源在这段时间访问过哪些服务及流量来源归因。 | [监控大屏](docs/screenshots/monitor.png) |
| [回看交互](docs/reviews/2026-12-12-honeynet-interactions.md) | 在相关事件中逐步核对 Web 状态页、中英文对话或 SSH、Telnet 模拟终端的响应来源。 | [交互轨迹](docs/screenshots/interaction-timeline.png) |
| [排查投递](docs/guide.md#投递异常) | 对照节点心跳、待传事件数和确认延迟，判断队列是否在排空。 | [节点健康](docs/screenshots/agent-health.png) |
| [交接值班](docs/guide.md#pi-运营简报) | 在 Pi 简报中区分部署回执、模型配置和实际响应，把待核实项加入[我的跟进](docs/reviews/2026-12-12-operations-followup.md)。 | [Pi 简报](docs/screenshots/pi-review.png) |

核对[业务地址覆盖](docs/reviews/2026-12-12-coverage.md)时，系统会比对授权清单、实例绑定和近期心跳。系统不会主动扫描网段，外部可达性需另行验证。

**无需模型即可运行。** AI 研判、向模型转发原始报文、Web 探测防护和交互功能默认关闭。按实例启用[交互](docs/guide.md#交互与探测防护)后可在本机模拟响应。模拟终端不执行系统命令。[专用模型](docs/reviews/2026-12-13-model.md)显示「已配置」也不能保证服务可用。

## 选择安装包

**Server** 提供控制台、管理 API 和节点网关，需要 [MySQL 8](docs/guide.md#准备数据库)。**Agent** 在节点上监听端口、监控[蜜饵](docs/guide.md#蜜饵与被动感知)并回传事件。内置节点也运行独立的 Agent 服务。

| 用途 | 软件包 | Linux | Windows |
| --- | --- | --- | --- |
| 首次部署，含本机 Agent 和节点下载文件 | `honeynet-server` | amd64、arm64 | amd64、386 |
| [接入独立节点](docs/guide.md#接入远程节点)，无需本地数据库 | `honeynet-agent` | amd64、arm64 | amd64、386 |

v0.28.2 提供上述 Linux（`.tar.gz`）和 Windows（`.zip`）附件。从源码还可[构建](docs/guide.md#构建发布包)不含 Agent 和节点下载文件的 Server-only 包，以及 Linux 386、arm（ARMv7）和 loong64 的独立 Agent 包。

[ClickHouse](docs/guide.md#配置-clickhouse) 是可选的事件分析库。Linux 安装器默认通过 Docker Compose v2 部署，Windows 需另配外部实例。不启用时，事件存入 MySQL。

## Linux 单机试运行

只想验证事件投递与故障恢复，可先运行[隔离演示](docs/isolated-demo.md)，无需安装系统服务。已有部署请直接阅读[升级与恢复](#升级与恢复)。

**准备一台全新的 Linux amd64 隔离主机。** 安装器会启动系统服务并写入数据库，内置 Agent 默认以 root 运行。

- 准备 systemd、sudo、Bash、tar、sha256sum、curl 和 Python 3（建议 3.11+）。curl 与 Python 需支持 TLS 1.3。
- 为 MySQL 8 [创建专用空库](docs/guide.md#准备数据库)，授予应用账号建表和迁移权限。
- 从 [v0.28.2 发布页](https://github.com/Ta0ing/Honeynet/releases/tag/v0.28.2)下载下方全量包及文件名追加 `.sha256` 的校验文件，放入同一空目录。GitHub 自动生成的源码包不含编译好的程序。

本例跳过 ClickHouse，无需 Docker。控制台、网关和五个初始蜜罐只监听本机回环地址，远程节点无法接入。后续新建实例需单独选择绑定地址。多节点部署请先[规划网络](docs/guide.md#规划网络)。

**校验并安装。** 在下载目录用交互式 Bash 执行。校验失败即停止。按提示输入 MySQL 连接串，妥善保存安装器首次显示的管理员口令，验收时按提示输入。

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

**验证首条事件。** 看到 `PASS` 后，按[证书与登录说明](docs/guide.md#证书与登录)核对 CA 指纹，仅信任 CA 公有证书。在本机打开 `https://127.0.0.1:8080` 登录，再访问 `http://127.0.0.1:18080/`，到「调查 → 攻击事件」查找这次访问。

## Windows 安装

在支持 TLS 1.3 的全新主机上准备 MySQL 8，以管理员身份打开 PowerShell。以 amd64 全量包为例，下载 `honeynet-server-0.28.2-windows-amd64.zip` 和对应的 `.zip.sha256` 文件。

[Windows 安装手册](docs/guide.md#windows-安装)沿用旧版示例。将示例中压缩包和解压目录的版本号都换成 `0.28.2`，用 `Get-FileHash` 核对 SHA-256，通过后再解压。单机试运行时，按手册保留回环地址、`-ConsoleTLS` 和 `-LocalBuiltin` 参数运行 `scripts/install-server.ps1`。

## 升级与恢复

1. [备份并验证恢复](docs/guide.md#备份与迁移)。保留旧包、MySQL 数据、配置、PKI、签名快照和节点状态。使用 ClickHouse 时单独备份。对已有数据库执行迁移预检，遇到 `BLOCK` 先停止升级。
2. 沿用原安装模式，先升级 Server，再更新独立 Agent。仅 Linux 支持[远程灰度升级](docs/guide.md#agent-灰度升级)，Windows 使用离线包。已有节点需更新 Agent 才能获得 v0.28.2 的事件投递、队列恢复和监听停止修复。
3. 核对实际版本、配置回执、规则、监听和事件投递。恢复旧文件不会撤销数据库迁移。降级前请[检查兼容性](docs/guide.md#退回旧版本)。

## 开发与测试

从源码仓库根目录执行。使用 Go 1.26.12、Node.js 22.19.0 或更新版本、npm、Python 3.8+ 和 GNU Make。SQLite 测试需启用 CGO 并配备 C 编译器。

```bash
npm --prefix web ci --ignore-scripts
make test
make release-server VERSION=0.28.2-dev TARGET_OS=linux TARGET_ARCH=amd64
```

开发包位于 `dist/`。[开发与验证](docs/guide.md#开发与验证) · [贡献指南](CONTRIBUTING.md)

## 许可与反馈

项目自有代码按 [PolyForm Noncommercial License 1.0.0](LICENSE) 授权，仅限条款允许的用途。分发时须附上许可条款或其网址，并保留 `Required Notice`。第三方材料适用[各自的条款](THIRD_PARTY_NOTICES.md)，再分发前须逐项核实[被动检测规则](THIRD_PARTY_NOTICES.md#passive-detection-rules)的授权。

展示脱敏不会删除已保存的原始事件。限制数据库、日志和备份的访问，勿执行捕获的命令或打开可疑附件。一般问题可提交 [Issue](https://github.com/Ta0ing/Honeynet/issues)。漏洞请按[安全政策](SECURITY.md)私下报告，勿公开真实事件、配置或凭据。
