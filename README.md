# Honeynet

Honeynet 是一套蜜网与欺骗防御平台。你可以在 Linux 或 Windows 节点上部署蜜罐和蜜饵，从告警回看一次访问的交互轨迹，再核对哪些业务地址已有监听、哪些节点仍在积压事件。

v0.28.2（未发布） · [下载 v0.28.1](https://github.com/Ta0ing/Honeynet/releases/tag/v0.28.1) · [操作手册](docs/guide.md) · [更新记录](CHANGELOG.md) · [安全反馈](SECURITY.md) · [非商业许可](LICENSE)

![Honeynet 控制台概览，展示待确认告警、事件分布和防护巡检](docs/screenshots/overview.png)

## 从部署到复核

| 任务 | 控制台入口 | 可以核对的内容 |
| --- | --- | --- |
| 选择服务 | 蜜网 → 蜜罐实例 | 按节点实际能力选择协议、Web 资源或自定义模板，核对配置回执与运行状态。 |
| 还原一次访问 | 调查 → 攻击事件 | 沿[交互轨迹](docs/reviews/2026-12-12-honeynet-interactions.md)查看报表状态页、中英文对话或只读模拟终端中的步骤、响应来源和关联告警。 |
| 判断影响范围 | 告警、调查 → 攻击来源 | 查看触发证据、同来源事件和通知记录，把相关告警归入事件档案。 |
| 核对业务覆盖 | 概览 → 防护巡检 | 根据[授权地址清单](docs/reviews/2026-12-12-coverage.md)、实例绑定和当前心跳识别缺口。系统不会主动扫描网段。 |
| 交接值班 | 概览 → Pi 运营简报 | 从本地快照查看告警、部署与投递，把待核实项加入[我的跟进](docs/reviews/2026-12-12-operations-followup.md)。 |

**Server** 提供控制台和管理 API，**Agent** 在节点上监听端口并回传事件。内置节点也运行独立的 Agent。两者使用原生系统服务，MySQL 8 保存业务数据，Linux 安装器默认通过 Docker Compose 部署可选的 ClickHouse 事件分析库。

**无需模型即可运行。** AI 分析、Web 探测防护和各项交互默认关闭。交互开启后可使用本地模拟。Pi 会把部署回执、[蜜罐专用模型配置](docs/reviews/2026-12-13-model.md)和近 24 小时的实际响应分开显示。节点上报“已配置”时，模型可用性仍需核实。

随包静态 Web 页面均为项目原创的只读合成样本。实际访问仍可能留下敏感数据，部署前请核对[事件脱敏与访问权限](docs/guide.md#规则与敏感数据)。

## Linux 单机试运行

以下步骤以已发布的 v0.28.1 为例，适用于全新的 Linux amd64 主机。准备 systemd、Bash、curl、Python 3 和[已建库的 MySQL 8](docs/guide.md#准备数据库)。从 [GitHub Releases](https://github.com/Ta0ing/Honeynet/releases/tag/v0.28.1) 下载全量包和同名的 `.sha256` 文件，放在同一目录。请使用发布附件，GitHub 自动生成的源码压缩包不含编译好的程序。

在该目录运行以下命令。校验通过后，按提示输入 MySQL 连接串。示例跳过 ClickHouse，将控制台、节点网关和五个初始蜜罐都绑定到本机回环地址。

```bash
(
  set -eu
  archive=honeynet-server-0.28.1-linux-amd64.tar.gz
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
  sudo python3 scripts/check-first-boot.py --version 0.28.1 --console-port 8080
)
```

安装时保存终端显示的初始管理员口令，验收脚本会单独提示输入。看到 `PASS` 后，按[证书与登录说明](docs/guide.md#证书与登录)信任安装生成的 CA，在本机浏览器打开 `https://127.0.0.1:8080`。已有部署请先阅读[升级与恢复](docs/guide.md#升级与恢复)。

[Windows 安装](docs/guide.md#windows-安装) · [接入远程节点](docs/guide.md#接入远程节点) · [配置 ClickHouse](docs/guide.md#配置-clickhouse) · [值班排查](docs/guide.md#值班排查)

## 控制台预览

<table>
  <tr>
    <th width="60%">事件详情 · 交互轨迹</th>
    <th width="40%">Pi 运营简报 · 交互核查</th>
  </tr>
  <tr>
    <td><img src="docs/screenshots/interaction-timeline.png" alt="按步骤查看状态页和业务对话共享的报表队列" width="100%"></td>
    <td><img src="docs/screenshots/pi-review.png" alt="核查交互部署、蜜罐专用模型配置和响应来源" width="100%"></td>
  </tr>
</table>

<details>
<summary>查看 SSH 模拟终端的实例设置</summary>

<img src="docs/screenshots/instances.png" alt="编辑 SSH 蜜罐实例及模拟终端开关" width="620">

</details>

<details>
<summary>查看节点健康与事件投递</summary>

![节点运行观测与上传队列](docs/screenshots/agent-health.png)

</details>

<details>
<summary>查看监控大屏</summary>

![Honeynet 监控大屏](docs/screenshots/monitor.png)

</details>

## 开发与测试

想先看事件如何从节点送达、故障后如何恢复，可从[隔离演示与排障](docs/isolated-demo.md)开始。演示使用临时目录和本机回环服务，无需部署节点。提交改动前可按[贡献指南](CONTRIBUTING.md)选择回归测试并核对公开内容。

从源码仓库根目录执行。构建使用 Go 1.26.12、Node.js 22.19.0 或更高版本、npm、Python 3 和 GNU Make。Go 测试使用 SQLite，需启用 CGO 并安装 C 编译器。

```bash
npm --prefix web ci --ignore-scripts
make test
make release-server VERSION=0.28.2-dev TARGET_OS=linux TARGET_ARCH=amd64
```

产物位于 `dist/`。本地开发、独立 Agent 构建和浏览器回归见[开发与验证](docs/guide.md#开发与验证)。

## 许可与反馈

项目自有代码采用 [PolyForm Noncommercial License 1.0.0](LICENSE)，仅授权许可条款规定的非商业用途。第三方软件和资源适用各自的[权利声明](THIRD_PARTY_NOTICES.md)。请仅在获得授权的环境中部署。

一般问题请提交 [Issue](https://github.com/Ta0ing/Honeynet/issues)。涉及漏洞或敏感信息时，请按[安全政策](SECURITY.md)私下报告，勿在公开讨论中附上真实事件、配置或凭据。
