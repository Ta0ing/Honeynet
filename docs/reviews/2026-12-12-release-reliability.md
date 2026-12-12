# 发布包与升级前检查

2026-12-12 · [构建入口](../../Makefile) · [归档与校验](../../scripts/lib/archive.py) · [Windows 安装器预检](../../scripts/test-windows-installers.ps1)

## 从干净目录构建

构建需要 Go 1.26.5、Python 3.8 或更高版本。打包 Server 还需 Node.js 22.19.0 或更高版本及 npm。下列检查不会注册服务、连接业务数据库或安装软件到系统目录。

```sh
make test-scripts
make test-linux-installer
make test-release
make test-windows
```

- `test-scripts` 检查 IPv4 / IPv6 地址解析、部署脚本和浏览器冒烟脚本语法。常规 `make test` 已包含此项。
- [test-linux-installer](../../scripts/test-linux-installer.py) 在临时目录中替换安装路径，用测试替身模拟 systemd、用户、权限和健康检查。验证同机安装冲突、独立 Agent 重装、首次启动失败与重试。该检查也包含在 `test-release` 中。
- [test-release](../../scripts/test-release.py) 在临时目录构建 Linux amd64 完整包、Windows amd64 精简包、Linux arm64 和 Windows amd64 独立 Agent 包。核对 SHA-256、安装资源、Linux 执行权限和各二进制的 Go 构建信息。Windows Agent 连续两次构建必须生成相同摘要。只读取归档，不运行二进制。
- `test-windows` 使用 `pwsh` 在临时目录测试首装、升级沿用已有配置、自定义双栈监听地址、参数冲突、缺失模板、精简包，以及原配置未改写。Windows 也可直接在源码目录运行 `./scripts/test-windows-installers.ps1`。

单独构建使用原有 `make release-server`、`make release-server-only` 和 `make release-agent`。产物为压缩包和同名 `.sha256`，默认写入 `dist/`，可用 `HONEYPOT_RELEASE_DIR` 指定其他目录。先在归档所在目录校验摘要，再解压到新目录。Linux 可用 `sha256sum -c <文件名>.sha256`，macOS 可用 `shasum -a 256 -c <文件名>.sha256`。摘要只能检查文件一致性，在线升级仍要验证签名。

## 构建与安装边界

- 版本号与 [Agent 升级签名器](../../internal/agentupdate/signing.go) 使用相同字符集和 64 字符上限。临时目录以随机名创建，构建失败时清理本次暂存文件。Go 禁用本地路径和版本库状态嵌入，前端使用锁文件与 `npm ci --ignore-scripts`，独立于开发目录的 `node_modules`、`.env` 和 `web/dist`。
- 归档排序固定，统一时间戳、权限与所有者。默认时间为 1980-01-01 UTC，可用 `SOURCE_DATE_EPOCH` 指定。源码、模板、可选 IPIP 库、工具链及压缩库版本变化都可能影响摘要。
- Windows 解压后可分别执行 `./scripts/install-server.ps1 -ValidateOnly` 或 `./scripts/install-agent.ps1 -ValidateOnly`。预检验证包文件、适用的地址参数和本机配置冲突。Server 升级按安装器生成的 `server.yaml` 中的地址和 TLS 选项计算探测 URL。预检不会生成密码、注册服务、修改配置或发起网络请求。原有 `-NoStart` 仍会执行安装。
- 两端新配置保持 AI 分析与原始请求外发关闭，实例 AI 防御也默认关闭。打包不改写已有配置。

## 首装与重试

Linux 和 Windows 通过 `--local-builtin` 和 `-LocalBuiltin` 在首次生成的配置中写入 `builtin_agent.seed_local_only: true`。升级保留现有配置。内置和独立 Agent 共用服务名，安装 Server 遇到独立 Agent 时需选 `--server-only` 或 `-ServerOnly`。独立 Agent 安装器与控制台下载脚本在改动服务前检查已有 Server 和内置 Agent 的配置。

Linux 首次启动可能已将管理员写入数据库，随后服务健康检查才失败。安装器回滚本地运行文件，数据库中的变更仍会保留。首次启动前，安装器在 `/etc/honeynet/.server-bootstrap` 暂存初始管理员、密码、JWT 密钥、内置 Agent 令牌和本机监听选项。重试时需指向同一数据库。仅在尚无 `server.yaml` 时读取这个固定路径，要求 root 所有、权限 0600、单硬链接的普通文件，并校验格式。先前凭据优先于重试时传入的值，安装成功后删除暂存文件。

使用 `--no-start` 首次配置时无需创建暂存文件。安装器仍会写配置、安装并启用服务。非交互安装不会打印生成的密码，可从受保护的 `/etc/honeynet/server.yaml` 读取初始凭据。临时目录测试不涉及真实数据库、systemd 或 ClickHouse。

## 本轮实测

在 macOS arm64 的临时源码副本内使用 Go 1.26.5、Node.js 25.2.1、npm 11.6.2 与 Python 3.11 验证。前端使用已有的 npm 缓存离线安装。上述四项检查均通过。

| 范围 | 结果 |
| --- | --- |
| Linux amd64 完整包 | 核对 Server、内置 Agent 与守护器、7 个下载端 Agent 和 5 个 Linux 守护器，共 15 个二进制 |
| Linux arm64、Windows x86 / x64 完整包 | 三个包与独立构建的下载目录逐文件一致，校验值通过 |
| 独立 Agent | Linux 386、amd64、arm、arm64、loong64 与 Windows 386、amd64 全部通过 SHA-256 校验，解包后的 Agent 和守护器与对应平台的下载文件一致。Windows amd64 同版本重复构建的 ZIP 完全一致 |
| Windows 安装器 | PowerShell 7.5.4 执行了临时目录用例及真实 ZIP 的只读预检，涵盖 x86 / x64 完整 Server、x64 精简 Server 和 x64 独立 Agent |

未在 Windows 内核或 SCM 中启动程序，也未验证真实 Windows 服务的安装、故障恢复或升级回滚。保留现有 Windows 远程灰度禁用限制。Linux 的签名替换和回滚由[独立容器联测](../../scripts/test-linux-upgrade.sh)覆盖，本轮打包检查不操作主机服务。

## Windows 原生验证入口

`make test-windows-cross` 用 PowerShell 运行安装器预检并生成两种架构的 Windows Server、Agent 和三个 Go 测试程序。生成物放在临时目录，结束时清理。本机交叉编译、两个目标的 `go vet` 和工作流的 `actionlint` 检查已通过。

[手动工作流](../../.github/workflows/windows-validation.yml)仅由 `workflow_dispatch` 触发，在临时 Windows runner 上分别运行 x64、x86 程序。也可在测试用 Windows 主机的源码目录运行以下命令，无需管理员权限。

```powershell
./scripts/test-windows-runtime.ps1 -Arch amd64
./scripts/test-windows-runtime.ps1 -Arch 386
```

[原生脚本](../../scripts/test-windows-runtime.ps1)只运行刚构建的版本查询、Agent 本地初始化和选定测试。[服务测试](../../internal/platformservice/service_windows_test.go)使用内存通道检查启动、查询、停止、关机与组件失败。[文件替换测试](../../internal/agentupdate/replace_windows_test.go)向更新助手传空服务名，验证临时文件的替换、缺失候选文件时保留现状和旧文件恢复。测试不会注册服务、联网注册节点或下发升级。构建首次执行可能下载 Go 工具链和依赖。

此次未触发工作流，未在 Windows 上运行这些原生程序。即使上述用例通过，SCM 的实际服务权限、运行中可执行文件锁定、服务重启与业务健康回执仍须在专用 Windows 验收机上单独验证。
