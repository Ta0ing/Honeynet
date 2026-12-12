# Windows Agent 签名升级与业务回滚验收

[Windows validation](../../.github/workflows/windows-validation.yml) 使用两台独立的 Windows Server 2025 托管虚拟机，分别运行 amd64 和 386 程序。386 验证的是 x64 系统上的 32 位程序。两项任务都需要通过。此前的[临时 HTTP 服务验收](2026-12-12-release-reliability.md#windows-原生验收)只能证明服务适配层能启动和停止。

**Windows 生产远程灰度仍关闭。** [Server](../../internal/httpapi/upgrades.go) 继续要求 Linux 常驻守护器。Windows 生产部署沿用签名离线包。测试由回环网关直接向隔离的 Agent 下发测试任务，不更改生产灰度条件。

## 如何复核

- 在安装 PowerShell 7 和项目所需 Go 工具链的机器上运行 `make test-windows-cross`。此命令检查安装计划并交叉编译两种架构的 Server、三个版本的 Agent 和测试程序，不执行 Windows 程序。
- 在 Windows 上使用 `./scripts/test-windows-runtime.ps1 -Arch amd64` 或 `-Arch 386` 检查安装计划、版本、配置初始化、服务状态转换、文件占用和上传回放。普通运行不注册服务或节点。
- 在 Actions 中手动运行 `Windows validation`，或由 `codex/ops-*` 分支推送触发。只有托管 Windows 任务使用 `-HostedServiceCheck`。查看两个任务中 `TestWindowsHostedAgentUpgrade` 的 PASS 结果。跳过测试会使任务失败。

## 原生验收条件

[脚本](../../scripts/test-windows-runtime.ps1)从同一份源码构建三个版本号不同的真实 `cmd/agent`。在运行器临时目录创建带空格的独立安装路径。[集成测试](../../internal/agentupdate/upgrade_windows_test.go)使用正式程序的固定服务名 `HoneynetAgent`，只允许创建新服务，重名即退出。临时服务使用 LocalService 身份、手动启动，只向该身份授予修改测试安装目录及查询、启动本次服务的权限。测试不依赖系统恢复操作。

| 阶段 | 通过条件 |
| --- | --- |
| 本地注册 | 回环网关生成一次性注册令牌、临时 CA 和 Ed25519 签名密钥。Agent 固定 CA 指纹完成首次注册并清除令牌。后续控制、下载和上报都验证客户端证书。 |
| 初始业务 | Agent 在 `127.0.0.1` 上启动 HTTP 蜜罐。发送无凭据的唯一测试路径，核对响应、规则匹配和压缩事件上传。 |
| 拒绝篡改 | 修改签名清单中的文件长度，要求下载次数保持为零。随后提供与签名摘要不符的程序，要求安装文件摘要和本地升级状态均未改变。 |
| 成功升级 | 真实服务重启，进程 ID 和可执行文件摘要改变。确认业务基线包含正确的监听器、规则摘要、配置版本和可写队列。观察期内保留备份。收到心跳确认并通过至少 30 秒稳定观察后，核对 `healthy`、`business_ready` 和备份清理，再次验证事件上报。 |
| 业务超时 | 安装下一份签名程序。保持控制连接、监听器及心跳确认，故意缺少本次连接的规则快照。禁止确认业务健康，等待正式的两分钟看门狗超时。 |
| 自动恢复 | 旧版本重新连接，报告 `rolled_back` 及缺失规则原因。核对恢复的文件摘要、进程 ID、单次回滚和单次注册，再次验证回环 HTTP、规则匹配和上传。确认服务正常停止，进程 ID 归零并删除服务。 |

## 安装与替换行为

[Windows 助手](../../internal/agentupdate/replace_windows.go)检查服务进程身份，等待父进程和服务停止，核对待处理任务对应的目标文件、候选文件和备份路径。替换在同目录完成，不预先删除旧文件。文件被占用时进行有限重试。[文件测试](../../internal/agentupdate/replace_windows_test.go)还会锁定目标，确认失败后原文件仍在、临时文件已清理、解锁后可重试。

候选程序替换或启动失败时，助手重新检查任务和服务状态。原任务仍在等待健康且服务已停止时，助手尝试恢复并启动旧版本。恢复结果由旧版本启动确认。若另一回滚任务已接管或服务仍在运行，助手不再覆盖文件。业务健康由 Agent 的心跳、规则、监听器和队列共同判定。

[Server 安装器](../../scripts/install-server.ps1)仅在安装目录缺少 IPIP 库时自动选用随包示例。已有库默认保留。显式设置 `-IPIPDBPath` 或环境变量 `HONEYPOT_IPIP_DB_PATH` 仍可选择替换来源。`-ValidateOnly` 的 `IPIPCopySource` 显示拟复制的来源，空值表示不复制。

## 证据边界

回环网关使用项目的 PKI、签名和协议实现，控制消息由测试程序编排。此次验收不运行完整 Server、数据库或真实控制台，也没有覆盖历史发行版之间的兼容性、生产安装器的整机回滚、突然断电或助手进程本身崩溃。生产灰度仍需独立验证这些场景。
