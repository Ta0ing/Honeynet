# SSH 与 Telnet 的只读模拟终端

2026-12-12 · [会话与指令](../../internal/agent/pots/ai_terminal.go) · [SSH 通道](../../internal/agent/pots/ai_terminal_ssh.go) · [本机模型](../../internal/agent/pots/ai_interaction_model.go)

## 启用与关闭

默认关闭。只允许在 `ssh`、`telnet` 实例上启用，节点须已上报 `terminal.ai_interaction`。下例用于本机隔离演练，修改现有实例时请保留其他配置。

```json
{"config":{"bind":"127.0.0.1","ai_terminal":true}}
```

`ai_terminal` 只接受 JSON 布尔值。不要同时启用 Web 的 `ai_defense`、`ai_interaction` 或 `ai_chat`。将开关设为 `false` 或删除它会恢复旧版 SSH 与 Telnet 的登录和命令取证行为。

**启用后，服务直接展示虚构的报表投递队列，不要求登录。** SSH 握手使用临时主机密钥，应用不读取客户端提交的用户名和版本，不请求密码。Telnet 直接显示提示符，不显示账号或密码输入框。两种服务均不回显任意输入，不产生原有登录、命令或 SSH 会话原文事件。Telnet 传输未加密，演练时请使用合成数据。

## 交互范围

进入后提示符为 `reports:/$ `。目录、身份与队列均为内存中的模拟数据。每条连接独立，即使来自同一 IP，也不会共享目录、队列进度或证据编号。断开后重连将创建新会话。

| 支持的完整输入 | 响应 | 事件 intent |
| --- | --- | --- |
| `help` | 显示可用操作 | `help` |
| `id`、`whoami` | 固定身份 `report-reader` | `identity` |
| `pwd`、`ls` | 当前目录或可用条目 | `location`、`list` |
| `cd reports`、`cd /reports` | 进入虚构目录 `/reports` | `navigate` |
| `cd ..`、`cd /`、`cd` | 返回 `/` | `navigate` |
| `status` | 显示队列、状态、本轮处理量、待处理量和累计处理量 | `overview` |
| `details` | 另显示上轮处理量和待处理量 | `details` |
| `history` | 另显示三条历史样本，连续查看时保留同一份历史快照 | `history` |
| `exit`、`logout` | 结束会话 | `exit` |
| 其他非空输入 | 固定提示，不返回输入内容 | `unsupported` |

指令逐行精确匹配，忽略两端的空格和水平制表符。不会启动系统程序、读写主机文件、解析任意路径或连接访问者提供的地址。SSH 仅接受一个 `session` 通道及一次 `shell` 或 `exec` 请求，忽略终端尺寸和模式，不创建真实 PTY，拒绝环境变量、转发、子系统和其他通道。SSH `exec` 将整条输入作为一个操作，不拆分多条指令，不支持的输入返回退出码 127。

## 响应来源与证据

只有三种报表查询会推进队列。它们沿用[本机模型配置与输出约束](2026-12-12-ai-interaction.md#可选本机模型)，模型只接收固定阶段、页码、上个阶段、活动枚举和上一组虚构样本。队列号、交互编号、输入原文、连接地址和登录信息不会传入模型。模型还会从三个固定说明中选择一句。输出经枚举校验后由本地模板格式化。没有模型或模型出错时，队列仍按同一套状态与计数规则连续推进。每次查询只累加一次本轮处理量。

每次处理非空输入，都产生一条 `terminal.ai_interaction`。外层保留来源与目的端点，不包含原始报文。载荷仅有以下九个字段。

- `interaction_id` 为独立的 32 位小写十六进制随机编号。它不会显示给客户端。
- `step` 与 `turn` 同步从 1 递增，包含固定回复和不支持的输入。`stage` 固定为 `terminal`，`page` 固定为 1。
- `intent` 使用上表的固定类别。`status` 表示虚构队列当前状态，只可能是 `healthy`、`monitoring` 或 `maintenance`。
- `source=local` 与 `reason=fixed` 表示固定回复。`model/ok` 表示经过校验的模型结果。`fallback` 的原因沿用[业务交互回退原因](2026-12-12-ai-interaction.md#如何核对证据)。取消中的请求可能留下 `fallback/canceled` 事件，事件不能证明客户端已收到输出。

## 资源限制

每个监听器最多接受 32 个并发连接，达到上限时直接关闭新连接。每条连接最多读取 256 KiB，包含握手和协商数据。单次读取最长等待 1 分钟，连接总时限 5 分钟。交互会话最多读取 64 行，空行占用行数但不产生事件。单行上限 256 字节，超限会关闭交互会话。SSH 的超长或编码错误的 `exec` 请求会被拒绝。停用监听器或取消其上下文会关闭现有连接并取消进行中的模型请求。

只有前 12 次报表查询可尝试模型，固定回复不占用该额度。每个监听器每 60 秒最多请求 30 次模型，进程内的交互功能共享两个模型并发名额。单次推理最多等待 2 秒。模型地址和密钥只从 Agent 进程环境读取，禁止代理与重定向。

## 本机验收

[协议测试](../../internal/agent/pots/ai_terminal_test.go)与[资源和隔离测试](../../internal/agent/pots/ai_terminal_limits_test.go)使用临时回环监听器、合成模型响应和虚拟时钟。以下命令覆盖严格开关、旧版行为、SSH 两种入口、Telnet、多轮连续性、隐私、并发隔离、读入上限、超时与停用清理。

```bash
go test -race -count=1 -run '^Test(AITerminal|SSHService|TelnetService)' ./internal/agent/pots
go vet ./internal/agent/pots
```

真实模型测试默认跳过。在独立的本机模型已配置并可用时，显式启用以下测试。它会启动临时回环 SSH 与 Telnet 服务，各查询三轮。任何一次回退均判测试失败。

```bash
HONEYPOT_DECOY_INTEGRATION=1 go test -race -count=1 -v -run '^TestAITerminalLocalModel$' ./internal/agent/pots
```
