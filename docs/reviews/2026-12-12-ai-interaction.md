# 通用 Web 蜜罐的只读业务交互

2026-12-12 · [HTTP 监听](../../internal/agent/pots/http.go) · [会话与页面](../../internal/agent/pots/ai_interaction.go) · [本机模型边界](../../internal/agent/pots/ai_interaction_model.go)

## 如何启用

默认关闭。升级 Server 和 Agent，确认目标节点已上报 `web.ai_defense` 和 `web.ai_interaction`。只在通用 `http` 或 `https` 实例上同时启用 `config.ai_defense` 与 `config.ai_interaction`。示例仅用于本机演练，编辑已有实例时应保留其他配置。

```json
{"config":{"bind":"127.0.0.1","ai_defense":true,"ai_interaction":true}}
```

- 开启后，从默认门户的 **Service status** 进入虚构的报表投递队列。自定义门户保留原有正文，通过响应头 `Link` 提供入口。
- 状态页只处理 `GET /status`、`GET /status/details`、`GET /status/history`。历史记录允许 `?page=1` 或 `?page=2`。其他路径、方法和参数沿用原有门户行为。另行启用[业务对话](2026-12-12-chat.md)后，从队列进入 `/status/chat` 可继续查询。
- 每个页面显示同一个队列的状态、本轮处理量、待处理量和累计送达量。第一轮选定状态，后续每个计数最多移动一个允许档位。若连续两个处理区间完全相同，下一轮等待量须移到相邻档位。详情展示上一轮数据。连续翻页保留同一组六条历史样本，每页三条。最新区间继续记入历史，离开历史页再返回时重新取样。页面用固定 HTML 模板渲染，内容安全策略禁止脚本、外部资源、嵌入和表单提交。
- 浏览器须回传服务端发放的随机 Cookie 才能延续会话。Agent 同时核对实例和实际连接来源 IP，忽略转发头。Cookie 启用 HttpOnly 和 SameSite=Strict，HTTPS 另加 Secure。每实例最多保留 256 个会话，固定有效期 5 分钟，查找时清理过期项，容量不足时淘汰最早创建的会话。换 IP、丢弃 Cookie 或重启实例会重新开始。
- 关闭 `ai_interaction` 前先关闭 `ai_chat`，也可以同时关闭。关闭 `ai_defense` 时也应关闭交互和对话。各项开关独立于服务端事件分析。

## 可选本机模型

未配置模型时，全部轮次均由本地算法生成并记录 `source=fallback`。若使用模型，仅在 Agent 进程环境设置下列变量，启动实例时读取。不要在控制台、实例配置或模板里放模型地址与密钥。

| 环境变量 | 约束 |
| --- | --- |
| `HONEYPOT_DECOY_MODEL_URL` | 仅接受 `http://127.0.0.1:端口/v1/chat/completions` 或 `http://[::1]:端口/v1/chat/completions`。数字端口为 1 至 65535，不得与当前实例相同。拒绝主机名、用户信息、其他路径、查询或片段。 |
| `HONEYPOT_DECOY_MODEL` | 本地模型别名，以字母或数字开头，只含 ASCII 字母、数字、点、下划线、冒号、斜线或连字符，最长 128 字节。 |
| `HONEYPOT_DECOY_MODEL_KEY` | 可选。仅作本机模型请求的 Bearer 认证，最多 4096 个可见 ASCII 字符，不含空格。 |

使用专用回环端口的 OpenAI 兼容推理服务，支持 JSON Schema 约束输出。配置专用回环地址后，即使模型停机，Agent 也会拒绝可能占用该端点的其他 TCP 蜜罐监听。UDP 与独立非回环地址不受该检查影响。运维侧仍需确保其他进程无法占用模型端口。Agent 不使用环境代理，不跟随重定向，不提供工具。仅在受支持的只读交互中进行同步推理，不发起背景探测，也不连接访问者主机。

传给模型的上下文仅有阶段、页码、上一阶段、动作枚举、终端及变化标记、上一组虚构样本。请求原文、输入值、凭据、网络地址、队列编号、Cookie 和证据编号均不进入提示。只有正常结束的单条助手回复可用，拒绝工具调用。Agent 再次校验下列三个必填字段，拒绝重名键、额外字段、错误类型、越界值和与前一轮冲突的结果。对话和终端还要求 `note` 从三句预审说明中选一句。

| 字段 | 首轮可选值 |
| --- | --- |
| `status` | `healthy`、`monitoring`、`maintenance` |
| `processed` | 32、48、64、80、96、112 |
| `queued` | 0、2、4、8、16、24 |

每 Agent 进程最多并行两次推理，每会话同时最多一次。每会话只有前 12 个虚构处理区间可以请求模型，欢迎、帮助等固定答复不占该额度，每实例从首次请求起的 60 秒固定窗口最多请求 30 次。单次超时 2 秒，最多生成 64 个 token。响应头限制 8 KiB，响应体限制 16 KiB，模型内容限制 256 字节。过载时立即回退。并发请求按页面生成完成的顺序提交。如果等待模型时另一轮已完成，迟到的结果会被丢弃并从最新状态模拟。每轮处理量只累计一次。

## 如何核对证据

在「事件详情 → 交互轨迹」查看本次会话。接口 `GET /api/v1/events/:id/interaction` 按节点、实例、服务、实际来源 IP 和交互编号精确匹配，以锚点前后各 305 秒为界，按步骤还原最近记录。最多展示 64 步，出现截断或缺号时提示不完整。统计只涉及当前展示的记录。轨迹只返回步骤、原因与处置计数，不返回 Cookie、交互编号、请求正文、地址或密钥。点击「查看告警」可核对对应步骤的投递和人工确认。

普通门户和状态页在取证后、交互前执行[实例防护](../../internal/agent/pots/ai_defense.go)。30 秒内同一实例、同一来源 IP 的前两次匹配记录观察，第 3 次起只对匹配请求返回 429。重复限流只在第一次生成防护事件。这些页面被限流时仍保留 `web.request` 和适用的 `web.credential`。开启的对话路径不保存上述原始事件。限流请求不调用模型，不增加交互轮数。共享出口可能合并防护计数。页面访问或信号命中本身无法证明对方使用了 AI。

每次生成业务页面记录一条 `web.ai_interaction`。载荷只包含 `interaction_id`、`step`、`turn`、`stage`、`page`、`status`、`source`、`reason`。普通事件外层保留来源与目的端点。原始 HTTP 证据按现有角色和脱敏配置展示。

- `interaction_id` 为独立的 128 位随机编号，以 32 个小写十六进制字符表示，无法替代 Cookie。已建立会话的 `web.ai_defense` 也附带该编号。
- `step` 按当前会话内的页面和防护事件共同递增，便于确定同一秒内的顺序。`turn` 记录页面和对话轮数，不包含防护事件。无有效会话 Cookie 的防护事件没有可关联的编号。
- `stage` 为 `overview`、`details` 或 `history`，`page` 为 1 或 2。`status` 表示虚构队列的状态。
- `source=model` 与 `reason=ok` 表示有效模型结果。`source=fallback` 表示本地算法生成，原因见下表。交互证据不保存模型原文、错误正文或请求头。

| 回退原因 | 含义 |
| --- | --- |
| `unconfigured` / `invalid_config` | 未配置本机模型，或配置未通过校验 |
| `busy` / `budget` | 已有并行推理占满资源，或达到轮数、频率上限 |
| `timeout` / `canceled` | 等待超时，或请求、实例被取消 |
| `unavailable` / `invalid_response` | 服务不可用、非 200 响应，或输出不符合约束 |

## 隔离验收

[监听与会话测试](../../internal/agent/pots/ai_interaction_test.go)和[模型边界测试](../../internal/agent/pots/ai_interaction_model_test.go)覆盖 HTTP 与 HTTPS、默认关闭、通用门户兼容、分页一致性、真实请求取证、429 排序、跨来源隔离、过期淘汰、并发、推理预算、超时取消、禁止代理和重定向、危险输出回退。未显式启用集成测试时只使用临时本机桩服务。

```bash
go test -race -count=1 ./internal/agent/pots ./internal/agent/client ./internal/agent/runtime
go vet ./internal/agent/pots ./internal/agent/client ./internal/agent/runtime
```

以下为 0.27 版的历史基线，0.28 已增加连续相同区间的变化约束。在独立的 llama.cpp CPU 进程中使用 Qwen2.5-1.5B-Instruct Q4_K_M 运行两组各四轮的真实推理，逐轮校验来源、编号、队列、状态和累计量。第一组状态为 `healthy`，结果如下。

| 轮次 | 页面 | 本轮送达 | 待处理 | 累计送达 | 耗时 |
| --- | --- | ---: | ---: | ---: | ---: |
| 1 | 概览 | 96 | 4 | 576 | 1015 ms |
| 2 | 详情 | 112 | 2 | 688 | 925 ms |
| 3 | 历史第 1 页 | 112 | 2 | 800 | 927 ms |
| 4 | 历史第 2 页 | 112 | 2 | 912 | 904 ms |

第二组四轮的本轮送达量均为 32，累计从 448 增至 544，耗时 818 至 907 ms。首次使用另一运行环境时，模型连续超时，页面按设计转为 `fallback/timeout`。重启专用 CPU 推理服务后，两组均在原有 2 秒超时内通过。以上为本机观测，不能据此推算生产容量。

已有专用本机服务时，可按实际端口和别名运行。此命令会启动临时 HTTP 蜜罐并请求指定模型。每轮都必须使用模型，任何回退均判测试失败。

```bash
HONEYPOT_DECOY_INTEGRATION=1 \
HONEYPOT_DECOY_MODEL_URL=http://127.0.0.1:28642/v1/chat/completions \
HONEYPOT_DECOY_MODEL=qwen2.5-1.5b-instruct \
go test -race -count=2 -v -run '^TestAIInteractionLocalModel$' ./internal/agent/pots
```
