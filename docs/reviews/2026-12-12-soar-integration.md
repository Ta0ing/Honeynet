# SOAR 签名通知联调

2026-12-12 本机验收通过。3 条合成事件各上报两次，生成 3 条告警，接收端最终保存 3 条。验收还覆盖 1 条独立测试通知、1 次重复投递和 4 次错签拒收。全程仅使用本机回环 HTTPS，无外部通知、真实密钥或自动处置。具体厂商的兼容性仍待在其授权测试环境中核验。

## 一键复测

在项目根目录运行[验收脚本](../../scripts/check-soar-integration.sh)。需要 Bash、awk、Go 1.26.5、支持 CGO 的 C 编译器，以及已缓存的项目依赖。脚本关闭模块代理，不接受地址或密钥参数。

```bash
./scripts/check-soar-integration.sh
```

[联调用例](../../internal/httpapi/soar_integration_test.go)用临时身份访问控制台路由，管理员启用并绑定合成规则后，向事件处理器注入已有节点身份的合成事件。用例运行实际的阈值判断、事务入队、[队列调度](../../internal/alerting/dispatcher.go)和[签名发送](../../internal/alerting/soar.go)。它校验重试到期时间后，在测试库提前该时间再调度，无需实际等待 5 秒、30 秒、2 分钟。

[独立接收器](../../internal/httpapi/soar_receiver_test.go)在测试进程内监听随机回环端口。测试传输只允许这个 HTTPS 地址，校验证书且禁用代理。接收器单独验签，按告警 ID 保存事件 ID 和原文 SHA-256，使用独立的临时 SQLite 文件，每次请求重新打开。临时库随测试清理。此次未覆盖节点网络认证、生产数据库、常驻调度周期或厂商工作流。

脚本须以 0 退出，并同时显示 `TestSOARIntegration`、`TestSOARReceiverVector` 和 `TestSOARReceiverConflict` 通过。前两行记录主流程的 HTTPS 状态码和接收端计数。第三行来自独立的冲突测试，接收端依次保存原文、拒绝同 ID 的不同正文、接受原文重试。

```text
SOAR https=[204 201 503 204 401 401 401 401 201]
SOAR saved=3 duplicates=1 rejected=4 tests=1
SOAR conflict_https=[201 409 204]
```

| 场景 | 接收端 | 控制台与队列 |
| --- | --- | --- |
| 管理员测试 | 204，测试通知单独计数 | 不生成正式告警 |
| 正常投递 | 201，保存一条 | 投递为 `sent`，告警仍为 `new` |
| 已保存后返回失败 | 先返回 503，重试时同 ID、同摘要返回 204 | `retrying` 期间运营员确认告警，随后投递变为 `sent`，告警保持 `acked` |
| 密钥不匹配 | 连续四次 401，均未入库 | 第四次进入 `failed`，只读用户重试返回 403 |
| 管理员修正密钥 | 201，原告警 ID 首次保存 | 运营员手动重试，次数从 0 重新计算，首次成功 |

## 接入方可复算的签名

按[通道设置与字段约定](2026-12-12-soar.md)准备可受信的 HTTPS 接收地址、双方一致的 32 至 512 字节随机密钥和同步的时钟。仅管理员可配置或测试通道，启用后还需在目标规则上明确绑定。接收方应先用 `honeynet.test` 验证连通与签名，再核对合成告警的保存和重复回执。

以下为公开离线样例，密钥固定为 `honeynet-public-test-vector-20261212`，只用于复算。将接收时钟固定到 `1797048900` 秒，正文是下方最后一行的 183 个 UTF-8 字节，末尾无换行。真实接收端应拒绝已过期的样例。

```http
POST /hooks/alerts HTTP/1.1
Host: soar.example.invalid
Content-Type: application/json
Content-Length: 183
Idempotency-Key: 2ca49d87-098a-417f-afbc-5f1ea5729501
X-Honeynet-Timestamp: 1797048900
X-Honeynet-Signature: sha256=4e34520a5271d4fa370321b29e45c4806581bff175f43d27696d00afe4dd6a97

{"version":1,"type":"honeynet.alert","id":"2ca49d87-098a-417f-afbc-5f1ea5729501","occurred_at":"2026-12-12T04:15:00Z","event_id":"18ee9c7e-15d1-496d-90da-db88282ef772","level":"high"}
```

1. 限制正文大小，检查时间戳、幂等键和签名头各出现一次。验收接收器上限为 4096 字节，时钟容差为前后 300 秒。
2. 使用密钥的 UTF-8 字节计算 `HMAC-SHA256(timestamp + LF + idempotency_key + LF + raw_body)`。两个 LF 各占一个字节。以恒定时间比较 `sha256=` 加小写十六进制摘要，验签后才解析 JSON，再核对版本、类型和正文 ID。
3. 正式通知以告警 ID 持久去重。同一事件可能触发多条规则。可靠保存后返回 2xx。同 ID、同正文重复到达时也返回 2xx。验收接收器对同 ID、不同摘要返回 409，保留原记录。
4. 运营人员可按告警 ID 核对 `GET /api/v1/alert-deliveries?alert_id=<id>` 和 `GET /api/v1/alerts/<id>/context`。事件上报 ACK 表示系统已接收事件，`sent` 表示收到 HTTP 2xx，`acked` 表示有人确认告警。接收端响应正文会被忽略，厂商内部工作流结果需到对方系统核对。
