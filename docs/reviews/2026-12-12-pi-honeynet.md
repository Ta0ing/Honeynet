# Pi 运行核查中的 Web 蜜罐部署证据

2026-12-12 · [服务端计数](../../internal/httpapi/pi_briefing_web.go) · [简报界面](../../web/src/components/PiBriefing.tsx) · [部署证据测试](../../internal/httpapi/pi_briefing_web_test.go)

在「Pi 运营简报」中选择「值班简报」或「运行核查」，即可在「取证记录」查看 Web 蜜罐的运行与配置计数。未启用 Pi 模型时也能查看。**AI 防御默认关闭，关闭不扣减覆盖数，也不会触发核查建议。**

## 指标口径

统计单位是设为运行的蜜罐实例。撤销节点和停用目标不计入下表。一个实例可以同时启用两项功能，两项数量不能相加。

| 指标 | 判定依据 |
| --- | --- |
| 运行已核实 Web 蜜罐 | 服务属于 Web 目录，期望和实际状态均为运行，且节点通过现有运行核查。包括通用 HTTP、HTTPS 和 Web 模板服务。 |
| AI 探测防护已配置 | Web 实例的 `ai_defense` 是 JSON 布尔值 `true`。 |
| 动态业务交互已配置 | 仅限 `http`、`https`，并且 `ai_defense` 和 `ai_interaction` 均为 JSON 布尔值 `true`。 |
| 已生效 | 已配置的实例运行已核实，节点还须上报 `web.ai_defense`。动态业务交互另需 `web.ai_interaction`。 |
| 待核实 | 同一项功能的已配置数量减去已生效数量。缺少能力、仅有旧心跳或节点断连时，保留已配置数量。 |

运行核查沿用当前连接、当前版本的配置回执和有效运行观测。收到新回执后，仍需对应版本的运行证据。动态业务交互可使用备用响应，核对某一轮是否使用模型时，请查看 `web.ai_interaction` 事件中的响应来源与原因。实例计数无法证明请求到达、模型调用成功或业务地址可达。

## 数据范围

- 既有节点查询读取能力，监听查询一并投影服务代码和两个布尔开关。无需新增 SQL 扫描，也不读取完整蜜罐配置或事件正文。
- 七项计数随快照冻结，仅显示在控制台。模型排序输入、跟进基线、巡检健康判定和核查入口保持原样。单独的投递排查、公共巡检、地址详情及定时跟进不读取这两个开关。
- 没有授权清单时，仍可核实 Web 实例，业务 IP 覆盖继续显示未核实。旧数据库尚无授权清单表时沿用节点简报。

## 隔离验证

- Go 竞态检测覆盖新旧回执、能力缺失、断连、开关类型、非 Web 服务、停用目标、模型输入隔离、冻结证据和 SQL 读取次数。
- 在无外部网络的临时 MySQL 8.4 容器中，用实际投影表达式核对布尔值、字符串、数字、数组、缺键及空值。只有 JSON 布尔值 `true` 计为开启。
- TypeScript 检查、临时目录构建及 [Pi 浏览器测试](../../scripts/smoke-pi-briefing.mjs)均通过。移动端暗色视图核对七项计数和默认关闭说明。浏览器测试中的 API 请求均由本地样例响应，真实模型联调单独验收。

```sh
GIN_MODE=release go test -race ./internal/httpapi -count=1 -run '^(TestPi|TestOperations|TestAddress|TestFollowup|TestCoverage|TestNodeHealth|TestPotReceipt)'
npm --prefix web run lint
```
