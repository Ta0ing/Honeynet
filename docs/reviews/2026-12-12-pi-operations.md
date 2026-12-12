# 值班简报与跟进复核

2026-12-12 · [简报接口](../../internal/httpapi/pi_briefing.go) · [复核与归档](../../internal/httpapi/followups.go) · [本机模型联测](../../internal/httpapi/pi_live_browser_test.go)

## 值班流程

管理员和运营人员可从概览打开「Pi 运营简报」。默认显示本地统计、采集时间和证据明细，无需启用模型。告警中的高危及紧急、满一小时计数可以分别打开筛选列表，两组可能重叠。运行核查只反映节点与蜜罐运行回执，业务地址覆盖还需查看授权清单。缺少投递观测时，即使已报告的排队量为零，也应先核实节点状态。

只有模型可用且值班员点击「开始研判」才发起推理。Pi 先选择核查主题，浏览器逐项取证，再请模型按紧急程度排列所选主题。服务端核对回执与完整排序，用同一份快照填写指标名和数值，按固定规则给出站内入口。模型无法提供正文、数字、链接或执行动作。缺项、重复项、越权主题、额外字段都会使研判失败，页面保留先前的本地摘要。所选主题均无待跟进指标时只显示本地统计。

点击「加入跟进」保存当次快照中的基线，再点「查看跟进」可直接复核。每 5 分钟自动取样，支持手动复核，均不调用模型。结束时选择「已核实」「已转交」或「停止观察」。已核实要求至少一次复核，已转交只登记值班员的选择，不会发出通知。已结束的记录可回查来源、基线、最近 5 次复核的时间、方式、指标和变化，以及结束结论。指标下降不能证明处置有效。

## 接口和兼容性

| 接口 | 行为 |
| --- | --- |
| `POST /api/v1/operations/pi/snapshot` | 请求 `{"objective":"shift"}`，专项可选 `coverage` 或 `delivery`。返回 `run_id`、采集和过期时间、主题、`records`、摘要与建议。来源为 `snapshot`。不发放模型取证回执。 |
| `POST /api/v1/operations/pi/plan`、取证、`POST .../runs/:id/summary` | 保留两阶段接口。第二次模型输出仅接受 `priority` 数组，每个已选主题恰好一次。成功采用的排序标记为 `model`。 |
| `POST /api/v1/operations/followups` | 简报跟进仅提交 `topic` 和 `run_id`。基线取自服务端，手动独立建基线只提交 `topic`。 |
| `POST /api/v1/operations/followups/:id/finish` | 请求如 `{"checks":1,"outcome":"verified"}`。其他结论为 `handed_off`、`stopped`。若复核次数已变化，返回 409。旧客户端空请求保留停止观察的行为。 |
| `GET /api/v1/operations/followups` | 只返回本人最近 20 项，进行中的任务优先。增补 `source`、`history` 和 `outcome`。沿用基线和当前样本的 JSON 列，无表结构迁移。旧记录没有保存的轨迹和结论不会补造。 |

同一人各保留一份本地简报和一份模型简报，凭证自采集起 3 分钟有效。同一主题只能有一个进行中的跟进。已消费的同一简报建议在结束后无法再次使用。来源、主题和简报编号通过审计关联，原始包、节点详情、模型凭据和取证回执均不进入简报审计。

## 本地验收

在隔离 SQLite 和合成节点上使用 [llama.cpp b7117 与 Qwen2.5-1.5B-Instruct Q4_K_M](2026-12-12-pi-live.md#复现)。沿用该文的模型下载、校验与回环启动命令，本轮模型输出协议和验证结果以本文为准。

- 三个目标各跑两轮，共 12 次真实推理。交接时 13 条待确认告警中高危及紧急 5 条，满一小时 2 条，投递排队 8,615 条。按字段校验数值与建议顺序。运行正常的专项没有生成行动。断开模型后独立确认一条告警，手动复核记录 12 / 4 / 1 并归档。
- Chrome 使用真实 JWT、mTLS 节点、Go 管理接口和 Pi Agent。先从本地简报跟进两个缺少投递观测的节点，复核显示「观测不足」，以「已转交」结束。再手动请求专用回环模型，完成两次真实推理，跟进告警并以「已核实」归档。核对 10 条运营审计。普通 AI 分析和实例 AI 防御均关闭。
- 独立浏览器场景覆盖未启用、模型不可用、超时与取消、过期、越权链接、重复跟进、归档和窄屏暗色界面。测试只验证合成数据上的行为，不衡量生产环境的排序质量。

在仓库根目录执行，端口与本机模型匹配即可。真实浏览器用例需要本机 Chrome 及已安装的前端依赖。

```bash
npm --prefix web run build
export PI_LIVE_PORT=28642 PI_LIVE_MODEL=qwen2.5-1.5b-instruct
export PLAYWRIGHT_MODULE="file://$PWD/web/node_modules/playwright-core/index.mjs"
go test -race -count=2 -tags pi_live -run '^Test(Pi|Followup)' ./internal/httpapi
go test -count=1 -tags 'pi_live operations_integration' -run '^Test(PiLiveBrowser|OperationsBrowser)$' ./internal/httpapi
```
