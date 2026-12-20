# 隔离演示与排障

用合成事件走一遍 Agent 排队、Server 确认、故障重试和升级回滚。所有用例都从源码仓库运行，无需安装服务、登录控制台或接入现有节点。

## 运行演示

在 Linux 或 macOS 的隔离开发环境中，从仓库根目录运行。先确认当前 `go` 满足 [go.mod](../go.mod) 版本要求，依赖已在本机缓存，CGO 和 C 编译器可用。测试需要可写临时目录和本机回环随机端口，无需管理员权限、外部数据库或网络出口。不要载入部署配置或复制节点状态目录。

```sh
(
  set -e
  export GOTOOLCHAIN=local GOPROXY=off GOWORK=off GOFLAGS=-mod=readonly
  go version
  go env CGO_ENABLED
  go test -count=1 -run '^(TestDeadLetterRetryVerifiesArchivedEvent|TestDeadLetterPreservesDistinctEventsWithSameID)$' ./internal/agent/queue
  go test -count=1 -run '^(TestFlushSplitsBeforeRepeatedID|TestFlushIsolatesRepeatedIDWithoutBackoff|TestUpgradeRequiresCompleteRecoveryAndStableLocalQueue)$' ./internal/agent/client
  go test -count=1 -run '^(TestAgentRoundTrip|TestIngestLegacySideEffectFailureRetriesWithoutDuplicate|TestIngestReceiptWriteRecovery)$' ./internal/httpapi
  go test -count=1 -run '^(TestInstallConfirmAndRollback|TestInterruptedRollbackCannotRestartForever|TestRollbackResumeRequiresDurableState|TestRollbackMissingBackupStopsRetries)$' ./internal/agentupdate
)
```

确认 `CGO_ENABLED` 为 `1`，四个包各输出一行 `ok`。若出现 `[no tests to run]`，先核对分支和测试名称。缺少工具链或缓存时，换用已备齐依赖的隔离环境。离线参数只影响当前子进程的构建行为，不能代替网络隔离。

| 用例 | 通过时已验证的行为 |
| --- | --- |
| [本地队列](../internal/agent/queue/queue_test.go) | 在死信写入后阻断待传文件更新。重启、归档截断或写入结果不明时，重试后活动归档中保留一份完整事件。同 ID、不同内容的永久拒收事件各留一份。 |
| [拆批和回执](../internal/agent/client/upload_batch_test.go) | 第二批回执丢失后，重新打开队列只重试未确认的两条记录。首条永久拒收也不会误移除后续同 ID 副本。 |
| [本机收发](../internal/httpapi/agent_roundtrip_test.go) | 真实 Agent 通过本机双向 TLS 上报三条大事件，拆成两批。模拟端口冲突、恢复监听并访问三次，最终在内存 SQLite 中读回六条事件，待传为零。 |
| [处理失败重试](../internal/httpapi/ingest_consistency_test.go) | 仅在测试库中模拟业务表缺失。首次失败不确认，恢复后同一事件再上报两次，蜜饵命中只计一次。 |
| [回执写入失败](../internal/httpapi/ingest_recovery_test.go) | 第二条事件无法完成回执时，只确认第一条。若错误状态也无法写入，返回 503。恢复后整批重放两次，蜜饵命中只计一次，IOC 关联从第一条更新到第二条。 |
| [升级观察](../internal/agent/client/upgrade_test.go)与[回滚](../internal/agentupdate/manager_test.go) | 队列自检失败会重置稳定观察时间。用临时文件模拟程序替换，核对版本错误和超时恢复旧文件，以及中断后有限次重试。 |
| [回滚中断与备份缺失](../internal/agentupdate/rollback_recovery_test.go)（非 Windows） | 无法记录重试次数时保留原文件和剩余机会。写入恢复后可继续回滚，待旧版启动才确认。备份缺失导致恢复失败后，即使备份重新出现也不会自动重启该任务。 |

测试正常退出时会关闭回环监听、释放内存库并清理临时目录。无需清空本机 Agent 的队列或备份。这组演示未覆盖真实 MySQL、ClickHouse、操作系统服务重启或 Windows 文件锁。

## 事件上报排障

先在「蜜网 → 节点管理」核对连接与最近心跳。若显示「待核实」，先恢复有效观测。连续两次观测时，比较待传条数、字节数、连续失败次数及拒收累计值。

| 现象 | 下一步 |
| --- | --- |
| 待传持续增长，出现写入失败 | 核对状态目录可用空间、服务账号的写入和改名权限。分别检查待传和死信写入结果。自检成功不会清除之前的写入失败，需看到对应文件后续写入成功。 |
| 本地写入正常，确认延迟或失败次数上升 | 按时间对照网关响应、数据库写入与业务处理结果。回执不完整时保留待传记录，观察退避后是否继续排空。不要改事件 ID 强制重发。 |
| 待传减少，事件查询数量未同步增长 | 检查永久拒收和单条超限日志，再核对同一节点是否重传了已处理的 ID。Server 对该 ID 继续确认，重复上报不会新增事件。 |

不要手动编辑或删除待传、死信文件。两者都可能包含原始数据。共享排障信息时只保留脱敏后的状态、计数、版本和时间范围。水位与退避规则见[投递异常](guide.md#投递异常)。

## 升级回滚排障

1. **核对任务和版本。** 对照同一发布任务、尝试次数、目标版本和实际运行版本。连接恢复后仍处于 `awaiting_health` 时，检查完整监听清单、规则摘要与本地队列自检。重连或配置变化会重新计时，稳定观察窗口为 30 秒。
2. **核实是否回到旧版本。** `rolling_back` 表示恢复进行中。旧版启动并确认后才会记录 `rolled_back`。继续核对监听、规则与投递，保留本次失败原因。
3. **处理恢复失败。** 若状态为 `rollback_failed`，暂停后续扩批，核对旧版备份是否可用、目录空间与权限是否足够。保留任务状态和备份，先在隔离副本复现，避免反复重启或手动覆盖程序。参见[Agent 灰度升级](guide.md#agent-灰度升级)与[退回旧版本](guide.md#退回旧版本)。
