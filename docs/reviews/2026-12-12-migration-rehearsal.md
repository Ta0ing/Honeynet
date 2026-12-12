# 生产前数据库迁移演练

2026-12-12 在本地 Linux arm64 容器通过。使用历史提交 `748865579f493b` 的存储与配置代码创建旧库，数据为合成样本。未连接生产库，未验证现场数据量、锁等待、可用空间、恢复时长或实际节点版本。

## 复现

从包含上述 Git 对象的源码目录运行。需要 Go 1.26.5、Bash、OpenSSL、本地 Docker 和已缓存的 `mysql:8.4` 及 [ClickHouse 锁定镜像](../../deploy/clickhouse/compose.yaml)。

```sh
./scripts/test-migration-rehearsal.sh
```

[演练脚本](../../scripts/test-migration-rehearsal.sh)只在新建容器中执行写入，两个库共用隔离的回环网络，无宿主端口。备份、数据和临时账号随演练销毁。预期的负例会打印 `BLOCK`，最终须看到 `PASS` 且退出码为 0。

| 检查项 | 实测结果 |
| --- | --- |
| MySQL 8.4.13 | [旧版样本](../../internal/store/legacy_migration_test.go)含 2 节点、8 实例、历史账号、已确认告警、升级任务和设置。新节点字段初始为目标版本 1、已应用 0、待确认。已有规则版本 37、定制平台版本 17、AI 配置版本 23 保留。 |
| [正式启动迁移](../../internal/store/rehearsal_migration_test.go) | 完成两次 `MigrateAndSeed`。第二次启动保留目标版本 42 和已应用版本 41。事件索引为可见的 `idx_event_time(ts,event_id)`。Web AI 防御默认关闭，8 个实例中缺省、显式关闭、显式开启分别为 6、1、1，所有实例配置逐项相同。 |
| ClickHouse 25.8.28.1 | [正式脚本](../../deploy/clickhouse/init/bootstrap.sh)执行两次，第二次跳过已登记的 001 和 002。使用应用账号校验正式表结构。3 条同毫秒旧事件按 ID 逐条迁移，第 2 条真实提交后模拟回执丢失，检查点停在第 1 条。重试完成，再次启动无新增。模拟回退后补写第 4 条，逐字段回读一致。加上分析库已有的 1 条，`FINAL` 明细和日聚合均有 5 个唯一事件。 |
| 恢复 | 在无并发写入时备份两个库，恢复到各自的独立库名。MySQL 用 `mysqldump --single-transaction` 备份，恢复后按主键重新导出并逐字节比较，旧版存储代码复启读到 3 条事件。ClickHouse 使用原生 `BACKUP` 和 `RESTORE`，恢复的事件内容、日聚合及两条迁移记录均通过检查。 |
| 阻断条件 | 旧库不能通过升级后检查。反序同名索引、字符串形式的 AI 开关、失败检查点、缺少 002 登记均返回非零。 |

## 现场只读检查

以下命令仅供获得授权后使用。显式指定客户端配置文件与库名。MySQL 只需业务库 SELECT 权限。ClickHouse 需能读取事件表、汇总视图、迁移表和相关系统元数据，演练中使用 `honeynet_app` 配合 `readonly=1`。避免在命令行传入口令。

```sh
./scripts/check-migration.sh mysql --defaults-file=/path/to/readonly.cnf honeynet
./scripts/check-migration.sh clickhouse --config-file=/path/to/readonly.xml --database honeynet_analytics
# 在副本或已授权环境完成自动迁移后
./scripts/check-migration.sh mysql-after --defaults-file=/path/to/readonly.cnf honeynet
```

- [检查脚本](../../scripts/check-migration.sh)输出统计和元数据。遇到 `BLOCK`、超时、权限不足或执行失败时暂停升级。MySQL 升级前允许待创建索引及整组缺失的新字段，升级后要求两者齐全。ClickHouse 检查适用于已初始化的分析库。未启用分析库时可跳过。
- MySQL 预检会扫描事件和检查点，单条 SELECT 限制 30 秒，元数据锁等待上限 5 秒。先在同版本只读副本评估负载。表大小是估算值。对大表应在等量副本上记录建索引耗时、峰值临时空间和锁影响。检查点按 `(created_at,event_id)` 前缀核对，时间索引用于事件查询，两者用途不同。
- 升级前暂停写入，记录数据边界与节点已接收版本，保留同一时间点的业务库、分析库、配置、密钥和旧版程序。在独立环境试恢复并确认可读后再升级。升级后复查实例开关分布、配置版本、事件样本、分析库唯一事件数与检查点，先验证单个节点。
- 失败时保留现场并停止扩批。MySQL 自动 DDL 可能部分生效。若需回退，先隔离新写入并核对增量，协调恢复两个数据库和服务配置，复查节点版本，避免下发低于已接收版本的配置。演练专用 ClickHouse 备份目录位于临时盘，生产应单独验证持久备份目标、权限及保留策略。
