# 生产发布与值班验收

`0.28.0-ops.20261212` · [升级与回滚](2026-12-12-release-reliability.md) · [备份恢复](2026-12-12-backup.md) · [登录轮换](2026-12-12-credentials.md)

## P0　先保住现有业务

以下步骤适用于 Linux 完整包、内置节点、本机 MySQL 和未启用 ClickHouse 的 HTTPS 站点。部署前确认运维窗口，检查上一个发行包的摘要并保留原配置。执行升级会短暂停止管理端和内置节点。使用现有管理员登录，口令通过终端提示输入。请勿将凭据写入参数、服务日志或 Git。

若现网已启用本机 Pi，在第 2、3 步的两次 `check-first-boot.py` 中均追加 `--expect-local-pi`，核对 Pi 仍使用本机服务。首次安装和原先未启用 Pi 的站点不要添加。AI 分析、原文转发及所有主动交互开关仍须关闭。

1. 先做[备份和隔离恢复](2026-12-12-backup.md)，用新包的 `scripts/check-migration.sh mysql` 检查迁移条件。确认独立恢复入口可用。查看 `review_reserved_event_templates` 提示，逐一确认有无占用[系统事件名](2026-12-12-honeynet-interactions.md)的自定义模板，注释也可能命中。先修正冲突及无效开关，重新检查。
2. 在新包目录运行 `scripts/check-first-boot.py --version "$OLD_VERSION" --capture "$BASELINE"`。基线应当是私有目录中的新文件。脚本仅保存清单摘要，覆盖实例标识、部署节点、名称、端口、服务、期望状态和配置。验收期间暂停修改清单。
3. 沿用本机配置运行 `scripts/install-server.sh --skip-clickhouse`。核验 `scripts/check-migration.sh mysql-after` 和 `scripts/check-first-boot.py --version "$NEW_VERSION" --baseline "$BASELINE"`。若是全新安装，省略基线参数，按五个回环实例验收。
4. 检查两个不同的心跳、版本、配置回执、规则、运行状态、队列和服务启动标识。另行核对管理端外部访问、账号、原有监听和防火墙。保留新备份，重做隔离恢复。
5. 失败时先核对安装日志和服务状态。退回 0.27 前务必按[降级步骤](2026-12-12-honeynet-interactions.md#升级和降级)运行新包的 `scripts/check-migration.sh mysql-rollback`。安装器在切换失败时尝试恢复旧文件。若需手工退回，保留新增数据，停用本次新装的服务覆盖文件，重载 systemd，按兼容性检查结果切回已验证的上一版。恢复数据库前需另外确认停写时间和数据损失范围。

Linux 安装器在停服前准备模板和下载文件。现有安装会在安装目录所在文件系统中暂存，需为这批文件和原版本快照预留空间。准备失败时现有管理端和内置节点继续运行。替换后启动检查失败时恢复原版本。安装器保留额外的下载文件及原有权限，服务单元只需统一重载一次。

节点升级的守护进程与目标进程共享业务就绪期限。发生端口冲突时，目标可能已记下回滚意图却未完成文件替换。守护进程等待目标退出后复查同一任务和尝试，仅在对应更新仍待确认或回滚中时补做恢复。Linux 演练会在首次重启前比较旧程序的实际字节。

### 公网 IP 证书

默认不申请。已有外部证书或反向代理的站点沿用原部署方式。直连公网 IP、控制台启用 TLS、外部 443 已可达的站点，可由管理员在阅读并接受 [Let's Encrypt 订户协议](https://letsencrypt.org/repository/) 后设置 `HONEYPOT_LE_ACCEPT_TOS`。取值为 ACME 目录 `meta.termsOfService` 的完整 URL，首次注册需与已接受的版本相符。通过 `honeynet-server.service.d` 配置环境变量，重载并重启管理端。无需另开 80 端口。

- 首次先在测试环境完成 [TLS-ALPN-01](https://letsencrypt.org/docs/challenge-types/#tls-alpn-01) 验证，再申请[短期 IP 证书](https://letsencrypt.org/2026/01/15/6day-and-ip-general-availability/)。普通浏览器只接收通过系统根证书、有效期和 IP 校验的正式证书，或内部引导证书。回环探针和节点 mTLS 沿用原 CA。
- 每小时检查一次，剩余时间不足或等于 72 小时发起续期。失败后按 15 分钟到 4 小时退避，保留仍有效的证书。PKI 下的 `console-acme` 目录只允许服务账号访问，私钥与证书须随受保护的备份恢复。
- 外部以系统信任库访问 `https://<站点 IP>/healthz`，核对 `data.public_tls.trusted` 和 `expires_at`。请从外部独立监测 TLS 握手异常和不足 24 小时的剩余时间。续期故障可检查 `journalctl -u honeynet-server -g 'console ACME'`。过期后浏览器不再信任内部引导证书，应通过可信通道核对签发状态，禁止跳过校验。

## P1　核对真实覆盖

在概览录入[授权业务 IP 清单](2026-12-12-coverage.md)，支持 CSV。仅核算清单内去重的 IP。运行回执、监听地址和业务覆盖分开显示。回环、通配、失联和地址冲突不会自动计为指定业务 IP 已覆盖。缺清单时显示未核实。回环网关仅供本机接入，其他服务器需先有经批准、可达的独立节点网关。

`make test-coverage` 使用隔离 Docker 网络、两个独立 Linux 节点和真实 MySQL。依次验证注册、按地址监听、HTTP 事件回传、停止与恢复，核对清单和简报的 0/2 → 2/2 → 1/2 → 2/2，并完成跟进复核。只访问临时实例。外部可达性和业务网段的实际部署需要另行现场核实。

## P2　可选的本机 Pi

[简报与复核](2026-12-12-pi-operations.md)可直接使用本地统计。AI 防御默认关闭，本机简报独立于单事件分析和自动规则审核。运营人员主动发起研判后，模型仅接收目标和汇总计数，只能选择受限的主题顺序。服务端核对证据回执并填入数值。复核与归档不依赖模型。

- 在 Linux systemd 主机按[服务文件](../../deploy/systemd/honeynet-pi.service)准备只读运行目录 `/opt/honeynet-pi`。本轮使用 [llama.cpp b13171](https://github.com/ggml-org/llama.cpp/releases/tag/b13171) 和 [Qwen2.5-1.5B-Instruct GGUF](https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF) 的 Q4_K_M 权重。核实上游许可及文件摘要，分别部署程序与依赖库、`model.gguf`。服务只绑定 `127.0.0.1:55410`，限制单次并发和资源占用。
- 在服务器本机生成单独随机密钥，保存在 `/etc/honeynet/pi.key`，属主 root，属组为管理端服务组，权限 0440。已有密钥直接沿用。通过 systemd 凭据传给模型。安装并启动模型服务后，确认无密钥请求被拒绝。将 [20-pi-local.conf](../../deploy/systemd/20-pi-local.conf) 装入 `honeynet-server.service.d`，重载并重启管理端。
- 登录后核验 `/api/v1/ai/status` 中的 `pi_local_only`、`pi_enabled` 以及全局 `enabled`。选择「概览 → Pi 运营简报 → 开始研判」，复查三类指标和建议入口。配置缺失、离线或结果不合约时使用本地统计。已配置的本机端点故障不会切换到外部模型。
- 备份包含密钥和管理端覆盖文件。运行时、模型权重及其服务单元需另行准备。停用前检查全局模型设置，避免移除本机覆盖配置后改用已启用的全局提供方。

回归入口包括 `make test-backup`、`make test-capacity`、`WITH_CLICKHOUSE=1 make test-linux-upgrade`、`make test-release`、[真实模型及浏览器联测](2026-12-12-pi-live.md)和[Windows 验收](../../.github/workflows/windows-validation.yml)。
