# 保留现有登录与后续轮换验收

**本次只在本机用合成账号演练。** 现有控制台账号、SSH 登录方式、口令、密钥和主机配置保持原样。下面的现场步骤供以后另行授权的变更使用。若要求保留当前控制台会话，请只运行隔离测试。实际改密会撤销该账号的全部旧会话。

## 现在可以复验

从仓库根目录运行[隔离测试](../../internal/httpapi/credential_rotation_test.go)。测试使用内存 SQLite、随机凭据和仅监听回环地址的 HTTP 服务，无需提供主机、口令或令牌。

```sh
GIN_MODE=release go test -race -count=2 -v ./internal/httpapi \
  -run '^Test(CredentialRotation|LastEnabledAdminCannotBeRemoved|LoginAttemptLimiterLocksAndExpires|AccountFailure.*|TokenManagerRevokesChangedAccountState|LogoutRevokesCurrentToken|AuditIncludesRequestIDStatusAndChangeSummary)$'
```

2026-12-12 两轮均通过。改密测试走实际控制台路由，旧会话和新登录使用同一套[令牌校验](../../internal/httpapi/auth.go)与 [WebSocket 服务](../../internal/httpapi/hub.go)。

| 验收点 | 隔离演练结果 |
| --- | --- |
| 无权或输入错误 | 只读用户收到 403，过短或超出 72 字节的口令收到 400。尝试同时改密并降级最后一位管理员收到 409。账号角色、口令哈希和会话版本均保持原值。 |
| 已有锁定 | 模拟一次触发锁定的登录失败。管理员重置密码后，锁定截止时间和失败计数不变，新密码在锁定期内仍收到 429。仅在测试库中模拟锁定到期。 |
| 会话撤销 | 目标账号的会话版本增加一次。原 JWT 访问个人资料和重新连接 WebSocket 均收到 401，原连接由服务端关闭。另一位管理员的 HTTP 会话和已连接 WebSocket 仍可用。 |
| 新凭据 | 锁定到期后旧密码被拒绝，新密码可登录、读取个人资料和连接 WebSocket。登录成功后原失败计数及锁定状态清空。 |
| 审计 | 仅成功的密码写入记录 `detail.change.after.password_changed=true`。只改显示名称不会产生标记。响应和审计中不出现口令与哈希，审计中不出现 JWT。 |

## 现场变更前先验证恢复入口

1. 分开安排 SSH 与控制台轮换。先核实可信主机指纹、带外管理控制台和恢复联系人。保留已连接终端 A，在另一终端 B 使用已有授权方式进行一次全新认证。若使用已核实的 OpenSSH 主机别名，可用 `ssh -S none -o StrictHostKeyChecking=yes "$APPROVED_HOST"`。[`-S none` 排除连接复用](https://man.openbsd.org/ssh#S)，[严格主机校验](https://man.openbsd.org/ssh_config#StrictHostKeyChecking)会拒绝未受信任或已变更的主机密钥。指纹不符或 B 无法登录时暂停，保持 A 在线。
2. 在 B 中用 `hostname`、`id` 确认主机、身份和预期权限，核查实际需要的管理权限。保留 A 和 B。SSH 救援应依靠主机带外入口及受控的系统认证备份。Honeynet 业务快照不含操作系统账号或 SSH 授权文件。
3. 控制台使用独立浏览器配置验证另一位已有管理员能打开「设置 → 账号与系统 → 系统账号」。同一账号的另一个标签页也会被撤销。若缺少独立恢复方式，先保留现有登录。
4. 按[备份与隔离恢复流程](2026-12-12-backup.md#离线演练)核对最近批次和完整演练结果。记录批次编号、`PASS integrity` 和 `PASS isolated restore and re-export`，避开正在执行的备份。不要将业务快照原地覆盖到运行库。

## 获得授权后的轮换与验收

**控制台。** 在已验证的 HTTPS 页面，由管理员进入「系统账号 → 编辑 → 重置密码」。只改目标账号的口令，保持角色和启用状态。用密码管理器生成并保存独立随机口令，接口接受 8 至 72 字节。留空保持原密码。[初始化配置只在用户表为空时创建管理员](../../internal/store/store.go)，编辑安装配置无法给已有用户改密。

- 保存后，目标账号的旧页面再次读取受保护数据应回到登录页。另开独立浏览器配置，用新密码登录并验证角色与只读页面。保留备用管理员会话直至验收完成。旧口令拒绝测试放在隔离环境，避免反复登录触发锁定。相关原则见 [OWASP 会话管理指南](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html#renew-the-session-id-after-any-privilege-level-change)。
- 「操作审计」按时间、操作者、目标账号 ID 和请求 ID 关联成功的 `PUT /api/v1/users/:id`。管理员可在 `GET /api/v1/audit-logs` 对应项目核实布尔标记。标记表示服务端已写入口令，只能通过重新登录确认新凭据可用。记录请求 ID、验收时间和结果即可，不导出请求体、会话令牌或哈希。
- 若显示「登录锁定」或收到 429，停止尝试并等待锁定到期。必要时由备用管理员重新设置新口令。恢复历史数据库可能一并回退口令哈希和会话版本，恢复后应在重新开放前核对账号和旧会话的失效状态。

**SSH。** 仅在两个独立会话均已验证后，按实际认证方式办理。对本机 Linux 密码账号可通过交互式 [passwd](https://man7.org/linux/man-pages/man1/passwd.1.html) 更新本人口令。密钥账号先通过原有管理渠道增配新公钥，保留旧授权。另开不复用连接的终端 C，核对新凭据确实用于认证、主机和权限正确。使用密钥时核对实际接受的公钥指纹，避免其他已配置密钥代为登录，详见 [OpenSSH 身份选择](https://man.openbsd.org/ssh_config#IdentitiesOnly)。确认成功后才按变更范围撤回旧授权并再次独立登录。失败时保留 A、B 和原有入口，通过已有管理或带外渠道恢复。轮换无需改动 SSH 守护进程、认证策略或防火墙。
