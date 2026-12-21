# 多网络域、WAF 牵引与空闲 IP 迁移控制契约

2026-12-21 · Phase 2 锁定接口与协议约定（示例仅使用 RFC 5737 / RFC 3849 保留文档地址）

本文锁定 Server、Agent 与 Console 三端共享的协议常量、REST 路由、JSON 字段名与安全不变量。所有管理接口统一挂载在 `/api/v1`，成功响应包络为 `{"data": ...}`，失败响应包络为 `{"code": "...", "message": "...", "request_id": "..."}`。写操作启用乐观并发校验（`revision` 不匹配返回 `HTTP 409`）与操作审计；含受保护地址清单或密钥的表写入统一禁用 SQL 参数回显（`Logger: logger.Discard`），接口读取统一将密钥脱敏为 `"********"`。

---

## 1. 共享协议与事件溯源契约（`internal/agent/protocol/steering.go`）

- **默认网络域 ID**：`00000000-0000-4000-8300-000000000001`（`slug: "default"`，`name: "默认网络域"`）。旧记录或省略 `network_domain_id` / `domain_id` 时统一归一化至默认网络域。
- **Agent 能力标识**：`control.darkip_receipt`、`darkip.l3_sinkhole`、`darkip.freebind`、`darkip.l2_claim`、`darkip.secondary_ip`。
- **Agent 接入传输模式（`transport_mode`）**：`direct` | `http_proxy` | `socks5` | `relay`。
- **Agent 多网卡上报（`hello` / `heartbeat` 中的 `interfaces`）**：
  ```json
  {
    "name": "eth0",
    "mac": "02:00:5e:10:00:01",
    "mtu": 1500,
    "up": true,
    "flags": ["up", "broadcast", "multicast"],
    "ipv4_cidrs": ["192.0.2.10/24"],
    "ipv6_cidrs": ["2001:db8:1::10/64"],
    "default_route": true,
    "kind": "physical"
  }
  ```
- **WAF 牵引签名头与校验规则**：
  - 请求头：`X-Honeynet-Traction-Client-IP`、`X-Honeynet-Traction-Rule-ID`、`X-Honeynet-Traction-Lease-ID`、`X-Honeynet-Traction-WAF`、`X-Honeynet-Traction-Host`、`X-Honeynet-Traction-URI`、`X-Honeynet-Traction-TS`、`X-Honeynet-Traction-Sig`。
  - 签名输入：`HMAC-SHA256(secret, "v1\n" + ts + "\n" + client_ip + "\n" + rule_id + "\n" + lease_id + "\n" + host)`，小写十六进制输出。Agent 必须先验证连接对端 IP 属于 `trusted_proxies`，再校验时间戳偏差与签名；任一不满足则回退为 `direct` 直连归因，并在落盘取证前剥离 `X-Honeynet-Traction-Sig`。
  - 控制面下发：`PotTarget.Config["traction"]` 仅在 Server 向 Agent 发送 `cmd.pot.apply` 时于内存注入，永不写入 `pot_instances.config` 或由 `GET /api/v1/pots` 返回。
- **空闲 IP 控制指令（`cmd.darkip.apply` / `operation: "darkip"`）**：
  - 下发载荷：`{"node_id": "...", "revision": 3, "protected_cidrs": ["192.0.2.1/32"], "leases": [{"lease_id": "...", "domain_id": "...", "ip": "192.0.2.200", "prefix_len": 32, "mode": "l3_sinkhole_route", "interface": "eth0", "expires_at": 1797052500}]}`。
  - Linux Agent 本机 L3 接收路由：在 `RT_TABLE_LOCAL`（`table local`，编号 `255`）中安装 `RTN_LOCAL` 路由并标记 `proto 190`，无需额外 `ip rule`，确保内核 `inet_addr_type_dev_table()` 对外发 `SYN-ACK` / UDP 回包源地址校验通过；清理及 `agent-guard` 崩溃回收严格按 `rtm_table == 255 && rtm_protocol == 190 && rtm_type == RTN_LOCAL` 过滤（并兼容回收旧版 `table 190` / `rule 19000`），绝不触碰 `RTPROT_KERNEL` 系统路由。上游 `linux_pbr` 路由器仍使用独立自定义路由表（默认 `58900`）经 `via <next_hop_ip>` 转发至目标 Agent。
  - 回执与让位：`status` 取值 `active` | `conflict_yielded` | `error` | `stopped`；二层冲突让位同时上报 `darkip.conflict_yielded` 事件。
- **统一事件溯源投影（保持 ClickHouse v2 表结构与旧版 `events` 零破坏）**：
  - 事件入库标准标签：`waf-traction`、`darkip-migration`、`domain:<domain_id>`。
  - `payload.provenance` 标准字段：`ingress_mode`（`direct` | `waf_traction` | `darkip_migration`）、`domain_id`、`verified_by`（`hmac` | `cidr` | `proxy_protocol`）、`proxy_peer_ip`、`waf_id`、`traction_rule_id`、`lease_id`、`darkip_mode`、`migrated_ip`、`original_host`、`original_uri`。
  - `GET /api/v1/events` 与 `GET /api/v1/events/:id` 视图顶层新增只读展示字段：
    ```json
    {
      "ingress_mode": "waf_traction",
      "network_domain_id": "00000000-0000-4000-8300-000000000001",
      "network_domain_name": "默认网络域",
      "provenance": {
        "ingress_mode": "waf_traction",
        "domain_id": "00000000-0000-4000-8300-000000000001",
        "verified_by": "hmac",
        "waf_id": "safeline-dmz",
        "traction_rule_id": "rule-sqli-01",
        "lease_id": "00000000-0000-4000-8400-000000000001",
        "original_host": "portal.example.invalid",
        "original_uri": "/login"
      }
    }
    ```
  - `GET /api/v1/events` 新增可选查询参数：`ingress_mode`（`direct` | `waf_traction` | `darkip_migration`）、`network_domain_id`（兼容别名 `domain_id`）。
  - `GET /api/v1/intel/sources` 每项新增可选计数：`waf_traction_count`、`darkip_count`。

---

## 2. 网络域与节点多网段接口（Capability A）

### 2.1 网络域管理
- `GET /api/v1/network-domains`（`viewer+`）：返回分页列表 `{"items": [NetworkDomain], "total": N, "page": 1, "page_size": 20}`。
- `GET /api/v1/network-domains/:id`（`viewer+`）：返回单个 `NetworkDomain`（`admin` 可见完整 `protected_addrs` 与 `known_active_addrs`，其他角色仅见 `protected_count` 与 `known_active_count`）。
- `POST /api/v1/network-domains`（`admin`） / `PUT /api/v1/network-domains/:id`（`admin`，需传 `revision`） / `DELETE /api/v1/network-domains/:id?revision=N`（`admin`，默认域或在用域返回 `409 DOMAIN_IN_USE`）：
  ```json
  {
    "id": "00000000-0000-4000-8300-000000000010",
    "slug": "dmz-vlan10",
    "name": "DMZ 业务区",
    "kind": "dmz",
    "vlan": 10,
    "vrf": "vrf-dmz",
    "cidrs": ["192.0.2.0/24"],
    "protected_addrs": ["192.0.2.1", "192.0.2.2/31"],
    "known_active_addrs": ["192.0.2.10", "192.0.2.20"],
    "protected_count": 3,
    "known_active_count": 2,
    "relay_meta": {
      "agent_public_url": "https://relay.example.invalid:8443",
      "proxy_url": "http://proxy.example.invalid:3128",
      "nat_egress_ips": ["198.51.100.10"]
    },
    "node_count": 2,
    "revision": 1,
    "created_at": "2026-12-21T00:00:00Z",
    "updated_at": "2026-12-21T00:00:00Z"
  }
  ```
- `POST /api/v1/network-domains/:id/known-assets:import`（`admin|operator`）：导入已知活跃资产 IP（请求 `{"addresses": ["192.0.2.10"], "mode": "merge"|"replace", "revision": 1}`，上限 4096 项，返回 `{"id": "...", "revision": 2, "added": 1, "total": 2}`）。

### 2.2 节点多网络绑定与域化覆盖核查
- `GET /api/v1/nodes` 与 `GET /api/v1/nodes/:id`：支持 `?network_domain_id=<id>`（兼容 `?domain_id=<id>`）；`nodeView` 新增：
  - `primary_domain_id`、`primary_domain_name`、`transport_mode`、`interfaces`（`[]NetworkInterface`）、`domain_bindings`（`[{"id", "domain_id", "domain_name", "interface_name", "bind_ips"}]`）
  - `dark_ip_revision`、`dark_ip_applied_revision`、`dark_ip_sync_status`（`synced|pending|error`）、`dark_ip_sync_error`、`dark_ip_synced_at`
- `POST /api/v1/nodes` 与 `PUT /api/v1/nodes/:id`：支持可选 `primary_domain_id`；`POST /api/v1/nodes/:id/install` 响应中的 `install_commands` 扩展为 `{"linux": "...", "darwin": "...", "windows": "...", "docker": "...", ...}`，并自动注入所属域 `relay_meta` 的代理/中继参数。
- `PUT /api/v1/nodes/:id/domains`（`admin|operator`）：显式设置多网卡域绑定 `{"primary_domain_id": "...", "bindings": [{"domain_id": "...", "interface_name": "eth1", "bind_ips": ["192.0.2.11"]}]}`。
- `GET|POST|PUT|DELETE /api/v1/operations/coverage-scopes`：输入与 `scopeSummary` 新增 `network_domain_id`（默认域自动回填）与只读 `network_domain_name`，支持 `?network_domain_id=<id>` 过滤；归属判定按 `(network_domain_id, ip)` 隔离，跨网络域重叠私网段不再误报 `ambiguous`。

---

## 3. 流量牵引与欺骗联动接口（Capabilities B & C）

### 3.1 概览与投递回执
- `GET /api/v1/steering/summary`（`viewer+`）：返回顶部统计卡片数据：
  ```json
  {
    "network_domains": 2,
    "traction": {
      "enabled_connectors": 1,
      "kill_switch_connectors": 0,
      "enabled_policies": 2,
      "active_leases": 3
    },
    "dark_ip": {
      "enabled_devices": 1,
      "candidate_leases": 1,
      "active_leases": 4,
      "conflict_yielded_leases": 0
    },
    "deliveries": {
      "pending": 0,
      "failed": 0
    },
    "observed_at": "2026-12-21T04:00:00Z"
  }
  ```
- `GET /api/v1/steering/deliveries`（`viewer+`，支持 `?connector_type=traction|netdevice&status=...&lease_id=...`）与 `POST /api/v1/steering/deliveries/:id/retry`（`admin|operator`）。

### 3.2 WAF 牵引（Capability B）
- **连接器（`TractionConnector`）**：
  - `GET /api/v1/steering/traction/connectors`（`viewer+`）
  - `POST /api/v1/steering/traction/connectors`（`admin`，首次创建一次性返回明文 `pull_token`、`inbound_secret`、`agent_hmac_secret`）
  - `PUT /api/v1/steering/traction/connectors/:id`（`admin`，需传 `revision`，密钥留空或 `"********"` 保留原值）
  - `DELETE /api/v1/steering/traction/connectors/:id?revision=N`（`admin`）
  - `POST /api/v1/steering/traction/connectors/:id/rotate-secrets`（`admin`，一次性返回新密钥并递增目标节点 `pot_revision`）
  - `POST /api/v1/steering/traction/connectors/:id/test`（`admin`，测试 Push Webhook 签名连通性）
  - `GET /api/v1/steering/traction/connectors/:id/snippets`（`admin|operator`，返回 `{"openresty_lua": "...", "nginx_map": "...", "safeline": "...", "envoy": "...", "feed_url": "...", "trigger_url": "..."}`）
  - 连接器 JSON 字段：`id`、`name`、`network_domain_id`、`network_domain_name`、`kind`（`openresty|nginx|safeline|envoy|generic_waf`）、`sync_mode`（`pull|push|dual`）、`enabled`、`trusted_proxy_cidrs`、`require_signature`、`target_pot_id`、`target_upstream`、`config`（脱敏后 `{"push_url": "********", "inbound_secret": "********", "agent_hmac_secret": "********"}`）、`feed_revision`、`kill_switch`、`last_pull_at`、`last_pull_ip`、`revision`、`created_at`、`updated_at`。
- **牵引策略（`TractionPolicy`）**：
  - `GET /api/v1/steering/traction/policies`（`viewer+`）
  - `POST /api/v1/steering/traction/policies`（`admin`） / `PUT /api/v1/steering/traction/policies/:id`（`admin`） / `DELETE /api/v1/steering/traction/policies/:id?revision=N`（`admin`）
  - 策略 JSON 字段：`id`、`name`、`enabled`、`network_domain_id`、`connector_id`、`trigger_source`（`waf_webhook|internal_detection|both`）、`match_conditions`（`{"min_severity": "high", "event_types": ["web.*"], "rule_keys": [], "threshold": 1, "window_seconds": 60, "waf_attack_types": []}`）、`target_pot_id`、`target_upstream`、`ttl_seconds`、`revision`。
- **牵引租约与紧急熔断（`TractionLease`）**：
  - `GET /api/v1/steering/traction/leases`（`viewer+`，支持 `?network_domain_id=...&status=active|expired|revoked&attacker_ip=...`）
  - `POST /api/v1/steering/traction/leases`（`admin|operator`，手动创建/续期租约；命中受保护 IP 返回 `409 PROTECTED_ADDRESS`）
  - `POST /api/v1/steering/traction/leases/:id/revoke`（`admin|operator`，请求 `{"reason": "..."}`，立即吊销并触发 Push 撤回 / Pull 版本递增）
  - `POST /api/v1/steering/traction/kill-switch`（`admin|operator`，请求 `{"connector_id": "...", "network_domain_id": "...", "kill_switch": true, "revoke_active": true, "reason": "..."}`）
  - 租约 JSON 字段：`id`、`network_domain_id`、`network_domain_name`、`attacker_ip`、`policy_id`、`connector_id`、`target_pot_id`、`target_upstream`、`source_waf`、`trigger_event_id`、`reason`、`status`（`active|expired|revoked`）、`ttl_seconds`、`expires_at`、`hit_count`、`last_hit_at`、`revoked_by`、`revoked_at`、`revoke_reason`、`revision`、`created_at`。
- **外部 WAF 接入端点（独立鉴权）**：
  - `POST /api/v1/integrations/waf/:connector_id/trigger`：校验 `X-Honeynet-Timestamp`（±300 秒）、`Idempotency-Key`、`X-Honeynet-Signature: sha256=...`，请求 `{"attacker_ip": "198.51.100.24", "attack_type": "sqli", "rule_id": "rule-01", "original_host": "portal.example.invalid", "original_uri": "/login", "ttl_seconds": 3600, "reason": "..."}`。
  - `GET /api/v1/integrations/waf/:connector_id/feed?format=json|nginx_geo|nginx_map|openresty_lua|envoy|safeline`：校验 `Authorization: Bearer <pull_token>`，支持 `If-None-Match` -> `304`，开启 `kill_switch` 时立即返回空牵引集与响应头 `X-Honeynet-Kill-Switch: 1`。

### 3.3 网络设备联动与空闲 IP 迁移（Capability C）
- **网络设备配置（`NetworkDevice`）**：
  - `GET /api/v1/steering/dark-ip/devices`（`viewer+`）
  - `POST /api/v1/steering/dark-ip/devices`（`admin`） / `PUT /api/v1/steering/dark-ip/devices/:id`（`admin`） / `DELETE /api/v1/steering/dark-ip/devices/:id?revision=N`（`admin`）
  - `POST /api/v1/steering/dark-ip/devices/:id/test`（`admin`）
  - 设备 JSON 字段：`id`、`name`、`network_domain_id`、`network_domain_name`、`vendor`（`huawei_vrp|h3c_comware|cisco_ios_xe|vyos_frr|linux_pbr`）、`mode`（`l3_sinkhole_route|l3_pbr|l2_guarded_claim`）、`enabled`、`device_meta`（`{"vrf": "", "ingress_interface": "Vlanif10", "acl_id": "3900", "policy_name": "HONEYNET_PBR", "route_table_id": 58900, "rule_priority": 18900, "route_tag": 58900}`）、`connector_mode`（`manual|webhook`）、`config`（脱敏）、`revision`。
- **空闲 IP 候选计算（纯台账差集，零主动扫描）**：
  - `POST /api/v1/steering/dark-ip/candidates:preview`（`admin|operator`）：请求 `{"network_domain_id": "...", "cidr": "192.0.2.0/28"}`（单次上限 1024 个主机槽位），返回：
    ```json
    {
      "network_domain_id": "00000000-0000-4000-8300-000000000010",
      "cidr": "192.0.2.0/28",
      "candidates": ["192.0.2.3", "192.0.2.4"],
      "excluded": [
        {"ip": "192.0.2.1", "reason": "protected_address"},
        {"ip": "192.0.2.10", "reason": "known_active_asset"}
      ]
    }
    ```
- **空闲 IP 迁移租约、命令生成与执行回执（`DarkIPLease`）**：
  - `GET /api/v1/steering/dark-ip/leases`（`viewer+`，支持 `?network_domain_id=...&status=candidate|active|conflict_yielded|revoked|expired&target_node_id=...`）
  - `POST /api/v1/steering/dark-ip/leases`（`admin|operator`，请求 `{"network_domain_id": "...", "dark_ips": ["192.0.2.200"], "target_node_id": "...", "device_id": "...", "mode": "l3_sinkhole_route", "interface_name": "eth0", "ttl_seconds": 0}`；校验受保护 IP 与节点能力，推进 `dark_ip_revision` 并下发 `cmd.darkip.apply`）
  - `GET /api/v1/steering/dark-ip/leases/:id/commands`（`admin|operator`，支持 `?vendor=...` 预览全部 5 类设备语法，返回 `{"lease_id": "...", "vendor": "huawei_vrp", "apply_commands": "...", "rollback_commands": "...", "apply_digest": "...", "rollback_digest": "...", "protected_bypass_count": 3}`）
  - `POST /api/v1/steering/dark-ip/leases/:id/receipt`（`admin|operator`，请求 `{"action": "applied"|"rolled_back", "digest": "...", "note": "..."}`；校验摘要一致，不匹配返回 `409 DIGEST_MISMATCH`）
  - `POST /api/v1/steering/dark-ip/leases/:id/revoke`（`admin|operator`，请求 `{"reason": "..."}`，撤销节点黑洞/二层绑定并触发设备回滚通知）
  - 租约 JSON 字段：`id`、`network_domain_id`、`network_domain_name`、`dark_ip`、`device_id`、`target_node_id`、`target_node_name`、`next_hop_ip`、`interface_name`、`mode`、`status`（`candidate|active|conflict_yielded|revoked|expired`）、`expires_at`、`apply_digest`、`rollback_digest`、`node_applied_revision`、`node_sync_status`、`device_receipt_status`（`pending|applied|rollback_pending|rolled_back|error`）、`device_receipt_at`、`device_receipt_note`、`yield_reason`、`yielded_at`、`revision`、`created_at`。

---

## 4. 控制台实时 WebSocket 事件（`/api/v1/ws`）

- `domain.updated`：`{"id": "...", "revision": 2}`
- `steering.status`：`{"kind": "traction"|"dark_ip"|"delivery", "id": "...", "kill_switch": false}`
- `steering.lease`：`{"kind": "traction"|"dark_ip", "id": "...", "network_domain_id": "...", "status": "active"|"revoked"|"conflict_yielded"|"expired"}`
- `node.darkip`：`{"id": "<node_id>", "dark_ip_revision": 3, "dark_ip_applied_revision": 3, "dark_ip_sync_status": "synced", "dark_ip_sync_error": ""}`
