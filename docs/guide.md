# Honeynet 操作手册

适用于 v0.31.2。[返回首页](../README.md) · [v0.31.2 发行附件](https://github.com/Ta0ing/Honeynet/releases/tag/v0.31.2) · [版本变更](../CHANGELOG.md) · [安全政策](../SECURITY.md)

| 目标 | 从这里开始 |
| --- | --- |
| 用合成数据验证事件投递和回滚 | [隔离演示与排障](isolated-demo.md) · [贡献指南](../CONTRIBUTING.md) |
| 在空白主机上试运行 | [准备数据库](#准备数据库) → [Linux 单机试运行](../README.md#linux-单机试运行) 或 [Windows 安装](#windows-安装) → [证书与登录](#证书与登录) |
| 部署多节点环境 | [规划网络](#规划网络) → [网络域与多平台节点](#网络域与多平台节点) → [接入远程节点](#接入远程节点) |
| 部署交互与牵引 | [创建蜜罐](#创建蜜罐) → [流量牵引与空闲 IP 迁移](#流量牵引与空闲-ip-迁移) → [交互与探测防护](#交互与探测防护) |
| 调查告警和交接 | [值班排查](#值班排查) · [投递异常](#投递异常) · [Pi 运营简报](#pi-运营简报) · [通知与处置](#通知与处置) |
| 维护系统 | [配置 ClickHouse](#配置-clickhouse) · [检测与证据](#检测与证据) · [升级与恢复](#升级与恢复) · [开发与验证](#开发与验证) |

## 安装前的选择

Server 提供 Web 控制台、管理 API、事件接收和节点网关。Agent 在自己的主机上运行蜜罐、监控蜜饵并上传事件。本机内置节点与远程节点使用相同的程序和控制协议。安装 Agent 无需数据库或 Docker。

| 组件 | 可构建目标 | 交付内容 |
| --- | --- | --- |
| Server 全量包 | Linux amd64、arm64，Windows 386、amd64 | Server、控制台、规则、同机 Agent、Web 资源和 10 平台节点下载文件 |
| Server-only 包 | 同上 | 管理端、控制台、规则与安装资源，省略 Agent 和节点下载文件 |
| 独立 Agent 包 | Linux 386、amd64、arm、arm64、loong64，macOS amd64、arm64，Windows 386、amd64、arm64 | 节点程序、Web 资源和服务安装脚本，Linux 与 macOS 另含守护器 `honeynet-agent-guard` |

以[发行页](https://github.com/Ta0ing/Honeynet/releases/tag/v0.31.2)实际提供的附件为准。也可从对应源码构建。Linux 与 macOS 包为 `.tar.gz`，Windows 包为 `.zip`。校验文件名为完整包名追加 `.sha256`（发行页另附汇总 `SHA256SUMS`），校验失败时停止安装，重新核对版本、平台和下载来源。

### 准备数据库

所有部署都需要 MySQL 8。由数据库管理员创建专用库及账号，限定允许连接的主机和库范围。Server 首次启动和升级会自动建表及迁移结构，单纯的读写权限不足。可用以下语句创建空库。

```sql
CREATE DATABASE honeynet CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
```

连接串使用 Go MySQL 驱动格式。例如 `<用户>:<口令>@tcp(<数据库主机>:3306)/honeynet?charset=utf8mb4&parseTime=true`。替换所有尖括号占位符。通过受保护的输入或运行环境提供完整连接串，避免写入终端历史、构建日志和工单。

MySQL 保存账号、节点、实例、规则、告警、处置和系统设置。未启用 ClickHouse 时，MySQL 还保存事件。启用后，Server 将事件写入 ClickHouse，业务记录仍保存在 MySQL。

### 规划网络

| 用途 | 默认端口 | 规划要点 |
| --- | --- | --- |
| 控制台与管理 API | TCP 8080 | `--listen` 决定监听地址，`--public-url` 决定访问和下载地址。默认 HTTP，跨主机访问时请启用可信 HTTPS。 |
| 节点网关 | TCP 8443 | `--agent-listen` 决定监听地址，`--agent-public-url` 必须使用 HTTPS。Agent 主动连接，使用独立的 TLS 1.3 网关。 |
| 蜜罐服务 | 每个实例独立设置 | Agent 直接监听指定的 TCP 或 UDP 端口。选择已授权的地址，避开真实系统服务。 |
| ClickHouse | TCP 8123、9000 | 随包部署时两个端口只绑定回环地址，供管理端访问。 |

[首页示例](../README.md#linux-单机试运行)将两个管理端口都限制到 `127.0.0.1`，远程节点无法接入。分布式安装请提前选好管理网地址和证书名称。节点需要能访问下载地址和网关。控制台可经反向代理提供 HTTPS，网关仍独立验证节点身份。

IPv6 监听地址写作 `[::]:8443`，URL 写作 `https://[2001:db8::10]:8443`。实例的 `config.bind` 使用地址本身，例如 `::1`。通配地址可能覆盖多个接口，保存前检查实际监听范围。

### Linux 安装选项

全量包使用 systemd。正常启动与验收需要 curl，首页脚本另用 Bash、Python 3 和 `sha256sum`。安装器以 root 执行，Server 服务运行在 `honeynet` 低权限账号下。内置 Agent 默认以 root 运行，可绑定低端口。

- **单机试运行**时，按[首页命令](../README.md#linux-单机试运行)校验、解压、安装和验收。`--local-builtin` 只影响首次创建的五个实例。它们监听 `127.0.0.1` 上的 HTTP 18080、SSH 18022、Telnet 18023、MySQL 21306 和 Redis 24379。后续新建实例仍需自己选择绑定地址。
- 需要**单独部署管理端**时，在全量包安装命令中加 `--server-only`，保留下载资源并跳过本机 Agent。精简的 Server-only 包会自动跳过本机 Agent。若主机已有独立 Agent，请保留其服务与状态目录。
- **本机直接提供蜜罐**时，注意端口冲突。省略 `--local-builtin` 时，新建的五个实例使用原服务端口 80、22、23、3306 和 6379，默认绑定 `0.0.0.0`。同机 SSH、MySQL 等服务可能已占用这些端口。请先排查冲突及暴露范围。
- 默认部署 **ClickHouse 分析库**，需先启动 Docker Engine 并安装 Compose v2。使用 MySQL 兼容模式或自管分析库时加 `--skip-clickhouse`。此参数只跳过安装器的部署步骤，已有分析库配置仍会生效。
- 需要**分步安装**时，加 `--no-start` 可暂不启动应用服务，数据库准备与检查步骤仍可能运行。升级已有主机时还需按[升级与恢复](#升级与恢复)处理数据和服务状态。

以下是新建独立管理端的示例。在校验过的全量包目录运行，按提示输入 MySQL 连接串和管理网 IPv4 地址。示例保留默认 ClickHouse 部署，并允许该地址上的控制台和网关接入。应通过网络策略限制访问范围。

```bash
sudo bash -c '
  set -eu
  read -r -p "管理网 IPv4 " management_ip
  test -n "$management_ip"
  read -r -s -p "MySQL DSN " HONEYPOT_DATABASE_DSN
  echo
  export HONEYPOT_DATABASE_DSN
  exec ./scripts/install-server.sh --server-only --console-tls \
    --listen "$management_ip:8080" --public-url "https://$management_ip:8080" \
    --agent-listen "$management_ip:8443" --agent-public-url "https://$management_ip:8443"
'
```

| Linux 路径 | 作用 |
| --- | --- |
| `/opt/honeynet` | 管理端程序、控制台、规则、下载资源和内置 Agent 程序 |
| `/etc/honeynet/server.yaml` | 管理端配置，首次安装写入，升级时保留 |
| `/etc/honeynet/builtin-agent.json` | 本机内置节点配置，独立节点使用 `/etc/honeynet/agent.json` |
| `/var/lib/honeynet/pki` | 节点 CA、证书、升级签名材料和已签名的版本快照 |
| `/var/lib/honeynet-agent` | 节点身份、队列、监听配置版本和蜜饵状态 |

### 证书与登录

1. 使用 `--console-tls` 时，安装器默认采用 Honeynet CA 签发的控制台证书。通过受信任的管理通道核对 CA 指纹，只把 CA **公有证书** `/var/lib/honeynet/pki/ca.crt` 导入管理员浏览器或系统信任库。私钥保留在原主机。不要跳过证书校验。
2. 使用安装时指定的 HTTPS 地址访问控制台。Linux 交互式首装会显示自动生成的初始管理员口令，默认用户名为 `admin`。妥善保管首次安装的凭据。已有用户库不会因重新安装或修改初始化字段而重置口令。
3. 管理员在「设置 → 账号与系统」管理账号，按任务分配管理员、运营或只读角色。重置口令会撤销该账号的旧会话。先确认有独立的恢复方式，再按[登录轮换说明](reviews/2026-12-12-credentials.md)操作。
4. 在「蜜网 → 节点管理」确认配置、规则和心跳。单机验收通过后，可从本机浏览器打开 `http://127.0.0.1:18080/`，在「调查 → 攻击事件」核对测试访问。仅安装 Server 时，先接入节点再创建实例。

如果组织已提供控制台证书，在 `server` 下同时指定 `tls_cert_file` 和 `tls_key_file`，保持 `tls_enabled: true` 和对应的 HTTPS `public_url`。确保服务账号能读取文件，限制私钥访问权限，续期后重启 Server。节点网关和 HTTPS 蜜罐使用各自的证书，更新控制台证书不会替换它们。

### Windows 安装

以 Windows amd64 全量包为例。准备 MySQL 8，在管理员 PowerShell 中核对摘要后解压。通过受控环境为本次安装提供 `HONEYPOT_DATABASE_DSN`。命令使用回环地址，适用于全新单机环境。

```powershell
$archive = 'honeynet-server-0.31.2-windows-amd64.zip'
$expected = ((Get-Content -LiteralPath "$archive.sha256" -Raw).Trim() -split '\s+')[0]
if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ne $expected) {
    throw 'SHA-256 校验失败'
}
Expand-Archive -LiteralPath $archive -DestinationPath .
Set-Location -LiteralPath 'honeynet-server-0.31.2-windows-amd64'
.\scripts\install-server.ps1 -LocalBuiltin -ConsoleTLS `
    -Listen '127.0.0.1:8080' -PublicURL 'https://127.0.0.1:8080' `
    -AgentListen '127.0.0.1:8443' -AgentPublicURL 'https://127.0.0.1:8443'
Get-Service -Name HoneynetServer,HoneynetAgent
```

程序安装在 `%ProgramFiles%\Honeynet`，配置与 CA 公有证书分别位于 `%ProgramData%\Honeynet\server.yaml` 和 `%ProgramData%\Honeynet\pki\ca.crt`。可用 `-ValidateOnly` 检查安装计划，`-ServerOnly` 跳过本机 Agent。Windows 安装器不在本机部署 ClickHouse，需要时另配外部分析库。Linux 首装验收脚本依赖 systemd。

### 配置 ClickHouse

Server 默认从 `server.yaml` 同目录的 `analytics.yaml` 读取分析库设置。外部分析库可参考 `configs/analytics.example.yaml`。`HONEYPOT_ANALYTICS_CONFIG` 可指定配置文件，设置 `HONEYPOT_CLICKHOUSE_DSN` 会启用分析库。单独安装前先备份数据库和现有配置。

在 Linux 安装包根目录按需选择下列脚本。`install-clickhouse.sh` 已包含迁移与读写检查，单独的迁移和冒烟脚本用于后续维护。

| 操作 | 命令 |
| --- | --- |
| 部署随包引擎 | `sudo ./scripts/install-clickhouse.sh` |
| 应用表结构迁移 | `sudo ./scripts/migrate-clickhouse.sh` |
| 验证读写和聚合 | `sudo ./scripts/smoke-clickhouse.sh` |
| 核对本机 HTTP 服务 | `curl --fail http://127.0.0.1:8123/ping` |
| 移除容器与项目网络，保留数据卷和配置 | `sudo ./scripts/uninstall-clickhouse.sh` |

新配置在 Server 重启后读取。首次启用时会核对连接、表结构并迁移 MySQL 历史事件，迁移进度记录在 MySQL。请预留维护时间和磁盘空间。连接、校验或迁移失败会阻止 Server 正常启动。停用引擎前先规划事件数据的保留和读取方式，核对 `analytics.yaml` 及环境变量。卸载脚本不会将 ClickHouse 数据复制回 MySQL。

随包部署把 Compose 环境保存在 `/etc/honeynet/clickhouse.env`。安装后的 Linux 主机可用以下命令查看容器状态，必要时把末尾的 `ps` 换为 `logs --tail=100 clickhouse`。对外提交日志前先脱敏。

```bash
sudo docker compose --project-name honeynet-analytics \
  --env-file /etc/honeynet/clickhouse.env \
  -f /opt/honeynet/deploy/clickhouse/compose.yaml ps
```

## 接入远程节点

1. 确认管理端的控制台和网关地址从目标节点可达，名称与证书一致。使用私有 CA 的 HTTPS 控制台时，先为目标节点建立下载所需的信任。请勿复用首页的回环地址。
2. 管理员或运营人员在「蜜网 → 节点管理 → 增加节点」创建记录，选择「安装」查看对应平台命令（支持 Linux、macOS Darwin、Windows 与 Docker 容器）。在获授权的目标主机上执行。安装内容含注册材料，只交给该节点的管理员。
3. 核对目标 OS、架构、传输模式（直连、HTTP/SOCKS5 代理或中继）、多网卡信息、规则和实例配置，再展开查看最新业务健康、投递和服务。节点在线只说明连接状态，配置仍可能等待回执。
4. 在「地址」中确认访问链接使用的主地址。节点上报本机多网卡地址，Server 也记录网关连接来源。自动模式优先选公网候选，手动选择后，心跳只更新候选。NAT 出口地址未必能访问目标监听端口。

### 网络域与多平台节点

单网段部署默认使用「默认网络域」，控制台自动折叠网络域筛选器，保持界面精简。需要隔离办公网、DMZ、工控网或重叠私网段时，可在「蜜网 → 节点管理 → 网络域」或「蜜网 → 流量牵引 → 网络域与保护地址」新建网络域并配置：

- **网段与隔离标识**：填写 CIDR、VLAN 与 VRF。业务地址覆盖核查与多网卡绑定按 `(network_domain_id, ip)` 隔离，避免跨网段重复私网地址产生误判。
- **受保护地址与活跃资产台账**：`protected_addrs` 用于强制阻止 WAF 牵引与空闲 IP 迁移占用关键业务 IP；可通过 TXT/CSV/JSON 导入最多 4096 项已知活跃资产（`known-assets:import`），确保离线候选计算不主动扫描网段。
- **中继与代理参数**：配置网络域的 `agent_public_url` 与 `proxy_url` 后，生成节点安装命令时会自动注入中继/代理参数，支持隔离 DMZ/OT 节点接入。
- **多平台节点**：支持 Linux（amd64/arm64/386/arm/loong64）、macOS Darwin（amd64/arm64，launchd）与 Windows（amd64/arm64/386）；节点展开面板展示上报网卡清单与同步回执。

### 独立安装包

当目标主机无法从控制台下载文件时，在可联网的受控环境下载或构建独立包，传入目标机并校验。Linux 使用 `scripts/install-agent.sh`，macOS 使用 `scripts/install-agent-darwin.sh`，Windows 使用 `scripts/install-agent.ps1`。离线包免去在线下载，注册和持续上报仍需连接管理端。

Linux 安装器可从下列环境变量取得注册信息，变量只应在本次安装进程中提供。管理员在解压后的独立包目录以 root 运行 `./scripts/install-agent.sh`。不要在内置节点所在主机上重复安装独立 Agent。

| 变量 | 应填写的值 |
| --- | --- |
| `HONEYPOT_PUBLIC_URL` | 控制台访问地址 |
| `HONEYPOT_AGENT_PUBLIC_URL` | 节点 HTTPS 网关地址 |
| `HONEYPOT_CA_SHA256` | 从可信管理通道核实的节点 CA 指纹 |
| `HONEYPOT_NODE_ID` | 本次新增节点的 ID |
| `HONEYPOT_REGISTRATION_TOKEN` | 控制台为该节点签发的注册令牌 |

## 创建蜜罐

1. 进入「蜜网 → 蜜罐实例 → 创建蜜罐」，先选节点。Agent 在握手和心跳中上报 `pot.<服务代码>` 能力。若选项不可用，先检查节点版本、上线情况和资源目录。
2. 选择服务、监听地址与端口。单机验证可填 `127.0.0.1`。通过本机控制台给内置节点新增静态 Web 资源时，界面优先建议 20000–20099 范围内未分配的端口。保存前仍需排除其他程序占用。在「拟真与反指纹高级配置」中可按需指定 `tls_profile`（`nginx-modern`、`iis-windows`、`tomcat-java`、`appliance-legacy`）、`ssh_banner`、`server_header` 与 `stateful_sandbox`（有界写时复制状态沙箱）。
3. 可通过「主机画像编排」一键下发内置主机人格（Windows 域控、Linux 应用节点、K8s Worker、边界网关、工控 PLC 网关），并在「反指纹一致性巡检」核查跨协议指纹矛盾（例如同一节点混用 Windows IIS 与 Ubuntu OpenSSH）。
4. 启动实例，先看期望状态和实际状态，再看节点回执。停止、删除和修改关联模板也会推进配置版本。离线变更保持待同步，节点重连后接收最新完整清单。
5. 通过实例的实际绑定和端口核对访问，必要时核查路由、NAT 与安全策略。Web 资源的 HTTPS 证书由节点独立生成，请与管理端证书分开核验。

Agent 在状态目录的 `pot-revision.json` 保存节点 ID、已接收版本和清单摘要。相同版本可重试，旧版本或同版本不同内容会被拒绝。数据库恢复后要与节点状态比对，避免用旧目标覆盖新配置。

### 服务目录

v0.31.2 新装目录包含 111 个服务条目。静态 Web 配置共 68 项，其中 67 项有完整资源可供启动。加上 36 项原生服务，使用完整资源包的 Agent 可上报 103 项服务能力。实际选择以目标节点上报为准。下表列出原生服务和常见事件，供查询时对照。

| 服务 | 可观察的行为 | 事件示例 |
| --- | --- | --- |
| HTTP、HTTPS、自定义 Web 模板 | 页面访问、模板路由 | `web.request` |
| SSH、Telnet | 会话与模拟命令 | `ssh.session`、`telnet.command` |
| FTP、TFTP | 命令、传输请求与数据 | `ftp.command`、`tftp.request`、`tftp.data` |
| DNS、SNMP | 名称查询、设备管理请求 | `dns.query`、`snmp.request` |
| SMTP、SMTPS | 邮件命令、受限的邮件内容 | `smtp.command`、`smtp.message` |
| POP3、POP3S、IMAP、IMAPS | 邮箱协议命令 | `pop3.command`、`imap.command` |
| LDAP、LDAPS | 目录绑定和查找 | `ldap.bind`、`ldap.search` |
| SMB、RDP、VNC | 协议协商、远程桌面连接 | `smb.negotiate`、`rdp.connection`、`vnc.connection` |
| MySQL、PostgreSQL、MSSQL、Oracle TNS | 查询或连接协商 | `mysql.query`、`postgresql.query`、`mssql.prelogin`、`oracle.connect` |
| Redis、MongoDB、Memcached | 缓存与文档库命令 | `redis.command`、`mongodb.command`、`memcached.item` |
| Elasticsearch、ZooKeeper、Kafka | 请求、命令和连接 | `elasticsearch.request`、`zookeeper.command`、`kafka.request` |
| MQTT、CoAP、RTSP 摄像头 | 发布、订阅和设备请求 | `mqtt.publish`、`coap.request`、`rtsp.request` |
| Modbus TCP、S7comm、BACnet/IP | 工控协议请求和属性操作 | `modbus.request`、`s7.read`、`bacnet.read_property` |

HTTPS、SMTPS、IMAPS、POP3S 与 LDAPS 复用对应协议的事件类型。Agent 在状态目录维护节点级自签名证书，支持 TLS 1.2 和 1.3。证书有效期为 30 天，剩余 7 天时进入轮换期。证书管理不可用时，TLS 服务会拒绝启动。

### Web 资源与自定义模板

所有 67 套随包内置 Web 蜜罐服务均以生产级多资源静态站点目录运行（包含完整 HTML、CSS、JavaScript、字体、图形验证码及多路由页面），与真实业务系统严格隔离，并已剔除第三方统计外联、可执行载荷与采集痕迹。目录中的产品名称用于标识模拟场景，相关商标归各自权利人所有。

- **原始响应头还原与智能 MIME 推断**：诱捕监听端口仅输出 `.res` 元数据定义的真实响应头与状态码（不注入跨服务一致的合成 `Content-Security-Policy` 或 `X-Content-Type-Options` 指纹）。当 `.res` 未显式指定 `Content-Type` 时，引擎自动结合文件头魔数（精准还原扩展名为 `.html`/`.jsp` 或无扩展名的 PNG/JPEG/GIF/BMP/ICO 验证码）与内置确定性 Web 扩展名表推断 MIME，并对 `.req`、`.res`、`meta.json`、`/WEB-INF/` 与 `/META-INF/` 统一返回 `404`。
- **多协议凭据捕获与自然登录反馈**：Agent 自动解析 URL 查询参数、`application/x-www-form-urlencoded`、`multipart/form-data`、`application/json`（含原始 `{...}` 请求体）、HTTP Basic/Bearer、`X-API-Key` 与 `X-Auth-Token`，识别各类产品原生账户/口令字段别名（`username`/`j_username`/`svpn_name`/`pma_username`/`luci_username`/`os_username`/`changeUserName`/`login_name` 等，且显式口令字段优先于动态令牌 `token`）并输出 `web.request`（含 `auth_attempt`）与 `web.credential`。Server 端接收事件后直接通过 `attributeCanaryOnIngest` 完成染色信标（Canary Breadcrumb）Patient-Zero 失陷源溯源，无需向蜜罐节点下发凭据摘要或伪造会话工作台；对于未命中显式 `METHOD__` 静态路由的 XHR/JSON `POST` 请求返回结构化 JSON 认证失败响应，普通浏览器表单提交则自然回退至入口页面。
- **控制台多资源沙箱预览与一键派生**：在「蜜网 → 服务管理」打开任意内置 Web 服务详情抽屉，Server 会签发 10 分钟有效、绑定当前服务代码的路径前缀 HMAC-SHA256 票据（`/api/v1/pot-services/:code/preview-site/:ticket/*filepath`），通过独立不透明源 `<iframe sandbox="allow-scripts" referrerPolicy="no-referrer">` 与预览专用离线 CSP（`connect-src 'self'`、`X-Frame-Options: SAMEORIGIN`）完整加载多资源样式、字体、图片与脚本；中小型门户可点击「派生为自定义模板」一键生成多路由 YAML 并在「自定义 Web 蜜罐」双栏编辑器中实时预览（多 MB 级大型前端单页应用会提示直接作为内置服务部署运行）。

源码中的 `honeypot-templates-server/services` 对应全量包的 `templates/web/services`。Agent 检查目录与入口后才上报能力。资源寻址支持普通文件、用全角 `？` 表示查询串的文件名，以及 `METHOD__接口名/index.html`。同名 `.res` 可提供状态码及允许的响应头。

页面只读，来访请求仍会触发事件采集。自定义模板、旧节点保留的资源、历史事件和备份请分别检查。尤其要核对[敏感数据的展示策略](#规则与敏感数据)，避免把真实访问记录混入公开样本。

若只需要演示一个自定义页面，可在「蜜网 → Web 模板」新建以下 YAML，再在「蜜罐实例」选择自定义 Web 模板服务并关联它。

```yaml
name: sample-report
listen:
  port: 18081
pages:
  - path: /report
    method: GET
    response:
      status: 200
      body: "Sample report is queued."
```

模板按路径和方法精确匹配，`listen.port` 是默认端口说明，实际端口以实例为准。单份模板限 1 MiB、最多 128 条路由、单条响应正文不超过 512 KiB。解析器拒绝未知字段、重复路由和不安全的响应头。可用 `capture.fields` 选择获准记录的字段，`capture.event_type` 使用非保留的 `web.*` 名称。

模板更新会递增版本，并让 Agent 重建关联服务。仍被实例引用的模板不能删除。通过管理 API 修改实例时，先用 `GET /api/v1/pots/:id` 核对原设置。`PUT /api/v1/pots/:id` 提交 `config` 时须保留其他所需字段，省略整个 `config` 则沿用原值。

### 交互与探测防护

所有开关默认关闭。先升级管理端和 Agent，等节点上报相应能力，再按实例选择。配置字段使用 JSON 布尔值。下表的事件名由系统保留。

| 功能 | 支持的实例及前置条件 | 配置字段 | 事件 |
| --- | --- | --- | --- |
| AI 防御 | 通用 HTTP/HTTPS、自定义模板、静态 Web 资源 | `ai_defense` | `web.ai_defense` |
| [动态业务交互](reviews/2026-12-12-ai-interaction.md) | 通用 HTTP/HTTPS，先启用 AI 防御 | `ai_interaction` | `web.ai_interaction` |
| [中英文业务对话](reviews/2026-12-12-chat.md) | 同一实例已启用动态业务交互 | `ai_chat` | `web.ai_chat` |
| [模拟终端](reviews/2026-12-12-simulated-terminal.md) | SSH 或 Telnet，独立于 Web 开关 | `ai_terminal` | `terminal.ai_interaction` |

Agent 在本地观察模型接口、智能体发现、提示操纵及工具协议等**探测信号**。每个实例按连接来源 IP 分开计数。30 秒内第 3 次及后续匹配请求返回 HTTP 429。窗口内前两次观察和首次限流分别记录，后续限流不重复生成防护事件。NAT 或代理可能合并多个来源，信号也可能来自普通脚本。计数不能证明访问者身份或是否使用 AI。

**状态页** `/status` 与问答在同一浏览器会话里共享虚构的报表队列。模拟终端每条连接单独维护进度，不要求登录，不启动系统 Shell，也不读取真实业务文件。普通 Web 门户仍按现有策略取证。聊天问句、模拟终端输入和模型原文不会写入专用交互证据。

使用**可选模型**时，Agent 在本机识别意图，只向[蜜罐专用回环模型](reviews/2026-12-13-model.md)提供限定的意图、阶段与合成数据。未配置、配置无效、超时或结果不符合约束时，可继续本地模拟。帮助等固定回复直接在本机生成。配置专用模型不会自动开启实例交互。

在「调查 → 攻击事件」打开一条相关记录，进入「交互轨迹」。按会话查看最近 64 个步骤，逐项核对意图、响应来源、回退原因和关联告警。可参考[交互与复核说明](reviews/2026-12-12-honeynet-interactions.md)。

### 蜜饵与被动感知

- 在「蜜网 → 蜜饵管理」按节点选择**文件、凭据、网络或结构化凭据模板蜜饵**（支持 `env`、`ssh_config`、`kubeconfig`、`git_credentials`、`db_profile`、`rdp_profile`）。只使用合成标识，选用独立路径。Agent 保存自建文件的所有权清单与摘要。停用或删除时仅清理内容未变的自有文件，修改过的文件保留。网络蜜饵由 Server 被动匹配已上报的事件。
- **染色凭据与失陷源溯源（Canary Breadcrumbs）**：创建蜜饵时开启「启用染色凭据联动」或在「染色凭据与失陷溯源」标签页新建染色信标，Server 会生成高熵唯一凭据与可部署片段（仅创建时一次性展示明文）。攻击者携该凭据横向访问任一蜜罐时，系统自动标记 `染色蜜饵命中`（`canary-pivot`）并在事件详情与因果图谱中还原 `失陷源节点 -> 蜜饵路径 -> 攻击跳板 IP -> 目标蜜罐` 链路；二阶段载荷与外联 URL 均以只读静态摘要（`artifacts`）展示。
- **文件观测**取决于节点系统。Linux 通过 `inotify`、macOS 通过 `kqueue`、Windows 通过 `ReadDirectoryChanges`（无锁共享句柄）观察文件访问与变更。核查时区分等待同步、监控中、被动关联、已停止和部署失败。
- 管理员可在**云资产与身份标记**中登记合成标识、导入脱敏记录。匹配按事件 ID 去重，生成站内信息告警。功能默认停用，不连接云平台或身份系统。
- 启用**扫描感知**时，在「蜜网 → 节点管理 → 感知配置」选择网卡、协议、统计窗口、端口阈值、冷却时间与排除范围。Linux Agent 用 AF_PACKET 被动观察到达网卡的 TCP 初始 SYN 与 UDP 包，按来源和协议聚合，生成 `port.scan`。该功能默认关闭，需要 root 或 `CAP_NET_RAW`，不额外监听端口或改写防火墙。Windows 目前不支持。

### 流量牵引与空闲 IP 迁移

在「蜜网 → 流量牵引」统一管理 WAF 攻击牵引与空闲 IP 迁移：

- **WAF 牵引**：配置 OpenResty / Nginx / 雷池 SafeLine / Envoy 连接器后，在「接入代码」抽屉获取带签名头的配置片段与 Pull/Webhook 地址。Agent 在取证前先校验可信代理 CIDR 与 HMAC 时间戳签名，再把攻击者真实 IP、规则与原始目标归因为「WAF 牵引」，并在落盘前剥离签名头。若需立即旁路恢复直连，可使用「紧急熔断（Kill-Switch）」清空下发集合并吊销活跃租约。
- **空闲 IP 迁移与全端口兜底**：通过「候选空闲 IP 预览」按网段计算排除受保护地址与已知活跃资产后的安全候选集（零主动扫描）。支持 L3 黑洞路由、L3 策略路由（PBR）及二层冲突让位；Linux Agent 在本机 `table local`（`RT_TABLE_LOCAL=255`）写入 `proto 190` 本地接收路由以保证内核回包源地址校验与隔离清理，并可选开启 `全端口兜底握手（catch_all_ports）` 以消除未配置端口返回 TCP RST 的特征暴露。系统同时为上游华为 VRP、H3C Comware、Cisco IOS-XE、VyOS/FRR 与 Linux iproute2 PBR 路由器生成下发及回滚命令，提交执行回执时严格核对 SHA-256 命令摘要。
- **BGP `/32` 黑洞引流对等体**：在「空闲 IP 迁移 → BGP 动态宣告」配置 RFC 4271 纯 Go BGP-4 对等体（强制硬锁 `/32` 单主机路由粒度，宣告前自动校验受保护地址）。支持在线查看 `Established` 会话状态、Communities 与已宣告前缀计数，并可执行 `重新同步` 或紧急 `撤回全部路由`。
- **流量来源溯源**：在「调查 → 攻击事件」、事件详情抽屉、交互轨迹与「调查 → 攻击来源」中可按 `直连命中`、`WAF 牵引`、`空闲 IP 迁移` 与网络域筛选并核对归因校验依据。

## 值班排查

从「概览」开始，先确定时间范围，再进入相应列表。保留时间条件有助于区分当前异常和历史记录。

| 问题 | 建议操作 |
| --- | --- |
| 哪条告警要先看 | 在「待确认告警」筛选高危及紧急或已满一小时的记录。打开证据，查看触发事件与前后各 15 分钟的同来源事件。 |
| 哪些服务受影响 | 查看「事件分布」中的服务、实例和目标 IP 排名，点开同一时间窗口的事件。 |
| 同一来源触达了哪里 | 在「调查 → 攻击来源」选择近 24 小时或 7 天，通过「查看事件」保留时间范围和来源 IP。 |
| 哪些告警属于同一次调查 | 从「告警」查看关联告警，人工选择同来源、同服务、前后各 15 分钟内的 2 至 50 条记录建立事件档案。归档保留原告警状态。 |
| 节点是否真正提供服务 | 在「防护巡检 → 节点运行」核对配置、规则、运行观测和蜜饵。支持实时复核的在线节点可返回一次新观测，复核不下发配置或推进升级。 |
| 节点都健康，为什么地址覆盖不足 | 进入「业务地址覆盖」，逐一核对授权清单和明确绑定的地址。 |
| 处置后是否改善 | 在「我的跟进」主动建立基线。系统每 5 分钟复核，也可手动复核。范围变化或观测不足会单独提示。 |

### 业务地址覆盖

管理员登记 CIDR、授权 IP 和可选的 VLAN 标签。每份清单最多 256 个地址，支持粘贴或导入单列 UTF-8 CSV、TXT 文件。系统按明确列出的地址去重，不会展开整个 CIDR 或主动扫描。详见[业务地址核查规则](reviews/2026-12-12-coverage.md)。

节点运行核查以未吊销的纳管节点为分母。地址核查另按授权 IP 计算，要求地址唯一归属、匹配主地址、有运行实例明确绑定且节点观测有效。回环监听、通配监听、候选地址或归属冲突均不足以确认该业务 IP。没有授权清单时不计算地址覆盖率。外部是否可达仍需在授权范围内单独验证。

### 投递异常

在「蜜网 → 节点管理」展开节点，查看待上传条数和字节数、速率上限、确认延迟、连续失败及本次启动以来的拒收数。

| 现象 | 如何判断 |
| --- | --- |
| 待核实 | 连接断开、重连后缺少有效心跳、观测满 90 秒，或配置、规则、投递证据不完整。先核对连接和最近观测时间。 |
| 异常 | 监听、配置、规则、本地队列写入或节点自检明确失败。检查对应服务日志和磁盘。 |
| 承压 | 其他运行证据有效，但队列达到高水位或连续上传失败至少 3 次。区分连接异常和接收端处理变慢。 |
| 预计接近高水位 | 连续两个区间增长后才预测，最多前瞻 5 分钟。预测过期时等待新样本，高水位以实测为准。 |

Agent 每次只发送一个批次。每批最多 100 条，gzip 请求体最多 1 MiB，解压后的 JSON 数组最多 2 MiB。超过批次预算会拆分，速率从每秒 4 批起，在每秒 1 至 20 批之间调整。启用 ClickHouse 时，Server 在事件持久化并完成告警、IOC 等业务处理后才确认。

- 同一批中每个事件 ID 只出现一次。遇到重复 ID，Agent 从该条开始另发一批，按队列顺序分别等待回执。Server 仍按事件 ID 去重，同一节点重传已处理的 ID 不会新增事件。
- 临时故障或回执不全时保留未确认事件，随机退避重试，最长间隔 60 秒。某一批的确认不会移除后续批次中的同 ID 事件。
- 达到 8,000 条或 32 MiB 进入高水位。同时降到不超过 5,000 条和 16 MiB 才退出。达到 10,000 条后拒收新事件并保留旧队列。32 MiB 是压力阈值，仍需监控磁盘用量。
- 单条超限或被明确判定永久无效的事件，在写入状态目录下的 `dead-letter-events.jsonl` 并同步落盘后才移出队列。该文件含完整事件，请限制访问。若写入失败，先检查可用空间与目录权限。
- 若归档后移出队列前发生中断，Agent 重试隔离时会从死信文件回读同 ID 记录，核对完整事件。JSON 对象的字段顺序、拒收原因和拒收时间不影响匹配。同 ID、内容不同的永久拒收事件分别留存。请勿在 Agent 运行期间手动改写死信文件。

参考[节点健康和自适应上传](reviews/2026-12-12-adaptive-delivery.md)及[投递与配置回执](reviews/2026-12-12-delivery-readiness.md)。

### Pi 运营简报

管理员和运营人员在「概览」或「调查 → AI 研判」打开简报，选择「值班简报」「运行核查」或「投递排查」。本地快照无需启用模型。只有配置可用且点击「开始研判」时，Pi 才请求模型选择、排序只读主题。Server 校验主题、取证回执和结果，生成数字、建议及站内链接。

有至少一个设为运行且开启交互的实例时，含运行核查的简报会显示「AI 交互核查」。按三个问题阅读。

| 问题 | 统计依据 | 注意事项 |
| --- | --- | --- |
| 实例已部署吗 | 交互开关、当前配置回执、运行心跳与 Agent 能力 | 业务对话包含在动态业务交互中，两行不能相加。 |
| 节点报告了什么配置 | 蜜罐专用模型分为已配置、未配置、配置无效、未核实 | 按开启交互的实例计数。同节点的多个实例分别计数，问答与所属 Web 实例合计一次。旧节点缺少报告、状态冲突、心跳过期或节点离线都归入未核实。 |
| 过去 24 小时如何响应 | 全站交互事件中的模型、回退、本地固定、未知来源和探测记录 | 计数单位是事件。没有事件或统计不可用时无法判断。历史模型响应与当前配置都不能保证现在可用。 |

交互核查仅在本地展示。即使单事件分析允许转发原始请求，Pi 模型也只接收研判目标和所选主题的汇总计数。交互配置、响应来源、地址清单、节点身份和请求原文不进入 Pi 模型。

点击「加入跟进」会保存原快照的基线。交互跟进比较同一范围内的部署待核实数。专用模型配置不写入跟进基线，事件量变化也不会自动判为恢复。复核过程无需调用模型，最终由人记录结论。参阅[简报部署证据](reviews/2026-12-12-pi-honeynet.md)和[跟进机制](reviews/2026-12-12-operations-followup.md)。

### 通知与处置

管理员在「设置 → 账号与系统 → 告警通道」配置 SMTP、Syslog、通用 Webhook、企业微信、钉钉或飞书。仅向获授权的接收端发送测试。邮件支持 STARTTLS、隐式 TLS 和无 TLS，Syslog 支持 UDP、TCP 与 TLS。

规则的投递通道留空时，只广播给已启用的普通通道。SOAR 签名通知默认停用，启用后还需在规则中明确选择。如需保留普通通道，请一并勾选。参阅[签名与幂等约定](reviews/2026-12-12-soar.md)和[本地联测](reviews/2026-12-12-soar-integration.md)。

正式投递任务保存在 MySQL，失败后依次等待 5 秒、30 秒、2 分钟重试，每轮最多 4 次。服务重启后恢复未完成任务。管理员和运营人员可核对结果并重试。人工确认和通知送达分别记录，接收端的成功响应不会代替人工处置。

## 检测与证据

### 规则与敏感数据

管理端保留用于被动检测的 YARA 规则，发行包已移除旧版原始请求和响应模板示例。规则的来源和再分发要求见[第三方声明](../THIRD_PARTY_NOTICES.md#passive-detection-rules)。

Server 启动时导入 `detection.rules_dir` 的规则。Linux 原生安装目录为 `/opt/honeynet/rules/builtin`。随包规则库有 54 个规则块。能转换为跨端受限格式的规则可直接参与匹配，复杂表达式可能保留为待审核。自定义正则使用 Go RE2，规则不执行脚本或外部命令。

在「设置 → 检测规则」检查本地匹配、中心复核、节点目标版本和同步结果。Agent 上报初筛证据，Server 用统一规则复核后生成检测告警。中心和节点可启用不同规则集，核对同步时应以各自目标为准。使用管理 API 时保留十进制字符串 `revision_text`，避免 JavaScript 对纳秒修订号舍入。

普通事件可能包含 HTTP 原始请求、二进制正文和其他敏感字段。默认未启用事件脱敏。需要限制默认披露时，在 `server.yaml` 中配置以下内容，或设置 `HONEYPOT_REDACT_SENSITIVE_EVENTS=true`，重启后验证。

```yaml
security:
  redact_sensitive_events: true
```

启用后，列表、详情和实时推送按策略显示掩码、长度或摘要。管理员和运营人员可通过 `include_sensitive=true` 显式查看原文，系统记录读取审计。响应中的 `sensitive_redaction_enabled`、`evidence_redacted` 和 `sensitive_reveal_audited` 分别表示策略、当前结果和审计状态。展示脱敏不会删除已保存的原始事件，仍需控制数据库、日志及备份访问。

### 离线定位与威胁情报

- **IPIP 城市库需另行部署。** v0.31.2 安装包不含该数据库，构建也不会自动收录本地数据库。请先获得相应授权。首次安装可通过 Linux 的 `--ipip-db` 或 Windows 的 `-IPIPDBPath` 指定文件。在已有部署上，核对 Server 的 `geoip.ipip_db_path` 和 `geoip.language`，或使用 `HONEYPOT_IPIP_DB_PATH`、`HONEYPOT_IPIP_LANGUAGE`。已配置的数据库无法加载时 Server 会拒绝启动。
- 启用 **IPv4 / IPv6 情报**时，在 Server 的 `threat_intelligence` 配置段指定 `enabled` 和 `database_path`。事件可显示情报等级、网络类型和行为标签，历史记录读取时也会查询当前本地库。地址查询在本机完成，未命中不能证明地址安全。
- 需要**定时更新**时，在同一配置段指定 `download_url` 和 `update_interval`，默认周期为 24 小时。另用受保护的环境提供 `HONEYPOT_THREAT_INTEL_ARCHIVE_PASSWORD`。Linux 服务支持 `/etc/honeynet/threat-intelligence.env`。请勿把解压材料写入仓库或公开示例。少于 10 万条的数据库会标注覆盖有限。候选库记录降幅超过一半或导出时间发生倒退时保留原库。

### 区分三类模型

| 作用 | 配置位置与输入范围 |
| --- | --- |
| 通用 AI 研判 | Server 的 AI 设置，兼容 OpenAI Chat Completions。用于事件分析、来源画像与规则建议。默认 `ai.enabled: false`、`send_raw_packet: false`。启用前先核对数据范围和提供方。 |
| Pi 运营简报 | 可为管理端配置[独立本机 Pi](reviews/2026-12-12-pi-operations.md)。未指定专用 Pi 配置时可使用通用 AI 设置。专用配置无效时保留本地统计，不改投其他模型。 |
| 蜜罐交互 | 由运行实例的 Agent 单独配置[本机专用模型](reviews/2026-12-13-model.md)。与 Server 的通用 AI 和 Pi 设置分开。 |

AI 规则建议使用标注样本和只读工具。Server 保留隐藏评估集，候选需通过静态校验与回放。评估要求包括精准率至少 80%、召回率至少 60%、误报率至多 10%。达到阈值还需检查样本量和既有基线，审批与发布由人分别执行。模型不能直接写入线上规则。

### 账号与品牌

「设置 → 账号与系统」管理账号、告警通道和审计记录。管理员可在「设置 → 平台配置」更新名称、版本展示、品牌、联系信息和文档链接。Logo 支持不超过 2 MiB 的 PNG、JPEG 或 WebP。提交时发生版本冲突请刷新后重新核对。登录页会读取公开品牌信息，不应填写内部敏感数据。

## 升级与恢复

### 备份与迁移

1. 记录当前 Server 和 Agent 版本、已下发的配置版本、规则摘要、活跃任务及未确认队列。保留已校验的旧安装包。
2. 备份 MySQL、配置、PKI、已签名的发布快照、节点状态和必要的系统服务配置。使用 ClickHouse 时需另行备份分析库。备份中可能有私钥、凭据和事件正文，压缩与校验和都不提供加密。
3. 单机 Linux 全量安装、同机 MySQL 与内置 Agent 可参考[备份与隔离恢复](reviews/2026-12-12-backup.md)及[加密异机恢复](reviews/2026-12-12-offsite.md)。执行前核对脚本要求的本地数据库名、套接字、认证方式和可用空间。先验证独立恢复，再设置定时任务。
4. 已有数据库用新包里的 `scripts/check-migration.sh` 做只读预检，出现 `BLOCK` 时先处理原因。以下命令的 `<只读客户端配置>` 替换为已受保护的 MySQL 客户端配置文件路径。新建空库首次启动前没有业务表，只做启动后检查。

```bash
./scripts/check-migration.sh mysql --defaults-extra-file='<只读客户端配置>' honeynet
```

先升级管理端，沿用原来的安装模式，在新包目录运行 `sudo ./scripts/install-server.sh`，根据原环境保留 `--server-only`、`--skip-clickhouse` 等参数。已有 `server.yaml` 会保留，启动探测也使用已安装的地址和 TLS 选项。若部署方式与随包安装器不同，应先在隔离副本上验证。

Linux 安装器会备份现有程序、配置及相关服务状态。默认启动时，控制台和网关均须在 120 秒内通过健康探测，失败时安装器尝试恢复原文件和服务状态。**文件回滚不会撤销数据库迁移。** 升级成功后执行以下检查。未安装内置节点时，省略 Agent 服务名。

```bash
./scripts/check-migration.sh mysql-after --defaults-extra-file='<只读客户端配置>' honeynet
systemctl status honeynet-server honeynet-agent
sudo journalctl -u honeynet-server -u honeynet-agent --since '15 minutes ago'
```

使用 ClickHouse 时，另用 `scripts/check-migration.sh clickhouse` 配合只读客户端选项和库名核实分析库。参阅[迁移演练](reviews/2026-12-12-migration-rehearsal.md)。

### 单机首装与升级验收

`scripts/check-first-boot.py` 适用于 Linux 全量包、单一内置节点、回环 HTTPS、MySQL 兼容模式和默认关闭的 AI 功能。首页示例显式传入 `--console-port 8080`，脚本的默认控制台端口为 443。管理员口令通过交互提示输入。脚本核对版本、控制台、网关、数据库状态、服务稳定性、配置回执和两次心跳。

默认首装检查要求五个预设的回环实例。升级时若需比较现有实例，可在旧版本运行时用 `--capture <新摘要文件>` 保存基线，升级后用 `--baseline <同一摘要文件>` 比对。两次都要传入对应的 `--version` 和控制台端口。有独立本机 Pi 的升级场景可加 `--expect-local-pi`。多节点或启用分析库的环境应分别核实各服务、节点和事件读写。

### Agent 灰度升级

1. 管理员进入「设置 → Agent 升级 → 扫描并签名构建」。Server 对 `downloads` 下的各平台程序计算 SHA-256，用 Ed25519 签名清单并保存只读版本快照。保留 PKI 和关联快照，已用于发布任务的版本应使用新版本号重新构建。
2. 「新建灰度发布」按节点或组选择目标，系统去重并优先安排在线节点。先选少量 Linux 节点，设置每批数量和观察时间。Windows 使用离线安装流程，当前无法加入远程灰度任务。
3. Agent 验证签名，通过 mTLS 下载并核对长度与摘要。Linux 守护器监督新程序，重新核对监听、规则和队列。两次有效心跳至少相隔 30 秒。若新版本不能启动、提前退出或在两分钟内未就绪，守护器尝试恢复旧版本。
4. Server 另核对任务、版本、配置和规则摘要。当前波次全部就绪且观察期结束后才扩批。失败时后续波次暂停。检查原因和实际恢复版本，再决定继续或取消。详见[升级确认与回滚](reviews/2026-12-12-delivery-readiness.md)。

### 退回旧版本

低版本可能无法读取新的交互配置或跟进记录。退回 0.27 系列前，按[降级检查](reviews/2026-12-12-honeynet-interactions.md#升级和降级)先停止相关实例，再关闭所有实例上的 `ai_chat` 与 `ai_terminal`，包括原本已停止的实例。等节点确认当前版本。用新包的 `scripts/check-migration.sh mysql-rollback` 和相同只读连接参数核查。若仍有交互跟进记录，即使已结束也不能直接原地降级。保留记录，在隔离环境恢复升级前备份并核对增量。

## 开发与验证

从[源码仓库](https://github.com/Ta0ing/Honeynet)根目录执行以下命令。源码目录和发布包的内容不同。构建使用 Go 1.26.12、Node.js 22.19.0 或更新版本、npm、GNU Make 和 Python 3。发布打包脚本要求 Python 3.8 或更新版本，部分集成测试需要 Python 3.11。SQLite 测试需要 CGO 和 C 编译器。

### 本地运行

准备隔离的 MySQL 8 开发库。参考 `configs/server.example.yaml` 在仓库外准备本地配置，通过 `HONEYPOT_CONFIG` 指定路径。也可用受控环境提供 `HONEYPOT_DATABASE_DSN`、`HONEYPOT_JWT_SECRET` 和 `HONEYPOT_ADMIN_PASSWORD` 等运行参数。初次启动会迁移所选数据库并生成本地 PKI。请勿连接生产库或复用生产凭据。

```bash
npm --prefix web ci --ignore-scripts
make dev-server
```

另开终端运行 `make dev-web`。Vite 默认使用 5173，代理 API 和 WebSocket 到 `http://localhost:8080`。开发命令监听所有接口，仅限隔离网络。希望只监听本机时，可改用 `(cd web && ./node_modules/.bin/vite --host 127.0.0.1)`。后端也应相应设置 `HONEYPOT_ADDR` 和 `HONEYPOT_AGENT_ADDR`。若需由 Server 直接托管前端，先执行 `npm --prefix web run build`。

需要从开发控制台分发 Agent 时，执行 `make agents VERSION=0.31.2-dev` 生成 `downloads/` 下的各平台程序和模板包。已有隔离节点配置时，可使用 `make dev-agent` 读取 `./tmp/agent.json`。开发配置与节点状态应保留在版本管理之外。

### 构建发布包

正式构建 v0.31.2 时，应从已通过验证的最终 `master` 提交构建，显式指定 `VERSION=0.31.2`，并核对发布标签与构建使用同一提交（省略 `VERSION` 时默认生成 `0.31.2-dev` 开发包）。

```bash
make release-server VERSION=0.31.2 TARGET_OS=linux TARGET_ARCH=amd64
make release-server-only VERSION=0.31.2 TARGET_OS=linux TARGET_ARCH=amd64
make release-server VERSION=0.31.2 TARGET_OS=windows TARGET_ARCH=amd64
make release-agent VERSION=0.31.2 TARGET_OS=linux TARGET_ARCH=arm64
make release-agents VERSION=0.31.2
```

每条命令独立运行。全量 Linux amd64 包为 `dist/honeynet-server-0.31.2-linux-amd64.tar.gz`，摘要文件追加 `.sha256`。`release-agents` 构建全部 10 个节点目标。`make build` 仅构建当前平台的开发程序与前端，不能替代发行包。

### 测试选择

| 范围 | 命令 | 环境或关注点 |
| --- | --- | --- |
| 常规检查 | `make test` | 脚本、Go 单元测试和前端 TypeScript 检查 |
| 静态分析与竞态 | `go vet ./...`、`go test -race ./cmd/... ./internal/...` | 使用支持竞态检测的平台 |
| 发布与安装脚本 | `make test-release` | 检查打包内容、目标架构、校验文件与隔离安装用例 |
| 控制台 | `npm --prefix web run test:operations` | 构建前端，使用本机 Chrome 和隔离服务。可通过 `CHROME_CHANNEL` 选择可用通道 |
| 数据迁移与升级 | `./scripts/test-migration-rehearsal.sh`、`WITH_CLICKHOUSE=1 ./scripts/test-linux-upgrade.sh` | 需本机 Docker 和脚本指定的数据库镜像 |
| 节点覆盖与通知 | `make test-coverage`、`make test-soar` | 分别核对多节点隔离环境与本机签名通知 |
| 备份工具 | `make test-backup`、`make test-offsite` | 先核对各脚本所需工具和临时空间 |
| Windows | `make test-windows`、`make test-windows-cross` | 需要 PowerShell，交叉编译检查不能代替目标机的服务验收 |

`make smoke-pot-control` 会在指定运行环境创建、修改、启停并删除测试实例。只在专用的测试 Server 与 Agent 上执行。

### 源码导航

| 目录 | 职责 |
| --- | --- |
| `cmd/server`、`cmd/agent`、`cmd/agent-guard` | 管理端、节点端和 Linux / macOS 守护器入口 |
| `internal/httpapi`、`internal/store`、`internal/analytics` | 管理 API、权限、控制连接、业务存储与事件分析 |
| `internal/agent`、`internal/agentupdate`、`internal/nodepki` | 监听、蜜饵、感知、事件队列、节点升级与证书 |
| `internal/detection`、`internal/alerting`、`internal/ai` | 规则、告警投递与模型调用 |
| `internal/geoip`、`internal/threatintel`、`internal/webtemplate` | 地理归属、离线情报和自定义模板 |
| `web`、`configs`、`deploy`、`scripts` | React 控制台、样例配置、服务定义、安装与测试 |
| `honeypot-templates-server`、`cve-rules-decrypted/Yara` | 内置多资源 Web 诱捕模板与被动检测规则 |

## 许可与反馈

自有代码适用 [PolyForm Noncommercial License 1.0.0](../LICENSE)，第三方软件与资源遵循[各自的授权声明](../THIRD_PARTY_NOTICES.md)。一般问题可在 [GitHub Issues](https://github.com/Ta0ing/Honeynet/issues) 描述版本、平台、复现条件和脱敏结果。请按[安全政策](../SECURITY.md)私下报告潜在漏洞。
