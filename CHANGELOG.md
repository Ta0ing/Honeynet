# 更新记录

## [v0.31.2](https://github.com/Ta0ing/Honeynet/releases/tag/v0.31.2) · 2026-12-22

本版修复真实 Chromium 全量审计（67 套 Web 服务 × 直连 `WebTemplateService` 与 `<iframe sandbox="allow-scripts">` 预览双模式）暴露的资源解析、字符集与沙箱兼容问题，修正控制台内置节点蜜罐访问地址与端口分配，模板资源包 `honeypot-templates-server/` 保持零改动。

### Web 模板资源解析与字符集（P0）

- `WebTemplateService` 同时尝试解码路径与原始转义路径（`r.URL.EscapedPath()`），磁盘目录名含字面 `%20` 的资源（`fw-topsec` `TOPSEC%20TOS%20Web%20User%20Interface_files/` 下 `aaa.png`、`exploerscss.js`、`menu.js`、`mozilla.css`）恢复 `200`；原始路径中的 `%00`、`%2f`、`%5c` 与 `..` 段一律拒绝。
- 查询型资源同时匹配原始、解码与方括号转义三种写法（`phpadmin` `get_scripts.js.php？scripts%5B%5D=...` 兼容 `scripts[]=` 请求）。
- 精确匹配全部落空后，按目录项逐段大小写不敏感回退（保留 `EvalSymlinks` 根目录约束与 `.req`/`.res`/`meta.json`/`WEB-INF`/`META-INF` 屏蔽），修复 Linux ext4 上 `oa` `Main/images/…`→`Main/Images/…`、`esxi` `virtualDiskPmem.png`→`virtualDiskPMem.png` 的 `404`。
- `config.json` 入口位于子目录时（`jumpserver` `core/auth/login/index.html`），未命中的请求依次回退至入口各级父目录，`../../jsi18n` 正确命中 `core/jsi18n`。
- `.res` 未声明 `Content-Type` 的文本类资源先校验 UTF-8 合法性（4 MiB 内全量、超出按符文对齐前缀），非法时输出 `charset=gb18030`，修复 `fw-topsec`、`oa`、`router-h3c`、`router-tplink` 的 GBK 中文乱码。

### 服务沙箱预览工作台（P0）

- 预览站点同步上述四项解析与字符集修复，并按资源虚拟目录解析 HTML 属性与 CSS `url()`/`@import` 中的 `./`、`../` 相对引用（钳制于模板根并保留查询串与片段），消除 `coremail`、`electric`、`iot-hikcam`、`joomla`、`oa-gov` 越出票据目录导致的 `403`。
- 防嵌套脚本中和补全 `self == top`/`top === window`（→ `true`）与 `!=`/`!==`（→ `false`）、`window.parent`、裸 `top.<属性>`/`parent.<属性>`（文件存在同名局部变量时跳过，忽略 `.top`、`.parent()` 与 `top.gif` 等资源名），修复 `phpadmin` 每秒约 70 次的无限重载及 `isport`、`router-ruijie`、`uniaccess-lr` 的沙箱越权。
- 沙箱垫片新增不透明源 `document.cookie` 内存 Cookie 罐，并接管 `setAttribute` 与 `<script>`/`<link>`/`<img>`/`<iframe>`/`<form>` 的 `src`/`href`/`action` 赋值（根路径加前缀、`../` 钳制），修复 `router-ikuai` 白屏与 10 套服务的 `SecurityError`。
- `resolveEventDomainID` 查询暗 IP 租约改用 `Limit(1).Find`，空表时不再每秒输出 GORM `record not found` 日志。

### 控制台访问地址与部署

- 移除遗留 Docker 端口映射表：内置节点蜜罐一律使用实际监听端口生成访问地址（`ac-sangfor` `:9222`、`ruoyi` `:9213`、`:80`、`:8080` 等），远程节点使用 `preferredNodeAddress`，并尊重 `config.bind`；`127.0.0.1`/`::1` 回环监听仅在本机控制台显示链接，其他情况在列表标注“仅本机回环”。
- 远程访问控制台时在内置节点创建 Web 蜜罐同样默认分配 `20000–20099` 空闲端口；服务管理页仅对可访问实例显示“打开”，部署时提交 `bind: 0.0.0.0`、按 200 条加载实例并在数据加载后刷新建议端口。
- 新增解析、字符集、相对路径钳制、防嵌套中和与真实沙箱 iframe（Cookie 罐、动态脚本、访问地址）回归测试，同步 `v0.31.2` 版本标识、三语首页与操作手册，重新采集控制台截图并构建全部 14 个平台发行包。

## [v0.31.1](https://github.com/Ta0ing/Honeynet/releases/tag/v0.31.1) · 2026-12-22

本版将 `honeypot-templates-server/services/` 下全部 67 套内置 Web 服务全面恢复为生产级实采多资源资产树（2,987 个真实 HTML / CSS / JS / 图像 / 字体 / `favicon.ico` / `.res` 文件），彻底移除诱捕端口上的合成 CSP / `X-Content-Type-Options` 头指纹与合成登录后工作台，升级多协议（`Form` / `JSON` / `Multipart` / `Basic` / `Bearer`）凭据提取联动 Server 端染色因果溯源，新增基于 HMAC-SHA256 短期票据的控制台多资源 `<iframe sandbox="allow-scripts">` 服务沙箱预览工作台，并同步刷新三语首页与全部 27 幅 `2880×1800` Retina 控制台全景截图。

### 67 套生产级实采多资源 Web 模板还原与资产安全卫检（P0）

- 完整还原全部 **67 套内置可用生产级 Web 服务资产目录**（共 2,987 个文件，`config.json` 保留 68 项契约含 `router-cmcc` 预留项），100% 保留真实产品 DOM 结构、多级 CSS/JS/字体/背景图与图形验证码静态子资源路径、`mmh3` 网站图标哈希及 `.res` 原始服务端响应头（含 `electric` 与 `isport` 真实 `302` 登录跳转路由、`sangfor-vpn` / `confluence` / `esxi` / `gitlab` / `synology-nas` 等 318 项 `_query.ext` 与 `？query` 版本化查询资源、以及 `esxi` 4.85 MB `main.js` 等大型 SPA 资源）。
- 实施零视觉改动安全净化：剔除全部 `.req` 原始抓取请求文件、`root/meta.json` 目标元数据及未公开的 `WEB-INF/`、`META-INF/` 目录；将 `sangfor-vpn/root/EasyConnectInstaller.exe` 替换为惰性 ASCII 填充字节（全库零 Win32 PE `MZ` 可执行文件）；清理第三方统计外联信标（`pv.sohu.com`、`zhugeio`、`rescdn.qqmail.com` 等）、硬编码目标私网/公网 IP 与 `saved from url=` 抓取注释。
- 升级 `scripts/lib/public-assets.py` 资产门禁：严格校验 68 项 `config.json`、阻断符号链接、`WEB-INF`/`META-INF`、`meta.json`、`.req`、PE `MZ` 魔数、单文件 `>= 10 MiB`、非相对路径 `.res` `Location`、遗留占位符与外部统计信标。

### 零合成头指纹还原、魔数 MIME 推断与多协议凭据捕获（P0）

- 移除诱捕监听端口上的合成 `Content-Security-Policy`（`script-src 'none'`）、合成 `X-Content-Type-Options`、内联告警改写及合成 Canary 登录后 HTML 工作台（`web_portal_workspace.go`），`WebTemplateService` 严格仅输出真实 `.res` 响应头、精确 `Content-Type` 与 `Content-Length`，并对 `.req`、`.res`、`meta.json`、`/WEB-INF/`、`/META-INF/` 强制返回 `404`。
- 升级二进制魔数优先的 `inferWebAssetContentType`（优先识别 PNG / JPEG / GIF / BMP / ICO / WebP 魔数，使 `fw-360/verify.html`、`ruoyi` 图像资源、`coremail/*.jsp` 与 `jumpserver` 验证码等非标准扩展名资源输出精确图像 MIME，同时覆盖 `.css.php`、`.js.php`、`js.jsp`、`js*.csp`、`.cgi`、`jsi18n` 与字体类型），将 HTTP `WriteTimeout` 提升至 `60s` 以稳定承载多 MB 级 SPA 静态包。
- 升级多协议凭据提取与自然失败响应：新增有界 `multipart/form-data` 解析（如 `routos`）、容错 `{...}` JSON 请求体解析（如 `sangfor-fcg`、`router-ikuai`）、`X-Auth-Token` 头提取及 `os_username`/`os_password`、`changeUserName`/`changePwd`、`login_name`/`login_pwd` 等字段别名；未匹配静态路由的 XHR/JSON 认证请求自然返回 `200 OK` JSON 认证失败载荷，标准浏览器 `<form method="post">` 回退返回原始登录页，捕获凭据经 mTLS 上报后 100% 联动 Server 端 `attributeCanaryOnIngest` 染色失陷源（Patient Zero）因果溯源。

### HMAC 票据隔离的多资源 `<iframe sandbox="allow-scripts">` 服务预览工作台（P1）

- 新增 `GET`/`HEAD`/`POST` `/api/v1/pot-services/:code/preview-site/:ticket/*filepath`，采用 10 分钟有效期、绑定服务标识的常量时间 HMAC-SHA256 签名票据（篡改、过期或跨服务复用均返回 `403`），支持无 `Authorization` 头的不透明沙箱源安全加载完整多级 CSS/JS/图片/字体子资源。
- 仅在控制台预览接口施加严格隔离头（`X-Frame-Options: SAMEORIGIN`、离线 `Content-Security-Policy` `connect-src 'self'`、剥离模板 `Set-Cookie`），自动将 HTML/CSS 根相对路径与 `.res` 跳转重写至票据前缀、中和 `window.top`/`parent.location` 防嵌套脚本并注入不透明源 `localStorage`/`history`/`fetch`/`XMLHttpRequest` 兼容垫片；同时为 `POST /api/v1/pot-services/:code/clone-template` 增加单文件 YAML 体积护栏（超限 SPA 返回 `400 TEMPLATE_TOO_LARGE_FOR_YAML`）。

### 文档与公开发行

- 同步更新简中（[README.md](README.md)）、繁中（[README.zh-TW.md](README.zh-TW.md)）与英文（[README.en.md](README.en.md)）旗舰首页及[操作手册](docs/guide.md)，重新采集全部 27 幅统一 `2880×1800`（`16:10 @2x`）Retina 控制台截图（含真实多资源渲染的 `service-preview.png`、`web-persona-portal.png` 与全套 `v0.31.1` 版本标识），并构建发布全部 14 个平台预编译发行包。

## [v0.31.0](https://github.com/Ta0ing/Honeynet/releases/tag/v0.31.0) · 2026-12-22

本版将全部 67 套内置静态 Web 占位资源全面升级为高拟真、零外链的交互式离线诱捕门户，打通「普通口令爆破原位回显留证 + 染色凭据（Canary Breadcrumb）登录会话放行只读工作台」闭环，新增控制台 `<iframe sandbox="">` 服务沙箱预览、一键派生自定义模板与双栏实时 YAML 模板工作台，并同步刷新三语首页与 27 幅 `2880×1800` Retina 控制台全景截图。

### 67 套高拟真离线 Web 诱捕门户与零外链资产卫检（P0）

- 重构 `honeypot-templates-server/services/` 下全部 67 套内置可用 Web 诱捕门户，覆盖政企协同与业务后台（`oa`、`oa-gov`、`oa-tongda`、`oa-yy`、`ruoyi`、`thinkphp`、`isport`）、安全设备与 SSL VPN（`sangfor-vpn`、`sangfor-fcg`、`ac-sangfor`、`edr-sangfor`、`fw-*`、`cisco-vpn`、`qzsec`、`uniaccess-lr`）、路由器与网络网管（`router-h3c`、`router-ruijie`、`router-ikuai`、`router-openwrt`、`router-tplink`、`router-aruba`、`routos`）以及中间件、容器运维、邮件、NAS、CMS 与物联网设备（`gitlab`、`jenkins`、`jira`、`confluence`、`jumpserver`、`kibana`、`phpadmin`、`portainer`、`tomcat`、`weblogic`、`websphere`、`webmin`、`synology-nas`、`nas-qnap`、`coremail`、`exchange`、`mailu`、`poste`、`zimbra`、`wordpress`、`zabbix`、`printer-dell`、`iot-hikcam`、`zhongke-kongzhi` 等）。
- 所有门户采用自包含 UTF-8 HTML5 + CSS3 + 内联 `<svg>` 矢量图形与本地化表单结构（保留 `isport` 302 跳转与查询路由、`phpadmin` 查询参数静态资源、`jumpserver` 深层登录路径、`intel-am` / `jspspy` 扩展名及 `router-cmcc` 预留目录契约），升级 `scripts/lib/public-assets.py` 构建卫检门禁，强制阻断一切外部 URL/协议、`//`、`<script>`、`<iframe>`、内联事件属性、外部 CSS `@import`/`url(...)` 及旧版占位文案。

### 染色凭据会话放行工作台与全产品表单字段提取（P0）

- `WebTemplateService` 默认注入严格离线 `Content-Security-Policy`（`default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'none'; form-action 'self'; frame-ancestors 'self'`）与 `X-Content-Type-Options: nosniff`，消除攻击载荷在管理或访问浏览器中触发反射型脚本执行的风险。
- 扩展 `extractHTTPAuth` 与 `TemplateHTTPService` 通用表单凭据字段提取器，100% 覆盖全部 67 套门户的产品原生字段名（如 `j_username`/`j_password`、`svpn_name`/`svpn_password`、`pma_username`/`pma_password`、`luci_username`/`luci_password`、`log`/`pwd`、`user`/`pass`、`name`/`password`、`email`、`operator` 等），并确保显式口令字段始终优先于双因素动态码 `token`。
- 打通 Web 诱捕认证双分支闭环：提交普通错误凭据时记录 `web.credential` 并原位渲染中/英文认证失败告警；当提交口令或令牌命中由 Server 经 mTLS 通道同步的 `canary_secret_hashes`（仅传 SHA-256 摘要，零明文落盘或传输）时，签发有界 `HttpOnly` 会话 Cookie（`hn_portal_sid`，上限 256 会话、15 分钟空闲过期，支持 `/logout` 吊销），渲染与门户品牌色、标题及语种一致的只读仿真管理工作台，并在事件中标记 `canary_portal_session: true` 联动失陷源因果图谱。

### 控制台服务沙箱预览、一键派生与双栏实时模板工作台（P1）

- 清理内置 Web 服务目录描述（自动迁移旧库遗留的目录名描述）并统一升级为 `中交互`；新增 `GET /api/v1/pot-services/:code/preview`（`viewer+`，自动跟随内部重定向并提取真实表单捕获字段）与 `POST /api/v1/pot-services/:code/clone-template`（`admin|operator`，一键派生保留原生捕获字段的多路由自定义 YAML 模板）。
- 升级控制台「服务管理」780px 详情抽屉（`<iframe sandbox="">` 零脚本隔离预览、「默认登录门户 / 认证失败回显」切换、捕获字段与暴露路由展示、一键派生跳转 `/templates?edit=<id>`）以及「自定义 Web 蜜罐」1040px 双栏 YAML 编辑器 + 实时沙箱路由预览工作台，并新增 Playwright 亮/暗双主题端到端冒烟门禁（`scripts/smoke-web-studio.mjs`）。

### 文档与公开发行

- 同步更新简中（[README.md](README.md)）、繁中（[README.zh-TW.md](README.zh-TW.md)）与英文（[README.en.md](README.en.md)）旗舰首页及[操作手册](docs/guide.md)，将统一 `2880×1800`（`16:10 @2x`）Retina 全景导览画廊扩展至 27 幅（新增内置 Web 服务沙箱预览抽屉、离线门户与染色会话放行工作台实景图，刷新双栏 YAML 实时沙箱模板工作台及全套 `v0.31.0` 版本角标），并发布全部 14 个平台预编译发行包。

## [v0.30.0](https://github.com/Ta0ing/Honeynet/releases/tag/v0.30.0) · 2026-12-21

本版围绕控制面模块化与契约防漂移、染色蜜饵失陷源因果溯源、主机人格反指纹与有界写时复制（CoW）状态沙箱、纯 Go RFC 4271 BGP-4 `/32` 黑洞引流对等体及全端口兜底探针展开演进，并升级三语旗舰首页与 25 幅 `2880×1800` Retina 全景截图画廊。

### 控制面模块化、染色蜜饵因果溯源与跨平台原生监控（P0）

- 将 `internal/httpapi/server.go` 从 3,238 行拆解为 361 行核心装配层与按职责解耦的领域模块，新增前端 `web/src/**` 与 Gin 注册路由零漂移契约门禁（`api_contract_test.go`）。
- 新增染色凭据信标与失陷源（Patient Zero）因果溯源引擎：支持 `env`、`ssh_config`、`kubeconfig`、`git_credentials`、`db_profile`、`rdp_profile` 六类高拟真凭据模板，服务端仅持久化 SHA-256 摘要并在创建时一次性展示明文；入库 `O(1)` 内存哈希匹配攻击认证凭据、HTTP `Authorization` / `X-API-Key` 头与 URL 令牌，自动还原 `失陷源节点 -> 蜜饵路径 -> 攻击跳板 IP -> 命中蜜罐` 因果图谱（`GET /api/v1/canary/graph`）、推送 `canary.triggered` 实时通知并生成 `critical` 级横向移动告警。
- 扩展纯 Go（`CGO_ENABLED=0`）跨平台原生文件蜜饵监控能力，在 Linux `inotify`（`decoy.monitor.inotify`）基础上新增 macOS BSD `kqueue`（`decoy.monitor.kqueue`）与 Windows Win32 `ReadDirectoryChangesW` 无锁共享句柄监控（`decoy.monitor.win32_fs`）。

### 主机人格反指纹、有界 CoW 状态沙箱与二阶段载荷库（P1）

- 内置 5 类一致性主机人格模板（`windows-domain-server`、`linux-app-node`、`k8s-worker-node`、`edge-gateway-appliance`、`industrial-plc-gateway`）与按 `(node_id, bind_ip)` 的跨协议反指纹一致性巡检（`GET /api/v1/personas/coherence`），支持预校验（Dry-Run）与原子化下发蜜罐及联动染色蜜饵。
- 支持蜜罐实例级 TLS 握手画像（`tls_profile`：`nginx-modern`、`iis-windows`、`tomcat-java`、`appliance-legacy`）、HTTP `server_header` 与符合 RFC 4253 的 `ssh_banner` 拟真配置。
- 新增按攻击源隔离、具备严格容量与空闲 TTL 上限的写时复制（`stateful_sandbox`）有界状态沙箱（覆盖 Redis、SSH、FTP、Telnet 与 HTTP 等交互场景），并在零执行、零外联前提下静态提取二阶段下载 URL、Base64/Hex 载荷、Cron / SSH 公钥持久化与 WebShell 样本，提供按 SHA-256 去重的二阶段载荷样本库（`GET /api/v1/events/artifacts`）。

### 纯 Go BGP-4 `/32` 黑洞引流与空闲 IP 全端口兜底（P2）

- 内置 100% 纯 Go RFC 4271 BGP-4 `/32` 黑洞引流对等体（`internal/steering/bgp`），支持 4 字节 ASN（Capability 65）、`LOCAL_PREF`、RFC 1997 `COMMUNITIES`（如 `65000:666`）及报文编码层强制 `/32` 单主机前缀硬锁；宣告前复核网络域受保护地址与已知活跃资产，在二层冲突让位（`conflict_yielded`）、租约撤销或紧急 `withdraw-all` 时立即发送 `Withdrawn Routes`，删除或停机时优雅发送 `NOTIFICATION Cease`。
- 新增空闲 IP 迁移可选全端口兜底握手（`catch_all_ports` / `catch_all_banner`，`darkip.catchall`），Linux 节点通过独立命名空间表 `inet honeynet_darkip_catchall` 仅将活跃租约空闲 IP 的未监听 TCP 端口 `TPROXY` 至本机兜底采集器完成握手与首包取证，消除未监听端口返回 TCP RST 的扫描暴露特征。

### 文档与公开发行

- 升级简中（[README.md](README.md)）、繁中（[README.zh-TW.md](README.zh-TW.md)）与英文（[README.en.md](README.en.md)）旗舰首页并扩展至 25 幅统一 `2880×1800`（`16:10 @2x`）Retina 控制台实景导览截图（新增染色因果溯源图谱、二阶段载荷样本库、主机人格编排与 BGP `/32` 动态宣告实景图），同步更新[操作手册](docs/guide.md)与 14 目标预编译发行归档包。

## [v0.29.0](https://github.com/Ta0ing/Honeynet/releases/tag/v0.29.0) · 2026-12-21

本版新增多平台节点数据面、多网络域隔离管理，以及 WAF 流量牵引与网络设备空闲 IP 迁移控制面，并更新三语首页、全景控制台截图与 14 目标预编译发行矩阵。

### 多平台节点与多网络域

- Agent 交付覆盖 Linux（`amd64`、`arm64`、`386`、`arm`、`loong64`）、macOS（`arm64`、`amd64`，`launchd` 守护与 `honeynet-agent-guard`）、Windows（`amd64`、`386`、`arm64`）与不可变容器运行时，支持 HTTP(S)/SOCKS5 出口代理、零密钥 TLS 1.3 mTLS 透传中继（`honeynet-agent relay`）及多网卡清单上报。
- 新增网络域（`flat`、`vlan`、`vrf`、`vpc`、`dmz`、`ot`）与多网卡域绑定管理，内置默认网络域保持单网段部署零配置兼容；按域隔离受保护关键地址、已知活跃资产（IP / CIDR 台账离线导入）及节点安装网关/代理参数。

### WAF 流量牵引与空闲 IP 迁移

- 支持 OpenResty、Nginx、雷池 SafeLine、Envoy 与通用 Webhook 的 WAF 牵引连接器、策略与租约管理，提供一次性密钥签发/轮换、Pull Feed `ETag`/`304` 增量同步及按连接器或网络域的紧急熔断（Kill-Switch）。
- Agent 蜜罐监听支持可信代理 CIDR 与 `X-Honeynet-Traction-Sig` HMAC-SHA256 `v1` 时间窗验签，入库前自动剥离签名头还原真实攻击源 IP，记录 `waf_traction` 流量来源并抑制重复牵引环路。
- 支持基于纯离线集合差集的零扫描候选空闲 IP 预览，生成华为 VRP、华三 Comware、思科 IOS-XE、VyOS / FRR 与 Linux `iproute2`/`nftables` 的三层黑洞路由及策略路由（PBR，含受保护地址优先旁路规则）命令与回滚命令，支持 SHA-256 摘要回执确认；Agent 侧通过纯 Go Netlink `RT_TABLE_LOCAL (proto 190)` + `IP_FREEBIND` 三层蜜洞终结流量（配套 `honeynet-agent-guard` 启动自愈清理），并在二层模式下遵循 RFC 5227 被动 ARP/NDP 冲突检测实现 `<50ms` 自动让位（`conflict_yielded`）。

### 文档与公开发行

- 重构简中（[README.md](README.md)）、繁中（[README.zh-TW.md](README.zh-TW.md)）与英文（[README.en.md](README.en.md)）旗舰首页与三维正交架构蓝图，新增 21 幅统一 `16:10 @2x`（`2880×1800`）Retina 隔离环境控制台导览截图并同步更新[操作手册](docs/guide.md)。
- 扩展公开发行预编译矩阵至 14 个官方归档包（4 个 Server 全量包：Linux `amd64`/`arm64`、Windows `amd64`/`386`；10 个独立 Pure-Go Agent 包：Linux `386`/`amd64`/`arm`/`arm64`/`loong64`、macOS Darwin `amd64`/`arm64`、Windows `386`/`amd64`/`arm64`），随附单包 `.sha256` 校验文件与汇总 `SHA256SUMS`。

## [v0.28.2](https://github.com/Ta0ing/Honeynet/releases/tag/v0.28.2) · 2026-12-20

本次运行时修复都在 Agent 端。已有节点需更新 Agent 才能生效。

- Agent 上报时遇到批内重复的事件 ID，会将重复 ID 的事件留到后续批次。处理回执时保留尚未上报的同 ID 事件。
- 如果写入死信后、更新待传队列前发生中断，重试时会核对已归档的完整事件，避免重复追加。ID 相同但内容不同的事件仍可分别归档。
- Agent 重启时保留待传事件中 JSON 数字的精度。若队列末尾有多余的非空白数据，读取仍会报错。
- Agent 停止监听时，等待已启动的关闭回调完成后再报告停止，降低 HTTP 服务立即重启时端口仍被占用的风险。
- 补充数据库回执写入失败、升级回滚中断等场景的回归测试，新增[隔离演示与排障](docs/isolated-demo.md)和[贡献指南](CONTRIBUTING.md)。

## [v0.28.1](https://github.com/Ta0ing/Honeynet/releases/tag/v0.28.1) · 2026-12-13

本版将此前发布分支的运营与交互功能合入主线，并更新公开发行内容。

### 运营与交互

- 从告警进入同一会话的[交互轨迹](docs/reviews/2026-12-12-honeynet-interactions.md)，核对 Web 状态页、中英文对话和 SSH、Telnet 只读模拟终端的响应来源、状态变化与回退原因。
- 节点心跳仅携带蜜罐交互模型的配置状态。实例编辑页与 Pi 简报区分未配置、配置异常、已配置及尚未核实，避免将过期或矛盾的报告算作可用。
- Linux Agent 支持[独立的本地模型](docs/reviews/2026-12-13-model.md)。可选服务只使用 Unix 套接字，超时、繁忙或结果不合法时使用本机模拟。AI 防御、自动分析、交互和原始报文外发仍默认关闭。
- 运维侧可跟进业务覆盖、节点健康、投递积压、配置回执和升级后的运行状态。Pi 可将待核实项加入跟进记录。

### 公开发行

- 更新[首页](README.md)、六张隔离环境截图、[操作手册](docs/guide.md)和[安全报告入口](SECURITY.md)。
- 用只读合成页面替换历史网页采集资源。保留 67 个可用静态服务标识，旧页面的外部跳转、下载与登录表单不随新版提供。原始请求、历史捕获、备份、情报库和模型权重均不进入发行包。
- 使用 Go 1.26.12 构建，更新 Go 与 npm 依赖。Linux CI 验证公开文件、脚本、安装器、Go 竞态和前端构建。Windows 分别验证 amd64 和 386 的安装、升级与回滚。

### 升级提示

先备份数据库和主机配置，按[升级验收步骤](docs/reviews/2026-12-12-production-ops.md)比对实例、回执与服务状态。使用源码运行时需自行设置数据库连接和 JWT 签名密钥，空库首次启动还需设置管理员口令。已有登录沿用原数据库记录。独立情报库、私有模型和自定义资源请单独保管。
