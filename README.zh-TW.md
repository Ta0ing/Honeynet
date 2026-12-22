# Honeynet

[简体中文](README.md) · **繁體中文** · [English](README.en.md)

**Honeynet** 是面向 Linux、macOS (Darwin)、Windows 與容器環境的主動欺騙防禦與蜜網維運平台——透過多網路域隔離、L7/L3/L2 主動流量牽引與回執驅動的控制閉環，將分散的靜態誘捕升級為可證明、可回滾、零偽造歸因的企業級欺騙防線。

[發行版下載 (v0.31.2)](https://github.com/Ta0ing/Honeynet/releases/tag/v0.31.2) · [架構本質](#架構本質與三維平面) · [全景導覽 (27 圖)](#全景主控台導覽) · [安全不變量](#核心工程與安全不變量) · [全平台矩陣](#元件與全平台支援矩陣) · [Linux 試用](#linux-單機試用) · [操作手冊](docs/guide.md) · [更新紀錄](CHANGELOG.md)

> **合規與安全邊界**：僅限在自有或取得明確書面授權的網路中使用，並遵守 [PolyForm 非商業授權條款 1.0.0](LICENSE)。正式部署須嚴格隔離管理平面與誘捕平面；攻擊事件預設保留原始封包且不啟用顯示遮蔽，上線前請先檢視[存取權限與敏感資料遮蔽設定](docs/guide.md#规则与敏感数据)。

---

## 架構本質與三維平面

傳統靜態蜜罐受限於兩項結構性盲點：**被動等待**（仰賴攻擊者偶然掃中固定連接埠，卻放過針對業務閘道與暗網位址空間的試探）與**扁平網路歧義**（跨 VLAN / VRF / VPC / DMZ 的重疊私網位址導致資產歸屬失真，甚至潛藏誤綁正式環境 IP 的風險）。

Honeynet 從第一性原理出發，將欺騙防禦解耦為**三個正交平面**（詳見[多網路域與流量牽引控制契約](docs/reviews/2026-12-21-traffic-steering-and-domains.md)）：

1. **拓撲與多平台執行平面（Topology & Multi-Platform Runtime）**：以 `(network_domain, ip)` 二元組作為全域尋址基石，徹底消除跨 `flat` / `vlan` / `vrf` / `vpc` / `dmz` / `ot` 重疊私網衝突；`100% Pure-Go`（`CGO_ENABLED=0`）Agent 涵蓋 **10 種作業系統/架構**與不可變容器，承載 **67 套生產級實採多資源 Web 誘捕服務樹**（近 3,000 個真實 HTML / CSS / JS / 字型 / 圖形驗證碼 / `favicon.ico` / `.res` 檔案，零合成 CSP 指紋污染，完整保留真實 DOM、子資源路徑、`mmh3` 圖示雜湊與 `.res` 原始回應標頭，支援 `Form` / `JSON` / `Multipart` / `Basic` / `Bearer` 多協定憑證擷取並無縫聯動 Server 端染色溯源）及 36 項多協定原生蜜罐，原生支援 Linux `inotify`、macOS `kqueue` 與 Windows `ReadDirectoryChanges` 無鎖共用控制碼蜜餌監控、主機人格反指紋（`tls_profile` / `ssh_banner` / `stateful_sandbox` 有界 CoW 沙箱）、多網路卡域綁定、`HTTP/HTTPS/SOCKS5` 出口代理及零金鑰 L4 TCP / HTTP `CONNECT` TLS 1.3 mTLS 透傳中繼（`honeynet-agent relay`）。
2. **主動流量牽引平面（Unified Traffic Steering & BGP）**：統一 **L7 來源導向牽引**（聯動 OpenResty、Nginx、Envoy、雷池 SafeLine，憑藉「可信代理 CIDR + `X-Honeynet-Traction-Sig` HMAC-SHA256 時間窗驗簽」雙門禁達成零偽造來源溯源與一鍵緊急熔斷 Kill-Switch）與 **L3/L2 目的導向遷移及 BGP `/32` 動態宣告**（基於純離線清冊集合差集**零掃描**識別空閒 IP；內建 100% Pure-Go RFC 4271 BGP-4 `/32` 黑洞引流 Speaker 支援 `COMMUNITIES` 與秒級 `withdraw-all`；成對產生多廠牌 PBR 腳本並強制校驗 SHA-256 摘要回執；Agent 端透過純 Go Netlink `RT_TABLE_LOCAL`、`IP_FREEBIND`、可選 `darkip.catchall` 全連接埠兜底握手與 RFC 5227 `<50ms` 衝突禮讓終結流量）。
3. **高保真鑑識與控制論維運平面（Forensics & Receipt-Driven Ops）**：模組化控制面搭配自動化前後端路由零漂移契約門禁（`TestFrontendAPIRoutesMatchRegisteredServerContract`），以單調遞增 `revision` 對齊實測回執；內建 **HMAC 簽章票據隔離的多資源 `<iframe sandbox="allow-scripts">` 服務預覽工作台、一鍵派生與雙欄即時 YAML 範本工作台**，整合 **Server 端染色憑證失陷源因果圖譜（Canary Breadcrumb Patient-Zero Causal Graph）**與靜態唯讀**二階段載荷樣本庫（Artifact Vault）**；系統**預設無需大型語言模型即可完整運作**，可依執行個體開啟本機 Web 探測限流、[動態業務互動](docs/reviews/2026-12-12-ai-interaction.md)、[中英文對話](docs/reviews/2026-12-12-chat.md)與唯讀 [SSH/Telnet 模擬終端機](docs/reviews/2026-12-12-simulated-terminal.md)，全鏈路還原 `直連命中`、`WAF 牽引`、`空閒 IP 遷移` 與 `染色憑證橫向移動` 證據軌跡。

```mermaid
flowchart LR
  subgraph Steering["1. 主動流量牽引平面 (Unified Traffic Steering & BGP)"]
    Direct["直連探測與橫向連線"]
    WAF["L7 WAF 來源牽引 (OpenResty / Nginx / Envoy / SafeLine)"]
    Router["L3/L2 空閒 IP 遷移 · Pure-Go BGP-4 /32 黑洞宣告"]
  end

  subgraph Runtime["2. 拓撲與多平台執行平面 (Domain-Scoped Pure-Go Runtime)"]
    Verify["HMAC 雙門禁 · Netlink RT_TABLE_LOCAL · 全連接埠兜底 · RFC 5227 禮讓"]
    Pots["103 項蜜罐 · 67 套生產級實採 Web 資產樹 · 多協定憑證擷取 · CoW 沙箱"]
    Transport["直連 / HTTP(S) & SOCKS5 代理 / 零金鑰 TLS 1.3 mTLS 透傳中繼"]
  end

  subgraph Control["3. 高保真鑑識與控制論維運平面 (Forensics & Causal Ops)"]
    Gateway["mTLS 1.3 節點閘道 (:8443 SPIFFE 身分隔離)"]
    Engine["模組化控制閉環 (:8080 Revision 回執 · 失陷源因果圖譜 · 二階段樣本庫)"]
    Storage["雙儲存引擎 (MySQL 8 控制交易 + 選用 ClickHouse 事件分析)"]
  end

  Direct --> Pots
  WAF -->|"Trusted CIDR + HMAC-SHA256"| Verify
  Router -->|"受保護位址旁路 + /32 NLRI + 摘要回執"| Verify
  Verify --> Pots
  Pots --> Transport
  Transport <-->|"mTLS 1.3 (斷點續傳佇列 / 設定與信標同步)"| Gateway
  Gateway <--> Engine
  Engine <--> Storage
  Engine -.->|"ETag 增量 Feed / Webhook / 熔斷"| WAF
  Engine -.->|"離線差集候選 / BGP UPDATE / PBR 指令"| Router
```

---

## 全景主控台導覽

以下 27 幅 `16:10 @2x` 介面截圖皆取自隔離實驗環境（僅使用 RFC 5737 / RFC 3849 文件保留位址與去識別化實驗資料），完整呈現從流量編排、67 套生產級多資源 Web 誘捕入口與沙箱預覽工作台到染色因果溯源與值班交接的維運閉環。*（註：Web 主控台介面、操作手冊與安裝包內建文件統一使用簡體中文。）*

![Honeynet 主控台總覽](docs/screenshots/overview.png)
<sub>**全域維運總覽（`overview`）** — 一屏整合待確認高危警示、近 24 小時攻擊趨勢、多網路域牽引態勢、節點傳送健康與業務位址涵蓋範圍巡檢。</sub>

### 篇章一：主動流量牽引、BGP 黑洞與多網路域編排

| 流量牽引、BGP 與網路域控制面 | 接入程式碼、路由腳本、涵蓋核驗與節點健康 |
| --- | --- |
| ![WAF 攻擊流量牽引](docs/screenshots/steering-waf.png)<br><sub>**WAF 來源牽引工作台** — 依網路域管理 OpenResty / Nginx / Envoy / 雷池連接器、牽引策略、活躍租約與一鍵緊急熔斷（Kill-Switch）。</sub> | ![WAF 接入程式碼片段](docs/screenshots/steering-waf-snippets.png)<br><sub>**WAF 接入程式碼與驗簽範本** — 自動產生含 HMAC-SHA256 `v1` 時間窗簽章標頭、`ETag` 增量拉取與故障旁路邏輯的設定片段。</sub> |
| ![空閒 IP 遷移工作台](docs/screenshots/steering-darkip.png)<br><sub>**空閒 IP 目的導向遷移與全連接埠兜底** — 純離線集合差集預覽安全候選暗 IP，支援 `catch_all_ports` 全連接埠握手與節點 Netlink / L2 同步回執。</sub> | ![多廠牌 PBR 下發與回滾腳本](docs/screenshots/steering-pbr-commands.png)<br><sub>**多廠牌路由/PBR 腳本與摘要回執** — 成對產生華為 VRP、H3C Comware、Cisco IOS-XE、VyOS 與 Linux PBR 指令（前置受保護位址旁路）並核驗 SHA-256 回執。</sub> |
| ![BGP /32 黑洞引流對等體](docs/screenshots/steering-bgp.png)<br><sub>**Pure-Go RFC 4271 BGP-4 `/32` 黑洞宣告** — 即時觀測 `Established` 工作階段狀態、ASN 與 Communities (`65000:666`)、已宣告 `/32` 前綴計數及一鍵全量撤回。</sub> | ![多網路域與保護位址管理](docs/screenshots/network-domains.png)<br><sub>**多網路域與受保護位址清冊** — 依 `flat` / `vlan` / `vrf` / `vpc` / `dmz` / `ot` 隔離網段、受保護關鍵業務 IP、已知活躍資產與域級代理/中繼參數。</sub> |
| ![業務位址涵蓋範圍核查](docs/screenshots/coverage-scopes.png)<br><sub>**依域隔離的業務位址涵蓋核查** — 基於 `(network_domain, ip)` 比對授權清單、明確監聽綁定與有效心跳，消除重疊私網段歸屬歧義。</sub> | ![節點運作健康與佇列水位](docs/screenshots/agent-health.png)<br><sub>**多平台節點健康與自適應傳送** — 逐節點檢視多網路卡清單、設定與規則修訂號回執、待傳佇列水位、確認延遲與承壓趨勢預測。</sub> |

### 篇章二：主機人格編排、蜜罐矩陣與染色因果圖譜

| 節點接入、執行個體與染色蜜餌治理 | 能力矩陣、主機人格、因果圖譜與掃描感知 |
| --- | --- |
| ![跨平台節點接入精靈](docs/screenshots/node-onboarding.png)<br><sub>**跨平台節點一鍵接入** — 為 Linux、macOS (`launchd`)、Windows Service 與 Docker 容器產生一次性 mTLS 註冊指令，自動注入所屬域代理或中繼位址。</sub> | ![蜜罐服務能力矩陣](docs/screenshots/pots-matrix.png)<br><sub>**103 項蜜罐服務能力矩陣** — 涵蓋 Web、SSH/Telnet、資料庫、訊息佇列、郵件目錄及 Modbus/S7comm/BACnet 工控協定，即時對照節點回報能力。</sub> |
| ![蜜罐執行個體精細設定](docs/screenshots/instances.png)<br><sub>**蜜罐執行個體綁定與反指紋設定** — 精細指定網路卡位址、TLS 擬真畫像、SSH Banner 與 CoW 狀態化沙箱，即時核對期望狀態與節點回執。</sub> | ![主機人格編排與一致性巡檢](docs/screenshots/host-personas.png)<br><sub>**5 套主機人格與跨 OS 一致性巡檢** — 一鍵編排 Windows 網域、Linux 應用、K8s Worker、邊界閘道或工控 PLC 人格，自動識別混用指紋矛盾。</sub> |
| ![檔案與憑證蜜餌治理](docs/screenshots/decoys.png)<br><sub>**多平台檔案與結構化憑證蜜餌** — 原生跨平台無鎖監控 `env` / `ssh_config` / `kubeconfig` / `git_credentials` / `db_profile` / `rdp_profile`，停用時僅清理自有未修改檔案。</sub> | ![失陷源因果溯源圖譜](docs/screenshots/canary-causal-graph.png)<br><sub>**失陷源因果溯源圖譜（Patient Zero）** — 以唯一高熵染色憑證貫通 `失陷源節點 -> 蜜餌路徑 -> 攻擊跳板 IP -> 目標蜜罐` 完整橫向移動鏈條。</sub> |
| ![內建 Web 服務多資源沙箱預覽與一鍵派生](docs/screenshots/service-preview.png)<br><sub>**內建 Web 服務多資源沙箱預覽與一鍵派生** — 於 780px 抽屜內基於 HMAC 短期簽章票據與 `<iframe sandbox="allow-scripts">` 完整還原真實多資源入口樣式、腳本與路由，支援一鍵派生自訂 YAML 範本。</sub> | ![雙欄 YAML 即時沙箱範本工作台](docs/screenshots/templates.png)<br><sub>**雙欄 YAML 即時沙箱範本工作台** — 支援多路由（`GET /` / `POST /login`）邊改 YAML 邊於離線隔離沙箱即時預覽，儲存後經 mTLS 自動熱重載至關聯執行個體。</sub> |
| ![生產級高擬真多資源 Web 蜜罐入口](docs/screenshots/web-persona-portal.png)<br><sub>**67 套生產級多資源 Web 蜜罐入口** — 完整保留近 3,000 項真實 HTML / CSS / JS / 字型 / 驗證碼 / `favicon.ico` 與 `.res` 原始回應標頭，多協定（Form / JSON / Multipart / Basic / Bearer）憑證擷取聯動 Server 端染色溯源。</sub> | ![被動連接埠掃描感知](docs/screenshots/scan-awareness.png)<br><sub>**AF_PACKET 被動掃描感知** — 零額外連接埠佔用、零防火牆改寫，被動聚合到達網路卡的 TCP SYN / UDP 掃描行為並識別橫向探測峰值。</sub> |

### 篇章三：警示歸併、二階段樣本庫與互動重播

| 警示檔案、封包證據與工作階段軌跡 | 事件溯源流、二階段載荷樣本庫與來源畫像 |
| --- | --- |
| ![警示研判與事件檔案](docs/screenshots/alerts-incidents.png)<br><sub>**警示研判與調查檔案歸併** — 聚焦高危待確認警示與染色信標緊急警示，支援將關聯警示歸併為結構化調查檔案並追蹤 SOAR 外發狀態。</sub> | ![多維溯源攻擊事件流](docs/screenshots/attack-events.png)<br><sub>**全量攻擊事件與路徑溯源** — 支援依網路域、來源路徑（`直連命中` / `WAF 牽引` / `空閒 IP 遷移`）、染色命中標記與含載荷條件檢索過濾。</sub> |
| ![原始封包證據與歸因憑證](docs/screenshots/event-evidence.png)<br><sub>**高保真封包證據與驗簽歸因** — 完整呈現原始請求載荷、WAF 牽引 HMAC 驗簽憑證、原始目標 Host/URI、離線情資標籤與敏感原文查閱稽核。</sub> | ![染色溯源與二階段載荷樣本庫](docs/screenshots/artifact-vault.png)<br><sub>**染色歸因與二階段載荷樣本庫（Artifact Vault）** — 自動聚合去重 SHA-256 載荷摘要、擷取外連 URL 與唯讀靜態指令預覽，絕不自動執行或外連。</sub> |
| ![工作階段互動時間軸](docs/screenshots/interaction-timeline.png)<br><sub>**64 步工作階段互動重播軌跡** — 依工作階段還原 Web 狀態頁、中英文業務問答與唯讀 SSH/Telnet 模擬終端機的意圖識別、回應來源及本機回退原因。</sub> | ![攻擊來源聚合畫像](docs/screenshots/attack-sources.png)<br><sub>**攻擊來源畫像與跨服務軌跡** — 聚合同一攻擊來源在 24 小時 / 7 天內觸達的網路域、目標服務、WAF 牽引命中次數與空閒 IP 觸碰頻次。</sub> |

### 篇章四：值班交接簡報與即時態勢看板

| Pi 值班維運簡報與基線追蹤 | 即時安全態勢監控看板 |
| --- | --- |
| ![Pi 維運簡報與追蹤閉環](docs/screenshots/pi-review.png)<br><sub>**Pi 值班簡報與「我的追蹤」** — 無需大型語言模型即可產生本機值班快照，嚴格區分部署回執、模型設定與實際回應，支援一鍵鎖定基線持續複核復原進展。</sub> | ![即時安全態勢看板](docs/screenshots/monitor.png)<br><sub>**即時安全態勢監控看板** — 面向安全維運中心（SOC）呈現即時擷取速率、跨網路域攻擊熱度、高頻目標服務與節點連線健康矩陣。</sub> |

---

## 核心工程與安全不變量

Honeynet 將正式環境的安全邊界編碼為不可繞過的執行期不變量，杜絕欺騙設施反傷業務網路：

| 安全不變量 | 工程實作與故障閉鎖機制 |
| --- | --- |
| **受保護位址聯集閉鎖**<br>`Protected-IP Fail-Closed` | 自動取各網路域 `protected_addrs`、閘道、BGP 對等體及節點管理 IP 之聯集：WAF 牽引命中立即回傳 `HTTP 409 PROTECTED_ADDRESS`；BGP speaker 強制硬鎖 `/32` 並阻斷受保護位址；多廠牌 PBR 腳本前置最高優先級 `return/permit` 旁路；Agent 底層拒絕綁定或宣告任何受保護位址。 |
| **零未授權網段掃描與靜態載荷**<br>`Zero Scan & Static Artifacts` | 空閒 IP 候選推導與[業務位址涵蓋範圍核查](docs/reviews/2026-12-12-coverage.md)完全基於離線清冊集合差集；二階段載荷與外連 URL 全程純靜態解析提取，絕不在 Agent 或 Server 執行樣本或外連 URL。 |
| **雙門禁零偽造來源歸因**<br>`Two-Gate Zero-Spoofing` | 僅當「連線對端 IP 命中 `trusted_proxies` CIDR」**且**「`X-Honeynet-Traction-Sig` HMAC-SHA256 時間窗驗簽通過」時才採信 `waf_traction` 攻擊來源，並在寫入前剝離簽章標頭；任一校驗失敗立即降級為 `direct` 直連鑑識。 |
| **毫秒級衝突禮讓與崩潰自癒**<br>`<50ms Yield & Guard Heal` | L2 模式遵循 RFC 5227 被動監聽 ARP/NDP，偵測到真實主機位址宣告後 `<50ms` 內主動退讓並回報 `conflict_yielded`；`honeynet-agent-guard` 每次啟動前依 `RT_TABLE_LOCAL (255) + proto 190` 精確清掃異常斷電遺留的蜜洞路由，絕不觸碰核心系統路由。 |
| **零合成指紋監聽與票據沙箱預覽**<br>`Authentic Headers & Sandboxed Preview` | 誘捕連接埠嚴禁注入任何合成 CSP 或安全標頭，僅還原真實 `.res` 回應標頭與二進位魔數 MIME 並阻斷 `.req`/`.res`/`meta.json`/`WEB-INF`（`404`）；主控台預覽則透過服務級 HMAC-SHA256 短期票據、離線 CSP 與 `<iframe sandbox="allow-scripts">` 不透明來源隔離渲染。無任何雲端服務或模型即可完整運作，`ai.enabled: false`、`send_raw_packet: false` 預設關閉，[模擬終端機](docs/reviews/2026-12-12-simulated-terminal.md)與[本機專用模型](docs/reviews/2026-12-13-model.md)絕不執行宿主機指令。 |
| **雙連接埠 mTLS 1.3 與雙儲存**<br>`SPIFFE mTLS & Dual-Store` | 主控台（`:8080`）與節點閘道（`:8443`）實體分離；節點通訊強制 TLS 1.3 雙向驗證並校驗 `spiffe://honeynet/node/<id>` 憑證身分。MySQL 8 承載強一致控制交易與回執，選用 [ClickHouse](docs/guide.md#配置-clickhouse) 承載高吞吐事件分析。 |

---

## 元件與全平台支援矩陣

| 元件 | 適用場景與核心職責 | 支援作業系統與架構 |
| --- | --- | --- |
| **`honeynet-server`**<br>（完整套件 / `server-only` 套件） | 提供 Web 主控台、管理 API（`:8080`）、mTLS 1.3 節點閘道（`:8443`）、規則複核、流量牽引控制面、警示與 Pi 簡報。相依於 [MySQL 8](docs/guide.md#准备数据库)，選用 [ClickHouse](docs/guide.md#配置-clickhouse)。完整套件內含同機 Agent、67 套生產級 Web 範本資源樹與 10 平台節點分發檔。 | **Linux**：`amd64`、`arm64`（`.tar.gz`）<br>**Windows**：`amd64`、`386`（`.zip`） |
| **`honeynet-agent`**<br>（100% Pure-Go `CGO_ENABLED=0`） | 無需本機資料庫或 Docker。承載 103 項蜜罐服務、[蜜餌監控](docs/guide.md#蜜饵与被动感知)、AF_PACKET 掃描感知、WAF 雙門禁驗簽、Netlink / RFC 5227 空閒 IP 終結與斷點續傳事件佇列；Linux / macOS 搭配 `honeynet-agent-guard` 守護回滾與路由自癒。 | **Linux**：`amd64`、`arm64`、`386`、`arm` (ARMv7)、`loong64`（`systemd`）<br>**macOS (Darwin)**：`amd64`、`arm64`（`launchd`）<br>**Windows**：`amd64`、`arm64`、`386`（Windows Service）<br>**Docker**：不可變容器（[`deploy/docker/Dockerfile.agent`](deploy/docker/Dockerfile.agent)） |
| **`honeynet-agent relay`**<br>（零金鑰 mTLS 透傳中繼） | 由同一 `honeynet-agent` 執行檔直接提供。以無狀態 L4 TCP 或 HTTP `CONNECT` 透傳 TLS 1.3 mTLS 位元組流，**不持有任何私鑰或憑證、不卸載 TLS**，安全打通隔離 DMZ / VLAN / OT 網段至 Server `:8443` 閘道。 | 與 `honeynet-agent` 相同（涵蓋全部 **10 種原生 OS/架構**及 Docker 容器） |

> **預編譯發行版與原始碼建置說明（[`v0.31.2`](https://github.com/Ta0ing/Honeynet/releases/tag/v0.31.2)）**：
> - **官方預編譯發行包（GitHub Releases [`v0.31.2`](https://github.com/Ta0ing/Honeynet/releases/tag/v0.31.2)）**：涵蓋全部 **4 個 Server 完整套件**（Linux `amd64`/`arm64` `.tar.gz`、Windows `amd64`/`386` `.zip`）與全部 **10 個獨立 Pure-Go Agent 套件**（Linux `386`/`amd64`/`arm`/`arm64`/`loong64`、macOS Darwin `amd64`/`arm64`、Windows `386`/`amd64`/`arm64`），隨附同名 `.sha256` 摘要檔與彙總 `SHA256SUMS`。
> - **從原始碼建置**：亦可依下方[開發與驗證](#開發與驗證)透過 `make release-server VERSION=0.31.2 ...` 與 `make release-agents VERSION=0.31.2` 一鍵建置全套發行包；不可變容器節點可直接建置 [`deploy/docker/Dockerfile.agent`](deploy/docker/Dockerfile.agent)。

---

## 快速部署與維運閉環

若僅需在無系統服務環境下快速驗證事件傳送、佇列背壓與故障復原，可直接執行免安裝的[隔離示範與排障腳本](docs/isolated-demo.md)。既有環境升級請先閱讀[升級與復原](#升級與復原)。

### Linux 單機試用

**準備一台全新的 Linux `amd64` 隔離主機**（安裝程式將註冊 `systemd` 服務並初始化資料庫，內建 Agent 預設以 `root` 身分執行）：

- 確認主機具備 `systemd`、`sudo`、`bash`、`tar`、`sha256sum`、`curl` 與 `python3`（建議 3.11+，且 `curl` 與 Python 皆支援 TLS 1.3）。
- 在 MySQL 8 中[建立專用的空白資料庫](docs/guide.md#准备数据库)，授予應用程式帳號建立資料表與結構遷移權限。
- 從 [`v0.31.2` 發行頁](https://github.com/Ta0ing/Honeynet/releases/tag/v0.31.2)下載完整安裝包 `honeynet-server-0.31.2-linux-amd64.tar.gz` 及同名 `.sha256` 校驗檔至同一空目錄（亦可使用原始碼建置的同版本安裝包；勿使用 GitHub 自動產生的原始碼壓縮檔）。

以下範例略過 ClickHouse（無需 Docker），並將主控台、節點閘道及 5 個初始蜜罐全部限制在 `127.0.0.1` 迴路位址。跨主機分散式部署前請先閱讀[規劃網路](docs/guide.md#规划网络)。

**1. 驗證摘要、安裝服務並執行首次啟動檢查**（校驗失敗立即中止；請妥善保存終端機首次輸出的初始 `admin` 密碼）：

```bash
(
  set -eu
  archive=honeynet-server-0.31.2-linux-amd64.tar.gz
  sha256sum --check "$archive.sha256"
  tar -xzf "$archive"
  cd "${archive%.tar.gz}"
  sudo bash -c '
    set -eu
    read -r -s -p "MySQL DSN " HONEYPOT_DATABASE_DSN
    echo
    export HONEYPOT_DATABASE_DSN
    exec ./scripts/install-server.sh --local-builtin --skip-clickhouse \
      --console-tls --listen 127.0.0.1:8080 --public-url https://127.0.0.1:8080 \
      --agent-listen 127.0.0.1:8443 --agent-public-url https://127.0.0.1:8443
  '
  sudo python3 scripts/check-first-boot.py --version 0.31.2 --console-port 8080
)
```

**2. 驗證第一筆擷取事件**：當自檢輸出 `PASS` 後，依[憑證與登入說明](docs/guide.md#证书与登录)核對 CA 指紋並僅信任 `/var/lib/honeynet/pki/ca.crt` 公開憑證。登入 `https://127.0.0.1:8080`，隨後瀏覽本機初始 Web 蜜罐 `http://127.0.0.1:18080/`，即可在主控台「**调查 → 攻击事件**」中核對該次連線紀錄與回執狀態。

### 跨平台節點與複雜網路接入

在主控台「**蜜网 → 节点管理 → 增加节点**」建立節點後，系統會依目標平台與所屬[網路域](docs/guide.md#网络域与多平台节点)自動產生帶一次性註冊權杖與 CA 指紋鎖定的接入指令（詳見[接入遠端節點](docs/guide.md#接入远程节点)）：

- **Linux (`systemd`) / macOS (`launchd`) / Windows Service**：離線或獨立套件分別透過 `scripts/install-agent.sh`、`scripts/install-agent-darwin.sh`（註冊 `com.honeynet.agent` 系統守護行程與 `honeynet-agent-guard`）及系統管理員 PowerShell `scripts/install-agent.ps1` 完成憑證簽發與服務託管。
- **不可變 Docker 容器節點**：透過 [`deploy/docker/Dockerfile.agent`](deploy/docker/Dockerfile.agent) 建置映像檔，掛載 `/var/lib/honeynet-agent` 狀態磁碟區並以 `--disable-self-update` 執行，適配容器編排與唯讀根檔案系統。
- **網路域歸屬、出口代理與零金鑰 mTLS 中繼**：跨 VLAN / DMZ / OT 邊界接入時，可在邊界跳板機啟動無狀態透傳中繼，並讓隔離區 Agent 透過 `--domain` 與 `--proxy`（或域級 `agent_public_url`）安全回連：

```bash
# 在 DMZ 邊界跳板機啟動零金鑰 TLS 1.3 mTLS 透傳中繼（支援 auto / tcp / connect 模式與來源 CIDR 白名單）
honeynet-agent relay --listen 0.0.0.0:8443 --upstream 192.0.2.10:8443 --mode auto --allow-cidrs 198.51.100.0/24

# 隔離網段節點明確指定所屬網路域與 HTTP(S)/SOCKS5 代理完成首次註冊
honeynet-agent --config /etc/honeynet/agent.json \
  --server https://honeynet.example.invalid:8080 \
  --agent-url https://relay.example.invalid:8443 \
  --ca-sha256 "<CA_SHA256>" --node-id "<NODE_ID>" --registration-token "<TOKEN>" \
  --domain dmz-vlan10 --proxy socks5://198.51.100.2:1080
```

### Windows 安裝

在支援 TLS 1.3 的全新 Windows 主機上準備 MySQL 8，以系統管理員身分啟動 PowerShell。下載 `honeynet-server-0.31.2-windows-amd64.zip`（或原始碼建置套件）與對應的 `.zip.sha256`，先使用 `Get-FileHash -Algorithm SHA256` 驗證摘要無誤後再解壓縮。參照 [Windows 安裝手冊](docs/guide.md#windows-安装)核對安裝參數，單機試用保留迴路位址、`-ConsoleTLS` 與 `-LocalBuiltin` 參數執行 `.\scripts\install-server.ps1`。

### 升級與復原

1. **備份與遷移前檢查**：嚴格執行[備份與復原驗證](docs/guide.md#备份与迁移)，完整保留舊版安裝包、MySQL 資料、設定檔、PKI 私鑰與簽署快照及節點狀態目錄（啟用 ClickHouse 時需另行備份）。對既有資料庫執行 `scripts/check-migration.sh` 唯讀預檢，出現 `BLOCK` 時立即中止升級。
2. **先 Server 後 Agent 分步演進**：沿用原安裝參數先升級 Server，再更新各獨立節點。Linux 節點支援主控台 Ed25519 簽章驗證與 `agent-guard` [遠端分批升級](docs/guide.md#agent-灰度升级)；Windows 與 macOS 節點使用離線安裝包升級，容器節點直接滾動替換映像檔。
3. **回執核驗與降級邊界**：升級後逐一核對執行版本號、設定與牽引租約回執、偵測規則摘要及佇列排空速率。注意檔案級回滾不會撤銷已執行的資料庫結構遷移，退回舊版前須依[降級相容性說明](docs/guide.md#退回旧版本)核查。

### 開發與驗證

從儲存庫根目錄執行。建置相依於 Go `1.26.12`、Node.js `22.19.0+`、npm、Python `3.8+`（部分整合驗收腳本建議 `3.11+`）與 GNU Make；執行基於 SQLite 的單元測試需啟用 CGO 並備妥 C 編譯器。

```bash
npm --prefix web ci --ignore-scripts
make test
make release-server VERSION=0.31.2 TARGET_OS=linux TARGET_ARCH=amd64
make release-agents VERSION=0.31.2
```

建置產物與 `.sha256` 校驗檔輸出至 `dist/`。更多全鏈路回歸、交叉編譯與封裝驗證（如 `make test-agent-cross`、`make test-release`）請參閱[開發與驗證手冊](docs/guide.md#开发与验证)與[貢獻指南](CONTRIBUTING.md)。

---

## 授權與安全回饋

- **非商業授權與保留聲明**：Honeynet 自有程式碼採用 [PolyForm Noncommercial License 1.0.0](LICENSE) 授權，僅限非商業研究、教學實驗、公益機構、政府機構及條款明確允許的非商業用途。散布軟體副本或衍生作品時，必須附上完整授權條款或其官方網址，並原樣保留 `LICENSE` 中的 `Required Notice: Copyright 2026 Ta0ing` 聲明。第三方元件遵循[各自授權聲明](THIRD_PARTY_NOTICES.md)，再散布前須逐項確認[被動偵測規則](THIRD_PARTY_NOTICES.md#passive-detection-rules)的授權範圍。
- **資料安全與漏洞私密通報**：開啟介面顯示遮蔽不會抹除底層資料庫已持久化的原始請求。請嚴格限制資料庫、死信佇列、日誌與備份檔案的存取權限，切勿在宿主機執行擷取到的攻擊載荷或開啟可疑樣本。功能探討與一般問題歡迎提交 [GitHub Issue](https://github.com/Ta0ing/Honeynet/issues)；潛在安全漏洞請依[安全政策](SECURITY.md)私下通報，切勿在公開工單中附帶真實擷取事件、正式設定或認證資訊。
