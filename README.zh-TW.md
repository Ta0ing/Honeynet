# Honeynet

[简体中文](README.md) · **繁體中文** · [English](README.en.md)

**Honeynet** 是面向 Linux、macOS (Darwin)、Windows 與容器環境的主動欺騙防禦與蜜網維運平台——透過多網路域隔離、L7/L3/L2 主動流量牽引與邊緣零駐留 L4 投射、四級訊號自動收斂及回執驅動的控制閉環，將分散的靜態誘捕升級為可證明、可回滾、零偽造歸因的企業級欺騙防線。

[建置與發行 (v1.1.0)](CHANGELOG.md#110---2026-12-28) · [線上示範](#線上示範環境) · [架構本質](#架構本質與三維平面) · [全景導覽 (30 圖)](#全景主控台導覽) · [安全不變量](#核心工程與安全不變量) · [全平台矩陣](#元件與全平台支援矩陣) · [Linux 試用](#linux-單機試用) · [安裝指南](docs/软件安装指南.md) · [使用者手冊](docs/用户手册.md) · [產品白皮書](docs/产品白皮书.md) · [操作手冊](docs/guide.md) · [更新紀錄](CHANGELOG.md)

> **合規與安全邊界**：僅限在自有或取得明確書面授權的網路中使用，並遵守 [PolyForm 非商業授權條款 1.0.0](LICENSE)（**未經著作權人書面授權，禁止任何形式的商業使用**）。正式部署須嚴格隔離管理平面與誘捕平面；攻擊事件預設保留原始封包且不啟用顯示遮蔽，上線前請先檢視[存取權限與敏感資料遮蔽設定](docs/guide.md#规则mitre-v15-矩阵与敏感数据)。

---

## 線上示範環境

| 項目 | 值 |
| --- | --- |
| 存取網址 | [https://47.96.80.162/login](https://47.96.80.162/login)（已實機升級至 `v1.1.0`，Ubuntu 24.04.4 + MySQL 8.0.46） |
| 示範帳號 | `admin` |
| 示範密碼 | `72af62f5283bb6a94effe69b4e3be7fc565677a5989a3422` |
| 快速上手 | 登入後可檢視首頁 **上线准备清单（6 步）**、點擊頂欄 **`? 新手引导`** 啟動 **功能导览**，或按 **`⌘K` / `Ctrl+K`** 全域跳轉與直查 IP |

> **示範說明**：此環境僅供主控台功能評估與體驗，請勿接入正式資產或上傳敏感資料；示範資料可能定期重設，請勿變更密碼或干擾線上服務狀態。

---

## 架構本質與三維平面

傳統靜態蜜罐受限於兩項結構性盲點：**被動等待**（仰賴攻擊者偶然掃中固定連接埠，卻放過針對業務閘道與暗網位址空間的試探）與**扁平網路歧義**（跨 VLAN / VRF / VPC / DMZ 的重疊私網位址導致資產歸屬失真，甚至潛藏誤綁正式環境 IP 的風險）。

Honeynet 從第一性原理出發，將欺騙防禦解耦為**三個正交平面**（詳見[多網路域與流量牽引控制契約](docs/reviews/2026-12-21-traffic-steering-and-domains.md)）：

1. **拓撲與多平台執行平面（Topology & Multi-Platform Runtime）**：以 `(network_domain, ip)` 二元組作為全域尋址基石，徹底消除跨 `flat` / `vlan` / `vrf` / `vpc` / `dmz` / `ot` 重疊私網衝突；`100% Pure-Go`（`CGO_ENABLED=0`）Agent 涵蓋 **10 種作業系統/架構**與不可變容器，支援 `--role full|edge_lite|sandbox` 三態執行角色——`edge_lite` 在邊緣宿主硬關閉本機蜜罐與範本載入並透過 `AllThreadsSyscall` 永久剝離無關檔案權限（搭配 `honeynet-edge-agent.service`），經 SPIFFE mTLS 1.3 直連沙箱或 `:8443` 閘道橋接將原始 L4 位元組流無損投射至隔離 `sandbox` 節點（`edge_forward` 溯源且完整保留 TLS `JA3` / SSH `HASSH`）。完整包承載 **67 套生產級實採多資源 Web 誘捕服務樹**（近 3,000 個真實 HTML / CSS / JS / 字型 / 驗證碼 / `favicon.ico` / `.res` 檔案）、**22 項純 Go 雲原生 / 企業應用 / AI / SSL-VPN 高頻服務範本**（涵蓋 6 項雲原生 `k8s-apiserver`、`docker-registry`、`spring-actuator`、`nacos`、`xxl-job`、`minio-console` 與 16 項 Wave 7 新增 `ollama`/`vllm-gateway`/`dify`/`langflow`/`harbor`/`etcd`/`consul`/`vault`/`grafana`/`prometheus`/`rabbitmq`/`activemq`/`sonarqube`/`nexus`/`keycloak`/`fortigate-sslvpn`，內建結構化 `env_schema` 參數契約與 CVE `vulnerability_notes`）與 36 項基礎多協定/自訂範本蜜罐，共計 **125 項全可執行服務目錄條目**；提供 **6 套多蜜罐場景藍圖**（跨服務非衝突連接埠配置與跨蜜罐追蹤權杖自動聯動）與 **9 套一致性主機指紋設定**；新增純 Go 授權入口複製器（`WebBundle`，支援授權 URL 反 SSRF 擷取、`409 PROTECTED_ADDRESS` 閉鎖、`favicon` `mmh3` 雜湊與離線 `.har`/`.zip` 匯入，經 mTLS `.tar.zst` CAS 同步免重啟掛載）。SCP/SFTP/FTP/HTTP 上傳樣本支援 `<=256 KiB` 記憶體緩衝並自動溢寫受管 `0600` 暫存檔（硬上限 `<=16 MiB`），經去重串流上傳存入 Server 保險櫃；Agent 預設啟用追加式分段環形佇列（`--segmented-queue=true`，`4 MiB × 16 = 64 MiB`），並內建 L1–L3 合規被動人機與自動化掃描鑑別器（`ClientAssessment`）、跨平台無鎖誘餌監控及零金鑰 L4/CONNECT mTLS 透傳中繼（`honeynet-agent relay`）。
2. **主動流量牽引與封鎖回應平面（Unified Traffic Steering, BGP & Guarded Response）**：統一 **L7 來源導向牽引**（聯動 OpenResty、Nginx、Envoy、雷池 SafeLine，憑藉「可信代理 CIDR + `X-Honeynet-Traction-Sig` HMAC-SHA256 時間窗驗簽」雙門禁、`hn_tract_sid` 共用 NAT 工作階段黏滯欺騙與緊急熔斷 Kill-Switch）、**L3/L2 目的導向遷移及 BGP `/32` · IPv6 `/128` 動態宣告**（基於離線清冊與被動存活觀測差集**零掃描**識別空閒 IP；內建 Pure-Go RFC 4271 / RFC 4760 MP-BGP `/32` · `/128` Speaker，支援 `COMMUNITIES`、eBGP Multihop TTL、Linux `TCP_MD5SIG` 與秒級 `withdraw-all`；Agent 透過 Netlink `RT_TABLE_LOCAL`、`IP_FREEBIND`、`darkip.catchall` 全連接埠兜底、核心態 cBPF 掃描過濾及 RFC 5227 `<50ms` 衝突禮讓終結流量），以及**回執驅動的封鎖與回應（`response_leases` / `ResponsePolicy`）**（嚴格單主機 `/32` · `/128`、有限 TTL `60s..86400s` 與 `BuildProtectedSet` 雙端閉鎖，Linux 隔離表 `inet honeynet_guard_response` 首條豁免受保護集合並附帶核心原生 `timeout`、macOS `pf` 錨點及 `honeynet-agent-guard` 崩潰自癒；Windows WFP 目前為顯式存根，自動回落至上游 WAF/EDL；支援純 Go `AF_PACKET` cBPF 依攻擊來源有界 `Ring-PCAP` 擷取 `<=16 MiB` 存入保險櫃）。
3. **高保真鑑識、日誌降噪關聯與受控維運平面（Forensics, Correlation & Governed Ops）**：模組化控制面搭配 `TestFrontendAPIRoutesMatchRegisteredServerContract` 路由契約門禁、內建 **8 階段冪等交付帳本與強制升級前檢查/備份門禁（含 `vault/master.key`）**、`honeynet-server activate --node-ip` 現場無遷移 IP/PKI/CORS 重綁、MySQL 8 租約協調的無中介軟體多副本 HA 接縫（`server_instances`、`server_leases` 自退讓、`250ms` `server_command_outbox`、`console_broadcast_log`）及零相依原生 Prometheus **`/metrics`**（24 項指標族，附 `deploy/grafana/honeynet-overview.json` 看板與 `deploy/prometheus/honeynet-alerts.test.yml` 規則單元測試，受 `observability.metrics_token` / 迴路門禁保護）。攝取管線透過有界分段磁碟 WAL（`429 WAL_BACKPRESSURE`）與來源親和分片工作池驅動 **日誌降噪與關聯引擎（`Raw Event -> Alert -> 5 階 AttackEpisode -> 強錨點跨 IP AttackerDossier`）**，並內建 **報告管理中心（`/reports`）**（純 Go 產生 HTML / DOCX / PDF / XLSX，支援依網路域隔離、環比/同比漲跌 `deltas`、保留原則及經非 SOAR 警示通道定時推播去識別化摘要），內建 **85 條內嵌 Pure-Go 高訊號偵測規則**（14 個分類，邊界感知、零樸素誤報）與 **54 條 YARA 定義（46 個檔案，其中 53 條可移植生效）**、**MITRE ATT&CK v15 14 戰術 / 93 技術矩陣**（56 基礎技術 + 37 子技術，真實資料庫命中熱度）、**3 條有序殺傷鏈時序規則**（`24h`/`6h`/`48h`，跨空閒翻篇保持同 IP 檔案連續性）及 **`ComputeStructuralPayloadHash`** 多態載荷結構雜湊；聯動 **不可執行 `HNVAULT1` 內容定址保險櫃**（`zstd` + 分塊 `XChaCha20-Poly1305` AEAD，`admin` 稽核式 `zip_infected`/`hnv_raw` 下載）、`WebBundle` `<iframe sandbox="allow-scripts">` 預覽工作台、**12 套追蹤權杖誘餌範本與純 Go 惰性 `.docx` 誘餌產生器**（零巨集/零外部相依，安全外部參照追蹤）及 EDL / STIX 2.1 匯出；**預設無需大型語言模型且預設關閉 MCP（`ai.mcp_enabled: false`）**，啟用後 `/api/v1/mcp` 僅向短期 SHA-256 存取權杖（`TTL <= 3600s`）開放 11 項遮蔽唯讀工具與 7 項 Dry-Run 提案工具，所有變更提案（涵蓋 4 類 `ActionKind`）強制人工互動工作階段攜帶 `confirm: true` 與 `proposal_sha256` 二次確認方可執行。

```mermaid
flowchart LR
  subgraph Steering["1. 主動牽引、邊緣投射與封鎖回應平面"]
    Direct["直連探測與橫向連線"]
    WAF["L7 WAF 來源牽引 (OpenResty / Nginx / Envoy / SafeLine)"]
    Router["L3/L2 空閒 IP 遷移 · Pure-Go MP-BGP /32 · /128 · Guarded Response"]
    Edge["edge_lite 邊緣 L4 mTLS 投射 (零本機蜜罐/範本)"]
  end

  subgraph Runtime["2. 拓撲與多平台執行平面 (Domain-Scoped Pure-Go Runtime)"]
    Verify["HMAC 雙門禁 · Netlink RT_TABLE_LOCAL · Ring-PCAP · RFC 5227 禮讓"]
    Pots["125 項可執行蜜罐 (67 實採 Web + 22 純 Go 人格 + 36 基礎/範本) + 6 場景藍圖 + WebBundle"]
    Transport["分段 WAL 佇列 / 代理 / mTLS 中繼 / <=16 MiB 樣本串流上傳"]
  end

  subgraph Control["3. 高保真鑑識、四級收斂與受控維運平面"]
    Gateway["mTLS 1.3 閘道 (:8443 SPIFFE node/sandbox 隔離 & 隧道橋接)"]
    Engine["分段 WAL + 85 規則/MITRE v15/3 時序 -> AttackEpisode / Dossier + HNVAULT1"]
    Ops["MySQL 8 控制/HA 租約 + 原生/容器 ClickHouse (003) + /metrics + 預設關閉 MCP"]
  end

  Direct --> Pots
  WAF -->|"Trusted CIDR + HMAC-SHA256"| Verify
  Router -->|"受保護位址閉鎖 + /32·/128 NLRI + 回應租約"| Verify
  Edge -->|"SPIFFE mTLS 1.3 透傳五元組與 JA3/HASSH"| Pots
  Verify --> Pots
  Pots --> Transport
  Transport <-->|"mTLS 1.3 (分段佇列 / HEAD-PUT 去重 / WebBundle CAS)"| Gateway
  Gateway <--> Engine
  Engine <--> Ops
  Ops -.->|"confirm: true 人工審核 / Episode 自動升級"| Router
```

---

## 全景主控台導覽

以下 30 幅 `16:10 @2x` 介面截圖皆取自隔離實驗環境（僅使用 RFC 5737 / RFC 3849 文件保留位址或私網保留位址與去識別化實驗資料），完整呈現從流量編排、生產級多資源 Web 誘捕入口與沙箱預覽工作台到攻擊事件、擷取憑證、追蹤權杖溯源、週期報告與值班交接的維運閉環。*（註：Web 主控台介面、操作手冊與安裝包內建文件統一使用簡體中文。）*

![Honeynet 主控台總覽](docs/screenshots/overview.png)
<sub>**全域維運總覽（`overview`）** — 一屏整合待確認高危警示、近 24 小時攻擊趨勢、多網路域牽引態勢、節點傳送健康與業務位址涵蓋範圍巡檢。</sub>

### 篇章一：主動流量牽引、BGP 黑洞與多網路域編排

| 流量牽引、BGP 與網路域控制面 | 接入程式碼、路由腳本、涵蓋核驗與節點健康 |
| --- | --- |
| ![WAF 攻擊流量牽引](docs/screenshots/steering-waf.png)<br><sub>**WAF 來源牽引工作台** — 依網路域管理 OpenResty / Nginx / Envoy / 雷池連接器、牽引策略、活躍租約與一鍵緊急熔斷（Kill-Switch）。</sub> | ![WAF 接入程式碼片段](docs/screenshots/steering-waf-snippets.png)<br><sub>**WAF 接入程式碼與驗簽範本** — 自動產生含 HMAC-SHA256 `v1` 時間窗簽章標頭、`ETag` 增量拉取與故障旁路邏輯的設定片段。</sub> |
| ![空閒 IP 遷移工作台](docs/screenshots/steering-darkip.png)<br><sub>**空閒 IP 目的導向遷移與全連接埠兜底** — 純離線集合差集預覽安全候選暗 IP，支援 `catch_all_ports` 全連接埠握手與節點 Netlink / L2 同步回執。</sub> | ![多廠牌 PBR 下發與回滾腳本](docs/screenshots/steering-pbr-commands.png)<br><sub>**多廠牌路由/PBR 腳本與摘要回執** — 成對產生華為 VRP、H3C Comware、Cisco IOS-XE、VyOS 與 Linux PBR 指令（前置受保護位址旁路）並核驗 SHA-256 回執。</sub> |
| ![BGP /32 黑洞引流對等體](docs/screenshots/steering-bgp.png)<br><sub>**Pure-Go RFC 4271 BGP-4 `/32` 黑洞宣告** — 即時觀測 `Established` 工作階段狀態、ASN 與 Communities (`65000:666`)、已宣告 `/32` 前綴計數及一鍵全量撤回。</sub> | ![多網路域與保護位址管理](docs/screenshots/network-domains.png)<br><sub>**多網路域與受保護位址清冊** — 依 `flat` / `vlan` / `vrf` / `vpc` / `dmz` / `ot` 隔離網段、受保護關鍵業務 IP、已知活躍資產與域級代理/中繼參數。</sub> |
| ![業務位址涵蓋範圍核查](docs/screenshots/coverage-scopes.png)<br><sub>**依域隔離的業務位址涵蓋核查** — 基於 `(network_domain, ip)` 比對授權清單、明確監聽綁定與有效心跳，消除重疊私網段歸屬歧義。</sub> | ![節點運作健康與佇列水位](docs/screenshots/agent-health.png)<br><sub>**多平台節點健康與自適應傳送** — 逐節點檢視多網路卡清單、設定與規則修訂號回執、待傳佇列水位、確認延遲與承壓趨勢預測。</sub> |

### 篇章二：主機指紋設定、蜜罐矩陣與追蹤權杖溯源圖譜

| 節點接入、執行個體與誘餌治理 | 能力矩陣、主機指紋設定、溯源圖譜與掃描感知 |
| --- | --- |
| ![跨平台節點接入精靈](docs/screenshots/node-onboarding.png)<br><sub>**跨平台節點一鍵接入** — 為 Linux、macOS (`launchd`)、Windows Service 與 Docker 容器產生一次性 mTLS 註冊指令，自動注入所屬域代理或中繼位址。</sub> | ![蜜罐服務能力矩陣](docs/screenshots/pots-matrix.png)<br><sub>**125 項全可執行服務目錄矩陣** — 涵蓋 67 套 Web 資產樹、22 項純 Go 雲原生/企業/AI/SSL-VPN 人格與 36 項基礎協定/範本服務（Wave 15 已移除 8 項未實作佔位條目），支援 6 套多蜜罐場景藍圖一鍵編排與節點能力對照。</sub> |
| ![蜜罐執行個體精細設定](docs/screenshots/instances.png)<br><sub>**蜜罐執行個體綁定與反指紋設定** — 精細指定網路卡位址、TLS 擬真畫像、SSH Banner 與獨立工作階段沙箱，即時核對期望狀態與節點回執。</sub> | ![主機指紋設定與一致性巡檢](docs/screenshots/host-personas.png)<br><sub>**9 套主機指紋設定與跨 OS 一致性巡檢** — 一鍵編排 Windows 網域、Linux 應用、K8s Worker、邊界閘道、工控 PLC、AI/GPU 推理、DevSecOps CI/CD、雲原生控制面與企業 VPN/SSO 指紋設定，自動識別混用指紋矛盾。</sub> |
| ![檔案與憑證誘餌治理](docs/screenshots/decoys.png)<br><sub>**12 套多平台檔案與結構化憑證誘餌** — 原生跨平台無鎖監控 `env` / `ssh_config` / `kubeconfig` / `git_credentials` / `db_profile` / `rdp_profile` / `aws_credentials` / `docker_config` / `spring_application_yml` / `shell_history` / `npmrc` / `terraform_tfstate`，並支援匯出惰性 `.docx` 誘餌，停用時僅清理自有未修改檔案。</sub> | ![誘餌洩露溯源圖譜](docs/screenshots/canary-causal-graph.png)<br><sub>**誘餌洩露溯源圖譜** — 以唯一高熵追蹤權杖貫通 `洩露源節點 -> 誘餌路徑 -> 攻擊跳板 IP -> 目標蜜罐` 完整橫向移動鏈條。</sub> |
| ![內建 Web 服務多資源沙箱預覽與一鍵派生](docs/screenshots/service-preview.png)<br><sub>**內建 Web 服務多資源沙箱預覽與一鍵派生** — 於 780px 抽屜內基於 HMAC 短期簽章票據與 `<iframe sandbox="allow-scripts">` 完整還原真實多資源入口樣式、腳本與路由，支援一鍵派生自訂 YAML 範本。</sub> | ![雙欄 YAML 即時沙箱範本工作台](docs/screenshots/templates.png)<br><sub>**雙欄 YAML 即時沙箱範本工作台** — 支援多路由（`GET /` / `POST /login`）邊改 YAML 邊於離線隔離沙箱即時預覽，儲存後經 mTLS 自動熱重載至關聯執行個體。</sub> |
| ![生產級高擬真多資源 Web 蜜罐入口](docs/screenshots/web-persona-portal.png)<br><sub>**67 套生產級多資源 Web 蜜罐入口** — 完整保留近 3,000 項真實 HTML / CSS / JS / 字型 / 驗證碼 / `favicon.ico` 與 `.res` 原始回應標頭，多協定（Form / JSON / Multipart / Basic / Bearer）憑證擷取聯動 Server 端追蹤權杖溯源。</sub> | ![被動連接埠掃描感知](docs/screenshots/scan-awareness.png)<br><sub>**AF_PACKET 被動掃描感知** — 零額外連接埠佔用、零防火牆改寫，被動聚合到達網路卡的 TCP SYN / UDP 掃描行為並識別橫向探測峰值。</sub> |

### 篇章三：警示歸併、二階段樣本庫與互動重播

| 警示檔案、封包證據與工作階段軌跡 | 事件溯源流、二階段載荷樣本庫與來源畫像 |
| --- | --- |
| ![警示研判與事件檔案](docs/screenshots/alerts-incidents.png)<br><sub>**警示研判、MITRE v15 矩陣與調查工單歸併** — 聚焦高危待確認警示、3 條有序殺傷鏈時序與追蹤權杖緊急警示，支援依 14 戰術/93 技術矩陣檢視真實命中熱度並歸併為結構化調查工單。</sub> | ![攻擊事件列表與殺傷鏈階段](docs/screenshots/attack-episodes.png)<br><sub>**攻擊事件（`/alerts?tab=episodes`）** — 配備頂部色條 4 卡片 KPI、一體化 5 階等比殺傷鏈漏斗條、單行多維篩選列、風險色左邊框、5 段式風險進度條、克制版 ATT&CK 標籤與單行操作欄，點擊列開啟 Hero 風險分與 2×2 網格時間軸抽屜。</sub> |
| ![多維溯源攻擊事件流](docs/screenshots/attack-events.png)<br><sub>**全量原始日誌與路徑溯源（`/events`）** — 支援依網路域、來源路徑（`直連命中` / `WAF 牽引` / `空閒 IP 遷移` / `邊緣投射`）、追蹤權杖命中標記與含載荷條件檢索過濾。</sub> | ![擷取憑證與弱密碼統計](docs/screenshots/credentials.png)<br><sub>**擷取憑證與弱密碼分佈（`/credentials`）** — 支援伺服器端分頁、防抖檢索、依服務篩選、CSV 匯出與原始事件跳轉；`viewer` 始終遮蔽，`admin`/`operator` 依合規開關受稽核查閱原文。</sub> |
| ![原始封包證據與歸因憑證](docs/screenshots/event-evidence.png)<br><sub>**高保真封包證據與驗簽歸因** — 完整呈現原始請求載荷、WAF 牽引 HMAC 驗簽憑證、原始目標 Host/URI、離線情資標籤與敏感原文查閱稽核。</sub> | ![追蹤溯源與二階段載荷樣本庫](docs/screenshots/artifact-vault.png)<br><sub>**追蹤權杖歸因與二階段載荷樣本庫（Artifact Vault）** — 聚合去重 SHA-256 樣本與 `Ring-PCAP` 切片摘要（`HNVAULT1` 加密儲存），擷取外連 URL 與唯讀靜態指令預覽，絕不自動執行或外連。</sub> |
| ![工作階段互動時間軸](docs/screenshots/interaction-timeline.png)<br><sub>**64 步工作階段互動重播軌跡** — 依工作階段還原 Web 狀態頁、中英文業務問答與唯讀 SSH/Telnet 模擬終端機的意圖識別、回應來源及本機回退原因。</sub> | ![攻擊來源聚合畫像](docs/screenshots/attack-sources.png)<br><sub>**攻擊來源畫像與跨服務軌跡** — 聚合同一攻擊來源在 24 小時 / 7 天內觸達的網路域、目標服務、WAF 牽引命中次數與空閒 IP 觸碰頻次。</sub> |

### 篇章四：週期報告、值班交接簡報與即時態勢看板

| 報告管理中心與值班交接簡報 | 即時安全態勢監控看板 |
| --- | --- |
| ![報告管理中心](docs/screenshots/reports.png)<br><sub>**報告管理中心（`/reports`）** — 純 Go 產生 HTML/DOCX/PDF/XLSX 週期報告，呈現環比/同比漲跌（`deltas`）、域隔離統計、保留原則與經警示通道定時推播去識別化摘要。</sub> | ![Pi 維運簡報與追蹤閉環](docs/screenshots/pi-review.png)<br><sub>**Pi 值班簡報與「我的追蹤」** — 無需大型語言模型即可產生本機值班快照，嚴格區分部署回執、模型設定與實際回應，支援一鍵鎖定基線持續複核復原進展。</sub> |

![即時安全態勢看板](docs/screenshots/monitor.png)
<sub>**即時安全態勢監控看板（`monitor`）** — 面向安全維運中心（SOC）呈現即時擷取速率、跨網路域攻擊熱度、高頻目標服務與節點連線健康矩陣。</sub>

---

## 核心工程與安全不變量

Honeynet 將正式環境的安全邊界編碼為不可繞過的執行期不變量，杜絕欺騙設施反傷業務網路：

| 安全不變量 | 工程實作與故障閉鎖機制 |
| --- | --- |
| **受保護位址聯集閉鎖**<br>`Protected-IP Fail-Closed` | 自動取各網路域 `protected_addrs`、`known_active_addrs`、閘道、BGP 對等體、活躍蜜洞、回應租約與節點管理 IP 之聯集：WAF 牽引、`WebBundle` URL 複製與 `response_leases` 命中立即回傳 `HTTP 409 PROTECTED_ADDRESS`；主動回應僅允許單一 `/32` 或 `/128` 且在 Linux `inet honeynet_guard_response` 首條固定 `@protected_v4/@protected_v6 accept`；BGP 硬鎖 IPv4 `/32` · IPv6 `/128`；EDL 與 STIX 2.1 強制閉鎖剔除受保護 IP；PBR 前置 `return/permit` 旁路。 |
| **零未授權網段掃描與靜態惰性樣本**<br>`Zero Scan & HNVAULT1` | 空閒 IP 候選推導與[業務位址涵蓋範圍核查](docs/reviews/2026-12-12-coverage.md)完全基於離線清冊集合差集；上傳載荷（`<=16 MiB`）與 `Ring-PCAP`（`<=16 MiB`）在 Server 端皆封裝為不可執行 `HNVAULT1\x00` 魔數檔頭（`zstd` + `XChaCha20-Poly1305` AEAD，`0600` 權限，配額/磁碟 10% 空閒熔斷 `507`），絕不在 Agent 或 Server 執行樣本或存取外連 URL。 |
| **雙門禁零偽造來源歸因與邊緣無損透傳**<br>`Two-Gate & Edge Projection` | L7 僅當對端 IP 命中 `trusted_proxies` 且 `X-Honeynet-Traction-Sig` HMAC-SHA256 驗簽通過才採信 `waf_traction`；`edge_lite` 在邊緣零本機協定解析、透過 `AllThreadsSyscall` 永久剝離無關權限（除非啟用 `--edge-file-decoys`），經 SPIFFE mTLS 1.3 透傳原始 L4 位元組流並在沙箱側保留 `edge_forward` 與真實 `JA3`/`HASSH`。 |
| **毫秒級衝突禮讓與核心逾時自癒**<br>`<50ms Yield & Guard Heal` | L2 模式遵循 RFC 5227 `<50ms` 禮讓；Linux `nftables` 主動回應元素自帶核心原生 `flags timeout`（`60s..86400s`），行程失聯亦可在到期瞬間自動釋放；`honeynet-agent-guard` 啟動前與異常退出後清掃 `RT_TABLE_LOCAL (255) + proto 190`、`inet honeynet_darkip_catchall`、`inet honeynet_guard_response` 與 `<stateDir>/pcap-tmp`。 |
| **零合成指紋監聽與受控 `confirm: true` AI**<br>`Authentic Headers & Governed MCP` | 誘捕連接埠零合成 CSP，主控台與 `WebBundle` 預覽皆透過短期 HMAC 票據與 `<iframe sandbox="allow-scripts">` 隔離。AI 與 MCP 皆預設關閉（`ai.enabled: false`、`ai.mcp_enabled: false`、`send_raw_packet: false`）；啟用 MCP 後委託權杖（`TTL <= 3600s`）僅獲遮蔽唯讀與 Dry-Run 提案權，執行端點強制人類操作員 JWT + `confirm: true` + `proposal_sha256` 二次校驗。 |
| **雙連接埠 mTLS 1.3 與雙儲存 / HA 租約**<br>`SPIFFE mTLS & Dual-Store` | 主控台（`:8080`）與節點閘道（`:8443`）實體分離並校驗 `spiffe://honeynet/node/<id>` 或 `spiffe://honeynet/sandbox/<id>`。MySQL 8 承載強一致控制交易與無中介軟體多副本 HA 租約，選用 [ClickHouse](docs/guide.md#配置-clickhouse)（支援原生免 Docker 或容器）承載 `003` 列式事件分析；`/metrics` 對非迴路存取強制常時 Bearer 驗證。 |

---

## 元件與全平台支援矩陣

| 元件 | 適用場景與核心職責 | 支援作業系統與架構 |
| --- | --- | --- |
| **`honeynet-server`**<br>（完整套件 / `server-only` 套件） | 提供 Web 主控台、管理 API（`:8080`）、mTLS 1.3 節點閘道（`:8443`）、Prometheus `/metrics`、分段 WAL + 分片收斂引擎、`HNVAULT1` 保險櫃、純 Go `WebBundle` 複製器（含 `webclone` 子指令）、`activate --node-ip` 現場重綁與受控 MCP 閘道。相依於 [MySQL 8](docs/guide.md#准备数据库)，選用 [ClickHouse](docs/guide.md#配置-clickhouse)。完整套件內含同機 Agent、67 套生產級 Web 範本資源樹與 10 平台節點分發檔。 | **Linux**：`amd64`、`arm64`（`.tar.gz`）<br>**Windows**：`amd64`、`386`（`.zip`） |
| **`honeynet-agent`**<br>（100% Pure-Go `CGO_ENABLED=0`） | 無需本機資料庫或 Docker。支援 `full` / `edge_lite` / `sandbox` 三態角色，承載 **125 項可執行蜜罐服務**、[12 類誘餌監控](docs/guide.md#诱饵与被动感知)、AF_PACKET 掃描感知、WAF 雙門禁驗簽、Netlink / RFC 5227 空閒 IP 終結、`response_leases` / `Ring-PCAP` 封鎖與回應、動態 `WebBundle` 掛載及預設啟用的分段追加佇列（`--segmented-queue`）；Linux / macOS 搭配 `honeynet-agent-guard` 守護回滾與清理。 | **Linux**：`amd64`、`arm64`、`386`、`arm` (ARMv7)、`loong64`（`systemd`）<br>**macOS (Darwin)**：`amd64`、`arm64`（`launchd`）<br>**Windows**：`amd64`、`arm64`、`386`（Windows Service）<br>**Docker**：不可變容器（[`deploy/docker/Dockerfile.agent`](deploy/docker/Dockerfile.agent)） |
| **`honeynet-agent relay`**<br>（零金鑰 mTLS 透傳中繼） | 由同一 `honeynet-agent` 執行檔直接提供。以無狀態 L4 TCP 或 HTTP `CONNECT` 透傳 TLS 1.3 mTLS 位元組流，**不持有任何私鑰或憑證、不卸載 TLS**，安全打通隔離 DMZ / VLAN / OT 網段至 Server `:8443` 閘道。 | 與 `honeynet-agent` 相同（涵蓋全部 **10 種原生 OS/架構**及 Docker 容器） |

> **發行與原始碼建置說明（`v1.1.0`）**：
> - **預編譯矩陣與校驗**：`v1.1.0`（涵蓋 Wave 6–15 演進）發行封裝矩陣涵蓋 **4 個 Server 完整套件**（Linux `amd64`/`arm64` `.tar.gz`、Windows `amd64`/`386` `.zip`）與 **10 個獨立 Pure-Go Agent 套件**（Linux `386`/`amd64`/`arm`/`arm64`/`loong64`、macOS Darwin `amd64`/`arm64`、Windows `386`/`amd64`/`arm64`），隨附 `VERSION`、同名 `.sha256` 摘要檔與彙總 `SHA256SUMS`。
> - **從原始碼建置**：`Makefile` 預設 `VERSION=1.1.0`；依下方[開發與驗證](#開發與驗證)執行 `make release-server VERSION=1.1.0 ...` 與 `make release-agents VERSION=1.1.0` 即可在 `dist/` 產生全套離線安裝歸檔與 `.sha256` 校驗檔；不可變容器節點可直接建置 [`deploy/docker/Dockerfile.agent`](deploy/docker/Dockerfile.agent)。

---

## 快速部署與維運閉環

若僅需在無系統服務環境下快速驗證事件傳送、佇列背壓與故障復原，可直接執行免安裝的[隔離示範與排障腳本](docs/isolated-demo.md)。全新 Linux 主機推薦使用 `scripts/one-click-deploy.sh`（自動初始化本機資料庫、偵測空閒連接埠、檢查連接埠衝突與 MySQL 驗證並啟用 `honeynet-backup.timer` 與每週 `honeynet-verify-backup.timer`），詳情請參閱[安裝指南](docs/软件安装指南.md)；安全解除安裝支援 `scripts/uninstall-server.sh --dry-run`。既有環境升級請先閱讀[升級與復原](#升級與復原)。

### Linux 單機試用

**準備一台全新的 Linux `amd64` 隔離主機**（安裝程式將註冊 `systemd` 服務、建立 `/var/lib/honeynet/{vault,ingest-wal,web-bundles}` 並初始化資料庫，內建 Agent 預設以 `root` 身分執行）：

- 確認主機具備 `systemd`、`sudo`、`bash`、`tar`、`sha256sum`、`curl` 與 `python3`（建議 3.11+，且 `curl` 與 Python 皆支援 TLS 1.3）。
- 在 MySQL 8 中[建立專用的空白資料庫](docs/guide.md#准备数据库)，授予應用程式帳號建立資料表與結構遷移權限。
- 將透過 `make release-server VERSION=1.1.0 TARGET_OS=linux TARGET_ARCH=amd64` 建置的完整安裝包 `honeynet-server-1.1.0-linux-amd64.tar.gz` 及同名 `.sha256` 校驗檔置於同一空目錄（待公開打標後亦可自發行頁下載；勿使用原始碼壓縮檔）。

以下範例使用 `--clickhouse-mode skip`（等價於 `--skip-clickhouse`；如需啟用原生 ClickHouse 而無需 Docker，可使用 `--clickhouse-mode auto|native`），並將主控台、節點閘道及 5 個初始蜜罐全部限制在 `127.0.0.1` 迴路位址。跨主機分散式部署前請先閱讀[規劃網路](docs/guide.md#规划网络)。

**1. 驗證摘要、安裝服務並執行首次啟動檢查**（安裝器第 7 階段預設等待連續 `20s` 健康視窗，第 8 階段於條件符合時自動觸發 `check-first-boot.py`；請妥善保存終端機首次輸出的初始 `admin` 密碼）：

```bash
(
  set -eu
  archive=honeynet-server-1.1.0-linux-amd64.tar.gz
  sha256sum --check "$archive.sha256"
  tar -xzf "$archive"
  cd "${archive%.tar.gz}"
  sudo bash -c '
    set -eu
    read -r -s -p "MySQL DSN " HONEYPOT_DATABASE_DSN
    echo
    export HONEYPOT_DATABASE_DSN
    exec ./scripts/install-server.sh --local-builtin --clickhouse-mode skip \
      --console-tls --listen 127.0.0.1:8080 --public-url https://127.0.0.1:8080 \
      --agent-listen 127.0.0.1:8443 --agent-public-url https://127.0.0.1:8443
  '
  sudo python3 scripts/check-first-boot.py --version 1.1.0 --console-port 8080
)
```

若建置或預裝一體機後需要現場變更管理 IP，可直接執行無遷移重綁指令（保留根 CA 信任錨並同步改寫 `server.yaml`、`builtin-agent.json`、`cors.origins` 與 `install-state.json`）：

```bash
sudo honeynet-server activate --node-ip 192.0.2.10 --config /etc/honeynet/server.yaml --restart
```

**2. 驗證第一筆擷取事件**：當自檢輸出 `PASS` 後，依[憑證與登入說明](docs/guide.md#证书与登录)核對 CA 指紋並僅信任 `/var/lib/honeynet/pki/ca.crt` 公開憑證。登入 `https://127.0.0.1:8080`，隨後瀏覽本機初始 Web 蜜罐 `http://127.0.0.1:18080/`，即可在主控台「**威胁分析 → 原始日志**」中核對該次連線紀錄與回執狀態。

### 跨平台節點與複雜網路接入

在主控台「**蜜罐与防御 → Agent 节点 → 增加节点**」建立節點並選定角色（`full` / `edge_lite` / `sandbox`）後，系統會依目標平台與所屬[網路域](docs/guide.md#网络域与多平台节点)自動產生帶一次性註冊權杖與 CA 指紋鎖定的接入指令（同機部署的 Agent 單元透過 `InaccessiblePaths=-/etc/honeynet/server.yaml` 隔離伺服器端主設定，詳見[接入遠端節點](docs/guide.md#接入远程节点)）：

- **Linux (`systemd`) / macOS (`launchd`) / Windows Service**：離線或獨立套件分別透過 `scripts/install-agent.sh`（支援 `--role full|edge_lite|sandbox`，其中 `edge_lite` 部署 `honeynet-edge-agent.service`、`User=honeynet-edge`、`/etc/honeynet-edge/agent.json` 且略過 104 MiB 範本包）、`scripts/install-agent-darwin.sh` 及系統管理員 PowerShell `scripts/install-agent.ps1`（支援 `-Role`）完成憑證簽發與服務託管。
- **不可變 Docker 容器節點**：透過 [`deploy/docker/Dockerfile.agent`](deploy/docker/Dockerfile.agent) 建置映像檔，掛載 `/var/lib/honeynet-agent` 狀態磁碟區並以 `--disable-self-update` 執行，適配容器編排與唯讀根檔案系統。
- **邊緣零駐留投射、出口代理與零金鑰 mTLS 中繼**：支援執行無狀態透傳中繼，以及在邊緣/隔離區接入 `edge_lite` 與 `sandbox` 節點：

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

在支援 TLS 1.3 的全新 Windows 主機上準備 MySQL 8，以系統管理員身分啟動 PowerShell。使用原始碼建置產生的 `honeynet-server-1.1.0-windows-amd64.zip` 與對應 `.zip.sha256`，先透過 `Get-FileHash -Algorithm SHA256` 驗證摘要無誤後再解壓縮。`install-server.ps1` 已內建 8 階段 `install-state.json` 帳本、`SHA256SUMS` 校驗、升級前遷移與備份門禁（含 `vault\master.key`）以及 `honeynet-agent-guard.exe` 分發。參照 [Windows 安裝手冊](docs/guide.md#windows-安装)核對參數，單機試用保留迴路位址、`-ConsoleTLS` 與 `-LocalBuiltin` 執行 `.\scripts\install-server.ps1`。

### 升級與復原

1. **強制備份與遷移前檢查**：Linux `install-server.sh` 與 Windows `install-server.ps1` 升級前皆以阻斷模式執行資料庫遷移預檢（`scripts/check-migration.sh`）並強制產生經校驗的 MySQL、PKI 與 `vault/master.key` 快照（[備份與復原驗證](docs/guide.md#备份与迁移)）。**請務必妥善保存 `vault/master.key`，遺失該金鑰將導致已儲存的 `.hnv` 樣本無法解密。** 啟用 ClickHouse 時須另行備份並以 `scripts/check-migration.sh clickhouse` 核驗 `003` 列式表結構。
2. **先 Server 後 Agent 分步演進**：沿用原安裝參數先升級 Server，再更新各獨立節點。Linux 節點支援主控台 Ed25519 簽章驗證與 `agent-guard` [遠端分批升級](docs/guide.md#agent-灰度升级)；Windows 與 macOS 節點使用離線安裝包升級，容器節點直接滾動替換映像檔。
3. **回執核驗與降級邊界**：升級後逐一核對執行版本號、設定/邊緣/回應租約回執、偵測規則摘要、`/metrics` 指標及佇列排空速率。注意檔案級回滾不會撤銷已執行的資料庫結構遷移，退回舊版前須依[降級相容性說明](docs/guide.md#退回旧版本)核查。

### 開發與驗證

從儲存庫根目錄執行。建置相依於 Go `1.26.12`、Node.js `22.19.0+`、npm、Python `3.8+`（部分整合驗收腳本建議 `3.11+`）與 GNU Make；執行基於 SQLite 的單元測試需啟用 CGO 並備妥 C 編譯器。

```bash
npm --prefix web ci --ignore-scripts
make test
make release-server VERSION=1.1.0 TARGET_OS=linux TARGET_ARCH=amd64
make release-agents VERSION=1.1.0
```

建置產物與 `.sha256` 校驗檔輸出至 `dist/`。更多全鏈路回歸、交叉編譯與封裝驗證（如 `make test-agent-cross`、`make test-release`）請參閱[開發與驗證手冊](docs/guide.md#开发与验证)與[貢獻指南](CONTRIBUTING.md)。

---

## 授權與安全回饋

- **非商業授權與禁止未授權商用聲明**：Honeynet 自有程式碼採用 [PolyForm Noncommercial License 1.0.0](LICENSE) 授權，僅限非商業研究、教學實驗、公益機構、政府機構及條款明確允許的非商業用途；**未經著作權人（Ta0ing）書面授權，禁止任何形式的商業使用**（含商業部署、收費託管/SaaS、轉售或商業產品整合）。散布軟體副本或衍生作品時，必須附上完整授權條款或其官方網址，並原樣保留 `LICENSE` 中的 `Required Notice: Copyright 2026 Ta0ing` 聲明。第三方元件遵循[各自授權聲明](THIRD_PARTY_NOTICES.md)，再散布前須逐項確認[被動偵測規則](THIRD_PARTY_NOTICES.md#passive-detection-rules)的授權範圍。
- **資料安全與漏洞私密通報**：開啟介面顯示遮蔽不會抹除底層資料庫已持久化的原始請求。請嚴格限制資料庫、`vault/master.key`、WAL 死信佇列、日誌與備份檔案的存取權限，切勿在宿主機執行擷取到的攻擊載荷或開啟可疑樣本。功能探討與一般問題歡迎提交 [GitHub Issue](https://github.com/Ta0ing/Honeynet/issues)；潛在安全漏洞請依[安全政策](SECURITY.md)私下通報，切勿在公開工單中附帶真實擷取事件、正式設定或認證資訊。
