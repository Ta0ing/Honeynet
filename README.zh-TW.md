# Honeynet

[简体中文](README.md) · **繁體中文** · [English](README.en.md)

輕量主動欺騙防禦與蜜網維運平台——純 Go 單一二進位檔、10 平台 Agent、125 項可執行蜜罐，整合流量牽引、空閒 IP 重導向、四級收斂與鑑識報告。

[下載 v1.1.0](https://github.com/Ta0ing/Honeynet/releases/tag/v1.1.0) · [線上示範](#線上示範環境) · [核心能力](#核心能力) · [介面預覽](#介面預覽) · [文件中心](#文件中心) · [授權說明](#授權與安全回饋)

> [PolyForm Noncommercial License 1.0.0](LICENSE) — **禁止未授權商用**（僅限授權網路防禦評估與非商業用途）。

![Honeynet 主控台總覽](docs/screenshots/overview.png)
<sub>**全域維運總覽** — 彙整高危警示、攻擊趨勢、牽引與節點健康</sub>

## 核心能力

- **主動流量牽引與暗 IP 重導向**：支援 L7 WAF 來源牽引、L3/L2 空閒 IP 遷移、Pure-Go MP-BGP `/32`·`/128` 宣告與邊緣零駐留 `edge_lite` L4 投射。
- **125 項可執行服務與高擬真入口**：涵蓋 67 套實採多資源 Web 入口、22 項純 Go 雲原生/企業/AI/SSL-VPN 人格、6 套場景藍圖、9 套主機指紋、`WebBundle` 複製與全棧反識別。
- **攻擊事件、憑證與追蹤權杖溯源**：四級訊號收斂（85 條內建規則 + 53 條可移植 YARA + MITRE v15）、擷取憑證遮蔽保護、`HNVAULT1` 加密樣本庫與 12 套誘餌（含惰性 `.docx`）。
- **純 Go 報告中心**：零 LLM 相依匯出 `HTML / DOCX / PDF / XLSX` 週期報告，支援域隔離、漲跌對比與定時去識別化推播。
- **零相依單一二進位檔與 10 平台支援**：`CGO_ENABLED=0` 靜態編譯，涵蓋 Linux / macOS / Windows 共 10 種架構與 Docker，內建 `one-click-deploy.sh` 一鍵部署。
- **安全閉鎖與預設關閉 AI/MCP**：`ProtectedSet` 受保護位址雙端閉鎖（`409`）、零未授權掃描、`edge_lite` 權限剝離；AI 與 MCP 預設關閉，變更強制人工 `confirm: true`。

## 介面預覽

以下 `16:10 @2x` 截圖皆採自隔離實驗環境（僅使用 RFC 5737 / RFC 3849 / RFC 1918 保留位址與去識別化資料）。*（Web 主控台介面為簡體中文。）*

### 流量牽引與多網域

| | |
| :---: | :---: |
| ![WAF 來源牽引](docs/screenshots/steering-waf.png)<br><sub>**WAF 來源牽引** — 連接器管理、租約與一鍵熔斷</sub> | ![WAF 接入程式碼](docs/screenshots/steering-waf-snippets.png)<br><sub>**WAF 接入程式碼** — HMAC 驗簽與故障旁路範本</sub> |
| ![空閒 IP 遷移](docs/screenshots/steering-darkip.png)<br><sub>**空閒 IP 遷移** — 零掃描候選暗 IP 與全埠兜底</sub> | ![多廠牌 PBR 腳本](docs/screenshots/steering-pbr-commands.png)<br><sub>**多廠牌 PBR 腳本** — 下發/回滾指令與摘要回執</sub> |
| ![BGP 黑洞引流](docs/screenshots/steering-bgp.png)<br><sub>**BGP `/32` 引流** — 工作階段、前綴計數與一鍵撤回</sub> | ![多網路域管理](docs/screenshots/network-domains.png)<br><sub>**多網路域與保護位址** — 隔離重疊私網與活躍清冊</sub> |
| ![業務位址涵蓋](docs/screenshots/coverage-scopes.png)<br><sub>**業務位址涵蓋** — 依域核查授權 IP 與明確綁定</sub> | ![節點運作健康](docs/screenshots/agent-health.png)<br><sub>**節點運作健康** — 多網卡回執、佇列水位與延遲</sub> |

### 蜜罐矩陣、誘餌與入口

| | |
| :---: | :---: |
| ![跨平台節點接入](docs/screenshots/node-onboarding.png)<br><sub>**跨平台節點接入** — 一鍵產生 mTLS 註冊與代理指令</sub> | ![蜜罐服務矩陣](docs/screenshots/pots-matrix.png)<br><sub>**125 項服務矩陣** — 能力對照與 6 套場景藍圖</sub> |
| ![蜜罐執行個體設定](docs/screenshots/instances.png)<br><sub>**蜜罐執行個體設定** — 位址綁定、TLS 畫像與回執</sub> | ![主機指紋設定](docs/screenshots/host-personas.png)<br><sub>**主機指紋設定** — 9 套範本與跨 OS 一致性巡檢</sub> |
| ![誘餌管理](docs/screenshots/decoys.png)<br><sub>**誘餌管理** — 12 套無鎖誘餌與惰性 `.docx`</sub> | ![追蹤權杖溯源圖譜](docs/screenshots/canary-causal-graph.png)<br><sub>**溯源圖譜** — 還原洩露源節點至蜜罐鏈路</sub> |
| ![Web 服務沙箱預覽](docs/screenshots/service-preview.png)<br><sub>**Web 服務預覽** — 隔離沙箱檢視並派生 YAML</sub> | ![YAML 範本工作台](docs/screenshots/templates.png)<br><sub>**YAML 範本工作台** — 雙欄編輯與離線即時預覽</sub> |
| ![多資源 Web 入口](docs/screenshots/web-persona-portal.png)<br><sub>**多資源 Web 入口** — 67 套實採站點與原始標頭</sub> | ![被動掃描感知](docs/screenshots/scan-awareness.png)<br><sub>**被動掃描感知** — 零佔連接埠聚合 SYN/UDP 探測</sub> |

### 威脅分析、攻擊事件與鑑識

| | |
| :---: | :---: |
| ![警示研判與工單](docs/screenshots/alerts-incidents.png)<br><sub>**警示中心與工單** — MITRE v15 矩陣與殺傷鏈命中</sub> | ![攻擊事件列表](docs/screenshots/attack-episodes.png)<br><sub>**攻擊事件** — 5 階漏斗條與 Hero 評分抽屜</sub> |
| ![原始日誌流](docs/screenshots/attack-events.png)<br><sub>**原始日誌** — 依網域、接入路徑與載荷篩選</sub> | ![擷取憑證](docs/screenshots/credentials.png)<br><sub>**擷取憑證** — 弱密碼分佈、檢索與角色遮蔽</sub> |
| ![原始封包證據](docs/screenshots/event-evidence.png)<br><sub>**封包證據** — 原始載荷、驗簽憑證與稽核</sub> | ![二階段樣本庫](docs/screenshots/artifact-vault.png)<br><sub>**樣本庫** — 去重載荷與 `Ring-PCAP` 摘要</sub> |
| ![工作階段互動軌跡](docs/screenshots/interaction-timeline.png)<br><sub>**互動軌跡** — 64 步對話與模擬終端機重播</sub> | ![攻擊來源畫像](docs/screenshots/attack-sources.png)<br><sub>**攻擊來源畫像** — 跨網域、跨服務觸達聚合</sub> |

### 報告中心與即時看板

| | |
| :---: | :---: |
| ![報告管理中心](docs/screenshots/reports.png)<br><sub>**報告中心** — 四格式匯出、漲跌對比與定時推播</sub> | ![值班維運簡報](docs/screenshots/pi-review.png)<br><sub>**值班簡報** — 零模型快照與整改追蹤閉環</sub> |

![即時安全態勢看板](docs/screenshots/monitor.png)
<sub>**即時態勢看板** — 即時擷取速率、網域熱力與節點連線矩陣</sub>

## 線上示範環境

| 項目 | 值 |
| --- | --- |
| 存取網址 | [https://47.96.80.162/login](https://47.96.80.162/login)（已實機升級至 `v1.1.0`，Ubuntu 24.04.4 + MySQL 8.0.46） |
| 示範帳號 | `admin` |
| 示範密碼 | `72af62f5283bb6a94effe69b4e3be7fc565677a5989a3422` |

> 僅供主控台評估，請勿接入正式資產、上傳敏感資料或變更密碼；示範資料會定期重設。

## 文件中心

| 文件 | 內容摘要 |
| --- | --- |
| [軟體安裝指南（簡中）](docs/软件安装指南.md) | Linux 一鍵部署、參數說明、8 階段狀態帳本、備份驗證與解除安裝 |
| [使用者手冊（簡中）](docs/用户手册.md) | 主控台全部頁面操作、角色權限、報告中心與 FAQ |
| [產品白皮書（簡中）](docs/产品白皮书.md) | 三維架構、反指紋體系、四級收斂、安全不變量與效能基準 |
| [進階操作與維運手冊（簡中）](docs/guide.md) | 多平台矩陣、`relay`/`edge_lite`、Windows、ClickHouse、HA、升級與開發建置 |
| [更新紀錄](CHANGELOG.md) | `v1.1.0` 與歷史版本變更紀錄 |
| [安全政策](SECURITY.md) | 漏洞私密通報與安全處理規範 |
| [貢獻指南](CONTRIBUTING.md) | 開發規範、測試流程與提交約定 |

## 快速開始

- 自 [Releases v1.1.0](https://github.com/Ta0ing/Honeynet/releases/tag/v1.1.0) 下載對應平台歸檔與 `.sha256` 校驗檔（Windows / 獨立 Agent 見[安裝指南](docs/软件安装指南.md)）。
- 全新 Linux 主機驗證摘要並解壓縮後執行 `sudo ./scripts/one-click-deploy.sh` 完成自動初始化與部署（詳見[安裝指南](docs/软件安装指南.md)）。
- 免安裝快速體驗事件傳送、背壓與回滾，可直接執行[隔離示範](docs/isolated-demo.md)。
- 現場重綁管理 IP、跨網段 `relay` 中繼、Windows 安裝與原始碼建置見[進階操作與維運手冊](docs/guide.md)。

## 授權與安全回饋

- **非商業授權**：Honeynet 自有程式碼採用 [PolyForm Noncommercial License 1.0.0](LICENSE)，**未經著作權人（Ta0ing）書面授權，禁止任何形式的商業使用**；再散布須保留 `Required Notice: Copyright 2026 Ta0ing`，第三方元件與規則遵循 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
- **安全與回饋**：僅限在自有或明確授權的網路中執行；一般問題請提 [GitHub Issue](https://github.com/Ta0ing/Honeynet/issues)，潛在安全漏洞請依 [SECURITY.md](SECURITY.md) 私下通報。
