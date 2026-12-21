# Honeynet

[简体中文](README.md) · **繁體中文** · [English](README.en.md)

Honeynet 是適用於 Linux、macOS (Darwin) 和 Windows 的蜜網與欺騙防禦平台。在獲授權的節點部署蜜罐、誘餌或流量牽引後，你可以依網路域與來源路徑（直連命中、WAF 牽引、空閒 IP 遷移）回溯相關連線紀錄，查看哪些位址有服務在監聽、哪些節點仍有事件待上傳。

[下載 v0.28.2](https://github.com/Ta0ing/Honeynet/releases/tag/v0.28.2) · [Linux 試用](#linux-單機試用) · [Windows 安裝](#windows-安裝) · [升級與復原](#升級與復原) · [操作手冊](docs/guide.md) · [更新紀錄](CHANGELOG.md)

**v0.28.2 已發布。** 手冊、更新紀錄和封存文件仍保留發布前的提示，版本狀態以發行頁為準。主控台、手冊和安裝包內的 README 使用簡體中文。`master` 上的譯本會隨原始碼更新，可能與安裝包版本不同。

> 僅限在自有或明確獲授權的環境中使用，並遵守[非商業授權條款](LICENSE)。請隔離管理網路與誘捕網路。事件可能包含原始請求，預設不遮蔽敏感資料。部署前請檢查[存取權限與遮蔽設定](docs/guide.md#规则与敏感数据)。

## 主控台預覽

![隔離環境中的 Honeynet 總覽，顯示待確認警示、事件分布與防護巡檢](docs/screenshots/overview.png)

## 從部署到複核

| 任務 | 可確認的內容 | 隔離環境截圖 |
| --- | --- | --- |
| [部署蜜罐](docs/guide.md#创建蜜罐) | 依節點能力選擇通訊協定、網頁資源或自訂範本，檢查設定套用結果與監聽狀態。 | [執行個體設定](docs/screenshots/instances.png) |
| [流量牽引](docs/guide.md#流量牵引与空闲-ip-迁移) | 依網路域管理 WAF 牽引（OpenResty / Nginx / 雷池）與空閒 IP 遷移，核對路由摘要回執與緊急熔斷。 | — |
| [調查警示](docs/guide.md#值班排查) | 開啟觸發警示的事件，確認同一來源在這段時間存取過哪些服務與流量來源歸因。 | [監控看板](docs/screenshots/monitor.png) |
| [回顧互動](docs/reviews/2026-12-12-honeynet-interactions.md) | 在相關事件中逐步核對 Web 狀態頁、中英文對話或 SSH、Telnet 模擬終端機的回應來源。 | [互動歷程](docs/screenshots/interaction-timeline.png) |
| [排查傳送延遲](docs/guide.md#投递异常) | 比對節點心跳、待傳事件數與確認延遲，判斷佇列中的事件是否逐漸減少。 | [節點健康狀態](docs/screenshots/agent-health.png) |
| [值班交接](docs/guide.md#pi-运营简报) | 在 Pi 簡報中分別查看部署回報、模型設定和實際回應，將待確認事項加入[追蹤清單](docs/reviews/2026-12-12-operations-followup.md)。 | [Pi 簡報](docs/screenshots/pi-review.png) |

核對[業務位址涵蓋範圍](docs/reviews/2026-12-12-coverage.md)時，系統會比對授權清單、執行個體綁定的位址和近期心跳。系統不會主動掃描網段，能否從外部連線需另行驗證。

**無需模型即可執行。** AI 分析、將原始封包轉送至模型、網頁探測防護與互動功能預設關閉。可以為個別執行個體啟用[互動](docs/guide.md#交互与探测防护)，在本機模擬回應。模擬終端機不執行系統指令。[專用模型](docs/reviews/2026-12-13-model.md)已完成設定也不代表服務可用。

## 選擇安裝包

**Server** 提供主控台、管理 API 和節點閘道，需要 [MySQL 8](docs/guide.md#准备数据库)。**Agent** 在節點上監聽連接埠、監控[誘餌](docs/guide.md#蜜饵与被动感知)並回傳事件。內建節點也會執行獨立的 Agent 服務。

| 用途 | 套件 | Linux | Windows |
| --- | --- | --- | --- |
| 首次部署，含本機 Agent 和供其他節點下載的檔案 | `honeynet-server` | amd64、arm64 | amd64、386 |
| [接入獨立節點](docs/guide.md#接入远程节点)，無需本機資料庫 | `honeynet-agent` | amd64、arm64 | amd64、386 |

v0.28.2 提供上述 Linux（`.tar.gz`）和 Windows（`.zip`）附件。也可從原始碼[建置](docs/guide.md#构建发布包)不含 Agent 和節點下載檔的 Server-only 套件，以及適用於 Linux 386、arm（ARMv7）和 loong64 的獨立 Agent 套件。

[ClickHouse](docs/guide.md#配置-clickhouse) 是選用的事件分析資料庫。Linux 安裝程式預設透過 Docker Compose v2 部署，Windows 需另行設定外部執行個體。未啟用時，事件儲存在 MySQL。

## Linux 單機試用

若只想驗證事件傳送與故障復原，可先執行[隔離示範](docs/isolated-demo.md)，無需安裝系統服務。既有部署請直接閱讀[升級與復原](#升級與復原)。

**準備一台全新的 Linux amd64 隔離主機。** 安裝程式會啟動系統服務並寫入資料庫，內建 Agent 預設以 root 身分執行。

- 準備 systemd、sudo、Bash、tar、sha256sum、curl 和 Python 3（建議 3.11 以上）。curl 與 Python 需支援 TLS 1.3。
- 在 MySQL 8 [建立專用的空白資料庫](docs/guide.md#准备数据库)，授予應用程式帳號建立資料表與遷移結構的權限。
- 從 [v0.28.2 發行頁](https://github.com/Ta0ing/Honeynet/releases/tag/v0.28.2)下載下方完整安裝包與檔名加上 `.sha256` 的校驗檔，放在同一個空目錄。GitHub 自動產生的原始碼壓縮檔不含編譯好的程式。

本例略過 ClickHouse，無需 Docker。主控台、閘道和五個初始蜜罐只監聽本機迴路位址，遠端節點無法連線。後續新增執行個體時，需個別選擇綁定位址。多節點部署請先[規劃網路](docs/guide.md#规划网络)。

**驗證並安裝。** 在下載目錄以互動式 Bash 執行。校驗失敗即停止。依提示輸入 MySQL 連線字串，妥善保存安裝程式首次顯示的管理員密碼，驗收時再依提示輸入。

```bash
(
  set -eu
  archive=honeynet-server-0.28.2-linux-amd64.tar.gz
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
  sudo python3 scripts/check-first-boot.py --version 0.28.2 --console-port 8080
)
```

**驗證第一筆事件。** 看到 `PASS` 後，依[憑證與登入說明](docs/guide.md#证书与登录)核對 CA 指紋，僅信任 CA 公開憑證。在本機開啟 `https://127.0.0.1:8080` 登入，再瀏覽 `http://127.0.0.1:18080/`，到主控台的「调查 → 攻击事件」查找這次存取紀錄。

## Windows 安裝

在支援 TLS 1.3 的全新主機上準備 MySQL 8，以系統管理員身分開啟 PowerShell。以 amd64 完整安裝包為例，下載 `honeynet-server-0.28.2-windows-amd64.zip` 和對應的 `.zip.sha256` 檔案。

[Windows 安裝手冊](docs/guide.md#windows-安装)沿用舊版範例。請將範例中壓縮檔和解壓縮目錄的版本號都換成 `0.28.2`，用 `Get-FileHash` 核對 SHA-256，驗證成功後再解壓縮。單機試用時，請依手冊保留迴路位址、`-ConsoleTLS` 和 `-LocalBuiltin` 參數執行 `scripts/install-server.ps1`。

## 升級與復原

1. [備份並驗證復原程序](docs/guide.md#备份与迁移)。保留舊版安裝包、MySQL 資料、設定、PKI、已簽署的快照和節點狀態。使用 ClickHouse 時需另行備份。對既有資料庫執行遷移前檢查，遇到 `BLOCK` 請停止升級。
2. 沿用原安裝模式，先升級 Server，再更新獨立 Agent。只有 Linux 支援[遠端分批升級](docs/guide.md#agent-灰度升级)，Windows 使用離線安裝包。既有節點須更新 Agent 才能套用 v0.28.2 的事件傳送、佇列復原與停止監聽修正。
3. 核對實際版本、設定套用結果、規則、監聽狀態與事件傳送情形。還原舊檔案不會撤銷資料庫結構變更。[降級前請檢查相容性](docs/guide.md#退回旧版本)。

## 開發與測試

從原始碼儲存庫的根目錄執行。使用 Go 1.26.12、Node.js 22.19.0 或更新版本、npm、Python 3.8+ 和 GNU Make。SQLite 測試需啟用 CGO 並備妥 C 編譯器。

```bash
npm --prefix web ci --ignore-scripts
make test
make release-server VERSION=0.28.2-dev TARGET_OS=linux TARGET_ARCH=amd64
```

開發套件位於 `dist/`。[開發與驗證](docs/guide.md#开发与验证) · [貢獻指南](CONTRIBUTING.md)

## 授權與回饋

專案自有程式碼採用 [PolyForm Noncommercial License 1.0.0](LICENSE)，僅限條款允許的用途。散布時須附上授權條款或其網址，並保留 `Required Notice`。第三方材料適用[各自的條款](THIRD_PARTY_NOTICES.md)，再散布前須逐項確認[被動偵測規則](THIRD_PARTY_NOTICES.md#passive-detection-rules)的授權。

顯示時遮蔽敏感資料並不會刪除已儲存的原始事件。請限制資料庫、日誌和備份的存取權限，勿執行擷取的指令或開啟可疑附件。一般問題可提交 [Issue](https://github.com/Ta0ing/Honeynet/issues)。漏洞請依[安全政策](SECURITY.md)私下通報，勿公開真實事件、設定或認證資訊。
