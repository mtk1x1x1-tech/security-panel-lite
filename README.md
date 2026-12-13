# Security Panel Lite — 4 大核心功能 ＋ 網站資產檢測

> **精簡版（Lite）**：由完整版 Security Panel 簡化而來，只保留情資監控、服務監控、趨勢分析、
> 事件管理，外加網站資產檢測。完整版的 EASM、SpiderFoot、郵件監控、漏洞追蹤、APT 情資、
> 關聯分析、全域搜尋、設定面板、登入頁都**不在這一版**。
>
> 資產檢測**只處理網址（HTTP／HTTPS）**：技術指紋、安全標頭、Cookie、TLS 憑證；
> 不做主機／埠掃描，也不做漏洞利用。自動指紋看不到的技術（後端框架、資料庫、設備）
> 可以**手動填入名稱與版本**，和自動結果一起納入 CVE 比對；之後符合的 CVE 會自動開告警。

## 📸 畫面

| 首頁：情資摘要與趨勢 | 每日情資：中文標題＋英文原文 |
|---|---|
| ![首頁](docs/screenshots/01-home.png) | ![每日情資](docs/screenshots/02-daily.png) |
| **資產檢測：指紋、標頭、CVE** | **事件管理：狀態機與篩選** |
| ![資產檢測](docs/screenshots/03-assets.png) | ![事件管理](docs/screenshots/04-incidents.png) |
| **後台管理：卡片、門檻、LLM、翻譯** | **趨勢分析：週報／月報** |
| ![後台管理](docs/screenshots/05-admin.png) | ![趨勢分析](docs/screenshots/06-weekly.png) |

手機版（390px，導覽列可橫向捲動）：

![手機版](docs/screenshots/08-mobile.png)

---

## 📦 版本資訊

| 項目 | 說明 |
|------|------|
| **版本類型** | Lite (精簡版) |
| **基礎版本** | security-panel v3.9.2 |
| **目標** | 僅保留 4 大核心功能，零依賴、單檔部署友善 |
| **適用場景** | 小型團隊、邊緣節點、離線環境、快速 PoC |

---

## 🎯 保留的功能

| 功能 | 路由 | 核心模組 | 說明 |
|------|------|----------|------|
| **情資監控** | `/` `/daily` `/api/today` | `security_monitor.py` | CISA / 台灣 / 國際 RSS 聚合、日報、週報、月報 |
| **服務監控** | `/service` `/api/sites` `/api/status` | `service_monitor.py` | HTTP/S 存活檢測、回應時間、Uptime 歷史、SSL 到期、技術指紋 |
| **資產檢測** | `/assets` `/api/assets*` | `web_assets.py` `fingerprint.py` `asset_cve.py` | 網站指紋（可手動補技術）、安全標頭、Cookie、TLS、CVE 自動比對與開案 |
| **趨勢分析** | `/trend` `/api/trend` `/api/weekly` `/api/monthly` | `security_monitor.py` | 週報/月報、關鍵字趨勢、AI 深度分析、Chart.js 圖表 |
| **證券重訊** | `/twse` `/api/twse/announcements` | `twse.py` | 證交所重大訊息輪詢與列表（背景每小時更新） |
| **事件管理** | `/incidents` `/api/incidents` | `incidents.py` | 告警聚合開案、狀態機、延後/結案、LLM 審核、Timeline 留痕 |
| **後台管理** | `/admin` `/api/cards` `/api/settings` `/api/llm-config` `/api/llm-test` `/api/llm-models` `/api/translate/*` | `server.py` `app_settings.py` `llm_config.py` `translate.py` | 首頁卡片、監控站台、**重大判定門檻（CVSS）**、**LLM 連線設定**、**標題翻譯開關**、資料更新 |

---

## 🚫 明確移除的功能（禁止加回）

- ❌ EASM 外部攻擊面管理 (`/easm`, `easm.py`)
- ❌ SpiderFoot OSINT (`/spiderfoot`, `spiderfoot.py`)
- ❌ Email 監控 (`/email`, `email_monitor.py`)
- ❌ 漏洞訂閱追蹤 (`/vuln`, `vuln_tracker.py`)
- ❌ APT 情資聚合 (`/threat-feed`, `threat_feed.py`)
- ❌ 事件關聯分析 (`/correlation`, `correlation.py`) — 檔案已刪除
- ❌ 全域搜尋 (`/search`, `global_search.py`)
- ❌ 設定面板 (`/settings`, 卡片管理、Widget、LLM/EASM/SpiderFoot/Email 設定)
  → 後台統一為 `/admin`（首頁卡片／監控站台／資產檢測／判定標準／LLM 設定／資料更新，直接寫入設定檔）
- ❌ 登入頁面 (`/login`) — 只有寫入操作需要管理密碼（`config/auth.ini`，見「管理權限」章節），讀取一律免登入

> 註：`/assets` 是**使用者明確要求新增**的部分（網站技術指紋＋安全標頭＋Cookie／TLS），
> 與完整版 `assets.py`（資產清單／漏洞追蹤）不同，實作為 `web_assets.py`。

---

## 📁 目錄結構

```
security-panel-lite/
├── server.py                 ← HTTP Server（路由表與 handler）
├── security_monitor.py       ← 情資引擎 + 趨勢分析（週報/月報）
├── service_monitor.py        ← 服務監控引擎
├── web_assets.py             ← 網站資產清單、指紋/標頭掃描、掃描進度
├── fingerprint.py            ← 技術指紋辨識（Wappalyzer 式規則＋版本探測）
├── asset_cve.py              ← 資產技術指紋 × 情資 CVE 比對，命中寫入 asset_alerts.json
├── incidents.py              ← 事件管理引擎（含 LLM 開案審核）
├── twse.py                   ← 證交所重大訊息
├── reports.py                ← 週報／月報產生
├── llm_config.py             ← LLM 連線設定與呼叫（含加密 API Key）
├── app_settings.py           ← 重大情資判定門檻
├── translate.py              ← 標題翻譯（Google 翻譯；預設停用、有快取與每日額度上限）
├── config.py                 ← 共用路徑設定
├── utils.py                  ← 通用工具（原子寫入/備份/SSRF 防護）
├── auth.py                   ← 管理權限（PBKDF2 + session + 登入限流，僅寫入操作使用）
├── crypto.py                 ← 加密工具
├── bg_module.py              ← 背景模組（JsonCache/RefreshGuard）
├── http_client.py            ← HTTP 客戶端
├── nvd_cache.py              ← NVD 快取
├── data/
│   ├── history/              ← 每日情資 JSON
│   ├── weekly/               ← 週報 JSON
│   ├── monthly/              ← 月報 JSON
│   ├── status_history/       ← 服務監控歷史
│   ├── incidents.json        ← 事件資料
│   ├── asset_alerts.json     ← 資產告警（供 incidents 讀取）
│   └── web_assets.json       ← 網站資產清單與掃描結果（後台／資產頁寫入）
├── backups/                  ← 自動備份（保留 7 天）
├── templates/
│   ├── index.html            ← 首頁 SOC 儀表板
│   ├── dashboard.html        ← 情資日報頁面
│   ├── weekly.html           ← 趨勢分析頁面
│   ├── service_monitor.html  ← 服務監控頁面
│   ├── assets.html           ← 資產檢測頁面
│   ├── incidents.html        ← 事件管理頁面
│   ├── twse.html             ← 證券重訊頁面
│   └── admin.html            ← 後台管理頁面
├── static/
│   ├── ui.js                 ← 共用前端邏輯
│   ├── admin-auth.js         ← 寫入操作的登入／首次設定密碼對話框
│   ├── header.js             ← 頁首輔助（窄螢幕自動把目前分頁捲到可見範圍）
│   ├── ui-components.css     ← 元件樣式
│   └── design-tokens.css     ← 設計語彙（含全站共用的 .header／.nav-link）
├── tests/                    ← 單元測試
├── docs/
│   ├── SPEC.md               ← 功能規格書
│   └── ARCHITECTURE.md       ← 程式規格書
├── monitored_sites.ini       ← 服務監控站台設定（後台寫入）
├── config/
│   ├── cards.json            ← 首頁卡片順序／寬度（後台寫入）
│   ├── settings.json         ← 重大判定門檻（後台寫入）
│   ├── llm_config.ini        ← LLM 連線設定，API Key 加密存放（後台寫入）
│   ├── auth.ini              ← 管理密碼雜湊（第一次寫入時由前端設定）
│   ├── translate.json        ← 標題翻譯開關（後台寫入，預設停用）
├── server.log                ← 執行日誌
├── pyproject.toml            ← 專案設定
├── docker-compose.yml        ← Docker 部署
├── Dockerfile                ← Docker 映像
└── README.md                 ← 本文件
```

---

## 🔍 資產檢測（`/assets`）

對外網站的基本安全體檢。**掃描**（指紋／標頭／Cookie／TLS）是手動啟動、不排程；
但**CVE 比對與開案是背景自動**：每次情資更新（預設每 60 分鐘）會拿已掃描的技術去比對新情資裡的 CVE，
命中就寫入 `data/asset_alerts.json`，並自動建立事件（`/incidents`，來源「資產告警」）。

流程是：**新增網站 → 掃描一次 → 之後有符合的 CVE 就會自己出現告警**。

| 檢查項目 | 內容 |
|----------|------|
| 技術指紋 | Wappalyzer 式規則比對（HTML／標頭／Cookie／script 路徑／meta），再做一次版本探測；輸出技術名稱、分類、版本、版本來源 |
| HTTP 資訊 | 狀態碼、最終網址、回應時間、`Server`、`X-Powered-By`、版本外露 |
| TLS 憑證 | 剩餘天數、憑證驗證錯誤 |
| 安全回應標頭 | CSP、HSTS、X-Frame-Options、X-Content-Type-Options、Referrer-Policy、Permissions-Policy 等逐項檢查並給 0–100 分 |
| Cookie 屬性 | `Secure`／`HttpOnly`／`SameSite` 缺漏 |

操作方式：

1. `/assets` →「新增網站」或「匯入服務監控站台」。
2. 卡片上按「重新檢測」＝指紋＋標頭＋Cookie＋TLS。
3. 「詳情」看逐項結果；「全部掃描」會依序跑完清單。
4. 同一時間只允許一個掃描，前端輪詢 `/api/assets/scan/status`。
5. 掃描完成後會立刻比對一次 CVE；之後每次背景排程（每 60 分鐘）再比對新情資，命中就開事件。

> **只能掃公開網站**：新增時與每次掃描前都會檢查目標是不是公開位址（私有、loopback、link-local、雲端中繼資料等一律拒絕，
> 含 `0.0.0.0`、`2130706433`、`0x7f000001`、`[::ffff:127.0.0.1]` 等寫法），HTTP 抓取與 TLS 檢查都走同一套 SSRF 防護。
>
> **範圍限制**：只做「網頁表面」檢測——給它一個 URL，看回應標頭、Cookie、TLS 與技術指紋。
> 沒有連接埠掃描、主機探測、子網域列舉，也不會嘗試任何漏洞利用。

### 手動填入技術（掃描抓不到的部分）

自動指紋只看得到前端與標頭外露的線索，看不到後端框架、資料庫、內部設備版本。
「編輯」視窗有「手動填入技術」區塊，可自行補上名稱與版本：

- 儲存在資產的 `manual_techs`，**獨立於 `fingerprint`**，重新掃描不會被蓋掉。
- 卡片與詳情會以虛線標籤、「手動」字樣區分。
- CVE 比對時與自動指紋一起納入；同名時**手動填的版本優先**（版本比指紋推測可靠）。
- 表單提供常見產品名建議（Apache HTTP Server、Microsoft Exchange、F5 BIG-IP…），
  名稱請用 NVD 的官方產品名，版本填了信心才會到 `high`；同名最多 30 筆。
- 存檔後若清單有變動，會自動觸發一次 CVE 比對。

> 例：只知道對方用 Apache 2.4.49、WordPress 6.0，就在編輯視窗各加一筆；
> 之後情資出現對應 CVE 時，一樣會寫入 `asset_alerts.json` 並開事件。

### 資產 × CVE 比對（`asset_cve.py`）

掃描完成後會自動比對，也可按「CVE 比對」手動觸發（`POST /api/assets/match`，`GET /api/assets/match/status` 看進度）。

| 步驟 | 說明 |
|------|------|
| 取情資 CVE | 讀 `data/history/*.json` 近 14 天 `items[].cves` |
| 取受影響產品 | 讀 `data/nvd_cache.json` 的 CPE（`cpe:2.3:a:廠商:產品:版本`）；快取沒有才限量即時抓 NVD（每筆約 6.5 秒，單次上限由 `fetch_limit` 控制） |
| 比對 | 只做技術名稱正規化後**完全相符**或別名對照（例：`ASP.NET` → `aspnet`／`net_framework`），不做模糊包含，避免 JavaScript 被當成 Java |
| 版本判斷 | CPE 版本 `*`／`-`＝NVD 未限定 → 低信心、需人工確認；有具體版本時，資產版本等於或低於它才算命中 |
| 寫入 | 命中寫入 `data/asset_alerts.json`（同一「資產＋CVE」不重複，`acknowledged` 保留） |
| 開案 | `incidents.sync_from_sources()` 讀 `asset_alerts.json` 自動建立事件（來源 `asset_alert`） |

命中的資產卡片右上會顯示 `CVE n`，詳情面板有「CVE 命中」表格。

**可點的標註**

| 位置 | 點擊後 |
|------|--------|
| 卡片右上狀態標籤（如「安全標頭不足」） | 開啟詳情並捲到「安全回應標頭」 |
| 卡片右上 `CVE n` | 開啟詳情並捲到「CVE 命中」 |
| 統計卡「標頭不足」 | 只顯示標頭分數 < 60 的資產（再點一次取消） |
| 統計卡「CVE 命中」 | 只顯示有 CVE 命中的資產（再點一次取消） |
| 統計卡「網站資產」 | 清除篩選，顯示全部 |

---

## 🤖 LLM 功能（後台「LLM 設定」）

在 `/admin` →「LLM 設定」填入 OpenAI 相容端點（Base URL／模型／API Key），勾選「啟用 AI 分析」後，
下列功能會自動接手；任何一步失敗都會退回原本的規則引擎，不會讓頁面或背景工作壞掉。

> **沒有 API Key？** NVIDIA 有免費額度：到 [build.nvidia.com](https://build.nvidia.com) 註冊後建立 API Key，
> Base URL 填 `https://integrate.api.nvidia.com/v1`，模型填該模型頁提供的 id
> （例 `meta/llama-3.1-70b-instruct`），走的是同一套 OpenAI 相容介面。

| 功能 | 觸發時機 | 行為 | 開關 |
|------|----------|------|------|
| 週報／月報摘要 | 產生週報／月報 | 覆寫高階摘要、態勢、關鍵風險、攻擊趨勢、影響分析、修補建議，並標記 `ai_powered` | 啟用 AI 分析 |
| 情資 AI 過濾 | 每次抓取情資 | 對沒有 CVE 的一般新聞批次判斷是否為真威脅，非威脅歸到「其他」 | 情資 AI 過濾 |
| 日報 AI 深度分析 | 每日情資建立時 | 產生態勢、關鍵風險、攻擊趨勢、影響分析、建議，顯示在 `/daily` 頂部 | 日報 AI 深度分析 |
| 事件開案審核 | 資產告警同步 | 開案前確認情資是否真的影響該資產技術；同一告警 7 天內不重複詢問 | 事件開案 AI 審核 |
| 重訊 AI 驗證 | 證交所第 26 款公告 | 未命中資安關鍵字時，再由 LLM 判斷是否為真正的資安事件 | 重訊 AI 驗證 |

程式呼叫方式：

```python
import llm_config

if llm_config.is_available():
    text = llm_config.try_chat([{"role": "user", "content": "重點摘要"}])  # 失敗回 None
    data = llm_config.try_json([...])                                     # 自動解析 JSON
    ok   = llm_config.yes_no("這是否為資安事件？")                          # True / False / None
```

`base_url` 僅允許公開位址或本機端點（`localhost`／`127.0.0.1`／`::1`），其餘一律拒絕（SSRF 防護）；
API Key 以 `crypto` 加密後寫入 `config/llm_config.ini`（`enc:` 前綴），後台只顯示遮罩字串。

---

## 🌐 標題翻譯（後台「資料更新」）

預設**停用**。勾選「啟用標題翻譯」後，按「翻譯今日標題」會把英文標題翻成繁體中文；
結果寫回當日歷史檔的 `title_zh`，`/daily` 以中文為主、英文原文顯示在下方小字，首頁跑馬燈也優先顯示中文。

避免翻譯額度被用光、被 Google 封鎖的做法：

| 保護 | 行為 |
|------|------|
| 預設關閉 | 沒勾選就不會發任何請求 |
| 只翻需要的 | 只翻英文標題，順序 CISA > 台灣 > 重大 > 其他 |
| 快取優先 | 同一標題只翻一次（`data/translate_cache.json`），命中不計額度 |
| 每次上限 | 每次最多 20 筆（`RUN_LIMIT`） |
| 每日上限 | 每天最多 40 筆（`DAILY_CAP`），快取命中不計 |
| 限流煞車 | 遇到 HTTP 429 立刻停止，並暫停 6 小時（`COOLDOWN_SECONDS`） |
| 連續失敗 | 連續失敗 3 次即停止本次翻譯 |

用量與封鎖狀態存在 `data/translate_usage.json`，後台會顯示「今日已翻／快取／待翻／暫停至」。
要提前解除封鎖，把該檔的 `blocked_until` 改成 `0`（或刪檔）即可，但建議先確認 Google 已恢復。

| 方法 | 路徑 | 說明 |
|------|------|------|
| GET | `/api/translate/status` | 開關、今日用量、剩餘額度、待翻筆數（免登入） |
| POST | `/api/translate/settings` | `{"enabled": true}` 開關（需管理權限） |
| POST | `/api/translate/run` | `{"limit": 20, "date": "2026-12-13"}` 執行翻譯，`date` 省略＝今天（需管理權限） |

---

## 🔐 管理權限（只有寫入操作需要）

讀取（所有頁面與查詢 API）**不需要登入**；只有「會改變資料」的操作需要管理密碼：

| 類別 | 端點（例） |
|------|------------|
| 改設定 | `POST /api/settings`、`POST/PUT /api/cards`、`POST /api/llm-config`、`POST /api/llm-test|models`、`POST /api/translate/settings|run` |
| 站台／資產 | `POST /api/sites/add|update|delete`、`POST /api/assets/add|update|delete|import|scan|match` |
| 事件 | `POST /api/incidents`、`/api/incident/update|acknowledge|snooze|close|reopen|add-note` |
| 強制更新 | `GET /api/today/force`、`/api/weekly/force`、`/api/monthly?mode=force`、`POST /api/security/refresh`、`POST /api/service/check|refresh` |

- 第一次按寫入按鈕時，前端會跳出「設定管理密碼」（至少 8 個字元），設定後立即登入。
- 登入狀態用 `soc_session` cookie（HttpOnly、SameSite=Strict、24 小時）；重新啟動服務後需再登入。
- 同一 IP 連續失敗 5 次鎖定 15 分鐘。
- 忘記密碼：刪除 `config/auth.ini`，下次寫入時重新設定（舊 session 一併失效）。
- 腳本可用 Basic Auth（帳號留空）：

```bash
curl -u ":你的密碼" -X POST http://127.0.0.1:8080/api/settings \
  -H "Content-Type: application/json" -d '{"cvss_major":7.0}'
```

- CSRF：寫入請求若有 `Origin`／`Referer`，必須與 `Host` 同源，否則回 403。
- 靜態檔只服務 `static/` 目錄內的檔案，`..` 路徑穿越一律 404。

---

## 🚀 快速啟動

### Windows：免安裝（不需要 Python）

1. 到 [Releases](https://github.com/mtk1x1x1-tech/security-panel-lite/releases) 下載 `SecurityPanelLite-1.0.0-win64.zip`
2. 解壓到任意資料夾（例：`D:\SOC`，不要放 `C:\Program Files`）
3. 雙擊 `Start.bat` → 瀏覽器自動開啟 `http://127.0.0.1:8080`
4. 關掉黑色視窗即停止；第一次啟動時防火牆詢問請按「允許」

壓縮檔內已附 Python 3.12 執行檔，不需要安裝任何東西。詳細說明見壓縮檔內的 `使用說明.txt`。

### 用 Python 執行（3.11+，零第三方套件）

```bash
python server.py            # 預設端口 8088
python server.py --port 8080
```

### Docker

```bash
docker compose up -d        # http://localhost:8088
```

預設端口：`8088`（`Start.bat` 用 8080；環境變數 `PORT` 或 `--port` 可覆蓋）

瀏覽器打開：`http://localhost:8088`

---

## ⚙️ 環境變數

| 變數 | 預設 | 說明 |
|------|------|------|
| `PORT` | `8088` | 監聽端口 |
| `FETCH_INTERVAL` | `3600` | 排程間隔（秒） |
| `AUTH_PBKDF2_ITERATIONS` | `600000` | PBKDF2 迭代數（測試環境自動調低） |

> **注意**：Lite 版**不支援** `AUTO_TLS`、`FORCE_SECURE_COOKIES`、`TRUSTED_PROXIES` 等 HTTPS 相關變數。
> 如需 HTTPS，請使用反向代理（Nginx/Caddy）終結 TLS。

---

## 🔐 認證設計差異

| 完整版 | Lite 版 |
|--------|---------|
| PBKDF2 密碼雜湊 + Session Cookie + Basic Auth | **無認證**（假設內網/VPN 環境） |
| 登入失敗限流（5 次鎖 15 分） | 無 |
| 改密碼即清空全部 session | 不適用 |
| 卡片管理需認證 | 卡片固定 4 張，不可自訂 |

---

## 📝 開發守則（給 AI 看的）

> **如果你正在閱讀這裡準備修改代碼，請確認：**
> 1. 你在 Lite 專案目錄下（不是完整版）
> 2. 功能頁面僅限：首頁、情資監控、服務監控、資產檢測、趨勢分析、證券重訊、事件管理、後台
> 3. 你**不會**引入 `easm`、`spiderfoot`、`email_monitor`、`vuln_tracker`、`threat_feed`、`global_search` 等模組
> 4. 你**不會**新增 `/settings`、`/login`、`/search`、`/correlation`、`/easm` 等路由
> 5. 所有可調參數一律做成後台 UI 寫入設定檔，**不要**要求使用者手改 INI

---

## 📄 授權

MIT License — 同完整版