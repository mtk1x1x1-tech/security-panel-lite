# Security Panel Lite — 程式架構規格書 (v1.0.0)

> **版本**: 1.0.0-lite  
> **更新日期**: 2026-12-10

---

## 1. 整體架構

```
┌─────────────────────────────────────────────────────────────────┐
│                      Security Panel Lite                        │
├─────────────────────────────────────────────────────────────────┤
│  server.py                    │  HTTP Server + 路由分派         │
├───────────────────────────────┼─────────────────────────────────┤
│  security_monitor.py          │  情資引擎 + 趨勢分析            │
│  service_monitor.py           │  服務監控引擎                   │
│  incidents.py                 │  事件管理引擎                   │
├───────────────────────────────┼─────────────────────────────────┤
│  config.py                    │  共用路徑常數                   │
│  utils.py                     │  通用工具（原子寫入、SSRF防護等） │
│  http_client.py               │  統一 HTTP 客戶端               │
│  bg_module.py                 │  背景更新（JsonCache/RefreshGuard）│
│  crypto.py                    │  加密工具（AEAD + XOR 相容）     │
│  nvd_cache.py                 │  NVD API 快取與限速             │
│  correlation.py               │  跨模組關聯（風險評分）          │
├───────────────────────────────┼─────────────────────────────────┤
│  templates/                   │  5 個 HTML 頁面                 │
│  static/                      │  CSS/JS 前端資源                │
│  data/                        │  JSON 資料檔（Git 忽略）         │
│  backups/                     │  自動備份                       │
└─────────────────────────────────────────────────────────────────┘
```

---

## 2. 模組職責

### 2.1 server.py — 入口點與路由
- **職責**：HTTP Server 啟動、靜態檔案服務、路由分派、依賴注入
- **路由表**：
  - GET：`_ROUTE_GET`（17 個端點）
  - POST：`_ROUTE_POST`（13 個端點）
- **初始化順序**：建立三大監控器實例 → 啟動背景更新 → 啟動 Server

### 2.2 security_monitor.py — 情資引擎
- **核心類別**：`SecurityMonitor`
- **主要方法**：
  - `fetch_and_build()` — 抓取 RSS、分類、儲存、更新週月報
  - `get_today_summary()` — 首頁卡片摘要
  - `get_weekly_report()` / `get_monthly_report()` — 週月報
  - `get_trend_data()` — 趨勢分析資料
- **資料流**：RSS → 解析 → 分類 → 每日 JSON → 週月報彙總

### 2.3 service_monitor.py — 服務監控引擎
- **核心類別**：`ServiceMonitor`
- **主要方法**：
  - `refresh_all()` — 背景全量檢測
  - `check_site(host)` — 手動單站檢測
  - `get_sites()` / `get_status()` — 狀態查詢
  - `get_uptime_history()` / `get_assets()` — 歷史與指紋
- **資料流**：INI 設定 → HTTP 檢測 → 狀態快取 → Uptime 歷史 → 技術指紋（每日）

### 2.4 incidents.py — 事件管理引擎
- **核心類別**：`IncidentManager`
- **狀態機**：`VALID_STATUSES` + `STATUS_TRANSITIONS`
- **主要方法**：
  - CRUD：`create_incident`、`update_incident`、`acknowledge`、`snooze`、`close`、`reopen`、`add_note`
  - 查詢：`list_incidents`、`get_detail`、`get_timeline`、`get_stats`
  - 同步：`sync_from_sources()`（從 asset_alerts.json）
- **資料流**：外部告警 → 去重 → 開案 → 狀態流轉 → Timeline 留痕

---

## 3. 共用基礎設施

### 3.1 config.py — 路徑常數
```python
BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
HISTORY_DIR = DATA_DIR / "history"
WEEKLY_DIR = DATA_DIR / "weekly"
MONTHLY_DIR = DATA_DIR / "monthly"
PARTIAL_DIR = DATA_DIR / "partial"
STATUS_DIR = DATA_DIR / "status_history"
INCIDENTS_FILE = DATA_DIR / "incidents.json"
ALERTS_FILE = DATA_DIR / "asset_alerts.json"
```
- 所有路徑以 `config.py` 所在目錄為根，不受 CWD 影響
- `import config` 時自動建立目錄

### 3.2 utils.py — 通用工具
| 函式 | 用途 |
|------|------|
| `atomic_write()` / `atomic_write_json()` | 原子寫入（暫存檔 + os.replace） |
| `cleanup_old_files()` | 清理舊 JSON 檔 |
| `cvss_severity()` | CVSS 分數轉嚴重度標籤 |
| `get_ssl_expiry()` | SSL 憑證到期天數 |
| `is_public_http_url()` | SSRF 防護：檢查公開位址 |
| `ssrf_safe_urlopen()` | SSRF 安全 urlopen（重導向也驗證） |
| `parse_post_body()` | POST body 解析（JSON/form-data/multipart） |

### 3.3 http_client.py — HTTP 客戶端
- `http_get_json()` / `http_get_text()` — 統一 UA、TLS 驗證、逾時
- `make_ssl_context(verify)` — 可控制是否驗證憑證

### 3.4 bg_module.py — 背景更新
- **JsonCache**：檔案 mtime 判斷過期、原子寫入
- **RefreshGuard**：執行緒鎖防重疊、狀態查詢、非阻塞觸發

### 3.5 crypto.py — 加密工具
- **AEAD (Fernet)**：`cryptography` 套件可用時啟用
- **XOR 混淆 (v2/v1)**：向後相容，PBKDF2 10 萬次迭代
- **Namespace 隔離**：不同模組用不同 master key 尾綴

### 3.6 nvd_cache.py — NVD API 快取
- **限速**：全域鎖 + 6.5 秒間隔（5 req/30s）
- **TTL**：有分數 90 天、無分數 24 小時、404 一年
- **429 處理**：等待 35 秒重試一次
- **跨程序合併**：寫入前重讀磁碟合併避免丟失

### 3.7 correlation.py — 跨模組關聯
- **三來源**：KEV/NVD (vuln_tracker) + 資產告警 + 情資歷史
- **風險分計算**：KEV 40 + 勒索 15 + CVSS 20 + 資產 20 + 情資 5 = 100
- **快取策略**：三檔案 mtime 簽章，任一變更即失效

---

## 4. 資料流向

### 4.1 情資流向
```
RSS Feeds
    ↓
SecurityMonitor.fetch_and_build()
    ↓
解析 → 分類 → 提取 CVE/關鍵字
    ↓
data/history/YYYY-MM-DD.json (原子寫入)
    ↓
更新週報 data/weekly/YYYY-WNN.json
    ↓
更新月報 data/monthly/YYYY-MM.json
    ↓
清理舊檔 (90/365/1095 天)
```

### 4.2 服務監控流向
```
monitored_sites.ini
    ↓
ServiceMonitor.refresh_all() (背景/手動)
    ↓
並發檢測各站台 (HTTP + SSL)
    ↓
data/status_history/latest_status.json (快取)
    ↓
data/status_history/uptime_history.json (Uptime 歷史)
    ↓
data/service_assets.json (技術指紋，每日更新)
```

### 4.3 事件管理流向
```
asset_alerts.json (外部來源)
    ↓
IncidentManager.sync_from_sources()
    ↓
去重 (source_ref) → 建立事件 → 寫入 incidents.json
    ↓
使用者操作 (確認/延後/結案/備註)
    ↓
狀態機驗證 → Timeline 留痕 → 更新 incidents.json
```

---

## 5. 並發與鎖機制

| 資源 | 鎖類型 | 範圍 |
|------|--------|------|
| `incidents.json` 寫入 | `threading.Lock` | `IncidentManager._lock` |
| NVD 快取記憶體 | `threading.Lock` | `nvd_cache._cache_lock` |
| NVD 網路請求 | `threading.Lock` | `nvd_cache._net_lock` (全域限速) |
| Uptime 歷史寫入 | `threading.Lock` | `ServiceMonitor._uptime_lock` |
| 背景更新防重疊 | `threading.Lock` | `RefreshGuard._lock` |

---

## 6. 前端架構

### 6.1 樣式系統
- **design-tokens.css** — 設計語彙（色彩、間距、字型、陰影、斷點）
- **ui-components.css** — 共用元件（按鈕、卡片、表格、Modal、Toast 等）
- **無 CSS 框架** — 純 CSS 變數 + BEM 風格類別

### 6.2 JavaScript
- **ui.js** — 共用邏輯（API 封裝、日期格式化、Toast、防抖、本地儲存）
- **各頁面內嵌 script** — 頁面專用邏輯（圖表渲染、表格互動、Modal 操作）
- **Chart.js 4.x** — CDN 載入，用於趨勢分析、Uptime 圖表

### 6.3 頁面對應
| 頁面 | 模板 | 主要功能 |
|------|------|----------|
| 首頁 | `index.html` | 4 卡片儀表板、快速操作、近期事件 |
| 情資日報 | `dashboard.html` | 分頁籤顯示 4 分類情資 |
| 趨勢分析 | `weekly.html` | 4 張圖表 + 關鍵字/CVE 表格 |
| 服務監控 | `service_monitor.html` | 站台卡片網格 + Uptime 折線圖 |
| 事件管理 | `incidents.html` | 可篩選表格 + 詳情 Modal + 新增 Modal |

---

## 7. 部署架構

### 7.1 直接執行
```bash
python server.py --port 8088
```
- 需 Python 3.11+
- 可選 `cryptography` 套件啟用 AEAD

### 7.2 Docker Compose
```yaml
services:
  security-panel-lite:
    build: .
    ports: ["8088:8088"]
    volumes:
      - ./data:/app/data
      - ./backups:/app/backups
      - ./monitored_sites.ini:/app/monitored_sites.ini:ro
      - ./llm_config.ini:/app/llm_config.ini:ro
```
- 非 root 執行 (appuser)
- 健康檢查 `/health`
- 多階段建構 (builder + runtime)

### 7.3 Nginx 反向代理 (可選)
- 終結 TLS
- 靜態檔案快取
- 傳遞真實 IP

---

## 8. 擴充點

### 8.1 新增 RSS 來源
- 修改 `SecurityMonitor.DEFAULT_FEEDS` 或建立 `feeds.json`

### 8.2 新增監控站台
- 編輯 `monitored_sites.ini` 新增 section

### 8.3 啟用 LLM 分析
- 複製 `llm_config.ini.example` 為 `llm_config.ini`
- 填入 API Key、模型、提示詞
- 安裝 `openai` 套件 (`pip install -e .[llm]`)

### 8.4 自訂事件來源
- 在 `IncidentManager.sync_from_sources()` 中新增同步邏輯
- 遵循 `source` + `source_ref` 去重模式

---

## 9. 監控與可觀測性

### 9.1 日誌
- `server.log` — 按日輪替保留 7 天
- `startup_log.txt` — 啟動診斷
- 結構化：`時間 [級別] logger: 訊息`

### 9.2 健康檢查
- `GET /health` — 回傳版本、各監控器運行狀態
- `GET /version` — 版本號

### 9.3 關鍵指標
- 情資更新成功率 / 筆數
- 服務檢測成功率 / 平均回應時間
- 事件開案數 / 解決時間 / 逾期率

---

## 10. 安全性考量

| 面向 | 措施 |
|------|------|
| SSRF | `is_public_http_url()` + `ssrf_safe_urlopen()` 全鏈路防護 |
| 檔案寫入 | 原子寫入防損壞、目錄遍歷防護 |
| 機密資料 | `crypto.py` 加密儲存、檔案系統權限為第一道防線 |
| 輸入驗證 | API 端點驗證必要欄位、長度限制 (MAX_BODY_BYTES=16MB) |
| HTTPS | 建議使用 Nginx/Caddy 終結 TLS (Lite 版不內建) |
| 認證 | 無認證設計，假設內網/VPN 環境部署 |

---

## 11. 版本歷程

| 版本 | 日期 | 變更 |
|------|------|------|
| 1.0.0-lite | 2026-12-10 | 從 v3.9.2 精簡，建立架構文件 |