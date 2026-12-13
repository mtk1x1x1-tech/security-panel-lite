# Security Panel Lite — 功能規格書 (v1.0.0)

> **版本**: 1.0.0-lite  
> **基礎版本**: security-panel v3.9.2  
> **更新日期**: 2026-12-10

---

## 1. 專案概覽

| 項目 | 說明 |
|------|------|
| 專案類型 | 輕量級 SOC 儀表板（單檔部署友善） |
| 核心功能 | 僅 4 大功能：情資監控、服務監控、趨勢分析、事件管理 |
| 適用場景 | 小型團隊、邊緣節點、離線環境、快速 PoC |
| 認證設計 | 無認證（假設內網/VPN 環境） |
| 部署方式 | Python 直接執行 / Docker Compose |

---

## 2. 功能規格

### 2.1 情資監控（/、/daily、/api/today）

| 子功能 | 規格 |
|--------|------|
| RSS 來源 | 內建 4 大分類：CISA 緊急、台灣威脅、國際資安新聞、廠商公告 |
| 更新頻率 | 背景排程（預設 1 小時），可手動觸發 |
| 優先級判斷 | 關鍵字匹配：critical/high/medium/low 四級 |
| CVE 提取 | 正則 `CVE-\d{4}-\d{4,}` 自動偵測 |
| 儲存格式 | `data/history/YYYY-MM-DD.json`（每日一檔） |
| 保留天數 | 90 天（可調） |
| 週報/月報 | 自動彙總生成 `data/weekly/`、`data/monthly/` |
| API 端點 | `GET /api/today` - 今日摘要統計 |

### 2.2 服務監控（/service、/api/sites、/api/status）

| 子功能 | 規格 |
|--------|------|
| 設定檔 | `monitored_sites.ini`（INI 格式，每 section 為一站台） |
| 檢測項目 | HTTP 狀態碼、回應時間、SSL 憑證到期天數 |
| 技術指紋 | Server、X-Powered-By、CDN 偵測、技術棧識別（每日更新） |
| Uptime 歷史 | 每小時記錄，保留 90 天，支援 Chart.js 圖表 |
| SSL 檢查 | 可選擇啟用，支援 cryptography / openssl 兩種方式 |
| SSRF 防護 | `is_public_http_url()` 封鎖私有/保留位址 |
| API 端點 | `GET /api/sites` - 全站台清單與狀態<br>`GET /api/status?host=` - 單站台詳情<br>`POST /api/service/check` - 手動檢測<br>`POST /api/service/refresh` - 觸發背景全量更新 |

### 2.3 趨勢分析（/trend、/api/trend、/api/weekly、/api/monthly）

| 子功能 | 規格 |
|--------|------|
| 關鍵字趨勢 | 統計 30 天內關鍵字出現頻率（Top 20） |
| 嚴重度分布 | 圖餅圖：critical/high/medium/low/info |
| CVE 趨勢 | Top 15 CVE 出現次數統計 |
| 每日計數 | 折線圖：每日情資筆數 |
| 週報/月報 | 彙總統計、Top CVE、關鍵字、嚴重度分布 |
| 圖表庫 | Chart.js 4.x（CDN 載入） |
| API 端點 | `GET /api/trend?days=30` - 趨勢資料<br>`GET /api/weekly?week=2026-W49` - 週報<br>`GET /api/monthly?month=2026-11` - 月報 |

### 2.4 事件管理（/incidents、/api/incidents）

| 子功能 | 規格 |
|--------|------|
| 狀態機 | new → acknowledged → investigating → resolved → closed |
| 狀態轉換 | 限制合法轉換（new 不能直接到 closed 等） |
| 事件來源 | security_monitor / service_monitor / asset_alert / manual |
| 自動開案 | 從 `asset_alerts.json` 同步（去重 by source_ref） |
| CVE 關聯 | 自動查詢 NVD 快取補充描述、CVSS、CPE |
| Timeline | 每次狀態變更、備註、延後、確認皆留痕 |
| 延後/ Snooze | 指定小時數，到期自動標記過期 |
| 備註系統 | 多筆備註，時間戳、內容 |
| LLM 審核 | 選用，需設定 `llm_config.ini` |
| 匯入/匯出 | JSON 格式 |
| API 端點 | `GET /api/incidents` - 列表（支援 status/severity/limit/offset）<br>`GET /api/incident/stats` - 統計<br>`GET /api/incident/detail?id=` - 詳情<br>`GET /api/incident/timeline?id=` - 時間軸<br>`POST /api/incidents` - 建立<br>`POST /api/incident/update` - 更新<br>`POST /api/incident/acknowledge` - 確認<br>`POST /api/incident/snooze` - 延後<br>`POST /api/incident/close` - 結案<br>`POST /api/incident/reopen` - 重開<br>`POST /api/incident/add-note` - 新增備註 |

---

## 3. 資料結構

### 3.1 每日情資 (`data/history/YYYY-MM-DD.json`)

```json
{
  "date": "2026-12-10",
  "updated_at": "2026-12-10T08:30:00+00:00",
  "cisa_urgent": [...],
  "taiwan_threats": [...],
  "high_priority": [...],
  "other": [...],
  "items": [...]
}
```

### 3.2 單筆情資項目

```json
{
  "title": "CISA Alert: Apache Log4j RCE",
  "url": "https://cisa.gov/...",
  "summary": "Apache Log4j 2.x 存在 RCE 漏洞...",
  "source": "cisa.gov",
  "category": "cisa_urgent",
  "published": "Mon, 10 Dec 2026 12:00:00 GMT",
  "cves": ["CVE-2021-44228"],
  "priority": "critical",
  "severity": "critical",
  "tags": ["RCE", "LOG4J", "CVE-2021-44228"]
}
```

### 3.3 站台狀態 (`data/status_history/latest_status.json`)

```json
{
  "my-site": {
    "status": "up",
    "status_code": 200,
    "response_time": 145,
    "ssl_expiry_days": 45,
    "last_check": "2026-12-10T08:30:00+00:00",
    "error": null
  }
}
```

### 3.4 事件 (`data/incidents.json`)

```json
{
  "incidents": [
    {
      "id": "a1b2c3d4",
      "title": "[web-01] CVE-2024-XXXX RCE",
      "description": "...",
      "source": "asset_alert",
      "source_ref": "alert_123",
      "cve_id": "CVE-2024-XXXX",
      "severity": "critical",
      "status": "new",
      "assignee": "",
      "tags": ["RCE", "WEB"],
      "created_at": "2026-12-10T08:30:00+00:00",
      "updated_at": "2026-12-10T08:30:00+00:00",
      "acknowledged_at": null,
      "resolved_at": null,
      "closed_at": null,
      "snooze_until": null,
      "resolution": "",
      "timeline": [...],
      "notes": []
    }
  ],
  "meta": { "last_updated": "..." }
}
```

---

## 4. API 契約

### 4.1 通用回應格式

```json
// 成功
{ "data": ... }

// 錯誤
{ "error": "錯誤訊息" }
```

### 4.2 分頁參數

| 參數 | 型別 | 預設 | 說明 |
|------|------|------|------|
| limit | int | 50 | 每頁筆數 (max 200) |
| offset | int | 0 | 偏移量 |

---

## 5. 環境變數

| 變數 | 預設 | 說明 |
|------|------|------|
| PORT | 8088 | 監聽端口 |
| FETCH_INTERVAL | 3600 | 排程間隔（秒） |
| AUTH_PBKDF2_ITERATIONS | 600000 | PBKDF2 迭代數（測試環境自動調低） |

---

## 6. 禁止事項（架構約束）

- ❌ 新增第 5 個功能頁面
- ❌ 引入 `easm`、`spiderfoot`、`email_monitor`、`assets`、`vuln_tracker`、`threat_feed`、`global_search`、`twse` 等模組
- ❌ 新增 `/settings`、`/login`、`/search`、`/correlation`、`/easm` 等路由
- ❌ 使用英文自然語言回覆使用者（所有註解、文件、錯誤訊息、Log 必須繁體中文）

---

## 7. 版本歷程

| 版本 | 日期 | 說明 |
|------|------|------|
| 1.0.0-lite | 2026-12-10 | 初始版本，從 v3.9.2 精簡而來 |