# Security Panel Lite 1.0.0

Windows 免安裝版：下載 `SecurityPanelLite-1.0.0-win64.zip`，解壓後雙擊 `Start.bat`，
瀏覽器就會開啟 `http://127.0.0.1:8080`。**不需要安裝 Python**，也不用打任何指令。

## 下載後三步

1. 解壓到固定資料夾（例：`D:\SOC`，不要放 `C:\Program Files`）
2. 雙擊 `Start.bat`
3. 瀏覽器自動開啟；第一次啟動時防火牆詢問請按「允許存取」

關掉黑色視窗就是停止服務。詳細說明在壓縮檔內的 `使用說明.txt`。

## 這個版本有什麼

| 功能 | 說明 |
|---|---|
| 情資監控 | CISA／台灣／國際 RSS 聚合，每日／每週／每月報告 |
| 服務監控 | HTTP/S 存活、回應時間、Uptime、憑證到期 |
| 資產檢測 | 網站技術指紋（可手動補後端技術與版本）、安全標頭、Cookie、TLS、CVE 自動比對並開事件 |
| 趨勢分析 | 關鍵字趨勢、週報／月報、圖表、可選 AI 摘要 |
| 事件管理 | 開案、確認、延後、關閉、備註 |
| 證券重訊 | 證交所重大訊息輪詢 |
| 標題翻譯 | 情資標題翻中文（可選，預設關閉，有每日上限） |

讀取頁面免登入，只有會改資料的操作需要管理密碼（第一次寫入時設定）。

## 系統需求

- **Windows 10／11（64 位元）**：直接用壓縮檔，內附 Python 3.12.10
- 其他平台：`python server.py`（Python 3.11+，零第三方套件）
- Docker：`docker compose up -d`（`http://localhost:8088`）

## 內容物

- `SecurityPanelLite-1.0.0-win64.zip`（11.7 MB）：程式、範本、靜態檔、內附 Python、`Start.bat`、`使用說明.txt`
- 原始碼 zip／tar.gz：GitHub 自動提供

## 已知限制

- 資產檢測只做網址表面檢查（標頭、Cookie、TLS、指紋），沒有連接埠掃描，也不做漏洞利用
- 內附的 `python.exe` 未加簽章，防毒軟體可能誤報
- 壓縮檔不包含 `config/auth.ini`，管理密碼由使用者第一次寫入時自行設定
- `docker compose` 設定已改為零依賴版本，未在 CI 實測

## 授權

MIT License
