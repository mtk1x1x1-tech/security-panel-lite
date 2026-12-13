# Security Panel Lite - AI 開發守則

## ⚠️ 最高優先級：語言規則

**所有回覆必須使用繁體中文（台灣正體）。**

- 禁止使用英文自然語言段落
- 程式碼、變數名、路徑、錯誤訊息、API 回應等技術內容除外（不可避免）
- 違反此規則 = 立即停止、重寫

---

## 專案資訊

- **專案類型**：Security Panel Lite（精簡版）
- **目錄**：`D:\LAB\security-panel-lite\`
- **完整版**：`D:\LAB\security-panel\`（請勿混淆）
- **功能範圍**：僅 4 大功能（情資監控、服務監控、趨勢分析、事件管理）

---

## 禁止事項

- ❌ 新增第 5 個功能頁面
- ❌ 引入 `easm`、`spiderfoot`、`email_monitor`、`assets`、`vuln_tracker`、`threat_feed`、`global_search`、`twse` 等模組
- ❌ 新增 `/settings`、`/login`、`/search`、`/correlation`、`/easm` 等路由
- ❌ 使用英文自然語言回覆使用者

---

## 開發原則

1. **最小改動** - 只改必要的檔案
2. **零依賴** - 能用標準庫就不用第三方套件
3. **向後相容** - 不破壞現有 API 契約
4. **繁體中文** - 所有註解、文件、錯誤訊息、Log 皆用繁體中文