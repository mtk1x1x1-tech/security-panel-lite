#!/usr/bin/env python3
"""Shared configuration (Lite) — 所有模組共用的路徑與目錄。

⚠️ LITE 版本：移除 EASM、SpiderFoot、Email、Assets、Vuln、Threat Feed 相關路徑
所有路徑從 this file 的位置（= workspace 根目錄）計算，
不受執行環境（CWD / WSL / Windows / 測試）影響。
"""

from pathlib import Path

# 嚴格以 config.py 的所在目錄為根目錄
BASE_DIR: Path = Path(__file__).resolve().parent

# ── 資料目錄 ────────────────────────────────────────────────────────────
DATA_DIR: Path = BASE_DIR / "data"

# security_monitor.py — 歷史情資
HISTORY_DIR: Path = DATA_DIR / "history"
WEEKLY_DIR: Path = DATA_DIR / "weekly"
MONTHLY_DIR: Path = DATA_DIR / "monthly"
PARTIAL_DIR: Path = DATA_DIR / "partial"

# service_monitor.py — 站台狀態
STATUS_DIR: Path = DATA_DIR / "status_history"
CACHE_FILE: Path = STATUS_DIR / "latest_status.json"
UPTIME_HISTORY_FILE: Path = STATUS_DIR / "uptime_history.json"

# service_monitor.py — 站台設定
CONFIG_FILE: Path = BASE_DIR / "monitored_sites.ini"

# service_monitor.py — 站台技術指紋（每日更新一次）
SERVICE_ASSETS_FILE: Path = DATA_DIR / "service_assets.json"

# app_settings.py — 後台可調整的判定標準（CVSS 門檻等）
SETTINGS_FILE: Path = BASE_DIR / "config" / "settings.json"

# server.py — 卡片設定（Lite 版固定 4 張卡片，不需外部設定檔）
CARDS_CONFIG_FILE: Path = BASE_DIR / "config" / "cards.json"

# llm_config.py — LLM 連線設定（後台寫入，程式以 llm_config.chat() 呼叫）
LLM_CONFIG_FILE: Path = BASE_DIR / "config" / "llm_config.ini"

# web_assets.py — 網站資產清單與掃描結果（技術指紋、安全標頭）
WEB_ASSETS_FILE: Path = DATA_DIR / "web_assets.json"

# incidents.py — 事件管理
INCIDENTS_FILE: Path = DATA_DIR / "incidents.json"
ALERTS_FILE: Path = DATA_DIR / "asset_alerts.json"
SYNC_STAMP_FILE: Path = DATA_DIR / "incidents.last_sync"
REVIEW_CACHE_FILE: Path = DATA_DIR / "incident_reviews.json"

# 確保資料目錄存在（被任意模組 import 時自動建立）
for _dir in (DATA_DIR, HISTORY_DIR, WEEKLY_DIR, MONTHLY_DIR, PARTIAL_DIR, STATUS_DIR):
    _dir.mkdir(parents=True, exist_ok=True)