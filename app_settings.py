#!/usr/bin/env python3
"""後台可調整的判定標準（config/settings.json）

目前只有「重大」的判定門檻：
- cvss_major：CVSS 分數達此值才算「重大」（預設 7.0）
- cvss_critical：達此值算「危急」（預設 9.0）
- news_as_major：沒有 CVE 分數的情資（多為新聞）是否仍列入高優先（預設 是）

所有模組（情資監控、日報、週報、月報、事件管理）都透過本模組判定，
後台改完門檻立即生效，不需重新抓取資料。
"""

import json
import logging
import os
import threading

from config import SETTINGS_FILE

_logger = logging.getLogger("app_settings")

DEFAULTS = {
    "cvss_major": 7.0,
    "cvss_critical": 9.0,
    "news_as_major": True,
}

# 4.0 以下一律 low、4.0~門檻之間一律 medium（中風險固定門檻）
MEDIUM_FLOOR = 4.0

_lock = threading.Lock()
_cache = None


def _atomic_write(path, data):
    """原子寫入（先寫暫存檔再 replace，避免半截檔案）"""
    os.makedirs(os.path.dirname(str(path)), exist_ok=True)
    tmp = str(path) + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    os.replace(tmp, str(path))


def _coerce(raw):
    """把外部資料收斂成合法設定（缺值補預設、數值夾在 0~10）"""
    data = dict(DEFAULTS)
    if isinstance(raw, dict):
        for key in ("cvss_major", "cvss_critical"):
            try:
                val = float(raw[key])
            except (KeyError, TypeError, ValueError):
                continue
            data[key] = min(10.0, max(0.0, round(val, 1)))
        if "news_as_major" in raw:
            data["news_as_major"] = bool(raw["news_as_major"])
    # 危急門檻不得低於重大門檻
    if data["cvss_critical"] < data["cvss_major"]:
        data["cvss_critical"] = data["cvss_major"]
    return data


def load():
    """讀取設定（記憶體快取；檔案變動時自動重載）"""
    global _cache
    with _lock:
        if _cache is not None:
            return dict(_cache)
        raw = {}
        try:
            with open(SETTINGS_FILE, encoding="utf-8") as f:
                raw = json.load(f)
        except FileNotFoundError:
            pass
        except Exception as e:
            _logger.warning("讀取設定檔失敗（改用預設值）: %s", e)
        _cache = _coerce(raw)
        return dict(_cache)


def save(payload):
    """儲存設定並立即生效"""
    global _cache
    data = _coerce(payload)
    _atomic_write(SETTINGS_FILE, data)
    with _lock:
        _cache = data
    _logger.info(
        "判定標準已更新：CVSS 重大門檻 %.1f、危急門檻 %.1f、無 CVE 情資列入高優先=%s",
        data["cvss_major"],
        data["cvss_critical"],
        data["news_as_major"],
    )
    return dict(data)


def reload():
    """丟棄快取，下次取用時重讀檔案"""
    global _cache
    with _lock:
        _cache = None


def major_threshold():
    return load()["cvss_major"]


def critical_threshold():
    return load()["cvss_critical"]


def severity_of(score):
    """依目前門檻把 CVSS 分數轉成 critical/high/medium/low/unknown"""
    if score is None:
        return "unknown"
    try:
        score = float(score)
    except (TypeError, ValueError):
        return "unknown"
    cfg = load()
    if score >= cfg["cvss_critical"]:
        return "critical"
    if score >= cfg["cvss_major"]:
        return "high"
    if score >= MEDIUM_FLOOR:
        return "medium"
    return "low"


def is_major(item):
    """這筆情資算不算「重大」

    - 有 CVSS 分數 → 一律以分數為準（>= 重大門檻）
    - 沒分數（無 CVE 或 NVD 查無）→ 依 news_as_major 與關鍵字嚴重度判定
    """
    score = item.get("cvss_score")
    if score is not None:
        try:
            return float(score) >= major_threshold()
        except (TypeError, ValueError):
            pass
    if not load()["news_as_major"]:
        return False
    # CISA KEV 為「已知遭利用」，即使查無分數也算重大
    if item.get("category") == "cisa_urgent":
        return True
    level = str(item.get("priority") or item.get("severity") or "").lower()
    return level in ("critical", "high", "urgent")
