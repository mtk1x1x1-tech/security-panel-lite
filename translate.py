#!/usr/bin/env python3
"""Google 翻譯（繁體中文）— 供情資標題手動翻譯

設計原則（避免翻譯額度被用光、被 Google 封鎖）：

- 預設「未啟用」，必須在後台「資料更新」分頁勾選才會運作。
- 只翻「不含中文」的短標題；含中文或空白直接回原文。
- 先查快取（`data/translate_cache.json`），命中不發任何請求。
- 每次最多 `RUN_LIMIT` 筆、每日最多 `DAILY_CAP` 筆（實際發出的請求數）。
- 逐筆間隔 `REQUEST_GAP` 秒；遇到 HTTP 429 立刻整批停止，並鎖定
  `COOLDOWN_SECONDS`（預設 6 小時）不再發請求。
- 任何失敗都回原文，不影響頁面；失敗的結果不寫入快取。

對外介面：
    translate.is_enabled() / set_enabled(flag)
    translate.status()                 -> dict（額度、快取量、鎖定狀態）
    translate.translate_many(texts)    -> (譯文清單, 統計 dict)
    translate.has_cjk(text)
"""

import hashlib
import json
import logging
import re
import threading
import time
import urllib.error
from datetime import datetime
from urllib.parse import quote

import utils
from config import BASE_DIR, DATA_DIR

_logger = logging.getLogger("translate")

CACHE_FILE = DATA_DIR / "translate_cache.json"
USAGE_FILE = DATA_DIR / "translate_usage.json"
CONFIG_FILE = BASE_DIR / "config" / "translate.json"

ENDPOINT = "https://translate.googleapis.com/translate_a/single"
MAX_LEN = 500  # 單筆上限，超過截斷（標題通常遠低於此）
REQUEST_GAP = 0.15  # 逐筆之間的間隔，降低被限流機率

RUN_LIMIT = 20  # 單次執行最多實際翻譯幾筆
DAILY_CAP = 40  # 每日最多實際翻譯幾筆（快取命中不計）
COOLDOWN_SECONDS = 6 * 3600  # 被限流後暫停多久

_CJK = re.compile(r"[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff]")

_lock = threading.Lock()
_cache = None
_usage_lock = threading.Lock()


# ── 開關設定（config/translate.json）────────────────────────────


def load_config():
    try:
        with open(CONFIG_FILE, encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        data = {}
    except Exception as e:
        _logger.warning("讀取翻譯設定失敗（視為停用）: %s", e)
        data = {}
    if not isinstance(data, dict):
        data = {}
    return {"enabled": bool(data.get("enabled"))}


def is_enabled():
    return load_config()["enabled"]


def set_enabled(flag):
    """寫入開關設定；停用時不清快取（下次啟用可直接命中）"""
    data = {"enabled": bool(flag)}
    utils.atomic_write_json(CONFIG_FILE, data)
    _logger.info("標題翻譯已%s", "啟用" if flag else "停用")
    return data


# ── 快取 ────────────────────────────────────────────────────────


def _load_cache():
    global _cache
    if _cache is None:
        try:
            with open(CACHE_FILE, encoding="utf-8") as f:
                data = json.load(f)
            _cache = data if isinstance(data, dict) else {}
        except Exception:
            _cache = {}
    return _cache


def _save_cache():
    try:
        utils.atomic_write_json(CACHE_FILE, _cache or {})
    except Exception as e:
        _logger.warning("寫入翻譯快取失敗：%s", e)


def cache_size():
    return len(_load_cache())


def has_cjk(text):
    return bool(_CJK.search(text or ""))


def _key(text):
    return hashlib.sha1(text.encode("utf-8")).hexdigest()


# ── 額度／限流狀態（data/translate_usage.json）─────────────────


def _load_usage():
    today = datetime.now().strftime("%Y-%m-%d")
    data = {}
    try:
        with open(USAGE_FILE, encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        pass
    except Exception as e:
        _logger.warning("讀取翻譯額度失敗（重新計算）: %s", e)
    if not isinstance(data, dict):
        data = {}
    usage = {
        "date": str(data.get("date") or today),
        "count": int(data.get("count") or 0),
        "blocked_until": float(data.get("blocked_until") or 0),
        "blocked_reason": str(data.get("blocked_reason") or ""),
        "last_error": str(data.get("last_error") or ""),
    }
    if usage["date"] != today:
        # 跨日重新計算（封鎖時間若還沒過仍保留，避免當日又被鎖）
        usage["date"] = today
        usage["count"] = 0
    return usage


def _save_usage(usage):
    try:
        utils.atomic_write_json(USAGE_FILE, usage)
    except Exception as e:
        _logger.warning("寫入翻譯額度失敗：%s", e)


def _block(reason):
    """被限流：寫入封鎖時間，之後的請求直接回原文"""
    usage = _load_usage()
    usage["blocked_until"] = time.time() + COOLDOWN_SECONDS
    usage["blocked_reason"] = reason[:120]
    usage["last_error"] = reason[:200]
    _save_usage(usage)
    _logger.warning("Google 翻譯暫停 %d 小時（%s）", COOLDOWN_SECONDS // 3600, reason[:120])
    return usage


def status():
    """目前狀態：開關、今日用量、剩餘額度、封鎖時間、快取筆數"""
    usage = _load_usage()
    blocked_until = usage["blocked_until"] if usage["blocked_until"] > time.time() else 0
    return {
        "enabled": is_enabled(),
        "today_count": usage["count"],
        "daily_cap": DAILY_CAP,
        "run_limit": RUN_LIMIT,
        "remaining": max(0, DAILY_CAP - usage["count"]),
        "blocked_until": int(blocked_until),
        "blocked_reason": usage["blocked_reason"] if blocked_until else "",
        "cache_size": cache_size(),
        "last_error": usage["last_error"],
    }


# ── 翻譯 ────────────────────────────────────────────────────────


def _fetch(text):
    """呼叫 Google 翻譯端點，回傳繁中譯文；429 會往上拋 HTTPError"""
    url = ENDPOINT + "?client=gtx&sl=auto&tl=zh-TW&dt=t&q=" + quote(text, safe="")
    resp = utils.ssrf_safe_urlopen(
        url,
        timeout=15,
        headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"},
    )
    raw = resp.read().decode("utf-8", errors="replace")
    data = json.loads(raw)
    segments = data[0] if isinstance(data, list) and data else []
    parts = [seg[0] for seg in segments if isinstance(seg, list) and seg and seg[0]]
    return "".join(parts).strip()


def translate_many(texts, limit=None):
    """翻譯多筆文字，回傳 (譯文清單, 統計 dict)

    - 原文含中文、空白或未啟用翻譯 → 直接回原文，不發請求。
    - 快取命中不計入每日額度。
    - 只對前 `limit`（預設 RUN_LIMIT）筆尚未快取的文字發請求；
      其餘回原文並標記為 skipped。
    """
    out = [(t or "").strip() for t in texts]
    stats = {
        "total": len(out),
        "cached": 0,
        "translated": 0,
        "skipped": 0,
        "reason": "",
        "errors": [],
    }
    if not out:
        return out, stats

    if not is_enabled():
        stats["reason"] = "翻譯功能未啟用"
        stats["skipped"] = len(out)
        return out, stats

    usage = _load_usage()
    now = time.time()
    if usage["blocked_until"] > now:
        mins = max(1, int((usage["blocked_until"] - now) // 60))
        stats["reason"] = f"暫時停止翻譯（約 {mins} 分鐘後解鎖）"
        stats["skipped"] = len(out)
        return out, stats

    remaining = DAILY_CAP - usage["count"]
    if remaining <= 0:
        stats["reason"] = "已達今日翻譯上限"
        stats["skipped"] = len(out)
        return out, stats

    run_limit = min(int(limit or RUN_LIMIT), remaining, RUN_LIMIT)
    consecutive_errors = 0

    with _lock:
        cache = _load_cache()
        for idx, text in enumerate(out):
            if not text or has_cjk(text):
                continue
            if len(text) > MAX_LEN:
                text = text[:MAX_LEN]
            key = _key(text)
            cached = cache.get(key)
            if cached:
                out[idx] = cached
                stats["cached"] += 1
                continue
            if stats["translated"] >= run_limit:
                stats["skipped"] += 1
                continue
            try:
                translated = _fetch(text)
            except urllib.error.HTTPError as e:
                msg = f"HTTP {e.code}"
                stats["errors"].append(msg)
                usage["last_error"] = msg
                if e.code == 429:
                    usage = _block("Google 回 429（要求過多）")
                    stats["reason"] = "被 Google 限流，已停止翻譯並暫停 6 小時"
                    stats["skipped"] += len(out) - idx - 1
                    break
                consecutive_errors += 1
                if consecutive_errors >= 3:
                    stats["reason"] = "連續失敗 3 次，已停止本次翻譯"
                    stats["skipped"] += len(out) - idx - 1
                    break
                continue
            except Exception as e:
                msg = str(e)[:120]
                stats["errors"].append(msg)
                usage["last_error"] = msg
                _logger.warning("翻譯失敗（%s）：%s", text[:40], msg)
                consecutive_errors += 1
                if consecutive_errors >= 3:
                    stats["reason"] = "連續失敗 3 次，已停止本次翻譯"
                    stats["skipped"] += len(out) - idx - 1
                    break
                continue

            consecutive_errors = 0
            if translated:
                cache[key] = translated
                out[idx] = translated
                stats["translated"] += 1
                usage["count"] += 1
            else:
                stats["errors"].append("空譯文")
                # 空譯文不寫快取，下次還會再試

            time.sleep(REQUEST_GAP)

    if stats["translated"]:
        _save_cache()
    if stats["translated"] or usage["last_error"]:
        _save_usage(usage)

    stats["errors"] = stats["errors"][:3]
    return out, stats
