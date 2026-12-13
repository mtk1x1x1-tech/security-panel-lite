#!/usr/bin/env python3
"""
NVD API 共用客戶端 — 持久化快取 + 全域限速

NVD REST API 2.0（無 key）限額：5 請求 / 30 秒。
本模組統一處理：
- 持久化快取 data/nvd_cache.json（有分數快取 90 天；無分數/錯誤 24 小時；404 一年）
- 全域鎖強制請求間隔 ≥ 6.5 秒（跨執行緒，vuln_tracker 與 security_monitor 共用）
- HTTP 429 時等待 35 秒後自動重試一次
"""

import json
import logging
import os
import threading
import time
import urllib.error
import urllib.parse
from urllib.request import Request, urlopen

from config import DATA_DIR

_logger = logging.getLogger("nvd_cache")

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_CACHE_FILE = os.path.join(str(DATA_DIR), "nvd_cache.json")

MIN_INTERVAL = 6.5  # 秒：無 key 5 req/30s，保留安全邊界
RETRY_WAIT = 35.0  # 429 後的等待秒數
SCORED_TTL = 90 * 86400  # 有分數項目的快取壽命
UNSCORED_TTL = 24 * 3600  # 無分數/錯誤項目的快取壽命
NOT_FOUND_TTL = 365 * 86400

_cache = None
_cache_lock = threading.Lock()  # 保護記憶體/磁碟快取
_net_lock = threading.Lock()  # 序列化實際網路請求（含限速等待）
_last_req = 0.0


def _load_cache():
    global _cache
    if _cache is not None:
        return _cache
    if os.path.exists(NVD_CACHE_FILE):
        try:
            with open(NVD_CACHE_FILE, encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                _cache = data
                return _cache
        except Exception:
            _logger.warning("NVD 快取讀取失敗，使用空白快取")
    _cache = {}
    return _cache


def _save_cache():
    cache = _load_cache()
    # 清理超過 400 天的項目避免無限成長
    now = time.time()
    stale = []
    for cve, entry in cache.items():
        fetched = entry.get("fetched_ts") or 0
        if now - fetched > 400 * 86400:
            stale.append(cve)
    for cve in stale:
        del cache[cve]
    # 跨程序合併：cron_wrapper（獨立程序）與 server 併行時，後寫入者整檔覆寫
    # 會丟失對方剛取得的條目（重抓代價 6.5 秒/筆）→ 寫入前重讀磁碟合併
    try:
        with open(NVD_CACHE_FILE, encoding="utf-8") as f:
            disk = json.load(f)
        if isinstance(disk, dict):
            for cve, entry in disk.items():
                if not isinstance(entry, dict):
                    continue
                mine = cache.get(cve)
                if mine is None or (entry.get("fetched_ts") or 0) > (mine.get("fetched_ts") or 0):
                    cache[cve] = entry
    except Exception:
        pass  # 無檔 / 損毀 → 以本程序版本寫入
    os.makedirs(os.path.dirname(NVD_CACHE_FILE), exist_ok=True)
    from utils import atomic_write_json

    atomic_write_json(NVD_CACHE_FILE, cache)


def _entry_ttl(entry):
    if entry.get("not_found"):
        return NOT_FOUND_TTL
    if entry.get("error"):
        return UNSCORED_TTL
    if entry.get("cvss_score") is not None:
        return SCORED_TTL
    return UNSCORED_TTL


def is_expired(entry):
    fetched = entry.get("fetched_ts") or 0
    return (time.time() - fetched) > _entry_ttl(entry)


def is_fresh(cve_id):
    """快取中是否有該 CVE 且未過期（不觸發網路請求）"""
    with _cache_lock:
        entry = _load_cache().get(cve_id)
    return bool(entry) and not is_expired(entry)


def peek(cve_id):
    """唯讀取得快取中該 CVE 的完整 entry（不觸發網路請求）。

    供外部模組（如 assets 的 CPE 比對）讀取快取，不必伸手進私有成員。
    """
    with _cache_lock:
        return (_load_cache() or {}).get(cve_id) or {}


def _parse_cve_response(cve_id, data):
    vulns = data.get("vulnerabilities", [])
    if not vulns:
        return {"not_found": True}
    item = vulns[0].get("cve", {})
    desc = ""
    for d in item.get("descriptions", []):
        if d.get("lang") == "en":
            desc = d.get("value", "")
            break
    metrics = item.get("metrics", {})
    score = severity = vector = None
    for mkey in ("cvssMetricV31", "cvssMetricV30"):
        if mkey in metrics and metrics[mkey]:
            cvss = metrics[mkey][0].get("cvssData", {})
            score = cvss.get("baseScore")
            severity = cvss.get("baseSeverity")
            vector = cvss.get("vectorString")
            break
    if score is None and metrics.get("cvssMetricV2"):
        cvss = metrics["cvssMetricV2"][0].get("cvssData", {})
        score = cvss.get("baseScore")
        severity = metrics["cvssMetricV2"][0].get("baseSeverity")
        vector = cvss.get("vectorString")
    cpe = []
    for nm in item.get("configurations", []):
        for node in nm.get("nodes", []):
            for c in node.get("cpeMatch", []):
                if c.get("criteria"):
                    cpe.append(c["criteria"])
    return {
        "description": desc,
        "cvss_score": score,
        "cvss_severity": severity,
        "vector": vector,
        "published": item.get("published", ""),
        "last_modified": item.get("lastModified", ""),
        "references": [r.get("url", "") for r in item.get("references", [])][:5],
        "cpe": cpe[:10],
    }


def _fetch_from_api(cve_id):
    """實際查詢 NVD（帶限速 + 429 重試）。回傳 (entry_data, error)"""
    global _last_req
    url = f"{NVD_API}?cveId={cve_id}"
    err = None
    with _net_lock:
        for attempt in range(2):
            wait = MIN_INTERVAL - (time.time() - _last_req)
            if wait > 0:
                time.sleep(wait)
            _last_req = time.time()
            try:
                req = Request(url, headers={"User-Agent": "SOC-Center/1.0", "Accept": "application/json"})
                with urlopen(req, timeout=20) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                return _parse_cve_response(cve_id, data), None
            except urllib.error.HTTPError as e:
                if e.code == 429:
                    err = "429 rate limited"
                    if attempt == 0:
                        _logger.warning("NVD 429 限速，等待 %.0f 秒後重試：%s", RETRY_WAIT, cve_id)
                        time.sleep(RETRY_WAIT)
                        continue
                elif e.code == 404:
                    return {"not_found": True}, None
                else:
                    err = f"HTTP {e.code}"
            except Exception as e:
                err = str(e)
            break
    return None, err or "unknown error"


def nvd_query_recent(params, timeout=20):
    """限速查詢 NVD API（清單型查詢，如「最近 7 天 HIGH/CRITICAL CVE」）。

    與 nvd_get 共用全域 _net_lock / 限速間隔 / 429 退避 — 所有 NVD 流量
    必須經過本函式或 nvd_get，避免併發時超出免費額度（5 req/30s）連坐。
    回傳 (data, error)：data 為 API 回應 dict，失敗時 data=None。
    """
    global _last_req
    query = urllib.parse.urlencode(params, doseq=True)
    url = f"{NVD_API}?{query}"
    err = None
    with _net_lock:
        for attempt in range(2):
            wait = MIN_INTERVAL - (time.time() - _last_req)
            if wait > 0:
                time.sleep(wait)
            _last_req = time.time()
            try:
                req = Request(url, headers={"User-Agent": "SOC-Center/1.0", "Accept": "application/json"})
                with urlopen(req, timeout=timeout) as resp:
                    return json.loads(resp.read().decode("utf-8")), None
            except urllib.error.HTTPError as e:
                if e.code == 429:
                    err = "429 rate limited"
                    if attempt == 0:
                        _logger.warning("NVD 429 限速，等待 %.0f 秒後重試", RETRY_WAIT)
                        time.sleep(RETRY_WAIT)
                        continue
                else:
                    err = f"HTTP {e.code}"
            except Exception as e:
                err = str(e)
            break
    return None, err or "unknown error"


def nvd_get(cve_id):
    """取得 CVE 的 NVD 資料（快取優先；遺失時走限速 API）"""
    with _cache_lock:
        entry = _load_cache().get(cve_id)
        if entry and not is_expired(entry):
            return entry

    data, err = _fetch_from_api(cve_id)
    entry = {"cve_id": cve_id, "fetched_ts": time.time()}
    if data:
        entry.update(data)
    if err:
        entry["error"] = err
    with _cache_lock:
        _load_cache()[cve_id] = entry
        try:
            _save_cache()
        except Exception:
            _logger.debug("NVD 快取寫入失敗：%s", cve_id)
    if err:
        _logger.warning("NVD fetch failed for %s: %s", cve_id, err)
    return entry
