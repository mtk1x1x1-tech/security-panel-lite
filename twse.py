#!/usr/bin/env python3
"""TWSE + TPEx 上市櫃公司 — 資安相關重大訊息爬取模組
支援累積抓取：API 每次僅回傳最新 N 筆，但藉由頻繁輪詢累積，不漏接。

收錄規則（2026-09-20 起）：
只收「符合條款 = 第26款」（證交所重大訊息的資安事件專屬條款）的公告，
且內容必須含資安確認關鍵字（資安 / 資訊安全 / 資料外洩 / 網路攻擊 等），
排除 API 誤分類或內容空泛的條目。
不再依賴 LLM AI 驗證：第26款為官方權威分類，且 AI 端點不穩定時會
導致每筆公告逾時 60 秒且全部被嚴格模式誤拒（2026-09-20 移除）。
"""

import json
import logging
import os
import threading
import time
from datetime import date, datetime
from urllib.error import URLError

_logger = logging.getLogger(__name__)

# ── API Endpoints ──
_TWSE_API = "https://openapi.twse.com.tw/v1/opendata/t187ap04_L"  # 上市公司
_TPEX_API = "https://www.tpex.org.tw/openapi/v1/mopsfin_t187ap04_O"  # 上櫃公司

from config import DATA_DIR

_HISTORY_FILE = str(DATA_DIR / "twse_history.json")  # 累積資料暫存

_POLL_INTERVAL = 120  # 每次輪詢間隔（秒）
_TTL = 3600  # 給外部呼叫的快取時間

_CACHE = {}
_lock = threading.Lock()  # 歷史檔 讀取→合併→寫回 關鍵區段鎖（背景輪詢與 API 請求並行）

# 資安確認關鍵字 — 用於確認「第26款」公告內容確實描述資安事件
# （第二道保險：排除 API 誤分類、內容空泛或與資安無關的條目）
SECURITY_CONFIRM_KEYWORDS = [
    # 核心詞
    "資安",
    "資訊安全",
    "資料外洩",
    "網路攻擊",
    # 資安事件常見描述詞
    "網路安全",
    "資通安全",
    "cyber",
    "駭客",
    "攻擊",
    "入侵",
    "勒索",
    "病毒",
    "惡意程式",
    "惡意",
    "後門",
    "外洩",
    "竄改",
    "服務阻斷",
    "ddos",
    "dos",
    "apt",
    "零時差",
    "zero-day",
    "zero day",
]


def _get(item, *keys):
    for k in keys:
        if k in item:
            val = item[k]
            if val:
                return str(val).strip()
        k_stripped = k.strip()
        for actual_key in item.keys():
            if actual_key.strip() == k_stripped:
                val = item[actual_key]
                if val:
                    return str(val).strip()
    return ""


def _keyword_hits(text, kw_list):
    return [kw for kw in kw_list if kw.lower() in text.lower()]


def _is_potentially_security_related(item):
    """判定是否為資安事件公告：

    1. 沒有「第26款」→ 直接排除（證交所重大訊息的資安事件專屬條款）
    2. 有第26款且命中資安確認關鍵字 → 直接收錄
    3. 有第26款但關鍵字沒命中 → 回傳 None，交給 LLM 進一步確認
    """
    clause = _get(item, "符合條款")
    if "第26款" not in clause:
        return False
    full_text = (str(_get(item, "主旨")) + str(_get(item, "說明")) + str(clause)).lower()
    if _keyword_hits(full_text, SECURITY_CONFIRM_KEYWORDS):
        return True
    return None


def _ai_verify(item):
    """第26款但關鍵字未命中時的 AI 確認（需 LLM 可用且後台開啟）"""
    try:
        import llm_config

        if not llm_config.is_available() or not llm_config.flag("ai_twse_verify"):
            return False
    except Exception:
        return False

    subject = str(_get(item, "主旨")).strip()[:300]
    desc = str(_get(item, "說明")).strip()[:600]
    company = str(_get(item, "公司名稱")).strip()
    prompt = (
        "以下是一則台灣上市櫃公司的重大訊息公告（符合證交所第26款），"
        "請判斷它是否真的在描述資安事件（例如駭客攻擊、資料外洩、系統入侵、勒索軟體、"
        "資安防護措施失效等），而不是只有法務、財務或一般營運事項。\n\n"
        f"公司：{company}\n主旨：{subject}\n說明：{desc}\n\n"
        "請在最後一行只回答 yes 或 no。"
    )
    return bool(
        llm_config.yes_no(
            prompt,
            system="你是一位資安事件分析師，負責判斷公司重大訊息是否為真正的資安事件。",
            timeout=45,
        )
    )


def _normalize_raw(item):
    code = _get(item, "公司代號", "SecuritiesCompanyCode")
    name = _get(item, "公司名稱", "CompanyName")
    subject = _get(item, "主旨")
    description = _get(item, "說明")
    clause = _get(item, "符合條款")
    date = _get(item, "發言日期")
    raw_time = _get(item, "發言時間")
    if raw_time and len(raw_time) >= 6:
        time_str = f"{raw_time[:2]}:{raw_time[2:4]}:{raw_time[4:6]}"
    else:
        time_str = raw_time
    return {
        "code": str(code).strip(),
        "name": str(name).strip(),
        "subject": str(subject).strip(),
        "description": str(description).strip(),
        "clause": str(clause).strip(),
        "date": str(date).strip(),
        "time": time_str,
        "detail": f"https://mops.twse.com.tw/mops/#/web/t146sb05?companyId={str(code).strip()}",
    }


def _fetch_api(url):
    try:
        from http_client import http_get_json

        return http_get_json(url, timeout=30, verify=True)
    except (URLError, json.JSONDecodeError, TimeoutError, OSError):
        return None


def _preserve_corrupt_file(path):
    """損毀檔改名保留（.corrupt.<時間戳>），避免下一次儲存直接覆蓋原始資料"""
    try:
        ts = datetime.now().strftime("%Y%m%d%H%M%S")
        os.replace(path, f"{path}.corrupt.{ts}")
    except OSError:
        _logger.exception("損毀檔無法改名保留：%s", path)


def _load_history():
    """讀取歷史累積資料（損毀時保留壞檔供除錯，避免累積資料被靜默重置）"""
    if not os.path.exists(_HISTORY_FILE):
        return {"date": "", "announcements": []}
    try:
        with open(_HISTORY_FILE, encoding="utf-8") as f:
            return json.load(f)
    except json.JSONDecodeError as e:
        _logger.error("TWSE 歷史檔損毀，保留原始檔後回傳空值：%s（%s）", _HISTORY_FILE, e)
        _preserve_corrupt_file(_HISTORY_FILE)
        return {"date": "", "announcements": []}
    except OSError as e:
        _logger.warning("TWSE 歷史檔讀取失敗：%s", e)
        return {"date": "", "announcements": []}


def _save_history(history):
    today_str = date.today().strftime("%Y-%m-%d")
    history["date"] = today_str
    try:
        from utils import atomic_write_json

        os.makedirs(os.path.dirname(_HISTORY_FILE), exist_ok=True)
        atomic_write_json(_HISTORY_FILE, history)
    except OSError as e:
        _logger.warning("TWSE history save failed: %s", e)


def fetch_announcements(force=False):
    """執行一次抓取，回合一當下最新結果（給 server 端呼叫）"""
    now = time.time()
    if not force and _CACHE.get("result") and (now - _CACHE.get("fetched_at", 0)) < _TTL:
        return _CACHE["result"]

    # 1. 抓 API（鎖外執行網路 I/O，不阻塞其他執行緒）
    twse_raw = _fetch_api(_TWSE_API)
    tpex_raw = _fetch_api(_TPEX_API)

    all_raw = []
    source_counts = {}
    if twse_raw is not None:
        all_raw.extend(twse_raw)
        source_counts["twse"] = len(twse_raw)
    if tpex_raw is not None:
        all_raw.extend(tpex_raw)
        source_counts["tpex"] = len(tpex_raw)

    # 2. 讀取歷史 → 合併新項目 → 寫回（鎖內完成，避免並行呼叫互相覆蓋）
    with _lock:
        history = _load_history()
        today_str = date.today().strftime("%Y-%m-%d")

        # 如果日期不同，重設歷史
        if history.get("date") != today_str:
            history = {"date": today_str, "announcements": []}

        existing_keys = set()
        for a in history["announcements"]:
            existing_keys.add((a["code"], a["subject"][:80]))

        new_items = []
        for item in all_raw:
            verdict = _is_potentially_security_related(item)
            if verdict is None:
                verdict = _ai_verify(item)
            if not verdict:
                continue
            normalized = _normalize_raw(item)
            key = (normalized["code"], normalized["subject"][:80])
            if key not in existing_keys:
                existing_keys.add(key)
                new_items.append(normalized)

        # 3. 有新資料就合併
        if new_items:
            history["announcements"].extend(new_items)

        result = {
            "announcements": history["announcements"],
            "total": len(history["announcements"]),
            "new_this_fetch": len(new_items),
            "fetched_at": datetime.now().isoformat(),
            "date": today_str,
            "sources": source_counts,
        }

        _CACHE["result"] = result
        _CACHE["fetched_at"] = now
        _save_history(history)
    return result


def start_background_polling():
    """
    背景持續輪詢，確保不漏接。
    應在 server 啟動時以執行緒啟動。
    """
    import threading

    def _poll_loop():
        while True:
            try:
                fetch_announcements(force=True)
            except Exception as e:
                _logger.warning("TWSE 背景輪詢失敗: %s", e)
            time.sleep(_POLL_INTERVAL)

    t = threading.Thread(target=_poll_loop, daemon=True)
    t.start()
    return t
