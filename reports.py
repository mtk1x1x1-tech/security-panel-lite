"""週報／月報／趨勢分析產生器（對齊完整版輸出格式）

完整版把這套邏輯放在 security_monitor.py 內；Lite 以獨立模組實作，
輸出欄位與完整版 templates/weekly.html 完全一致（week_id/period/summary/
apt_summary/top_threats/keyword_trends/remediations/analysis）。

差異：Lite 沒有 APT 情資模組；analysis 預設走規則引擎（ai_powered=false），
後台「LLM 設定」啟用且 API Key 可用時，改由 LLM 產生摘要（失敗自動退回規則引擎）。
"""

import json
import logging
import os
import re
import threading
from datetime import datetime, timedelta

from config import HISTORY_DIR, MONTHLY_DIR, WEEKLY_DIR
from utils import atomic_write_json
import app_settings

_logger = logging.getLogger("reports")

# ── 進度狀態（/api/progress，前端進度條用） ──
_progress = {"step": "", "percent": 0, "status": "idle", "detail": ""}
_progress_lock = threading.Lock()
_weekly_lock = threading.Lock()
_monthly_lock = threading.Lock()

_WEIGHT = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def set_progress(step, percent, status="running", detail=""):
    with _progress_lock:
        _progress.update({"step": step, "percent": percent, "status": status, "detail": detail})


def get_progress():
    with _progress_lock:
        return dict(_progress)


# ── 共用工具 ──


def week_anchor(d=None):
    """該週固定錨點（週日，YYYY-MM-DD）；同一週共用同一份週報。"""
    d = d or datetime.now()
    return (d + timedelta(days=6 - d.weekday())).strftime("%Y-%m-%d")


def _json_files(folder, pattern):
    if not folder.exists():
        return []
    ids = [f[:-5] for f in os.listdir(folder) if f.endswith(".json") and re.match(pattern, f[:-5])]
    ids.sort(reverse=True)
    return ids


def list_weekly_dates():
    return _json_files(WEEKLY_DIR, r"^\d{4}-\d{2}-\d{2}$")


def list_monthly_dates():
    return _json_files(MONTHLY_DIR, r"^\d{4}-\d{2}$")


def load_weekly(week_id):
    path = WEEKLY_DIR / f"{week_id}.json"
    if not path.exists():
        return None
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def load_monthly(month):
    path = MONTHLY_DIR / f"{month}.json"
    if not path.exists():
        return None
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def load_latest_weekly():
    ids = list_weekly_dates()
    for wid in ids:
        data = load_weekly(wid)
        if data:
            return data
    return None


def _load_daily_items(date_str):
    path = HISTORY_DIR / f"{date_str}.json"
    if not path.exists():
        return []
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except Exception:
        return []
    return data.get("items") or []


def _collect(start, end):
    """收集區間內所有情資並以 URL 去重"""
    items = []
    days = (end - start).days + 1
    for i in range(days):
        d = (start + timedelta(days=i)).strftime("%Y-%m-%d")
        items.extend(_load_daily_items(d))
    seen = set()
    unique = []
    for item in items:
        key = (item.get("url") or item.get("title") or "").strip().lower()
        if not key or key in seen:
            continue
        seen.add(key)
        unique.append(item)
    _attach_cached_cvss(unique)
    return unique


def _attach_cached_cvss(items):
    """把 NVD 快取裡已有的 CVSS 分數補到歷史情資（不發網路請求）"""
    try:
        import nvd_cache
    except Exception:
        return
    for item in items:
        cves = [str(c).upper() for c in (item.get("cves") or [])]
        score = None
        if cves:
            entry = nvd_cache.peek(cves[0])
            if entry and entry.get("cvss_score") is not None:
                score = entry["cvss_score"]
        item["cvss_score"] = score
        if score is not None:
            item["cvss_severity"] = app_settings.severity_of(score)
            item["severity"] = item["cvss_severity"]
        item["is_major"] = app_settings.is_major(item)


def _split(unique):
    cisa = [i for i in unique if i.get("category") == "cisa_urgent"]
    tw = [i for i in unique if i.get("category") == "taiwan_threats"]
    high = [
        i
        for i in unique
        if i.get("category") not in ("cisa_urgent", "taiwan_threats") and app_settings.is_major(i)
    ]
    return cisa, tw, high


def _all_cves(items):
    cves = set()
    for item in items:
        for c in item.get("cves") or []:
            if str(c).upper().startswith("CVE-"):
                cves.add(str(c).upper())
        for tag in item.get("tags") or []:
            if str(tag).upper().startswith("CVE-"):
                cves.add(str(tag).upper())
    return cves


def _keyword_counts(items):
    counts = {}
    for item in items:
        title = item.get("title") or ""
        for kw in ("漏洞", "攻擊", "勒索", "外洩", "APT", "CISA", "供應鏈"):
            if kw in title:
                counts[kw] = counts.get(kw, 0) + 1
    return counts


def _top_threats(items, n=10):
    ordered = sorted(items, key=lambda i: _WEIGHT.get(i.get("priority"), 3))
    result = []
    for item in ordered[:n]:
        prio = "urgent" if item.get("priority") in ("critical", "urgent") else "high"
        result.append(
            {
                "title": item.get("title") or "",
                "url": item.get("url") or "",
                "source": item.get("source") or "",
                "priority": prio,
            }
        )
    return result


def _remediations(cisa, tw, unique):
    """由本期實際情資產生修補建議（不寫死特定 CVE，避免過期資訊）"""
    result = []
    seen_text = set()

    for item in cisa[:3]:
        cve = (item.get("cves") or ["CVE"])[0]
        title = item.get("title") or ""
        head = title.split("：")[0] if "：" in title else title
        text = f"{cve}（{head}）— 依 CISA KEV 要求於期限內完成修補"
        if text in seen_text:
            continue
        seen_text.add(text)
        result.append({"text": text, "priority": "urgent", "deadline": "7 天內"})

    titles = " ".join((i.get("title") or "") for i in unique).lower()
    if "勒索" in titles or "ransomware" in titles:
        result.append({"text": "勒索軟體相關威脅 — 驗證 3-2-1 備份與還原演練", "priority": "high", "deadline": "14 天內"})
    if tw:
        result.append(
            {"text": f"台灣本土事件 {len(tw)} 筆 — 檢視受影響服務的對外曝露面與帳號權限", "priority": "high", "deadline": "7 天內"}
        )
    if not result:
        result.append({"text": "本期無高優先修補項目 — 維持例行弱點掃描與修補追蹤", "priority": "normal", "deadline": "每週"})
    return result


def _tactics(unique):
    tactic_counts = {}
    tactics_map = {
        "漏洞": "漏洞利用",
        "exploit": "漏洞利用",
        "勒索": "勒索軟體",
        "ransomware": "勒索軟體",
        "ddos": "阻斷服務",
        "釣魚": "社交工程",
        "phish": "社交工程",
        "apt": "APT 進階持續威脅",
        "供應鏈": "供應鏈攻擊",
        "supply": "供應鏈攻擊",
        "竊取": "資料竊取",
        "steal": "資料竊取",
        "惡意": "惡意軟體",
        "malware": "惡意軟體",
    }
    for item in unique:
        title = (item.get("title") or "").lower()
        for kw, tactic in tactics_map.items():
            if kw in title:
                tactic_counts[tactic] = tactic_counts.get(tactic, 0) + 1
    return sorted(tactic_counts.items(), key=lambda x: -x[1])


def _analysis(cisa, tw, high, unique, keyword_counts, all_cves, scope="週"):
    cisa_count, tw_count, high_count = len(cisa), len(tw), len(high)

    if cisa_count >= 15:
        posture, posture_detail = "⚠ 高度警戒", f"本期 CISA 緊急警告 {cisa_count} 筆，威脅態勢嚴峻。"
    elif cisa_count >= 8:
        posture, posture_detail = "🔴 警戒", f"本期 CISA 緊急警告 {cisa_count} 筆，需保持高度關注。"
    elif cisa_count > 0:
        posture, posture_detail = "🟠 關注", f"本期 CISA 緊急警告 {cisa_count} 筆，屬常態範圍。"
    else:
        posture, posture_detail = "🟡 平穩", "本期未取得 CISA 緊急警告，仍需持續監控。"

    top_tactics = _tactics(unique)
    key_risks = []
    if cisa_count:
        key_risks.append(f"CISA 已知遭利用漏洞 {cisa_count} 筆，需逐項確認修補狀態")
    if tw_count:
        key_risks.append(f"台灣地區情資 {tw_count} 筆，重點關注本土攻擊與資料外洩事件")
    if len(all_cves) > 10:
        key_risks.append(f"活躍 CVE {len(all_cves)} 個，修補排程壓力大，建議加速掃描週期")
    if high_count:
        key_risks.append(f"高優先漏洞情資 {high_count} 筆，多為對外服務與邊界設備")

    if top_tactics:
        attack_trends = "本期主要攻擊手法為{}，共 {} 筆情資涉及上述手法。".format(
            "、".join(t[0] for t in top_tactics[:4]), len(unique)
        )
    else:
        attack_trends = "本期未偵測到明確攻擊趨勢。"

    recommendations = []
    if cisa_count:
        recommendations.append(f"優先處理 CISA KEV 清單（{cisa_count} 筆），由 SOC 值班逐項確認修補狀態。")
    if any(t[0] == "漏洞利用" for t in top_tactics):
        recommendations.append("漏洞利用為本期主要手法，建議加速對外服務的掃描與修補週期。")
    if any(t[0] == "勒索軟體" for t in top_tactics):
        recommendations.append("勒索軟體威脅持續，請驗證離線備份（3-2-1）與還原演練。")
    recommendations.append("每週晨會彙報情資摘要並追蹤修補進度，逾期項目升級處理。")

    impact_parts = []
    if tw_count:
        impact_parts.append(f"台灣本土情資 {tw_count} 筆，上市櫃公司可能直接受影響，建議強化 IT/OT 隔離與供應鏈監控")
    if any(t[0] == "勒索軟體" for t in top_tactics):
        impact_parts.append("勒索軟體可能造成營運中斷與客戶資料外洩，需確保離線備份與災難復原")
    if any(t[0] in ("資料竊取", "社交工程") for t in top_tactics):
        impact_parts.append("資料竊取與社交工程直接威脅客戶資料與金流，應加強員工意識訓練")
    impact_analysis = "；".join(impact_parts) if impact_parts else "本期威脅對台灣上市櫃公司衝擊有限，維持基本防護即可。"

    brief = [posture]
    if cisa_count:
        brief.append(f"CISA {cisa_count} 筆")
    if tw_count:
        brief.append(f"台灣 {tw_count} 筆")
    if top_tactics:
        brief.append("主要手法：" + "、".join(t[0] for t in top_tactics[:3]))

    result = {
        "ai_powered": False,
        "model": "規則引擎",
        "posture": posture,
        "posture_detail": posture_detail,
        "key_risks": key_risks,
        "attack_trends": attack_trends,
        "recommendations": recommendations,
        "impact_analysis": impact_analysis,
        "apt_insight": "",
        "executive_brief": " | ".join(brief),
        "total_analyzed": len(unique),
        "active_cve_count": len(all_cves),
    }
    return _ai_enhance(result, cisa, tw, high, unique, scope)


# ── LLM 加值分析（後台「LLM 設定」啟用且 Key 可用時才呼叫） ──


def _ai_enhance(base, cisa, tw, high, unique, scope):
    """呼叫 LLM 覆寫摘要類欄位；失敗一律保留規則引擎結果"""
    try:
        import llm_config
    except Exception:
        return base
    try:
        if not llm_config.is_available():
            return base
    except Exception:
        return base

    samples = []
    for item in (cisa[:6] + high[:6] + tw[:6]):
        title = (item.get("title") or "").strip()[:90]
        if not title:
            continue
        score = item.get("cvss_score")
        cves = "、".join((item.get("cves") or [])[:2])
        tag = f"（CVSS {score}）" if score is not None else ""
        samples.append(f"- [{item.get('source', '')}] {title}{tag} {cves}".strip())
    if not samples:
        return base

    prompt = (
        f"你是台灣上市櫃公司的資安顧問，請依下列{scope}報情資，用繁體中文寫給資安主管看。"
        "只輸出 JSON，不要任何說明文字。欄位：\n"
        '{"executive_brief": "40 字內總結", '
        '"posture_detail": "60 字內態勢說明", '
        '"key_risks": ["最多 4 項，每項 40 字內"], '
        '"attack_trends": "80 字內攻擊趨勢", '
        '"impact_analysis": "120 字內對台灣上市櫃公司的影響", '
        '"recommendations": ["最多 4 項具體建議，每項 50 字內"]}\n\n'
        f"情資筆數：CISA {len(cisa)} 筆、台灣 {len(tw)} 筆、高優先 {len(high)} 筆、合計 {len(unique)} 筆\n"
        + "\n".join(samples)
    )

    try:
        data = llm_config.chat_json(
            [
                {"role": "system", "content": "你是嚴謹的資安分析師，只輸出合法 JSON。"},
                {"role": "user", "content": prompt},
            ],
            timeout=120,
        )
    except Exception as e:
        _logger.warning("LLM 分析失敗，改用規則引擎：%s", e)
        return base

    def _text(key, limit):
        val = data.get(key)
        return val.strip()[:limit] if isinstance(val, str) and val.strip() else ""

    def _list(key, limit, max_items=4):
        val = data.get(key)
        if not isinstance(val, list):
            return []
        out = [str(v).strip()[:limit] for v in val if str(v).strip()]
        return out[:max_items]

    enhanced = dict(base)
    mapping = {
        "executive_brief": _text("executive_brief", 120),
        "posture_detail": _text("posture_detail", 160),
        "attack_trends": _text("attack_trends", 200),
        "impact_analysis": _text("impact_analysis", 300),
    }
    for key, value in mapping.items():
        if value:
            enhanced[key] = value
    risks = _list("key_risks", 120)
    if risks:
        enhanced["key_risks"] = risks
    recs = _list("recommendations", 160)
    if recs:
        enhanced["recommendations"] = recs

    enhanced["ai_powered"] = True
    try:
        enhanced["model"] = llm_config.load()["llm_model"]
    except Exception:
        enhanced["model"] = "LLM"
    return enhanced


# ── 週報 ──


def generate_weekly(force=False, end_date=None):
    set_progress("開始產生週報", 0)
    today = datetime.now()
    as_of = datetime.strptime(end_date, "%Y-%m-%d") if end_date else today
    week_id = week_anchor(as_of)
    anchor = datetime.strptime(week_id, "%Y-%m-%d")
    start = anchor - timedelta(days=6)
    end = min(as_of, anchor)

    existing = load_weekly(week_id)
    if existing and not force:
        set_progress("週報已存在", 100, "done", "使用快取")
        return existing

    set_progress("收集情資資料", 10)
    unique = _collect(start, end)
    cisa, tw, high = _split(unique)
    cves = _all_cves(unique)
    keywords = _keyword_counts(unique)

    set_progress("統計分析", 60)
    weekly = {
        "week_id": week_id,
        "period": f"{start.strftime('%Y-%m-%d')} ~ {end.strftime('%Y-%m-%d')}",
        "generated_at": today.strftime("%Y-%m-%d %H:%M"),
        "summary": {
            "total_items": len(unique),
            "cisa_urgent": len(cisa),
            "taiwan_threats": len(tw),
            "high_priority": len(high),
            "total_cves": len(cves),
            "active_cves": sorted(cves)[:20],
        },
        "apt_summary": None,
        "top_threats": _top_threats(unique, 10),
        "keyword_trends": sorted(keywords.items(), key=lambda x: -x[1]),
        "remediations": _remediations(cisa, tw, unique),
        "analysis": _analysis(cisa, tw, high, unique, keywords, cves, "週"),
    }

    atomic_write_json(WEEKLY_DIR / f"{week_id}.json", weekly)
    set_progress("週報完成", 100, "done", "已儲存")
    return weekly


def force_weekly():
    """背景產生週報（避免重複觸發）"""
    if not _weekly_lock.acquire(blocking=False):
        return {"status": "running"}
    try:
        generate_weekly(force=True)
        return {"status": "done"}
    finally:
        _weekly_lock.release()


# ── 月報 ──


def generate_monthly(month=None, force=False):
    set_progress("開始產生月報", 0)
    today = datetime.now()
    ym = month or today.strftime("%Y-%m")
    if not re.match(r"^\d{4}-\d{2}$", ym):
        raise ValueError("month 格式須為 YYYY-MM")

    existing = load_monthly(ym)
    if existing and not force:
        set_progress("月報已存在", 100, "done", "使用快取")
        return existing

    first = datetime.strptime(ym + "-01", "%Y-%m-%d")
    last_day = (first.replace(day=28) + timedelta(days=4)).replace(day=1) - timedelta(days=1)
    end = min(today, last_day)

    set_progress("收集情資資料", 10)
    unique = _collect(first, end)
    cisa, tw, high = _split(unique)
    cves = _all_cves(unique)
    keywords = _keyword_counts(unique)

    set_progress("統計分析", 60)
    analysis = _analysis(cisa, tw, high, unique, keywords, cves, "月")
    analysis["monthly_highlights"] = f"本月共 {len(unique)} 筆情資，其中 CISA {len(cisa)} 筆、台灣威脅 {len(tw)} 筆、高優先 {len(high)} 筆。"

    monthly = {
        "month": ym,
        "period": f"{ym}-01 ~ {end.strftime('%Y-%m-%d')}",
        "generated_at": today.strftime("%Y-%m-%d %H:%M"),
        "summary": {
            "total_items": len(unique),
            "cisa_urgent": len(cisa),
            "taiwan_threats": len(tw),
            "high_priority": len(high),
            "total_cves": len(cves),
            "active_cves": sorted(cves)[:20],
        },
        "apt_summary": None,
        "top_threats": _top_threats(unique, 10),
        "keyword_trends": sorted(keywords.items(), key=lambda x: -x[1]),
        "remediations": _remediations(cisa, tw, unique),
        "analysis": analysis,
    }

    atomic_write_json(MONTHLY_DIR / f"{ym}.json", monthly)
    set_progress("月報完成", 100, "done", "已儲存")
    return monthly


def force_monthly(month=None):
    if not _monthly_lock.acquire(blocking=False):
        return {"status": "running"}
    try:
        generate_monthly(month=month, force=True)
        return {"status": "done"}
    finally:
        _monthly_lock.release()


# ── 趨勢序列（/api/trend：完整版回傳陣列） ──


def load_trend_data(days=30):
    result = []
    cutoff = (datetime.now() - timedelta(days=days)).strftime("%Y-%m-%d")
    if not HISTORY_DIR.exists():
        return result
    for fname in sorted(os.listdir(HISTORY_DIR)):
        if not fname.endswith(".json"):
            continue
        date_str = fname[:-5]
        if not re.match(r"^\d{4}-\d{2}-\d{2}$", date_str) or date_str < cutoff:
            continue
        try:
            with open(HISTORY_DIR / fname, encoding="utf-8") as f:
                data = json.load(f)
        except Exception:
            continue
        items = data.get("items") or []
        cisa, tw, high = _split(items)
        cves = _all_cves(items)
        result.append(
            {
                "date": date_str,
                "total": len(items),
                "cisa": len(cisa),
                "tw": len(tw),
                "vuln": len(cves),
                "high": len(high),
            }
        )
    return result
