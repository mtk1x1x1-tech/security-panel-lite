#!/usr/bin/env python3
"""
Security Panel Lite — 情資監控引擎 + 趨勢分析
功能：
- CISA / 台灣 / 國際 RSS 聚合
- 日報、週報、月報產生
- 關鍵字趨勢分析
- AI 深度分析（選用 LLM）
"""

import json
import logging
import os
import re
import threading
import time
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlparse

import app_settings
import nvd_cache
import translate
from config import BASE_DIR, DATA_DIR, HISTORY_DIR, WEEKLY_DIR, MONTHLY_DIR, PARTIAL_DIR
from utils import atomic_write_json, cleanup_old_files, cvss_severity, is_today, ssrf_safe_urlopen
from bg_module import JsonCache
from http_client import http_get_json, http_get_text
from nvd_cache import nvd_get

_logger = logging.getLogger("security_monitor")

# RSS 來源（內建，可由 LLM 配置擴充）
DEFAULT_FEEDS = {
    # CISA 的 RSS 端點目前對非瀏覽器請求一律回 403，改以下方 KEV JSON 取得（見 _fetch_kev）
    "cisa_urgent": [],
    "taiwan_threats": [
        "https://www.ithome.com.tw/rss/security",
    ],
    "international": [
        "https://feeds.feedburner.com/TheHackersNews",
        "https://krebsonsecurity.com/feed/",
        "https://www.darkreading.com/rss.xml",
        "https://threatpost.com/feed/",
        "https://therecord.media/feed/",
        "https://www.securityweek.com/feed/",
    ],
    "vendor_advisories": [],
}

# 關鍵字權重（用於優先級判斷）
PRIORITY_KEYWORDS = {
    "critical": ["rce", "remote code execution", "零日", "0day", "actively exploited", "在野利用", "kev", "勒索軟體", "ransomware"],
    "high": ["漏洞", "vulnerability", "exploit", "利用", "提權", "privilege escalation", "sql injection", "sqli", "xss", "csrf", "ssrf"],
    "medium": ["修補", "patch", "更新", "update", "security advisory", "安全公告", "洩露", "leak", "資料外洩"],
    "low": ["資安", "security", "駭客", "hacker", "攻擊", "attack", "釣魚", "phishing"],
}

# CVE 正則
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)

# CISA 已知遭利用漏洞目錄（KEV）；CISA 的 RSS 端點已全面回 403，只能走這個 JSON
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_RECENT_DAYS = 14  # 只收近 N 天新增的項目（目錄本身有 1800+ 筆歷史）


# ── AI 威脅判斷（LLM 批次；失敗一律退回規則） ──────────────────


def _item_has_cve(item):
    return any(str(t).upper().startswith("CVE-") for t in (item.get("tags") or []))


def _ai_threat_batch(batch):
    """批次判斷情資是否為真實威脅（一次 API 呼叫），回傳 {index: bool}"""
    try:
        import llm_config
    except Exception:
        return {}
    if not batch:
        return {}

    lines = []
    for i, item in enumerate(batch):
        lines.append(f"[{i}] {str(item.get('title') or '')[:100]} | 來源：{item.get('source', '')}")

    prompt = (
        "你是資安威脅分析師。請判斷以下每筆情資是否為真正的安全威脅。\n\n"
        "- 威脅：實際漏洞、攻擊事件、惡意軟體、資料外洩、零時差、修補公告\n"
        "- 非威脅：產業報告、市場調查、產品發表、法規討論、人才招募、教育訓練、活動宣傳\n\n"
        "情資清單：\n{}\n\n"
        "逐筆回答，每行只寫「編號: yes」或「編號: no」，不要其他文字。範例：\n"
        "0: yes\n1: no"
    ).format("\n".join(lines))

    text = llm_config.try_prompt(
        prompt,
        system="你是一位資安威脅分析師。根據情資內容逐筆回答 yes 或 no。",
        max_tokens=max(256, len(batch) * 12),
        temperature=0,
        timeout=60,
    )
    if not text:
        return {}

    result = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        idx_str, answer = line.split(":", 1)
        digits = re.sub(r"[^0-9]", "", idx_str)
        if not digits:
            continue
        ans = answer.strip().lower()
        if "yes" in ans:
            result[int(digits)] = True
        elif "no" in ans:
            result[int(digits)] = False
    return result



class SecurityMonitor:
    """情資監控引擎"""

    def __init__(self):
        self.feeds = DEFAULT_FEEDS.copy()
        self._load_custom_feeds()
        self.cache = JsonCache(str(PARTIAL_DIR / "security_cache.json"), ttl_hours=1)

    def _load_custom_feeds(self):
        """載入自訂 RSS 來源（llm_config.ini 或 feeds.json）"""
        feeds_file = BASE_DIR / "feeds.json"
        if feeds_file.exists():
            try:
                with open(feeds_file, encoding="utf-8") as f:
                    custom = json.load(f)
                for cat, urls in custom.items():
                    if cat in self.feeds:
                        self.feeds[cat].extend(urls)
                    else:
                        self.feeds[cat] = urls
                _logger.info("載入自訂 RSS 來源: %d 分類", len(custom))
            except Exception as e:
                _logger.warning("載入 feeds.json 失敗: %s", e)

    # ── 公開 API ──

    def get_today_summary(self):
        """取得今日情資（回傳格式與完整版一致：分組陣列 + stats + remediations）"""
        today_str = datetime.now().strftime("%Y-%m-%d")
        data = self._load_daily(today_str)
        if not data:
            return {**self._empty_summary(), "date": today_str, "total": 0, "updated_at": ""}
        return self._build_summary(data, today_str)

    def get_summary_by_date(self, date_str):
        """取得指定日期情資（/api/date/<date>）；找不到回傳 None"""
        data = self._load_daily(date_str)
        if not data:
            return None
        return self._build_summary(data, date_str)

    def get_available_dates(self):
        """可用歷史日期（新到舊）"""
        dates = []
        try:
            for f in HISTORY_DIR.glob("*.json"):
                name = f.stem
                if len(name) == 10 and name[4] == "-" and name[7] == "-":
                    dates.append(name)
        except Exception:
            return []
        dates.sort(reverse=True)
        return dates

    def _build_summary(self, data, date_str):
        """把每日 JSON 轉成前端要的格式

        高優先（重大）一律在讀取時依後台門檻重算，門檻改了立即生效。
        """
        items = data.get("items", [])
        # 補 CVSS 分數（只用快取；缺的在背景補抓，不阻塞回應）
        self._ensure_cvss(items)
        grouped = self._categorize_items(items)
        cisa = grouped["cisa_urgent"]
        tw = grouped["taiwan_threats"]
        high = grouped["high_priority"]
        other = grouped["other"]

        vuln_count = sum(1 for i in items if any(str(t).startswith("CVE-") for t in (i.get("tags") or [])))
        ransomware_count = sum(
            1 for i in items if "ransomware" in (i.get("title", "") + " " + " ".join(i.get("tags") or [])).lower()
        )

        return {
            "date": data.get("date", date_str),
            "total": len(items),
            "items": items,
            "cisa_urgent": cisa,
            "taiwan_threats": tw,
            "high_priority": high,
            "other": other,
            "updated_at": data.get("updated_at", ""),
            "analysis": data.get("analysis") or {},
            "remediations": data.get("remediations") or self._build_remediations(high),
            "stats": {
                "total": len(items),
                "cisa_count": len(cisa),
                "tw_count": len(tw),
                "high_count": len(high),
                "vuln_count": vuln_count,
                "ransomware_count": ransomware_count,
            },
        }

    @staticmethod
    def _build_remediations(high_items):
        """由高優先情資產生簡易修補建議（Lite 版不導入完整版升級計時機制）"""
        result = []
        for item in high_items[:4]:
            title = (item.get("title") or "").strip()
            if not title:
                continue
            result.append(
                {
                    "text": "修補 / 因應：" + title[:80],
                    "priority": "urgent" if item.get("severity") == "critical" else "high",
                    "deadline": "3 天內" if item.get("severity") == "critical" else "7 天內",
                }
            )
        return result

    # ── 標題翻譯（手動；額度與限流由 translate.py 控管）──────────

    def _translation_candidates(self, items):
        """待翻譯的項目，依重要性排序（CISA > 台灣 > 重大）

        只挑「日報會顯示、有標題、尚未翻譯、標題不含中文」的項目；
        被 LLM 判定非威脅或低於門檻（只會落在「其他」）的不翻，避免浪費額度。
        """
        pending = []
        for idx, item in enumerate(items):
            title = (item.get("title") or "").strip()
            if not title or item.get("title_zh") or translate.has_cjk(title):
                continue
            if item.get("ai_threat") is False:
                continue
            cat = item.get("category", "")
            if cat == "cisa_urgent" and app_settings.is_major(item):
                rank = 0
            elif cat == "taiwan_threats":
                rank = 1
            elif app_settings.is_major(item):
                rank = 2
            else:
                continue
            pending.append((rank, idx, item))
        pending.sort(key=lambda p: (p[0], p[1]))
        return pending

    def pending_title_count(self, date_str=None):
        """目前有多少標題待翻譯（不含已翻或含中文者）"""
        date_str = date_str or datetime.now().strftime("%Y-%m-%d")
        data = self._load_daily(date_str)
        if not data:
            return 0
        return len(self._translation_candidates(data.get("items") or []))

    def translate_daily_titles(self, date_str=None, limit=None):
        """翻譯指定日期（預設今天）的情資標題，寫回 title_zh

        - 只翻英文標題，順序為 CISA > 台灣 > 重大 > 其他。
        - 每次最多 `limit` 筆（預設 translate.RUN_LIMIT），且受每日額度限制。
        - 翻譯結果寫入當日歷史檔，之後頁面直接使用，不會重複發請求。
        """
        date_str = date_str or datetime.now().strftime("%Y-%m-%d")
        data = self._load_daily(date_str)
        if not data:
            return {"error": "找不到該日情資", "date": date_str}

        items = data.get("items") or []
        pending = self._translation_candidates(items)
        if not pending:
            return {
                "date": date_str,
                "pending": 0,
                "translated": 0,
                "cached": 0,
                "skipped": 0,
                "reason": "沒有需要翻譯的標題",
                "errors": [],
            }

        chosen = pending[: max(1, int(limit or translate.RUN_LIMIT))]
        titles = [item.get("title") for _, _, item in chosen]
        translated, stats = translate.translate_many(titles, limit=len(titles))

        changed = 0
        for (_, _, item), text in zip(chosen, translated):
            if text and text != (item.get("title") or "").strip():
                item["title_zh"] = text
                changed += 1

        if changed:
            data["translated_at"] = datetime.now().isoformat(timespec="seconds")
            self._save_daily(date_str, data)

        stats.update(
            {
                "date": date_str,
                "pending": self.pending_title_count(date_str),
                "changed": changed,
            }
        )
        return stats

    # ── LLM 加值功能（搬自完整版 security_monitor） ──────────────

    def _ai_filter_threats(self, items, limit=30, batch_size=10):
        """用 LLM 剔除明顯不是威脅的情資（只針對無 CVE 的一般新聞）

        被判定為非威脅的項目標記 `ai_threat=False`，分類時歸到「其他」，
        不會出現在首頁／日報，但仍保留在 items 內（總數不變）。
        未啟用、沒有 Key 或模型沒回應時：完全不動任何項目。
        """
        try:
            import llm_config

            if not llm_config.is_available() or not llm_config.flag("ai_filter_threats"):
                return 0
        except Exception:
            return 0

        candidates = [
            it
            for it in items
            if not _item_has_cve(it)
            and (it.get("source") or "").lower() != "cisa.gov"
            and it.get("ai_threat") is None
        ][:limit]
        if not candidates:
            return 0

        removed = 0
        for start in range(0, len(candidates), batch_size):
            batch = candidates[start : start + batch_size]
            verdicts = _ai_threat_batch(batch)
            for idx, item in enumerate(batch):
                verdict = verdicts.get(idx)
                if verdict is None:
                    continue
                item["ai_threat"] = bool(verdict)
                if not verdict:
                    removed += 1
        _logger.info("AI 威脅過濾：檢查 %d 筆、剔除 %d 筆", len(candidates), removed)
        return removed

    def _ai_daily_analysis(self, cisa, tw, high, items):
        """日報 AI 深度分析（輸出欄位與完整版 _ai_analyze 相同）"""
        try:
            import llm_config

            if not llm_config.is_available() or not llm_config.flag("ai_daily_analysis"):
                return None
        except Exception:
            return None

        samples = []
        for item in cisa[:8] + tw[:10] + high[:8]:
            title = (item.get("title") or "").strip()
            if not title:
                continue
            score = item.get("cvss_score")
            tag = f"（CVSS {score}）" if score is not None else ""
            samples.append(f"- [{item.get('source', '')}] {title[:100]}{tag}")
        if not samples:
            return None

        cves = sorted({c for it in items for c in (it.get("cves") or [])})
        prompt = (
            "你是台灣上市櫃公司的資安顧問，請依今日情資寫一份給資安主管看的高階摘要。"
            "只輸出 JSON，不要任何說明文字：\n"
            '{"posture":"一句話態勢（可含 emoji）",'
            '"posture_detail":"80 字內說明",'
            '"key_risks":["3 到 5 項，每項 40 字內"],'
            '"attack_trends":"80 字內攻擊趨勢",'
            '"impact_analysis":"120 字內對台灣上市櫃公司的影響",'
            '"recommendations":["3 到 4 項具體行動，每項 50 字內"],'
            '"executive_brief":"40 字內總結"}\n\n'
            f"情資：CISA {len(cisa)} 筆、台灣 {len(tw)} 筆、高優先 {len(high)} 筆、合計 {len(items)} 筆\n"
            f"活躍 CVE：{'、'.join(cves[:12]) if cves else '無'}\n" + "\n".join(samples)
        )

        data = llm_config.try_json(
            [
                {"role": "system", "content": "你是嚴謹的資安分析師，只輸出合法 JSON。"},
                {"role": "user", "content": prompt},
            ],
            timeout=180,
        )
        if not isinstance(data, dict):
            _logger.warning("日報 AI 分析無法解析，日報改用規則摘要")
            return None

        def _text(key, limit):
            value = data.get(key)
            return value.strip()[:limit] if isinstance(value, str) and value.strip() else ""

        def _list(key, limit, max_items=5):
            value = data.get(key)
            if not isinstance(value, list):
                return []
            return [str(v).strip()[:limit] for v in value if str(v).strip()][:max_items]

        return {
            "ai_powered": True,
            "model": llm_config.load().get("llm_model") or "LLM",
            "posture": _text("posture", 40),
            "posture_detail": _text("posture_detail", 200),
            "key_risks": _list("key_risks", 120),
            "attack_trends": _text("attack_trends", 200),
            "impact_analysis": _text("impact_analysis", 300),
            "recommendations": _list("recommendations", 160, 4),
            "executive_brief": _text("executive_brief", 120),
            "total_analyzed": len(items),
            "active_cve_count": len(cves),
        }

    def get_weekly_report(self, week_str=None):
        """取得週報"""
        if week_str is None:
            # 本週
            now = datetime.now()
            week_str = f"{now.year}-W{now.isocalendar().week:02d}"
        data = self._load_weekly(week_str)
        if not data:
            return {"week": week_str, "items": [], "stats": {}}
        return data

    def get_monthly_report(self, month_str=None):
        """取得月報"""
        if month_str is None:
            month_str = datetime.now().strftime("%Y-%m")
        data = self._load_monthly(month_str)
        if not data:
            return {"month": month_str, "items": [], "stats": {}}
        return data

    def get_trend_data(self, days=30):
        """取得趨勢分析資料（關鍵字頻率、嚴重度分布、CVE 趨勢）"""
        end_date = datetime.now().date()
        start_date = end_date - timedelta(days=days)

        keyword_counter = Counter()
        severity_counter = Counter()
        cve_counter = Counter()
        daily_counts = {}

        for i in range(days):
            d = start_date + timedelta(days=i)
            date_str = d.strftime("%Y-%m-%d")
            data = self._load_daily(date_str)
            if not data:
                daily_counts[date_str] = 0
                continue
            items = data.get("items", [])
            daily_counts[date_str] = len(items)
            for item in items:
                # 關鍵字
                text = (item.get("title", "") + " " + item.get("summary", "")).lower()
                for kw in PRIORITY_KEYWORDS["critical"] + PRIORITY_KEYWORDS["high"] + PRIORITY_KEYWORDS["medium"]:
                    if kw in text:
                        keyword_counter[kw] += 1
                # 嚴重度
                sev = item.get("severity", "low")
                severity_counter[sev] += 1
                # CVE
                for cve in item.get("cves", []):
                    cve_counter[cve.upper()] += 1

        return {
            "period": f"{start_date} ~ {end_date}",
            "days": days,
            "daily_counts": daily_counts,
            "top_keywords": [{"keyword": k, "count": v} for k, v in keyword_counter.most_common(20)],
            "severity_distribution": dict(severity_counter),
            "top_cves": [{"cve": k, "count": v} for k, v in cve_counter.most_common(15)],
        }

    def fetch_and_build(self):
        """抓取所有 RSS 並建立今日情資（背景任務用）"""
        _logger.info("開始抓取情資 RSS...")
        all_items = []

        for category, urls in self.feeds.items():
            for url in urls:
                try:
                    items = self._fetch_feed(url, category)
                    all_items.extend(items)
                    time.sleep(0.5)  # 禮貌延遲
                except Exception as e:
                    _logger.warning("抓取 %s 失敗: %s", url, e)

        # CISA 緊急告警：RSS 全數 403，改抓 KEV JSON
        try:
            kev_items = self._fetch_kev()
            all_items.extend(kev_items)
        except Exception as e:
            _logger.warning("CISA KEV 處理失敗: %s", e)

        # 去重（以 URL 為鍵）
        seen = set()
        unique_items = []
        for item in all_items:
            url = item.get("url", "")
            if url and url not in seen:
                seen.add(url)
                unique_items.append(item)

        # 補 CVSS 分數（有快取先用；缺的由背景補抓，門檻判定才會有作用）
        self._ensure_cvss(unique_items)

        # AI 威脅過濾（LLM 可用且後台開啟時；失敗不影響流程）
        try:
            self._ai_filter_threats(unique_items)
        except Exception as e:
            _logger.warning("AI 威脅過濾失敗（略過）: %s", e)

        # 分類與優先級
        categorized = self._categorize_items(unique_items)

        # 日報 AI 深度分析（失敗回 None，日報仍用規則摘要）
        analysis = None
        try:
            analysis = self._ai_daily_analysis(
                categorized["cisa_urgent"],
                categorized["taiwan_threats"],
                categorized["high_priority"],
                unique_items,
            )
        except Exception as e:
            _logger.warning("日報 AI 分析失敗（略過）: %s", e)

        # 儲存每日檔案
        today_str = datetime.now().strftime("%Y-%m-%d")

        # 保留已翻譯的標題（背景更新會重建 items，不保留就會把 title_zh 蓋掉）
        existing = self._load_daily(today_str) or {}
        zh_map = {}
        for old in existing.get("items") or []:
            if old.get("title_zh"):
                zh_map[(old.get("url") or "", old.get("title") or "")] = old["title_zh"]
        if zh_map:
            for item in unique_items:
                if item.get("title_zh"):
                    continue
                key = (item.get("url") or "", item.get("title") or "")
                translated = zh_map.get(key)
                if translated:
                    item["title_zh"] = translated

        daily_data = {
            "date": today_str,
            "updated_at": datetime.now(UTC).isoformat(),
            "total": len(unique_items),
            "analysis": analysis or {},
            **categorized,
            "items": unique_items,
            "stats": self._compute_stats(unique_items),
        }
        if existing.get("translated_at"):
            daily_data["translated_at"] = existing["translated_at"]
        self._save_daily(today_str, daily_data)

        # 更新週報/月報
        self._update_weekly_monthly(daily_data)

        # 清理舊檔
        cleanup_old_files(HISTORY_DIR, days=90)
        cleanup_old_files(WEEKLY_DIR, days=365)
        cleanup_old_files(MONTHLY_DIR, days=365 * 3)

        _logger.info("情資更新完成：%d 筆", len(unique_items))
        return daily_data

    # ── 內部方法 ──

    # 補抓節流：同一時間只允許一條背景補抓，且最多每 10 分鐘觸發一次
    _cvss_backfill_ts = 0.0

    def _ensure_cvss(self, items):
        """補上 CVSS 分數（快取優先；有缺就背景補抓一次，之後自動補齊）"""
        missing = self._apply_cvss(items)
        if missing and (time.time() - SecurityMonitor._cvss_backfill_ts) > 600:
            SecurityMonitor._cvss_backfill_ts = time.time()
            self._prefetch_cvss_async(missing)
        return missing

    def _apply_cvss(self, items):
        """為含 CVE 的情資補上 CVSS 分數與嚴重度（只用 NVD 快取，不發網路請求）

        回傳尚未取得分數的 CVE 清單，供背景補抓。
        """
        missing = []
        for item in items:
            cves = [str(c).upper() for c in (item.get("cves") or [])]
            score = None
            if cves:
                entry = nvd_cache.peek(cves[0])
                if entry and entry.get("cvss_score") is not None:
                    score = entry["cvss_score"]
                else:
                    missing.append(cves[0])

            item["cvss_score"] = score
            if score is not None:
                item["cvss_severity"] = app_settings.severity_of(score)
                item["severity"] = item["cvss_severity"]
            else:
                item["cvss_severity"] = "unknown"
            item["is_major"] = app_settings.is_major(item)
        return missing

    def _prefetch_cvss_async(self, cve_ids, limit=40):
        """背景補抓 CVSS 分數（NVD 免費額度有限，逐步補齊）"""
        todo = [c for c in dict.fromkeys(cve_ids) if not nvd_cache.is_fresh(c)][:limit]
        if not todo:
            return

        def _worker():
            got = 0
            for cve in todo:
                try:
                    entry = nvd_get(cve)
                    if entry and entry.get("cvss_score") is not None:
                        got += 1
                except Exception:
                    continue
            _logger.info("CVSS 背景補抓完成：%d/%d 筆取得分數", got, len(todo))
            try:
                self._refresh_today_cvss()
            except Exception as e:
                _logger.warning("CVSS 重算今日資料失敗: %s", e)

        threading.Thread(target=_worker, name="cvss-prefetch", daemon=True).start()

    def _refresh_today_cvss(self):
        """把今日已存檔的情資重新套用 CVSS 與分類（門檻判定才會正確）"""
        today_str = datetime.now().strftime("%Y-%m-%d")
        data = self._load_daily(today_str)
        if not data:
            return
        items = data.get("items") or []
        self._apply_cvss(items)
        grouped = self._categorize_items(items)
        data.update(grouped)
        data["stats"] = self._compute_stats(items)
        data["cvss_updated_at"] = datetime.now(UTC).isoformat()
        self._save_daily(today_str, data)
        _logger.info("今日情資已重新套用 CVSS 分數")

    def _fetch_feed(self, url, category):
        """抓取單一 RSS Feed"""
        try:
            content = http_get_text(url, timeout=15)
        except Exception as e:
            _logger.debug("HTTP 抓取失敗 %s: %s", url, e)
            return []

        items = self._parse_rss(content, url, category)
        return items

    def _fetch_kev(self, days=KEV_RECENT_DAYS):
        """抓取 CISA KEV（已知遭利用漏洞目錄），只保留近 N 天新增的項目"""
        try:
            raw = http_get_text(KEV_URL, timeout=30)
            data = json.loads(raw)
        except Exception as e:
            _logger.warning("CISA KEV 抓取失敗: %s", e)
            return []

        cutoff = (datetime.now() - timedelta(days=days)).strftime("%Y-%m-%d")
        items = []
        for vuln in data.get("vulnerabilities", []):
            cve_id = (vuln.get("cveID") or "").strip()
            date_added = (vuln.get("dateAdded") or "").strip()
            if not cve_id or date_added < cutoff:
                continue
            vendor = (vuln.get("vendorProject") or "").strip()
            product = (vuln.get("product") or "").strip()
            name = (vuln.get("vulnerabilityName") or "").strip()
            desc = (vuln.get("shortDescription") or "").strip()
            action = (vuln.get("requiredAction") or "").strip()
            due = (vuln.get("dueDate") or "").strip()
            ransom = (vuln.get("knownRansomwareCampaignUse") or "").strip()

            title = f"[CISA KEV] {cve_id} {vendor} {product}：{name}"
            summary = desc[:400]
            if action:
                summary += f"｜修補要求：{action[:200]}"
            if due:
                summary += f"｜期限：{due}"
            if ransom.lower() == "known":
                summary += "｜已知用於勒索軟體"

            items.append(
                {
                    "title": title[:300],
                    "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                    "summary": summary[:500],
                    "source": "cisa.gov",
                    "category": "cisa_urgent",
                    "published": date_added,
                    "cves": [cve_id.upper()],
                    "priority": "critical",
                    "severity": "critical",
                    "tags": ["CISA", "KEV", cve_id.upper()],
                }
            )
        items.sort(key=lambda x: x["published"], reverse=True)
        return items

    def _parse_rss(self, xml_content, source_url, category):
        """解析 RSS/Atom XML"""
        items = []
        try:
            import xml.etree.ElementTree as ET
            root = ET.fromstring(xml_content)
        except Exception:
            return items

        # 嘗試 RSS 2.0
        for item in root.findall(".//item"):
            items.append(self._extract_rss_item(item, source_url, category))

        # 嘗試 Atom
        if not items:
            for entry in root.findall(".//{http://www.w3.org/2005/Atom}entry"):
                items.append(self._extract_atom_entry(entry, source_url, category))

        return [i for i in items if i]

    def _extract_rss_item(self, item, source_url, category):
        title = (item.findtext("title") or "").strip()
        link = (item.findtext("link") or "").strip()
        desc = (item.findtext("description") or item.findtext("summary") or "").strip()
        pub_date = (item.findtext("pubDate") or item.findtext("pubdate") or "").strip()

        if not title or not link:
            return None

        return self._build_item(title, link, desc, pub_date, source_url, category)

    def _extract_atom_entry(self, entry, source_url, category):
        title = (entry.findtext("{http://www.w3.org/2005/Atom}title") or "").strip()
        link = ""
        for link_elem in entry.findall("{http://www.w3.org/2005/Atom}link"):
            if link_elem.get("rel") in (None, "alternate"):
                link = link_elem.get("href", "").strip()
                break
        summary = (entry.findtext("{http://www.w3.org/2005/Atom}summary") or "").strip()
        published = (entry.findtext("{http://www.w3.org/2005/Atom}published") or "").strip()

        if not title or not link:
            return None

        return self._build_item(title, link, summary, published, source_url, category)

    def _build_item(self, title, url, summary, pub_date, source_url, category):
        """建立標準化情資項目"""
        # 提取 CVE
        cves = [c.upper() for c in CVE_RE.findall(title + " " + summary)]

        # 判斷優先級
        text = (title + " " + summary).lower()
        priority = "low"
        for level in ["critical", "high", "medium"]:
            if any(kw in text for kw in PRIORITY_KEYWORDS[level]):
                priority = level
                break

        # 嚴重度
        severity = priority

        # 來源名稱
        try:
            source = urlparse(source_url).netloc
        except Exception:
            source = "unknown"

        return {
            "title": title,
            "url": url,
            "summary": summary[:500],
            "source": source,
            "category": category,
            "published": pub_date,
            "cves": cves,
            "priority": priority,
            "severity": severity,
            "tags": self._extract_tags(title, summary),
        }

    def _extract_tags(self, title, summary):
        """提取標籤"""
        text = title + " " + summary
        tags = []
        # CVE
        tags.extend([c.upper() for c in CVE_RE.findall(text)])
        # 關鍵字標籤
        for kw in ["rce", "xss", "sqli", "ssrf", "csrf", "lfi", "rfi", "idor", "auth bypass", "privilege escalation"]:
            if kw in text.lower():
                tags.append(kw.upper())
        return list(set(tags))

    def _categorize_items(self, items):
        """將項目分類（「CISA 緊急」「重大／高優先」都依後台 CVSS 門檻判定）

        同一 CVE 只保留一筆，優先序：CISA 緊急 > 台灣威脅 > 高優先 > 其他。
        """
        raw_cisa = []
        raw_taiwan = []
        raw_high = []
        other = []

        for item in items:
            if item.get("ai_threat") is False:
                # LLM 判定不是威脅（產業報告、活動公告等）→ 歸到其他，不在首頁／日報顯示
                other.append(item)
                continue
            cat = item.get("category", "")
            if cat == "cisa_urgent":
                if app_settings.is_major(item):
                    raw_cisa.append(item)
                else:
                    # 低於後台門檻的 CISA KEV（例如 CVSS 6.5）不列緊急警告
                    other.append(item)
            elif cat == "taiwan_threats":
                raw_taiwan.append(item)
            elif app_settings.is_major(item):
                raw_high.append(item)
            else:
                other.append(item)

        # 先依「CISA → 台灣 → 高優先」順序去重，確保同一 CVE 只出現在最前面的區塊
        seen_cves = set()

        def _dedupe(bucket):
            kept = []
            for item in bucket:
                cves = [str(c).upper() for c in (item.get("cves") or []) if c]
                if any(c in seen_cves for c in cves):
                    continue
                seen_cves.update(cves)
                kept.append(item)
            return kept

        cisa_urgent = _dedupe(raw_cisa)
        taiwan_threats = _dedupe(raw_taiwan)
        high_priority = _dedupe(raw_high)

        return {
            "cisa_urgent": cisa_urgent,
            "taiwan_threats": taiwan_threats,
            "high_priority": high_priority,
            "other": other,
        }

    def _save_daily(self, date_str, data):
        """儲存每日情資"""
        filepath = HISTORY_DIR / f"{date_str}.json"
        atomic_write_json(filepath, data)

    def _load_daily(self, date_str):
        """載入每日情資"""
        filepath = HISTORY_DIR / f"{date_str}.json"
        if not filepath.exists():
            return None
        try:
            with open(filepath, encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return None

    def _load_weekly(self, week_str):
        """載入週報"""
        filepath = WEEKLY_DIR / f"{week_str}.json"
        if not filepath.exists():
            return None
        try:
            with open(filepath, encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return None

    def _load_monthly(self, month_str):
        """載入月報"""
        filepath = MONTHLY_DIR / f"{month_str}.json"
        if not filepath.exists():
            return None
        try:
            with open(filepath, encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return None

    def _update_weekly_monthly(self, daily_data):
        """更新週報/月報（改用 reports 產生完整版格式，趨勢分析頁直接可讀）"""
        try:
            import reports

            reports.generate_weekly(force=True)
            reports.generate_monthly(force=True)
        except Exception as e:
            _logger.warning("週報/月報更新失敗: %s", e)

    def force_weekly(self):
        """重建本週週報（定期任務用；輸出改由 reports 產生完整版格式）"""
        import reports

        weekly = reports.generate_weekly(force=True)
        _logger.info("週報重建完成：%d 筆", weekly.get("summary", {}).get("total_items", 0))
        return weekly

    def _compute_stats(self, items):
        """計算統計"""
        if not items:
            return {}
        severity_counter = Counter(i.get("severity", "low") for i in items)
        category_counter = Counter(i.get("category", "other") for i in items)
        cve_counter = Counter()
        for i in items:
            for cve in i.get("cves", []):
                cve_counter[cve.upper()] += 1
        return {
            "total": len(items),
            "by_severity": dict(severity_counter),
            "by_category": dict(category_counter),
            "top_cves": dict(cve_counter.most_common(10)),
        }

    def _empty_summary(self):
        return {
            "date": datetime.now().strftime("%Y-%m-%d"),
            "cisa_urgent": 0,
            "taiwan_threats": 0,
            "high_priority": 0,
            "total": 0,
            "updated_at": "",
        }


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    monitor = SecurityMonitor()
    monitor.fetch_and_build()