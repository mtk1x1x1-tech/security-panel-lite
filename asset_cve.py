#!/usr/bin/env python3
"""資產 × CVE 比對（Lite 版）

流程：

1. 取最近 N 天情資裡出現的 CVE（`data/history/*.json` 的 `items[].cves`）
2. 用 NVD 資料取得受影響產品（CPE：`cpe:2.3:a:廠商:產品:版本:...`）
   - 先讀 `data/nvd_cache.json` 快取；沒有且還有額度才即時抓（`nvd_cache.nvd_get`）
3. 與網站資產的技術指紋（技術名稱＋版本）比對
4. 命中就寫入 `data/asset_alerts.json`，由 `incidents.sync_from_sources()` 自動開案

設計原則：

- **保守比對**：只做產品名稱（正規化）完全相符或已知別名對照，不做模糊字串包含，
  避免「Java」比到「JavaScript」這類誤報。
- **版本判斷**：CPE 版本是 `*`／`-` 代表 NVD 未限定版本 → 視為可能受影響（標低信心，需人工確認）；
  有具體版本時，資產版本等於或低於它才算命中。
- 已存在的同一（資產, CVE）組合不重複建立，`acknowledged` 狀態保留。

    import asset_cve
    asset_cve.sync_async()          # 背景跑
    asset_cve.status()              # 進度
    asset_cve.alert_stats()         # 每個資產命中幾筆
"""

import logging
import re
import threading
from datetime import datetime
from urllib.parse import urlparse

import nvd_cache
import web_assets
from config import ALERTS_FILE, HISTORY_DIR
from utils import atomic_write_json

_logger = logging.getLogger("asset_cve")

INTEL_DAYS = 14          # 回看幾天的情資 CVE
FETCH_LIMIT = 6          # 每次最多即時補抓幾筆 NVD（每筆約 6.5 秒）
MAX_ALERTS = 500         # asset_alerts.json 上限
USER_AGENT_LABEL = "SOC-Center/1.0 (asset-cve)"

_lock = threading.Lock()

_state = {
    "running": False,
    "phase": "",
    "assets": 0,
    "cves": 0,
    "matched": 0,
    "new_alerts": 0,
    "fetched": 0,
    "error": "",
    "started_at": "",
    "finished_at": "",
}

# 指紋名稱（正規化：只留英數、轉小寫）→ CPE 產品／廠商 token 集合
TECH_ALIASES = {
    "apache": {"apache", "httpserver", "httpd"},
    "apachehttpserver": {"apache", "httpserver", "httpd"},
    "httpd": {"httpd", "httpserver", "apache"},
    "nginx": {"nginx", "nginxplus"},
    "iis": {"iis", "internetinformationservices"},
    "microsoftiis": {"iis", "internetinformationservices"},
    "aspnet": {"aspnet", "netframework", "dotnet"},
    "microsoftaspnet": {"aspnet", "netframework", "dotnet"},
    "net": {"netframework"},
    "dotnet": {"dotnet", "netframework"},
    "nextjs": {"nextjs"},
    "tomcat": {"tomcat"},
    "apachetomcat": {"tomcat"},
    "spring": {"spring", "springframework"},
    "springframework": {"spring", "springframework"},
    "laravel": {"laravel"},
    "wordpress": {"wordpress"},
    "drupal": {"drupal"},
    "joomla": {"joomla"},
    "jquery": {"jquery"},
    "bootstrap": {"bootstrap"},
    "php": {"php"},
    "openssl": {"openssl"},
    "cloudflare": {"cloudflare"},
    "nodejs": {"nodejs"},
    "express": {"express"},
    "react": {"react"},
    "vuejs": {"vue", "vuejs"},
    "vue": {"vue", "vuejs"},
    "angular": {"angular"},
    "angularjs": {"angularjs"},
    "magento": {"magento"},
    "mysql": {"mysql"},
    "mariadb": {"mariadb"},
    "postgresql": {"postgresql", "postgres"},
    "microsoftsqlserver": {"sqlserver", "mssql"},
    "sqlserver": {"sqlserver", "mssql"},
    "redis": {"redis"},
    "elasticsearch": {"elasticsearch"},
    "kibana": {"kibana"},
    "grafana": {"grafana"},
    "jenkins": {"jenkins"},
    "gitlab": {"gitlab"},
    "f5": {"f5", "bigip"},
    "bigip": {"f5", "bigip"},
    "fortinet": {"fortinet", "fortigate", "fortios", "fortimanager", "fortianalyzer", "fortiweb"},
    "fortigate": {"fortinet", "fortigate", "fortios"},
    "paloaltonetworks": {"paloaltonetworks", "panos"},
    "panos": {"paloaltonetworks", "panos"},
    "citrix": {"citrix", "netscaler"},
    "netscaler": {"citrix", "netscaler"},
    "vmware": {"vmware", "vcenter", "esxi", "vsphere"},
    "vcenter": {"vmware", "vcenter"},
    "esxi": {"vmware", "esxi"},
    "sonicwall": {"sonicwall"},
    "ivanti": {"ivanti", "pulsesecure"},
    "pulsesecure": {"ivanti", "pulsesecure"},
    "exchange": {"exchange", "exchange_server"},
    "microsoftexchange": {"exchange", "exchange_server"},
}

_SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0, "info": 0}


# ── 工具 ──────────────────────────────────────────────────


def _now_iso():
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _norm(text):
    return re.sub(r"[^a-z0-9]", "", str(text or "").lower())


def _version_tuple(value):
    nums = re.findall(r"\d+", str(value or ""))
    return tuple(int(x) for x in nums[:4]) if nums else None


def _parse_cpe(cpe):
    """`cpe:2.3:a:vendor:product:version:...` → (vendor, product, version)"""
    parts = str(cpe or "").split(":")
    if len(parts) < 6 or parts[0] != "cpe":
        return None
    return parts[3], parts[4], parts[5]


def _tech_tokens(name):
    """把指紋技術名稱轉成候選 CPE token（正規化）"""
    key = _norm(name)
    tokens = {key} if key else set()
    tokens |= {_norm(t) for t in TECH_ALIASES.get(key, set())}
    # 多字名稱再拆單字（例：Apache HTTP Server → apache / httpserver）
    words = [_norm(w) for w in re.split(r"[\s/()]+", str(name or "")) if _norm(w)]
    if len(words) > 1:
        tokens |= set(words)
        tokens.add("".join(words))
    tokens.discard("")
    return tokens


def _version_verdict(asset_version, cpe_versions):
    """回傳 (include, confidence, note)"""
    unknowns = [v for v in cpe_versions if v in ("*", "-", "")]
    concretes = [v for v in cpe_versions if v and v not in ("*", "-")]
    asset_v = _version_tuple(asset_version)

    if asset_v is None:
        if concretes:
            return True, "low", "資產版本未知，NVD 列出受影響版本：" + "、".join(concretes[:3])
        return True, "low", "資產與 NVD 都未限定版本，需人工確認"

    for c in concretes:
        c_v = _version_tuple(c)
        if c_v is None:
            continue
        if asset_v == c_v:
            return True, "high", f"版本相符（{asset_version}）"
    if concretes:
        lower = [c for c in concretes if (_version_tuple(c) or ()) >= asset_v]
        if lower:
            return True, "medium", f"資產版本 {asset_version} 低於受影響版本 {lower[0]}"
        if unknowns:
            return True, "low", "NVD 版本範圍未完整列出（含未限定版本），需人工確認"
        return False, "", "資產版本高於 NVD 列出的受影響版本"
    return True, "low", "NVD 只列未限定版本，需人工確認"


def _load_intel_cves(days=INTEL_DAYS):
    """最近 N 天情資中的 CVE → {cve: {title, url, severity, published, date}}"""
    import glob
    import json
    import os
    from datetime import timedelta

    cutoff = (datetime.now() - timedelta(days=days)).date()
    found = {}
    pattern = os.path.join(str(HISTORY_DIR), "*.json")
    for path in sorted(glob.glob(pattern), reverse=True):
        name = os.path.basename(path).replace(".json", "")
        try:
            day = datetime.strptime(name, "%Y-%m-%d").date()
        except ValueError:
            continue
        if day < cutoff:
            break
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                data = json.load(f)
        except Exception:
            continue
        for item in data.get("items") or []:
            for cve in item.get("cves") or []:
                cve = str(cve).upper()
                if not cve.startswith("CVE-"):
                    continue
                if cve in found:
                    continue
                found[cve] = {
                    "title": item.get("title", ""),
                    "url": item.get("url", ""),
                    "severity": item.get("cvss_severity") or item.get("severity") or "unknown",
                    "published": item.get("published", ""),
                    "date": name,
                }
    return found


def _nvd_entry(cve, budget):
    """先讀快取；沒有就限量補抓。回傳 (entry, fetched_bool)"""
    entry = nvd_cache.peek(cve) or {}
    if entry and not nvd_cache.is_expired(entry):
        return entry, False
    if budget["left"] <= 0:
        return (entry or {}), False
    budget["left"] -= 1
    fetched = nvd_cache.nvd_get(cve) or {}
    if fetched.get("error") or not fetched.get("cpe"):
        return (entry or fetched or {}), True
    return fetched, True


def _asset_rows(assets):
    """把資產的技術攤平成比對用列（掃描指紋＋手動填入，同名以有版本者優先）"""
    rows = []
    for asset in assets:
        candidates = [(tech, "fingerprint") for tech in (asset.get("fingerprint") or {}).get("technologies") or []]
        candidates += [(tech, "manual") for tech in asset.get("manual_techs") or []]
        index = {}
        for tech, source in candidates:
            name = str(tech.get("name") or "").strip()
            if not name:
                continue
            key = _norm(name)
            version = str(tech.get("version") or "").strip()
            prev = index.get(key)
            if prev is not None:
                # 手動填的版本比指紋推測可靠，同名時優先採用
                if not prev["version"] and version:
                    prev.update(version=version, source=source)
                continue
            row = {
                "asset": asset,
                "tech": name,
                "version": version,
                "tokens": _tech_tokens(name),
                "source": source,
            }
            index[key] = row
            rows.append(row)
    return rows


def _match_cve(entry, rows):
    """回傳 [(row, product, confidence, note)]"""
    hits = []
    by_token = {}
    for row in rows:
        for token in row["tokens"]:
            by_token.setdefault(token, []).append(row)

    product_versions = {}
    product_display = {}
    for cpe in entry.get("cpe") or []:
        parsed = _parse_cpe(cpe)
        if not parsed:
            continue
        vendor, product, version = parsed
        keys = {_norm(product), _norm(vendor)}
        for key in keys:
            if not key:
                continue
            product_versions.setdefault(key, []).append(version)
            product_display.setdefault(key, product)

    seen = set()
    for key, versions in product_versions.items():
        for row in by_token.get(key) or []:
            include, confidence, note = _version_verdict(row["version"], versions)
            if include:
                product = product_display.get(key, key)
                signature = (id(row), product)
                if signature in seen:
                    continue
                seen.add(signature)
                hits.append((row, product, confidence, note))
    return hits


# ── 寫入告警 ──────────────────────────────────────────────


def _load_alerts():
    import json

    try:
        with open(ALERTS_FILE, encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        return []
    except Exception as e:
        _logger.warning("讀取資產告警失敗：%s", e)
        return []
    return data if isinstance(data, list) else []


def _severity_of(entry, intel):
    sev = str(entry.get("cvss_severity") or "").lower()
    if sev in _SEVERITY_ORDER and _SEVERITY_ORDER[sev] > 0:
        return sev
    sev = str((intel or {}).get("severity") or "").lower()
    if sev in _SEVERITY_ORDER and _SEVERITY_ORDER[sev] > 0:
        return sev
    score = entry.get("cvss_score")
    if isinstance(score, (int, float)):
        if score >= 9:
            return "critical"
        if score >= 7:
            return "high"
        if score >= 4:
            return "medium"
        return "low"
    return "medium"


def _build_alert(row, cve, product, confidence, note, entry, intel):
    asset = row["asset"]
    desc = str(entry.get("description") or "").strip()
    desc = re.sub(r"\s+", " ", desc)[:600]
    lines = [
        f"資產「{asset.get('name')}」的技術指紋包含 {row['tech']}"
        + (f" {row['version']}" if row["version"] else "（版本未知）")
        + f"，與 {cve} 的受影響產品 {product} 相符。",
        f"判斷依據：{note}（信心：{confidence}）",
    ]
    if desc:
        lines.append("")
        lines.append("NVD 描述：" + desc)
    lines.append("")
    lines.append(f"資產網址：{asset.get('url')}")
    if (intel or {}).get("url"):
        lines.append(f"情資來源：{intel.get('title') or ''} {intel.get('url')}")
    lines.append("建議：確認實際版本，必要時更新或加上防護規則。")

    return {
        "id": f"{asset.get('id')}_{cve}",
        "asset_id": asset.get("id", ""),
        "asset_hostname": asset.get("name") or urlparse(asset.get("url", "")).hostname or "unknown",
        "asset_url": asset.get("url", ""),
        "cve_id": cve,
        "title": f"{row['tech']}{(' ' + row['version']) if row['version'] else ''} 與 {cve} 相關",
        "description": "\n".join(lines),
        "severity": _severity_of(entry, intel),
        "confidence": confidence,
        "detected_at": _now_iso(),
        "tags": ["cve", "asset_cve", _norm(row["tech"]) or "tech"],
        "acknowledged": False,
        "source": "asset_cve",
        "evidence": {
            "technology": row["tech"],
            "version": row["version"],
            "tech_source": row.get("source", "fingerprint"),
            "cpe_product": product,
            "intel_title": (intel or {}).get("title", ""),
            "intel_url": (intel or {}).get("url", ""),
        },
    }


def sync(fetch_limit=FETCH_LIMIT, days=INTEL_DAYS):
    """執行一次比對；同步（阻塞）版本，通常透過 sync_async() 呼叫"""
    with _lock:
        if _state["running"]:
            return {"success": False, "error": "已有比對進行中"}
        _state.update(
            {
                "running": True,
                "phase": "載入資產與情資",
                "assets": 0,
                "cves": 0,
                "matched": 0,
                "new_alerts": 0,
                "fetched": 0,
                "error": "",
                "started_at": _now_iso(),
                "finished_at": "",
            }
        )

    error = ""
    try:
        assets = web_assets.list_assets()
        rows = _asset_rows(assets)
        intel = _load_intel_cves(days)
        with _lock:
            _state["assets"] = len(assets)
            _state["cves"] = len(intel)

        alerts = _load_alerts()
        index = {}
        for alert in alerts:
            key = (str(alert.get("asset_id") or ""), str(alert.get("cve_id") or "").upper())
            index[key] = alert

        budget = {"left": max(0, int(fetch_limit))}
        matched = 0
        new_count = 0
        fetched = 0

        for cve, meta in intel.items():
            entry, did_fetch = _nvd_entry(cve, budget)
            fetched += 1 if did_fetch else 0
            if not entry.get("cpe"):
                continue
            with _lock:
                _state["phase"] = f"比對 {cve}"
            hits = _match_cve(entry, rows)
            for row, product, confidence, note in hits:
                matched += 1
                key = (str(row["asset"].get("id") or ""), cve)
                if key in index:
                    # 既有告警：更新說明但不動 detected_at／acknowledged
                    old = index[key]
                    old["description"] = _build_alert(
                        row, cve, product, confidence, note, entry, meta
                    )["description"]
                    continue
                alert = _build_alert(row, cve, product, confidence, note, entry, meta)
                alerts.append(alert)
                index[key] = alert
                new_count += 1

        if len(alerts) > MAX_ALERTS:
            alerts.sort(key=lambda a: str(a.get("detected_at") or ""), reverse=True)
            alerts = alerts[:MAX_ALERTS]

        atomic_write_json(ALERTS_FILE, alerts)
        with _lock:
            _state["matched"] = matched
            _state["new_alerts"] = new_count
            _state["fetched"] = fetched
        _logger.info("資產 CVE 比對完成：資產 %d、CVE %d、命中 %d、新告警 %d", len(assets), len(intel), matched, new_count)
        return {
            "success": True,
            "assets": len(assets),
            "cves": len(intel),
            "matched": matched,
            "new_alerts": new_count,
            "fetched": fetched,
        }
    except Exception as e:
        error = str(e)
        _logger.exception("資產 CVE 比對失敗：%s", e)
        return {"success": False, "error": error}
    finally:
        with _lock:
            _state["running"] = False
            _state["phase"] = "完成" if not error else "失敗"
            _state["error"] = error
            _state["finished_at"] = _now_iso()


def _run_async(fetch_limit):
    try:
        sync(fetch_limit=fetch_limit)
    except Exception:
        pass


def sync_async(fetch_limit=FETCH_LIMIT):
    """背景執行；已在跑就略過"""
    with _lock:
        if _state["running"]:
            return False
    threading.Thread(target=_run_async, args=(fetch_limit,), daemon=True).start()
    return True


def status():
    with _lock:
        return dict(_state)


def alerts_for(asset_id):
    """該資產的 CVE 告警（新到舊）"""
    items = [a for a in _load_alerts() if str(a.get("asset_id") or "") == str(asset_id or "")]
    items.sort(key=lambda a: str(a.get("detected_at") or ""), reverse=True)
    return items


def alert_stats():
    """{asset_id: {count, cves, max_severity}} + 總筆數"""
    alerts = _load_alerts()
    by_asset = {}
    for alert in alerts:
        aid = str(alert.get("asset_id") or "")
        if not aid:
            continue
        row = by_asset.setdefault(aid, {"count": 0, "cves": [], "max_severity": "info"})
        row["count"] += 1
        row["cves"].append(str(alert.get("cve_id") or "").upper())
        sev = str(alert.get("severity") or "info").lower()
        if _SEVERITY_ORDER.get(sev, 0) > _SEVERITY_ORDER.get(row["max_severity"], 0):
            row["max_severity"] = sev
    return {"total": len(alerts), "by_asset": by_asset}
