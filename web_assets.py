#!/usr/bin/env python3
"""網站資產檢測（Lite 版）

管兩件事：

1. **網站資產清單**：`data/web_assets.json`，記錄名稱、網址、備註與最近一次掃描結果。
2. **掃描編排**（手動觸發，一次一個背景執行）：
   - HTTP 探測：狀態碼、回應時間、TLS 憑證、回應標頭
   - 技術指紋：交給 `fingerprint.analyze_url()`（Wappalyzer 式）
   - 安全標頭檢查：HSTS / CSP / X-Frame-Options / Cookie 旗標等，給 0～100 分

    import web_assets
    web_assets.start_scan("a1b2c3d4")
    web_assets.scan_status()

所有寫入都走 atomic_write_json，掃描失敗不會破壞既有資料。
"""

import logging
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request
import uuid
import ipaddress
from datetime import datetime
from urllib.parse import urlparse

import fingerprint
from config import WEB_ASSETS_FILE
from utils import atomic_write_json, get_ssl_expiry, is_public_http_url, ssrf_safe_urlopen

_logger = logging.getLogger("web_assets")

MAX_ASSETS = 200
MAX_MANUAL_TECHS = 30      # 每個資產可手動填入的技術數上限
MAX_TECH_NAME = 60
MAX_TECH_VERSION = 40
PROBE_TIMEOUT = 15
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/126.0 Safari/537.36"
)

# 安全標頭權重（總分換算成 0～100）
HEADER_CHECKS = [
    ("strict-transport-security", "HSTS（強制 HTTPS）", 15, "https 站台必備，建議 max-age ≥ 15552000"),
    ("content-security-policy", "CSP（內容安全政策）", 20, "限制可執行的腳本來源，降低 XSS 影響"),
    ("x-content-type-options", "X-Content-Type-Options", 10, "應為 nosniff，避免 MIME 嗅探"),
    ("x-frame-options", "X-Frame-Options", 10, "DENY 或 SAMEORIGIN；若 CSP 有 frame-ancestors 亦可"),
    ("referrer-policy", "Referrer-Policy", 10, "建議 no-referrer 或 strict-origin-when-cross-origin"),
    ("permissions-policy", "Permissions-Policy", 10, "限制攝影機、麥克風、地理位置等瀏覽器功能"),
    ("cross-origin-opener-policy", "Cross-Origin-Opener-Policy", 5, "隔離跨來源視窗，降低 Spectre 類風險"),
    ("x-xss-protection", "X-XSS-Protection", 5, "舊瀏覽器防護；現代瀏覽器可忽略"),
]

_lock = threading.Lock()
# 資產檔案的讀取－修改－寫入必須序列化（掃描結果回寫時不可覆蓋同時進行的編輯）
_file_lock = threading.RLock()

_scan_state = {
    "running": False,
    "asset_id": "",
    "asset_name": "",
    "phase": "",
    "started_at": "",
    "finished_at": "",
    "error": "",
}


# ── 資料存取 ──────────────────────────────────────────────


def _load_all():
    import json

    try:
        with open(WEB_ASSETS_FILE, encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        return []
    except Exception as e:
        _logger.warning("讀取網站資產清單失敗：%s", e)
        return []
    assets = data.get("assets") if isinstance(data, dict) else data
    return assets if isinstance(assets, list) else []


def _save_all(assets):
    atomic_write_json(
        WEB_ASSETS_FILE,
        {"assets": assets, "updated_at": _now_iso()},
    )


def _now_iso():
    return datetime.now().astimezone().isoformat(timespec="seconds")


def list_assets():
    """資產清單（依建立順序）"""
    return _load_all()


def get_asset(asset_id):
    for asset in _load_all():
        if asset.get("id") == asset_id:
            return asset
    return None


def _validate_url(url):
    """驗證並正規化網址（只接受對外公開的 http/https）

    這裡只做「不查 DNS」的快速檢查：主機名稱（localhost 系列）與 IP 字面值。
    真正的 DNS 解析與私有位址判斷在掃描前（`_ensure_public_url`）再做一次，
    避免新增資產時因對方 DNS 暫時故障而無法存檔。
    """
    text = str(url or "").strip()
    try:
        parsed = urlparse(text)
    except ValueError as e:
        raise ValueError("網址格式不正確") from e
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("網址必須是 http:// 或 https:// 開頭")
    host = parsed.hostname.strip().lower().rstrip(".")
    if host in ("localhost", "localhost.localdomain") or host.endswith(".localhost"):
        raise ValueError("不允許掃描本機位址（請填寫實際對外網站）")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is None:
        # 舊式 IPv4 寫法（十進位整數 2130706433、十六進位 0x7f000001、
        # 八進位 0177.0.0.1、127.1 等）一律先解析成標準 IPv4 再判斷
        try:
            ip = ipaddress.IPv4Address(socket.inet_aton(host))
        except (OSError, ValueError):
            ip = None
    if ip is not None and not ip.is_global:
        raise ValueError("不允許掃描私有／保留位址（請填寫實際對外網站）")
    return f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}"


def _ensure_public_url(url):
    """掃描前用 DNS 實際解析再確認一次（防 DNS rebinding／舊資料）"""
    if not is_public_http_url(url):
        raise ValueError("網址解析到私有／保留位址，已阻擋（SSRF 防護）")


def _clean_manual_techs(items):
    """正規化「手動填入技術」清單：名稱必填、版本選填、同名去重

    手動清單獨立存放在 `manual_techs`，不寫進 `fingerprint`，
    這樣重新掃描（只回寫掃描欄位）不會把手動填的資料蓋掉。
    """
    if items in (None, ""):
        return []
    if not isinstance(items, list):
        raise ValueError("手動技術清單格式不正確")
    cleaned = []
    seen = set()
    for raw in items[:MAX_MANUAL_TECHS]:
        if isinstance(raw, str):
            raw = {"name": raw}
        if not isinstance(raw, dict):
            continue
        name = str(raw.get("name") or "").strip()
        version = str(raw.get("version") or "").strip()
        if not name:
            raise ValueError("手動技術名稱不可空白")
        key = name.lower()
        if key in seen:
            continue
        seen.add(key)
        cleaned.append({"name": name[:MAX_TECH_NAME], "version": version[:MAX_TECH_VERSION]})
    return cleaned


def add_asset(data):
    name = str(data.get("name") or "").strip()
    url = _validate_url(data.get("url"))
    if not name:
        name = urlparse(url).hostname or url
    with _file_lock:
        assets = _load_all()
        if len(assets) >= MAX_ASSETS:
            raise ValueError(f"資產數量已達上限 {MAX_ASSETS} 筆")
        if any(a.get("url", "").rstrip("/") == url.rstrip("/") for a in assets):
            raise ValueError("這個網址已經在清單中")
        asset = {
            "id": uuid.uuid4().hex[:8],
            "name": name[:80],
            "url": url,
            "note": str(data.get("note") or "").strip()[:300],
            "manual_techs": _clean_manual_techs(data.get("manual_techs")),
            "created_at": _now_iso(),
            "updated_at": _now_iso(),
            "last_scan_at": "",
            "summary": {"status": "unscanned", "label": "尚未掃描", "score": None},
            "http": {},
            "tls": {},
            "security_headers": {},
            "cookies": [],
            "leaks": [],
            "fingerprint": {},
        }
        assets.append(asset)
        _save_all(assets)
    _logger.info("新增網站資產：%s（%s）", asset["name"], asset["url"])
    return asset


def update_asset(asset_id, data):
    with _file_lock:
        assets = _load_all()
        for asset in assets:
            if asset.get("id") != asset_id:
                continue
            if "name" in data:
                name = str(data.get("name") or "").strip()
                if not name:
                    raise ValueError("名稱不可空白")
                asset["name"] = name[:80]
            if "url" in data:
                url = _validate_url(data.get("url"))
                if any(a.get("id") != asset_id and a.get("url", "").rstrip("/") == url.rstrip("/") for a in assets):
                    raise ValueError("這個網址已經在清單中")
                asset["url"] = url
            if "note" in data:
                asset["note"] = str(data.get("note") or "").strip()[:300]
            if "manual_techs" in data:
                asset["manual_techs"] = _clean_manual_techs(data.get("manual_techs"))
            asset["updated_at"] = _now_iso()
            _save_all(assets)
            return asset
    raise ValueError("找不到資產")


def delete_asset(asset_id):
    with _file_lock:
        assets = _load_all()
        remain = [a for a in assets if a.get("id") != asset_id]
        if len(remain) == len(assets):
            raise ValueError("找不到資產")
        _save_all(remain)
    _logger.info("刪除網站資產：%s", asset_id)
    return True


# ── HTTP 探測與安全標頭分析 ────────────────────────────────


def _unverified_context():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _is_cert_error(exc):
    if isinstance(exc, ssl.SSLCertVerificationError):
        return True
    reason = getattr(exc, "reason", None)
    if isinstance(reason, ssl.SSLCertVerificationError):
        return True
    return "CERTIFICATE_VERIFY_FAILED" in str(reason or exc)


def probe_http(url, timeout=PROBE_TIMEOUT):
    """抓一次首頁，回傳狀態碼、標頭、Cookie、憑證與回應時間"""
    result = {
        "status": None,
        "final_url": url,
        "elapsed_ms": None,
        "server": "",
        "powered_by": "",
        "http_version": "",
        "error": None,
        "cert_error": False,
        "headers": [],
        "cookies": [],
    }
    started = time.time()
    headers = {"User-Agent": USER_AGENT, "Accept": "text/html,*/*"}
    try:
        try:
            resp = ssrf_safe_urlopen(url, timeout=timeout, headers=headers)
        except urllib.error.URLError as e:
            if _is_cert_error(e):
                result["cert_error"] = True
                resp = ssrf_safe_urlopen(
                    url, timeout=timeout, headers=headers, ssl_context=_unverified_context()
                )
            else:
                raise
        with resp:
            result["status"] = resp.getcode()
            result["final_url"] = resp.geturl()
            result["headers"] = [(k, v) for k, v in resp.headers.items()]
            result["cookies"] = _parse_cookies(resp.headers.get_all("Set-Cookie") or [])
            result["server"] = (resp.headers.get("Server") or "").strip()
            result["powered_by"] = (resp.headers.get("X-Powered-By") or "").strip()
            resp.read(65536)  # 只讀一小段，避免大檔拖慢
    except urllib.error.HTTPError as e:
        result["status"] = e.code
        result["final_url"] = e.geturl() if hasattr(e, "geturl") else url
        result["headers"] = [(k, v) for k, v in (e.headers or {}).items()]
        result["cookies"] = _parse_cookies((e.headers or {}).get_all("Set-Cookie") or [])
        result["error"] = f"HTTP {e.code}"
    except Exception as e:
        result["error"] = str(e)
    finally:
        result["elapsed_ms"] = int((time.time() - started) * 1000)
    return result


def _parse_cookies(values):
    cookies = []
    for raw in values:
        parts = [p.strip() for p in raw.split(";")]
        if not parts or "=" not in parts[0]:
            continue
        name = parts[0].split("=", 1)[0].strip()
        flags = {p.split("=", 1)[0].strip().lower(): (p.split("=", 1)[1].strip() if "=" in p else True) for p in parts[1:]}
        cookies.append(
            {
                "name": name,
                "secure": "secure" in flags,
                "httponly": "httponly" in flags,
                "samesite": flags.get("samesite", ""),
            }
        )
    return cookies


def analyze_security_headers(probe):
    """依標頭計算 0～100 分並列出缺漏項目"""
    header_map = {}
    for key, value in probe.get("headers") or []:
        header_map.setdefault(key.lower(), []).append(value)
    csp = " ".join(header_map.get("content-security-policy", []))
    is_https = str(probe.get("final_url") or "").startswith("https://")

    items = []
    earned = 0
    total = 0
    for key, label, weight, hint in HEADER_CHECKS:
        if key == "strict-transport-security" and not is_https:
            continue  # http 站台不計 HSTS
        total += weight
        value = " ".join(header_map.get(key, []))
        present = bool(value)
        note = ""
        if key == "x-frame-options" and not present and "frame-ancestors" in csp:
            present = True
            note = "由 CSP frame-ancestors 提供"
        if present:
            earned += weight
        items.append(
            {
                "key": key,
                "label": label,
                "weight": weight,
                "present": present,
                "value": value[:200],
                "hint": hint,
                "note": note,
            }
        )

    score = int(round(earned / total * 100)) if total else 0

    leaks = []
    for key, value in (("server", probe.get("server", "")), ("x-powered-by", probe.get("powered_by", ""))):
        if not value:
            continue
        has_version = any(ch.isdigit() for ch in value)
        if has_version:
            leaks.append({"header": key, "value": value[:120], "hint": "版本號外露，建議移除或簡化"})

    return {"score": score, "items": items, "leaks": leaks, "is_https": is_https}


def _cookie_issues(cookies):
    issues = []
    for cookie in cookies:
        problems = []
        if not cookie["secure"]:
            problems.append("缺 Secure")
        if not cookie["httponly"]:
            problems.append("缺 HttpOnly")
        if not cookie["samesite"]:
            problems.append("缺 SameSite")
        if problems:
            issues.append({"name": cookie["name"], "problems": problems})
    return issues


def _summarize(asset):
    """掃描後計算列表頁要用的摘要徽章"""
    header_score = (asset.get("security_headers") or {}).get("score")

    if not asset.get("last_scan_at"):
        status, label = "unscanned", "尚未掃描"
    elif (asset.get("http") or {}).get("error") and not (asset.get("http") or {}).get("status"):
        status, label = "error", "無法連線"
    elif header_score is not None and header_score < 60:
        status, label = "medium", "安全標頭不足"
    elif header_score is None:
        # 已掃描但沒有標頭分數（例如回應被擋、標頭為空）→ 不可誤標為正常
        status, label = "unknown", "資料不足"
    else:
        status, label = "ok", "無明顯風險"

    return {"status": status, "label": label, "score": header_score}


# ── 掃描編排 ──────────────────────────────────────────────


def scan_status():
    with _lock:
        return dict(_scan_state)


def start_scan(asset_id):
    """啟動背景掃描；同一時間只允許一個"""
    asset = get_asset(asset_id)
    if not asset:
        raise ValueError("找不到資產")
    _ensure_public_url(asset["url"])
    with _lock:
        if _scan_state["running"]:
            return False, f"已有掃描進行中：{_scan_state['asset_name']}（{_scan_state['phase']}）"
        _scan_state.update(
            {
                "running": True,
                "asset_id": asset_id,
                "asset_name": asset["name"],
                "phase": "準備中",
                "started_at": _now_iso(),
                "finished_at": "",
                "error": "",
            }
        )
    thread = threading.Thread(target=_run_scan, args=(asset_id,), daemon=True)
    thread.start()
    return True, "已開始掃描"


def _set_phase(phase):
    with _lock:
        _scan_state["phase"] = phase


def _run_scan(asset_id):
    error = ""
    try:
        asset = get_asset(asset_id)
        if not asset:
            raise ValueError("資產已不存在")
        _ensure_public_url(asset["url"])

        _set_phase("HTTP 探測與安全標頭")
        probe = probe_http(asset["url"])
        headers = analyze_security_headers(probe)
        cookies = probe.pop("cookies", [])

        _set_phase("技術指紋分析")
        fingerprint_data = fingerprint.analyze_url(asset["url"], timeout=25)

        asset["http"] = {
            "status": probe.get("status"),
            "final_url": probe.get("final_url"),
            "elapsed_ms": probe.get("elapsed_ms"),
            "server": probe.get("server"),
            "powered_by": probe.get("powered_by"),
            "error": probe.get("error"),
            "cert_error": probe.get("cert_error"),
        }
        asset["tls"] = _tls_info(asset["url"], probe)
        asset["security_headers"] = headers
        asset["cookies"] = cookies
        asset["cookies_issues"] = _cookie_issues(cookies)
        asset["leaks"] = headers.get("leaks") or []
        asset["fingerprint"] = {
            "technologies": fingerprint_data.get("technologies") or [],
            "analyzed_at": fingerprint_data.get("analyzed_at") or _now_iso(),
            "analyzed_date": fingerprint_data.get("analyzed_date") or "",
            "error": fingerprint_data.get("error"),
        }
        asset.pop("zap", None)  # 清除舊版（已移除 ZAP 功能）留下的欄位
        asset["last_scan_at"] = _now_iso()
        asset["summary"] = _summarize(asset)

        # 只回寫「掃描欄位」，避免覆蓋掃描期間其他人改的名稱／備註／網址
        scan_fields = (
            "http",
            "tls",
            "security_headers",
            "cookies",
            "cookies_issues",
            "leaks",
            "fingerprint",
            "last_scan_at",
            "summary",
        )
        with _file_lock:
            assets = _load_all()
            for idx, item in enumerate(assets):
                if item.get("id") == asset_id:
                    for key in scan_fields:
                        if key in asset:
                            item[key] = asset[key]
                    item.pop("zap", None)
                    assets[idx] = item
                    break
            _save_all(assets)

        # 掃描完順手比對 CVE（背景，最多補抓 3 筆 NVD）
        try:
            import asset_cve

            asset_cve.sync_async(fetch_limit=3)
        except Exception:
            _logger.warning("掃描後 CVE 比對啟動失敗", exc_info=True)
    except Exception as e:
        error = str(e)
        _logger.exception("網站資產掃描失敗（%s）：%s", asset_id, e)
    finally:
        with _lock:
            _scan_state["running"] = False
            _scan_state["phase"] = "完成" if not error else "失敗"
            _scan_state["finished_at"] = _now_iso()
            _scan_state["error"] = error


def _tls_info(url, probe):
    """TLS 憑證剩餘天數（只有 https 才查）"""
    if not str(probe.get("final_url") or url).startswith("https://"):
        return {}
    host = urlparse(probe.get("final_url") or url).hostname
    if not host:
        return {}
    try:
        days = get_ssl_expiry(host, 443, 6, public_only=True)
    except Exception:
        days = None
    return {"days_left": days, "cert_error": bool(probe.get("cert_error"))}


# ── 統計 ──────────────────────────────────────────────────


def stats(assets=None):
    assets = _load_all() if assets is None else assets
    scanned = [a for a in assets if a.get("last_scan_at")]
    scores = [
        (a.get("security_headers") or {}).get("score")
        for a in assets
        if isinstance((a.get("security_headers") or {}).get("score"), int)
    ]
    weak = sum(1 for s in scores if s < 60)
    tech = sum(len((a.get("fingerprint") or {}).get("technologies") or []) for a in assets)
    return {
        "total": len(assets),
        "scanned": len(scanned),
        "weak_headers": weak,
        "technologies": tech,
        "avg_header_score": int(round(sum(scores) / len(scores))) if scores else None,
    }
