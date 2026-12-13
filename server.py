#!/usr/bin/env python3
"""
Security Panel Lite — HTTP Server
僅 4 大功能路由：情資監控、服務監控、趨勢分析、事件管理
"""

import json
import logging
import os
import sys
import threading
import time
from datetime import datetime, timedelta
from http.server import HTTPServer, BaseHTTPRequestHandler
from socketserver import ThreadingMixIn
from pathlib import Path
from urllib.parse import urlparse, parse_qs

# 專案模組
from config import BASE_DIR, DATA_DIR, HISTORY_DIR, WEEKLY_DIR, MONTHLY_DIR, STATUS_DIR, CONFIG_FILE, INCIDENTS_FILE, ALERTS_FILE, CARDS_CONFIG_FILE
from utils import atomic_write_json, cleanup_old_files, cvss_severity, get_ssl_expiry, is_public_http_url, ssrf_safe_urlopen, parse_post_body, backup_configs, BadRequest, PayloadTooLarge
from bg_module import JsonCache, RefreshGuard
from http_client import http_get_json, http_get_text
from security_monitor import SecurityMonitor
from service_monitor import ServiceMonitor
import app_settings
import auth
import llm_config
import reports
import web_assets
import asset_cve
import translate
from incidents import IncidentManager
from twse import fetch_announcements as fetch_twse
from twse import start_background_polling as start_twse_polling

# 設定日誌（啟動時若日誌過大先輪替，避免無限成長）
try:
    _log_file = BASE_DIR / "server.log"
    if _log_file.exists() and _log_file.stat().st_size > 5 * 1024 * 1024:
        _log_file.replace(BASE_DIR / "server.log.1")
except OSError:
    pass

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[
        logging.FileHandler(BASE_DIR / "server.log", encoding="utf-8"),
        logging.StreamHandler(sys.stdout)
    ]
)
_logger = logging.getLogger("server")

# 版本
VERSION = "1.0.0-lite"

# 全域實例
security_monitor = None
service_monitor = None
incident_manager = None

# 背景更新守衛
security_guard = RefreshGuard()
service_guard = RefreshGuard()
incident_guard = RefreshGuard()


def _sync_incidents_after_match():
    """等 CVE 比對結束後，立刻跑一次事件同步（讓命中項目馬上開案）"""
    deadline = time.time() + 300
    while asset_cve.status().get("running") and time.time() < deadline:
        time.sleep(1)
    try:
        incident_guard.trigger(
            builder=incident_manager.sync_from_sources,
            saver=lambda d: None,
            log_name="incidents",
        )
    except Exception:
        _logger.warning("CVE 比對後的事件同步失敗", exc_info=True)


# 背景排程（沿用完整版 server.py 的 _scheduler_loop 模式）
_fetch_interval = int(os.environ.get("FETCH_INTERVAL", 3600))  # 預設 60 分鐘
_scheduler_running = True
_scheduler_lock = threading.Lock()

# 靜態檔案快取
_static_cache = {}


def _run_scheduled_work():
    """每次排程工作：情資抓取 + 站台檢測 + 事件同步（走各自的背景守衛）"""
    if not _scheduler_lock.acquire(blocking=False):
        _logger.warning("[scheduler] 上一次排程仍在執行，跳過此次")
        return
    try:
        _logger.info("[scheduler] %s 觸發背景更新", time.strftime("%H:%M:%S"))
        security_guard.trigger(
            builder=security_monitor.fetch_and_build,
            saver=lambda d: None,
            log_name="security_monitor",
        )
        service_guard.trigger(
            builder=service_monitor.refresh_all,
            saver=lambda d: None,
            log_name="service_monitor",
        )
        incident_guard.trigger(
            builder=incident_manager.sync_from_sources,
            saver=lambda d: None,
            log_name="incidents",
        )
        try:
            # 資產技術指紋 × 情資 CVE（背景執行，限量補抓 NVD）
            asset_cve.sync_async(fetch_limit=2)
        except Exception:
            _logger.warning("[scheduler] 資產 CVE 比對啟動失敗", exc_info=True)
        try:
            _check_periodic_tasks()
        except Exception:
            _logger.warning("[scheduler] 定期任務異常")
    finally:
        _scheduler_lock.release()


def _scheduler_loop():
    """排程主迴圈：延遲 10 秒後啟動，之後每隔 _fetch_interval 秒執行一次"""
    time.sleep(10)
    while _scheduler_running:
        _run_scheduled_work()
        time.sleep(_fetch_interval)


# ── 卡片／顯示設定（複製自完整版 server.py，Lite 只保留 4 張卡） ──
_cards_lock = threading.Lock()

DEFAULT_CARDS = [
    {"id": "intel", "type": "intel", "title": "情資監控", "desc": "CISA / 台灣威脅 / 高優先漏洞",
     "icon": "🛡", "enabled": True, "size": "half", "show_stats": True,
     "show_marquee": True, "marquee_speed": 40, "gridPos": {"x": 0, "y": 0, "w": 6, "h": 2}},
    {"id": "service", "type": "service", "title": "服務監控", "desc": "站台 HTTP/S 存活與延遲",
     "icon": "📊", "enabled": True, "size": "half", "show_stats": True,
     "show_marquee": False, "marquee_speed": 40, "gridPos": {"x": 6, "y": 0, "w": 6, "h": 2}},
    {"id": "trend", "type": "trend", "title": "趨勢分析", "desc": "關鍵字 / 嚴重度 / CVE 趨勢",
     "icon": "📈", "enabled": True, "size": "half", "show_stats": True,
     "show_marquee": False, "marquee_speed": 40, "gridPos": {"x": 0, "y": 2, "w": 6, "h": 2}},
    {"id": "incidents", "type": "incidents", "title": "事件管理", "desc": "事件追蹤 / 確認 / 結案",
     "icon": "🚨", "enabled": True, "size": "half", "show_stats": True,
     "show_marquee": False, "marquee_speed": 40, "gridPos": {"x": 6, "y": 2, "w": 6, "h": 2}},
    {"id": "twse", "type": "twse", "title": "臺灣證券交易所", "desc": "資安相關重大訊息",
     "icon": "📋", "enabled": True, "size": "full", "show_stats": False,
     "show_marquee": True, "marquee_speed": 40, "gridPos": {"x": 0, "y": 4, "w": 12, "h": 2}},
]

_SIZE_W = {"full": 12, "half": 6, "third": 4}


def _migrate_card(card):
    """相容舊設定：缺 gridPos 時依 size 補上"""
    if "gridPos" not in card:
        w = _SIZE_W.get(card.get("size", "half"), 6)
        card["gridPos"] = {"x": 0, "y": 0, "w": w, "h": 2}
    return card


def _load_cards():
    try:
        with open(CARDS_CONFIG_FILE, encoding="utf-8") as f:
            cards = json.load(f).get("cards", DEFAULT_CARDS)
    except Exception as e:
        _logger.warning("載入卡片設定失敗: %s", e)
        cards = DEFAULT_CARDS
    return [_migrate_card(c) for c in cards]


def _save_cards(cards):
    os.makedirs(os.path.dirname(CARDS_CONFIG_FILE), exist_ok=True)
    atomic_write_json(CARDS_CONFIG_FILE, {"cards": cards})


def _regen_reports():
    """門檻變更後重算週報／月報（高優先統計才會一致）"""
    try:
        reports.generate_weekly(force=True)
        reports.generate_monthly(force=True)
    except Exception as e:
        _logger.warning("重算週報／月報失敗: %s", e)


def _settings_payload():
    """判定標準內容 + 今日受影響狀況"""
    cfg = app_settings.load()
    impact = {"today_total": 0, "major": 0, "scored": 0, "threshold": cfg["cvss_major"]}
    try:
        data = security_monitor.get_today_summary()
        items = data.get("items") or []
        impact["today_total"] = len(items)
        impact["scored"] = sum(1 for i in items if i.get("cvss_score") is not None)
        impact["major"] = (data.get("stats") or {}).get("high_count", 0)
    except Exception:
        pass
    return {
        "settings": cfg,
        "defaults": app_settings.DEFAULTS,
        "settings_file": "config/settings.json",
        "impact": impact,
    }


CARDS = _load_cards()


def _hot_reload_loop():
    """熱重載：外部修改 config/cards.json 後 5 秒內自動套用（複製完整版 _hot_reload_loop 用意）"""
    global CARDS
    last_sig = None
    while True:
        try:
            stat = os.stat(CARDS_CONFIG_FILE)
            sig = (stat.st_mtime, stat.st_size)
            if last_sig is None:
                last_sig = sig
            elif sig != last_sig:
                last_sig = sig
                with _cards_lock:
                    CARDS = _load_cards()
                _logger.info("[hot-reload] 卡片設定已更新")
        except OSError:
            pass
        except Exception as e:
            _logger.warning("熱重載檢查失敗: %s", e)
        time.sleep(5)


# ── 定期任務（複製完整版 _check_periodic_tasks） ──
_SCHEDULER_STATE_FILE = DATA_DIR / "scheduler_state.json"
_scheduler_state = {"weekly_date": "", "backup_date": "", "cleanup_ts": 0.0}


def _load_scheduler_state():
    try:
        if os.path.exists(_SCHEDULER_STATE_FILE):
            with open(_SCHEDULER_STATE_FILE, encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                for k in _scheduler_state:
                    if k in data:
                        _scheduler_state[k] = data[k]
    except Exception:
        pass


def _save_scheduler_state():
    try:
        atomic_write_json(_SCHEDULER_STATE_FILE, _scheduler_state)
    except Exception:
        pass


def _check_periodic_tasks(now=None):
    """週報 / 備份 / 清理：以「當天是否已執行」判斷，不依賴精確時刻"""
    from datetime import datetime
    now = now or datetime.now()
    today = now.strftime("%Y-%m-%d")
    if now.hour >= 9 and _scheduler_state["weekly_date"] != today:
        try:
            reports.generate_weekly(force=True)
            reports.generate_monthly(force=True)
            _scheduler_state["weekly_date"] = today
        except Exception:
            _logger.warning("[scheduler] 週報重建異常")
    if now.hour >= 2 and _scheduler_state["backup_date"] != today:
        try:
            backup_configs(str(BASE_DIR), log_func=_logger.info)
            _scheduler_state["backup_date"] = today
        except Exception:
            _logger.exception("[scheduler] 備份失敗")
    if now.timestamp() - _scheduler_state["cleanup_ts"] >= 7200:
        cleanup_old_files(HISTORY_DIR, days=90)
        cleanup_old_files(WEEKLY_DIR, days=365)
        cleanup_old_files(MONTHLY_DIR, days=365 * 3)
        auth.cleanup_sessions()
        auth.cleanup_auth_failures()
        _scheduler_state["cleanup_ts"] = now.timestamp()
    _save_scheduler_state()


def _load_static(filepath: Path, mime: str) -> tuple[bytes, str]:
    """載入靜態檔案（快取；以 mtime 判斷失效，改 CSS/JS 不需重啟）"""
    try:
        mtime = filepath.stat().st_mtime
    except Exception:
        return b"", "text/plain"
    cached = _static_cache.get(filepath)
    if cached and cached[2] == mtime:
        return cached[0], cached[1]
    try:
        content = filepath.read_bytes()
        _static_cache[filepath] = (content, mime, mtime)
        return content, mime
    except Exception:
        return b"", "text/plain"


MAX_CONCURRENT_REQUESTS = max(8, int(os.environ.get("MAX_CONCURRENT_REQUESTS", "64")))
REQUEST_TIMEOUT = 15


def _int_param(qs, name, default, low, high):
    """從 query string 取整數並夾在範圍內；格式錯誤時回預設值（避免 500）"""
    try:
        value = int(qs.get(name, [default])[0])
    except (TypeError, ValueError):
        return default
    return max(low, min(high, value))


class ThreadingHTTPServer(ThreadingMixIn, HTTPServer):
    """多執行緒 HTTP Server（限制同時處理數，超過直接回 503 避免執行緒耗盡）"""

    daemon_threads = True
    request_queue_size = 64

    def __init__(self, *args, **kwargs):
        self._slots = threading.BoundedSemaphore(MAX_CONCURRENT_REQUESTS)
        super().__init__(*args, **kwargs)

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            _logger.warning("併發請求超過上限（%d），回 503", MAX_CONCURRENT_REQUESTS)
            try:
                request.sendall(
                    b"HTTP/1.0 503 Service Unavailable\r\n"
                    b"Content-Type: text/plain; charset=utf-8\r\n"
                    b"Content-Length: 0\r\nConnection: close\r\n\r\n"
                )
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


class LiteHandler(BaseHTTPRequestHandler):
    """HTTP 請求處理器"""

    # 單一連線的讀寫逾時（避免慢速連線長期占用執行緒）
    timeout = REQUEST_TIMEOUT

    # 對外不揭露 Python 版本
    server_version = "SOC-Center"
    sys_version = ""

    # 安全性標頭（所有回應一致套用；CSP 保留 inline，因頁面大量使用內嵌 script/onclick）
    SECURITY_HEADERS = (
        ("X-Content-Type-Options", "nosniff"),
        ("X-Frame-Options", "DENY"),
        ("Referrer-Policy", "strict-origin-when-cross-origin"),
        ("Permissions-Policy", "geolocation=(), microphone=(), camera=()"),
        (
            "Content-Security-Policy",
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src 'self' data: https://fonts.gstatic.com; "
            "img-src 'self' data:; connect-src 'self'; "
            "frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'",
        ),
    )

    def end_headers(self):
        """統一在回應送出前補上安全性標頭（含錯誤頁）"""
        for name, value in self.SECURITY_HEADERS:
            self.send_header(name, value)
        super().end_headers()

    # 路由表：GET
    _ROUTE_GET = {
        "/": "handle_index",
        "/daily": "handle_daily",
        "/weekly": "handle_weekly",
        "/monthly": "handle_monthly",
        "/trend": "handle_trend",
        "/service": "handle_service",
        "/assets": "handle_assets",
        "/incidents": "handle_incidents",
        "/twse": "handle_twse",
        "/admin": "handle_admin",
        "/api/twse/announcements": "api_twse_announcements",
        "/api/today": "api_today",
        "/api/today/force": "api_today_force",
        "/api/dates": "api_dates",
        "/api/cards": "api_cards_get",
        "/api/cards/default": "api_cards_default",
        "/api/settings": "api_settings_get",
        "/api/llm-config": "api_llm_config_get",
        "/api/weekly": "api_weekly_latest",
        "/api/weekly/dates": "api_weekly_dates",
        "/api/weekly/latest": "api_weekly_latest",
        "/api/weekly/force": "api_weekly_force",
        "/api/monthly": "api_monthly",
        "/api/trend": "api_trend",
        "/api/progress": "api_progress",
        "/api/sites": "api_sites",
        "/api/status": "api_status",
        "/api/incidents": "api_incidents",
        "/api/incident/stats": "api_incident_stats",
        "/api/incident/timeline": "api_incident_timeline",
        "/api/incident/detail": "api_incident_detail",
        "/health": "api_health",
        "/api/health": "api_health",
        "/api/service/uptime": "api_service_uptime",
        "/api/service/assets": "api_service_assets",
        "/api/assets": "api_assets_get",
        "/api/assets/detail": "api_asset_detail",
        "/api/assets/scan/status": "api_assets_scan_status",
        "/api/assets/match/status": "api_assets_match_status",
        "/api/auth/check": "api_auth_check",
        "/api/translate/status": "api_translate_status",
        "/version": "api_version",
        "/favicon.ico": "handle_favicon",
    }

    # 路由表：POST
    _ROUTE_POST = {
        "/api/cards": "api_cards_post",
        "/api/cards/reset": "api_cards_reset",
        "/api/settings": "api_settings_post",
        "/api/llm-config": "api_llm_config_post",
        "/api/llm-test": "api_llm_test",
        "/api/llm-models": "api_llm_models",
        "/api/incidents": "api_create_incident",
        "/api/incident/update": "api_update_incident",
        "/api/incident/acknowledge": "api_acknowledge_incident",
        "/api/incident/snooze": "api_snooze_incident",
        "/api/incident/close": "api_close_incident",
        "/api/incident/reopen": "api_reopen_incident",
        "/api/incident/add-note": "api_add_note",
        "/api/service/check": "api_manual_check",
        "/api/service/refresh": "api_refresh_sites",
        "/api/service/uptime": "api_service_uptime",
        "/api/service/assets": "api_service_assets",
        "/api/sites/add": "api_sites_add",
        "/api/sites/update": "api_sites_update",
        "/api/sites/delete": "api_sites_delete",
        "/api/assets/add": "api_assets_add",
        "/api/assets/update": "api_assets_update",
        "/api/assets/delete": "api_assets_delete",
        "/api/assets/scan": "api_assets_scan",
        "/api/assets/import": "api_assets_import",
        "/api/assets/match": "api_assets_match",
        "/api/security/refresh": "api_refresh_security",
        "/api/translate/settings": "api_translate_settings",
        "/api/translate/run": "api_translate_run",
        "/api/auth/login": "api_auth_login",
        "/api/auth/setup": "api_auth_setup",
        "/api/auth/logout": "api_auth_logout",
    }

    # 少數「GET 但會改變狀態」的端點，同樣需要管理權限（避免 GET 被跨站觸發）
    _WRITE_GET_PATHS = ("/api/today/force", "/api/weekly/force")

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if self._is_write_get(path, parsed) and not self._require_write_auth():
            return
        handler_name = self._ROUTE_GET.get(path)
        if handler_name:
            handler = getattr(self, handler_name, None)
            if handler:
                try:
                    handler(parsed)
                    return
                except (ConnectionAbortedError, ConnectionResetError, BrokenPipeError):
                    # Client 斷線，不視為錯誤
                    return
                except Exception as e:
                    _logger.exception("GET %s 處理失敗: %s", path, e)
                    self.send_error(500, "Internal Server Error", None)
                    return
        # 靜態檔案
        if path.startswith("/static/"):
            self.serve_static(path)
            return
        # 指定日期情資（/api/date/YYYY-MM-DD）
        if path.startswith("/api/date/"):
            date_str = path[len("/api/date/"):].strip("/")
            try:
                self.api_date_detail(parsed, date_str)
            except (ConnectionAbortedError, ConnectionResetError, BrokenPipeError):
                return
            except Exception as e:
                _logger.exception("GET %s 處理失敗: %s", path, e)
                self.send_json({"error": "Internal Server Error"}, 500)
            return
        # 指定週報（/api/weekly/YYYY-MM-DD）
        if path.startswith("/api/weekly/"):
            week_id = path[len("/api/weekly/"):].strip("/")
            try:
                self.api_weekly_by_id(parsed, week_id)
            except (ConnectionAbortedError, ConnectionResetError, BrokenPipeError):
                return
            except Exception as e:
                _logger.exception("GET %s 處理失敗: %s", path, e)
                self.send_json({"error": "Internal Server Error"}, 500)
            return
        self.send_error(404, "Not Found")

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if not path.startswith("/api/auth/") and not self._require_write_auth():
            return
        handler_name = self._ROUTE_POST.get(path)
        if handler_name:
            handler = getattr(self, handler_name, None)
            if handler:
                try:
                    body = parse_post_body(self)
                    handler(parsed, body)
                    return
                except (ConnectionAbortedError, ConnectionResetError, BrokenPipeError):
                    return
                except PayloadTooLarge:
                    self.send_json({"error": "請求內容過大（上限 1 MB）"}, 413)
                    return
                except BadRequest as e:
                    self.send_json({"error": str(e)}, 400)
                    return
                except Exception as e:
                    _logger.exception("POST %s 處理失敗: %s", path, e)
                    self.send_json({"error": "Internal Server Error"}, 500)
                    return
        self.send_error(404, "Not Found")

    def do_PUT(self):
        parsed = urlparse(self.path)
        if parsed.path == "/api/cards":
            if not self._require_write_auth():
                return
            try:
                body = parse_post_body(self)
                self._apply_cards(body)
            except (ConnectionAbortedError, ConnectionResetError, BrokenPipeError):
                return
            except PayloadTooLarge:
                self.send_json({"error": "請求內容過大（上限 1 MB）"}, 413)
                return
            except BadRequest as e:
                self.send_json({"error": str(e)}, 400)
                return
            except Exception as e:
                _logger.exception("PUT /api/cards 失敗: %s", e)
                self.send_json({"error": "Internal Server Error"}, 500)
            return
        self.send_error(404, "Not Found")

    # ── 共用回應方法 ──

    def send_error(self, code, message=None, explain=None):
        """覆寫 send_error 避免中文編碼問題（HTTP/1.0 狀態行只接受 latin-1）"""
        try:
            safe_message = message.encode("latin-1", errors="replace").decode("latin-1") if message else None
            safe_explain = explain.encode("latin-1", errors="replace").decode("latin-1") if explain else None
            super().send_error(code, safe_message, safe_explain)
        except Exception:
            try:
                super().send_error(code, "Internal Server Error", "Internal Server Error")
            except Exception:
                pass

    def send_html(self, content: str, status=200):
        try:
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(content.encode("utf-8"))
        except (ConnectionAbortedError, ConnectionResetError, BrokenPipeError):
            # Client 已斷線，正常忽略
            pass

    def send_json(self, data: dict, status=200, headers=None):
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            for name, value in (headers or {}).items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(json.dumps(data, ensure_ascii=False).encode("utf-8"))
        except (ConnectionAbortedError, ConnectionResetError, BrokenPipeError):
            # Client 已斷線，正常忽略
            pass

    # ── 管理權限（只有寫入操作需要；讀取一律開放） ──────────────

    def _is_write_get(self, path, parsed):
        """少數會改變狀態的 GET（強制重建／立即更新）"""
        if path in self._WRITE_GET_PATHS:
            return True
        if path == "/api/monthly":
            return parse_qs(parsed.query).get("mode", [""])[0] == "force"
        return False

    def _origin_allowed(self):
        """CSRF：有 Origin/Referer 時必須同源；兩者都沒有視為非瀏覽器請求（curl）"""
        host = (self.headers.get("Host") or "").strip().lower()
        if not host:
            return True
        for header in ("Origin", "Referer"):
            value = self.headers.get(header)
            if not value:
                continue
            try:
                return urlparse(value).netloc.lower() == host
            except ValueError:
                return False
        return True

    def send_auth_required(self, needs_setup=False):
        """401 + X-Auth-Required，前端會據此跳出登入／設定密碼對話框"""
        payload = {
            "error": "尚未設定管理密碼" if needs_setup else "需要管理權限",
            "auth_required": True,
            "needs_setup": bool(needs_setup),
        }
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        try:
            self.send_response(401)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Auth-Required", "1")
            if needs_setup:
                self.send_header("X-Auth-Setup", "1")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (ConnectionAbortedError, ConnectionResetError, BrokenPipeError):
            pass

    def _require_write_auth(self):
        """寫入前檢查：先擋跨站，再要求已設定密碼且已登入"""
        if not self._origin_allowed():
            self.send_json({"error": "來源不允許（CSRF 防護）"}, 403)
            return False
        cfg = auth.load_auth_config()
        if not cfg.get("enabled"):
            self.send_auth_required(needs_setup=True)
            return False
        if not auth.check_auth(self):
            self.send_auth_required()
            return False
        return True

    def api_auth_check(self, parsed):
        """目前登入狀態（讀取，不需權限）"""
        cfg = auth.load_auth_config()
        enabled = bool(cfg.get("enabled"))
        self.send_json(
            {
                "authenticated": bool(enabled and auth.validate_session(self)),
                "auth_required": True,
                "needs_setup": not enabled,
            }
        )

    def api_auth_login(self, parsed, body):
        body = body if isinstance(body, dict) else {}
        token, error = auth.login(self, str(body.get("password") or ""))
        if token:
            self.send_json(
                {"success": True, "authenticated": True},
                headers={"Set-Cookie": auth.session_cookie_header(token)},
            )
            return
        if error == "setup":
            self.send_json(
                {"success": False, "needs_setup": True, "error": "尚未設定管理密碼"},
                409,
            )
        elif error == "locked":
            self.send_json(
                {"success": False, "error": "嘗試次數過多，請 15 分鐘後再試"}, 429
            )
        else:
            self.send_json({"success": False, "error": "密碼不正確"}, 401)

    def api_auth_setup(self, parsed, body):
        """首次設定管理密碼（僅在尚未設定時可用）"""
        if auth.load_auth_config().get("enabled"):
            self.send_json({"success": False, "error": "已設定過管理密碼"}, 409)
            return
        body = body if isinstance(body, dict) else {}
        password = str(body.get("password") or "")
        error = auth.validate_new_password(password)
        if error:
            self.send_json({"success": False, "error": error}, 400)
            return
        auth.set_auth_password(password)
        token = auth.create_session()
        self.send_json(
            {"success": True, "authenticated": True},
            headers={"Set-Cookie": auth.session_cookie_header(token)},
        )

    def api_auth_logout(self, parsed, body):
        auth.destroy_session(self)
        self.send_json(
            {"success": True}, headers={"Set-Cookie": auth.expired_cookie_header()}
        )

    # ── 標題翻譯（讀取狀態免登入；改設定與執行翻譯需要管理權限）──

    def api_translate_status(self, parsed):
        """翻譯開關、今日用量、待翻筆數"""
        data = translate.status()
        data["pending"] = security_monitor.pending_title_count()
        self.send_json(data)

    def api_translate_settings(self, parsed, body):
        """啟用／停用標題翻譯"""
        body = body if isinstance(body, dict) else {}
        if "enabled" not in body:
            self.send_json({"success": False, "error": "缺少 enabled"}, 400)
            return
        cfg = translate.set_enabled(bool(body.get("enabled")))
        data = translate.status()
        data.update({"success": True, "enabled": cfg["enabled"]})
        self.send_json(data)

    def api_translate_run(self, parsed, body):
        """翻譯指定日期（預設今天）的標題，額度與限流由 translate.py 控管"""
        if not translate.is_enabled():
            self.send_json(
                {"success": False, "error": "翻譯功能未啟用（請先勾選啟用）"}, 409
            )
            return
        body = body if isinstance(body, dict) else {}
        date_str = str(body.get("date") or "").strip() or None
        try:
            limit = int(body.get("limit") or translate.RUN_LIMIT)
        except (TypeError, ValueError):
            limit = translate.RUN_LIMIT
        limit = max(1, min(translate.RUN_LIMIT, limit))
        data = security_monitor.translate_daily_titles(date_str=date_str, limit=limit)
        if data.get("error"):
            self.send_json({"success": False, **data}, 404)
            return
        data.update({"success": True, "quota": translate.status()})
        self.send_json(data)

    def handle_favicon(self, parsed):
        """瀏覽器自動請求 favicon 時回 204，避免 404 洗日誌"""
        self.send_response(204)
        self.end_headers()

    def serve_static(self, path: str):
        """服務靜態檔案（限制在 static/ 內，阻擋 ../ 路徑穿越）"""
        static_root = (BASE_DIR / "static").resolve()
        try:
            filepath = (static_root / path[len("/static/"):]).resolve()
        except (OSError, ValueError):
            self.send_error(404, "Not Found")
            return
        if not filepath.is_relative_to(static_root) or not filepath.is_file():
            self.send_error(404, "Not Found")
            return
        mime_map = {
            ".js": "application/javascript",
            ".css": "text/css",
            ".png": "image/png",
            ".jpg": "image/jpeg",
            ".svg": "image/svg+xml",
            ".ico": "image/x-icon",
            ".woff": "font/woff",
            ".woff2": "font/woff2",
        }
        ext = filepath.suffix.lower()
        mime = mime_map.get(ext, "application/octet-stream")
        content, _ = _load_static(filepath, mime)
        if not content:
            self.send_error(404, "Not Found")
            return
        self.send_response(200)
        self.send_header("Content-Type", mime)
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        self.wfile.write(content)

    # ── 頁面處理器 ──

    def handle_index(self, parsed):
        """首頁 SOC 儀表板"""
        template = (BASE_DIR / "templates" / "index.html").read_text(encoding="utf-8")
        self.send_html(template)

    def handle_daily(self, parsed):
        """情資日報頁面"""
        template = (BASE_DIR / "templates" / "dashboard.html").read_text(encoding="utf-8")
        self.send_html(template)

    def handle_weekly(self, parsed):
        """週報頁面"""
        template = (BASE_DIR / "templates" / "weekly.html").read_text(encoding="utf-8")
        self.send_html(template)

    def handle_monthly(self, parsed):
        """月報頁面"""
        template = (BASE_DIR / "templates" / "weekly.html").read_text(encoding="utf-8")  # 共用趨勢頁面
        self.send_html(template)

    def handle_trend(self, parsed):
        """趨勢分析頁面"""
        template = (BASE_DIR / "templates" / "weekly.html").read_text(encoding="utf-8")
        self.send_html(template)

    def handle_service(self, parsed):
        """服務監控頁面"""
        template = (BASE_DIR / "templates" / "service_monitor.html").read_text(encoding="utf-8")
        self.send_html(template)

    def handle_assets(self, parsed):
        """網站資產檢測頁面"""
        template = (BASE_DIR / "templates" / "assets.html").read_text(encoding="utf-8")
        self.send_html(template)

    def handle_incidents(self, parsed):
        """事件管理頁面"""
        template = (BASE_DIR / "templates" / "incidents.html").read_text(encoding="utf-8")
        self.send_html(template)

    def handle_twse(self, parsed):
        """臺灣證券交易所重大訊息頁面"""
        template = (BASE_DIR / "templates" / "twse.html").read_text(encoding="utf-8")
        self.send_html(template)

    def handle_admin(self, parsed):
        """後台管理頁面"""
        template = (BASE_DIR / "templates" / "admin.html").read_text(encoding="utf-8")
        self.send_html(template)

    def api_twse_announcements(self, parsed):
        """證交所／櫃買中心資安相關重大訊息（?force=1 可強制重抓）"""
        qs = parse_qs(parsed.query)
        force = qs.get("force", ["0"])[0] in ("1", "true", "yes")
        try:
            self.send_json(fetch_twse(force=force))
        except Exception as e:
            _logger.warning("證交所重大訊息讀取失敗: %s", e)
            self.send_json({"error": str(e)}, 500)

    # ── API 處理器 ──

    def api_today(self, parsed):
        """今日情資摘要（附目前重大門檻，首頁跑馬燈與卡片統計用）"""
        data = security_monitor.get_today_summary()
        data["major_threshold"] = app_settings.major_threshold()
        self.send_json(data)

    def api_today_force(self, parsed):
        """強制更新情資（複製完整版 /api/today/force）"""
        data = security_monitor.fetch_and_build()
        data["major_threshold"] = app_settings.major_threshold()
        self.send_json(data)

    def api_dates(self, parsed):
        """可用歷史日期（複製完整版 /api/dates）"""
        self.send_json(security_monitor.get_available_dates())

    def api_date_detail(self, parsed, date_str):
        """指定日期情資（複製完整版 /api/date/<date>）"""
        data = security_monitor.get_summary_by_date(date_str)
        if not data:
            self.send_json({"error": "not found"}, 404)
            return
        self.send_json(data)

    # ── 卡片／顯示設定 API（複製完整版 /api/cards） ──

    def api_cards_get(self, parsed):
        with _cards_lock:
            self.send_json({"cards": CARDS})

    def api_cards_default(self, parsed):
        self.send_json({"cards": DEFAULT_CARDS})

    def api_cards_post(self, parsed, body):
        self._apply_cards(body)

    def api_cards_reset(self, parsed, body):
        global CARDS
        with _cards_lock:
            CARDS = [_migrate_card(dict(c)) for c in DEFAULT_CARDS]
            _save_cards(CARDS)
        self.send_json({"success": True, "message": "已重置"})

    # ── 判定標準（CVSS 重大門檻） ──

    def api_settings_get(self, parsed):
        """目前判定標準 + 今日影響統計"""
        self.send_json(_settings_payload())

    def api_settings_post(self, parsed, body):
        """儲存判定標準（立即生效，各頁面下次讀取即套用）"""
        try:
            app_settings.save(body)
        except Exception as e:
            self.send_json({"success": False, "error": f"儲存失敗：{e}"}, 500)
            return

        # 週報／月報的高優先統計要用新門檻重算（背景執行，不卡回應）
        threading.Thread(target=_regen_reports, name="regen-reports", daemon=True).start()

        payload = _settings_payload()
        payload["success"] = True
        payload["message"] = "已儲存，判定門檻立即生效"
        self.send_json(payload)

    def _apply_cards(self, body):
        global CARDS
        try:
            data = body if isinstance(body, dict) else {}
            with _cards_lock:
                CARDS = [_migrate_card(c) for c in data.get("cards", DEFAULT_CARDS)]
                _save_cards(CARDS)
            self.send_json({"success": True, "message": "已儲存"})
        except Exception as e:
            self.send_json({"error": str(e)}, 500)

    # ── LLM 設定 API（後台輸入，程式用 llm_config.chat() 呼叫） ──

    def api_llm_config_get(self, parsed):
        """目前 LLM 設定（不含明文 Key，只回傳遮罩）"""
        try:
            self.send_json(llm_config.load())
        except Exception as e:
            _logger.exception("讀取 LLM 設定失敗: %s", e)
            self.send_json({"error": f"讀取失敗：{e}"}, 500)

    def api_llm_config_post(self, parsed, body):
        """儲存 LLM 設定；未填 Key 時保留原本的 Key"""
        try:
            cfg = llm_config.save(body if isinstance(body, dict) else {})
        except Exception as e:
            _logger.exception("儲存 LLM 設定失敗: %s", e)
            self.send_json({"success": False, "error": f"儲存失敗：{e}"}, 500)
            return
        cfg["success"] = True
        cfg["message"] = "已儲存，程式呼叫時立即套用"
        self.send_json(cfg)

    def api_llm_test(self, parsed, body):
        """測試連線（使用畫面上輸入的值，不必先儲存）"""
        body = body if isinstance(body, dict) else {}
        ok, message = llm_config.test(
            base_url=body.get("llm_base_url"),
            key=body.get("llm_api_key"),
            model=body.get("llm_model"),
        )
        self.send_json({"success": ok, "message": message})

    def api_llm_models(self, parsed, body):
        """取得模型清單"""
        body = body if isinstance(body, dict) else {}
        try:
            models = llm_config.list_models(
                base_url=body.get("llm_base_url"),
                key=body.get("llm_api_key"),
            )
            self.send_json({"success": True, "models": models})
        except Exception as e:
            self.send_json({"success": False, "error": str(e), "models": []})

    def api_weekly_latest(self, parsed):
        """最新週報（完整版 /api/weekly/latest 格式）"""
        data = reports.load_latest_weekly()
        if not data:
            self.send_json({"status": "not_found", "message": "本週尚未產生週報，正在背景生成中…"})
            return
        self.send_json(data)

    def api_weekly_dates(self, parsed):
        """已產生的週報清單"""
        self.send_json(reports.list_weekly_dates())

    def api_weekly_by_id(self, parsed, week_id):
        """指定週報"""
        data = reports.load_weekly(week_id)
        if not data:
            self.send_json({"error": "not found"}, 404)
            return
        self.send_json(data)

    def api_weekly_force(self, parsed):
        """強制重新產生週報（背景執行，前端以 /api/progress 等待）"""
        threading.Thread(target=reports.force_weekly, daemon=True).start()
        self.send_json({"status": "started"})

    def api_monthly(self, parsed):
        """月報（支援 mode=dates / mode=force / 指定 month）"""
        qs = parse_qs(parsed.query)
        mode = qs.get("mode", [""])[0]
        month = qs.get("month", [""])[0] or None

        if mode == "dates":
            self.send_json(reports.list_monthly_dates())
            return
        if mode == "force":
            threading.Thread(target=reports.force_monthly, args=(month,), daemon=True).start()
            self.send_json({"status": "started"})
            return

        data = reports.load_monthly(month) if month else None
        if not data and month:
            # 尚未產生 → 回備援彙總（前端據此顯示「產生月報」按鈕）
            try:
                first = datetime.strptime(month + "-01", "%Y-%m-%d")
            except ValueError:
                self.send_json({"error": "month 格式須為 YYYY-MM"}, 400)
                return
            today = datetime.now()
            last = min(today, (first.replace(day=28) + timedelta(days=4)).replace(day=1) - timedelta(days=1))
            items = reports._collect(first, last) if last >= first else []
            self.send_json({"month": month, "total": len(items), "status": "not_generated"})
            return
        self.send_json(data or {})

    def api_progress(self, parsed):
        """分析進度（前端進度條）"""
        self.send_json(reports.get_progress())

    def api_trend(self, parsed):
        """趨勢序列（完整版格式：陣列，每日 cisa/tw/vuln/high）"""
        qs = parse_qs(parsed.query)
        days = _int_param(qs, "days", 30, 1, 365)
        self.send_json(reports.load_trend_data(days))

    def api_sites(self, parsed):
        """站台清單"""
        data = service_monitor.get_sites()
        self.send_json(data)

    def api_status(self, parsed):
        """站台狀態"""
        qs = parse_qs(parsed.query)
        host = qs.get("host", [None])[0]
        data = service_monitor.get_status(host)
        self.send_json(data)

    def api_incidents(self, parsed):
        """事件清單"""
        qs = parse_qs(parsed.query)
        status = qs.get("status", [None])[0]
        severity = qs.get("severity", [None])[0]
        limit = _int_param(qs, "limit", 50, 1, 200)
        offset = _int_param(qs, "offset", 0, 0, 1_000_000)
        data = incident_manager.list_incidents(status, severity, limit, offset)
        self.send_json(data)

    def api_incident_stats(self, parsed):
        """事件統計"""
        data = incident_manager.get_stats()
        self.send_json(data)

    def api_incident_timeline(self, parsed):
        """事件時間軸"""
        qs = parse_qs(parsed.query)
        incident_id = qs.get("id", [None])[0]
        if not incident_id:
            self.send_json({"error": "缺少 id 參數"}, 400)
            return
        data = incident_manager.get_timeline(incident_id)
        self.send_json(data)

    def api_incident_detail(self, parsed):
        """事件詳情"""
        qs = parse_qs(parsed.query)
        incident_id = qs.get("id", [None])[0]
        if not incident_id:
            self.send_json({"error": "缺少 id 參數"}, 400)
            return
        data = incident_manager.get_detail(incident_id)
        self.send_json(data)

    def api_create_incident(self, parsed, body):
        """建立事件"""
        data = incident_manager.create_incident(body)
        self.send_json(data, 201 if data.get("success") else 400)

    def api_update_incident(self, parsed, body):
        """更新事件"""
        incident_id = body.get("id")
        if not incident_id:
            self.send_json({"error": "缺少 id"}, 400)
            return
        data = incident_manager.update_incident(incident_id, body)
        self.send_json(data)

    def api_acknowledge_incident(self, parsed, body):
        """確認事件"""
        incident_id = body.get("id")
        if not incident_id:
            self.send_json({"error": "缺少 id"}, 400)
            return
        data = incident_manager.acknowledge(incident_id)
        self.send_json(data)

    def api_snooze_incident(self, parsed, body):
        """延後事件"""
        incident_id = body.get("id")
        try:
            hours = int(body.get("hours", 24))
        except (TypeError, ValueError):
            hours = 24
        hours = max(1, min(720, hours))
        if not incident_id:
            self.send_json({"error": "缺少 id"}, 400)
            return
        data = incident_manager.snooze(incident_id, hours)
        self.send_json(data)

    def api_close_incident(self, parsed, body):
        """結案事件"""
        incident_id = body.get("id")
        resolution = body.get("resolution", "")
        if not incident_id:
            self.send_json({"error": "缺少 id"}, 400)
            return
        data = incident_manager.close(incident_id, resolution)
        self.send_json(data)

    def api_reopen_incident(self, parsed, body):
        """重開事件"""
        incident_id = body.get("id")
        if not incident_id:
            self.send_json({"error": "缺少 id"}, 400)
            return
        data = incident_manager.reopen(incident_id)
        self.send_json(data)

    def api_add_note(self, parsed, body):
        """新增備註"""
        incident_id = body.get("id")
        note = body.get("note", "")
        if not incident_id or not note:
            self.send_json({"error": "缺少 id 或 note"}, 400)
            return
        data = incident_manager.add_note(incident_id, note)
        self.send_json(data)

    def api_manual_check(self, parsed, body):
        """手動檢測單一站台"""
        host = body.get("host")
        if not host:
            self.send_json({"error": "缺少 host"}, 400)
            return
        data = service_monitor.check_site(host)
        self.send_json(data)

    def api_refresh_sites(self, parsed, body):
        """觸發服務監控背景更新"""
        result = service_guard.trigger(
            builder=service_monitor.refresh_all,
            saver=lambda d: None,
            log_name="service_monitor"
        )
        self.send_json(result)

    # ── 站台設定 CRUD（後台管理） ──

    def api_sites_add(self, parsed, body):
        ok, msg = service_monitor.add_site(
            name=body.get("name", ""),
            url=body.get("url", ""),
            method=body.get("method", "GET"),
            expected_status=body.get("expected_status", "200"),
            timeout=body.get("timeout", "10"),
            verify_ssl=body.get("verify_ssl", "true"),
            check_ssl_expiry=body.get("check_ssl_expiry", "true"),
            enabled=body.get("enabled", "true"),
        )
        self.send_json({"success": ok, "message": msg}, 200 if ok else 400)

    def api_sites_update(self, parsed, body):
        name = (body.get("name") or "").strip()
        if not name:
            self.send_json({"error": "缺少站台名稱"}, 400)
            return
        fields = {k: v for k, v in body.items() if k != "name"}
        ok, msg = service_monitor.update_site(name, **fields)
        self.send_json({"success": ok, "message": msg}, 200 if ok else 400)

    def api_sites_delete(self, parsed, body):
        name = (body.get("name") or "").strip()
        if not name:
            self.send_json({"error": "缺少站台名稱"}, 400)
            return
        ok, msg = service_monitor.delete_site(name)
        self.send_json({"success": ok, "message": msg}, 200 if ok else 400)

    def api_refresh_security(self, parsed, body):
        """觸發情資監控背景更新"""
        result = security_guard.trigger(
            builder=security_monitor.fetch_and_build,
            saver=lambda d: None,
            log_name="security_monitor"
        )
        self.send_json(result)

    def api_service_uptime(self, parsed):
        """服務 Uptime 歷史"""
        qs = parse_qs(parsed.query)
        days = _int_param(qs, "days", 30, 1, 365)
        data = service_monitor.get_uptime_history(days)
        self.send_json(data)

    def api_service_assets(self, parsed):
        """服務技術指紋"""
        data = service_monitor.get_assets()
        self.send_json(data)

    # ── 網站資產檢測 ──

    def api_assets_get(self, parsed):
        """網站資產清單 + 統計 + 掃描狀態 + CVE 命中"""
        assets = web_assets.list_assets()
        self.send_json({
            "assets": assets,
            "stats": web_assets.stats(assets),
            "scan": web_assets.scan_status(),
            "cve": asset_cve.alert_stats(),
            "match": asset_cve.status(),
        })

    def api_asset_detail(self, parsed):
        qs = parse_qs(parsed.query)
        asset_id = (qs.get("id", [""])[0] or "").strip()
        asset = web_assets.get_asset(asset_id)
        if not asset:
            self.send_json({"error": "找不到資產"}, 404)
            return
        asset["cve_alerts"] = asset_cve.alerts_for(asset_id)
        self.send_json(asset)

    def api_assets_scan_status(self, parsed):
        self.send_json(web_assets.scan_status())

    def api_assets_add(self, parsed, body):
        try:
            asset = web_assets.add_asset(body)
        except ValueError as e:
            self.send_json({"success": False, "error": str(e)}, 400)
            return
        self.send_json({"success": True, "asset": asset})

    def api_assets_update(self, parsed, body):
        asset_id = str(body.get("id") or "").strip()
        try:
            asset = web_assets.update_asset(asset_id, body)
        except ValueError as e:
            self.send_json({"success": False, "error": str(e)}, 400)
            return
        self.send_json({"success": True, "asset": asset})

    def api_assets_delete(self, parsed, body):
        asset_id = str(body.get("id") or "").strip()
        try:
            web_assets.delete_asset(asset_id)
        except ValueError as e:
            self.send_json({"success": False, "error": str(e)}, 400)
            return
        self.send_json({"success": True})

    def api_assets_scan(self, parsed, body):
        asset_id = str(body.get("id") or "").strip()
        try:
            started, message = web_assets.start_scan(asset_id)
        except ValueError as e:
            self.send_json({"success": False, "error": str(e)}, 400)
            return
        self.send_json({"success": started, "message": message if not started else "已開始掃描"})

    def api_assets_import(self, parsed, body):
        """把服務監控站台匯入資產清單（已在清單中的會跳過）"""
        added, skipped = [], []
        for site in service_monitor.get_sites():
            name = site.get("name") or ""
            url = site.get("url") or ""
            try:
                web_assets.add_asset({"name": name, "url": url, "note": "由服務監控站台匯入"})
                added.append(name)
            except ValueError as e:
                skipped.append(f"{name}：{e}")
        self.send_json({"success": True, "added": added, "skipped": skipped})

    def api_assets_match_status(self, parsed):
        self.send_json(asset_cve.status())

    def api_assets_match(self, parsed, body):
        """手動觸發：資產技術指紋 × 情資 CVE 比對"""
        try:
            fetch_limit = int((body or {}).get("fetch_limit") or 6)
        except (TypeError, ValueError):
            fetch_limit = 6
        fetch_limit = max(1, min(20, fetch_limit))
        started = asset_cve.sync_async(fetch_limit=fetch_limit)
        if not started:
            self.send_json({"success": False, "error": "已有比對進行中"}, 409)
            return
        threading.Thread(target=_sync_incidents_after_match, daemon=True).start()
        self.send_json({"success": True, "message": "已開始比對"})

    def api_health(self, parsed):
        """健康檢查"""
        self.send_json({
            "status": "ok",
            "version": VERSION,
            "security_monitor_running": security_guard.running,
            "service_monitor_running": service_guard.running,
            "incident_running": incident_guard.running,
        })

    def api_version(self, parsed):
        """版本資訊"""
        self.send_json({"version": VERSION})

    # ── 日誌抑制 ──

    def log_message(self, format, *args):
        _logger.info("%s - %s", self.address_string(), format % args)


def init_monitors():
    """初始化監控器"""
    global security_monitor, service_monitor, incident_manager

    _logger.info("初始化 Security Monitor...")
    security_monitor = SecurityMonitor()

    _logger.info("初始化 Service Monitor...")
    service_monitor = ServiceMonitor()

    _logger.info("初始化 Incident Manager...")
    incident_manager = IncidentManager()

    # 啟動時背景更新
    _logger.info("啟動背景更新...")
    security_guard.trigger(
        builder=security_monitor.fetch_and_build,
        saver=lambda d: None,
        log_name="security_monitor"
    )
    service_guard.trigger(
        builder=service_monitor.refresh_all,
        saver=lambda d: None,
        log_name="service_monitor"
    )
    incident_guard.trigger(
        builder=incident_manager.sync_from_sources,
        saver=lambda d: None,
        log_name="incidents"
    )


def run_server(port=8088):
    """啟動 HTTP Server"""
    init_monitors()

    # 載入排程狀態（避免重啟後重複執行當天任務）
    _load_scheduler_state()

    # 啟動背景排程迴圈（每 FETCH_INTERVAL 秒自動抓取／檢測／同步）
    threading.Thread(target=_scheduler_loop, daemon=True).start()
    _logger.info("背景排程已啟動（間隔 %d 秒）", _fetch_interval)

    # 啟動設定熱重載（外部修改 config/cards.json 會自動套用）
    threading.Thread(target=_hot_reload_loop, daemon=True).start()

    # 證交所／櫃買中心重大訊息：每 2 分鐘輪詢累積（複製完整版機制）
    start_twse_polling()
    _logger.info("證交所重大訊息背景輪詢已啟動（每 120 秒）")

    server = ThreadingHTTPServer(("0.0.0.0", port), LiteHandler)
    _logger.info(f"Security Panel Lite v{VERSION} 啟動於 http://0.0.0.0:{port}")
    _logger.info("功能：情資監控、服務監控、趨勢分析、事件管理")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        _logger.info("收到中斷訊號，正在關閉...")
    finally:
        server.server_close()
        _logger.info("Server 已關閉")


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Security Panel Lite")
    parser.add_argument("--port", type=int, default=int(os.getenv("PORT", "8088")), help="監聽端口")
    args = parser.parse_args()
    run_server(args.port)