#!/usr/bin/env python3
"""管理權限（Lite 版）— 只有「寫入操作」需要登入

搬自完整版 `utils.py` 的認證區塊（同一套 PBKDF2 + session + 登入限流），
差別只在套用範圍與 cookie 政策：

- 讀取（GET 頁面與查詢 API）一律開放，不需要登入。
- 寫入（改設定、刪資產、關事件…）需要管理密碼；未設定密碼時一律拒絕，
  由前端引導設定（`/api/auth/setup`）。
- session cookie 使用 `SameSite=Strict`，跨站請求不會帶到 cookie，
  搭配 server.py 的 Origin 檢查阻擋 CSRF。
- 支援 `Authorization: Basic`（帳號留空）供 curl／腳本使用。

對外介面：
    auth.load_auth_config()
    auth.set_auth_password(pw)
    auth.login(handler, pw)      -> (token|None, error)
    auth.check_auth(handler)     -> bool（session 或 Basic）
    auth.create_session() / auth.validate_session(handler) / auth.destroy_session(handler)
    auth.session_cookie_header(token) / auth.expired_cookie_header()
    auth.cleanup_sessions() / auth.cleanup_auth_failures()
"""

import base64
import configparser
import hashlib
import logging
import os
import secrets
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path

from config import BASE_DIR
from utils import atomic_write

_logger = logging.getLogger("auth")

AUTH_FILE: Path = BASE_DIR / "config" / "auth.ini"

_PBKDF2_ITERATIONS = int(os.environ.get("AUTH_PBKDF2_ITERATIONS", "600000"))

COOKIE_NAME = "soc_session"
SESSION_TTL = timedelta(hours=24)
SESSION_COOKIE_SECURE = os.environ.get("FORCE_SECURE_COOKIES", "") == "1"

SESSIONS: dict[str, datetime] = {}
_SESSIONS_LOCK = threading.Lock()

# ── 登入限流（暴力猜測防護）──────────────────────────────────────
_MAX_LOGIN_FAILURES = 5
_LOGIN_WINDOW_SECONDS = 900
_LOGIN_LOCKOUT_SECONDS = 900
_AUTH_FAILURES: dict[str, dict] = {}
_AUTH_FAILURES_LOCK = threading.Lock()

_trusted_proxies_cache: dict[str, set[str]] = {}


# ── 密碼雜湊 ──────────────────────────────────────────────────────


def _auth_hash(password, salt=None):
    """舊版格式：單輪 SHA-256(salt+password)，僅供既有 auth.ini 向後相容"""
    if salt is None:
        salt = secrets.token_hex(16)
    return hashlib.sha256((salt + password).encode()).hexdigest(), salt


def _hash_password(password, salt=None):
    """新版格式：pbkdf2_sha256$<iterations>$<salt_hex>$<digest_hex>"""
    if salt is None:
        salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode(), bytes.fromhex(salt), _PBKDF2_ITERATIONS
    ).hex()
    return f"pbkdf2_sha256${_PBKDF2_ITERATIONS}${salt}${digest}"


def _verify_password(password, cfg):
    stored = cfg.get("hash", "")
    if stored.startswith("pbkdf2_sha256$"):
        try:
            _, iter_s, salt, digest = stored.split("$", 3)
            calc = hashlib.pbkdf2_hmac(
                "sha256", password.encode(), bytes.fromhex(salt), int(iter_s)
            ).hex()
        except (ValueError, TypeError):
            return False
        return secrets.compare_digest(calc, digest)
    legacy, _ = _auth_hash(password, cfg.get("salt", ""))
    return secrets.compare_digest(legacy, stored)


def load_auth_config():
    cfg = configparser.ConfigParser()
    if os.path.exists(AUTH_FILE):
        try:
            cfg.read(AUTH_FILE, encoding="utf-8")
        except Exception as e:
            _logger.warning("讀取 auth.ini 失敗：%s", e)
            return {"enabled": False, "hash": "", "salt": ""}
        return {
            "enabled": cfg.getboolean("auth", "enabled", fallback=False),
            "hash": cfg.get("auth", "hash", fallback=""),
            "salt": cfg.get("auth", "salt", fallback=""),
        }
    return {"enabled": False, "hash": "", "salt": ""}


def set_auth_password(password):
    os.makedirs(os.path.dirname(str(AUTH_FILE)), exist_ok=True)
    salt = secrets.token_hex(16)
    h = _hash_password(password, salt)
    cfg = configparser.ConfigParser()
    cfg["auth"] = {"enabled": "true", "hash": h, "salt": salt}

    def _write(f):
        cfg.write(f)

    atomic_write(AUTH_FILE, _write)
    with _SESSIONS_LOCK:
        SESSIONS.clear()
    with _AUTH_FAILURES_LOCK:
        _AUTH_FAILURES.clear()
    _logger.info("已設定管理密碼（僅寫入操作需要）")
    return True


def disable_auth():
    if os.path.exists(AUTH_FILE):
        os.remove(AUTH_FILE)
    with _SESSIONS_LOCK:
        SESSIONS.clear()
    with _AUTH_FAILURES_LOCK:
        _AUTH_FAILURES.clear()
    _logger.warning("已停用管理密碼（寫入操作將被拒絕，直到重新設定）")


def validate_new_password(password):
    """回傳錯誤訊息；空字串代表合法"""
    if not isinstance(password, str) or len(password) < 8:
        return "密碼至少 8 個字元"
    if len(password) > 200:
        return "密碼過長"
    return ""


# ── Session ──────────────────────────────────────────────────────


def create_session():
    token = secrets.token_urlsafe(32)
    with _SESSIONS_LOCK:
        SESSIONS[token] = datetime.now(UTC) + SESSION_TTL
    return token


def _cookie_token(handler):
    cookie = handler.headers.get("Cookie", "") or ""
    for part in cookie.split(";"):
        part = part.strip()
        if part.startswith(COOKIE_NAME + "="):
            return part[len(COOKIE_NAME) + 1:]
    return ""


def validate_session(handler):
    token = _cookie_token(handler)
    if not token:
        return False
    with _SESSIONS_LOCK:
        expiry = SESSIONS.get(token)
    return bool(expiry and expiry > datetime.now(UTC))


def destroy_session(handler):
    token = _cookie_token(handler)
    if not token:
        return
    with _SESSIONS_LOCK:
        SESSIONS.pop(token, None)


def cleanup_sessions():
    now = datetime.now(UTC)
    with _SESSIONS_LOCK:
        for key in [k for k, v in SESSIONS.items() if v <= now]:
            del SESSIONS[key]


def session_cookie_header(token, max_age=86400):
    value = (
        f"{COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}"
    )
    if SESSION_COOKIE_SECURE:
        value += "; Secure"
    return value


def expired_cookie_header():
    return f"{COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"


# ── 用戶端 IP 與限流 ─────────────────────────────────────────────


def _trusted_proxies():
    raw = os.environ.get("TRUSTED_PROXIES", "")
    if raw not in _trusted_proxies_cache:
        _trusted_proxies_cache[raw] = {p.strip() for p in raw.split(",") if p.strip()}
    return _trusted_proxies_cache[raw]


def _get_client_ip(handler):
    try:
        peer = handler.client_address[0]
    except Exception:
        return "unknown"
    if peer in _trusted_proxies():
        xff = handler.headers.get("X-Forwarded-For", "")
        first = xff.split(",")[0].strip() if xff else ""
        if first:
            return first
    return peer


def _login_locked(ip):
    with _AUTH_FAILURES_LOCK:
        state = _AUTH_FAILURES.get(ip)
        if not state:
            return False
        now = datetime.now().timestamp()
        if state["locked_until"] > now:
            return True
        if state["locked_until"]:
            del _AUTH_FAILURES[ip]
        return False


def _record_login_failure(ip):
    now = datetime.now().timestamp()
    with _AUTH_FAILURES_LOCK:
        state = _AUTH_FAILURES.get(ip)
        if state is None or now - state["first_at"] > _LOGIN_WINDOW_SECONDS:
            state = {"first_at": now, "count": 0, "locked_until": 0}
            _AUTH_FAILURES[ip] = state
        state["count"] += 1
        if state["count"] >= _MAX_LOGIN_FAILURES:
            state["locked_until"] = now + _LOGIN_LOCKOUT_SECONDS


def _clear_login_failures(ip):
    with _AUTH_FAILURES_LOCK:
        _AUTH_FAILURES.pop(ip, None)


def cleanup_auth_failures():
    now = datetime.now().timestamp()
    with _AUTH_FAILURES_LOCK:
        expired = [
            ip
            for ip, s in _AUTH_FAILURES.items()
            if s["locked_until"] <= now and now - s["first_at"] > _LOGIN_WINDOW_SECONDS
        ]
        for ip in expired:
            del _AUTH_FAILURES[ip]


# ── 對外驗證 ─────────────────────────────────────────────────────


def login(handler, password):
    """回傳 (token, error)；error 為 "" / "setup" / "locked" / "invalid" """
    cfg = load_auth_config()
    if not cfg["enabled"]:
        return None, "setup"
    ip = _get_client_ip(handler)
    if _login_locked(ip):
        return None, "locked"
    if password and _verify_password(password, cfg):
        _clear_login_failures(ip)
        return create_session(), ""
    _record_login_failure(ip)
    return None, "invalid"


def check_auth(handler):
    """session 或 Basic Auth 皆可；未設定密碼時回傳 False（寫入一律拒絕）"""
    cfg = load_auth_config()
    if not cfg["enabled"]:
        return False
    if validate_session(handler):
        return True

    authorization = handler.headers.get("Authorization", "")
    if not authorization.startswith("Basic "):
        return False
    ip = _get_client_ip(handler)
    if _login_locked(ip):
        return False
    try:
        decoded = base64.b64decode(authorization[6:]).decode("utf-8")
        _, password = decoded.split(":", 1)
    except Exception:
        _logger.warning("check_auth: Basic Auth 標頭解析失敗")
        return False
    if _verify_password(password, cfg):
        _clear_login_failures(ip)
        return True
    _record_login_failure(ip)
    return False
