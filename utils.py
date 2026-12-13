#!/usr/bin/env python3
"""通用工具函式 (Lite) — Shared Utilities

⚠️ LITE 版本：移除認證、Session、登入限流、備份完整版所有設定檔等功能
僅保留：原子寫入、JSON 寫入、SSRF 防護、日期檢查、CVSS 標籤、SSL 到期、清理舊檔
"""

import hashlib
import json
import logging
import os
import re
import secrets
import socket
import ssl
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

from config import BASE_DIR

_logger = logging.getLogger(__name__)


def is_today(date_str):
    """檢查日期字串是否代表今天 (支援多種格式)"""
    if not date_str:
        return False
    today = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)
    for fmt in (
        "%a, %d %b %Y %H:%M:%S %z",
        "%a, %d %b %Y %H:%M:%S %Z",
        "%a, %d %b %Y %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%dT%H:%M:%S.%f%z",
        "%Y-%m-%d",
    ):
        try:
            d = datetime.strptime(date_str.strip(), fmt)
            if d.tzinfo:
                d = d.astimezone().replace(tzinfo=None)
            return d.date() == today.date()
        except ValueError:
            continue
    return today.strftime("%Y-%m-%d") in date_str


def cleanup_old_files(directory, days=30):
    """刪除指定目錄下超過指定天數的 .json 檔案"""
    if not os.path.exists(directory):
        return 0
    cutoff = datetime.now() - timedelta(days=days)
    count = 0
    for fname in os.listdir(directory):
        if not fname.endswith(".json"):
            continue
        fpath = os.path.join(directory, fname)
        try:
            date_str = fname.replace(".json", "")
            try:
                fdate = datetime.strptime(date_str, "%Y-%m-%d")
                if fdate < cutoff:
                    os.remove(fpath)
                    count += 1
                    continue
            except ValueError:
                pass
            mtime = datetime.fromtimestamp(os.path.getmtime(fpath))
            if mtime < cutoff:
                os.remove(fpath)
                count += 1
        except (OSError, ValueError):
            pass
    return count


def cvss_severity(score):
    """依 CVSS 分數回傳嚴重度標籤（critical/high/medium/low/unknown）

    門檻由後台設定（config/settings.json）決定，預設 7.0 / 9.0。
    """
    try:
        import app_settings

        return app_settings.severity_of(score)
    except Exception:
        # 設定模組異常時退回標準門檻，避免整體功能中斷
        if score is None:
            return "unknown"
        if score >= 9.0:
            return "critical"
        if score >= 7.0:
            return "high"
        if score >= 4.0:
            return "medium"
        return "low"


def get_ssl_expiry(host, port=443, timeout=5, public_only=False):
    """取得 SSL 憑證到期天數

    public_only=True 時僅允許解析到公開位址的主機（資產掃描用，
    避免直接以 socket 連線繞過 SSRF 防護）。服務監控可維持 False，
    因為內部站台本來就可能是私有位址。
    """
    if public_only:
        import ipaddress

        try:
            infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
        except (socket.gaierror, OSError):
            return None
        for info in infos:
            try:
                ip = ipaddress.ip_address(info[4][0])
            except ValueError:
                return None
            if not ip.is_global:
                return None
    try:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert(binary_form=True)
                if not cert:
                    return None

                try:
                    from cryptography import x509
                    from cryptography.hazmat.backends import default_backend

                    cert_obj = x509.load_der_x509_certificate(cert, default_backend())
                    expiry = cert_obj.not_valid_after_utc
                    now = datetime.now(UTC)
                    return (expiry - now).days
                except ImportError:
                    import subprocess

                    cmd = ["openssl", "x509", "-enddate", "-noout"]
                    proc = subprocess.run(cmd, check=False, input=cert, capture_output=True, timeout=timeout)
                    if proc.returncode == 0:
                        line = proc.stdout.decode().strip()
                        if "notAfter=" in line:
                            date_str = line.split("=")[1]
                            expiry = datetime.strptime(date_str, "%b %d %H:%M:%S %Y %Z")
                            return (expiry - datetime.utcnow()).days
    except Exception:
        pass
    return None


# ── 原子寫入 ────────────────────────────────────────────────────────

def backup_configs(base_dir, log_func=None):
    """備份設定檔到 backups/YYYY-MM-DD/（複製自完整版 utils.backup_configs，僅保留 Lite 設定檔）"""
    import shutil

    files = [
        "config/cards.json",
        "monitored_sites.ini",
    ]
    date_str = datetime.now().strftime("%Y-%m-%d")
    backup_dir = os.path.join(base_dir, "backups", date_str)
    os.makedirs(backup_dir, exist_ok=True)
    count = 0
    for rel in files:
        src = os.path.join(base_dir, rel)
        if not os.path.exists(src):
            continue
        dst = os.path.join(backup_dir, rel.replace("/", "_"))
        try:
            shutil.copy2(src, dst)
            count += 1
        except OSError:
            pass
    # 清掉超過 7 天的備份
    cutoff = datetime.now() - timedelta(days=7)
    root = os.path.join(base_dir, "backups")
    if os.path.exists(root):
        for name in os.listdir(root):
            d = os.path.join(root, name)
            if not os.path.isdir(d):
                continue
            try:
                dir_date = datetime.strptime(name, "%Y-%m-%d")
                if dir_date < cutoff:
                    shutil.rmtree(d)
            except ValueError:
                pass
    msg = f"[backup] {date_str}: 已備份 {count} 個檔案"
    if log_func:
        log_func(msg)
    else:
        import sys
        print(msg, file=sys.stderr)
    return count


def _os_replace_with_retry(src, dst, attempts=10):
    """Windows 下目標檔被其他執行緒瞬間佔用會丟 PermissionError，指數退避重試"""
    for attempt in range(attempts):
        try:
            os.replace(src, dst)
            return
        except PermissionError:
            if attempt == attempts - 1:
                raise
            time.sleep(min(0.02 * (2**attempt), 0.2))


def atomic_write(filepath, content_or_func, mode="w", encoding="utf-8"):
    """
    原子寫入檔案：先寫暫存檔再 os.replace，避免寫入中斷造成檔案損壞。
    content_or_func 可以是字串，或是接受 file object 的 callback。
    支援 str 或 pathlib.Path 作為 filepath。
    """
    filepath = Path(filepath)
    tmp = filepath.with_name(f"{filepath.name}.{secrets.token_hex(8)}.tmp")
    try:
        if callable(content_or_func):
            with open(tmp, mode, encoding=encoding) as f:
                content_or_func(f)
        else:
            with open(tmp, mode, encoding=encoding) as f:
                f.write(content_or_func)
        _os_replace_with_retry(tmp, filepath)
    except Exception:
        _logger.debug("atomic_write: write failed for %s, cleaning up tmp file", filepath)
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


def atomic_write_json(filepath, data, **kwargs):
    """原子寫入 JSON 檔案"""

    def _writer(f):
        json.dump(data, f, ensure_ascii=False, indent=2, **kwargs)

    atomic_write(filepath, _writer)


MAX_BODY_BYTES = 1024 * 1024


class BadRequest(Exception):
    """請求格式錯誤（對外回 400）"""


class PayloadTooLarge(Exception):
    """請求內容超過上限（對外回 413）"""


def is_public_http_url(url):
    """檢查 URL 是否指向公開位址（阻擋私有 / loopback / link-local / reserved）。
    供 widget api_url 等「伺服器代抓」端點防 SSRF；解析失敗視為不公開。
    """
    from urllib.parse import urlparse

    try:
        parsed = urlparse(url)
    except ValueError:
        return False
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False
    import ipaddress

    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        infos = socket.getaddrinfo(parsed.hostname, port, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, OSError):
        return False
    for info in infos:
        try:
            ip = ipaddress.ip_address(info[4][0])
        except ValueError:
            return False
        # is_global=True 才算公開位址；私有、loopback、link-local、保留、multicast、
        # 未指定（0.0.0.0）、IPv4 對應 IPv6（::ffff:127.0.0.1）都會是 False
        if not ip.is_global:
            return False
    return True


def ssrf_safe_urlopen(url, timeout=15, headers=None, url_allowed=None, ssl_context=None, data=None):
    """SSRF 防護 urlopen：首跳與 30x 重導向的「每一跳」都重驗目標位址。"""
    import urllib.error
    import urllib.request

    if url_allowed is None:
        url_allowed = is_public_http_url
    if not url_allowed(url):
        raise urllib.error.URLError(f"URL blocked by SSRF guard: {url[:80]}")

    class _GuardedRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, hdrs, newurl):
            if not url_allowed(newurl):
                raise urllib.error.URLError(f"redirect to blocked address stopped: {newurl[:80]}")
            return super().redirect_request(req, fp, code, msg, hdrs, newurl)

    handlers = [_GuardedRedirect]
    if ssl_context is not None:
        handlers.append(urllib.request.HTTPSHandler(context=ssl_context))
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, data=data, headers=headers or {})
    return opener.open(req, timeout=timeout)


def parse_post_body(handler):
    from urllib.parse import parse_qs

    try:
        content_length = int(handler.headers.get("Content-Length", 0) or 0)
    except ValueError as e:
        _logger.warning("parse_post_body: invalid Content-Length header")
        raise BadRequest("Content-Length 不正確") from e
    if content_length < 0:
        raise BadRequest("Content-Length 不正確")
    if content_length == 0:
        return {}
    if content_length > MAX_BODY_BYTES:
        _logger.warning("parse_post_body: body too large (%d bytes), rejecting", content_length)
        handler.close_connection = True
        raise PayloadTooLarge("請求內容過大")

    body = handler.rfile.read(content_length)
    handler._raw_body = body
    content_type = handler.headers.get("Content-Type", "")

    if "application/json" in content_type:
        try:
            parsed = json.loads(body.decode("utf-8"))
        except Exception as e:
            _logger.warning("parse_post_body: failed to decode JSON body")
            raise BadRequest("JSON 格式不正確") from e
        return parsed if isinstance(parsed, dict) else {}

    if "application/x-www-form-urlencoded" in content_type:
        try:
            parsed = parse_qs(body.decode("utf-8"))
        except Exception as e:
            raise BadRequest("表單格式不正確") from e
        return {k: v[0] if len(v) == 1 else v for k, v in parsed.items()}

    if "multipart/form-data" in content_type:
        m = re.search(r'boundary=(?:"([^"]+)"|([^\s;]+))', content_type)
        if not m:
            return {}
        boundary = (m.group(1) or m.group(2)).strip()
        text = body.decode("utf-8", errors="replace")
        sep = "--" + boundary
        params = {}
        idx = 0
        while True:
            start = text.find(sep, idx)
            if start < 0:
                break
            hdr_start = start + len(sep)
            hdr_end = text.find("\r\n\r\n", hdr_start)
            if hdr_end < 0:
                break
            body_start = hdr_end + 4
            next_sep = text.find(sep, body_start)
            raw_value = text[body_start:next_sep] if next_sep >= 0 else text[body_start:]
            header = text[hdr_start:hdr_end]
            key_m = re.search(r'name="([^"]*)"', header)
            if key_m:
                params[key_m.group(1)] = raw_value.rstrip("\r\n")
            idx = start + len(sep)
        return params

    try:
        text = body.decode("utf-8")
        if "&" in text and "=" in text:
            parsed = parse_qs(text)
            return {k: v[0] if len(v) == 1 else v for k, v in parsed.items()}
    except Exception:
        pass
    return {}