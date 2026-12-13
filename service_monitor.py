#!/usr/bin/env python3
"""
Security Panel Lite — 服務監控引擎
功能：
- HTTP/S 存活檢測
- 回應時間測量
- Uptime 歷史記錄
- SSL 憑證到期檢查
- 技術指紋識別（每日更新一次）
"""

import configparser
import json
import logging
import os
import socket
import ssl
import threading
import time
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlparse

from config import BASE_DIR, DATA_DIR, STATUS_DIR, CONFIG_FILE, CACHE_FILE, UPTIME_HISTORY_FILE, SERVICE_ASSETS_FILE
from utils import atomic_write_json, cleanup_old_files, get_ssl_expiry, is_public_http_url, ssrf_safe_urlopen
from bg_module import JsonCache
from http_client import http_get_text, make_ssl_context

_logger = logging.getLogger("service_monitor")

# 檢測間隔（秒）
CHECK_INTERVAL = int(os.getenv("FETCH_INTERVAL", "3600"))
# 超時
REQUEST_TIMEOUT = 10
# SSL 連線超時
SSL_TIMEOUT = 5


class ServiceMonitor:
    """服務監控引擎"""

    def __init__(self):
        self.sites = []
        self._load_config()
        self.status_cache = JsonCache(str(CACHE_FILE), ttl_hours=1)
        self.assets_cache = JsonCache(str(SERVICE_ASSETS_FILE), ttl_hours=24)
        self._uptime_lock = threading.Lock()

    def _load_config(self):
        """載入 monitored_sites.ini"""
        if not CONFIG_FILE.exists():
            _logger.warning("設定檔不存在: %s，建立範例", CONFIG_FILE)
            self._create_example_config()
            return

        parser = configparser.ConfigParser()
        parser.read(CONFIG_FILE, encoding="utf-8")

        self.sites = []
        for section in parser.sections():
            site = dict(parser[section])
            site["name"] = section
            # 預設值
            site.setdefault("url", "")
            site.setdefault("method", "GET")
            site.setdefault("expected_status", "200")
            site.setdefault("timeout", str(REQUEST_TIMEOUT))
            site.setdefault("verify_ssl", "true")
            site.setdefault("check_ssl_expiry", "true")
            site.setdefault("headers", "{}")
            site.setdefault("enabled", "true")
            try:
                site["headers"] = json.loads(site["headers"])
            except Exception:
                site["headers"] = {}
            self.sites.append(site)

        _logger.info("載入 %d 個監控站台", len(self.sites))

    def _create_example_config(self):
        """建立範例設定檔"""
        example = """# Security Panel Lite - 服務監控設定
# 每個 section 為一個站台，name 為 section 名稱

[example-https]
url = https://example.com
method = GET
expected_status = 200
timeout = 10
verify_ssl = true
check_ssl_expiry = true
headers = {}

[example-api]
url = https://api.example.com/health
method = GET
expected_status = 200
timeout = 15
verify_ssl = true
check_ssl_expiry = false
headers = {"Authorization": "Bearer your-token"}
"""
        CONFIG_FILE.write_text(example, encoding="utf-8")

    # ── 公開 API ──

    def get_sites(self):
        """取得站台清單（含最新狀態與設定值）"""
        status_data = self._load_latest_status()
        result = []
        for site in self.sites:
            name = site["name"]
            status = status_data.get(name, {})
            result.append({
                "name": name,
                "url": site["url"],
                "method": site.get("method", "GET"),
                "expected_status": site.get("expected_status", "200"),
                "timeout": site.get("timeout", str(REQUEST_TIMEOUT)),
                "verify_ssl": site.get("verify_ssl", "true"),
                "check_ssl_expiry": site.get("check_ssl_expiry", "true"),
                "enabled": site.get("enabled", "true"),
                "status": status.get("status", "unknown"),
                "response_time": status.get("response_time"),
                "status_code": status.get("status_code"),
                "ssl_expiry_days": status.get("ssl_expiry_days"),
                "last_check": status.get("last_check"),
                "error": status.get("error"),
            })
        return {"sites": result, "count": len(result)}

    # ── 站台設定管理（後台用；不需要手改 INI） ──

    def add_site(self, name, url, method="GET", expected_status="200", timeout="10",
                 verify_ssl="true", check_ssl_expiry="true", enabled="true", headers="{}"):
        name = (name or "").strip()
        url = (url or "").strip()
        if not name:
            return False, "站台名稱不可空白"
        if not url:
            return False, "網址不可空白"
        if not (url.startswith("http://") or url.startswith("https://")):
            return False, "網址必須以 http:// 或 https:// 開頭"
        if any(s["name"] == name for s in self.sites):
            return False, f"站台名稱已存在：{name}"
        self.sites.append({
            "name": name,
            "url": url,
            "method": (method or "GET").upper(),
            "expected_status": str(expected_status or "200"),
            "timeout": str(timeout or "10"),
            "verify_ssl": str(verify_ssl).lower() if isinstance(verify_ssl, bool) else str(verify_ssl or "true").lower(),
            "check_ssl_expiry": str(check_ssl_expiry).lower() if isinstance(check_ssl_expiry, bool) else str(check_ssl_expiry or "true").lower(),
            "enabled": str(enabled).lower() if isinstance(enabled, bool) else str(enabled or "true").lower(),
            "headers": headers if isinstance(headers, str) else json.dumps(headers, ensure_ascii=False),
        })
        self._save_config()
        return True, f"已新增站台：{name}"

    def update_site(self, name, **fields):
        site = next((s for s in self.sites if s["name"] == name), None)
        if not site:
            return False, f"找不到站台：{name}"
        new_name = name
        for key in ("url", "method", "expected_status", "timeout", "verify_ssl", "check_ssl_expiry", "enabled", "headers"):
            if key not in fields or fields[key] is None:
                continue
            val = fields[key]
            if isinstance(val, bool):
                val = "true" if val else "false"
            val = str(val).strip()
            if key == "url":
                if not (val.startswith("http://") or val.startswith("https://")):
                    return False, "網址必須以 http:// 或 https:// 開頭"
            if key == "method":
                val = val.upper() or "GET"
            site[key] = val
        # 更改站台名稱（section 名稱）
        rename_to = (fields.get("new_name") or "").strip()
        if rename_to and rename_to != name:
            if any(s["name"] == rename_to for s in self.sites if s is not site):
                return False, f"站台名稱已存在：{rename_to}"
            site["name"] = rename_to
            new_name = rename_to
        self._save_config()
        return True, f"已更新站台：{new_name}"

    def delete_site(self, name):
        before = len(self.sites)
        self.sites = [s for s in self.sites if s["name"] != name]
        if len(self.sites) == before:
            return False, f"找不到站台：{name}"
        self._save_config()
        # 清掉該站台狀態與指紋，避免殘留
        status = self._load_latest_status()
        if name in status:
            status.pop(name, None)
            status["_updated_at"] = datetime.now(UTC).isoformat()
            self.status_cache.save(status)
        return True, f"已刪除站台：{name}"

    def _save_config(self):
        """把目前站台清單寫回 monitored_sites.ini"""
        parser = configparser.ConfigParser()
        for site in self.sites:
            parser[site["name"]] = {
                "url": site.get("url", ""),
                "method": site.get("method", "GET"),
                "expected_status": site.get("expected_status", "200"),
                "timeout": site.get("timeout", str(REQUEST_TIMEOUT)),
                "verify_ssl": site.get("verify_ssl", "true"),
                "check_ssl_expiry": site.get("check_ssl_expiry", "true"),
                "enabled": site.get("enabled", "true"),
                "headers": site.get("headers", "{}") if isinstance(site.get("headers"), str) else json.dumps(site.get("headers"), ensure_ascii=False),
            }
        tmp = Path(str(CONFIG_FILE) + ".tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            f.write("# Security Panel Lite - 服務監控設定（由後台「服務監控」頁面維護，不需要手動編輯）\n\n")
            parser.write(f)
        os.replace(tmp, CONFIG_FILE)
        _logger.info("站台設定已儲存：%d 個站台", len(self.sites))

    def get_status(self, host=None):
        """取得站台狀態（單一或全部）"""
        status_data = self._load_latest_status()
        if host:
            return status_data.get(host, {})
        return status_data

    def check_site(self, host):
        """手動檢測單一站台"""
        site = next((s for s in self.sites if s["name"] == host), None)
        if not site:
            return {"error": f"找不到站台: {host}"}
        if site.get("enabled", "true").lower() != "true":
            return {"error": f"站台已停用: {host}"}
        return self._check_single(site)

    def refresh_all(self):
        """背景更新所有站台"""
        _logger.info("開始服務監控檢測...")
        results = {}
        for site in self.sites:
            if site.get("enabled", "true").lower() != "true":
                continue
            try:
                result = self._check_single(site)
                results[site["name"]] = result
                time.sleep(0.2)  # 避免過於頻繁
            except Exception as e:
                _logger.warning("檢測 %s 失敗: %s", site["name"], e)
                results[site["name"]] = {"status": "error", "error": str(e)}

        # 更新快取
        results["_updated_at"] = datetime.now(UTC).isoformat()
        self.status_cache.save(results)

        # 更新 Uptime 歷史
        self._update_uptime_history(results)

        # 更新技術指紋（每日一次）
        self._maybe_update_assets()

        _logger.info("服務監控完成: %d 個站台", len(self.sites))
        return results

    # ── 內部方法 ──

    def _check_single(self, site):
        """檢測單一站台"""
        name = site["name"]
        url = site["url"]
        method = site.get("method", "GET").upper()
        expected_status = int(site.get("expected_status", "200"))
        timeout = int(site.get("timeout", str(REQUEST_TIMEOUT)))
        verify_ssl = site.get("verify_ssl", "true").lower() == "true"
        check_ssl = site.get("check_ssl_expiry", "true").lower() == "true"
        headers = site.get("headers", {})

        start = time.time()
        status = "down"
        status_code = None
        response_time = None
        error = None
        ssl_expiry_days = None

        try:
            parsed = urlparse(url)
            if not is_public_http_url(url):
                raise ValueError("URL 被 SSRF 防護攔截（私有/保留位址）")

            # 建立請求
            import urllib.request
            req = urllib.request.Request(url, method=method, headers={"User-Agent": "SOC-Center/1.0", **headers})

            # SSL context
            ctx = make_ssl_context(verify_ssl)

            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                status_code = resp.getcode()
                body = resp.read()
                response_time = round((time.time() - start) * 1000)  # ms

                if status_code == expected_status:
                    status = "up"
                else:
                    status = "degraded"
                    error = f"狀態碼 {status_code} ≠ 預期 {expected_status}"

            # SSL 憑證到期檢查
            if check_ssl and parsed.scheme == "https":
                try:
                    ssl_expiry_days = get_ssl_expiry(parsed.hostname, parsed.port or 443, SSL_TIMEOUT)
                except Exception:
                    pass

        except Exception as e:
            response_time = round((time.time() - start) * 1000) if start else None
            error = str(e)
            status = "down"

        result = {
            "status": status,
            "status_code": status_code,
            "response_time": response_time,
            "ssl_expiry_days": ssl_expiry_days,
            "last_check": datetime.now(UTC).isoformat(),
            "error": error,
        }
        return result

    def _load_latest_status(self):
        """載入最新狀態快取"""
        data, _ = self.status_cache.load()
        if not data:
            return {}
        # 移除內部欄位
        return {k: v for k, v in data.items() if not k.startswith("_")}

    def _update_uptime_history(self, results):
        """更新 Uptime 歷史記錄"""
        with self._uptime_lock:
            history = self._load_uptime_history()
            now = datetime.now(UTC)
            date_key = now.strftime("%Y-%m-%d")
            hour_key = now.strftime("%H")

            if date_key not in history:
                history[date_key] = {}

            for name, result in results.items():
                if name.startswith("_"):
                    continue
                if name not in history[date_key]:
                    history[date_key][name] = {"up": 0, "down": 0, "degraded": 0, "total": 0}
                history[date_key][name][result.get("status", "down")] += 1
                history[date_key][name]["total"] += 1

            # 只保留 90 天
            cutoff = (now - timedelta(days=90)).strftime("%Y-%m-%d")
            history = {k: v for k, v in history.items() if k >= cutoff}

            atomic_write_json(UPTIME_HISTORY_FILE, history)

    def _load_uptime_history(self):
        """載入 Uptime 歷史"""
        if not UPTIME_HISTORY_FILE.exists():
            return {}
        try:
            with open(UPTIME_HISTORY_FILE, encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return {}

    def _maybe_update_assets(self):
        """每日更新一次技術指紋"""
        data, stale = self.assets_cache.load()
        if not stale:
            return

        _logger.info("更新技術指紋...")
        assets = {}
        for site in self.sites:
            name = site["name"]
            url = site["url"]
            try:
                parsed = urlparse(url)
                headers = self._fetch_headers(url, site)
                assets[name] = {
                    "url": url,
                    "hostname": parsed.hostname,
                    "server": headers.get("Server", ""),
                    "x_powered_by": headers.get("X-Powered-By", ""),
                    "via": headers.get("Via", ""),
                    "cdn": self._detect_cdn(headers),
                    "technologies": self._detect_technologies(headers, url),
                    "updated_at": datetime.now(UTC).isoformat(),
                }
            except Exception as e:
                _logger.debug("技術指紋 %s 失敗: %s", name, e)
                assets[name] = {"url": url, "error": str(e)}

        self.assets_cache.save(assets)

    def _fetch_headers(self, url, site):
        """抓取 HTTP 標頭"""
        import urllib.request
        method = site.get("method", "GET")
        timeout = int(site.get("timeout", str(REQUEST_TIMEOUT)))
        verify_ssl = site.get("verify_ssl", "true").lower() == "true"
        headers = site.get("headers", {})

        req = urllib.request.Request(url, method=method, headers={"User-Agent": "SOC-Center/1.0", **headers})
        ctx = make_ssl_context(verify_ssl)

        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            return dict(resp.headers)

    def _detect_cdn(self, headers):
        """偵測 CDN"""
        cdn_indicators = {
            "cloudflare": ["cf-ray", "cf-cache-status", "__cfduid"],
            "akamai": ["akamai", "akamaighost"],
            "fastly": ["fastly", "x-served-by"],
            "cloudfront": ["cloudfront", "x-amz-cf-id"],
            "azure": ["azure", "x-azure"],
            "google": ["gws", "google", "x-goog"],
        }
        header_str = " ".join(f"{k}: {v}" for k, v in headers.items()).lower()
        for cdn, indicators in cdn_indicators.items():
            if any(ind in header_str for ind in indicators):
                return cdn
        return ""

    def _detect_technologies(self, headers, url):
        """偵測技術棧"""
        techs = []
        header_str = " ".join(f"{k}: {v}" for k, v in headers.items()).lower()

        # 伺服器
        server = headers.get("Server", "").lower()
        if "nginx" in server:
            techs.append("nginx")
        if "apache" in server:
            techs.append("apache")
        if "iis" in server:
            techs.append("iis")
        if "openresty" in server:
            techs.append("openresty")
        if "caddy" in server:
            techs.append("caddy")

        # 應用框架
        powered = headers.get("X-Powered-By", "").lower()
        if "php" in powered:
            techs.append("php")
        if "express" in powered:
            techs.append("express")
        if "next.js" in powered or "nextjs" in powered:
            techs.append("nextjs")
        if "asp.net" in powered:
            techs.append("aspnet")

        # 安全標頭
        if "strict-transport-security" in header_str:
            techs.append("hsts")
        if "content-security-policy" in header_str:
            techs.append("csp")
        if "x-frame-options" in header_str:
            techs.append("xfo")

        return list(set(techs))

    # ── 公開查詢方法 ──

    def get_uptime_history(self, days=30):
        """取得 Uptime 歷史（供前端圖表）"""
        history = self._load_uptime_history()
        cutoff = (datetime.now(UTC) - timedelta(days=days)).strftime("%Y-%m-%d")
        filtered = {k: v for k, v in history.items() if k >= cutoff}
        return filtered

    def get_assets(self):
        """取得技術指紋"""
        data, _ = self.assets_cache.load()
        return data or {}


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    monitor = ServiceMonitor()
    monitor.refresh_all()