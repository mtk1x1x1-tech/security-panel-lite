#!/usr/bin/env python3
"""
共用 HTTP 客戶端 — 統一各模組的 JSON / 文字抓取

用法：
    from http_client import http_get_json, http_get_text
    data = http_get_json(url, headers={...}, timeout=30)
    text = http_get_text(url, timeout=20)

統一處理：
- 預設 Browser User-Agent
- 預設驗證 TLS 憑證（verify=False 僅供內部服務 / 自簽憑證端點）
- 逾時
- HTTP 錯誤照常拋出（由呼叫端決定如何處理）
"""

import json
import ssl
from typing import Any
from urllib.request import Request, urlopen

DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36"
)


def _ssl_context(verify=False):
    if verify:
        return None  # 預設 context
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def make_ssl_context(verify=True):
    """建立供 urlopen(context=...) 使用的 SSL context。

    預設 verify=True 驗證憑證鏈與主機名稱（對外 API 傳遞機密時務必使用預設）；
    verify=False 僅供內部服務或自簽憑證端點使用。
    """
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _request(url: str, headers: dict[str, str] | None = None, timeout: int = 30, verify: bool = True):
    h: dict[str, str] = {"User-Agent": DEFAULT_UA}
    if headers:
        h.update(headers)
    req = Request(url, headers=h)
    return urlopen(req, timeout=timeout, context=_ssl_context(verify))


def http_get_json(url: str, headers: dict[str, str] | None = None, timeout: int = 30, verify: bool = True) -> Any:
    """GET 並解析 JSON（預設驗證 TLS 憑證）"""
    with _request(url, headers=headers, timeout=timeout, verify=verify) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def http_get_text(url: str, headers: dict[str, str] | None = None, timeout: int = 30, verify: bool = True) -> str:
    """GET 並回傳文字內容（預設驗證 TLS 憑證）"""
    with _request(url, headers=headers, timeout=timeout, verify=verify) as resp:
        return resp.read().decode("utf-8", errors="replace")
