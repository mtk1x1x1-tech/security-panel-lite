#!/usr/bin/env python3
"""LLM 連線設定與呼叫（Lite 版）

設定由後台 `/admin` 的「LLM 設定」分頁寫入 `config/llm_config.ini`，
API Key 以 `crypto` 加密存放（`enc:` 前綴），不寫進程式碼。

其他模組要呼叫模型時：

    import llm_config

    if llm_config.is_available():
        text = llm_config.chat([{"role": "user", "content": "重點摘要"}])
        data = llm_config.chat_json([...])   # 要求模型回傳 JSON 並解析

限制：
- base_url 僅允許公開位址或本機（localhost / 127.0.0.1 / ::1）端點，其餘一律拒絕（SSRF 防護）
- 未勾選「啟用 AI 分析」或沒有 API Key 時 `is_available()` 為 False
- 所有網路錯誤都拋 `LLMError`，由呼叫端決定退回規則引擎
"""

import configparser
import json
import logging
import os
import re
import ssl
import urllib.error
from urllib.parse import urlparse

import crypto
import utils
from config import LLM_CONFIG_FILE

_logger = logging.getLogger(__name__)

_SECTION = "llm"
_KEY_PREFIX = "enc:"

DEFAULTS = {
    "llm_base_url": "https://api.openai.com/v1",
    "llm_model": "gpt-4o-mini",
    "ai_analysis_enabled": "false",
    "ai_filter_threats": "true",
    "ai_daily_analysis": "true",
    "incident_open_llm_review": "true",
    "ai_twse_verify": "true",
    "ai_max_tokens": "2000",
    "ai_temperature": "0.3",
    "allow_insecure_tls": "false",
}


class LLMError(Exception):
    """LLM 呼叫失敗（連線、驗證、回應格式等）"""


# ── 設定讀寫 ──────────────────────────────────────────────


def _read_parser():
    parser = configparser.ConfigParser()
    try:
        parser.read(LLM_CONFIG_FILE, encoding="utf-8")
    except Exception as e:
        _logger.warning("讀取 LLM 設定失敗：%s", e)
    return parser


def _raw_value(parser, key):
    if parser.has_section(_SECTION):
        return (parser.get(_SECTION, key, fallback=DEFAULTS.get(key, "")) or "").strip()
    return DEFAULTS.get(key, "")


def _decrypt_key(stored):
    """解密 API Key；空值或解不開一律回空字串"""
    if not stored:
        return ""
    raw = stored[len(_KEY_PREFIX):] if stored.startswith(_KEY_PREFIX) else stored
    try:
        return crypto.decrypt_value(raw, namespace="llm") or ""
    except Exception:
        try:
            return crypto.decrypt_value(raw, namespace="easm") or ""
        except Exception:
            _logger.warning("LLM API Key 解密失敗，請在後台重新輸入")
            return ""


def api_key():
    """取得解密後可用的 API Key（程式呼叫用）"""
    return _decrypt_key(_raw_value(_read_parser(), "llm_api_key"))


def load(include_key=False):
    """讀取設定；預設不回傳明文 Key，只回傳是否已設定與遮罩字串"""
    parser = _read_parser()
    key = api_key()
    base_url = _raw_value(parser, "llm_base_url") or DEFAULTS["llm_base_url"]
    data = {
        "llm_base_url": base_url,
        "llm_model": _raw_value(parser, "llm_model") or DEFAULTS["llm_model"],
        "ai_analysis_enabled": _raw_value(parser, "ai_analysis_enabled").lower() == "true",
        "ai_filter_threats": _raw_value(parser, "ai_filter_threats").lower() == "true",
        "ai_daily_analysis": _raw_value(parser, "ai_daily_analysis").lower() == "true",
        "incident_open_llm_review": _raw_value(parser, "incident_open_llm_review").lower() == "true",
        "ai_twse_verify": _raw_value(parser, "ai_twse_verify").lower() == "true",
        "ai_max_tokens": _int(_raw_value(parser, "ai_max_tokens"), 2000),
        "ai_temperature": _float(_raw_value(parser, "ai_temperature"), 0.3),
        "allow_insecure_tls": _raw_value(parser, "allow_insecure_tls").lower() == "true",
        "has_api_key": bool(key),
        "api_key_masked": (key[:4] + "****") if len(key) > 4 else ("****" if key else ""),
        "config_file": str(LLM_CONFIG_FILE),
    }
    if include_key:
        data["llm_api_key"] = key
    return data


def _int(value, default):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _float(value, default):
    try:
        return round(float(value), 2)
    except (TypeError, ValueError):
        return default


def save(payload):
    """儲存設定。payload 內沒有新 Key 時保留舊 Key。"""
    current = load(include_key=True)
    new_key = (payload.get("llm_api_key") or "").strip()
    if payload.get("clear_api_key"):
        new_key = ""
    elif not new_key:
        new_key = current.get("llm_api_key", "")

    base_url = (payload.get("llm_base_url") or current["llm_base_url"]).strip().rstrip("/")
    model = (payload.get("llm_model") or current["llm_model"]).strip()
    enabled = payload.get("ai_analysis_enabled", current["ai_analysis_enabled"])
    filter_threats = payload.get("ai_filter_threats", current["ai_filter_threats"])
    daily_analysis = payload.get("ai_daily_analysis", current["ai_daily_analysis"])
    incident_review = payload.get("incident_open_llm_review", current["incident_open_llm_review"])
    twse_verify = payload.get("ai_twse_verify", current["ai_twse_verify"])
    max_tokens = _int(payload.get("ai_max_tokens", current["ai_max_tokens"]), 2000)
    temperature = _float(payload.get("ai_temperature", current["ai_temperature"]), 0.3)
    allow_insecure = payload.get("allow_insecure_tls", current["allow_insecure_tls"])

    parser = configparser.ConfigParser()
    parser.add_section(_SECTION)
    parser.set(_SECTION, "llm_api_key", (_KEY_PREFIX + crypto.encrypt_value(new_key, namespace="llm")) if new_key else "")
    parser.set(_SECTION, "llm_base_url", base_url)
    parser.set(_SECTION, "llm_model", model)
    parser.set(_SECTION, "ai_analysis_enabled", "true" if _as_bool(enabled) else "false")
    parser.set(_SECTION, "ai_filter_threats", "true" if _as_bool(filter_threats) else "false")
    parser.set(_SECTION, "ai_daily_analysis", "true" if _as_bool(daily_analysis) else "false")
    parser.set(_SECTION, "incident_open_llm_review", "true" if _as_bool(incident_review) else "false")
    parser.set(_SECTION, "ai_twse_verify", "true" if _as_bool(twse_verify) else "false")
    parser.set(_SECTION, "ai_max_tokens", str(max_tokens))
    parser.set(_SECTION, "ai_temperature", str(temperature))
    parser.set(_SECTION, "allow_insecure_tls", "true" if _as_bool(allow_insecure) else "false")

    os.makedirs(os.path.dirname(LLM_CONFIG_FILE), exist_ok=True)
    utils.atomic_write(LLM_CONFIG_FILE, lambda f: parser.write(f))
    _logger.info("LLM 設定已更新（model=%s, enabled=%s）", model, _as_bool(enabled))
    return load()


def _as_bool(value):
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "yes", "on")


# ── 可用性 ────────────────────────────────────────────────


def is_enabled():
    return bool(load()["ai_analysis_enabled"])


def is_available():
    """可以實際呼叫模型：已啟用 + 有 Key + base_url 合法"""
    cfg = load(include_key=True)
    return bool(cfg["ai_analysis_enabled"] and cfg["llm_api_key"] and url_allowed(cfg["llm_base_url"]))


# ── SSRF 防護 ─────────────────────────────────────────────


def is_local_url(base_url):
    try:
        host = (urlparse(base_url).hostname or "").lower()
    except ValueError:
        return False
    return host in ("localhost", "127.0.0.1", "::1", "0.0.0.0")


def url_allowed(base_url):
    """只允許本機端點（Ollama / LM Studio）或公開位址"""
    if not base_url:
        return False
    if is_local_url(base_url):
        return True
    return utils.is_public_http_url(base_url)


def _ssl_context(allow_insecure):
    if allow_insecure:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    return ssl.create_default_context()


# ── 呼叫 ──────────────────────────────────────────────────


def _request(base_url, key, model, messages, max_tokens, temperature, timeout, allow_insecure, path):
    if not url_allowed(base_url):
        raise LLMError("base_url 不被允許（僅限公開位址或本機端點）")
    url = base_url.rstrip("/") + path
    headers = {"Content-Type": "application/json", "User-Agent": "SOC-Center-Lite/1.0"}
    if key:
        headers["Authorization"] = "Bearer " + key
    body = None
    if messages is not None:
        body = json.dumps(
            {
                "model": model,
                "messages": messages,
                "max_tokens": max_tokens,
                "temperature": temperature,
            }
        ).encode("utf-8")

    try:
        resp = utils.ssrf_safe_urlopen(
            url,
            timeout=timeout,
            headers=headers,
            url_allowed=url_allowed,
            ssl_context=_ssl_context(allow_insecure),
            data=body,
        )
        raw = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        detail = ""
        try:
            detail = e.read().decode("utf-8", errors="replace")[:300]
        except Exception:
            pass
        raise LLMError(f"HTTP {e.code}：{detail or e.reason}") from e
    except urllib.error.URLError as e:
        raise LLMError(f"連線失敗：{e.reason}") from e
    except Exception as e:
        raise LLMError(f"呼叫失敗：{e}") from e

    try:
        return json.loads(raw)
    except ValueError as e:
        raise LLMError("回應不是合法 JSON，請確認 base_url 是否為 OpenAI 相容 API") from e


def chat(messages, max_tokens=None, temperature=None, timeout=90, model=None):
    """送出對話並回傳純文字。失敗時拋 LLMError。"""
    cfg = load(include_key=True)
    if not cfg["llm_api_key"]:
        raise LLMError("尚未設定 API Key")
    data = _request(
        cfg["llm_base_url"],
        cfg["llm_api_key"],
        model or cfg["llm_model"],
        messages,
        _int(max_tokens if max_tokens is not None else cfg["ai_max_tokens"], 2000),
        _float(temperature if temperature is not None else cfg["ai_temperature"], 0.3),
        timeout,
        cfg["allow_insecure_tls"],
        "/chat/completions",
    )
    try:
        return (data["choices"][0]["message"]["content"] or "").strip()
    except (KeyError, IndexError, TypeError) as e:
        raise LLMError("回應缺少 choices[0].message.content") from e


def chat_json(messages, **kwargs):
    """要求模型回傳 JSON（自動去除 ``` 圍籬）並解析為 dict"""
    text = chat(messages, **kwargs)
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = cleaned.split("```", 2)[1] if cleaned.count("```") >= 2 else cleaned.strip("`")
        if cleaned.lstrip().lower().startswith("json"):
            cleaned = cleaned.lstrip()[4:]
    start, end = cleaned.find("{"), cleaned.rfind("}")
    if start >= 0 and end > start:
        cleaned = cleaned[start:end + 1]
    try:
        return json.loads(cleaned)
    except ValueError as e:
        raise LLMError("模型回應無法解析為 JSON") from e


def list_models(base_url=None, key=None):
    """取得模型清單（後台「抓取模型」用）"""
    cfg = load(include_key=True)
    target_url = (base_url or cfg["llm_base_url"]).strip().rstrip("/")
    target_key = (key or "").strip() or cfg["llm_api_key"]
    if not target_key and not is_local_url(target_url):
        raise LLMError("尚未設定 API Key")
    data = _request(target_url, target_key, "", None, 0, 0, 20, cfg["allow_insecure_tls"], "/models")
    models = sorted(m["id"] for m in data.get("data", []) if m.get("id"))
    return models


def test(base_url=None, key=None, model=None):
    """測試連線，回傳 (成功與否, 訊息)"""
    cfg = load(include_key=True)
    target_url = (base_url or cfg["llm_base_url"]).strip().rstrip("/")
    target_model = (model or cfg["llm_model"]).strip()
    target_key = (key or "").strip() or cfg["llm_api_key"]
    if not url_allowed(target_url):
        return False, "base_url 不被允許（僅限公開位址或本機端點）"
    if not target_model:
        return False, "請先指定模型名稱"
    if not target_key and not is_local_url(target_url):
        return False, "尚未設定 API Key"
    try:
        data = _request(
            target_url,
            target_key,
            target_model,
            [{"role": "user", "content": "回覆一個字：ok"}],
            8,
            0,
            60,
            cfg["allow_insecure_tls"],
            "/chat/completions",
        )
        reply = (data.get("choices", [{}])[0].get("message", {}).get("content", "") or "").strip()
        return True, f"連線成功（模型：{target_model}）回覆：{reply[:40]}"
    except LLMError as e:
        return False, str(e)


# ── 其他模組用的安全版呼叫（失敗回 None，不拋例外） ────────


def flag(key):
    """讀取 LLM 功能的布林開關（ai_filter_threats 等）"""
    try:
        return bool(load().get(key))
    except Exception:
        return False


def try_chat(messages, **kwargs):
    """chat() 的安全版：任何失敗都回 None，供背景流程使用"""
    try:
        return chat(messages, **kwargs) or None
    except LLMError as e:
        _logger.warning("LLM 呼叫失敗：%s", e)
        return None
    except Exception as e:
        _logger.warning("LLM 呼叫異常：%s", e)
        return None


def try_prompt(prompt, system=None, max_tokens=256, temperature=0.0, timeout=60):
    """單輪問答（可指定 system），失敗回 None"""
    messages = []
    if system:
        messages.append({"role": "system", "content": system})
    messages.append({"role": "user", "content": prompt})
    return try_chat(messages, max_tokens=max_tokens, temperature=temperature, timeout=timeout)


def parse_json(text):
    """從模型回應中擷取 JSON（去除 ``` 圍籬、前後雜訊、尾端逗號）"""
    if not text:
        return None
    raw = text.strip().lstrip("\ufeff")
    if raw.startswith("```"):
        parts = raw.split("```")
        if len(parts) >= 2:
            raw = parts[1]
            if raw.lstrip().lower().startswith("json"):
                raw = raw.lstrip()[4:]
    raw = raw.strip()

    candidates = []
    if raw:
        candidates.append(raw)
    start, end = raw.find("{"), raw.rfind("}")
    if start >= 0 and end > start:
        candidates.append(raw[start:end + 1])
    start, end = raw.find("["), raw.rfind("]")
    if start >= 0 and end > start:
        candidates.append(raw[start:end + 1])

    for candidate in candidates:
        fixed = re.sub(r",\s*([}\]])", r"\1", candidate)
        for attempt in (candidate, fixed):
            try:
                value = json.loads(attempt)
            except (ValueError, TypeError):
                continue
            if isinstance(value, (dict, list)):
                return value
    return None


def try_json(messages, **kwargs):
    """要求模型回傳 JSON，失敗一律回 None"""
    text = try_chat(messages, **kwargs)
    return parse_json(text) if text else None


def yes_no(prompt, system=None, timeout=45):
    """問 yes/no 問題。True / False / None（無回應或無法判讀）"""
    text = try_prompt(prompt, system=system, max_tokens=512, temperature=0, timeout=timeout)
    if not text:
        return None
    lowered = text.strip().lower()
    last_line = lowered.splitlines()[-1] if lowered.splitlines() else lowered
    for line in (last_line, lowered):
        matches = re.findall(r"\b(yes|no)\b", line)
        if matches:
            return matches[-1] == "yes"
        if "是" in line and "否" not in line:
            return True
        if "否" in line and "是" not in line:
            return False
    return None
