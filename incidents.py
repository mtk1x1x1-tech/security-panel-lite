#!/usr/bin/env python3
"""
Security Panel Lite — 事件管理引擎
功能：
- 告警聚合開案（來自情資/服務監控/資產告警）
- 狀態機：new → acknowledged → investigating → resolved → closed
- 延後/結案/重開
- LLM 審核（選用）
- Timeline 留痕
"""

import json
import logging
import os
import threading
import time
import uuid
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from pathlib import Path

from config import DATA_DIR, INCIDENTS_FILE, ALERTS_FILE, SYNC_STAMP_FILE, REVIEW_CACHE_FILE
from utils import atomic_write_json, cleanup_old_files, cvss_severity
from bg_module import JsonCache
from nvd_cache import nvd_get

_logger = logging.getLogger("incidents")

# 事件狀態機
VALID_STATUSES = ["new", "acknowledged", "investigating", "resolved", "closed"]
STATUS_TRANSITIONS = {
    "new": ["acknowledged", "investigating", "closed"],
    "acknowledged": ["investigating", "resolved", "new"],
    "investigating": ["resolved", "acknowledged", "new"],
    "resolved": ["closed", "investigating"],
    "closed": ["new"],  # 重開
}

# 嚴重度對應
SEVERITY_MAP = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}


class IncidentManager:
    """事件管理引擎"""

    def __init__(self):
        self.incidents_cache = JsonCache(str(INCIDENTS_FILE), ttl_hours=1)
        self.review_cache = JsonCache(str(REVIEW_CACHE_FILE), ttl_hours=24)
        self._lock = threading.Lock()
        self._ensure_files()

    def _ensure_files(self):
        """確保資料檔存在"""
        for f in [INCIDENTS_FILE, ALERTS_FILE, SYNC_STAMP_FILE, REVIEW_CACHE_FILE]:
            if not f.exists():
                if f.suffix == ".json":
                    atomic_write_json(f, {} if f != INCIDENTS_FILE else {"incidents": [], "meta": {}})
                else:
                    f.write_text("", encoding="utf-8")

    # ── 公開 API ──

    def list_incidents(self, status=None, severity=None, limit=50, offset=0):
        """列出事件"""
        data = self._load_incidents()
        incidents = data.get("incidents", [])

        # 篩選
        if status:
            incidents = [i for i in incidents if i.get("status") == status]
        if severity:
            incidents = [i for i in incidents if i.get("severity") == severity]

        # 排序：新 → 舊（依 created_at）
        incidents.sort(key=lambda x: x.get("created_at", ""), reverse=True)

        total = len(incidents)
        items = incidents[offset:offset + limit]

        return {
            "total": total,
            "limit": limit,
            "offset": offset,
            "items": items,
        }

    def get_stats(self):
        """事件統計"""
        data = self._load_incidents()
        incidents = data.get("incidents", [])

        by_status = defaultdict(int)
        by_severity = defaultdict(int)
        overdue = 0
        now = datetime.now(UTC)

        for inc in incidents:
            by_status[inc.get("status", "new")] += 1
            by_severity[inc.get("severity", "low")] += 1
            # 逾期：snooze_until 已過且非 closed
            snooze = inc.get("snooze_until")
            if snooze and inc.get("status") != "closed":
                try:
                    if datetime.fromisoformat(snooze.replace("Z", "+00:00")) < now:
                        overdue += 1
                except Exception:
                    pass

        return {
            "total": len(incidents),
            "by_status": dict(by_status),
            "by_severity": dict(by_severity),
            "overdue": overdue,
        }

    def get_detail(self, incident_id):
        """取得事件詳情"""
        data = self._load_incidents()
        for inc in data.get("incidents", []):
            if inc.get("id") == incident_id:
                # 附加 CVE 詳細資訊
                if inc.get("cve_id"):
                    inc["cve_detail"] = nvd_get(inc["cve_id"])
                return inc
        return {"error": "找不到事件"}

    def get_timeline(self, incident_id):
        """取得事件時間軸"""
        data = self._load_incidents()
        for inc in data.get("incidents", []):
            if inc.get("id") == incident_id:
                return {"incident_id": incident_id, "timeline": inc.get("timeline", [])}
        return {"error": "找不到事件"}

    def create_incident(self, payload):
        """建立事件"""
        required = ["title", "source"]
        for r in required:
            if not payload.get(r):
                return {"success": False, "error": f"缺少必要欄位: {r}"}

        incident = {
            "id": str(uuid.uuid4())[:8],
            "title": payload["title"],
            "description": payload.get("description", ""),
            "source": payload["source"],  # security_monitor / service_monitor / asset_alert / manual
            "source_ref": payload.get("source_ref", ""),  # 原始告警 ID/URL
            "cve_id": payload.get("cve_id", "").upper() if payload.get("cve_id") else "",
            "severity": payload.get("severity", "medium"),
            "status": "new",
            "assignee": payload.get("assignee", ""),
            "tags": payload.get("tags", []),
            "created_at": datetime.now(UTC).isoformat(),
            "updated_at": datetime.now(UTC).isoformat(),
            "acknowledged_at": None,
            "resolved_at": None,
            "closed_at": None,
            "snooze_until": None,
            "resolution": "",
            "timeline": [{
                "timestamp": datetime.now(UTC).isoformat(),
                "action": "created",
                "actor": "system",
                "detail": f"自動開案來源: {payload['source']}",
            }],
            "notes": [],
        }

        # 自動加入 NVD 資訊
        if incident["cve_id"]:
            cve_data = nvd_get(incident["cve_id"])
            if cve_data and not cve_data.get("error"):
                incident["cve_detail"] = cve_data
                if not incident["description"]:
                    incident["description"] = cve_data.get("description", "")

        with self._lock:
            data = self._load_incidents()
            data["incidents"].insert(0, incident)  # 新的在前
            data["meta"]["last_updated"] = datetime.now(UTC).isoformat()
            atomic_write_json(INCIDENTS_FILE, data)

        _logger.info("建立事件: %s - %s", incident["id"], incident["title"])
        return {"success": True, "incident": incident}

    def update_incident(self, incident_id, payload):
        """更新事件"""
        with self._lock:
            data = self._load_incidents()
            for inc in data["incidents"]:
                if inc["id"] == incident_id:
                    old_status = inc["status"]
                    # 允許更新的欄位
                    allowed = ["title", "description", "severity", "assignee", "tags", "resolution"]
                    for k in allowed:
                        if k in payload:
                            inc[k] = payload[k]

                    # 狀態變更記錄
                    if "status" in payload and payload["status"] != old_status:
                        if self._valid_transition(old_status, payload["status"]):
                            inc["status"] = payload["status"]
                            self._record_timeline(inc, "status_change", f"{old_status} → {payload['status']}")
                            self._update_status_timestamps(inc, payload["status"])
                        else:
                            return {"success": False, "error": f"無效狀態轉換: {old_status} → {payload['status']}"}

                    inc["updated_at"] = datetime.now(UTC).isoformat()
                    atomic_write_json(INCIDENTS_FILE, data)
                    return {"success": True, "incident": inc}

            return {"success": False, "error": "找不到事件"}

    def acknowledge(self, incident_id):
        """確認事件"""
        return self.update_incident(incident_id, {"status": "acknowledged"})

    def snooze(self, incident_id, hours=24):
        """延後事件"""
        with self._lock:
            data = self._load_incidents()
            for inc in data["incidents"]:
                if inc["id"] == incident_id:
                    snooze_until = datetime.now(UTC) + timedelta(hours=hours)
                    inc["snooze_until"] = snooze_until.isoformat()
                    inc["updated_at"] = datetime.now(UTC).isoformat()
                    self._record_timeline(inc, "snoozed", f"延後 {hours} 小時")
                    atomic_write_json(INCIDENTS_FILE, data)
                    return {"success": True, "incident": inc}
            return {"success": False, "error": "找不到事件"}

    def close(self, incident_id, resolution=""):
        """結案事件"""
        return self.update_incident(incident_id, {"status": "closed", "resolution": resolution})

    def reopen(self, incident_id):
        """重開事件"""
        return self.update_incident(incident_id, {"status": "new"})

    def add_note(self, incident_id, note):
        """新增備註"""
        with self._lock:
            data = self._load_incidents()
            for inc in data["incidents"]:
                if inc["id"] == incident_id:
                    note_entry = {
                        "id": str(uuid.uuid4())[:8],
                        "timestamp": datetime.now(UTC).isoformat(),
                        "content": note,
                    }
                    inc.setdefault("notes", []).append(note_entry)
                    self._record_timeline(inc, "note_added", note[:100])
                    inc["updated_at"] = datetime.now(UTC).isoformat()
                    atomic_write_json(INCIDENTS_FILE, data)
                    return {"success": True, "note": note_entry}
            return {"success": False, "error": "找不到事件"}

    def sync_from_sources(self):
        """從各來源同步告警並自動開案"""
        _logger.info("同步外部告警來源...")
        new_count = 0

        # 1. 從 asset_alerts.json 同步
        new_count += self._sync_asset_alerts()

        # 2. 從情資高優先級項目同步（可選，避免噪音）
        # new_count += self._sync_security_alerts()

        _logger.info("同步完成，新增 %d 筆事件", new_count)
        return {"synced": new_count}

    # ── 內部方法 ──

    def _load_incidents(self):
        """載入事件資料"""
        if not INCIDENTS_FILE.exists():
            return {"incidents": [], "meta": {}}
        try:
            with open(INCIDENTS_FILE, encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, dict):
                return {"incidents": [], "meta": {}}
            data.setdefault("incidents", [])
            data.setdefault("meta", {})
            return data
        except Exception:
            return {"incidents": [], "meta": {}}

    def _valid_transition(self, from_status, to_status):
        """驗證狀態轉換"""
        return to_status in STATUS_TRANSITIONS.get(from_status, [])

    def _record_timeline(self, incident, action, detail, actor="system"):
        """記錄時間軸"""
        incident.setdefault("timeline", []).append({
            "timestamp": datetime.now(UTC).isoformat(),
            "action": action,
            "actor": actor,
            "detail": detail,
        })

    def _update_status_timestamps(self, incident, new_status):
        """更新狀態時間戳"""
        now = datetime.now(UTC).isoformat()
        if new_status == "acknowledged":
            incident["acknowledged_at"] = now
        elif new_status == "resolved":
            incident["resolved_at"] = now
        elif new_status == "closed":
            incident["closed_at"] = now

    # ── LLM 開案審核（搬自完整版 incidents.py 的閘門邏輯） ──────────

    LLM_REVIEW_TTL = 7 * 86400  # 同一組告警 7 天內不重複問
    MAX_LLM_REVIEWS_PER_SYNC = 10  # 單次同步最多呼叫次數（避免拖慢背景工作）

    def _llm_gate_enabled(self):
        """LLM 開案審核是否啟用（需 LLM 可用且後台勾選）"""
        try:
            import llm_config

            return bool(llm_config.is_available() and llm_config.flag("incident_open_llm_review"))
        except Exception:
            return False

    def _llm_review_alert(self, alert):
        """請 LLM 判斷這筆告警是否為資產的真實風險 → True / False / None"""
        try:
            import llm_config
        except Exception:
            return None

        title = alert.get("title") or alert.get("intel_title") or ""
        source = alert.get("source") or alert.get("intel_source") or ""
        cve = (alert.get("cve_id") or "").upper()
        host = alert.get("asset_hostname") or "未提供"
        app_name = alert.get("app_name") or ""
        app_version = alert.get("app_version") or ""
        tech = (app_name + (" " + app_version if app_version else "")).strip() or "未提供"
        desc = (alert.get("description") or "")[:300]

        prompt = (
            "資產告警開案前請確認：這則情資是否真的影響所列資產上的技術。\n\n"
            f"【情資】\n標題：{title}\n來源：{source}\nCVE：{cve or '無'}\n描述：{desc}\n\n"
            f"【資產】{host}\n【命中技術】{tech}\n\n"
            "判斷原則：\n"
            "1. 漏洞／威脅本身必須就是命中的技術；情資僅「提及」該技術不算。\n"
            "2. 惡意軟體／攻擊的目標環境需與資產一致。\n"
            "3. 版本範圍需可能涵蓋資產版本。\n"
            "請在最後一行只回答 yes 或 no。"
        )
        return llm_config.yes_no(
            prompt,
            system="你是一位資安威脅分析師，負責審核告警是否為資產的真實風險。",
            timeout=45,
        )

    def _review_cache_load(self):
        data, _ = self.review_cache.load()
        return data if isinstance(data, dict) else {}

    def _llm_gate(self, alert, alert_id, cache, budget):
        """回傳 (是否開案, 快取是否有變更)

        - 未啟用或 LLM 不可用 → 直接通過（僅規則判斷）
        - 有 7 天內快取 → 直接採用
        - LLM 無回應或額度用完 → 本輪不開案（同步時間戳不更新，下輪重試）
        """
        if not self._llm_gate_enabled():
            return True, False

        key = alert_id or "{0}|{1}|{2}".format(
            alert.get("asset_hostname", ""), alert.get("cve_id", ""), str(alert.get("title", ""))[:60]
        )
        entry = cache.get(key) or {}
        if entry.get("verdict") is not None and (time.time() - (entry.get("ts") or 0)) < self.LLM_REVIEW_TTL:
            return bool(entry["verdict"]), False

        if budget.get("left", 0) <= 0:
            _logger.warning("LLM 開案審核額度用完，本輪先不開案（下輪同步續審）")
            return False, False

        budget["left"] -= 1
        verdict = self._llm_review_alert(alert)
        if verdict is None:
            _logger.warning("LLM 開案審核無回應，本輪先不開案（下輪同步重試）：%s", key)
            return False, False

        cache[key] = {"verdict": bool(verdict), "ts": time.time()}
        return bool(verdict), True

    def _sync_asset_alerts(self):
        """同步資產告警"""
        if not ALERTS_FILE.exists():
            return 0

        try:
            with open(ALERTS_FILE, encoding="utf-8") as f:
                alerts = json.load(f)
        except Exception:
            return 0

        if not isinstance(alerts, list):
            return 0

        # 讀取最後同步時間戳
        last_sync = 0
        if SYNC_STAMP_FILE.exists():
            try:
                last_sync = float(SYNC_STAMP_FILE.read_text().strip() or 0)
            except Exception:
                pass

        # 載入現有事件（建立 source_ref 索引）
        data = self._load_incidents()
        existing_refs = {inc.get("source_ref") for inc in data["incidents"] if inc.get("source_ref")}

        new_count = 0
        review_cache = self._review_cache_load()
        review_budget = {"left": self.MAX_LLM_REVIEWS_PER_SYNC}
        review_changed = False

        for alert in alerts:
            if not isinstance(alert, dict):
                continue

            # 檢查是否已同步
            alert_id = alert.get("id") or alert.get("alert_id")
            if alert_id and alert_id in existing_refs:
                continue

            # 檢查時間戳
            alert_time = alert.get("detected_at") or alert.get("created_at") or ""
            try:
                if alert_time:
                    alert_ts = datetime.fromisoformat(alert_time.replace("Z", "+00:00")).timestamp()
                    if alert_ts <= last_sync:
                        continue
            except Exception:
                pass

            # LLM 開案審核（規則通過後的最後一道確認；未啟用時直接放行）
            opened, changed = self._llm_gate(alert, alert_id, review_cache, review_budget)
            review_changed = review_changed or changed
            if not opened:
                continue

            # 判斷嚴重度
            severity = alert.get("severity", "medium").lower()
            if severity not in SEVERITY_MAP:
                severity = "medium"

            # 建立事件
            title = f"[{alert.get('asset_hostname', 'unknown')}] {alert.get('title', '資產告警')}"
            if alert.get("cve_id"):
                title += f" ({alert['cve_id'].upper()})"

            incident = {
                "id": str(uuid.uuid4())[:8],
                "title": title,
                "description": alert.get("description", ""),
                "source": "asset_alert",
                "source_ref": alert_id or f"asset_{uuid.uuid4().hex[:8]}",
                "cve_id": alert.get("cve_id", "").upper() if alert.get("cve_id") else "",
                "severity": severity,
                "status": "new",
                "assignee": "",
                "tags": alert.get("tags", []),
                "created_at": datetime.now(UTC).isoformat(),
                "updated_at": datetime.now(UTC).isoformat(),
                "acknowledged_at": None,
                "resolved_at": None,
                "closed_at": None,
                "snooze_until": None,
                "resolution": "",
                "timeline": [{
                    "timestamp": datetime.now(UTC).isoformat(),
                    "action": "created",
                    "actor": "system",
                    "detail": f"自動同步自資產告警: {alert.get('asset_hostname', 'unknown')}",
                }],
                "notes": [],
            }

            data["incidents"].insert(0, incident)
            new_count += 1

        if review_changed:
            self.review_cache.save(review_cache)

        if new_count > 0:
            data["meta"]["last_updated"] = datetime.now(UTC).isoformat()
            atomic_write_json(INCIDENTS_FILE, data)
            # 更新同步時間戳
            SYNC_STAMP_FILE.write_text(str(time.time()), encoding="utf-8")

        return new_count

    # 可選：從情資同步（預設關閉，避免噪音）
    def _sync_security_alerts(self):
        """同步情資高優先級告警（可由設定啟用）"""
        # 預設不啟用，避免產生過多事件
        return 0


if __name__ == "__main__":
    import time
    logging.basicConfig(level=logging.INFO)
    mgr = IncidentManager()
    mgr.sync_from_sources()