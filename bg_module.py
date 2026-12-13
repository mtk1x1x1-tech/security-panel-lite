#!/usr/bin/env python3
"""
共用快取 + 背景更新 — 消除各模組重複的 cache/refresh boilerplate

用法：
    from bg_module import JsonCache, RefreshGuard

    cache = JsonCache(DATA_FILE, ttl_hours=cfg_int)
    guard = RefreshGuard()

    def build():
        ...     # 產生資料 dict
        return data

    guard.trigger(builder=build, saver=cache.save)   # 非阻塞背景更新
    guard.status()                                     # {"running": bool}
"""

import json
import logging
import os
import threading
from collections.abc import Callable
from datetime import datetime, timedelta

from utils import atomic_write_json

_logger = logging.getLogger("bg_module")


class JsonCache:
    """JSON 快取（原子寫入 + 檔案 mtime 判斷是否過期）。"""

    def __init__(self, path: str, ttl_hours: int = 6) -> None:
        self.path = path
        self.ttl_hours = max(1, int(ttl_hours))

    def load(self, ttl_hours: int | None = None) -> tuple[object | None, bool]:
        """回傳 (data, stale)。無檔或損毀時 (None, True)。

        ttl_hours: 選擇性覆寫本次的過期時數（例如 vuln_tracker 依 fetch_interval 判斷）。
        """
        if not os.path.exists(self.path):
            return None, True
        try:
            with open(self.path, encoding="utf-8") as f:
                data = json.load(f)
            mtime = os.path.getmtime(self.path)
            hours = self.ttl_hours if ttl_hours is None else max(1, int(ttl_hours))
            stale = datetime.now() >= datetime.fromtimestamp(mtime) + timedelta(hours=hours)
            return data, stale
        except Exception:
            return None, True

    def save(self, data: object) -> None:
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        atomic_write_json(self.path, data)

    def invalidate(self) -> None:
        try:
            if os.path.exists(self.path):
                os.remove(self.path)
        except OSError:
            pass


class RefreshGuard:
    """背景更新守衛：避免重疊執行，提供執行狀態查詢。"""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._running = False

    @property
    def running(self) -> bool:
        return self._running

    def status(self) -> dict:
        return {"running": self._running}

    def trigger(
        self,
        builder: Callable[[], object | None],
        saver: Callable[[object], None] | None = None,
        log_name: str = "",
        on_done: Callable[[object | None], None] | None = None,
    ) -> dict:
        """非阻塞觸發背景更新。builder() 產出資料，saver(data) 持久化。

        若已在執行，直接回傳表示狀態，不重複啟動。
        """
        with self._lock:
            if self._running:
                return {"running": True, "message": "已在背景更新中"}
            self._running = True

        def _bg():
            try:
                data = builder()
                if data is not None and saver:
                    saver(data)
                if log_name:
                    _logger.info("[%s] 背景更新完成", log_name)
                if on_done:
                    on_done(data)
            except Exception:
                _logger.exception("[%s] 背景更新失敗", log_name or "bg_module")
            finally:
                with self._lock:
                    self._running = False

        threading.Thread(target=_bg, daemon=True).start()
        return {"running": True, "message": "背景更新已啟動"}
