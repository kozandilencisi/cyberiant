"""Tiny thread-safe publish/subscribe bus used by the agent, voice loop and UIs."""
from __future__ import annotations

import threading
import time
from collections.abc import Callable
from typing import Any

Handler = Callable[[str, dict], None]


class EventBus:
    def __init__(self) -> None:
        self._subs: list[Handler] = []
        self._lock = threading.Lock()

    def subscribe(self, handler: Handler) -> Callable[[], None]:
        with self._lock:
            self._subs.append(handler)

        def unsubscribe() -> None:
            with self._lock:
                if handler in self._subs:
                    self._subs.remove(handler)
        return unsubscribe

    def emit(self, kind: str, **data: Any) -> None:
        data.setdefault("ts", time.time())
        with self._lock:
            subs = list(self._subs)
        for handler in subs:
            try:
                handler(kind, data)
            except Exception:  # a broken UI must never break the agent
                pass
