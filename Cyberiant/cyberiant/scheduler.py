"""Background scheduler: fires due reminders (spoken + desktop notification)."""
from __future__ import annotations

import threading
import time
from collections.abc import Callable

from .events import EventBus
from .memory import Memory


class Scheduler:
    def __init__(self, memory: Memory, bus: EventBus, notify: Callable[[str, str], None] | None = None,
                 interval: float = 2.0):
        self.memory = memory
        self.bus = bus
        self.notify = notify
        self.interval = interval
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(target=self._run, name="cyberiant-scheduler", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def tick(self, now: float | None = None) -> list[dict]:
        fired = []
        for r in self.memory.due_reminders(now):
            if self.memory.finish_reminder(r["id"]):
                fired.append(r)
                late = (now or time.time()) - r["due"]
                self.bus.emit("reminder", id=r["id"], text=r["text"], late_seconds=late)
                if self.notify:
                    try:
                        self.notify("CYBERIANT reminder", r["text"])
                    except Exception:
                        pass
        return fired

    def _run(self) -> None:
        while not self._stop.wait(self.interval):
            try:
                self.tick()
            except Exception:
                pass
