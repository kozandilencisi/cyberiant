"""Approval broker: one pending approval at a time, answerable by voice, the HUD
buttons or typing y/n in the terminal - whichever comes first."""
from __future__ import annotations

import itertools
import re
import threading
from collections.abc import Callable

from .events import EventBus
from .permissions import ApprovalRequest

_YES = re.compile(r"\b(yes|yeah|yep|yup|sure|go ahead|do it|proceed|affirmative|confirm(ed)?|"
                  r"approved?|ok|okay|absolutely|of course|please do|carry on|y)\b", re.I)
_NO = re.compile(r"\b(no|nope|don'?t|do not|stop|cancel|negative|wait|abort|deny|denied|n)\b", re.I)


_STRONG_YES = re.compile(r"\b(confirm(ed)?|go ahead|yes,? do it|proceed|approved?)\b", re.I)


def parse_yes_no(text: str, strict: bool = False) -> bool | None:
    """strict=True (spoken answers to high-risk requests) needs an explicit phrase such as
    "confirm" or "go ahead"; a stray "ok"/"yeah" from the room does not count."""
    text = (text or "").strip().lower()
    if not text:
        return None
    if strict:
        if _NO.search(text) and not _STRONG_YES.search(text):
            return False
        return True if _STRONG_YES.search(text) and not re.search(r"\b(don'?t|do not|no)\b", text) else None
    no, yes = bool(_NO.search(text)), bool(_YES.search(text))
    if no and not yes:
        return False
    if yes and not no:
        return True
    return None


class ApprovalBroker:
    def __init__(self, bus: EventBus):
        self.bus = bus
        self._ids = itertools.count(1)
        self._lock = threading.Lock()
        self.pending: dict | None = None
        self.hooks: list[Callable[[dict], None]] = []
        self.origin: str | None = None     # channel of the turn being run (set by the console)

    def request(self, req: ApprovalRequest, timeout: float) -> bool:
        event = threading.Event()
        item = {"id": next(self._ids), "req": req, "event": event, "answer": None, "origin": self.origin}
        with self._lock:
            self.pending = item
        self.bus.emit("approval_request", id=item["id"], tool=req.tool, summary=req.summary,
                      risk=req.risk.name)
        for hook in list(self.hooks):
            threading.Thread(target=hook, args=(item,), daemon=True).start()
        answered = event.wait(timeout)
        approved = bool(item["answer"]) if answered else False
        with self._lock:
            if self.pending is item:
                self.pending = None
        self.bus.emit("approval_resolved", id=item["id"], approved=approved,
                      reason="answered" if answered else "timeout")
        return approved

    def answer(self, approved: bool, approval_id: int | None = None) -> bool:
        with self._lock:
            item = self.pending
            if item is None or (approval_id is not None and approval_id != item["id"]):
                return False
            if item["event"].is_set():
                return False
            item["answer"] = bool(approved)
            item["event"].set()
            return True
