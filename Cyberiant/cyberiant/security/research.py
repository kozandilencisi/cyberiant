"""Continuous cybersecurity research: a background loop that periodically refreshes the
threat-intelligence feeds and indexes new intel and CVEs into the knowledge base, so CYBERIANT
stays current without you running "learn now" by hand.

Design notes:
- It builds its OWN knowledge/threat/intel objects from config (separate SQLite connections,
  with a busy-timeout) so it never touches the shared tool/turn state or flips the session
  into security mode.
- Each cycle is **enqueued onto the agent's background worker**, which already waits for any
  live turn to finish (``agent.busy``), so research never competes with you for the GPU.
- It is resource-aware (a CVE cap per cycle) and fetches only reputable RSS/Atom feeds and
  NVD, SSRF-guarded, as untrusted text — exactly like the manual ``learn now``.
- Off by default; it makes outbound requests, so it is opt-in (``cyberiant research on``).
"""
from __future__ import annotations

import threading
import time
from collections.abc import Callable
from pathlib import Path

from ..logs import log

_INSTALL_DIR = Path(__file__).resolve().parents[2]


class ResearchScheduler:
    def __init__(self, cfg, llm, bus, enqueue: Callable[[Callable[[], None]], None]):
        self.cfg = cfg
        self.llm = llm
        self.bus = bus
        self._enqueue = enqueue                 # agent._jobs.put: runs the job when not busy
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._objs = None
        self._lock = threading.Lock()
        self._next_due = 0.0
        self.last: dict | None = None
        self.running = False

    # ------------------------------------------------------------------ objects
    def _objects(self):
        if self._objs is None:
            from .intel import Intel
            from .knowledge import KnowledgeBase
            from .threatintel import ThreatIntel
            self.cfg.ensure_dirs()
            kb = KnowledgeBase(self.cfg.knowledge_db, llm=self.llm,
                               embed_model=self.cfg.get("llm.embed_model", "nomic-embed-text"),
                               embed_on_cpu=bool(self.cfg.get("llm.embed_on_cpu", True)))
            threat = ThreatIntel(self.cfg.security_db, self.cfg.threat_feeds_path)
            intel = Intel(self.cfg.home / "intel-cache")
            self._objs = (kb, threat, intel)
        return self._objs

    # ------------------------------------------------------------------ one cycle
    def run_cycle(self) -> dict:
        """Run one research cycle (called on the agent's background worker)."""
        with self._lock:                        # never overlap two cycles
            if self.running:
                return {"skipped": "a research cycle is already running"}
            self.running = True
        try:
            from .learn import learn_cycle
            from .seed import seed_knowledge
            kb, threat, intel = self._objects()
            seeded = 0
            if kb.stats()["chunks"] == 0:       # first ever: load the curated pack too
                seeded = seed_knowledge(kb, _INSTALL_DIR).get("curated_added", 0)
            res = learn_cycle(kb, threat, intel,
                              max_cves=int(self.cfg.get("research.max_cves", 15)))
            res["seeded"] = seeded
            res["when"] = time.strftime("%Y-%m-%d %H:%M")
            self.last = res
            self.bus.emit("notice", text=(
                f"Research: {res.get('new_intel_items', 0)} new items, "
                f"{res.get('cves_indexed', 0)} CVEs indexed; "
                f"knowledge base {res.get('knowledge_chunks', 0)} passages."))
            log.info("research cycle: %s", res)
            return res
        except Exception as exc:
            log.warning("research cycle failed: %s", exc)
            self.bus.emit("notice", text=f"Research cycle error: {str(exc)[:120]}")
            return {"error": str(exc)}
        finally:
            with self._lock:
                self.running = False

    # ------------------------------------------------------------------ scheduling
    def _schedule_next(self) -> None:
        hrs = float(self.cfg.get("research.interval_hours", 6) or 6)
        self._next_due = time.time() + max(0.1, hrs) * 3600

    def _loop(self) -> None:
        while not self._stop.wait(30):          # coarse 30s granularity
            if not self.cfg.get("research.enabled", False):
                continue
            if time.time() >= self._next_due:
                self._schedule_next()
                self._enqueue(self.run_cycle)

    def start(self) -> None:
        """Start the ticker thread (it does nothing until research.enabled is true, so it is
        safe to start always — toggling `research on` then takes effect live)."""
        if self._thread and self._thread.is_alive():
            return
        self._next_due = time.time() + float(self.cfg.get("research.first_delay_seconds", 120) or 120)
        self._thread = threading.Thread(target=self._loop, name="cyberiant-research", daemon=True)
        self._thread.start()

    def run_now(self) -> None:
        """Queue a cycle to run as soon as the agent is free."""
        self._enqueue(self.run_cycle)

    def stop(self) -> None:
        self._stop.set()

    def status(self) -> dict:
        enabled = bool(self.cfg.get("research.enabled", False))
        nxt = None
        if self._thread and self._thread.is_alive() and enabled:
            nxt = max(0, round(self._next_due - time.time()))
        return {"enabled": enabled,
                "interval_hours": self.cfg.get("research.interval_hours", 6),
                "running_now": self.running,
                "next_cycle_in_seconds": nxt,
                "last_cycle": self.last}
