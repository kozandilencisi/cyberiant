"""Autonomous learning cycle + status.

Mirrors the brief's DISCOVER -> RETRIEVE -> EXTRACT -> NORMALISE -> VERIFY ->
CLASSIFY -> EMBED -> STORE -> CONNECT -> EVALUATE -> IMPROVE workflow, bounded
per cycle and idempotent (dedup by cve_id / content hash). Designed to run
unattended from the scheduler; if Ollama or NVD is unreachable it logs and
returns cleanly so the next cycle just retries (the old build spammed errors).
"""
from __future__ import annotations

import json
import logging
from datetime import datetime, timezone

from . import config, graph, ollama, research, train
from .paths import HOME, LOG_FILE, LOGS_DIR

STATUS_FILE = HOME / "learning-status.json"


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def _logger() -> logging.Logger:
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    log = logging.getLogger("cyberiant.learning")
    if not log.handlers:
        h = logging.FileHandler(LOG_FILE, encoding="utf-8")
        h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
        log.addHandler(h)
        log.setLevel(logging.INFO)
    return log


def read_status() -> dict:
    try:
        return json.loads(STATUS_FILE.read_text(encoding="utf-8"))
    except Exception:
        return {"cycles_run": 0, "errors_recent": [], "paused": False, "enabled": True}


def _write_status(s: dict) -> None:
    STATUS_FILE.write_text(json.dumps(s, indent=2), encoding="utf-8")


def set_paused(paused: bool) -> dict:
    s = read_status()
    s["paused"] = paused
    _write_status(s)
    return s


def run_cycle(days: int | None = None, max_items: int | None = None) -> dict:
    log = _logger()
    s = read_status()
    if s.get("paused"):
        log.info("learning: paused; skipping cycle")
        return {"skipped": "paused"}

    days = days or 7
    max_items = max_items or int(config.get("research.max_items_per_cycle", 100))
    result: dict = {"when": _now(), "fetched": 0, "cves_new": 0, "cves_seen": 0, "errors": []}

    if not ollama.health():
        msg = "Ollama not reachable; will retry"
        log.warning("learning: " + msg)
        s["errors_recent"] = (s.get("errors_recent", [])[-9:]) + [f"{_now()} {msg}"]
        s["last_cycle_at"] = _now()
        _write_status(s)
        return {**result, "error": msg}

    # DISCOVER + RETRIEVE + EXTRACT/VERIFY/CLASSIFY/EMBED/STORE (dedup inside store_cve)
    try:
        recs = research.fetch_recent(days=days, max_items=max_items)
        result["fetched"] = len(recs)
        for rec in recs:
            try:
                is_new = research.store_cve(rec)
                result["cves_new" if is_new else "cves_seen"] += 1
            except Exception as e:  # noqa: BLE001
                result["errors"].append(str(e))
    except Exception as e:  # noqa: BLE001
        log.warning(f"learning: fetch failed: {e}")
        result["errors"].append(str(e))

    # CONNECT (graph) + IMPROVE (verified dataset)
    try:
        result["graph"] = graph.build()
    except Exception as e:  # noqa: BLE001
        result["errors"].append(f"graph: {e}")
    try:
        result["dataset_examples"] = train.export_dataset()["examples"]
    except Exception as e:  # noqa: BLE001
        result["errors"].append(f"dataset: {e}")

    # EVALUATE / status
    s["cycles_run"] = s.get("cycles_run", 0) + 1
    s["heartbeat"] = _now()
    s["last_cycle_at"] = _now()
    s["enabled"] = True
    s["last_cycle"] = {"fetched": result["fetched"], "cves_new": result["cves_new"],
                       "cves_seen": result["cves_seen"]}
    if result["errors"]:
        s["errors_recent"] = (s.get("errors_recent", [])[-9:]) + [f"{_now()} {result['errors'][0]}"]
    _write_status(s)
    log.info(f"learning cycle {s['cycles_run']}: fetched {result['fetched']}, "
             f"{result['cves_new']} new CVEs, {result['cves_seen']} already known")
    return result
