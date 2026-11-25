"""Filesystem layout for the CYBERIANT brain.

Brain location, in priority order:
  1. the CYBERIANT_HOME env var (explicit override always wins);
  2. a 'brain' folder shipped next to the install (…/CYBERIANT/app ->
     …/CYBERIANT/brain) -- so the bare `cyberiant` command finds the real brain
     even when the env var is missing (stale shells, scripts, scheduled tasks);
  3. ~/.cyberiant (the original default).
Code lives in the project folder; data is deliberately separate so the brain
survives even if the code is reinstalled or moved.
"""
from __future__ import annotations

import os
from pathlib import Path


def _home() -> Path:
    env = os.environ.get("CYBERIANT_HOME")
    if env:
        return Path(env).expanduser()
    # Deployment fallback: a 'brain' sibling of the installed app directory.
    try:
        sibling = Path(__file__).resolve().parents[2] / "brain"
        if (sibling / "db" / "cyberiant.db").exists() or (sibling / "config.toml").exists():
            return sibling
    except Exception:
        pass
    return Path.home() / ".cyberiant"


HOME = _home()
DB_DIR = HOME / "db"
DB_PATH = DB_DIR / "cyberiant.db"        # structured records + FTS5 + sqlite-vec vectors
GRAPH_PATH = DB_DIR / "graph.json"       # NetworkX node-link knowledge graph
EMBED_CACHE_PATH = DB_DIR / "embed_cache.db"  # content-addressed embedding cache (separate file)
INTEL_CACHE = HOME / "intel-cache"       # raw fetched advisories (NVD JSON, etc.)
TRAINING_DIR = HOME / "training"         # verified datasets for optional fine-tuning
LOGS_DIR = HOME / "logs"
BACKUPS_DIR = HOME / "backups"
PLUGINS_DIR = HOME / "plugins"
CONFIG_PATH = HOME / "config.toml"
LOG_FILE = LOGS_DIR / "cyberiant.log"

# Legacy databases from the previous CYBERIANT build (preserved, not overwritten).
LEGACY_DBS = [HOME / "knowledge.db", HOME / "memory.db", HOME / "security.db"]


def ensure_dirs() -> None:
    for d in (HOME, DB_DIR, INTEL_CACHE, TRAINING_DIR, LOGS_DIR, BACKUPS_DIR, PLUGINS_DIR):
        d.mkdir(parents=True, exist_ok=True)
