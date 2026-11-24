"""Content-addressed embedding cache.

Memoises embedding vectors keyed by SHA-256(model + text), so re-embedding an
identical text — a repeated query, a re-queried research topic, a re-ingested
document — is a cheap local lookup instead of a round-trip to Ollama.

Design guarantees:
* Lives in its OWN SQLite file (db/embed_cache.db), never the brain DB, so it can
  be written concurrently with a running ingestion without ever locking
  cyberiant.db.
* WAL + busy_timeout so multiple processes (background ingestion + a console
  query) can share it safely.
* Every operation is best-effort: on ANY error it returns None / does nothing,
  and the caller simply computes the embedding normally. The cache can make the
  tool faster; it can never make it wrong or break it.
"""
from __future__ import annotations

import hashlib
import sqlite3
import struct
import threading

from .paths import DB_DIR, EMBED_CACHE_PATH

_LOCK = threading.Lock()
_CONN: sqlite3.Connection | None = None
_FAILED = False  # once connecting fails, stop retrying for this process


def _key(model: str, text: str) -> str:
    h = hashlib.sha256()
    h.update(model.encode("utf-8", "replace"))
    h.update(b"\x00")
    h.update(text.encode("utf-8", "replace"))
    return h.hexdigest()


def _connect() -> sqlite3.Connection | None:
    global _CONN, _FAILED
    if _CONN is not None:
        return _CONN
    if _FAILED:
        return None
    try:
        DB_DIR.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(EMBED_CACHE_PATH), timeout=10.0, check_same_thread=False)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA busy_timeout=10000")
        conn.execute("CREATE TABLE IF NOT EXISTS embed_cache (key TEXT PRIMARY KEY, vec BLOB)")
        conn.commit()
        _CONN = conn
    except Exception:
        _FAILED = True
        _CONN = None
    return _CONN


def get(model: str, text: str) -> list[float] | None:
    """Return the cached vector for (model, text), or None on miss / any error."""
    conn = _connect()
    if conn is None:
        return None
    try:
        with _LOCK:
            row = conn.execute("SELECT vec FROM embed_cache WHERE key=?",
                               (_key(model, text),)).fetchone()
        if not row or not row[0]:
            return None
        blob = row[0]
        n = len(blob) // 4
        if n == 0:
            return None
        return list(struct.unpack(f"<{n}f", blob))
    except Exception:
        return None


def put(model: str, text: str, vec: list[float]) -> None:
    """Store a vector for (model, text). Silent no-op on any error."""
    conn = _connect()
    if conn is None or not vec:
        return
    try:
        blob = struct.pack(f"<{len(vec)}f", *(float(x) for x in vec))
        with _LOCK:
            conn.execute("INSERT OR REPLACE INTO embed_cache(key, vec) VALUES(?, ?)",
                         (_key(model, text), blob))
            conn.commit()
    except Exception:
        pass


def stats() -> dict:
    conn = _connect()
    if conn is None:
        return {"entries": 0, "available": False}
    try:
        n = conn.execute("SELECT COUNT(*) FROM embed_cache").fetchone()[0]
        return {"entries": int(n), "available": True}
    except Exception:
        return {"entries": 0, "available": False}
