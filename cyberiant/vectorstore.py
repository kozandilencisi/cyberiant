"""Semantic vector store using sqlite-vec, in the same database as the
structured records. Vectors are keyed by knowledge.id (rowid)."""
from __future__ import annotations

import sqlite3

import sqlite_vec

from . import db


def vconnect() -> sqlite3.Connection:
    """A normal brain connection with the sqlite-vec extension loaded."""
    conn = db.connect()
    conn.enable_load_extension(True)
    sqlite_vec.load(conn)
    conn.enable_load_extension(False)
    return conn


def _serialize(vec) -> bytes:
    return sqlite_vec.serialize_float32(list(vec))


def ensure_table(conn: sqlite3.Connection, dim: int) -> None:
    conn.execute(f"CREATE VIRTUAL TABLE IF NOT EXISTS vec_knowledge USING vec0(embedding float[{dim}])")
    conn.execute("INSERT OR IGNORE INTO meta(key, value) VALUES ('vec_dim', ?)", (str(dim),))
    conn.commit()


def stored_dim(conn: sqlite3.Connection) -> int | None:
    row = conn.execute("SELECT value FROM meta WHERE key='vec_dim'").fetchone()
    return int(row[0]) if row else None


def add(conn: sqlite3.Connection, knowledge_id: int, vec) -> None:
    conn.execute(
        "INSERT OR REPLACE INTO vec_knowledge(rowid, embedding) VALUES (?, ?)",
        (knowledge_id, _serialize(vec)),
    )


def search(conn: sqlite3.Connection, query_vec, k: int = 10) -> list[tuple[int, float]]:
    try:
        cur = conn.execute(
            "SELECT rowid, distance FROM vec_knowledge "
            "WHERE embedding MATCH ? AND k = ? ORDER BY distance",
            (_serialize(query_vec), k),
        )
        return [(int(r[0]), float(r[1])) for r in cur.fetchall()]
    except sqlite3.OperationalError:
        return []  # table not created yet (nothing ingested)
