"""Structured long-term memory (SQLite) with full-text search.

Semantic vectors (sqlite-vec) and the knowledge graph (NetworkX) are layered on
top in their own modules, but all share this one database file.

The previous build crashed with 'database is locked' under the concurrent
learning thread. The fix here is deliberate: WAL journaling + a 30s busy_timeout
on every connection, so writers wait instead of erroring.
"""
from __future__ import annotations

import hashlib
import sqlite3
import uuid as _uuid
from datetime import datetime, timezone

from .paths import DB_PATH, ensure_dirs

SCHEMA_VERSION = 1


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def new_uuid() -> str:
    return str(_uuid.uuid4())


def content_hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def connect() -> sqlite3.Connection:
    ensure_dirs()
    conn = sqlite3.connect(DB_PATH, timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA busy_timeout=30000")   # <-- fixes the old 'database is locked'
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);

CREATE TABLE IF NOT EXISTS sources (
  id INTEGER PRIMARY KEY,
  name TEXT, url TEXT, kind TEXT,
  trust INTEGER DEFAULT 2,                      -- 0..3 source reliability
  created TEXT, updated TEXT
);

CREATE TABLE IF NOT EXISTS knowledge (
  id INTEGER PRIMARY KEY,
  uuid TEXT UNIQUE,
  title TEXT,
  content TEXT NOT NULL,
  category TEXT,                                 -- php|mysql|kali|network|linux|redteam|blueteam|vuln|general
  source_id INTEGER REFERENCES sources(id),
  source_ref TEXT,                              -- url / file path / citation
  confidence REAL DEFAULT 0.5,
  verification_status TEXT DEFAULT 'unverified', -- unverified|verified|disputed|outdated
  hash TEXT,                                    -- dedupe key
  tokens INTEGER,
  created TEXT, updated TEXT
);
CREATE INDEX IF NOT EXISTS idx_knowledge_cat  ON knowledge(category);
CREATE INDEX IF NOT EXISTS idx_knowledge_hash ON knowledge(hash);

CREATE VIRTUAL TABLE IF NOT EXISTS knowledge_fts USING fts5(
  title, content, category, content='knowledge', content_rowid='id'
);
CREATE TRIGGER IF NOT EXISTS knowledge_ai AFTER INSERT ON knowledge BEGIN
  INSERT INTO knowledge_fts(rowid, title, content, category)
  VALUES (new.id, new.title, new.content, new.category);
END;
CREATE TRIGGER IF NOT EXISTS knowledge_ad AFTER DELETE ON knowledge BEGIN
  INSERT INTO knowledge_fts(knowledge_fts, rowid, title, content, category)
  VALUES ('delete', old.id, old.title, old.content, old.category);
END;
CREATE TRIGGER IF NOT EXISTS knowledge_au AFTER UPDATE ON knowledge BEGIN
  INSERT INTO knowledge_fts(knowledge_fts, rowid, title, content, category)
  VALUES ('delete', old.id, old.title, old.content, old.category);
  INSERT INTO knowledge_fts(rowid, title, content, category)
  VALUES (new.id, new.title, new.content, new.category);
END;

CREATE TABLE IF NOT EXISTS cve (
  cve_id TEXT PRIMARY KEY,
  name TEXT, description TEXT,
  products TEXT, versions TEXT,
  cvss REAL, severity TEXT, attack_vector TEXT,
  exploitation TEXT, root_cause TEXT,
  exploit_available INTEGER DEFAULT 0,
  detection TEXT, mitigation TEXT, refs TEXT,
  published TEXT, last_modified TEXT,
  source TEXT, verification_status TEXT DEFAULT 'unverified',
  raw_json TEXT, created TEXT, updated TEXT
);

CREATE TABLE IF NOT EXISTS investigations (
  id INTEGER PRIMARY KEY,
  uuid TEXT UNIQUE,
  date TEXT, objective TEXT, target TEXT,
  tools TEXT, commands TEXT, results TEXT,
  vulnerabilities TEXT, false_positives TEXT,
  solutions TEXT, lessons TEXT, related TEXT,
  status TEXT DEFAULT 'open',
  created TEXT, updated TEXT
);

CREATE TABLE IF NOT EXISTS feedback (
  id INTEGER PRIMARY KEY,
  query TEXT, answer_ref TEXT,
  rating TEXT,                                   -- correct|incorrect|incomplete|outdated|useful|needs_research
  note TEXT, created TEXT
);

-- Bookkeeping for the semantic (sqlite-vec) layer; the float vectors live in a
-- vec0 virtual table created by vectorstore.py.
CREATE TABLE IF NOT EXISTS chunk_vectors (
  knowledge_id INTEGER PRIMARY KEY REFERENCES knowledge(id) ON DELETE CASCADE,
  dim INTEGER, model TEXT, created TEXT
);
"""


def init_db() -> None:
    conn = connect()
    try:
        conn.executescript(SCHEMA)
        row = conn.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()
        if row is None:
            conn.execute("INSERT INTO meta(key, value) VALUES ('schema_version', ?)", (str(SCHEMA_VERSION),))
            conn.execute("INSERT OR IGNORE INTO meta(key, value) VALUES ('created', ?)", (now_iso(),))
        # migrations
        cols = [r[1] for r in conn.execute("PRAGMA table_info(knowledge)")]
        if "feedback_boost" not in cols:
            conn.execute("ALTER TABLE knowledge ADD COLUMN feedback_boost REAL DEFAULT 0")
        conn.commit()
    finally:
        conn.close()


def stats() -> dict:
    conn = connect()
    try:
        def count(table: str) -> int:
            try:
                return conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            except Exception:
                return 0
        return {
            "knowledge": count("knowledge"),
            "cve": count("cve"),
            "investigations": count("investigations"),
            "feedback": count("feedback"),
            "sources": count("sources"),
        }
    finally:
        conn.close()
