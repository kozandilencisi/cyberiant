"""Persistent, cross-investigation entity graph.

Durable canonical entities — hosts/IPs, domains, URLs, CVEs, ATT&CK techniques,
emails, file hashes — that accumulate ACROSS engagements, with "anchor" links from
investigation fact/finding nodes to them. A fact learned about host X in one
engagement is then available in the next, so CYBERIANT's knowledge compounds
instead of being siloed per case.

Lives in the brain SQLite DB in its own tables, separate from the per-engagement
exploration graph (investigation.py) and the knowledge graph.json.
"""
from __future__ import annotations

import json
import re

from . import db, investigation
from .db import now_iso

_SCHEMA = """
CREATE TABLE IF NOT EXISTS entities (
    id INTEGER PRIMARY KEY, kind TEXT NOT NULL, name TEXT NOT NULL,
    attrs TEXT, first_seen TEXT, last_seen TEXT,
    UNIQUE(kind, name)
);
CREATE INDEX IF NOT EXISTS ix_entities_kind ON entities(kind);
CREATE TABLE IF NOT EXISTS entity_links (
    id INTEGER PRIMARY KEY, entity_id INTEGER NOT NULL,
    engagement_id INTEGER, node_id INTEGER, rel TEXT DEFAULT 'mentions',
    created_at TEXT, UNIQUE(entity_id, engagement_id, node_id)
);
CREATE INDEX IF NOT EXISTS ix_links_ent ON entity_links(entity_id);
CREATE INDEX IF NOT EXISTS ix_links_eng ON entity_links(engagement_id);
"""


def _conn():
    conn = db.connect()
    conn.executescript(_SCHEMA)
    return conn


# ── extraction (ordered: longer/specific kinds first) ─────────────────────────
_PATTERNS = [
    ("cve",       re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)),
    ("technique", re.compile(r"\bT\d{4}(?:\.\d{3})?\b")),
    ("url",       re.compile(r"\bhttps?://[^\s'\"<>)\]]+", re.I)),
    ("email",     re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("ipv4",      re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")),
    ("sha256",    re.compile(r"\b[a-fA-F0-9]{64}\b")),
    ("sha1",      re.compile(r"\b[a-fA-F0-9]{40}\b")),
    ("md5",       re.compile(r"\b[a-fA-F0-9]{32}\b")),
    ("domain",    re.compile(r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}\b")),
]


def _normalize(kind: str, name: str) -> str:
    name = name.strip().rstrip(".,);]'\"")
    if kind in ("cve", "technique"):
        return name.upper()
    if kind in ("domain", "email", "ipv4"):
        return name.lower()
    return name


def extract(text: str) -> list[tuple[str, str]]:
    """Return [(kind, normalized_name)] for entities found in `text` (deduped)."""
    found, seen = [], set()
    for kind, rx in _PATTERNS:
        for m in rx.finditer(text or ""):
            nm = _normalize(kind, m.group(0))
            if kind == "domain" and (nm.replace(".", "").isdigit() or len(nm) < 4):
                continue  # skip version-number / too-short false positives
            key = (kind, nm)
            if key not in seen:
                seen.add(key)
                found.append((kind, nm))
    return found


# ── store ─────────────────────────────────────────────────────────────────────
def upsert_entity(kind: str, name: str, attrs: dict | None = None) -> int:
    name = _normalize(kind, name)
    conn = _conn()
    try:
        ts = now_iso()
        r = conn.execute("SELECT id,attrs FROM entities WHERE kind=? AND name=?", (kind, name)).fetchone()
        if r:
            merged = {**json.loads(r["attrs"] or "{}"), **(attrs or {})}
            conn.execute("UPDATE entities SET attrs=?,last_seen=? WHERE id=?", (json.dumps(merged), ts, r["id"]))
            conn.commit()
            return r["id"]
        cur = conn.execute("INSERT INTO entities(kind,name,attrs,first_seen,last_seen) VALUES(?,?,?,?,?)",
                           (kind, name, json.dumps(attrs or {}), ts, ts))
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


def anchor(entity_id: int, engagement_id: int | None, node_id: int | None, rel: str = "mentions") -> None:
    conn = _conn()
    try:
        conn.execute("INSERT OR IGNORE INTO entity_links(entity_id,engagement_id,node_id,rel,created_at)"
                     " VALUES(?,?,?,?,?)", (entity_id, engagement_id, node_id, rel, now_iso()))
        conn.commit()
    finally:
        conn.close()


def harvest(engagement_id: int) -> dict:
    """Scan an engagement's fact/finding nodes, extract entities, upsert + anchor
    them into the persistent entity graph. Idempotent."""
    conn = investigation._conn()
    try:
        rows = conn.execute(
            "SELECT id,payload FROM exploration_nodes WHERE engagement_id=? AND kind IN ('fact','finding')",
            (engagement_id,)).fetchall()
    finally:
        conn.close()
    entset, links = set(), 0
    for r in rows:
        pl = json.loads(r["payload"] or "{}")
        text = " ".join(str(pl.get(k, "")) for k in ("text", "summary", "evidence", "quote"))
        for kind, name in extract(text):
            eid = upsert_entity(kind, name)
            anchor(eid, engagement_id, r["id"])
            entset.add(eid)
            links += 1
    return {"nodes_scanned": len(rows), "entities": len(entset), "links": links}


def list_entities(kind: str | None = None, q: str | None = None, limit: int = 200) -> list[dict]:
    conn = _conn()
    try:
        sql = ("SELECT e.*, (SELECT COUNT(DISTINCT engagement_id) FROM entity_links "
               "WHERE entity_id=e.id AND engagement_id IS NOT NULL) AS engagements FROM entities e WHERE 1=1")
        args: list = []
        if kind:
            sql += " AND e.kind=?"
            args.append(kind)
        if q:
            sql += " AND e.name LIKE ?"
            args.append(f"%{q.lower()}%")
        sql += " ORDER BY e.last_seen DESC LIMIT ?"
        args.append(limit)
        return [dict(r) for r in conn.execute(sql, args)]
    finally:
        conn.close()


def entity_engagements(name: str, kind: str | None = None) -> list[int]:
    """Engagement ids an entity appears in — the cross-investigation payoff."""
    conn = _conn()
    try:
        if kind:
            e = conn.execute("SELECT id FROM entities WHERE kind=? AND name=?",
                             (kind, _normalize(kind, name))).fetchone()
        else:
            e = conn.execute("SELECT id FROM entities WHERE name=? ORDER BY id LIMIT 1",
                             (name.strip().lower(),)).fetchone()
        if not e:
            return []
        return [r["engagement_id"] for r in conn.execute(
            "SELECT DISTINCT engagement_id FROM entity_links WHERE entity_id=? AND engagement_id IS NOT NULL",
            (e["id"],))]
    finally:
        conn.close()
