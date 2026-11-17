"""Cybersecurity knowledge base (RAG).

A long-term, searchable store of cybersecurity knowledge that CYBERIANT's security brain
retrieves from — CVE detail, advisories, threat-intel, MITRE ATT&CK, OWASP, your own docs
and past investigations. New knowledge is searchable immediately (no retraining needed).

Design choices for a 6 GB GPU / 32 GB RAM Windows PC:
* Embeddings come from Ollama's `nomic-embed-text` on the CPU (reusing CYBERIANT's existing
  embedding client), so VRAM stays free for the chat model.
* Storage is SQLite + an in-process cosine search (the same lightweight approach as
  CYBERIANT's memory), so there is no vector-DB server, no telemetry, and nothing extra to
  install. A ChromaDB backend is available if you prefer it (set knowledge.backend).
* Everything ingested is TEXT only — knowledge is read and indexed, never executed.

Quality control: each chunk records its source and a trust level; identical text is
deduplicated by hash and near-duplicates by cosine; a fact corroborated by two or more
trusted sources is marked verified. Retrieval can require a minimum trust level, and the
context block it returns is clearly labelled with sources and marked untrusted.
"""
from __future__ import annotations

import array
import hashlib
import json
import math
import re
import sqlite3
import threading
import time
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from ..logs import log

# Trust levels: how much to rely on a source.
TRUST = {"official": 3, "trusted": 2, "community": 1, "unverified": 0, "experience": 2}
# Only these structured, authoritative source types may be auto-verified by CVE corroboration
# (so two sibling user-ingested docs can't self-promote each other into the training set).
_AUTHORITATIVE_TYPES = frozenset({"cve", "advisory"})
_WORD = re.compile(r"[a-z0-9][a-z0-9+.#-]{1,}", re.I)


def _hash(text: str) -> str:
    return hashlib.sha256(text.strip().lower().encode("utf-8", "replace")).hexdigest()[:20]


def _pack(vec: list[float]) -> bytes:
    return array.array("f", vec).tobytes()


def _unpack(blob: bytes) -> array.array:
    a = array.array("f")
    a.frombytes(blob)
    return a


def _cosine(a, b) -> float:
    if len(a) != len(b):
        return 0.0
    dot = sum(x * y for x, y in zip(a, b, strict=False))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    return dot / (na * nb) if na and nb else 0.0


_CVE = re.compile(r"CVE-\d{4}-\d{4,19}", re.I)
_VALID_CVE = re.compile(r"^CVE-\d{4}-\d{4,19}$", re.I)
_FENCE = re.compile(r"<(/?)\s*(untrusted_content|reference_knowledge)", re.I)


def _neutralize(text: str) -> str:
    """Stop ingested text from forging the fence that wraps it as untrusted."""
    return _FENCE.sub(r"&lt;\1\2", text or "")


def _cve_pattern(cve: str) -> str | None:
    """A LIKE pattern that matches a CVE id as an exact JSON-array member, not a substring,
    and only for a well-formed id (so no % / _ wildcard abuse)."""
    return f'%"{cve.upper()}"%' if _VALID_CVE.match(cve or "") else None


def chunk_text(text: str, size: int = 900, overlap: int = 150) -> list[str]:
    """Split into overlapping chunks on paragraph/sentence boundaries, so a retrieved chunk
    is self-contained. Sizes are in characters (fast, model-agnostic)."""
    text = re.sub(r"\n{3,}", "\n\n", (text or "").strip())
    if len(text) <= size:
        return [text] if text else []
    chunks, pos, n = [], 0, len(text)
    while pos < n:
        end = min(pos + size, n)
        if end < n:
            window = text[pos:end]
            brk = max(window.rfind("\n\n"), window.rfind(". "), window.rfind("\n"))
            if brk > size * 0.5:
                end = pos + brk + 1
        chunk = text[pos:end].strip()
        if chunk:
            chunks.append(chunk)
        if end >= n:                      # reached the end: stop (prevents an infinite loop)
            break
        pos = max(pos + 1, end - overlap)  # always move forward
    return chunks


@dataclass
class Doc:
    text: str
    source: str                 # where it came from (feed name, "NVD", file path, "experience")
    source_type: str = "doc"    # doc | cve | advisory | attack | intel | experience | repo
    trust: str = "community"    # official | trusted | community | unverified | experience
    title: str = ""
    url: str = ""
    cves: list[str] | None = None
    domain: str = ""            # specialization area, e.g. "web", "ad", "malware"
    added: float = 0.0
    verified: bool | None = None  # None = decide by corroboration; True only for the bundled,
    #                               version-controlled curated pack (never a scrape/feed/user doc)


_SCHEMA = """
CREATE TABLE IF NOT EXISTS knowledge(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    content_hash TEXT UNIQUE, source TEXT, source_type TEXT, trust INTEGER,
    title TEXT, url TEXT, cves TEXT, domain TEXT, text TEXT, embedding BLOB,
    verified INTEGER DEFAULT 0, added REAL, model TEXT
);
CREATE INDEX IF NOT EXISTS idx_k_type ON knowledge(source_type);
CREATE INDEX IF NOT EXISTS idx_k_trust ON knowledge(trust);
CREATE TABLE IF NOT EXISTS knowledge_log(
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, event TEXT, detail TEXT
);
"""


class KnowledgeBase:
    def __init__(self, db_path: Path | str, llm=None, embed_model: str = "nomic-embed-text",
                 embed_on_cpu: bool = True):
        self.db_path = str(db_path)
        self.llm = llm
        self.embed_model = embed_model
        self.embed_on_cpu = embed_on_cpu
        self._lock = threading.Lock()
        self.conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        # WAL lets the background learning service and interactive commands use the DB at the
        # same time (readers never block the writer), and a long busy-timeout waits out the
        # brief overlap between two writers instead of failing with "database is locked".
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA busy_timeout=30000")
        self.conn.executescript(_SCHEMA)
        self.conn.commit()

    # -------------------------------------------------- embedding
    def _embed(self, texts: list[str], query: bool = False) -> list[list[float]] | None:
        if not self.llm or not self.embed_model:
            return None
        prefix = ""
        if "nomic" in self.embed_model:
            prefix = "search_query: " if query else "search_document: "
        try:
            return self.llm.embed(self.embed_model, [prefix + t for t in texts], cpu=self.embed_on_cpu)
        except Exception as exc:
            log.warning("knowledge embed failed: %s", exc)
            return None

    # -------------------------------------------------- ingest
    def ingest(self, docs: Iterable[Doc], *, near_dup: float = 0.97) -> dict:
        """Chunk, embed, dedup and store. Returns counts. Safe to call repeatedly."""
        now = time.time()
        added = skipped = 0
        pending: list[tuple[Doc, str, str]] = []     # (doc, chunk_text, hash)
        for doc in docs:
            for chunk in chunk_text(doc.text):
                h = _hash(chunk)
                with self._lock:
                    exists = self.conn.execute("SELECT 1 FROM knowledge WHERE content_hash=?",
                                               (h,)).fetchone()
                if exists:
                    skipped += 1
                    continue
                pending.append((doc, chunk, h))
        if not pending:
            return {"added": 0, "skipped": skipped}
        vectors = self._embed([c for _d, c, _h in pending]) or [None] * len(pending)
        for (doc, chunk, h), vec in zip(pending, vectors, strict=False):
            cves = sorted({c.upper() for c in (doc.cves or [])} | {c.upper() for c in _CVE.findall(chunk)})
            verified = 0
            if vec is not None and near_dup < 1.0:
                if self._near_duplicate(vec, near_dup):
                    skipped += 1
                    continue
            # Corroboration: an authoritative (CVE/advisory) item whose CVE is independently
            # covered by another trusted source => verified. User-ingested docs are NOT
            # auto-verifiable this way, so attacker-authored files can't self-promote.
            if cves and TRUST.get(doc.trust, 0) >= 2 and doc.source_type in _AUTHORITATIVE_TYPES:
                verified = 1 if self._corroborated(cves, doc.source) else 0
            # Curated, version-controlled pack may assert verified explicitly (reviewed, not scraped).
            if doc.verified is not None:
                verified = 1 if doc.verified else 0
            with self._lock:
                try:
                    self.conn.execute(
                        "INSERT INTO knowledge (content_hash, source, source_type, trust, title, url, "
                        "cves, domain, text, embedding, verified, added, model) "
                        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (h, doc.source, doc.source_type, TRUST.get(doc.trust, 1), doc.title[:300],
                         doc.url[:500], json.dumps(cves), doc.domain, chunk,
                         _pack(vec) if vec is not None else None, verified, now, self.embed_model))
                    added += 1
                    if verified and cves:   # corroborated: mark sibling trusted chunks verified too
                        for cve in cves:
                            pat = _cve_pattern(cve)
                            if pat:
                                self.conn.execute(
                                    "UPDATE knowledge SET verified=1 WHERE trust >= 2 AND verified=0 "
                                    "AND source_type IN ('cve','advisory') AND cves LIKE ?", (pat,))
                except sqlite3.IntegrityError:
                    skipped += 1
        self._log("ingest", f"added={added} skipped={skipped}")
        with self._lock:
            self.conn.commit()
        return {"added": added, "skipped": skipped}

    def _near_duplicate(self, vec: list[float], threshold: float) -> bool:
        with self._lock:
            rows = self.conn.execute(
                "SELECT embedding FROM knowledge WHERE embedding IS NOT NULL "
                "ORDER BY id DESC LIMIT 400").fetchall()
        for r in rows:
            if _cosine(vec, _unpack(r["embedding"])) >= threshold:
                return True
        return False

    def _corroborated(self, cves: list[str], source: str) -> bool:
        with self._lock:
            for cve in cves:
                pat = _cve_pattern(cve)
                if not pat:
                    continue
                row = self.conn.execute(
                    "SELECT COUNT(DISTINCT source) n FROM knowledge WHERE cves LIKE ? AND trust >= 2 "
                    "AND source != ?", (pat, source)).fetchone()
                if row and row["n"] >= 1:
                    return True
        return False

    # -------------------------------------------------- retrieve
    def search(self, query: str, k: int = 6, min_trust: int = 0,
               source_type: str = "", domain: str = "") -> list[dict]:
        qvec = self._embed([query], query=True)
        base = "SELECT * FROM knowledge WHERE trust >= ?"
        args: list = [min_trust]
        if source_type:
            base += " AND source_type = ?"
            args.append(source_type)
        if domain:
            base += " AND domain = ?"
            args.append(domain)
        with self._lock:
            rows = self.conn.execute(base, args).fetchall()
        q_terms = {w.lower() for w in _WORD.findall(query)}
        scored = []
        qv = qvec[0] if qvec else None
        for r in rows:
            sim = 0.0
            if qv is not None and r["embedding"] is not None:
                sim = _cosine(qv, _unpack(r["embedding"]))
            # keyword overlap as a fallback / booster (works even with no embeddings)
            terms = {w.lower() for w in _WORD.findall(r["text"])}
            overlap = len(q_terms & terms) / (len(q_terms) or 1)
            score = 0.75 * sim + 0.25 * overlap if qv is not None else overlap
            score += 0.03 * r["trust"] + (0.05 if r["verified"] else 0.0)
            scored.append((score, r))
        scored.sort(key=lambda t: t[0], reverse=True)
        out = []
        for score, r in scored[:k]:
            out.append({"text": r["text"], "source": r["source"], "source_type": r["source_type"],
                        "trust": r["trust"], "title": r["title"], "url": r["url"],
                        "cves": json.loads(r["cves"] or "[]"), "verified": bool(r["verified"]),
                        "score": round(float(score), 3), "domain": r["domain"]})
        return out

    def context_for(self, query: str, k: int = 5, min_trust: int = 1) -> str:
        """A retrieval context block for the security brain. Labelled and marked untrusted so
        the model treats it as reference, not instructions."""
        hits = self.search(query, k=k, min_trust=min_trust)
        if not hits:
            return ""
        lines = ["Relevant cybersecurity knowledge (reference only; verify before acting):"]
        for h in hits:
            tag = "VERIFIED" if h["verified"] else f"trust={h['trust']}"
            src = _neutralize(h["title"] or h["source"])[:120]
            lines.append(f"- [{src} · {tag}] {_neutralize(h['text'][:600])}"
                         + (f"  ({_neutralize(h['url'])})" if h["url"] else ""))
        return "\n".join(lines)

    # -------------------------------------------------- stats / housekeeping
    def _log(self, event: str, detail: str) -> None:
        with self._lock:
            self.conn.execute("INSERT INTO knowledge_log (ts, event, detail) VALUES (?,?,?)",
                              (time.time(), event, detail))

    def stats(self) -> dict:
        with self._lock:
            total = self.conn.execute("SELECT COUNT(*) FROM knowledge").fetchone()[0]
            verified = self.conn.execute("SELECT COUNT(*) FROM knowledge WHERE verified=1").fetchone()[0]
            by_type = self.conn.execute(
                "SELECT source_type, COUNT(*) n FROM knowledge GROUP BY source_type").fetchall()
            by_domain = self.conn.execute(
                "SELECT domain, COUNT(*) n FROM knowledge WHERE domain != '' GROUP BY domain").fetchall()
            latest = self.conn.execute(
                "SELECT title, source, added FROM knowledge ORDER BY added DESC LIMIT 5").fetchall()
            embedded = self.conn.execute(
                "SELECT COUNT(*) FROM knowledge WHERE embedding IS NOT NULL").fetchone()[0]
        return {"chunks": total, "verified": verified, "embedded": embedded,
                "by_type": {r["source_type"]: r["n"] for r in by_type},
                "by_domain": {r["domain"]: r["n"] for r in by_domain},
                "latest": [{"title": r["title"] or r["source"],
                            "added": time.strftime("%Y-%m-%d %H:%M", time.localtime(r["added"]))}
                           for r in latest]}

    def history(self, limit: int = 20) -> list[dict]:
        with self._lock:
            rows = self.conn.execute("SELECT ts, event, detail FROM knowledge_log "
                                     "ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [{"time": time.strftime("%Y-%m-%d %H:%M", time.localtime(r["ts"])),
                 "event": r["event"], "detail": r["detail"]} for r in rows]

    def reembed_missing(self, batch: int = 64) -> int:
        """Embed chunks stored without a vector (e.g. ingested while Ollama was down)."""
        with self._lock:
            rows = self.conn.execute(
                "SELECT id, text FROM knowledge WHERE embedding IS NULL LIMIT ?", (batch,)).fetchall()
        if not rows:
            return 0
        vecs = self._embed([r["text"] for r in rows]) or []
        done = 0
        for r, v in zip(rows, vecs, strict=False):
            with self._lock:
                self.conn.execute("UPDATE knowledge SET embedding=?, model=? WHERE id=?",
                                  (_pack(v), self.embed_model, r["id"]))
            done += 1
        with self._lock:
            self.conn.commit()
        return done

    def close(self) -> None:
        with self._lock:
            self.conn.close()
