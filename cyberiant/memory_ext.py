"""Advanced memory layers for CYBERIANT (Priority 1 & 2 of the upgrade).

Adds, on top of the existing semantic (sqlite-vec) + episodic (investigations) +
relational (NetworkX) + feedback memory:

- PROCEDURAL memory  : reusable how-to methodologies (also embedded so `ask`/`search` can retrieve them).
- WORKING memory     : temporary state for the active investigation (never promoted to permanent knowledge).
- KNOWLEDGE HISTORY  : versioning so corrections never silently overwrite valuable records.
- CONSOLIDATION      : dedup/merge equivalent records (preserving every source), flag contradictions, back up first.
- BENCHMARK          : measurable retrieval accuracy over labelled probes (before/after optimisation).

Deliberately uses the EXISTING sqlite-vec store, NOT Qdrant — the directive asked
for Qdrant but the standing rule is to upgrade the current architecture, not add a
parallel vector DB (one DB, one brain, no extra service/VRAM).
"""
from __future__ import annotations

import json
import re

from . import db, embeddings, vectorstore
from .db import content_hash, new_uuid, now_iso

# ── Schema (idempotent) ──────────────────────────────────────────────────────
SCHEMA = """
CREATE TABLE IF NOT EXISTS procedures (
  id INTEGER PRIMARY KEY, uuid TEXT UNIQUE, name TEXT UNIQUE, category TEXT,
  when_to_use TEXT, steps TEXT, tools TEXT, prerequisites TEXT,
  source TEXT, confidence REAL DEFAULT 0.6, verification_status TEXT DEFAULT 'source-supported',
  created TEXT, updated TEXT
);
CREATE TABLE IF NOT EXISTS working_memory (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  objective TEXT, state_json TEXT, updated TEXT
);
CREATE TABLE IF NOT EXISTS knowledge_history (
  id INTEGER PRIMARY KEY,
  knowledge_id INTEGER, old_content TEXT, old_hash TEXT, old_confidence REAL,
  old_verification TEXT, old_source_ref TEXT, reason TEXT, changed_at TEXT
);
CREATE TABLE IF NOT EXISTS benchmark_runs (
  id INTEGER PRIMARY KEY, run_at TEXT, label TEXT,
  total INTEGER, passed INTEGER, hit_rate REAL, detail TEXT
);
CREATE TABLE IF NOT EXISTS consolidation_log (
  id INTEGER PRIMARY KEY, run_at TEXT, merged_groups INTEGER, rows_removed INTEGER,
  contradictions INTEGER, backup TEXT, note TEXT
);
"""


def ensure_schema(conn) -> None:
    conn.executescript(SCHEMA)
    conn.commit()


# ── Shared: index a short text into the semantic store (reuses existing layer) ─
def _index_text(conn, *, title: str, content: str, category: str, source: str,
                confidence: float, verification: str) -> int | None:
    h = content_hash(content)
    if conn.execute("SELECT 1 FROM knowledge WHERE hash=?", (h,)).fetchone():
        return None
    vec = embeddings.embed_one(content)
    vectorstore.ensure_table(conn, len(vec))
    cur = conn.execute(
        "INSERT INTO knowledge(uuid,title,content,category,source_ref,confidence,"
        "verification_status,hash,tokens,created,updated) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        (new_uuid(), title, content, category, source, confidence, verification, h,
         len(content) // 4, now_iso(), now_iso()),
    )
    kid = cur.lastrowid
    vectorstore.add(conn, kid, vec)
    conn.execute("INSERT OR REPLACE INTO chunk_vectors(knowledge_id,dim,model,created) VALUES(?,?,?,?)",
                 (kid, len(vec), "nomic-embed-text", now_iso()))
    return kid


# ── PROCEDURAL memory ────────────────────────────────────────────────────────
def add_procedure(name: str, *, category: str, when_to_use: str, steps: str,
                  tools: str = "", prerequisites: str = "", source: str = "",
                  confidence: float = 0.6, verification: str = "source-supported") -> dict:
    conn = vectorstore.vconnect()
    ensure_schema(conn)
    try:
        now = now_iso()
        exists = conn.execute("SELECT id FROM procedures WHERE name=?", (name,)).fetchone()
        if exists:
            conn.execute(
                "UPDATE procedures SET category=?,when_to_use=?,steps=?,tools=?,prerequisites=?,"
                "source=?,confidence=?,verification_status=?,updated=? WHERE name=?",
                (category, when_to_use, steps, tools, prerequisites, source, confidence,
                 verification, now, name))
            action = "updated"
        else:
            conn.execute(
                "INSERT INTO procedures(uuid,name,category,when_to_use,steps,tools,prerequisites,"
                "source,confidence,verification_status,created,updated) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (new_uuid(), name, category, when_to_use, steps, tools, prerequisites, source,
                 confidence, verification, now, now))
            action = "added"
        # also index a retrievable text representation into semantic memory
        text = (f"PROCEDURE: {name}\nCategory: {category}\nWhen to use: {when_to_use}\n"
                f"Tools: {tools}\nPrerequisites: {prerequisites}\nSteps:\n{steps}")
        kid = _index_text(conn, title=f"Procedure: {name}", content=text, category="procedure",
                          source=source or f"procedure:{name}", confidence=confidence,
                          verification=verification)
        conn.commit()
        return {"action": action, "name": name, "indexed_knowledge_id": kid}
    finally:
        conn.close()


def list_procedures(category: str | None = None) -> list[dict]:
    conn = db.connect()
    ensure_schema(conn)
    try:
        if category:
            rows = conn.execute("SELECT name,category,when_to_use FROM procedures "
                                "WHERE lower(category) LIKE ? ORDER BY name",
                                (f"%{category.lower()}%",)).fetchall()
        else:
            rows = conn.execute("SELECT name,category,when_to_use FROM procedures ORDER BY category,name").fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def get_procedure(name: str) -> dict | None:
    conn = db.connect()
    ensure_schema(conn)
    try:
        row = conn.execute("SELECT * FROM procedures WHERE lower(name)=lower(?)", (name,)).fetchone()
        if not row:
            row = conn.execute("SELECT * FROM procedures WHERE lower(name) LIKE ? LIMIT 1",
                               (f"%{name.lower()}%",)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def seed_procedures() -> int:
    """Seed a few core, source-supported methodologies (idempotent)."""
    seeds = [
        dict(name="PHP security audit", category="php",
             when_to_use="Reviewing a PHP web application for common server-side vulnerabilities.",
             tools="grep, semgrep, php -l, PHPStan, Burp Suite",
             prerequisites="Read access to source; a staging/owned environment for dynamic tests.",
             steps="1. Map entry points ($_GET/$_POST/$_REQUEST/headers/cookies).\n"
                   "2. Grep for sinks: SQL (mysqli_query/PDO::query with interpolation), exec/system/`,"
                   " include/require with user input, unserialize(), file ops.\n"
                   "3. Check for prepared statements/parameter binding vs string interpolation.\n"
                   "4. Review auth, session config, type-juggling (== vs ===), upload handling.\n"
                   "5. Dynamically verify only on an owned/authorised instance; never on third-party systems."),
        dict(name="MySQL security analysis", category="mysql",
             when_to_use="Assessing a MySQL/MariaDB backend and its application interaction.",
             tools="mysql client, sqlmap (authorised targets only), information_schema queries",
             prerequisites="Authorised access; a test database for any injection validation.",
             steps="1. Enumerate accounts/privileges (SELECT user,host FROM mysql.user; SHOW GRANTS).\n"
                   "2. Check for least-privilege (no app using root; no FILE priv unless needed).\n"
                   "3. Review character set/collation handling that can defeat escaping.\n"
                   "4. Confirm the app uses parameterised queries; test injection ONLY on owned labs.\n"
                   "5. Check at-rest/in-transit encryption and backup exposure."),
        dict(name="Network enumeration", category="network",
             when_to_use="Scoping hosts/services at the start of an authorised assessment.",
             tools="nmap, masscan, netcat",
             prerequisites="Written authorisation and an agreed scope/IP range.",
             steps="1. Host discovery within scope.\n2. Fast port sweep (e.g. nmap -sS -T4 -p-).\n"
                   "3. Service/version + default scripts on open ports (-sV -sC).\n"
                   "4. Note versions for CVE correlation; feed findings into episodic memory."),
        dict(name="Vulnerability verification", category="vuln",
             when_to_use="Confirming whether a reported/suspected vulnerability is real before reporting.",
             tools="PoC in an owned lab, version checks, vendor advisories",
             prerequisites="Owned/authorised environment; never test third-party systems.",
             steps="1. Identify exact product+version.\n2. Cross-reference NVD/CISA KEV/vendor advisory.\n"
                   "3. Reproduce safely in an isolated lab.\n4. Record as LAB-VALIDATED only if reproduced;"
                   " otherwise SOURCE-SUPPORTED/UNVERIFIED. Never mark unverified as confirmed."),
    ]
    added = 0
    for s in seeds:
        r = add_procedure(**s, source="seed:cyberiant-methodology")
        if r["action"] == "added":
            added += 1
    return added


# ── WORKING memory (temporary; never permanent knowledge) ────────────────────
def _wm_load(conn) -> dict:
    row = conn.execute("SELECT objective, state_json FROM working_memory WHERE id=1").fetchone()
    if not row:
        return {"objective": "", "research": "", "files": [], "findings": [],
                "steps": [], "open_questions": [], "next_steps": []}
    st = {}
    try:
        st = json.loads(row["state_json"] or "{}")
    except Exception:
        st = {}
    st.setdefault("objective", row["objective"] or "")
    for k in ("files", "findings", "steps", "open_questions", "next_steps"):
        st.setdefault(k, [])
    st.setdefault("research", "")
    return st


def working_set(**kw) -> dict:
    """Set/append working-memory fields. List fields append; scalars replace."""
    conn = db.connect()
    ensure_schema(conn)
    try:
        st = _wm_load(conn)
        for k, v in kw.items():
            if v is None:
                continue
            if k in ("files", "findings", "steps", "open_questions", "next_steps"):
                st[k].append(v)
            else:
                st[k] = v
        conn.execute("INSERT INTO working_memory(id,objective,state_json,updated) VALUES(1,?,?,?) "
                     "ON CONFLICT(id) DO UPDATE SET objective=excluded.objective,"
                     "state_json=excluded.state_json,updated=excluded.updated",
                     (st.get("objective", ""), json.dumps(st), now_iso()))
        conn.commit()
        return st
    finally:
        conn.close()


def working_get() -> dict:
    conn = db.connect()
    ensure_schema(conn)
    try:
        return _wm_load(conn)
    finally:
        conn.close()


def working_clear() -> None:
    conn = db.connect()
    ensure_schema(conn)
    try:
        conn.execute("DELETE FROM working_memory WHERE id=1")
        conn.commit()
    finally:
        conn.close()


# ── KNOWLEDGE versioning / history ───────────────────────────────────────────
def record_version(conn, knowledge_id: int, reason: str) -> None:
    row = conn.execute("SELECT content,hash,confidence,verification_status,source_ref "
                       "FROM knowledge WHERE id=?", (knowledge_id,)).fetchone()
    if not row:
        return
    conn.execute("INSERT INTO knowledge_history(knowledge_id,old_content,old_hash,old_confidence,"
                 "old_verification,old_source_ref,reason,changed_at) VALUES(?,?,?,?,?,?,?,?)",
                 (knowledge_id, row["content"], row["hash"], row["confidence"],
                  row["verification_status"], row["source_ref"], reason, now_iso()))


def history(knowledge_id: int) -> list[dict]:
    conn = db.connect()
    ensure_schema(conn)
    try:
        rows = conn.execute("SELECT changed_at,reason,old_verification,old_confidence,"
                            "substr(old_content,1,160) AS snippet FROM knowledge_history "
                            "WHERE knowledge_id=? ORDER BY changed_at DESC", (knowledge_id,)).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


# ── CONSOLIDATION (dedup/merge, preserve sources, flag contradictions) ───────
def _norm(text: str) -> str:
    return re.sub(r"\s+", " ", (text or "").strip().lower())


def consolidate() -> dict:
    """Merge equivalent knowledge records, preserving every source reference. Backs up first."""
    from . import backup as B
    backup_path = None
    try:
        backup_path = str(B.create_backup())
    except Exception:
        backup_path = None
    conn = vectorstore.vconnect()
    ensure_schema(conn)
    merged_groups = rows_removed = 0
    try:
        rows = conn.execute("SELECT id,content,source_ref,confidence,verification_status FROM knowledge").fetchall()
        groups: dict[str, list] = {}
        for r in rows:
            groups.setdefault(content_hash(_norm(r["content"])), []).append(r)
        for _, grp in groups.items():
            if len(grp) < 2:
                continue
            grp = sorted(grp, key=lambda r: r["id"])
            keeper = grp[0]
            sources = []
            for r in grp:
                for s in (r["source_ref"] or "").split(" | "):
                    s = s.strip()
                    if s and s not in sources:
                        sources.append(s)
            best_conf = max(float(r["confidence"] or 0) for r in grp)
            conn.execute("UPDATE knowledge SET source_ref=?, confidence=? WHERE id=?",
                         (" | ".join(sources), best_conf, keeper["id"]))
            for dup in grp[1:]:
                conn.execute("DELETE FROM knowledge WHERE id=?", (dup["id"],))
                try:
                    conn.execute("DELETE FROM vec_knowledge WHERE rowid=?", (dup["id"],))
                except Exception:
                    pass
                rows_removed += 1
            merged_groups += 1
        # contradiction heuristic: same title, differing normalised content
        contradictions = conn.execute(
            "SELECT COUNT(*) FROM (SELECT title FROM knowledge GROUP BY title "
            "HAVING COUNT(DISTINCT hash) > 1 AND COUNT(*) > 1)").fetchone()[0]
        conn.execute("INSERT INTO consolidation_log(run_at,merged_groups,rows_removed,contradictions,backup,note) "
                     "VALUES(?,?,?,?,?,?)", (now_iso(), merged_groups, rows_removed, contradictions,
                                             backup_path, "normalized-content merge"))
        conn.commit()
    finally:
        conn.close()
    return {"merged_groups": merged_groups, "rows_removed": rows_removed,
            "contradictions_flagged": contradictions, "backup": backup_path}


# ── BENCHMARK (measurable retrieval accuracy) ────────────────────────────────
DEFAULT_PROBES = [
    ("How do I test a PHP login form for SQL injection?", ["injection", "sql"]),
    ("prepared statements to prevent SQL injection", ["prepared", "pdo", "bind"]),
    ("API authentication and rate limiting best practices", ["rate", "auth", "token"]),
    ("port scanning and service enumeration tool", ["nmap", "masscan", "scan"]),
    ("linux privilege escalation techniques", ["privilege", "escalat", "sudo"]),
    ("secure development guidance for developers", ["secure", "develop"]),
    ("penetration testing resources and frameworks", ["pentest", "penetration", "exploit"]),
]


def benchmark(label: str = "adhoc", k: int = 8) -> dict:
    from . import retrieval
    conn = db.connect()
    ensure_schema(conn)
    detail = []
    passed = 0
    try:
        for q, expect in DEFAULT_PROBES:
            hits = retrieval.search(q, k=k)
            blob = " ".join((h.get("content") or "") for h in hits).lower()
            ok = any(e in blob for e in expect)
            passed += 1 if ok else 0
            detail.append({"q": q, "ok": ok, "hits": len(hits)})
        total = len(DEFAULT_PROBES)
        rate = round(passed / total, 3) if total else 0.0
        conn.execute("INSERT INTO benchmark_runs(run_at,label,total,passed,hit_rate,detail) VALUES(?,?,?,?,?,?)",
                     (now_iso(), label, total, passed, rate, json.dumps(detail)))
        conn.commit()
        return {"label": label, "total": total, "passed": passed, "hit_rate": rate, "detail": detail}
    finally:
        conn.close()


def benchmark_history(limit: int = 10) -> list[dict]:
    conn = db.connect()
    ensure_schema(conn)
    try:
        rows = conn.execute("SELECT run_at,label,total,passed,hit_rate FROM benchmark_runs "
                            "ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def optimise() -> dict:
    """VACUUM + ANALYZE + ensure vector table; cheap maintenance before/after consolidation."""
    conn = db.connect()
    ensure_schema(conn)
    try:
        conn.execute("ANALYZE")
        conn.commit()
    finally:
        conn.close()
    # VACUUM needs its own connection without an open transaction
    c2 = db.connect()
    try:
        c2.isolation_level = None
        c2.execute("VACUUM")
    finally:
        c2.close()
    return {"vacuumed": True, "analyzed": True}


def stats() -> dict:
    conn = db.connect()
    ensure_schema(conn)
    try:
        def c(t):
            try:
                return conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
            except Exception:
                return 0
        return {"procedures": c("procedures"),
                "working_memory": c("working_memory"),
                "knowledge_history": c("knowledge_history"),
                "benchmark_runs": c("benchmark_runs"),
                "consolidations": c("consolidation_log")}
    finally:
        conn.close()


def _vec_dim(conn, rowid: int, default: int = 768) -> int:
    try:
        import json
        r = conn.execute("SELECT vec_to_json(embedding) FROM vec_knowledge WHERE rowid=?", (rowid,)).fetchone()
        if r and r[0]:
            return len(json.loads(r[0]))
    except Exception:
        pass
    return default


def reindex(batch: int = 64) -> dict:
    """Data-completeness repair for the semantic layer. For every knowledge row
    with no chunk_vectors bookkeeping: if the vector already exists in vec_knowledge
    (bookkeeping merely drifted) RELINK it; only if the vector is genuinely absent
    EMBED it. Then verify/rebuild the FTS5 index. Idempotent and safe anytime — a
    healthy brain relinks/embeds nothing. Returns true vector coverage (vec_knowledge
    vs knowledge), which is what retrieval actually uses."""
    from . import db as _db, embeddings, vectorstore
    _db.init_db()
    conn = vectorstore.vconnect()
    embedded = relinked = failed = 0
    try:
        missing = conn.execute(
            "SELECT k.id, k.content FROM knowledge k "
            "LEFT JOIN chunk_vectors v ON v.knowledge_id = k.id "
            "WHERE v.knowledge_id IS NULL AND k.content IS NOT NULL AND TRIM(k.content) <> ''"
        ).fetchall()
        missing_before = len(missing)
        for r in missing:
            try:
                has_vec = conn.execute("SELECT 1 FROM vec_knowledge WHERE rowid=?", (r["id"],)).fetchone()
                if has_vec:
                    dim = _vec_dim(conn, r["id"])
                    relinked += 1
                else:
                    vec = embeddings.embed_one(r["content"])
                    dim = len(vec)
                    vectorstore.ensure_table(conn, dim)
                    vectorstore.add(conn, r["id"], vec)
                    embedded += 1
                conn.execute(
                    "INSERT OR REPLACE INTO chunk_vectors(knowledge_id,dim,model,created) VALUES(?,?,?,?)",
                    (r["id"], dim, "nomic-embed-text", now_iso()))
                if (embedded + relinked) % batch == 0:
                    conn.commit()
            except Exception:
                failed += 1
        conn.commit()

        # FTS5 integrity: check, and rebuild from the content table if broken.
        fts_rebuilt = False
        try:
            conn.execute("INSERT INTO knowledge_fts(knowledge_fts) VALUES('integrity-check')")
        except Exception:
            try:
                conn.execute("INSERT INTO knowledge_fts(knowledge_fts) VALUES('rebuild')")
                conn.commit()
                fts_rebuilt = True
            except Exception:
                pass

        total = conn.execute("SELECT COUNT(*) FROM knowledge").fetchone()[0]
        try:
            vec_rows = conn.execute("SELECT COUNT(*) FROM vec_knowledge").fetchone()[0]
        except Exception:
            vec_rows = conn.execute("SELECT COUNT(*) FROM chunk_vectors").fetchone()[0]
        return {
            "missing_before": missing_before, "embedded": embedded, "relinked": relinked,
            "failed": failed, "fts_rebuilt": fts_rebuilt, "knowledge": total, "vectors": vec_rows,
            "coverage_pct": round(100.0 * vec_rows / total, 2) if total else 100.0,
        }
    finally:
        conn.close()


def _age_days(updated, now):
    if not updated:
        return None
    try:
        from datetime import datetime, timezone
        dt = datetime.strptime(updated, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        return (now - dt).days
    except Exception:
        return None


# Categories whose knowledge genuinely goes stale (vs evergreen methodology/tooling).
TIME_SENSITIVE_CATS = {"cve", "threatintel", "exploit", "advisory", "intel", "malware", "campaign"}


def freshness(mark: bool = False, max_age_days: int = 540) -> dict:
    """Report the brain's freshness and (optionally) flag stale time-sensitive
    knowledge as 'outdated' so trust-weighted retrieval down-ranks it.

    Conservative by design: ONLY unverified/archived rows in a time-sensitive
    category, older than max_age_days, are candidates — verified knowledge and
    evergreen categories (methodology, payloads, tools…) are never touched.
    Dry-run unless mark=True.
    """
    from . import db as _db
    from datetime import datetime, timezone
    now = datetime.now(timezone.utc)
    conn = _db.connect()
    try:
        buckets = {"<30d": 0, "<90d": 0, "<1y": 0, "<2y": 0, ">2y": 0, "undated": 0}
        candidates: list[int] = []
        for r in conn.execute("SELECT id, category, verification_status, updated FROM knowledge"):
            age = _age_days(r["updated"], now)
            if age is None:
                buckets["undated"] += 1
            elif age < 30:
                buckets["<30d"] += 1
            elif age < 90:
                buckets["<90d"] += 1
            elif age < 365:
                buckets["<1y"] += 1
            elif age < 730:
                buckets["<2y"] += 1
            else:
                buckets[">2y"] += 1
            if (r["category"] in TIME_SENSITIVE_CATS and age is not None and age > max_age_days
                    and (r["verification_status"] or "").strip().lower() in ("unverified", "archived")):
                candidates.append(r["id"])
        marked = 0
        if mark and candidates:
            qm = ",".join("?" * len(candidates))
            conn.execute(f"UPDATE knowledge SET verification_status='outdated' WHERE id IN ({qm})", candidates)
            conn.commit()
            marked = len(candidates)
        cve: dict = {}
        try:
            cve = {
                "total": conn.execute("SELECT COUNT(*) FROM cve").fetchone()[0],
                "newest_modified": conn.execute("SELECT MAX(last_modified) FROM cve").fetchone()[0],
                "oldest_published": conn.execute("SELECT MIN(published) FROM cve").fetchone()[0],
            }
        except Exception:
            pass
        return {"age_buckets": buckets, "stale_candidates": len(candidates),
                "marked": marked, "max_age_days": max_age_days, "cve": cve}
    finally:
        conn.close()
