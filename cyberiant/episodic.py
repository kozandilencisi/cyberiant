"""Episodic memory: investigations and feedback.

Investigations are structured records of past technical work; each is also
embedded so it can be recalled semantically ("previous MySQL investigations").
Feedback captures how useful an answer was, to improve future retrieval — and is
never auto-promoted to verified fact.
"""
from __future__ import annotations

import json

from . import db, embeddings, vectorstore
from .db import content_hash, new_uuid, now_iso
from .paths import HOME


def save_investigation(objective: str, *, target: str = "", tools: str = "", commands: str = "",
                       results: str = "", vulnerabilities: str = "", false_positives: str = "",
                       solutions: str = "", lessons: str = "", related: str = "",
                       status: str = "open", date: str | None = None) -> str:
    conn = vectorstore.vconnect()
    try:
        uid = new_uuid()
        cur = conn.execute(
            "INSERT INTO investigations(uuid,date,objective,target,tools,commands,results,"
            "vulnerabilities,false_positives,solutions,lessons,related,status,created,updated) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (uid, date or now_iso(), objective, target, tools, commands, results,
             vulnerabilities, false_positives, solutions, lessons, related, status, now_iso(), now_iso()),
        )
        inv_id = cur.lastrowid
        summary = (f"Investigation: {objective}\nTarget: {target}\nTools: {tools}\n"
                   f"Results: {results}\nVulnerabilities: {vulnerabilities}\n"
                   f"Solutions: {solutions}\nLessons: {lessons}")
        vec = embeddings.embed_one(summary)
        vectorstore.ensure_table(conn, len(vec))
        kcur = conn.execute(
            "INSERT INTO knowledge(uuid,title,content,category,source_ref,confidence,"
            "verification_status,hash,tokens,created,updated) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (new_uuid(), f"Investigation {inv_id}: {objective[:60]}", summary, "investigation",
             f"investigation:{uid}", 0.7, "verified", content_hash(summary + uid),
             len(summary) // 4, now_iso(), now_iso()),
        )
        vectorstore.add(conn, kcur.lastrowid, vec)
        conn.commit()
        return uid
    finally:
        conn.close()


def list_investigations(limit: int = 20) -> list[dict]:
    conn = db.connect()
    try:
        return [dict(r) for r in conn.execute(
            "SELECT id,uuid,date,objective,target,status FROM investigations ORDER BY id DESC LIMIT ?",
            (limit,))]
    finally:
        conn.close()


def get_investigation(ident: str) -> dict | None:
    conn = db.connect()
    try:
        row = None
        if str(ident).isdigit():
            row = conn.execute("SELECT * FROM investigations WHERE id=?", (int(ident),)).fetchone()
        if row is None:
            row = conn.execute("SELECT * FROM investigations WHERE uuid=?", (ident,)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


FEEDBACK_RATINGS = {"correct", "incorrect", "incomplete", "outdated", "useful", "needs_research"}


def add_feedback(rating: str, *, query: str = "", answer_ref: str = "", note: str = "") -> int:
    conn = db.connect()
    try:
        cur = conn.execute(
            "INSERT INTO feedback(query,answer_ref,rating,note,created) VALUES(?,?,?,?,?)",
            (query, answer_ref, rating, note, now_iso()),
        )
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


# --- feedback that actually tunes retrieval -------------------------------------
LAST_ANSWER = HOME / "last_answer.json"
_FEEDBACK_DELTA = {"useful": 1, "correct": 1, "incorrect": -1, "outdated": -1,
                   "incomplete": 0, "needs_research": 0}


def record_last_answer(query: str, ids: list[int]) -> None:
    try:
        LAST_ANSWER.write_text(json.dumps({"query": query, "ids": ids, "at": now_iso()}), encoding="utf-8")
    except Exception:
        pass


def read_last_answer() -> dict | None:
    try:
        return json.loads(LAST_ANSWER.read_text(encoding="utf-8"))
    except Exception:
        return None


def apply_feedback(rating: str, note: str = "") -> dict:
    """Apply feedback to the sources of the most recent `ask`. Boosts/penalises their
    retrieval weight; 'outdated' flags status; 'incorrect' is NEVER promoted to fact."""
    la = read_last_answer() or {}
    ids = la.get("ids", [])
    query = la.get("query", "")
    delta = _FEEDBACK_DELTA.get(rating, 0)
    conn = db.connect()
    try:
        for kid in ids:
            if delta:
                conn.execute(
                    "UPDATE knowledge SET feedback_boost = COALESCE(feedback_boost,0) + ? WHERE id=?",
                    (delta, kid),
                )
            if rating == "outdated":
                conn.execute("UPDATE knowledge SET verification_status='outdated' WHERE id=?", (kid,))
            # 'correct'/'useful' never auto-set verification_status='verified' here.
        conn.execute(
            "INSERT INTO feedback(query,answer_ref,rating,note,created) VALUES(?,?,?,?,?)",
            (query, json.dumps(ids), rating, note, now_iso()),
        )
        conn.commit()
    finally:
        conn.close()
    return {"rating": rating, "applied_to": len(ids), "delta": delta}
