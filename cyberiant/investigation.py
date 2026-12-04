"""Investigation graph — a provenance-tracked, coverage-aware engagement model.

Adapted (reimplemented in Python, not copied) from ARTEX-CC's exploration graph.
It turns CYBERIANT's flat memory into a structured, resumable investigation:

  * an **engagement** (case) container groups a line of inquiry;
  * typed **nodes** — goal / intent / fact / finding / hint — each with a small
    state machine, carry the reasoning;
  * typed **edges** — spawns / derived_from / yields / proves — carry structure
    and, crucially, provenance;
  * a **coverage ledger** records what was examined (including "looked, found
    nothing") so an absent finding is never mistaken for a clean result.

The standout discipline, ported verbatim in spirit: **a conclusion is only as
alive as its evidence.** When a finding/fact is dismissed, every `proves` edge
from it is revoked and any goal left with no surviving proof from a live node is
automatically re-opened — the brain never keeps asserting a withdrawn conclusion.

Single-user and in-process: all of ARTEX's Postgres row-locking, leases, owner
claims and multi-agent coordination are deliberately dropped. Everything lives in
the existing brain SQLite DB in its own tables (created on first use), isolated
from the knowledge graph.json.
"""
from __future__ import annotations

import json
from typing import Any

from . import db
from .db import now_iso

# ── domain vocabulary ────────────────────────────────────────────────────────
NODE_STATES: dict[str, set[str]] = {
    "goal": {"open", "met", "abandoned"},
    "intent": {"open", "running", "done", "paused", "blocked", "exhausted", "stopped"},
    "fact": {"confirmed", "dismissed", "origin"},
    "finding": {"hypothesis", "supported", "verified", "confirmed", "ruled_out", "dismissed"},
    "hint": {"active", "consumed"},
}
INITIAL_STATE: dict[str, str] = {
    "goal": "open", "intent": "open", "fact": "confirmed",
    "finding": "hypothesis", "hint": "active",
}
# A node whose state is "dead" can no longer support a conclusion.
DEAD_STATES = {"dismissed", "consumed", "abandoned", "stopped", "deleted", "ruled_out"}

EDGE_RELS = {"spawns", "derived_from", "yields", "proves"}
OUTCOMES = {"reported", "no_issue_found", "ruled_out", "not_applicable", "needs_follow_up"}


class InvestigationError(ValueError):
    """Invalid operation on the investigation graph (bad kind/state/edge)."""


# ── schema ───────────────────────────────────────────────────────────────────
_SCHEMA = """
CREATE TABLE IF NOT EXISTS engagements (
    id INTEGER PRIMARY KEY, name TEXT NOT NULL, goal TEXT, description TEXT,
    status TEXT NOT NULL DEFAULT 'open', scope TEXT, created_at TEXT, updated_at TEXT
);
CREATE TABLE IF NOT EXISTS exploration_nodes (
    id INTEGER PRIMARY KEY, engagement_id INTEGER NOT NULL,
    kind TEXT NOT NULL, state TEXT NOT NULL, payload TEXT, priority INTEGER DEFAULT 0,
    origin TEXT DEFAULT 'agent', created_at TEXT, updated_at TEXT
);
CREATE INDEX IF NOT EXISTS ix_nodes_eng ON exploration_nodes(engagement_id, kind, state);
CREATE INDEX IF NOT EXISTS ix_nodes_frontier ON exploration_nodes(engagement_id, priority)
    WHERE kind='intent' AND state='open';
CREATE TABLE IF NOT EXISTS exploration_edges (
    id INTEGER PRIMARY KEY, engagement_id INTEGER NOT NULL,
    src INTEGER NOT NULL, rel TEXT NOT NULL, dst INTEGER NOT NULL, created_at TEXT,
    UNIQUE(engagement_id, src, rel, dst)
);
CREATE INDEX IF NOT EXISTS ix_edges_dst ON exploration_edges(dst, rel);
CREATE INDEX IF NOT EXISTS ix_edges_src ON exploration_edges(src, rel);
CREATE TABLE IF NOT EXISTS coverage_ledger (
    id INTEGER PRIMARY KEY, engagement_id INTEGER NOT NULL,
    surface TEXT NOT NULL, risk_area TEXT NOT NULL, outcome TEXT NOT NULL,
    evidence TEXT, reason TEXT, updated_at TEXT,
    UNIQUE(engagement_id, surface, risk_area)
);
"""


def _conn():
    conn = db.connect()
    conn.executescript(_SCHEMA)
    return conn


def _dumps(payload: Any) -> str:
    return json.dumps(payload or {}, ensure_ascii=False)


def _node_row(r) -> dict:
    return {
        "id": r["id"], "engagement_id": r["engagement_id"], "kind": r["kind"],
        "state": r["state"], "payload": json.loads(r["payload"] or "{}"),
        "priority": r["priority"], "origin": r["origin"],
        "created_at": r["created_at"], "updated_at": r["updated_at"],
    }


# ── engagements ──────────────────────────────────────────────────────────────
def create_engagement(name: str, goal: str = "", description: str = "",
                      scope: list[str] | None = None) -> int:
    """Create a case and seed a root 'origin' fact node (the graph anchor).
    If `goal` is given, add it as a goal node spawned from the origin."""
    conn = _conn()
    try:
        ts = now_iso()
        cur = conn.execute(
            "INSERT INTO engagements(name,goal,description,status,scope,created_at,updated_at)"
            " VALUES(?,?,?,?,?,?,?)",
            (name, goal, description, "open", _dumps(scope or []), ts, ts),
        )
        eid = cur.lastrowid
        origin = _insert_node(conn, eid, "fact", "origin",
                              {"text": "engagement origin"}, 0, "system")
        if goal:
            gid = _insert_node(conn, eid, "goal", "open", {"text": goal}, 0, "system")
            _insert_edge(conn, eid, origin, "spawns", gid)
        conn.commit()
        return eid
    finally:
        conn.close()


def list_engagements() -> list[dict]:
    conn = _conn()
    try:
        return [dict(r) for r in conn.execute(
            "SELECT id,name,goal,status,created_at,updated_at FROM engagements ORDER BY id DESC")]
    finally:
        conn.close()


# ── nodes ────────────────────────────────────────────────────────────────────
def _insert_node(conn, eid: int, kind: str, state: str, payload: dict,
                 priority: int, origin: str) -> int:
    ts = now_iso()
    cur = conn.execute(
        "INSERT INTO exploration_nodes(engagement_id,kind,state,payload,priority,origin,"
        "created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)",
        (eid, kind, state, _dumps(payload), priority, origin, ts, ts),
    )
    return cur.lastrowid


def add_node(engagement_id: int, kind: str, payload: dict | None = None,
             state: str | None = None, priority: int = 0, origin: str = "agent") -> int:
    if kind not in NODE_STATES:
        raise InvestigationError(f"unknown node kind: {kind!r}")
    state = state or INITIAL_STATE[kind]
    if state not in NODE_STATES[kind]:
        raise InvestigationError(f"state {state!r} invalid for kind {kind!r}")
    conn = _conn()
    try:
        nid = _insert_node(conn, engagement_id, kind, state, payload or {}, priority, origin)
        conn.commit()
        return nid
    finally:
        conn.close()


def get_node(node_id: int) -> dict | None:
    conn = _conn()
    try:
        r = conn.execute("SELECT * FROM exploration_nodes WHERE id=?", (node_id,)).fetchone()
        return _node_row(r) if r else None
    finally:
        conn.close()


def set_state(node_id: int, state: str) -> dict:
    """Transition a node to `state` (validated against its kind's state machine)."""
    conn = _conn()
    try:
        r = conn.execute("SELECT kind FROM exploration_nodes WHERE id=?", (node_id,)).fetchone()
        if not r:
            raise InvestigationError(f"no node {node_id}")
        if state not in NODE_STATES[r["kind"]]:
            raise InvestigationError(f"state {state!r} invalid for kind {r['kind']!r}")
        conn.execute("UPDATE exploration_nodes SET state=?,updated_at=? WHERE id=?",
                     (state, now_iso(), node_id))
        conn.commit()
        return get_node(node_id)
    finally:
        conn.close()


# convenience constructors
def add_goal(engagement_id: int, text: str, priority: int = 0) -> int:
    return add_node(engagement_id, "goal", {"text": text}, priority=priority)


def add_intent(engagement_id: int, summary: str, priority: int = 0,
               spawned_by: int | None = None) -> int:
    nid = add_node(engagement_id, "intent", {"summary": summary}, priority=priority)
    if spawned_by is not None:
        add_edge(engagement_id, spawned_by, "spawns", nid)
    return nid


def add_fact(engagement_id: int, text: str, source: str = "", derived_from: int | None = None) -> int:
    nid = add_node(engagement_id, "fact", {"text": text, "source": source})
    if derived_from is not None:
        add_edge(engagement_id, derived_from, "derived_from", nid)
    return nid


def add_finding(engagement_id: int, vulnclass: str, severity: str, summary: str,
                evidence: str = "", by_intent: int | None = None,
                status: str = "hypothesis") -> int:
    """Record a finding. Defaults to 'hypothesis' (not auto-'confirmed') — promote
    it with verify_finding() once it cites real evidence, or close it with
    rule_out(). This curbs the local model over-claiming."""
    try:
        from . import personas
        phase = personas.classify_phase(f"{vulnclass} {summary}")
    except Exception:
        phase = ""
    nid = add_node(engagement_id, "finding",
                   {"vulnclass": vulnclass, "severity": severity, "summary": summary,
                    "evidence": evidence, "phase": phase,
                    "evidence_refs": [], "quote": "", "counterevidence": ""},
                   state=status)
    if by_intent is not None:
        add_edge(engagement_id, by_intent, "yields", nid)
    return nid


def _update_payload(conn, node_id: int, **fields) -> None:
    r = conn.execute("SELECT payload FROM exploration_nodes WHERE id=?", (node_id,)).fetchone()
    if not r:
        raise InvestigationError(f"no node {node_id}")
    pl = json.loads(r["payload"] or "{}")
    pl.update(fields)
    conn.execute("UPDATE exploration_nodes SET payload=?,updated_at=? WHERE id=?",
                 (_dumps(pl), now_iso(), node_id))


def verify_finding(node_id: int, evidence_refs: list[int], quote: str,
                   counterevidence: str = "") -> dict:
    """Promote a finding to 'verified' — REQUIRES >=1 evidence anchor (a knowledge
    chunk id) and a verbatim supporting quote. Grounds the conclusion in real
    evidence instead of an LLM assertion."""
    if not evidence_refs or not (quote or "").strip():
        raise InvestigationError("verify_finding requires evidence_refs (>=1 knowledge id) "
                                 "and a verbatim quote")
    conn = _conn()
    try:
        r = conn.execute("SELECT kind FROM exploration_nodes WHERE id=?", (node_id,)).fetchone()
        if not r or r["kind"] != "finding":
            raise InvestigationError(f"node {node_id} is not a finding")
        _update_payload(conn, node_id, evidence_refs=list(evidence_refs), quote=quote,
                        counterevidence=counterevidence)
        conn.execute("UPDATE exploration_nodes SET state='verified',updated_at=? WHERE id=?",
                     (now_iso(), node_id))
        conn.commit()
        return get_node(node_id)
    finally:
        conn.close()


def rule_out(node_id: int, control: str) -> dict:
    """Close a finding as 'ruled_out' by a named, proven control (Strix closure
    discipline: proving safe is as important as proving vulnerable)."""
    conn = _conn()
    try:
        _update_payload(conn, node_id, ruled_out_by=control)
        conn.execute("UPDATE exploration_nodes SET state='ruled_out',updated_at=? WHERE id=?",
                     (now_iso(), node_id))
        conn.commit()
        return get_node(node_id)
    finally:
        conn.close()


def findings(engagement_id: int, status: str | None = None) -> list[dict]:
    """List an engagement's findings, optionally filtered by state."""
    conn = _conn()
    try:
        q = "SELECT * FROM exploration_nodes WHERE engagement_id=? AND kind='finding'"
        args: list = [engagement_id]
        if status:
            q += " AND state=?"
            args.append(status)
        return [_node_row(r) for r in conn.execute(q + " ORDER BY id DESC", args)]
    finally:
        conn.close()


# ── edges ────────────────────────────────────────────────────────────────────
def _insert_edge(conn, eid: int, src: int, rel: str, dst: int) -> None:
    conn.execute(
        "INSERT OR IGNORE INTO exploration_edges(engagement_id,src,rel,dst,created_at)"
        " VALUES(?,?,?,?,?)", (eid, src, rel, dst, now_iso()))


def add_edge(engagement_id: int, src: int, rel: str, dst: int) -> None:
    if rel not in EDGE_RELS:
        raise InvestigationError(f"unknown edge relation: {rel!r}")
    if src == dst:
        raise InvestigationError("self-loop edges are not allowed")
    conn = _conn()
    try:
        _insert_edge(conn, engagement_id, src, rel, dst)
        conn.commit()
    finally:
        conn.close()


def _is_live(conn, node_id: int) -> bool:
    r = conn.execute("SELECT state FROM exploration_nodes WHERE id=?", (node_id,)).fetchone()
    return bool(r) and r["state"] not in DEAD_STATES


# ── provenance: prove goals, and auto-retract when evidence dies ─────────────
def prove_goal(goal_id: int, evidence_node_id: int) -> dict:
    """Record that `evidence_node_id` proves `goal_id` and mark the goal 'met'.
    Refuses dead evidence (a dismissed finding/fact can't prove anything)."""
    conn = _conn()
    try:
        g = conn.execute("SELECT engagement_id,kind FROM exploration_nodes WHERE id=?",
                         (goal_id,)).fetchone()
        if not g or g["kind"] != "goal":
            raise InvestigationError(f"node {goal_id} is not a goal")
        if not _is_live(conn, evidence_node_id):
            raise InvestigationError(f"evidence node {evidence_node_id} is not live")
        _insert_edge(conn, g["engagement_id"], evidence_node_id, "proves", goal_id)
        conn.execute("UPDATE exploration_nodes SET state='met',updated_at=? WHERE id=?",
                     (now_iso(), goal_id))
        conn.commit()
        return get_node(goal_id)
    finally:
        conn.close()


def dismiss_node(node_id: int) -> dict:
    """Dismiss a fact/finding (or consume a hint) and REVOKE its support: delete
    its proves edges, then re-open any goal left with no surviving proof from a
    live node. Returns {node, reopened_goals:[ids]}."""
    conn = _conn()
    try:
        r = conn.execute("SELECT kind FROM exploration_nodes WHERE id=?", (node_id,)).fetchone()
        if not r:
            raise InvestigationError(f"no node {node_id}")
        dead_state = "consumed" if r["kind"] == "hint" else "dismissed"
        conn.execute("UPDATE exploration_nodes SET state=?,updated_at=? WHERE id=?",
                     (dead_state, now_iso(), node_id))
        # goals this node was proving
        goals = [row["dst"] for row in conn.execute(
            "SELECT dst FROM exploration_edges WHERE src=? AND rel='proves'", (node_id,))]
        conn.execute("DELETE FROM exploration_edges WHERE src=? AND rel='proves'", (node_id,))
        reopened: list[int] = []
        for gid in goals:
            survivors = conn.execute(
                "SELECT src FROM exploration_edges WHERE dst=? AND rel='proves'", (gid,)).fetchall()
            if not any(_is_live(conn, s["src"]) for s in survivors):
                conn.execute("UPDATE exploration_nodes SET state='open',updated_at=? WHERE id=? AND kind='goal'",
                             (now_iso(), gid))
                reopened.append(gid)
        conn.commit()
        return {"node": get_node(node_id), "reopened_goals": reopened}
    finally:
        conn.close()


# ── coverage ledger + gap detection ──────────────────────────────────────────
def record_coverage(engagement_id: int, surface: str, risk_area: str, outcome: str,
                    evidence: str = "", reason: str = "") -> None:
    if outcome not in OUTCOMES:
        raise InvestigationError(f"unknown outcome {outcome!r}; expected one of {sorted(OUTCOMES)}")
    conn = _conn()
    try:
        conn.execute(
            "INSERT INTO coverage_ledger(engagement_id,surface,risk_area,outcome,evidence,reason,updated_at)"
            " VALUES(?,?,?,?,?,?,?) ON CONFLICT(engagement_id,surface,risk_area) DO UPDATE SET"
            " outcome=excluded.outcome,evidence=excluded.evidence,reason=excluded.reason,updated_at=excluded.updated_at",
            (engagement_id, surface, risk_area, outcome, evidence, reason, now_iso()))
        conn.commit()
    finally:
        conn.close()


def coverage_gaps(engagement_id: int) -> list[dict]:
    """Derive the open questions: weak coverage rows + structural graph gaps."""
    conn = _conn()
    gaps: list[dict] = []
    try:
        for r in conn.execute("SELECT surface,risk_area,outcome,evidence,reason FROM coverage_ledger"
                              " WHERE engagement_id=?", (engagement_id,)):
            cell = f"{r['surface']}/{r['risk_area']}"
            if r["outcome"] == "needs_follow_up":
                gaps.append({"kind": "needs_follow_up", "where": cell})
            elif r["outcome"] == "no_issue_found" and not (r["evidence"] or "").strip():
                gaps.append({"kind": "no_evidence", "where": cell,
                             "why": "marked no_issue_found but no evidence of having looked"})
            elif r["outcome"] in ("ruled_out", "not_applicable") and not (r["reason"] or "").strip():
                gaps.append({"kind": "no_reason", "where": cell,
                             "why": f"{r['outcome']} without a stated reason"})
        # structural: open goals with no live proof; intents that yielded nothing
        for g in conn.execute("SELECT id,payload FROM exploration_nodes WHERE engagement_id=?"
                              " AND kind='goal' AND state='open'", (engagement_id,)):
            gaps.append({"kind": "unproven_goal", "node": g["id"],
                         "text": json.loads(g["payload"] or "{}").get("text", "")})
        for i in conn.execute("SELECT id,payload FROM exploration_nodes WHERE engagement_id=?"
                              " AND kind='intent' AND state IN ('open','running')", (engagement_id,)):
            has_yield = conn.execute("SELECT 1 FROM exploration_edges WHERE src=? AND rel='yields' LIMIT 1",
                                     (i["id"],)).fetchone()
            if not has_yield:
                gaps.append({"kind": "unresolved_intent", "node": i["id"],
                             "summary": json.loads(i["payload"] or "{}").get("summary", "")})
        return gaps
    finally:
        conn.close()


# ── overview (the single aggregation an agent reads to re-orient) ────────────
def overview(engagement_id: int) -> dict:
    conn = _conn()
    try:
        eng = conn.execute("SELECT * FROM engagements WHERE id=?", (engagement_id,)).fetchone()
        if not eng:
            raise InvestigationError(f"no engagement {engagement_id}")
        def nodes(kind, states=None):
            q = "SELECT id,state,payload,priority FROM exploration_nodes WHERE engagement_id=? AND kind=?"
            args: list = [engagement_id, kind]
            if states:
                q += " AND state IN (%s)" % ",".join("?" * len(states)); args += list(states)
            q += " ORDER BY priority DESC, id"
            return [{"id": r["id"], "state": r["state"], **json.loads(r["payload"] or "{}")}
                    for r in conn.execute(q, args)]
        cov = {o: 0 for o in OUTCOMES}
        for r in conn.execute("SELECT outcome,COUNT(*) c FROM coverage_ledger WHERE engagement_id=?"
                              " GROUP BY outcome", (engagement_id,)):
            cov[r["outcome"]] = r["c"]
        return {
            "engagement": {"id": eng["id"], "name": eng["name"], "goal": eng["goal"],
                           "status": eng["status"]},
            "goals": nodes("goal"),
            "open_intents": nodes("intent", ("open", "running")),
            "facts": len(nodes("fact")),
            "findings": nodes("finding", ("verified", "confirmed", "supported", "hypothesis")),
            "hints": nodes("hint", ("active",)),
            "coverage": cov,
            "gaps": coverage_gaps(engagement_id),
        }
    finally:
        conn.close()
