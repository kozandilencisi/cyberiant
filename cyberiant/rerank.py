"""Rerank + graph-expansion layer that sits on top of RRF hybrid search.

Two upgrades, both strictly best-effort — on ANY failure the caller keeps the
base RRF ranking, so retrieval is never worse than before:

* MMR (Maximal Marginal Relevance) reranking — trims a WIDE candidate pool to a
  tight, diverse, non-redundant top-k. It kills the "ten near-identical SQLi
  payloads crowd out everything else" failure mode, and because the final set is
  smaller and less redundant, the context handed to the model is leaner — so the
  local model also generates faster.

* Graph expansion — pulls in knowledge connected through the NetworkX graph that
  CYBERIANT already builds but never queried at retrieval time: sibling CVEs via a
  shared product/CWE, techniques tied to the same CVE or vulnerability class.
  These are candidates pure vector/keyword search misses. They enter the pool at a
  modest relevance so they can surface via MMR but never dominate genuine matches.

The parsed graph is cached in-process by file mtime so multi-query flows
(deepsearch, analysis) don't re-parse graph.json on every call.
"""
from __future__ import annotations

import itertools
import re

import numpy as np

CVE_RE = re.compile(r"CVE-\d{4}-\d{3,7}", re.IGNORECASE)

# Max neighbours to scan per pivot node, so a very high-degree hub (a popular
# product/CWE) can't blow up expansion cost while still yielding early siblings.
HUB_CAP = 500

# Vulnerability-class tokens that double as graph nodes (kept in sync with the
# payload seed categories); used to anchor a hit's category into the graph.
_VULN_CLASSES = {
    "sqli", "xss", "cmdinj", "file", "ssrf", "ssti", "xxe", "deser", "auth",
    "php", "mysql", "csrf", "access", "smuggling", "race", "logic", "api", "web",
}

_GRAPH = None
_GRAPH_MTIME = None
_GRAPH_LOWER = None   # cached {lowercase name: node}, rebuilt only when the graph reloads


# ── vector access ────────────────────────────────────────────────────────────
def fetch_vectors(conn, ids) -> dict[int, list[float]]:
    """{knowledge_id: vector} for ids that have a stored embedding. Best-effort.

    sqlite-vec vec0 tables expose the stored vector via vec_to_json(); if that is
    unavailable we fall back to unpacking the raw float32 blob. Either failure
    just yields fewer vectors, which only softens MMR's diversity term.
    """
    out: dict[int, list[float]] = {}
    ids = list(ids)
    if not ids:
        return out
    qmarks = ",".join("?" * len(ids))
    # preferred: vec_to_json
    try:
        import json
        rows = conn.execute(
            f"SELECT rowid AS id, vec_to_json(embedding) AS j FROM vec_knowledge "
            f"WHERE rowid IN ({qmarks})", ids
        ).fetchall()
        for r in rows:
            try:
                out[int(r["id"])] = json.loads(r["j"])
            except Exception:
                pass
        if out:
            return out
    except Exception:
        pass
    # fallback: raw float32 blob
    try:
        import struct
        rows = conn.execute(
            f"SELECT rowid AS id, embedding AS e FROM vec_knowledge WHERE rowid IN ({qmarks})", ids
        ).fetchall()
        for r in rows:
            blob = r["e"]
            if not blob:
                continue
            n = len(blob) // 4
            if n:
                out[int(r["id"])] = list(struct.unpack(f"<{n}f", blob))
    except Exception:
        pass
    return out


def _unit(v) -> np.ndarray:
    a = np.asarray(v, dtype=np.float32)
    n = float(np.linalg.norm(a))
    return a / n if n > 0 else a


def cosines(query_vec, vecs: dict[int, list[float]]) -> dict[int, float]:
    """{id: cosine(query, doc)} clamped to >=0, for the ids that have a vector."""
    if not query_vec:
        return {}
    try:
        qu = _unit(query_vec)
        return {cid: max(0.0, float(np.dot(qu, _unit(v)))) for cid, v in vecs.items() if v}
    except Exception:
        return {}


# ── MMR rerank ───────────────────────────────────────────────────────────────
def mmr(candidates: list[dict], query_vec, vecs: dict[int, list[float]],
        k: int, lam: float = 0.7) -> list[dict]:
    """Rerank `candidates` (each needs 'id' and 'rel') down to <=k by MMR.

    score(d) = lam * relevance_norm(d) - (1-lam) * max_sim(d, already_selected)
    Higher lam = favour relevance; lower lam = favour diversity.
    """
    if not candidates:
        return []
    if len(candidates) <= k:
        # still dedup-order by relevance; nothing to trim
        return sorted(candidates, key=lambda c: c["rel"], reverse=True)

    rels = [c["rel"] for c in candidates]
    lo, hi = min(rels), max(rels)
    span = (hi - lo) or 1.0
    for c in candidates:
        c["_rn"] = (c["rel"] - lo) / span

    uv = {cid: _unit(v) for cid, v in vecs.items() if v}

    selected: list[dict] = []
    pool = candidates[:]
    while pool and len(selected) < k:
        best = None
        best_score = None
        for c in pool:
            rn = c["_rn"]
            cid = c["id"]
            if selected and cid in uv:
                red = 0.0
                cu = uv[cid]
                for s in selected:
                    su = uv.get(s["id"])
                    if su is not None:
                        sim = float(np.dot(cu, su))
                        if sim > red:
                            red = sim
            else:
                red = 0.0
            score = lam * rn - (1.0 - lam) * red
            if best_score is None or score > best_score:
                best_score = score
                best = c
        selected.append(best)
        pool.remove(best)
    for c in selected:
        c.pop("_rn", None)
    return selected


# ── graph expansion ──────────────────────────────────────────────────────────
def _graph():
    """Parsed knowledge graph, cached in-process by graph.json mtime."""
    global _GRAPH, _GRAPH_MTIME, _GRAPH_LOWER
    try:
        from .paths import GRAPH_PATH
        if not GRAPH_PATH.exists():
            return None
        mt = GRAPH_PATH.stat().st_mtime
        if _GRAPH is not None and _GRAPH_MTIME == mt:
            return _GRAPH
        from . import graph as G
        g = G._load()
        _GRAPH, _GRAPH_MTIME = g, mt
        _GRAPH_LOWER = None   # invalidate the derived lowercase map
        return g
    except Exception:
        return None


def _lower_map(g) -> dict[str, str]:
    """{lowercase node name: node}, built once per graph version (not per query)."""
    global _GRAPH_LOWER
    if _GRAPH_LOWER is None:
        m: dict[str, str] = {}
        for n in g.nodes:
            m.setdefault(str(n).lower(), str(n))
        _GRAPH_LOWER = m
    return _GRAPH_LOWER


def graph_anchors(hits: list[dict], max_hits: int = 5) -> set[str]:
    """Entities to pivot on, taken from the strongest base hits:
    CVE ids mentioned in the text + the hit's vulnerability class (from category)."""
    anchors: set[str] = set()
    for h in hits[:max_hits]:
        text = f"{h.get('title', '')} {h.get('content', '')}"
        for m in CVE_RE.findall(text):
            anchors.add(m.upper())
        cat = (h.get("category") or "")
        if cat.startswith("payload-"):
            vc = cat.split("payload-", 1)[1]
            if vc:
                anchors.add(vc)
        elif cat in _VULN_CLASSES:
            anchors.add(cat)
    return anchors


def related_entities(anchors: set[str], max_entities: int = 12) -> list[str]:
    """Walk the graph from anchors to names of related entities (sibling CVEs,
    techniques, products, CWEs) that are good FTS probes for more knowledge."""
    g = _graph()
    if g is None or g.number_of_nodes() == 0 or not anchors:
        return []
    try:
        lower_map = _lower_map(g)

        related: list[str] = []
        seen = {a.lower() for a in anchors}
        for a in anchors:
            node = lower_map.get(a.lower())
            if not node:
                continue
            nbrs = set(g.successors(node)) | set(g.predecessors(node))
            for nb in nbrs:
                # Skip pivoting through severity buckets: CVEs merely sharing a
                # severity level (HIGH/CRITICAL/…) are not meaningful siblings, and
                # those nodes are huge hubs.
                if g.nodes[nb].get("kind") == "severity":
                    continue
                # Iterate lazily and cap how far we scan a single neighbour, so a
                # very high-degree hub (a popular product/CWE) can't blow up the
                # cost — while still yielding its siblings when they appear early.
                scanned = 0
                for sib in itertools.chain(g.successors(nb), g.predecessors(nb)):
                    scanned += 1
                    if scanned > HUB_CAP:
                        break
                    name = str(sib)
                    low = name.lower()
                    if low in seen:
                        continue
                    kind = g.nodes[sib].get("kind")
                    if kind in ("cve", "technique", "product", "cwe", "vuln-class"):
                        seen.add(low)
                        related.append(name)
                        if len(related) >= max_entities:
                            return related
        return related
    except Exception:
        return []


def expand_ids(conn, anchors: set[str], exclude_ids, limit: int) -> list[int]:
    """Knowledge ids reachable through the graph from `anchors`, via an FTS probe
    on each related entity name. Returns up to `limit` ids not already present."""
    if limit <= 0:
        return []
    names = related_entities(anchors)
    if not names:
        return []
    seen = set(int(i) for i in exclude_ids)
    found: list[int] = []
    for name in names:
        term = name.split("technique:", 1)[-1] if name.lower().startswith("technique:") else name
        term = term.strip().replace('"', "")
        if len(term) < 2:
            continue
        try:
            rows = conn.execute(
                "SELECT knowledge_fts.rowid AS id FROM knowledge_fts "
                "WHERE knowledge_fts MATCH ? ORDER BY bm25(knowledge_fts) LIMIT 2",
                ('"' + term + '"',),
            ).fetchall()
        except Exception:
            continue
        for r in rows:
            rid = int(r["id"])
            if rid in seen:
                continue
            seen.add(rid)
            found.append(rid)
            if len(found) >= limit:
                return found
    return found
