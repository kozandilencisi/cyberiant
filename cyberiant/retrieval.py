"""Hybrid retrieval: semantic (sqlite-vec) + keyword (FTS5 bm25), combined with
Reciprocal Rank Fusion (RRF), then refined by graph expansion + MMR reranking.

Pipeline:
  1. RRF fuses vector and keyword result lists by *rank position* (immune to the
     cosine-vs-bm25 score-scale mismatch), with a small source-confidence /
     feedback nudge so verified, useful knowledge edges out on ties.
  2. Graph expansion (rerank.expand_ids) adds knowledge reachable through the
     NetworkX graph — sibling CVEs, related techniques — that pure lexical/vector
     search misses. These enter at a modest relevance.
  3. Cross-encoder rerank (crossencoder) — optional — re-scores the fused pool by
     true (query, passage) relevance, recovering matches a single averaged vector
     misses (rare CVE ids, function/payload tokens). Skipped silently when its
     model isn't installed, so it never breaks an offline build.
  4. MMR reranking (rerank.mmr) trims the wide candidate pool to a diverse,
     non-redundant top-k, so near-duplicates don't crowd the context window.

Steps 2–4 are best-effort: any failure falls back to the plain RRF top-k, so
results are never worse than the pre-rerank build. They can be disabled via
config ([retrieval] rerank / graph_expand / cross_encoder).
"""
from __future__ import annotations

from . import config, embeddings, rerank, vectorstore

RRF_K = 60  # standard RRF dampening constant


def _num(key: str, default, cast):
    """Read a numeric config value, falling back to the default on a bad (e.g.
    hand-edited non-numeric) config entry — so a misconfigured config.toml can
    never make search() raise where it used to return RRF results."""
    try:
        return cast(config.get(key, default))
    except (ValueError, TypeError):
        return default


def _fts_query(q: str) -> str:
    terms = [t for t in "".join(c if (c.isalnum() or c.isspace()) else " " for c in q).split() if len(t) > 1]
    return " OR ".join(terms) if terms else '""'


# Verification-status trust multipliers so answers lean on CORRECT information:
# corroborated/verified knowledge is rewarded, disputed/outdated is penalised,
# the bulk 'archived' (repo-cloned) sits just below neutral. Gentle + bounded —
# relevance still dominates ranking.
VERIFICATION_WEIGHT = {
    "verified": 1.15, "cross-referenced": 1.10, "source-supported": 1.05,
    "unverified": 1.00, "archived": 0.95, "disputed": 0.70, "outdated": 0.55,
}


def _recency_mult(updated: str | None) -> float:
    """Small boost for fresher knowledge so the brain stays dynamic/up-to-date;
    linear decay to 1.0 over ~2 years, bounded by [retrieval].recency_weight."""
    rw = _num("retrieval.recency_weight", 0.1, float)
    if rw <= 0 or not updated:
        return 1.0
    try:
        from datetime import datetime, timezone
        dt = datetime.strptime(updated, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        age_days = (datetime.now(timezone.utc) - dt).days
        return 1.0 + rw * max(0.0, 1.0 - age_days / 730.0)
    except Exception:
        return 1.0


def _trust(row) -> float:
    """confidence × verification × recency — so a verified, fresh entry outranks a
    stale or disputed one on a tie, without overriding genuine relevance."""
    conf = 0.85 + 0.15 * float(row["confidence"] or 0.5)
    try:
        vstatus = (row["verification_status"] or "").strip().lower()
    except Exception:
        vstatus = ""
    try:
        upd = row["updated"]
    except Exception:
        upd = None
    return conf * VERIFICATION_WEIGHT.get(vstatus, 1.0) * _recency_mult(upd)


def _row_to_hit(rid: int, fused_score: float, row) -> dict:
    rel = fused_score * _trust(row) + 0.003 * float(row["feedback_boost"] or 0)   # feedback learning
    return {
        "id": rid, "score": round(rel, 5), "rel": rel,
        "title": row["title"], "content": row["content"],
        "category": row["category"], "source": row["source_ref"],
        "verification": row["verification_status"],
    }


def search(query: str, k: int | None = None) -> list[dict]:
    k = k or _num("retrieval.top_k", 8, int)
    pool_factor = _num("retrieval.pool_factor", 6, int)
    pool = max(k * pool_factor, 30)
    conn = vectorstore.vconnect()
    try:
        qv = None
        vec_ids: list[int] = []
        try:
            qv = embeddings.embed_one(query)
            vec_ids = [rid for rid, _ in vectorstore.search(conn, qv, k=pool)]
        except Exception:
            pass

        kw_ids: list[int] = []
        try:
            rows = conn.execute(
                "SELECT knowledge_fts.rowid AS id FROM knowledge_fts "
                "WHERE knowledge_fts MATCH ? ORDER BY bm25(knowledge_fts) LIMIT ?",
                (_fts_query(query), pool),
            ).fetchall()
            kw_ids = [int(r["id"]) for r in rows]
        except Exception:
            pass

        if not vec_ids and not kw_ids:
            return []

        vw = _num("retrieval.vector_weight", 0.6, float)
        kw = _num("retrieval.keyword_weight", 0.4, float)
        fused: dict[int, float] = {}
        for rank, rid in enumerate(vec_ids):
            fused[rid] = fused.get(rid, 0.0) + vw / (RRF_K + rank + 1)
        for rank, rid in enumerate(kw_ids):
            fused[rid] = fused.get(rid, 0.0) + kw / (RRF_K + rank + 1)

        def load_meta(ids: list[int]) -> dict[int, object]:
            if not ids:
                return {}
            qmarks = ",".join("?" * len(ids))
            return {
                int(r["id"]): r
                for r in conn.execute(
                    f"SELECT id,title,content,category,source_ref,confidence,verification_status,updated,"
                    f"COALESCE(feedback_boost,0) AS feedback_boost "
                    f"FROM knowledge WHERE id IN ({qmarks})", ids
                )
            }

        meta = load_meta(list(fused))
        candidates: list[dict] = []
        for rid, fs in fused.items():
            row = meta.get(rid)
            if row:
                candidates.append(_row_to_hit(rid, fs, row))

        if not candidates:
            return []

        rerank_on = bool(config.get("retrieval.rerank", True)) and qv is not None
        boost = _num("retrieval.graph_boost", 0.2, float)
        floor = _num("retrieval.graph_min_sim", 0.3, float)

        # ── graph layer: find knowledge structurally connected to the query's
        # anchors (sibling CVEs via shared product/CWE, related techniques). Used
        # BOTH to reward connected items already retrieved AND to add connected
        # items the direct search missed. Best-effort; empty on any failure.
        connected: set[int] = set()
        extra_ids: list[int] = []
        if bool(config.get("retrieval.graph_expand", True)):
            try:
                ordered = sorted(candidates, key=lambda c: c["rel"], reverse=True)
                anchors = rerank.graph_anchors(ordered)
                exp_cap = _num("retrieval.graph_expand_max", max(k, 6), int)
                connected = set(rerank.expand_ids(conn, anchors, set(), exp_cap * 2 + len(candidates)))
                pool_ids = {c["id"] for c in candidates}
                extra_ids = [i for i in connected if i not in pool_ids][:exp_cap]
            except Exception:
                connected, extra_ids = set(), []

        # Fetch vectors once for the whole pool (direct + expanded); shared by the
        # expanded-item relevance scoring below AND by MMR.
        vecs: dict[int, list[float]] = {}
        if rerank_on or extra_ids:
            try:
                vecs = rerank.fetch_vectors(conn, [c["id"] for c in candidates] + extra_ids)
            except Exception:
                vecs = {}
        qcos = rerank.cosines(qv, vecs) if qv else {}

        # Reward direct hits that are structurally connected (the graph "pivot"
        # signal), so same-product / same-CWE siblings rise above merely
        # text-similar matches. Bounded multiplier → re-ranks but can't dominate.
        if connected and boost > 0:
            for c in candidates:
                if c["id"] in connected:
                    c["rel"] *= (1.0 + boost)
                    c["score"] = round(c["rel"], 5)
                    c["graph_linked"] = True

        # Add connected items the direct search missed, at a *fair* relevance = their
        # cosine similarity to the query mapped into the pool's relevance band, with a
        # floor-gated graph reward so a relevant pivot can earn a slot while a weak
        # connection stays low.
        if extra_ids:
            try:
                dir_rels = [c["rel"] for c in candidates]
                lo_rel, hi_rel = min(dir_rels), max(dir_rels)
                # band is a MULTIPLIER on pos in [0,1]; when all direct scores are
                # equal it must be 0 so an expanded item ties (never exceeds) them.
                band = max(0.0, hi_rel - lo_rel)
                emeta = load_meta(extra_ids)
                for rid in extra_ids:
                    row = emeta.get(rid)
                    if not row:
                        continue
                    sim = qcos.get(rid, 0.0)
                    pos = min(1.0, sim + boost) if sim >= floor else sim
                    h = _row_to_hit(rid, 0.0, row)
                    h["rel"] = lo_rel + pos * band
                    h["score"] = round(h["rel"], 5)
                    h["expanded"] = True
                    h["graph_linked"] = True
                    candidates.append(h)
            except Exception:
                pass

        # ── cross-encoder relevance rerank (optional, best-effort, offline-safe) ─
        # Re-score the fused+expanded pool by TRUE (query, passage) relevance with a
        # joint cross-encoder, catching matches single-vector cosine + MMR miss
        # (rare CVE ids, function names, payload tokens). No model, e.g. a fresh
        # offline install before setup pulled it → pool keeps its RRF/graph rel.
        try:
            from . import crossencoder
            if crossencoder.available():
                # Cross-encoding is O(pool) model passes on CPU, so only re-score a
                # strong SHORTLIST (top ce_in by RRF/graph rel), not the whole pool.
                ce_in = _num("retrieval.ce_in", 24, int)
                candidates.sort(key=lambda c: c["rel"], reverse=True)
                shortlist = candidates[:max(ce_in, k)]
                ce = crossencoder.rerank(query, shortlist)
                if ce:
                    lo = min(ce.values()); span = (max(ce.values()) - lo) or 1.0
                    for c in shortlist:
                        s = ce.get(c["id"], lo)
                        c["rel"] = (s - lo) / span
                        if c.get("graph_linked") and boost > 0:
                            c["rel"] *= (1.0 + boost)   # keep the graph pivot reward
                        c["score"] = round(c["rel"], 5)
                        c["reranked"] = True
                    # hand MMR only the strongest slice, so diversity reorders the
                    # best candidates and CPU cost stays bounded.
                    ce_cfg = _num("retrieval.ce_keep", 0, int)
                    ce_keep = ce_cfg if ce_cfg > 0 else max(2 * k, 12)
                    shortlist.sort(key=lambda c: c["rel"], reverse=True)
                    candidates = shortlist[:max(ce_keep, k)]
        except Exception:
            pass

        # ── MMR rerank → diverse, non-redundant top-k (best-effort) ──────────
        if rerank_on:
            try:
                lam = _num("retrieval.mmr_lambda", 0.7, float)
                reranked = rerank.mmr(candidates, qv, vecs, k, lam=lam)
                if reranked:
                    for c in reranked:
                        c.pop("rel", None)
                    return reranked
            except Exception:
                pass

        # ── fallback: plain RRF ordering ────────────────────────────────────
        candidates.sort(key=lambda c: c["rel"], reverse=True)
        for c in candidates:
            c.pop("rel", None)
        return candidates[:k]
    finally:
        conn.close()


# ── fast programmatic recall ─────────────────────────────────────────────────
# search() is the high-quality path for `ask` (graph expansion + MMR + optional
# cross-encoder; ~1s). Scripts that just need the relevant rows quickly use
# recall(): RRF hybrid (vector + keyword) ONLY — no graph/MMR/cross-encoder — so
# it is several times faster, with a short in-process TTL cache so repeated or
# polling calls are effectively free.
_RECALL_CACHE: dict = {}
_RECALL_MAX = 256


def _recall_ttl() -> float:
    return _num("retrieval.recall_cache_ttl", 300.0, float)


def recall(query: str, k: int | None = None, mode: str = "fast") -> list[dict]:
    """Fast retrieval for programmatic callers.

    mode="fast" (default): RRF fusion of semantic + keyword hits only — no graph
    expansion, MMR, or cross-encoder — the quickest accurate path.
    mode="full": delegate to search() (the `ask` pipeline) when quality matters
    more than latency. Results are cached in-process for retrieval.recall_cache_ttl
    seconds (0 disables); the cache is cleared whenever the brain is written to via
    invalidate_recall_cache().
    """
    import time
    k = k or _num("retrieval.top_k", 8, int)
    ck = (query, k, mode)
    ttl = _recall_ttl()
    if ttl > 0:
        hit = _RECALL_CACHE.get(ck)
        if hit is not None and (time.time() - hit[0]) < ttl:
            return hit[1]
    res = search(query, k) if mode == "full" else _fast_rrf(query, k)
    if ttl > 0:
        if len(_RECALL_CACHE) >= _RECALL_MAX:
            _RECALL_CACHE.clear()
        _RECALL_CACHE[ck] = (time.time(), res)
    return res


def invalidate_recall_cache() -> None:
    """Drop the recall cache (call after writing new knowledge)."""
    _RECALL_CACHE.clear()


def _fast_rrf(query: str, k: int) -> list[dict]:
    pool = max(k * 4, 24)
    conn = vectorstore.vconnect()
    try:
        vec_ids: list[int] = []
        try:
            qv = embeddings.embed_one(query)
            vec_ids = [rid for rid, _ in vectorstore.search(conn, qv, k=pool)]
        except Exception:
            pass
        kw_ids: list[int] = []
        try:
            rows = conn.execute(
                "SELECT knowledge_fts.rowid AS id FROM knowledge_fts "
                "WHERE knowledge_fts MATCH ? ORDER BY bm25(knowledge_fts) LIMIT ?",
                (_fts_query(query), pool),
            ).fetchall()
            kw_ids = [int(r["id"]) for r in rows]
        except Exception:
            pass
        if not vec_ids and not kw_ids:
            return []
        vw = _num("retrieval.vector_weight", 0.6, float)
        kw = _num("retrieval.keyword_weight", 0.4, float)
        fused: dict[int, float] = {}
        for rank, rid in enumerate(vec_ids):
            fused[rid] = fused.get(rid, 0.0) + vw / (RRF_K + rank + 1)
        for rank, rid in enumerate(kw_ids):
            fused[rid] = fused.get(rid, 0.0) + kw / (RRF_K + rank + 1)
        top = sorted(fused, key=lambda i: fused[i], reverse=True)[: k * 2]
        qmarks = ",".join("?" * len(top))
        meta = {
            int(r["id"]): r
            for r in conn.execute(
                f"SELECT id,title,content,category,source_ref,confidence,verification_status,updated,"
                f"COALESCE(feedback_boost,0) AS feedback_boost FROM knowledge WHERE id IN ({qmarks})", top)
        }
        out: list[dict] = []
        for rid in top:
            row = meta.get(rid)
            if row:
                out.append(_row_to_hit(rid, fused[rid], row))
        out.sort(key=lambda c: c["rel"], reverse=True)
        for c in out:
            c.pop("rel", None)
        return out[:k]
    finally:
        conn.close()
