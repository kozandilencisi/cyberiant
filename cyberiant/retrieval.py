"""Hybrid retrieval: semantic (sqlite-vec) + keyword (FTS5 bm25), combined with
Reciprocal Rank Fusion (RRF).

RRF fuses by *rank position* in each result list, not raw scores, so it is immune
to the score-scale mismatch between cosine distance and bm25 (which previously let
weakly-related items outrank obvious matches). A small source-confidence nudge is
applied last so verified knowledge edges out unverified on ties.
"""
from __future__ import annotations

from . import config, embeddings, vectorstore

RRF_K = 60  # standard RRF dampening constant


def _fts_query(q: str) -> str:
    terms = [t for t in "".join(c if (c.isalnum() or c.isspace()) else " " for c in q).split() if len(t) > 1]
    return " OR ".join(terms) if terms else '""'


def search(query: str, k: int | None = None) -> list[dict]:
    k = k or int(config.get("retrieval.top_k", 8))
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

        vw = float(config.get("retrieval.vector_weight", 0.6))
        kw = float(config.get("retrieval.keyword_weight", 0.4))
        fused: dict[int, float] = {}
        for rank, rid in enumerate(vec_ids):
            fused[rid] = fused.get(rid, 0.0) + vw / (RRF_K + rank + 1)
        for rank, rid in enumerate(kw_ids):
            fused[rid] = fused.get(rid, 0.0) + kw / (RRF_K + rank + 1)

        ids = list(fused)
        qmarks = ",".join("?" * len(ids))
        meta = {
            int(r["id"]): r
            for r in conn.execute(
                f"SELECT id,title,content,category,source_ref,confidence,verification_status,updated,"
                f"COALESCE(feedback_boost,0) AS feedback_boost "
                f"FROM knowledge WHERE id IN ({qmarks})", ids
            )
        }

        results: list[dict] = []
        for rid, fs in fused.items():
            row = meta.get(rid)
            if not row:
                continue
            trust = 0.85 + 0.15 * float(row["confidence"] or 0.5)   # gentle: relevance dominates
            score = fs * trust + 0.003 * float(row["feedback_boost"] or 0)   # feedback learning
            results.append({
                "id": rid, "score": round(score, 5),
                "title": row["title"], "content": row["content"],
                "category": row["category"], "source": row["source_ref"],
                "verification": row["verification_status"],
            })
        results.sort(key=lambda r: r["score"], reverse=True)
        return results[:k]
    finally:
        conn.close()
