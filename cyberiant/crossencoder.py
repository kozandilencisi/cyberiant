"""Optional cross-encoder relevance reranker (FlashRank — ONNX, CPU, no PyTorch).

Sits between RRF+graph fusion and the MMR diversity trim in retrieval.search().
A *bi-encoder* (nomic-embed) turns query and passage into one vector each and
compares by cosine — fast, but a terse-but-perfect passage with a mediocre
embedding can lose to a fluffy-but-similar one. A *cross-encoder* scores the
(query, passage) pair jointly — every query token attends to every passage
token — so it recovers true relevance, especially the rare identifiers security
retrieval lives on (specific CVE ids, function names, payload tokens) that a
single averaged vector blurs. MMR then diversifies the cross-encoder's best.

Strictly best-effort and OFFLINE-SAFE. If FlashRank isn't installed, or its
model hasn't been fetched yet (a fresh offline install before `cyberiant setup`
has pulled it), available() is False and retrieval silently keeps its RRF+MMR
ranking — never worse than before. Nothing here ever raises into search().

The model is a tiny ONNX cross-encoder (default ms-marco-TinyBERT-L-2-v2, ~4 MB;
set [retrieval].reranker_model to ms-marco-MiniLM-L-12-v2 for higher quality at
more CPU cost) cached under <models>/reranker; onnxruntime runs it on CPU.
"""
from __future__ import annotations

import os
from pathlib import Path

from . import config

# Module-level singletons so the model loads at most once per process.
_RANKER = None
_TRIED_LOAD = False   # we attempted a no-download load and it failed → don't retry every query


def _model_name() -> str:
    return str(config.get("retrieval.reranker_model", "ms-marco-TinyBERT-L-2-v2")).strip() \
        or "ms-marco-TinyBERT-L-2-v2"


def _cache_dir() -> Path:
    env = os.environ.get("CYBERIANT_RERANK_CACHE")
    if env:
        return Path(env).expanduser()
    try:
        from . import dist
        return dist.models_dir() / "reranker"
    except Exception:
        return Path.home() / ".cyberiant" / "reranker"


def _get_ranker(download: bool = False):
    """Return a cached FlashRank Ranker, or None if unavailable.

    download=False (the query path) only loads a model already in the cache, so
    an offline install never blocks a search on a network timeout. download=True
    (first-run setup) permits the one-time model fetch.
    """
    global _RANKER, _TRIED_LOAD
    if _RANKER is not None:
        return _RANKER
    if _TRIED_LOAD and not download:
        return None
    if not download:
        _TRIED_LOAD = True
    try:
        from flashrank import Ranker
    except Exception:
        return None
    # flashrank / huggingface_hub reconfigure logging on import; re-quiet them so
    # the reranker never makes httpx print request lines into the console.
    import logging as _lg
    for _n in ("httpx", "httpcore", "flashrank", "huggingface_hub", "onnxruntime"):
        _lg.getLogger(_n).setLevel(_lg.WARNING)
    cache = _cache_dir()
    try:
        cache.mkdir(parents=True, exist_ok=True)
    except Exception:
        pass
    model = _model_name()
    # Offline guard: on the query path, only proceed if the model is already
    # extracted in the cache — otherwise FlashRank would try to download it.
    if not download and not (cache / model).exists():
        return None
    try:
        _RANKER = Ranker(model_name=model, cache_dir=str(cache))
        return _RANKER
    except Exception:
        _RANKER = None
        return None


def available() -> bool:
    """True only if cross-encoder reranking is enabled AND a model is loadable
    from cache right now (no network)."""
    if not bool(config.get("retrieval.cross_encoder", True)):
        return False
    return _get_ranker(download=False) is not None


def ensure_model() -> bool:
    """Download + load the reranker model if missing. Needs network; called by
    first-run setup. Best-effort — returns True on success, False otherwise."""
    if not bool(config.get("retrieval.cross_encoder", True)):
        return False
    try:
        return _get_ranker(download=True) is not None
    except Exception:
        return False


def rerank(query: str, candidates: list[dict]) -> dict | None:
    """Return {knowledge_id: cross_encoder_score} for `candidates`, or None if the
    reranker is unavailable or errors. Does not mutate `candidates`.

    Each candidate must have 'id'; 'title'/'content' supply the passage text.
    """
    ranker = _get_ranker(download=False)
    if ranker is None or not candidates:
        return None
    try:
        from flashrank import RerankRequest
        passages = []
        for c in candidates:
            txt = f"{c.get('title', '')}\n{c.get('content', '')}".strip()
            if not txt:
                txt = str(c.get("id"))
            passages.append({"id": c["id"], "text": txt[:4000]})
        results = ranker.rerank(RerankRequest(query=query, passages=passages))
        return {int(r["id"]): float(r["score"]) for r in results}
    except Exception:
        return None
