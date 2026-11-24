"""Semantic embeddings via Ollama (nomic-embed-text, 768-dim) — deliberately
separate from the chat LLM so the brain's vectors never change when the chat
model does.

A content-addressed cache (embed_cache) sits in front of Ollama: identical texts
(repeated queries, re-queried topics, re-ingested documents) return instantly
from a local SQLite file instead of a network round-trip. The cache is
best-effort and can be disabled with llm.embed_cache = false; with it off,
behaviour is exactly the original direct-to-Ollama path.
"""
from __future__ import annotations

from . import config, embed_cache, ollama


def _model() -> str:
    return str(config.get("llm.embed_model", "nomic-embed-text"))


def _cache_on() -> bool:
    return bool(config.get("llm.embed_cache", True))


def embed_one(text: str) -> list[float]:
    on = _cache_on()
    if on:
        hit = embed_cache.get(_model(), text)
        if hit is not None:
            return hit
    vec = ollama.embed(text)
    if on and vec:
        embed_cache.put(_model(), text, vec)
    return vec


def embed_many(texts: list[str]) -> list[list[float]]:
    if not texts:
        return []
    on = _cache_on()
    model = _model() if on else ""

    results: list[list[float] | None] = [None] * len(texts)
    todo_idx: list[int] = []
    todo_txt: list[str] = []
    for i, t in enumerate(texts):
        if on:
            hit = embed_cache.get(model, t)
            if hit is not None:
                results[i] = hit
                continue
        todo_idx.append(i)
        todo_txt.append(t)

    if todo_txt:
        out = ollama.embed(todo_txt)
        if out and isinstance(out[0], (int, float)):   # server returned a single vector
            out = [out]
        for j, i in enumerate(todo_idx):
            v = out[j] if j < len(out) else []
            results[i] = v
            if on and v:
                embed_cache.put(model, texts[i], v)

    return [r if r is not None else [] for r in results]


def dim() -> int:
    return len(embed_one("dimension probe"))
