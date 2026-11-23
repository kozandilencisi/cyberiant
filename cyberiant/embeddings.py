"""Semantic embeddings via Ollama (nomic-embed-text, 768-dim) — deliberately
separate from the chat LLM so the brain's vectors never change when the chat
model does."""
from __future__ import annotations

from . import ollama


def embed_one(text: str) -> list[float]:
    return ollama.embed(text)


def embed_many(texts: list[str]) -> list[list[float]]:
    if not texts:
        return []
    out = ollama.embed(texts)
    if out and isinstance(out[0], (int, float)):   # server returned a single vector
        return [out]
    return out


def dim() -> int:
    return len(embed_one("dimension probe"))
