"""Reasoning helpers for a small-window local model.

- deep_retrieve(): decompose a question into focused sub-questions, retrieve each
  with a fresh query, and RRF-merge the union — better recall than one embedding
  (query-decomposition / map-reduce retrieval).
- compact(): when a message history nears the model's context window, summarise
  the older turns into a structured checkpoint and keep the recent turns verbatim,
  so long agent / ops runs stay coherent instead of overflowing the window.
- context_window() / estimate_tokens(): conservative budget helpers.
"""
from __future__ import annotations

import re

import httpx

from . import config, llm, retrieval


def context_window(default: int = 8192) -> int:
    """Real n_ctx from the running llama.cpp server, else config / default."""
    try:
        api = str(config.get("llm.llamacpp_api", "http://127.0.0.1:8080/v1"))
        base = api.rstrip("/")
        if base.endswith("/v1"):
            base = base[:-3]
        r = httpx.get(base.rstrip("/") + "/props", timeout=2.0)
        if r.status_code == 200:
            j = r.json()
            n = (j.get("default_generation_settings", {}) or {}).get("n_ctx") or j.get("n_ctx")
            if n:
                return int(n)
    except Exception:
        pass
    return int(config.get("llm.num_ctx", default) or default)


def estimate_tokens(text: str) -> int:
    """Conservative upper-bound token estimate (no tokenizer needed)."""
    if not text:
        return 0
    return max(len(text) // 3, len(text.encode("utf-8", "ignore")) // 4)


def subquestions(question: str, n: int = 4) -> list[str]:
    """Decompose a question into focused, non-overlapping sub-questions."""
    system = (
        "Decompose the user's security question into at most "
        f"{n} focused, non-overlapping sub-questions that together fully cover it. "
        "Output ONLY the sub-questions, one per line, no numbering, no preamble. "
        "If the question is already atomic, output it unchanged on one line.")
    try:
        out = llm.chat([{"role": "system", "content": system},
                        {"role": "user", "content": question}], max_tokens=250)
    except Exception:
        return [question]
    lines = [re.sub(r"^\s*[-*\d.)]+\s*", "", ln).strip() for ln in (out.get("content") or "").splitlines()]
    subs = [s for s in lines if s and len(s) > 3][:n]
    return subs or [question]


def deep_retrieve(question: str, k: int = 6, per_sub: int = 5) -> list[dict]:
    """Map-reduce retrieval: decompose -> retrieve each sub-question with a fresh
    query -> RRF-merge the union -> return the top-k deduped hits."""
    queries = list(dict.fromkeys([question] + subquestions(question)))
    scores: dict = {}
    byid: dict = {}
    for q in queries:
        try:
            hits = retrieval.search(q, k=per_sub)
        except Exception:
            continue
        for rank, h in enumerate(hits, 1):
            hid = h.get("id")
            if hid is None:
                continue
            byid.setdefault(hid, h)
            scores[hid] = scores.get(hid, 0.0) + 1.0 / (60 + rank)   # reciprocal-rank fusion
    ranked = sorted(scores, key=lambda i: scores[i], reverse=True)[:k]
    return [byid[i] for i in ranked]


_COMPACT_SYS = (
    "You are compacting a long security-analysis session to fit a small context "
    "window. Summarise the conversation so far under these exact headings, preserving "
    "VERBATIM any payloads, commands, URLs, credentials, errors and concrete findings:\n"
    "# Objective\n# Findings\n# Key facts / recon\n# Work done\n"
    "# Failed attempts / dead ends\n# Next step\n"
    "Be terse; keep only what future steps need. This is a checkpoint, not prose.")


def compact(messages: list[dict], *, keep_tail: int = 4, reserve: int = 1024) -> list[dict]:
    """If `messages` nears the model window, replace the head (all but the last
    `keep_tail`) with a structured checkpoint; keep the recent turns verbatim.
    Returns a new message list (unchanged if within budget)."""
    if len(messages) <= keep_tail + 1:
        return messages
    budget = context_window() - reserve
    used = sum(estimate_tokens(m.get("content", "")) for m in messages)
    if used <= budget:
        return messages
    head, tail = messages[:-keep_tail], messages[-keep_tail:]
    convo = "\n\n".join(f"[{m.get('role')}] {m.get('content', '')}" for m in head)
    try:
        out = llm.chat([{"role": "system", "content": _COMPACT_SYS},
                        {"role": "user", "content": convo[:12000]}], max_tokens=800)
        summary = (out.get("content") or "").strip()
    except Exception:
        summary = ""
    if not summary:
        return messages
    return [{"role": "system", "content": "CHECKPOINT (compacted earlier history):\n" + summary}] + tail
