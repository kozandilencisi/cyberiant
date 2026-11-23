"""Configuration: built-in defaults merged with ~/.cyberiant/config.toml.

CYBERIANT never edits Ollama / Hermes / OpenCode config. Only keys you set in
config.toml override the defaults below.
"""
from __future__ import annotations

import tomllib
from typing import Any

from .paths import CONFIG_PATH

DEFAULTS: dict[str, Any] = {
    "llm": {
        "provider": "llamacpp",              # "llamacpp" = Inkling via llama-server (:8080) | "ollama"
        "model": "inkling-2-mini-uncensored",
        "llamacpp_api": "http://127.0.0.1:8080/v1",
        "ollama_host": "http://127.0.0.1:11434",   # embeddings + alternative chat models
        "embed_model": "nomic-embed-text",   # 768-dim, via Ollama; independent of the chat LLM
        "num_ctx": 8192,
        "temperature": 0.3,
    },
    "research": {
        "enabled": True,
        "max_items_per_cycle": 100,
    },
    "retrieval": {
        "top_k": 8,
        "min_trust": 1,
        "vector_weight": 0.6,
        "keyword_weight": 0.3,
        "recency_weight": 0.1,
    },
    "permissions": {
        "auto_approve": "low",
        "allowed_roots": ["~"],
    },
    "security": {
        "bind_host": "127.0.0.1",
    },
    "archive": {
        # Bulk repository archive. Defaults to A: (650 GB free) rather than the
        # brief's C:\CYBERIANT (139 GB) because of disk headroom; override here.
        "root": "A:/CYBERIANT/CYBERSECURITY_ARCHIVE",
        "auto_approve_grades": ["A", "B"],   # grades cloned+indexed without manual OK
        "clone_depth": 1,                     # shallow clones (docs/source, not history)
        "max_clone_mb": 500,                  # skip repos whose GitHub size exceeds this
        "max_file_mb": 2,                     # skip individual files larger than this
        "min_stars": 0,
        "discovery_per_query": 50,            # search results per discovery query
        # GitHub token is read from the GITHUB_TOKEN env var, never stored here.
    },
}


def _deep_merge(base: dict, over: dict) -> dict:
    out = dict(base)
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = v
    return out


def load() -> dict:
    cfg = {k: (dict(v) if isinstance(v, dict) else v) for k, v in DEFAULTS.items()}
    if CONFIG_PATH.exists():
        try:
            with open(CONFIG_PATH, "rb") as f:
                user = tomllib.load(f)
            cfg = _deep_merge(cfg, user)
        except Exception:
            pass  # a broken config must never crash the tool; fall back to defaults
    return cfg


def get(path: str, default: Any = None) -> Any:
    cur: Any = load()
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return default
    return cur


def set_values(updates: dict[str, Any]) -> None:
    """Merge dotted-key updates (e.g. {'llm.model': 'x'}) into config.toml."""
    import tomllib

    import tomli_w
    data: dict = {}
    if CONFIG_PATH.exists():
        try:
            with open(CONFIG_PATH, "rb") as f:
                data = tomllib.load(f)
        except Exception:
            data = {}
    for dotted, val in updates.items():
        parts = dotted.split(".")
        d = data
        for p in parts[:-1]:
            d = d.setdefault(p, {})
        d[parts[-1]] = val
    CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    with open(CONFIG_PATH, "wb") as f:
        tomli_w.dump(data, f)
