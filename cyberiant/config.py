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
        "effort": "medium",                  # low | medium | high — answer depth vs speed
        "embed_cache": True,                 # memoise embeddings (content-addressed, own file)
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
        # Rerank + graph-expansion layer (all best-effort; disable to get plain RRF).
        "rerank": True,            # MMR rerank the candidate pool down to a diverse top-k
        "mmr_lambda": 0.7,         # 1.0 = pure relevance, 0.0 = pure diversity
        "pool_factor": 6,          # candidate pool = top_k * pool_factor (rerank headroom)
        "graph_expand": True,      # pull related knowledge via the NetworkX graph
        "graph_expand_max": 6,     # cap on graph-expanded candidates added per query
        "graph_boost": 0.2,        # relevance reward for a graph-connected pivot (0 = compete on cosine alone)
        "graph_min_sim": 0.3,      # a connection must clear this query-cosine floor to be boosted
        # Cross-encoder relevance rerank (FlashRank / ONNX, CPU): re-scores the fused
        # pool by true (query, passage) relevance before MMR. Offline-safe — skipped
        # silently until its model is fetched (cyberiant setup / crossencoder.ensure_model).
        "cross_encoder": True,                        # False = keep RRF + MMR only
        "reranker_model": "ms-marco-TinyBERT-L-2-v2",  # tiny ONNX cross-encoder (~4 MB, fast on CPU)
        "ce_in": 24,               # cross-encode only the top-N RRF/graph candidates (CPU cost cap)
        "ce_keep": 0,              # candidates kept after cross-encoder, before MMR (0 = auto: 2*top_k)
    },
    "permissions": {
        "auto_approve": "low",
        "allowed_roots": ["~"],
    },
    "security": {
        "bind_host": "127.0.0.1",
        # Network egress policy (enforced in net.py). allow_internet is the master
        # switch: True (default) = internet READS allowed to augment answers
        # (research, feeds, model/tool downloads); False = fully air-gapped, no
        # egress at all. Either way CYBERIANT NEVER uploads or shares your documents
        # — the internet is GET/HEAD only, never a request body; brain text only
        # ever reaches the local model + embedding endpoints.
        "allow_internet": True,
        "egress_allowlist": [],   # [] = any internet host (read-only); else a host allowlist
    },
    "sources": {
        "per_source": 12,        # entries fetched per feed
        "enabled": [],           # [] = all registered sources; else a name allowlist
    },
    "remote": {
        # Remote execution backend — run externally-installed security tools on a
        # remote Linux/Kali host (e.g. one reachable over Tailscale) when the local
        # Windows host lacks them. SSH carries ONLY the tool + external-target argv;
        # it NEVER transmits the brain's documents/knowledge (net.py's upload
        # guarantee is preserved by construction — see remote.py). Host-specific
        # values live in your local ~/.cyberiant/config.toml, never in the repo.
        "kali": {
            "enabled": False,         # master switch; set True once access is granted
            "host": "",               # Tailscale IP or MagicDNS name of the Kali box
            "user": "kali",           # SSH user
            "port": 22,
            "key": "",                # private-key path; "" → ~/.ssh/cyberiant_kali if present
            "connect_timeout": 12,    # SSH connect timeout (s)
            "exec_timeout": 300,      # default remote command timeout (s)
        },
    },
    "deepsearch": {
        "include_arxiv": True,   # also query arXiv cs.CR live during deepsearch
        "max_depth": 1,          # recursion depth for discovered sub-concepts (0 = no recursion)
        "max_repos": 8,          # GitHub results per stage
        "max_cves": 8,           # NVD results per stage
        "max_memory": 6,         # prior-knowledge hits per stage
        "budget": 12,            # hard cap on total source-gather operations (anti-infinite-loop)
        "synthesize": False,     # add an LLM narrative (slow on the local model); report is structured either way
    },
    "archive": {
        # Bulk repository archive. Empty = <brain home>/archive; set any path to
        # override (point it at a volume with plenty of free space).
        "root": "",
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


_CACHE: dict | None = None
_CACHE_KEY: tuple | None = None   # (exists, mtime) of config.toml when cached


def load() -> dict:
    # config.get() is called ~a dozen times per retrieval query; without this
    # cache each call re-stat/open/parse/merged config.toml from disk. Cache the
    # merged result keyed by the file's mtime, so an external edit (or set_values,
    # which rewrites the file and thus bumps the mtime) is still picked up.
    global _CACHE, _CACHE_KEY
    try:
        key = (True, CONFIG_PATH.stat().st_mtime) if CONFIG_PATH.exists() else (False, None)
    except Exception:
        key = None
    if _CACHE is not None and key is not None and key == _CACHE_KEY:
        return _CACHE

    cfg = {k: (dict(v) if isinstance(v, dict) else v) for k, v in DEFAULTS.items()}
    if CONFIG_PATH.exists():
        try:
            with open(CONFIG_PATH, "rb") as f:
                user = tomllib.load(f)
            cfg = _deep_merge(cfg, user)
        except Exception:
            pass  # a broken config must never crash the tool; fall back to defaults

    if key is not None:
        _CACHE, _CACHE_KEY = cfg, key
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
