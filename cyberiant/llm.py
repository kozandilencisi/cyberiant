"""Unified chat interface — the brain's model-independent front door.

Routes chat to the configured provider:
  * 'llamacpp' : Inkling-2-Mini-Uncensored served by llama-server's OpenAI API (:8080)
  * 'ollama'   : any installed Ollama model (:11434)

Embeddings always go through Ollama (nomic-embed-text), independent of the chat
model, so the semantic memory is identical no matter which chat LLM is active.
Inkling is a reasoning model, so responses may carry both 'reasoning' and the
final 'content'; callers use 'content'.
"""
from __future__ import annotations

import os
from pathlib import Path

import httpx

from . import config, ollama


# ── Install-relative path resolution (no hard-coded drives) ──────────────────
# Model/script locations resolve from the install root (the folder holding app/,
# models/ and scripts/) or an env override, so the package is portable and leaks
# no machine-specific paths.
def _install_root() -> Path:
    env = os.environ.get("CYBERIANT_ROOT")
    if env:
        return Path(env).expanduser()
    return Path(__file__).resolve().parents[2]


def _models_dir() -> Path:
    return Path(os.environ.get("CYBERIANT_MODELS") or (_install_root() / "models"))


def _scripts_dir() -> Path:
    return Path(os.environ.get("CYBERIANT_SCRIPTS") or (_install_root() / "scripts"))


def provider() -> str:
    return str(config.get("llm.provider", "llamacpp")).lower()


def model() -> str:
    return str(config.get("llm.model", "inkling-2-mini-uncensored"))


# ── Model profiles ──────────────────────────────────────────────────────────
# Switchable chat backends. Only ONE is GPU-resident at a time (6 GB VRAM) and
# all serve the same llama.cpp port (:8080), so switching RELOADS the active
# model. 'alias' is the served name. 'launch'/'model_file' are RESOLVED from the
# install root below (no hard-coded paths in source). The portable installer
# (dist.py, serve.py) uses 'filename' (under <install>/models) + 'url' to fetch
# and run models directly.
MODEL_PROFILES: dict[str, dict] = {
    "inkling": {
        "label": "Inkling-2-Mini-Uncensored",
        "alias": "inkling-2-mini-uncensored",
        "launch_script": "start-inkling.cmd",
        "filename": "Inkling-2-Mini-Uncensored-AD-Q4_K.gguf",
        "url": None, "url_mirror": None, "approx_bytes": 16_000_000_000,
        "distributable": False,          # 16 GB + CPU-spill: excluded from the installer
        "ctx_tokens": 65536, "gpu_layers": 99,
        "size":  "26B MoE Q4_K",
        "speed": "~9 tok/s (CPU-spill)",
        "ctx":   "64K",
        "note":  "deepest reasoning; shared with Hermes long-context",
    },
    "qwen-coder": {
        "label": "Qwen2.5-Coder-7B (abliterated)",
        "alias": "qwen-coder-7b-abliterated",
        "launch_script": "start-qwen-coder.cmd",
        "filename": "Qwen2.5-Coder-7B-Instruct-abliterated-Q4_K_M.gguf",
        "url": "https://huggingface.co/bartowski/Qwen2.5-Coder-7B-Instruct-abliterated-GGUF/resolve/a416f57ecabe9841551055493e6945895e54e135/Qwen2.5-Coder-7B-Instruct-abliterated-Q4_K_M.gguf",
        "url_mirror": "https://huggingface.co/mradermacher/Qwen2.5-Coder-7B-Instruct-abliterated-GGUF/resolve/f9a10af6d18b4c26072b8e3ca8e64dd76139f6f7/Qwen2.5-Coder-7B-Instruct-abliterated.Q4_K_M.gguf",
        # pinned to immutable HF commits; SHA-256 = the files' LFS oids (verified on download)
        "sha256": "fdf02c16fb654ff60b2c30f1e91573ebc603a7084df3449df89120dca2b18170",
        "sha256_mirror": "faa3bca10192d6186d8f0aed88232f28d1db3c0508444df8c79688de7e858458",
        "approx_bytes": 4_683_000_000,
        "distributable": True, "default_download": True,
        "ctx_tokens": 16384, "gpu_layers": 99,
        "size":  "7B Q4_K_M",
        "speed": "~16-42 tok/s (full GPU)",
        "ctx":   "16K",
        "note":  "balanced; best for code / exploit / CVE analysis  [DEFAULT]",
    },
    "mini": {
        "label": "Qwen2.5-3B (abliterated) [mini]",
        "alias": "qwen-mini-3b-abliterated",
        "launch_script": "start-qwen-mini.cmd",
        "filename": "Qwen2.5-3B-Instruct-abliterated.Q4_K_M.gguf",
        "url": "https://huggingface.co/mradermacher/Qwen2.5-3B-Instruct-abliterated-GGUF/resolve/498012a2bd4b734c32bab6133a121ecb8ba14801/Qwen2.5-3B-Instruct-abliterated.Q4_K_M.gguf",
        "url_mirror": None,
        # pinned to an immutable HF commit; SHA-256 = the file's LFS oid (verified on download)
        "sha256": "c771d34ef5ad81f3a2ffb44a747c61de35b7ea2cc1fa522d9613e872a6dfe9eb",
        "approx_bytes": 1_930_000_000,
        "distributable": True, "default_download": False,
        "ctx_tokens": 16384, "gpu_layers": 99,
        "size":  "3B Q4_K_M",
        "speed": "~40-85 tok/s (fastest)",
        "ctx":   "16K",
        "note":  "smallest + fastest; quick Q&A, lighter reasoning",
    },
}
DEFAULT_PROFILE = "qwen-coder"  # huihui-ai abliterated Qwen2.5-Coder-7B

# Resolve machine-specific paths from the install root at import time (no literal
# drive paths in source). launch/model_file default to <install>/scripts|models;
# an existing always-on box that keeps Inkling under a separate root can point at
# it with CYBERIANT_INKLING_GGUF / CYBERIANT_INKLING_LAUNCH.
for _key, _prof in MODEL_PROFILES.items():
    _prof["model_file"] = str(_models_dir() / _prof["filename"])
    _prof["launch"] = str(_scripts_dir() / _prof["launch_script"])
_ink = MODEL_PROFILES["inkling"]
_ink["model_file"] = os.environ.get("CYBERIANT_INKLING_GGUF", _ink["model_file"])
_ink["launch"] = os.environ.get("CYBERIANT_INKLING_LAUNCH", _ink["launch"])

# The supervisor reads this file each (re)launch to decide which model to run.
ACTIVE_MODEL_POINTER = os.environ.get("CYBERIANT_ACTIVE_MODEL_PTR") or str(_scripts_dir() / "active-model.txt")


def model_profile() -> str:
    """Key of the active model profile (defaults to Inkling)."""
    p = str(config.get("llm.model_profile", DEFAULT_PROFILE)).lower()
    return p if p in MODEL_PROFILES else DEFAULT_PROFILE


def profile_info(key: str | None = None) -> dict:
    """Metadata dict for a profile (active one if key is None)."""
    return MODEL_PROFILES[key or model_profile()]


# Reasoning/answer "effort" — controls answer length & depth (and thus speed) without
# changing the model. Lower = faster/shorter; higher = deeper/longer.
EFFORT_TOKENS = {"low": 700, "medium": 1600, "high": 3200}


def effort() -> str:
    e = str(config.get("llm.effort", "medium")).lower()
    return e if e in EFFORT_TOKENS else "medium"


def effort_max_tokens() -> int:
    return EFFORT_TOKENS[effort()]


def _llamacpp_api() -> str:
    return str(config.get("llm.llamacpp_api", "http://127.0.0.1:8080/v1")).rstrip("/")


def health() -> tuple[bool, str]:
    """(reachable, human-readable backend label) for the active chat provider."""
    if provider() == "ollama":
        return ollama.health(), f"ollama {config.get('llm.ollama_host')}"
    api = _llamacpp_api()
    try:
        return httpx.get(api + "/models", timeout=1.5).status_code == 200, f"llama.cpp {api}"
    except Exception:
        return False, f"llama.cpp {api}"


def chat(messages: list[dict], *, model_override: str | None = None,
         temperature: float | None = None, num_ctx: int | None = None,
         max_tokens: int = 1024, timeout: float = 600.0) -> dict:
    """Send a chat and return {'content', 'reasoning', 'raw'} from the active provider."""
    mdl = model_override or model()
    temp = config.get("llm.temperature", 0.3) if temperature is None else temperature

    if provider() == "ollama":
        resp = ollama.chat(
            mdl, messages,
            num_ctx=num_ctx or config.get("llm.num_ctx"),
            temperature=temp, timeout=timeout,
        )
        return {"content": resp.get("message", {}).get("content", ""), "reasoning": None, "raw": resp}

    # llama.cpp / OpenAI-compatible (Inkling)
    payload = {
        "model": mdl, "messages": messages,
        "temperature": temp, "max_tokens": max_tokens, "stream": False,
    }
    r = httpx.post(_llamacpp_api() + "/chat/completions", json=payload, timeout=timeout)
    r.raise_for_status()
    data = r.json()
    msg = data["choices"][0]["message"]
    return {"content": msg.get("content", ""), "reasoning": msg.get("reasoning_content"), "raw": data}
