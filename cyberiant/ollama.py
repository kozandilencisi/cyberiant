"""Thin Ollama client: health, model discovery, tool-support detection, chat,
and embeddings. All local (http://127.0.0.1:11434). The brain is model-
independent — any installed model can use the same accumulated knowledge.
"""
from __future__ import annotations

import httpx

from . import config


def _host() -> str:
    return str(config.get("llm.ollama_host", "http://127.0.0.1:11434")).rstrip("/")


def health(timeout: float = 3.0) -> bool:
    try:
        return httpx.get(_host() + "/api/tags", timeout=timeout).status_code == 200
    except Exception:
        return False


def list_models() -> list[dict]:
    try:
        r = httpx.get(_host() + "/api/tags", timeout=5.0)
        r.raise_for_status()
        return r.json().get("models", [])
    except Exception:
        return []


def model_names() -> list[str]:
    return [m.get("name", "") for m in list_models()]


def has_model(name: str) -> bool:
    names = model_names()
    return any(name == n or n.startswith(name + ":") or name == n.split(":")[0] for n in names)


def supports_tools(model: str) -> bool:
    """Probe whether a model accepts tool definitions. Ollama returns HTTP 400
    'does not support tools' for models without a tool template."""
    payload = {
        "model": model, "stream": False,
        "messages": [{"role": "user", "content": "ping"}],
        "tools": [{"type": "function", "function": {
            "name": "noop", "description": "no-op",
            "parameters": {"type": "object", "properties": {}},
        }}],
        "options": {"num_predict": 1},
    }
    try:
        r = httpx.post(_host() + "/api/chat", json=payload, timeout=90.0)
        if r.status_code == 400 and "does not support tools" in r.text:
            return False
        return r.status_code == 200
    except Exception:
        return False


def chat(model: str, messages: list[dict], *, tools: list | None = None,
         num_ctx: int | None = None, temperature: float | None = None,
         timeout: float = 600.0) -> dict:
    options: dict = {}
    if num_ctx:
        options["num_ctx"] = num_ctx
    if temperature is not None:
        options["temperature"] = temperature
    payload: dict = {"model": model, "messages": messages, "stream": False, "options": options}
    if tools:
        payload["tools"] = tools
    r = httpx.post(_host() + "/api/chat", json=payload, timeout=timeout)
    r.raise_for_status()
    return r.json()


def embed(text, model: str | None = None, timeout: float = 120.0):
    """Return an embedding (list[float]) for a string, or list[list[float]] for a
    list of strings. Uses /api/embed (batch) with a fallback to /api/embeddings."""
    model = model or str(config.get("llm.embed_model", "nomic-embed-text"))
    try:
        r = httpx.post(_host() + "/api/embed", json={"model": model, "input": text}, timeout=timeout)
        r.raise_for_status()
        embs = r.json().get("embeddings")
        if embs is not None:
            return embs if isinstance(text, list) else embs[0]
    except Exception:
        pass
    one = text if isinstance(text, str) else (text[0] if text else "")
    r = httpx.post(_host() + "/api/embeddings", json={"model": model, "prompt": one}, timeout=timeout)
    r.raise_for_status()
    return r.json().get("embedding", [])
