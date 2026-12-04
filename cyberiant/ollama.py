"""Thin Ollama client: health, model discovery, tool-support detection, chat,
and embeddings. All local (http://127.0.0.1:11434). The brain is model-
independent — any installed model can use the same accumulated knowledge.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import time
from pathlib import Path

import httpx

from . import config


def _host() -> str:
    return str(config.get("llm.ollama_host", "http://127.0.0.1:11434")).rstrip("/")


def _bind() -> str:
    """host:port Ollama should bind to when WE start it. Loopback unless the user
    explicitly opts into LAN (security.allow_lan) — mirrors serve._bind_host, so a
    stray global OLLAMA_HOST=0.0.0.0 can't silently expose the embeddings backend."""
    from urllib.parse import urlsplit
    u = urlsplit(_host())
    host = u.hostname or "127.0.0.1"
    port = u.port or 11434
    allow_lan = str(config.get("security.allow_lan", False)).strip().lower() in ("1", "true", "yes", "on")
    if host in ("0.0.0.0", "::") and not allow_lan:
        host = "127.0.0.1"
    return f"{host}:{port}"


def health(timeout: float = 1.2) -> bool:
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


def _find_ollama() -> str | None:
    """Locate the ollama executable (PATH first, then the usual Windows installs)."""
    exe = shutil.which("ollama")
    if exe:
        return exe
    for base in (os.environ.get("LOCALAPPDATA"), os.environ.get("ProgramFiles"),
                 os.environ.get("ProgramW6432"), os.environ.get("ProgramFiles(x86)")):
        if not base:
            continue
        for rel in ("Programs/Ollama/ollama.exe", "Ollama/ollama.exe"):
            p = Path(base) / rel
            if p.exists():
                return str(p)
    return None


def ensure_running(*, embed_model: str | None = None, pull_embed: bool = True,
                   timeout: float = 25.0, log=print) -> bool:
    """Make sure the local Ollama server (the embeddings backend) is up — starting
    it if it is offline — and that the embedding model is present. Returns True if
    Ollama is reachable at the end.

    Starting the server is a purely local action (no egress). The embed-model pull
    is skipped when the model is already present or when internet is disabled
    (security.allow_internet = false), so air-gapped installs are respected.
    """
    if not health():
        exe = _find_ollama()
        if not exe:
            log("   ! Ollama not found. Re-run 'Install CYBERIANT.bat' to install it.")
            return False
        bind = _bind()
        log("-> starting Ollama (embeddings backend)...")
        try:
            flags = 0x08000000 if os.name == "nt" else 0  # CREATE_NO_WINDOW (run hidden)
            env = os.environ.copy()
            env["OLLAMA_HOST"] = bind   # explicit bind — don't inherit a stray OLLAMA_HOST
            subprocess.Popen([exe, "serve"], stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, creationflags=flags, env=env)
        except Exception as e:  # noqa: BLE001
            log(f"   ! could not start Ollama: {e}")
            return False
        deadline = time.time() + timeout
        while time.time() < deadline and not health():
            time.sleep(0.6)
        if not health():
            log("   ! Ollama did not come online in time (check Ollama's own logs).")
            return False
        log(f"   [ok] Ollama serving on {bind}")

    if pull_embed:
        em = embed_model or str(config.get("llm.embed_model", "nomic-embed-text"))
        if not has_model(em):
            allow_net = str(config.get("security.allow_internet", True)).strip().lower() in ("1", "true", "yes", "on")
            exe = _find_ollama()
            if allow_net and exe:
                log(f"-> fetching embedding model '{em}' (first run only)...")
                try:
                    subprocess.run([exe, "pull", em], timeout=1800)
                except Exception as e:  # noqa: BLE001
                    log(f"   ! could not pull {em}: {e}")
        if has_model(em):
            log(f"   [ok] embedding model '{em}' ready")
        else:
            log(f"   ! embedding model '{em}' not present yet (embeddings limited).")
    return health()
