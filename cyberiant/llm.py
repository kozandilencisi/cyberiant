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

import httpx

from . import config, ollama


def provider() -> str:
    return str(config.get("llm.provider", "llamacpp")).lower()


def model() -> str:
    return str(config.get("llm.model", "inkling-2-mini-uncensored"))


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
        return httpx.get(api + "/models", timeout=4.0).status_code == 200, f"llama.cpp {api}"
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
