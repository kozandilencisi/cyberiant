"""The approved local AI models — the single source of truth.

The browser model selector, the startup default, and the model-switch gate all read from
here. **Only these three models may power the assistant.** Nothing else is offered, and the
active chat model can never be switched to a model that is not in this list (so a fine-tuned
candidate, a stray `ollama pull`, or any other model never silently becomes the brain).

The Ollama tags below were verified on ollama.com before being configured — they are not
guessed. Sizes are the Q4_K_M download sizes; context is capped modestly at runtime
(`llm.num_ctx`) so each fits a 6 GB GTX 1660 Ti with one model loaded at a time.
"""
from __future__ import annotations

# order matters: the first entry is the default model.
APPROVED_MODELS: list[dict] = [
    {
        "id": "eriktonon/nemotron-nano-uncensored:9b",   # verified: ollama.com/eriktonon/nemotron-nano-uncensored
        "label": "Nemotron Nano Uncensored 9B",
        "params": "8.9B",
        "approx_size": "6.5 GB",
        "context": "128K max (capped at num_ctx for 6 GB VRAM)",
        "tools": True,
        "fits_vram": False,
        "note": "9B — larger than 6 GB VRAM, so it partially offloads to CPU (slower but works).",
    },
    {
        "id": "dolphin3:8b",                              # verified: ollama.com/library/dolphin3
        "label": "Dolphin 3 8B",
        "params": "8B",
        "approx_size": "4.9 GB",
        "context": "128K max (capped at num_ctx)",
        "tools": True,
        "fits_vram": True,
        "note": "Llama 3.1 8B base with function calling; mostly fits 6 GB VRAM at a small context.",
    },
    {
        "id": "huihui_ai/qwen3-abliterated:4b",           # verified: ollama.com/huihui_ai/qwen3-abliterated
        "label": "Qwen Abliterated 4B",
        "params": "4B",
        "approx_size": "2.5 GB",
        "context": "~32K max (capped at num_ctx)",
        "tools": True,
        "fits_vram": True,
        "note": "Fits comfortably in 6 GB VRAM — the fastest of the three.",
    },
]

DEFAULT_MODEL: str = APPROVED_MODELS[0]["id"]
APPROVED_IDS: frozenset[str] = frozenset(m["id"] for m in APPROVED_MODELS)


def is_approved(model_id: str) -> bool:
    """True only for one of the three approved model ids (exact match)."""
    return str(model_id or "").strip() in APPROVED_IDS


def meta(model_id: str) -> dict | None:
    for m in APPROVED_MODELS:
        if m["id"] == model_id:
            return m
    return None


def label_for(model_id: str) -> str:
    m = meta(model_id)
    return m["label"] if m else str(model_id)


def set_active_model(cfg, model_id: str) -> bool:
    """Set the runtime chat model — but ONLY to an approved model. Returns True on success.

    This is the one choke point every caller (browser selector, /model command, the training
    adopt step) goes through, so an unapproved model can never silently become the active brain.
    """
    model_id = str(model_id or "").strip()
    if not is_approved(model_id):
        return False
    cfg.set("llm.model", model_id)
    return True
