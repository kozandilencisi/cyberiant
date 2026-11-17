# AI models

Ahmet's Cyber Assistant runs on **local Ollama** and is restricted to **exactly three approved
models**. They are the only models offered in the browser selector, and the active model can
never be switched to anything outside this list (no cloud fallback, no silent substitution, no
hidden fourth model). The single source of truth is `jarvis/models.py`.

| # | Model | Ollama tag (verified) | Size | Context | Fits 6 GB VRAM? |
|---|---|---|---|---|---|
| 1 (default) | **Nemotron Nano Uncensored 9B** | `eriktonon/nemotron-nano-uncensored:9b` | ~6.5 GB | 128K (capped) | No — partial CPU offload (slower) |
| 2 | **Dolphin 3 8B** | `dolphin3:8b` | ~4.9 GB | 128K (capped) | Mostly, at a small context |
| 3 | **Qwen Abliterated 4B** | `huihui_ai/qwen3-abliterated:4b` | ~2.5 GB | ~32K (capped) | Yes — fastest |

Tags verified on ollama.com before configuring: [nemotron-nano-uncensored](https://ollama.com/eriktonon/nemotron-nano-uncensored),
[dolphin3](https://ollama.com/library/dolphin3), [qwen3-abliterated](https://ollama.com/huihui_ai/qwen3-abliterated).

## Install them

`install.ps1` / `jarvis setup` pulls the embedding model + the default chat model and offers the
other two. You can pull any of them yourself at any time:

```
ollama pull eriktonon/nemotron-nano-uncensored:9b
ollama pull dolphin3:8b
ollama pull huihui_ai/qwen3-abliterated:4b
```

The browser selector shows each model's size and whether it is installed; picking one that isn't
installed tells you the exact `ollama pull` command.

## Switching

Pick a model from the dropdown in the chat header — it switches **without restarting** the server.
The previous model is unloaded so only **one is resident at a time** (important for 6 GB VRAM).
Your conversation, long-term memory, HERMES agents, RAG knowledge and learning progress are
untouched by a switch. HERMES and all cybersecurity agents use the currently selected model.

## Hardware reality (GTX 1660 Ti, 6 GB VRAM)

- **Qwen Abliterated 4B** fits fully in VRAM — the fastest, best for interactive use.
- **Dolphin 3 8B** mostly fits with a small context.
- **Nemotron Nano Uncensored 9B** (the default) is larger than 6 GB, so Ollama offloads part of it
  to the CPU — it works but is slower. We do **not** promise full GPU acceleration for it.

Context is capped by `llm.num_ctx` (default 8192) so each model fits. Background research and
learning are throttled so normal chat takes priority.

## Embeddings

`nomic-embed-text` is used for semantic memory/RAG embeddings (on CPU, to keep VRAM for the chat
model). It is infrastructure, not a selectable chat model, so it does not appear in the selector.
