# Model selection for a GTX 1660 Ti (6 GB VRAM), 32 GB RAM

## Constraints

* **6 GB VRAM, Turing, no tensor cores.** A model is only fast if it fits *entirely*
  on the GPU. Anything that spills into system RAM drops to CPU speed for those layers.
* Windows' desktop compositor already holds about 0.3–0.5 GB of VRAM.
* Voice needs **low latency**: a short first sentence matters more than long essays,
  so "thinking"/reasoning traces are disabled for conversation (`think: false`).
* The assistant must **call tools reliably** (≈45 tools, ≈3.9k tokens of definitions).

## Candidates (Ollama library, checked 2026-11-07)

| Model | Size | Capabilities | Fits 6 GB with context + STT? |
|---|---|---|---|
| **qwen3.5:4b** (Q4_K_M) | 3.3 GB on disk, **3.7 GB loaded at 8K context** (measured) | tools, vision, thinking, 256K ctx | **Yes** |
| gemma4:e2b-it-qat | 4.3 GB on disk, 3.7 GB loaded (measured) | tools, vision, audio, thinking | Yes |
| qwen3:4b-instruct-2507 | 2.5 GB | tools | Yes |
| qwen3.5:2b | 2.7 GB | tools, vision, thinking | Yes (lower quality) |
| qwen3.5:9b | 6.6 GB | tools, vision, thinking | **No**: spills to RAM |
| gemma4:e4b-it-qat | 6.1 GB | tools, vision, audio | **No** |
| hermes3:8b (Llama 3.1, 2024) | 4.7 GB | tools | Barely: no room for STT, no vision, older generation |
| qwen3.8:27b, gemma4:26b | 16–18 GB | | No (CPU offload, single-digit tok/s) |

## Benchmark (tool-calling accuracy)

`python -m jarvis bench` sends JARVIS's real system prompt and tool list and checks
the first tool each model picks across 22 everyday requests (open apps, volume,
weather, research, reminders, the screen, files, memory, shell, maths, chit-chat).

Results from the build machine (**CPU-only cloud container**, so the speed columns
are *not* representative of your GPU; accuracy does not depend on hardware):

| model | tool accuracy | args correct | gen tok/s (CPU) | score |
|---|---|---|---|---|
| **qwen3.5:4b** | **21/22** | **20/22** | 6.1 | **80.0** |
| gemma4:e2b-it-qat | 20/22 | 20/22 | 16.3 | 77.8 |
| qwen3.5:2b | 19/22 | 18/22 | 16.4 | 77.0 |
| qwen3:4b-instruct-2507 | 17/22 | 17/22 | 3.4 | 65.2 |

Misses worth knowing:

* No model called `remember` for "My name is Ahmet…". gemma4 even *said* "I have
  noted that" without calling a tool. That is why JARVIS also runs a background
  **fact extractor** after personal statements; it stores the fact either way.
* qwen3.5:4b used `media_control(stop)` for "pause the music". The tool description
  now says to use `play_pause` for pausing.
* gemma4:e2b and qwen3.5:2b used `list_directory` instead of a recursive `find_files`.

## Decision

**Default: `qwen3.5:4b`** with `think=false`, `num_ctx=8192`, `keep_alive=30m`.

* Best tool-calling accuracy of everything that fits fully in 6 GB.
* Vision, so `look_at_screen` works ("what's this error on my screen?").
* Hybrid attention keeps the KV cache small, so 8K context costs little extra VRAM.

**Fast alternative: `gemma4:e2b-it-qat`.** About as accurate (20/22), with faster
generation per token (about 2B active parameters). Switch with
`python -m jarvis --model gemma4:e2b-it-qat`, or `model = "gemma4:e2b-it-qat"` in config.

**Embeddings: `nomic-embed-text`** (274 MB), requested on CPU (`num_gpu: 0`) to keep
VRAM for the chat model.

### VRAM budget on the GTX 1660 Ti

| Item | VRAM |
|---|---|
| Windows desktop / browser | 0.3–0.5 GB |
| qwen3.5:4b at 8K context | 3.7 GB |
| Whisper small.en on GPU (int8_float16), optional | ≈0.5–0.7 GB |
| **Total** | **≈4.5–4.9 GB of 6 GB** |

If `ollama ps` shows the chat model below 100% GPU (games, a browser with many tabs),
set `voice.stt_device = "cpu"`. Whisper small.en on a modern CPU takes about 1–2 s per
utterance (base.en about 0.5 s).

### Verify on your PC

The speeds above are from a CPU-only container. Run these on the real machine:

```
.\jarvis.cmd bench                  # accuracy + tok/s + % on GPU for every installed model
.\jarvis.cmd bench --save           # writes the best one into %USERPROFILE%\.jarvis\config.toml
ollama ps                           # should say 100% GPU for the chat model
```

Optional Ollama server tweaks (these are *your* Ollama settings, so JARVIS never
changes them): `OLLAMA_FLASH_ATTENTION=1` and `OLLAMA_KV_CACHE_TYPE=q8_0` reduce
KV-cache VRAM further.
