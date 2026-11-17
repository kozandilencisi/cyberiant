# Research: is a real CYBERIANT achievable with open source?

Short answer: **yes, in a realistic form.** In November 2026 there are good open
building blocks for every layer (small tool-calling LLMs, fast local speech
recognition, natural local TTS, a pre-trained "hey cyberiant" wake word, and agent
protocols such as MCP). But no single existing project combines natural voice,
memory and *permissioned* control of a Windows PC. So I combined components rather
than adopting one repository wholesale.

Method: GitHub search (repositories, sorted by stars and filtered by recent
activity), shallow clones to read the source of the most relevant projects, and
web research on current model availability. Star counts are from GitHub search on
2026-11-07. Repository metadata APIs were not available from the build session.

## Complete "CYBERIANT" assistants

| Project | Activity | What it actually does (from reading the code/docs) | Verdict |
|---|---|---|---|
| **isair/cyberiant** (≈2.2k★, Python, pushed 2026-10) | very active, ~52k LOC | Local voice assistant: faster-whisper STT, Ollama or OpenAI-compatible LLMs, diary + knowledge-graph memory, MCP client, dictation, PyQt6 desktop app. Built-in tools: web search, weather, time, screenshot OCR, local files, nutrition. Has published evals (gemma4:e2b ≈95% on its agent suite). | The strongest existing project, but **it doesn't control the computer**: no app launching, window/media/volume control or shell, and so no approval system for risky actions. Developed on macOS ("Windows and Linux behaviour may differ"). Heavy dependencies (PyQt6-WebEngine, Playwright, chatterbox-tts → PyTorch, FAISS). I used its evals as evidence for model choice; I didn't fork it. |
| existence-master/Sentient (≈0.7k★) | active | General "personal AI" with long-running tasks and memory. | Broader than needed, server-style stack. |
| sukeesh/Cyberiant (3.8k★) | maintained | Linux/macOS command-line assistant built on plugins and keyword commands. | Not LLM-driven; no Windows support. |
| Priler/cyberiant (3.0k★, Rust) | WIP | Offline voice assistant built on intent rules. | Work in progress, not an LLM agent. |
| kishanrajput23/…, AnubhavChaturvedi/…, Gladiator07/… (0.4–1k★) | various | `speech_recognition` + `pyttsx3` + if/else commands, often cloud APIs. | Toy level; rejected. |
| microsoft/CYBERIANT (HuggingGPT) | research | ChatGPT orchestrating Hugging Face models. | A research system, not a desktop assistant. |
| DO0OG/Ari-VoiceCommand, PanPenek/CyberiantAi, Dix01/CYBERIANT (<25★) | small | Windows voice assistants combining Ollama, Whisper and Piper. | Too small and young to depend on; they confirm the architecture is viable. |

## Agents you already have

| Tool | Findings | How CYBERIANT uses it |
|---|---|---|
| **Hermes Agent** (NousResearch/hermes-agent, MIT) | Self-improving CLI/TUI agent: skills, FTS5 memory, cron, sub-agents, messaging gateway, MCP client (`mcp_servers:` in `~/.hermes/config.yaml`). One-shot mode `hermes -z "prompt"` prints only the answer and **auto-bypasses Hermes's own approvals**. No live voice conversation. | `hermes_task` tool delegates long or skill-based jobs. Because `-z` skips Hermes's approvals, it is HIGH risk, so CYBERIANT always asks you first. Hermes can also use CYBERIANT's tools through `python -m cyberiant mcp`. |
| **OpenCode** (anomalyco/opencode, ≈225k★) | Coding agent; `opencode run --dir <project> "task"` runs non-interactively; local MCP servers via `"mcp": {"x": {"type": "local", ...}}`; permissions are allow/ask/deny with optional `--auto`. | `opencode_task` hands coding work to OpenCode in a project folder (HIGH risk, so CYBERIANT asks). OpenCode can also call CYBERIANT's tools over MCP. Neither tool's config is edited automatically. |
| **Ollama** | Native tool calling, `think` toggle, JSON-schema structured output (`format`), embeddings, and prompt-prefix caching (measured: about 3.9k cached tokens cost about 1 s instead of 7–66 s on CPU). | The LLM runtime for chat, planning, memory extraction and embeddings. |

## Voice components

| Component | Evaluation | Decision |
|---|---|---|
| **openWakeWord** (dscripka, Apache-2.0) | Ships a pre-trained **`hey_jarvis`** model. The pip package pulls tflite-runtime (Linux), scipy and scikit-learn. | **Used.** I re-implemented its 3-stage ONNX inference (melspectrogram → speech embedding → classifier) in about 100 lines on onnxruntime. In testing it matched the reference package's scores within 0.007. |
| Picovoice Porcupine (5k★) | Accurate, but needs an AccessKey with online activation; custom words are made in their console. | Rejected (not fully local or free). |
| **faster-whisper** (SYSTRAN, CTranslate2) | int8 on CPU, int8_float16 on Turing GPUs; bundles the Silero VAD v6 ONNX model. | **Used** for STT, and its Silero model for voice activity detection. |
| KoljaB/RealtimeSTT (10k★) / RealtimeTTS | Polished wrappers over faster-whisper, webrtcvad and Silero (via PyTorch). | Not used: pulls PyTorch; CYBERIANT uses the same engines directly. |
| **Kokoro-82M** via kokoro-onnx (Apache-2.0) | 82M params, natural prosody, British male voices (`bm_george`, `bm_lewis`, `bm_daniel`), ONNX on CPU. | **Default TTS.** Measured real-time factor ≈1.0 on a busy 4-core cloud Xeon; faster on a desktop CPU. |
| Piper (OHF-Voice/piper1-gpl, GPL-3) | Very fast, lower naturalness. | Optional engine (`tts_engine = "piper"`). |
| Windows SAPI | Built in, robotic. | Automatic fallback, no download needed. |

## Agent, memory and automation frameworks

| Option | Finding | Decision |
|---|---|---|
| LangChain / LangGraph / smolagents | Useful abstractions, but large dependency trees, and small models still need hand-tuned prompts. | A small custom loop instead (≈300 lines), using Ollama's native tool API. |
| mem0, Letta (MemGPT) | Need a vector DB or server process. | SQLite + FTS5 + `nomic-embed-text` vectors (hybrid search), all in one file. |
| Windows UI-automation MCP servers (CursorTouch/Windows-MCP, AmrDab/clawdcursor, shanselman/FlaUI-MCP, …) | Click/type control through accessibility trees. | Not bundled (broad control surface). Attachable in one config block (`[[mcp_servers]]`); their tools default to "ask". |
| Open Interpreter | Now a Rust coding agent for open models. | Overlaps with OpenCode; not needed. |

## Resulting design

Combine: **Ollama (qwen3.5:4b)** for reasoning and tool calls, **faster-whisper** for
STT, **Kokoro** for TTS, an **openWakeWord-compatible "hey cyberiant"** detector,
**Silero** VAD, **SQLite** memory, a **permission-gated tool engine** with Windows
automation through ctypes/PowerShell, **MCP** in both directions, and delegation to
**OpenCode** and **Hermes**. Details are in [ARCHITECTURE.md](ARCHITECTURE.md);
the model decision is in [MODEL_SELECTION.md](MODEL_SELECTION.md).
