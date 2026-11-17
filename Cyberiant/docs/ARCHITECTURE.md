# Architecture

```
 microphone ─► MicStream (16 kHz, 80 ms blocks)
                  │
                  ├─► WakeWord ("hey cyberiant", ONNX)  ──┐ barge-in while speaking
                  └─► Silero VAD ─► record utterance ─► Whisper STT
                                                         │ text
   terminal / HUD text ───────────────────────────────►  ▼
                                               ┌─────────────────┐
                                               │      Agent      │ reasoning engine
                                               │  context block  │◄── Memory (SQLite: facts,
                                               │  planner (JSON) │     messages, FTS5, vectors)
                                               │  tool loop      │
                                               └───────┬─────────┘
                                                       │ tool calls
                                               ┌───────▼─────────┐
                                               │  ToolExecutor   │ arg coercion, risk level,
                                               │ PermissionPolicy│ approvals, taint, audit log
                                               └───────┬─────────┘
           ┌───────────────┬───────────────┬───────────┼────────────┬───────────────┐
        system          files            web       memory/tasks   integrations    plugins/MCP
   apps, windows,   sandboxed to     search, read,  remember,    OpenCode,       ~/.cyberiant/plugins,
   volume, media,   allowed roots,   research,      recall,      Hermes Agent    [[mcp_servers]]
   screen+vision,   recycle bin      weather        reminders,
   keys, power                       (SSRF guard)   to-dos
                                                       │
   tokens ─► Speaker (sentence split ─► Kokoro TTS ─► playback) ─► speakers
   events ─► EventBus ─► console printer · HUD (SSE) · voice loop
```

## Modules

| Module | Role |
|---|---|
| `cyberiant/llm.py` | Ollama client (stdlib): streaming chat with tools, `think`, JSON-schema `format`, embeddings, pull/ps/show. Bypasses system proxies for localhost. |
| `cyberiant/agent.py` | Reasoning engine. Builds the prompt: a static system prompt and tool list (cached by Ollama), then history, then a dynamic `<context>` block (time and relevant memories). Runs the tool loop with repeat-call detection, recovers tool calls written as text, and uses a planner for multi-part requests (JSON-schema plan, step-by-step execution, spoken summary). Background jobs (fact extraction, session summaries) run only while idle. |
| `cyberiant/memory.py` | SQLite: `messages` (episodic, FTS5), `facts` (profile, preference, project, contact, episode; with embeddings), `reminders`, `todos`, `plans`. Hybrid search: cosine plus BM25. Near-duplicate facts update instead of piling up. Previous sessions are summarised into "episode" facts. |
| `cyberiant/permissions.py` | Risk levels, the policy (auto-approve threshold, per-tool allow/ask/deny, taint downgrade), `PathGuard` (allowed roots, protected paths, secret-file patterns, CYBERIANT's own folder read-only) and `AuditLog`. |
| `cyberiant/approvals.py` | One pending approval, answerable by voice ("yes, go ahead"), the HUD button or typing `y` in the terminal. A timeout counts as a deny. |
| `cyberiant/tools/*` | Built-in tools; `registry.py` turns type hints into JSON schemas and loads plugins. |
| `cyberiant/platform/windows.py` | ctypes + PowerShell: Start-menu app index (`Get-StartApps` → `shell:AppsFolder`), Core Audio volume through raw COM vtables (falls back to volume keys), `SendInput` typing and hotkeys, media keys, `EnumWindows`/foreground, `LockWorkStation`, `SHFileOperationW` Recycle Bin, `SHGetKnownFolderPath` (handles OneDrive-redirected Desktop), DPI-aware screenshots, clipboard, notifications, `nvidia-smi`. |
| `cyberiant/voice/*` | `audio` (sounddevice I/O, resampling, chime), `wakeword` (openWakeWord re-implementation), `vad` (streaming Silero v6), `stt` (faster-whisper, GPU→CPU fallback, hallucination filter), `tts` (Kokoro / Piper / SAPI / espeak, sentence streaming, markdown-to-speech cleanup), `loop` (state machine with barge-in, follow-up window, voice approvals). |
| `cyberiant/ui/console.py` | Terminal front-end, agent worker thread, slash commands. |
| `cyberiant/ui/hud.py` + `hud.html` | Local web HUD: arc-reactor state display, live transcript, tool/memory/plan activity, approval dialog, push-to-talk. Token-protected, localhost only. |
| `cyberiant/mcp.py` | MCP server (expose tools to OpenCode/Hermes) and client (attach external MCP servers as tools). |
| `cyberiant/doctor.py`, `setup.py`, `bench.py`, `selftest.py` | Inspect the machine, download models (hash-verified), benchmark models, verify capabilities. |

## A request, end to end

1. "Hey Cyberiant" scores ≥ 0.5 → a chime plays → the utterance is recorded until 0.8 s of silence → Whisper → `"what's the weather in Istanbul tomorrow"`.
2. `Agent.ask`: memory adds relevant facts ("The user lives in Istanbul.") to the context block; the request is not multi-part, so no plan.
3. The model calls `get_weather(location="Istanbul")`. Risk is SAFE, so it runs immediately. The result goes back to the model, which streams "Tomorrow in Istanbul: light rain, 9 to 14 degrees…".
4. Each completed sentence goes straight to Kokoro and plays while the next is synthesised. Saying "Hey Cyberiant" during playback interrupts it.
5. For 5 seconds afterwards CYBERIANT listens for a follow-up without needing the wake word.

## Writing a plugin

```python
# %USERPROFILE%\.cyberiant\plugins\lights.py
from cyberiant.tools.registry import tool, Risk
from cyberiant.tools.context import ToolContext

@tool("Turn the desk lamp on or off.", risk=Risk.LOW, params={"on": "true to switch on"})
def desk_lamp(ctx: ToolContext, on: bool) -> str:
    ...  # call your smart plug's local API
    return "Lamp on." if on else "Lamp off."
```

Rules: the first parameter is the `ToolContext` (config, LLM, memory, `paths` guard,
event bus). Return a string or JSON-serialisable value; raise `ToolError` for a clean
error. Pick an honest risk level, use `risk_fn` to raise it for dangerous arguments,
and set `taints=True` if the output comes from an untrusted source.

## MCP

* **CYBERIANT as a server:** `python -m cyberiant mcp`. Add to OpenCode's `opencode.json`
  or Hermes's `config.yaml` (see README). Only read-only tools are served (extend with
  `mcp_expose`). Every request counts as untrusted input, and shell, delete, typing,
  power and delegation tools are never served.
* **External servers as plugins:**

  ```toml
  [[mcp_servers]]
  name = "windows"
  command = ["uvx", "windows-mcp"]
  risk = "medium"          # every tool asks first unless you lower this
  ```
