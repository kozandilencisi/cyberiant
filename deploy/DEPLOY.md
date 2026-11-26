# CYBERIANT — deployment & run guide

How the local CYBERIANT brain is wired on this machine, how it auto-starts, and
how to run and troubleshoot it. The Python package is version-controlled in this
repo; the scripts in this `deploy/` folder are **copies** of the live deployment
files (deployed locations noted below), kept here so the whole setup is saved in
one place.

## Layout

| Path | What |
|------|------|
| `A:\CYBERIANT\app` | this repo — the `cyberiant` Python package + venv (`.venv`) |
| `A:\CYBERIANT\brain` | the data brain — SQLite DB, graph, embed cache, config, logs |
| `A:\CYBERIANT\brain\db\cyberiant.db` | knowledge + FTS5 + sqlite-vec vectors (~408 MB, 50,733 chunks) |
| `A:\CYBERIANT\models` | Qwen GGUF model |
| `A:\CYBERIANT\scripts` | CYBERIANT-owned launch scripts (`start-qwen-coder.cmd`) |
| `A:\CyberAnalyst` | shared Inkling / Hermes / aichat infra (llama.cpp, Inkling model, scripts, logs) |

**Brain location** is resolved by `cyberiant/paths.py` in priority order:
1. `CYBERIANT_HOME` env var (explicit override);
2. a `brain` folder next to the install (`…/CYBERIANT/app` -> `…/CYBERIANT/brain`) — self-locating, so the bare `cyberiant` command works even with no env var;
3. `~/.cyberiant` (original default).

## Chat models (switchable, one at a time)

Both serve the OpenAI-compatible API on `http://127.0.0.1:8080`. Only one fits the
6 GB GPU at a time, so switching **reloads** the model (~15–40 s).

| key | model | launch script | speed | ctx |
|-----|-------|---------------|-------|-----|
| `inkling` | Inkling-2-Mini-Uncensored (26B MoE) | `start-inkling.cmd` | ~9 tok/s | 64K |
| `qwen-coder` | Qwen2.5-Coder-7B (abliterated) | `start-qwen-coder.cmd` | ~16–18 tok/s | 16K |
| `mini` | Qwen2.5-3B (abliterated) | `start-qwen-mini.cmd` | ~40–60 tok/s | 16K |

Switch with `cyberiant models use <key>` or `/models` in the console. It writes the
chosen launch script path to `active-model.txt`, updates config, and frees :8080 so
the supervisor relaunches the selected model.

Embeddings are always `nomic-embed-text` on Ollama (`:11434`), independent of the
chat model, so the semantic memory is identical whichever chat model is active.

Answers (`ask`) **combine the model's own expert knowledge with the retrieved brain
knowledge**, citing the brain inline as `[n]` — not retrieval-only.

## How it starts (auto-start on logon)

```
logon
 ├─ Scheduled task "Inkling-CyberAnalyst"
 │    -> wscript inkling-hidden.vbs         (hidden; no console window)
 │       -> inkling-supervisor.ps1          (keeps the model up; relaunches on crash/exit)
 │          -> reads active-model.txt        (which model to run; default = Qwen-Coder huihui)
 │             -> start-<model>.cmd          (llama-server on :8080; interactive session = GPU)
 ├─ Scheduled task "CYBERIANT-Learning"
 │    -> pythonw -m cyberiant research run   (background learning)
 └─ Startup shortcut "Ollama.lnk"           (ollama serve -> embeddings on :11434)
```

## Running it

- `cyberiant` — the interactive console (banner, modes, `/commands`). On PATH via `CYBERIANT.exe`; finds the brain via the self-locating logic above.
- `cyberiant ask "<question>"` — blended RAG answer (model knowledge + cited brain).
- `cyberiant search "<query>"` — fast retrieval.
- `cyberiant status` — brain + model health.
- `cyberiant models` / `cyberiant models use <key>` — list / switch chat model.
- `cyberiant effort [low|medium|high]` — answer depth vs speed.
- Console commands (no argument opens a menu): `/settings` (control center: model + effort + mode + health), `/model`, `/effort`, `/mode`, `/ask`, `/agent`, `/deepsearch`, `/search`, `/hermes`, `/status`, `/help`, `/exit`.

## Deployed file locations (the copies in this folder)

| deploy/ copy | deployed to |
|--------------|-------------|
| `start-qwen-coder.cmd` | `A:\CYBERIANT\scripts\start-qwen-coder.cmd` |
| `start-qwen-mini.cmd` | `A:\CYBERIANT\scripts\start-qwen-mini.cmd` |
| `start-inkling.cmd` | `A:\CyberAnalyst\scripts\start-inkling.cmd` |
| `inkling-supervisor.ps1` | `A:\CyberAnalyst\scripts\inkling-supervisor.ps1` |
| `inkling-hidden.vbs` | `A:\CyberAnalyst\scripts\inkling-hidden.vbs` |
| `cyberiant.cmd` | `A:\CyberAnalyst\scripts\cyberiant.cmd` |

If you edit a live file, copy it back here and commit, so the repo stays the source of truth.

## Troubleshooting

- **`cyberiant` shows an empty brain / wrong model** — it couldn't find the brain. `cyberiant status` "Data home" must be `A:\CYBERIANT\brain`. The self-locating logic handles this; otherwise set `CYBERIANT_HOME=A:\CYBERIANT\brain`.
- **chat backend unreachable (:8080)** — the model isn't up. Check task "Inkling-CyberAnalyst" is Running; see `A:\CyberAnalyst\logs\supervisor.log` and `llama-server.err.log`.
- **model switch seems stuck** — give the new model ~15–40 s to load; `active-model.txt` holds the active launch script; the supervisor relaunches within ~5 s of :8080 freeing.
- **embeddings fail** — Ollama (:11434) is down; it auto-starts via the Startup shortcut. `ollama list` should show `nomic-embed-text`.
- **GPU VRAM OOM on Qwen** — lower `-c` (context) or `-ngl` in `start-qwen-coder.cmd`.
- **a console/PowerShell window appears at boot** — the supervisor must launch via `inkling-hidden.vbs`; check the task action is `wscript.exe "…\inkling-hidden.vbs"`.
