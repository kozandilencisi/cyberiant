# Changelog

All notable changes. Dates are ISO-8601. This project follows semantic versioning.

## [2.5.0] — 2026-11-18 — Educational learning library

### Added
- **Educational learning library** — the curated external-resource set grows from 4 to **19**
  free, reputable, text-rich sources: OWASP guides/standards (WSTG, ASVS, API Top 10, Top 10,
  MASTG, Cheat Sheets), broad references (PayloadsAllTheThings, HackTricks, h4cker, pentest-book,
  Book of Secret Knowledge, CTF Field Guide), real disclosed-report indexes (HackerOne reports,
  bug-bounty write-ups), and URL-rich curated link lists (awesome-security/hacking/pentest and
  the defensive awesome-blueteam / awesome-incident-response). Each is tagged with a domain and,
  where it is a link list, a `links` flag.
- **Bulk "learn the whole library"** — `cyberiant knowledge library` indexes every resource's
  text at once (resilient: one unreachable repo is recorded and the rest still run), and
  `cyberiant knowledge harvest all` additionally fetches the many external educational **pages**
  the link-lists reference. New `resources.pull_library()` / `harvest_library()`; CLI gains the
  `library` action, `harvest all`, and `--max-files`.
- **Self-growing knowledge base** — the opt-in 24/7 research loop now pulls **one rotating
  library resource per N cycles** (`research.library_every`, default 3; `research.library_max_files`,
  default 40), so the knowledge base keeps expanding from the internet over time, gently, with no
  single huge fetch. Surfaced in `research` status and the cycle notice.

### Unchanged (the honesty & safety contract)
- Text only, never executed; `github.com` HTTPS repos only for pulls; external fetches are
  SSRF-guarded. Everything is stored at **community trust** — retrieval only, **never** used for
  model training. Paywalled/blocked/unreachable pages are **recorded** (`harvest-skipped.json`,
  tagged with the referencing resource), never counted as read; `library` writes a per-resource
  report to `library-pull.json`.
- Offline test suite grows by 5 (`tests/test_library.py`): registry sanity, bulk-pull resilience,
  link-list-only URL harvesting, and the blocked-is-recorded guarantee. 216 passing, ruff clean.

## [2.4.0] — 2026-11-17 — Renamed to Cyberiant

### Changed
- **Full rebrand to "Cyberiant"** — the old "JARVIS" name is gone from the whole project:
  - project folder `jarvis-assistant/` → `Cyberiant/`
  - Python package `jarvis/` → `cyberiant/`; CLI command `jarvis` → `cyberiant`
  - env var `JARVIS_HOME` → `CYBERIANT_HOME`; data dir `~/.jarvis` → `~/.cyberiant`
  - Task Scheduler jobs `JARVIS`/`JARVIS-Learning` → `Cyberiant`/`Cyberiant-Learning`
  - launcher `jarvis.cmd` → `cyberiant.cmd`; log/lock files `cyberiant-*`
  - the HTTP token header `X-Jarvis-Token` → `X-Cyberiant-Token`; the page meta `cyberiant-token`
  - UI brand, title, startup banner and all docs now read **Cyberiant**
- The openWakeWord model name `hey_jarvis` is unchanged (it is an external model id, not our brand).

### Migration (existing users)
- Your old data lives in `%USERPROFILE%\.jarvis`. To keep memory/knowledge/trained models,
  copy that folder to `%USERPROFILE%\.cyberiant` once before first run. (A fresh start needs
  nothing.) Remove the old Task Scheduler `JARVIS` jobs if they were installed.

## [2.3.0] — 2026-11-17 — Three approved local models only

### Changed
- The AI model ecosystem is restricted to **exactly three approved local Ollama models**, with a
  single source of truth in `cyberiant/models.py` (tags verified on ollama.com, not guessed):
  - **Nemotron Nano Uncensored 9B** — `eriktonon/nemotron-nano-uncensored:9b` (default, ~6.5 GB)
  - **Dolphin 3 8B** — `dolphin3:8b` (~4.9 GB)
  - **Qwen Abliterated 4B** — `huihui_ai/qwen3-abliterated:4b` (~2.5 GB, fits 6 GB VRAM)
- Browser model selector shows **only** these three (label, size, installed status, selected).
  Switching is runtime (no restart); the previous model is **unloaded** so one loads at a time.
- The active model can **only ever** be one of the three — an unapproved id is refused in the
  browser, the `/model` command, the `--model` flag, and the training adopt step (no silent
  fourth model / no automatic substitution). `set_active_model()` is the single choke point.
- Default changed from `qwen3.5:4b` to the Nemotron tag; `setup`/`doctor` pull/recommend only
  approved models; the startup banner lists all three with availability and warns (never falls
  back) if the default isn't installed. `docs/MODEL_SELECTION.md` rewritten.

### Preserved
- HERMES, all cybersecurity agents, persistent memory, RAG and the continuous learning engine
  are unchanged and use the selected model. Embeddings (`nomic-embed-text`) are unaffected.

## [2.2.0] — 2026-11-17 — Browser-only; renamed; PC app removed

### Removed
- The **packaged Windows app**: PyInstaller build (`packaging/`), the Inno Setup installer
  (`installer/`), `CYBERIANT.exe`/`CYBERIANT_Setup.exe`, and the one-click `launch` command.
- The **3D/WebGL interface** (`hud.html`, `cyberiant-ui.js`, `ui/src/`) and the **native desktop
  window** (`ui/window.py`). The server now always serves the lightweight browser chat.
- Exe/packaging-tied docs (INSTALLATION, TROUBLESHOOTING, SYSTEM_REPORT, THIRD_PARTY, ACCEPTANCE).

### Changed
- **Renamed** to "Cyberiant" across the UI (brand, title), the server startup
  banner, the config default `assistant.name`, and the launch scripts.
- `START_CYBERIANT.bat`/`STOP_CYBERIANT.bat` → **`START.bat`/`STOP.bat`**; `cyberiant.cmd` with no
  arguments now starts the browser server (`serve`). `install.ps1` is browser-first.
- The app is now **browser-only**: one command (`START.bat`) → server in the CMD window → chat in
  the browser. (The `cyberiant chat` text terminal remains for developer/debug use.)

## [2.1.0] — 2026-11-17 — Browser-first mode

### Added
- **`cyberiant serve`** — a browser-primary server command: prints the `[OK]` startup checklist +
  the local URL, keeps the CMD window as a live log console, auto-activates 24/7 learning, and
  shuts down gracefully on Ctrl+C. Picks a free port if the configured one is taken.
- **`START.bat` / `STOP.bat`** — one command to run CYBERIANT as a browser app.
- **Browser UI upgrades** to the lightweight chat: a **model selector** (switch local Ollama
  models without restarting), a **HERMES agent selector**, and a live status readout
  (`Ollama · HERMES · Learn · CPU · RAM`). New endpoints: `/api/models`, `/api/agents`,
  `/api/model`; `/api/status` enriched. Still XSS-safe (text nodes only).
- `docs/BROWSER.md` — the browser flow, Tailscale remote access, and the honest DeepSeek-V4.1 note.

### Notes
- **DeepSeek V4.1 Flash** is a real 552B model but is remote-only (can't run on 6 GB VRAM); it is
  **not** wired in, and nothing is ever mislabeled as DeepSeek. Local Ollama stays the default.
- **HERMES** remains this project's own 11-agent layer over local Ollama (not the heavier
  NousResearch *hermes-agent* framework) — a deliberate choice to protect the working system.
- Tailscale remote browser access already exists via `cyberiant remote on`.

## [2.0.0] — 2026-11-17 — Production build & packaging

### Added
- **Windows application packaging.** `packaging/cyberiant.spec` (PyInstaller, onedir) builds
  `CYBERIANT.exe`; `installer/CYBERIANT.iss` (Inno Setup) builds a per-user `CYBERIANT_Setup.exe` with
  Desktop + Start-Menu shortcuts and an uninstaller; `packaging/build.ps1` does both in one command.
- **Professional branding** — an original futuristic cyber-shield logo and multi-size
  `CYBERIANT.ico` (`packaging/make_branding.py`, reproducible).
- **`cyberiant health`** — one-shot status: Ollama, model, learning service, HERMES agent count,
  knowledge base size, GPU/RAM, power mode, training feasibility (with `--json`).
- **Bug Bounty Hunter** — 11th HERMES specialist, plus a `knowledge harvest` command/tool that
  pulls a bug-bounty write-up library into the RAG store (SSRF-guarded, records skipped URLs).
- **One-click launch** — `cyberiant launch` (and the packaged exe's default) activates the 24/7
  learning service, then opens the terminal.
- Investigative operating philosophy applied to every HERMES specialist (evidence → validate →
  correlate → impact → remediation → next test), within the existing authorized-only guardrails.

### Changed
- Frozen/PyInstaller-aware paths: `INSTALL_DIR`, the learning & auto-start Task Scheduler
  commands (use `CYBERIANT.exe`, not `python -m cyberiant`, when packaged), and the supervisor command.
- Version bumped to 2.0.0 (`VERSION`, `pyproject.toml`, `cyberiant/__init__.py`).
- README and `docs/SECURITY_PLATFORM.md` updated for 11 agents and the new flows.

### Fixed
- GPU detection (`plat.impl.gpu_info()`), SQLite "database is locked" (WAL + busy-timeout),
  and all background subprocesses hidden on Windows (`CREATE_NO_WINDOW`) — carried in from the
  previous iteration and verified in the frozen build.
- `knowledge harvest --max` is now capped (≤100) to match the tool.

### Security
- New code (harvester, launcher, bug-bounty agent) passed a defensive security review with no
  exploitable findings. Two low-severity shared-`web.py` hardening items are tracked as follow-ups.

### Known limitations
- The executable is **unsigned** (SmartScreen warns on first run).
- Windows binaries must be compiled on Windows (`build.ps1`); they are not produced on Linux.
- Voice is optional and not bundled by default (build with `-WithVoice` to include it).

## [1.x] — earlier
- Core assistant, voice pipeline, 3D/web + terminal UIs, the full defensive security platform
  (scanning, intel feeds, RAG knowledge base, HERMES agents, authorized pentest orchestrator,
  continuous learning, human-gated local fine-tuning). See git history.
