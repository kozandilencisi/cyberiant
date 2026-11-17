# Changelog

All notable changes to JARVIS. Dates are ISO-8601. This project follows semantic versioning.

## [2.1.0] — 2026-11-17 — Browser-first mode

### Added
- **`jarvis serve`** — a browser-primary server command: prints the `[OK]` startup checklist +
  the local URL, keeps the CMD window as a live log console, auto-activates 24/7 learning, and
  shuts down gracefully on Ctrl+C. Picks a free port if the configured one is taken.
- **`START_JARVIS.bat` / `STOP_JARVIS.bat`** — one command to run JARVIS as a browser app.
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
- Tailscale remote browser access already exists via `jarvis remote on`.

## [2.0.0] — 2026-11-17 — Production build & packaging

### Added
- **Windows application packaging.** `packaging/jarvis.spec` (PyInstaller, onedir) builds
  `JARVIS.exe`; `installer/JARVIS.iss` (Inno Setup) builds a per-user `JARVIS_Setup.exe` with
  Desktop + Start-Menu shortcuts and an uninstaller; `packaging/build.ps1` does both in one command.
- **Professional branding** — an original futuristic cyber-shield logo and multi-size
  `JARVIS.ico` (`packaging/make_branding.py`, reproducible).
- **`jarvis health`** — one-shot status: Ollama, model, learning service, HERMES agent count,
  knowledge base size, GPU/RAM, power mode, training feasibility (with `--json`).
- **Bug Bounty Hunter** — 11th HERMES specialist, plus a `knowledge harvest` command/tool that
  pulls a bug-bounty write-up library into the RAG store (SSRF-guarded, records skipped URLs).
- **One-click launch** — `jarvis launch` (and the packaged exe's default) activates the 24/7
  learning service, then opens the terminal.
- Investigative operating philosophy applied to every HERMES specialist (evidence → validate →
  correlate → impact → remediation → next test), within the existing authorized-only guardrails.

### Changed
- Frozen/PyInstaller-aware paths: `INSTALL_DIR`, the learning & auto-start Task Scheduler
  commands (use `JARVIS.exe`, not `python -m jarvis`, when packaged), and the supervisor command.
- Version bumped to 2.0.0 (`VERSION`, `pyproject.toml`, `jarvis/__init__.py`).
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
