# Troubleshooting

Run `JARVIS.exe health` first — it points at whatever is wrong. Logs live in
`%USERPROFILE%\.jarvis\logs\`.

| Symptom | Cause | Fix |
|---|---|---|
| "Windows protected your PC" on first run | The exe is unsigned | **More info → Run anyway**. Code-sign for distribution. |
| `health` shows **Ollama: not reachable** | Ollama isn't running | Start Ollama (tray). Install from https://ollama.com/download if missing. |
| `health` shows **model not installed** | The chat model isn't pulled | `ollama pull qwen3.5:4b` (or run `JARVIS.exe setup`). |
| **Learning service: stopped** | Task not registered/started | `JARVIS.exe learn ensure` (installs + starts it). |
| Learning service won't register | Task Scheduler blocked by policy | Run `JARVIS.exe learn run` to run the loop in the foreground instead. |
| App won't start, no window | Startup error | Run `JARVIS.exe health` from a terminal to see the message; check `logs\jarvis-console.log`. |
| "JARVIS is already running" | Single-instance lock (mic) | Close the other window, or `JARVIS.exe service stop` for the background copy. |
| A CMD window flashes | A background task without the hidden flag | All bundled subprocesses are hidden; if you see one, note the command and report it. |
| SmartScreen/AV quarantines the exe | Unsigned PyInstaller binary | Sign it, or add an AV exception for the install folder. onedir (not onefile) reduces this. |
| Antivirus flags on every launch | onefile temp-extraction heuristics | This build is **onedir** (no temp extraction) — if flagged, whitelist `JARVIS.exe`. |
| "No space left" during build | Disk full | Free space; the build needs ~1–2 GB temporarily. |
| Bug-bounty harvest fetches nothing | Target pages paywalled/blocked | Expected — skipped URLs are recorded to `%USERPROFILE%\.jarvis\harvest-skipped.json`. |
| Fine-tune says "not feasible" | 6 GB VRAM is tight for 1.5B QLoRA | Run `JARVIS.exe learn train --dry-run` for the exact blocker; close other GPU apps. |
| Voice doesn't work | Voice not bundled by default | Rebuild with `build.ps1 -WithVoice`, or run from source with the `voice` extra. |
| Upgrade lost my data | It shouldn't — data is in `%USERPROFILE%\.jarvis` | That folder is never touched by install/upgrade/uninstall; check it still exists. |

## Resetting

- **Fresh knowledge base:** delete `%USERPROFILE%\.jarvis\knowledge.db`, then `JARVIS.exe knowledge seed`.
- **Full reset:** close JARVIS, delete `%USERPROFILE%\.jarvis\` (this erases memory, knowledge and
  trained models — back it up first).

## Getting diagnostics

- `JARVIS.exe health --json` — machine-readable status.
- `JARVIS.exe doctor` — hardware/software inspection.
- `JARVIS.exe learn status` — the learning service in detail.
- Logs: `%USERPROFILE%\.jarvis\logs\`.
