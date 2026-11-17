# Operations & launch runbook

How to run, monitor, back up, update and roll back Cyberiant in day-to-day use.

## Pre-launch checklist

- [ ] Ollama installed and running (`ollama --version`, tray icon).
- [ ] At least one approved model pulled (default: `eriktonon/nemotron-nano-uncensored:9b`).
      See `docs/MODEL_SELECTION.md`.
- [ ] `powershell -ExecutionPolicy Bypass -File .\install.ps1` completed (creates `.venv`,
      registers the 24/7 learning service).
- [ ] `.\cyberiant.cmd health` shows the services you expect (Ollama, model, HERMES, learning).
- [ ] `.\cyberiant.cmd knowledge seed` run once (curated knowledge loaded).
- [ ] Power mode chosen: `.\cyberiant.cmd power show` (HIGH-risk actions always ask).
- [ ] If using remote access: `.\cyberiant.cmd remote on` and the Tailscale URL opens on your phone.

## Run

```
START.bat
```
Server runs in that window (the live log console), the browser opens to the chat. **Ctrl+C** stops
it. `STOP.bat` stops the background learning service.

## Health & monitoring

| Check | Command |
|---|---|
| One-shot health (Ollama, model, agents, learning, GPU) | `cyberiant.cmd health` (`--json` for scripts) |
| Hardware/software inspection | `cyberiant.cmd doctor` |
| Learning service detail | `cyberiant.cmd learn status` |
| Liveness endpoint (while serving) | `GET http://127.0.0.1:<port>/healthz` → `{"ok":true}` |
| Logs | `%USERPROFILE%\.cyberiant\logs\` |
| Audit trail (approvals + tool runs) | `%USERPROFILE%\.cyberiant\audit.log` |

## Data & backups

All user data lives in **`%USERPROFILE%\.cyberiant\`** — it is separate from the app and survives
updates. Worth backing up:

- `config.toml` — settings
- `memory.db` — long-term memory
- `knowledge.db` — RAG knowledge base
- `security.db` / findings — security data
- `training/` — datasets and any trained models
- `logs/`, `audit.log`

Back up (PowerShell):
```
Compress-Archive -Path "$env:USERPROFILE\.cyberiant\*" -DestinationPath "$env:USERPROFILE\cyberiant-backup-$(Get-Date -Format yyyyMMdd).zip"
```
Restore: stop CYBERIANT, expand the archive back into `%USERPROFILE%\.cyberiant\`.

## Update

```
git pull
powershell -ExecutionPolicy Bypass -File .\install.ps1   # re-runs deps; your data is untouched
```
Then restart (`START.bat`). The `.cyberiant` data folder is never overwritten.

## Roll back

- **Code:** `git log --oneline` then `git checkout <good-commit>` (or `git revert`), re-run `install.ps1`.
- **Model:** a fine-tune is never auto-adopted; just pick an approved model in the browser.
- **Data:** restore the backup zip above.

## Resource notes (GTX 1660 Ti, 6 GB VRAM)

- One model is loaded at a time; switching unloads the previous one.
- The 9B default partially offloads to CPU (slower). For snappy use pick **Qwen Abliterated 4B**.
- Background research/learning is throttled so interactive chat takes priority.
- If you hit out-of-memory: switch to the 4B model, or lower `llm.num_ctx` in `config.toml`.

## Security posture (see SECURITY.md)

- Local-only web server (127.0.0.1), per-session token, CSRF/DNS-rebinding protection.
- Authorized-scope gate on all active testing; HIGH-risk actions always ask.
- SSRF-guarded outbound fetches; audit log of privileged actions.
- Remote access is private (Tailscale), never public port-forwarding.

## CI

`.github/workflows/ci.yml` runs ruff + the offline test suite + a CLI smoke check on every push
that touches `Cyberiant/` (Python 3.11–3.13). Keep it green before tagging a release.
