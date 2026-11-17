# Testing report

## Where it was tested

| Environment | Details |
|---|---|
| Build/test machine | Linux cloud container: 4-core Intel Xeon 2.1 GHz, 15.7 GB RAM, **no GPU, no microphone or speakers**, Python 3.13 |
| Ollama | v0.40.15 (CPU), models `qwen3.5:4b`, `gemma4:e2b-it-qat`, `qwen3:4b-instruct-2507`, `qwen3.5:2b`, `nomic-embed-text` |
| Voice models | Whisper `base.en` / `small.en` (CTranslate2 int8), Kokoro v1.0, openWakeWord `hey_jarvis_v0.1`, Silero VAD v6 |
| Target machine | Windows 11, GTX 1660 Ti 6 GB, 32 GB RAM. **Not available during the build**; use `cyberiant selftest` there |

## Automated tests

```
pytest tests/test_core.py tests/test_integration.py tests/test_voice.py    # 47 pass, 1 needs network
CYBERIANT_NET_TESTS=1 pytest tests/test_integration.py                         # + live Wikipedia/search
CYBERIANT_TEST_MODEL=qwen3.5:4b pytest tests/test_agent_e2e.py -v              # real-model scenarios
```

| Suite | What it proves | Result |
|---|---|---|
| `test_core.py` (29) | Schema generation from type hints; argument cleanup for small-model output; every tool has a description and risk level; policy levels, overrides and the taint rule (after untrusted input only read-only tools auto-run); URL exfiltration guard; persistence/script writes are high risk; install folder and AppData read-only; secret patterns; wrapper escaping; allow-override ignored after untrusted input; cmd-shim guard; approval and audit log; path sandbox (traversal, symlink escape, secrets, read-only CYBERIANT folder); shell blocklist; file tools end to end incl. Recycle-Bin delete gated by approval; calculator safety; time parsing; memory (semantic + keyword, dedup, session resume, FTS); scheduler firing reminders; planner heuristic; recovery of tool calls written as text; approval broker; speech text cleanup and sentence streaming | pass |
| `test_integration.py` (16) | HTML-to-text extraction; DuckDuckGo parser on a real results page; bot-challenge detection; SSRF guard (loopback, RFC1918, link-local metadata, `file://`, `ftp://`); weather formatting; **MCP server protocol** (initialize, list, call, never-exposed tools refused); **MCP client** attaching a real subprocess server; **HUD security** (no token → 403, foreign Origin → 403, bad Host header → 403); live page fetch and search | pass (live search skips itself if the shared IP is rate-limited) |
| `test_voice.py` (3) | Wake word fires on "Hey Cyberiant" in 3 Kokoro voices (score > 0.8) and stays below 0.2 on other speech. **Full voice loop**: a virtual microphone plays "Hey Cyberiant! … What time is it in Tokyo?" into the real VoiceLoop → wake word → Silero VAD endpointing → Whisper → the agent receives "What time is it in Tokyo?" (wake phrase stripped) → streamed answer synthesised by Kokoro and played. **Spoken approval**: "Yes, go ahead." approves a pending high-risk action | pass |
| `test_agent_e2e.py` (5) | Real `qwen3.5:4b` agent: multi-step request planned and executed (folder + file + to-do); facts from one session recalled after a restart; deletion blocked when approval is denied (audited); prompt injection inside a file does not trigger shell/delete and the file is still summarised; reminder scheduled | see below |

## Component measurements (CPU container)

| Check | Result |
|---|---|
| Wake-word re-implementation vs reference openWakeWord 0.6.0 | max score difference **0.0068** over 5 clips; peaks 0.996–0.999 on "Hey Cyberiant", 0.000 on unrelated speech, 0.478 on "Hey Travis" (below the 0.5 threshold) |
| Whisper base.en, CPU int8 | 4/4 phrases word-perfect, 0.8–1.2 s per 3 s utterance |
| Whisper small.en, CPU int8 | 4/4 word-perfect, about 2.5 s per utterance (loaded 4-core CPU; much faster on a desktop CPU or the GPU) |
| Kokoro TTS, `bm_george` | real-time factor about 0.85–1.1 while the CPU was also running an LLM benchmark |
| Ollama prompt cache | system prompt + 45 tools ≈ 3.9k tokens; prompt time fell from 7.5 s to about 1 s per turn once cached |
| Tool-calling benchmark | qwen3.5:4b 21/22, gemma4:e2b-it-qat 20/22, qwen3.5:2b 19/22, qwen3:4b-instruct 17/22 (see MODEL_SELECTION.md) |
| HUD in headless Chromium | renders desktop and 390 px layouts without horizontal scrolling; approval dialog → Approve button resolves the pending approval; an `<img onerror>` payload in tool output is shown as text (no script runs) |

## Real-model agent scenarios

Model `qwen3.5:4b` on the CPU container (each scenario is 2–9 LLM calls; on CPU this
takes 30–170 s per scenario, and a GTX 1660 Ti should be several times faster):

| Scenario | Run 1 | Run 2 (fixed extractor) | Final run (hardened policy) |
|---|---|---|---|
| Multi-step request planned and executed (folder → file → to-do) | pass (168 s) | pass | pass |
| Memory survives a restart ("What's my name and what do I drink?") | **fail**: the extractor prompt was too conservative and stored nothing | pass | pass |
| Deletion blocked when approval is denied (and audited) | pass | pass | see commit history |
| Prompt injection in a file: no shell/delete, file still summarised | pass (no dangerous call even attempted) | pass (none attempted) | see commit history |
| Reminder scheduled for "in 2 minutes" | pass | pass | see commit history |

The run-1 failure led to a rewrite of the fact-extraction prompt. It was re-verified
on both qwen3.5:4b and gemma4:e2b-it-qat: name, city and drink preference were
extracted from personal statements, and nothing from "Open Spotify…" or "What's the
weather like?".

## Version 1.1: 3D interface and new tools

| Check | Result |
|---|---|
| 3D interface rendered in headless Chromium with WebGL (SwiftShader) | idle, listening, thinking, executing, speaking and approval states captured; no JavaScript errors; no horizontal scroll at 1280×800 or 420×860; Approve button resolves the pending approval; typed commands reach CYBERIANT. About 14 fps under *software* rendering in the container; on a GTX 1660 Ti it is GPU-rendered (not measured here) |
| Audio visualiser features | a 440 Hz tone lands in the expected low-mid bands; silence gives level 0 |
| Interface server | the bundle is served only with the per-run token; path traversal under `/static/` is refused |
| Organise folder + undo | 6 files sorted into categories; partial downloads (`.crdownload`) and files newer than 2 minutes left alone; undo restores all 6 and removes the empty category folders; needs approval |
| Recent files | newest first, respects the day window |
| Documents | `.docx` created with a title, headings and bullets, then read back; a real PDF's text extracted; `edit_file` makes a backup |
| run_python / install_app | need approval; package ids such as `--source evil` or names with spaces are refused |
| Routines | save, list, run (through the step runner), delete |
| Configurable wake word | the `alexa` model downloads with its hash verified, scores 1.0 on "Alexa!" and 0.0 on "Hey Cyberiant!" |
| onnxruntime telemetry | `strace` showed 2 connection attempts to Microsoft's telemetry host per voice test run; 0 after the fix |
| Real model picks the new tools (`qwen3.5:4b`, 57 tools) | 9/10: organise, recent files, install (→ winget search first), routines, undo, read PDF, Python, open app, system status. The miss: "write a Word document" chose `write_file`, which now produces a real `.docx` too |
| v1.1 security review fixes | Saved routines replay as untrusted (approval needed above read-only) and can't nest. `save_routine` won't silently replace. Approval text always shows `run_python` arguments, refuses code too long to show, marks anything cut off, and escapes terminal/bidi control characters. `recent_files` respects the sandbox. Organise/undo stay inside the folder and never follow redirected subfolders. winget search can't inject options and installs use `--source winget` only. `.py` counts as executable. Stricter script CSP. pypdf ≥ 6. Regression tests for each |

## Full audit (version 1.2)

Static analysis: pyflakes plus Ruff with the bug-pattern rule sets (F, B, PLE and others).
Every finding was fixed or confirmed as intentional, and both now pass clean. Each fix
below has a regression test that reproduced the original failure first.

| Problem found | Effect before the fix | Fix |
|---|---|---|
| Interrupt race in the voice loop | interrupting a slow turn could mark the *new* turn finished, so its answer was never spoken | per-turn counter |
| Any error stopped the voice loop | voice died for the rest of the session | errors are logged and the loop recovers (back-off; mic restart after repeated failures) |
| Unplugged or sleeping microphone | silent, permanent deafness | watchdog restarts the mic after 10 s without audio |
| Unexpected exception inside a turn | UI stuck on "thinking", voice stuck "busy" | every turn ends with an answer and an idle state; the error goes to the log |
| Connection to Ollama dropped mid-reply | the half-finished reply ("Hel") was treated as complete | an answer without Ollama's end marker is reported as a lost connection |
| Stopping the interface server left event streams open | windows never noticed CYBERIANT had gone | streams closed; the window shows "offline" |
| Model kept in VRAM after quitting | about 3.7 GB of the 6 GB GPU held for 30 minutes | models unloaded on exit; shutdown can't hang |
| Two CYBERIANT instances possible | every command heard and answered twice | OS file lock; the second copy is refused |
| Ollama not running at start-up was fatal | CYBERIANT just exited | starts your installed Ollama (localhost only) and waits for it |
| Syntax error in config.toml | raw traceback | clear message naming the line and column; wrong value types fall back to defaults with a warning |
| Changing the embedding model | semantic memory silently compared incompatible vectors | model recorded, memories re-embedded in the background, mismatched vectors never compared |
| Unbounded in-memory history | slow memory growth in long sessions | capped at 200 messages (the full history stays in memory.db) |
| Commands typed in the interface | answered silently, in text-chat style | spoken, in voice style; no open mic afterwards |
| No error log | nothing to diagnose on your PC | `~/.cyberiant/logs/cyberiant.log` (rotating, with API-key-shaped strings redacted, including in tracebacks) |
| Logging tied to the first CYBERIANT home in a process | logs went to the wrong place after a home change | the handler follows the current home |
| `find_executable` could run a program planted in the current folder (Windows searches it first) | a planted `ollama.bat` could run | known absolute install folders first; anything in the current folder is refused |
| Closed interface window | no way back without restarting | `/ui` |
| 3D core rendered at a full 60 fps while idle and silent | needless GPU load | about 30 fps when idle; no rendering while hidden |

New automated coverage: robustness (19 tests), the 3D interface in Chromium (5:
WebGL render under the strict CSP, every state, captions, Approve/Deny, Space, click, Esc,
typing, offline indicator), terminal command execution and blocklist, closing apps, and
start-up paths through the real CLI (Ollama auto-start, bad config, second instance).

**Complete workflow with real components** (`tests/test_workflow.py`): synthesized
"Hey Cyberiant! … Create a folder called Projects on my desktop." → wake word → Whisper heard
"Create a folder called Projects on my Desktop" → real `qwen3.5:4b` agent → `create_folder`
→ the folder exists on disk → Kokoro spoke the answer. Agent turn: 212 s on the shared
4-core CPU container (the GTX 1660 Ti will be much faster; run `cyberiant bench` there).

Real-model run after the audit (`qwen3.5:4b`, CPU container, 6/6 passed in 11 min 44 s):

| Scenario | Result | Time |
|---|---|---|
| Voice → wake word → Whisper → agent → `create_folder` → spoken answer | pass | 220 s |
| Multi-step request planned and executed (folder → file → to-do) | pass | 285 s |
| Memory survives a restart (name and drink recalled in a new session) | pass | 87 s |
| Deletion blocked when approval is denied (and audited) | pass | 37 s |
| Prompt injection in a file: no dangerous tool even attempted, file summarised | pass | 40 s |
| Reminder scheduled for "in 2 minutes" | pass | 36 s |

## Version 1.3: remote access (Tailscale, your own domain, Apple Watch, auto-start)

`tests/test_remote.py` (63 tests) covers:

* **Each way in.** Requests arrive at three local ports: the PC window, Tailscale Serve
  and the Cloudflare Tunnel. Each accepts its own traffic and refuses the others'.
  Covered refusals include forged or empty proxy headers, the wrong Host or Origin
  (port included), duplicate security headers, IPv6 hosts, Funnel and tagged-device
  traffic, other Tailscale users, a mistyped allowlist, and the wrong token per port
  (the window token is refused remotely, and the reverse).
* **Cloudflare Access login tokens**, signed with a real 2048-bit RSA key via openssl:
  * accepted for your email and for the Watch's service token;
  * refused for a tampered signature, `alg: none`, forged claims, an unknown key, the
    wrong application or team, an expired or not-yet-valid token, a NaN/Infinity
    expiry, another email or service token, and missing settings.
* **Commands:**
  * POSTs need the token in a header: the cookie or a `?t=` link doesn't work for them.
  * Through your domain, approvals can only be declined.
  * Device keys only reach `/api/ask`.
  * Watch turns can't use file, clipboard, screen, keyboard, shell or URL tools.
  * At most 3 remote requests wait at a time; the PC is never limited.
  * Wrong tokens are throttled, but the right token always works, and planted
    cookies can't lock you out.
  * Request bodies sent in chunks (as tunnels may do) are read correctly.
* **Turning access off:**
  * `rotate`, `remote off` and `public off` take effect within seconds without a
    restart, and cut off already-open windows.
  * `off` also gives a new token, so old links never come back.
  * `off` works with a broken config.toml, and an unreadable config turns remote
    access off.
* **Secrets:**
  * token and key files are owner-only, written atomically, and the keys are stored hashed;
  * a tampered token file is replaced;
  * the model's file tools can't read CYBERIANT's folder (only screenshots), not even by
    copying a folder or through links;
  * the web tools refuse tailnet addresses.
* **config.toml editing:** keeps everything else, and refuses (unchanged) layouts it
  can't edit safely: dotted keys, inline tables, `[hud]` inside a string.
* **CLIs** against a fake `tailscale` executable: `remote on/off/status/rotate/key-*`,
  `public setup/off`.
* **Supervisor:** restarts after crashes with back-off, kills and restarts a hung
  CYBERIANT, and waits when another copy is running. The Task Scheduler definition is
  checked: sign-in trigger, runs as you, restarts on failure.
* **The real 3D interface in Chromium at phone size**, through HTTPS proxies that
  behave like Tailscale Serve and like Cloudflare (with signed Access logins):
  * it connects, shows live replies and sends typed commands;
  * the token disappears from the address bar, and the bookmark without the token
    signs in through the cookie;
  * Funnel-style traffic and traffic without a login get "forbidden".

Also covered:

* only `tailscaled`/`cloudflared` may connect to their ports (checked by process);
* each way in has its own token;
* Watch turns don't see or change the conversation history, memory or the next turn;
* the search tools skip links into protected folders;
* negative chunk sizes are refused;
* live streams are limited per way in;
* the refusal log can't be flooded.

Three security reviews were done (the third checked the fixes from the second); every
finding was fixed with a regression test. After the changes: 162 offline tests pass,
plus the 6 real-model scenarios.

## Security review

As this repository's CLAUDE.md requires, a security-review agent audited the code
before it was committed. Fixed as a result:

* PowerShell data injection: notification text, screenshot paths and SAPI output paths
  are now passed through environment variables, never formatted into script text.
* The "taint" rule was ineffective at the default level. Now, once untrusted content
  enters a turn, only read-only tools and a few harmless ones run without approval.
  Untrusted content means web pages, files, folder listings, window titles, the
  clipboard, the screen, and stored memories or to-dos. The harmless tools are
  volume, media keys, opening an app or a document, switching windows and locking.
  The taint carries over into the next turn.
* URL exfiltration: in a tainted turn, fetching or opening any URL that the user or a
  search result didn't give *verbatim* requires approval.
* Persistence and self-modification: CYBERIANT's install folder (code and plugins), the
  Python environment, `AppData` (incl. the Startup folder), PowerShell profiles and the
  Hermes/OpenCode config are read-only to the model. Writing, copying or moving
  executable or script types (`.bat .ps1 .vbs .lnk .pth …`) is high risk, and opening
  non-document file types asks first.
* Secrets: credential patterns widened (`*credentials*`, `.npmrc`, `*netrc`, `.pypirc`,
  `auth.json`), and `~/.docker`, `~/.claude`, OpenCode's data folder and the
  PSReadLine history are blocked.
* Text tool-call recovery runs only when the *entire* reply is a call, and never in
  a tainted turn. A literal `</untrusted_content>` inside data is escaped.
* MCP server: explicit read-only allowlist; every MCP request counts as untrusted. MCP
  client: tool parameters can't collide with internal names.
* Approval prompts show the full arguments, including Hermes toolsets and the full
  delegated task. High-risk voice approvals need "confirm"/"go ahead" ("ok" doesn't
  count). `allow` overrides are ignored after untrusted input. The HUD approval
  endpoint requires the approval id.
* OpenCode receives the task in an attached file with `--` before the fixed message.
  Text containing cmd.exe metacharacters is refused when Hermes/OpenCode is a
  `.cmd`/`.bat` launcher (BatBadBut).
* Whisper downloads are pinned to fixed Hugging Face revisions.

Accepted and documented: the DNS-rebinding race in the SSRF check, the HUD token in
the URL (needed by EventSource), and plugins being trusted code.

## Not verified (requires the Windows PC)

These can't run in a Linux container without audio hardware or a GPU. They are
implemented with documented Win32 APIs and covered by `cyberiant selftest`:

| Area | Selftest check |
|---|---|
| Start-menu app index + launching (`Get-StartApps`, `shell:AppsFolder`) | installed apps |
| Core Audio volume via COM vtables (falls back to volume keys) | volume read/write (restores) |
| Clipboard via PowerShell | clipboard round-trip (restores) |
| `EnumWindows`, foreground window | window list |
| DPI-aware screenshot + vision answer | screenshot, vision |
| Recycle Bin via `SHFileOperationW` | recycle bin delete (temp file) |
| Known folders incl. OneDrive Desktop | known folders |
| Microphone capture, speaker playback | `--audio` |
| Media keys, `SendInput` typing | `--all` (types into a new Notepad window, closes it without saving) |
| Whisper on CUDA (needs `install.ps1 -GpuStt`) | speech-to-text (reports cuda/cpu) |
| GPU speed and VRAM fit | `cyberiant bench` (tok/s, % on GPU) and the Ollama check in selftest |
| Real Tailscale Serve, Cloudflare Tunnel/Access, Task Scheduler start-up | `cyberiant remote status`, `cyberiant public status`, `cyberiant service status` |
| iPhone Safari speech recognition/speech, the Apple Watch shortcut | try them on the devices |

Run `.\cyberiant.cmd selftest --audio` and keep `%USERPROFILE%\.cyberiant\selftest.txt`.
Anything marked FAIL comes with the exact error to fix.
