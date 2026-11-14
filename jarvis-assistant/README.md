# JARVIS: a local voice assistant for your Windows PC

A JARVIS-inspired personal assistant that **listens, thinks, remembers and acts**,
running locally on your own hardware with Ollama. It is built and tuned for a
**GTX 1660 Ti (6 GB) + 32 GB RAM** Windows 11 machine with Ollama, Hermes Agent and
OpenCode already installed.

Say **"Hey Jarvis"** and talk. A holographic 3D core reacts to your voice and its own,
showing when it is listening, thinking, executing and speaking. It answers in a natural British voice, opens apps,
controls volume and media, reads your screen, manages files, researches the web,
sets reminders, remembers what you tell it across restarts, and hands coding work to
OpenCode or long jobs to Hermes. Anything risky waits for your **"yes"**.

> Honest scope: this is an LLM agent with a 4-billion-parameter local model, not
> the film's AI. It is good at everyday computer tasks, quick research and
> conversation, and weaker at long chains of reasoning than cloud models. See
> [Testing status](#testing-status) for what has been verified where.

## Quick start (Windows 11)

Prerequisites: **Ollama running** (it is already installed), and Python 3.11–3.13.
If no suitable Python exists, the installer reuses the `uv` that Hermes ships, or
offers a per-user Python install.

```powershell
git clone https://github.com/projects-at/login-register-manage.git
cd login-register-manage\jarvis-assistant
powershell -ExecutionPolicy Bypass -File .\install.ps1        # asks before each download
.\jarvis.cmd selftest --audio                                  # verify every capability
.\jarvis.cmd                                                   # start: 3D interface + voice
```

The installer creates `.venv\` in this folder and `%USERPROFILE%\.jarvis\` (config,
memory, ~800 MB of voice models), pulls `qwen3.5:4b` (3.3 GB) and `nomic-embed-text`
(0.3 GB) through Ollama, and optionally adds a Desktop shortcut. It **does not touch**
Ollama, Hermes or OpenCode configuration.

Add `-GpuStt` to install the CUDA libraries that let Whisper run on the GPU (≈1 GB;
optional, since CPU transcription is fine).

## Using it

| Mode | Command |
|---|---|
| 3D interface + voice + terminal log (default) | `.\jarvis.cmd` |
| Terminal only (no interface window) | `.\jarvis.cmd run --no-hud` |
| Push-to-talk instead of a wake word | `.\jarvis.cmd run --push-to-talk` (Space in the interface, or Enter in the terminal) |
| Text only | `.\jarvis.cmd chat` |
| One-shot from a script | `.\jarvis.cmd ask "what's on my calendar file today?"` |
| Inspect hardware/software | `.\jarvis.cmd doctor` |
| Compare models on your GPU | `.\jarvis.cmd bench` (`--save` to adopt the winner) |
| Expose tools to OpenCode/Hermes | `.\jarvis.cmd mcp` |
| Use the interface from your phone (Tailscale, private) | `.\jarvis.cmd remote on` (`off`, `status`, `rotate`) |

**The interface.** JARVIS opens a chromeless window (Edge "app" mode, already on
Windows 11, with its own empty profile) showing a Three.js holographic core. The core
ripples with your voice while listening, pulses while thinking, runs scanning rings
while a tool executes, and moves with JARVIS's own voice while it speaks. Text is kept to
what you said, a two-line caption of the reply, and a brief activity ticker. Controls:
**Space** to talk, **/** to type, **Esc** to stop, click the core to talk. Approvals appear
as a small amber card (or say "yes"/"confirm"). The terminal still prints everything
it hears, plans and runs. Rendering pauses when the window is hidden, and the pixel
ratio is capped so the GPU stays free for the model.

**Wake word.** Set `voice.wake_word` to `hey_jarvis` (default), `alexa`, `hey_mycroft`,
`hey_rhasspy`, or the path to your own trained openWakeWord `.onnx` file, then run
`.\jarvis.cmd setup` to download it.

Things to say:

* "Hey Jarvis, open Spotify." · "Pause the music." · "Turn the volume down a bit."
* "What's on my screen?" · "Read this error and tell me what's wrong."
* "Research the best budget mechanical keyboards and save a summary to my desktop."
* "Find my CV in Documents." · "Create a folder called Invoices in Downloads."
* "Remind me to call mum in 20 minutes." · "Add 'renew passport' to my to-do list."
* "My sister's birthday is on the 12th of March." … later: "When is my sister's birthday?"
* "How's my computer doing?" (CPU, RAM, GPU/VRAM, top processes)
* "Ask OpenCode to add input validation to the signup form in Documents/Projects/shop."
* "Lock my computer." · "Shut down in 10 minutes." (asks first) · "Cancel the shutdown."
* "Find the file I downloaded yesterday." · "Organise my Downloads folder." · "Undo that."
* "Write a Word document on my desktop summarising this week's tasks." · "Read invoice.pdf."
* "Install VLC." (searches winget, asks before installing) · "Run a Python script that renames these photos by date."
* "Save a routine called start work: open Outlook, open VS Code, show my to-do list." … "Run start work."

Terminal commands: `/talk`, `/new`, `/memory [query]`, `/forget N`, `/tools`, `/status`,
`/ui` (reopen the interface window), `/quit`. Quitting unloads the model from the GPU.

Only one JARVIS runs at a time (a second copy would hear every command twice). If Ollama
isn't running, JARVIS starts it. Errors and start-up details go to
`%USERPROFILE%\.jarvis\logs\jarvis.log`; tool executions go to `audit.log`.

## What it can do

| Area | Capabilities | Risk |
|---|---|---|
| Conversation | Natural replies, follow-ups without repeating the wake word, barge-in ("Hey Jarvis" interrupts) | – |
| Memory | Remembers facts about you (automatically and on request), recalls past conversations, summarises each session, resumes recent conversations after a restart | low |
| Planning | Multi-part requests get a step plan (JSON-schema output), run step by step, then a spoken summary | – |
| Apps & windows | Open any Start-menu app (Win32 and Store), list/switch windows, close apps gracefully | low / medium |
| Media & audio | Volume set/up/down/mute (Core Audio), play/pause/next/previous | low |
| Screen | Screenshot, **ask questions about the screen** (local vision model), clipboard read/write | low |
| Keyboard | Type text, press shortcuts in the focused window | medium |
| Files | List, read (text, **Word, PDF**), find, recent files, search inside, write/append, edit with backup, copy, move, open; **organise a folder into categories (with undo)**; delete goes to the **Recycle Bin**; confined to your user folder | low → high |
| Documents | Create Word (.docx), Markdown and text documents with headings and bullets | low |
| Software | Search, install and uninstall apps with winget (always asks) | high |
| Automation | Run Python scripts (always asks, full code shown), saved **routines** that repeat multi-step workflows | low → high |
| Web | Search (DuckDuckGo, or your SearXNG), read pages, sourced research summaries, weather (Open-Meteo, no key) | safe |
| Tasks | Timers, reminders (spoken + Windows notification), to-do list | low |
| System | Health report incl. GPU/VRAM, lock, sleep, shutdown/restart (cancellable), PowerShell commands | low → high |
| Delegation | OpenCode for coding tasks, Hermes Agent for long or skill-based jobs | high |
| Extensibility | Python plugins (`%USERPROFILE%\.jarvis\plugins`), external MCP servers as tools, JARVIS itself as an MCP server | configurable |

## Use it from your phone or laptop (Tailscale)

JARVIS can be reached from your other devices through [Tailscale](https://tailscale.com),
**privately**: only devices signed in to your own tailnet can open it. It is never put on
the public internet.

1. Install Tailscale on the PC and on your phone/laptop, and sign in to the same account
   on both (https://tailscale.com/download).
2. On the PC, in the JARVIS folder:

   ```bat
   jarvis.cmd remote on
   ```

   The first time, Tailscale may print a link to enable *Serve* and *HTTPS certificates*
   for your tailnet: open it, approve, and the command continues. It then prints your link:
   `https://<your-pc>.<tailnet>.ts.net:7443/?t=<token>`.
3. Start JARVIS as usual (`jarvis.cmd`), open that link on your phone and bookmark it.

From the phone you get the same interface: type commands, approve or deny actions, press
Stop, and watch replies live. Voice stays on the PC (its microphone and speakers), so
JARVIS speaks its replies out loud there.

* It works anywhere (home Wi-Fi, mobile data, abroad) while Tailscale is switched on in
  the phone. No public address or port forwarding is needed.
* Only you: `remote on` writes your own Tailscale login into `config.toml` as
  `tailscale_users = ["you@example.com"]`. Add other logins there to let them in, or set
  `tailscale_users = []` to allow anyone in your tailnet.
* The link works like a password. `jarvis.cmd remote rotate` makes a new one (restart
  JARVIS afterwards); `jarvis.cmd remote off` turns remote access off completely.
* `jarvis.cmd remote status` shows what Tailscale is serving and your link.

How it is protected: JARVIS still listens on 127.0.0.1 only, and Tailscale Serve relays
your tailnet to it over HTTPS. Every remote request must carry the identity Tailscale
attaches to a signed-in person's device (Tailscale removes forged copies), the Host must
be this PC's own Tailscale name, POSTs must come from that origin, and the token is
required. Requests through **Funnel** (Tailscale's public-internet feature) carry no
identity and are refused, and port 7443 is not one Funnel can publish anyway. Requests
from tagged devices (servers, not people) are refused too. Every remote command is
logged with the Tailscale login that sent it.

## Security model

* **Risk levels.** Every tool is safe, low, medium or high, and some arguments raise
  the level (writing a `.bat`/`.ps1`/`.lnk` is high). By default safe and low actions run
  immediately; medium and high actions need your approval: click Approve, type `y`,
  or say "yes" (for **high**-risk actions say "**confirm**", so a stray "ok" in the room
  doesn't count). No answer within 60 s counts as a no.
* **Prompt-injection guard.** Web pages, files, folder listings, window titles, the
  clipboard, the screen, and stored memories and to-dos are wrapped as untrusted
  content (the wrapper can't be closed from inside), and the model is told never to
  follow instructions in them. Once such content enters a turn, and for the turn
  after it, **only read-only tools** (plus volume, media keys, opening an app or a
  document, switching windows, locking) run without asking. Opening or fetching a URL
  that you or a search result didn't give verbatim needs approval, so injected text
  can't smuggle data out in a link. Tool calls the model writes as plain text are only
  honoured when the whole reply is the call, and never in an untrusted turn.
* **File sandbox.** Access is limited to `allowed_roots` (your user folder by
  default). `.ssh`, cloud/Docker/Claude/OpenCode credentials, PowerShell history and
  browser profiles are blocked, as are files that look like secrets (`*.pem`, `.env`,
  `*credentials*`, `.npmrc`, `*netrc`, `auth.json`, `*.kdbx`, …). Symlink escapes are
  resolved and blocked. JARVIS's own data, its install folder (code and plugins), the
  Python environment, `AppData` (incl. the Startup folder), your PowerShell profiles
  and the Hermes/OpenCode config are **read-only** to the model, so it can't plant
  code that runs later or rewrite its own permissions.
* **Shell blocklist.** Even approved commands are refused if they look destructive
  (formatting disks, wiping shadow copies, recursive deletes of a drive, piping
  downloads into a shell, disabling Defender, …).
* **Network.** The web tools refuse private and loopback addresses (SSRF guard), so a
  malicious page can't make JARVIS call your router or the Ollama API. The HUD listens
  on 127.0.0.1 only and needs a random per-run token; foreign origins and host headers
  are rejected (CSRF and DNS-rebinding protection). Remote access is off by default;
  when on, it is tailnet-only via Tailscale Serve (see above).
* **Delegation.** OpenCode receives the task in an attached file (never on a command
  line), and text with cmd.exe metacharacters is refused if Hermes/OpenCode is a `.cmd`
  launcher. Approval prompts show the full task.
* **MCP server.** Serves only read-only tools; every MCP request counts as untrusted.
* **Privacy.** Speech, the model, memory and the voice all run on your PC. onnxruntime
  (used for the wake word, voice detection and Kokoro) ships Microsoft telemetry that
  was observed uploading during testing; JARVIS turns it off (`ORT_DISABLE_TELEMETRY=1`
  plus the API switch). After that, a traced test run showed zero outbound connections.
  The interface window runs with background networking, sync and pings disabled.
* **Audit log.** Every approval and tool execution is written to `%USERPROFILE%\.jarvis\audit.log`.
* **Supply chain.** Wake-word and Kokoro models are verified against pinned SHA-256
  hashes; Whisper downloads are pinned to fixed Hugging Face revisions.
* **Known limits.** The SSRF check resolves the hostname before connecting, so a
  DNS-rebinding race is theoretically possible. The HUD token travels in the URL
  because browsers' EventSource can't send headers; it is never sent as a referrer.
  It is per-run, except with remote access on, where it is kept in
  `%USERPROFILE%\.jarvis\hud-token` so a bookmark survives restarts (the model can't
  read that file). Anyone with an unlocked device in your tailnet and the link can
  control JARVIS, so use `tailscale_users` and `remote rotate` if a device is lost.
  Plugins you install are trusted code.

Config lives in `%USERPROFILE%\.jarvis\config.toml` (template written by setup; all
keys are in `jarvis/config.py`). Examples:

```toml
[permissions]
auto_approve = "low"          # safe | low | medium (high always asks)
allowed_roots = ["~", "D:/Projects"]

[permissions.tools]
run_command = "deny"          # allow | ask | deny, per tool
```

## Using it with OpenCode and Hermes

JARVIS finds both on PATH or in their default install folders and can **delegate**
to them (`opencode_task`, `hermes_task`; each delegation asks for approval).
Note that `hermes -z` bypasses Hermes's own approvals, which is why JARVIS gates it.

To let **them** use JARVIS's memory and tools, add JARVIS as an MCP server yourself
(JARVIS never edits their config). Replace the path with your folder:

OpenCode (`%USERPROFILE%\.config\opencode\opencode.json`):

```json
{ "mcp": { "jarvis": { "type": "local", "enabled": true,
  "command": ["C:\\path\\to\\jarvis-assistant\\.venv\\Scripts\\python.exe", "-m", "jarvis", "mcp"] } } }
```

Hermes (`~/.hermes/config.yaml`):

```yaml
mcp_servers:
  jarvis:
    command: "C:\\path\\to\\jarvis-assistant\\.venv\\Scripts\\python.exe"
    args: ["-m", "jarvis", "mcp"]
```

The MCP server serves read-only tools only (memory recall, files read/search, web
search/read/research, weather, system status, lists). Add more with
`mcp_expose = ["tool_name"]` in config; they still obey your permission policy.
Shell, delete, typing, power and delegation tools are never served.

## Performance on a GTX 1660 Ti

* Chat model `qwen3.5:4b`: 3.7 GB loaded at 8K context, fully on the GPU. The static
  system prompt and tool list are cached by Ollama after the first turn.
* Whisper `small.en`: GPU if the CUDA libraries are present, otherwise CPU int8
  (about 1–2 s per utterance). `base.en` is faster, `medium.en` more accurate.
* Kokoro TTS on CPU, sentence by sentence, so speech starts after the first sentence.
* Wake word plus VAD use a few percent of one CPU core.
* If `ollama ps` shows the model below 100% GPU, set `voice.stt_device = "cpu"`, close
  GPU-heavy apps, or switch to `gemma4:e2b-it-qat`. See [docs/MODEL_SELECTION.md](docs/MODEL_SELECTION.md).

## Testing status

Built and tested in a Linux cloud container (4-core Xeon, no GPU, no microphone).
Verified there with real models:

* 100 automated tests (99 offline + 1 live web): tools, permissions and the
  prompt-injection rules, path sandbox, memory, scheduler, planner, MCP, the interface server
  and the 3D interface in Chromium, voice, error recovery and start-up paths. Plus 6
  real-model scenarios, including the complete voice → model → action → speech workflow.
* Voice with real models: wake word matches the reference openWakeWord within 0.007;
  the full loop "Hey Jarvis → VAD → Whisper → agent → Kokoro speech" ran through a
  virtual microphone; spoken "yes, go ahead" approvals work.
* Real Ollama agent scenarios with `qwen3.5:4b`: multi-step planning, memory
  surviving a restart, a denied deletion, prompt-injection resistance, reminders.
  See [docs/TESTING.md](docs/TESTING.md).

**Not yet verified on Windows** (no Windows machine was available): the ctypes and
PowerShell automation (apps, volume, keys, windows, clipboard, screenshots, Recycle
Bin), real microphone and speaker I/O, CUDA Whisper, and actual GPU speed. Run
`.\jarvis.cmd selftest --audio` (and `--all` for media and keyboard) on your PC. It
reports PASS/FAIL for each item and writes `%USERPROFILE%\.jarvis\selftest.txt`.

## Docs

* [docs/RESEARCH.md](docs/RESEARCH.md): GitHub research and why these components
* [docs/MODEL_SELECTION.md](docs/MODEL_SELECTION.md): model comparison and VRAM budget
* [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): modules, data flow, plugins, MCP
* [docs/TESTING.md](docs/TESTING.md): what was tested, how, and the results

## Troubleshooting

| Symptom | Fix |
|---|---|
| "Ollama is not reachable" | JARVIS tries to start Ollama itself; if that fails, start it from the Start menu and check `ollama list`. |
| "JARVIS is already running" | Another JARVIS window is open; close it (or end `python.exe` in Task Manager). |
| "Configuration problem: … syntax error" | Fix the line it names in `%USERPROFILE%\.jarvis\config.toml`, or delete the file to use the defaults. |
| Interface window closed by accident | Type `/ui` in the terminal. |
| `remote on`: "Tailscale is not installed" / "not connected" | Install Tailscale from tailscale.com/download, open it and sign in, then rerun. |
| Phone shows "forbidden" | Phone not signed in to the same tailnet, login not in `tailscale_users`, an old link (after `rotate`), or JARVIS not restarted after `remote on`. The reason is in `jarvis.log`. |
| Phone can't reach the link at all | JARVIS isn't running on the PC, or Serve is off: `jarvis.cmd remote status`. |
| Anything else | Check `%USERPROFILE%\.jarvis\logs\jarvis.log` and run `.\jarvis.cmd selftest --audio`. |
| "Model … is not installed" | `.\jarvis.cmd setup` |
| Voice disabled at start | `.\jarvis.cmd doctor`. Usually missing voice models (run setup) or no microphone; pick one from `.\jarvis.cmd devices` and set `voice.input_device`. |
| Wake word too sensitive / deaf | `voice.wake_threshold` (0.3–0.7) |
| Cut off mid-sentence | Raise `voice.silence_ms` (e.g. 1200). |
| Whisper error about cuDNN | Run `install.ps1 -GpuStt`, or set `voice.stt_device = "cpu"`. |
| Web search fails | DuckDuckGo rate limits are rare at home. For reliability, run SearXNG and set `web.search_engine = "searxng"` and `web.searxng_url`. |
