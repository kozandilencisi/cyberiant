# JARVIS: a local voice assistant & cybersecurity workstation for your Windows PC

A JARVIS-inspired personal assistant that **listens, thinks, remembers and acts**,
running entirely locally on your own hardware with Ollama. It is built and tuned for a
**GTX 1660 Ti (6 GB) + 32 GB RAM** Windows 11 machine.

Say **"Hey Jarvis"** and talk. A holographic 3D core reacts to your voice and its own,
showing when it is listening, thinking, executing and speaking. It answers in a natural British voice, opens apps,
controls volume and media, reads your screen, manages files, researches the web,
sets reminders, remembers what you tell it across restarts, and hands coding work to
OpenCode or long jobs to the Hermes CLI. Anything risky waits for your **"yes"**.

It is also a **defensive cybersecurity workstation**: a scope-gated security-assessment
platform (code/dependency/secret scanning, web/network checks, authorized lab pentesting),
a living RAG **knowledge base** it learns from, and **HERMES** — a team of eleven specialist
security agents over the same local model. Everything stays authorized-only, approval-gated
and audited. See [Cybersecurity workstation](#cybersecurity-workstation-hermes) below and
[docs/SECURITY_PLATFORM.md](docs/SECURITY_PLATFORM.md).

> Honest scope: this is an LLM agent with a 4-billion-parameter local model, not
> the film's AI. It is good at everyday computer tasks, quick research and
> conversation, authorized defensive security work, and weaker at long chains of reasoning
> than cloud models. It **finds and validates** security weaknesses and reasons over real
> tool output — it does not exploit, and it never fabricates findings. See
> [Testing status](#testing-status) for what has been verified where.

> **Two things named "Hermes":** the **Hermes CLI** is a separate third-party agent JARVIS
> can *delegate* long jobs to (see [Delegation](#using-it-with-opencode-and-hermes)).
> **HERMES** (capitalised) is JARVIS's own built-in team of security specialist agents (see
> [below](#cybersecurity-workstation-hermes)). They are unrelated.

## Quick start (Windows 11)

Prerequisites: **Ollama running** (it is already installed), and Python 3.11–3.13.
If no suitable Python exists, the installer reuses the `uv` that Hermes ships, or
offers a per-user Python install.

Run these **one line at a time** (don't paste the comments — in `cmd.exe` a `#` is not a
comment and will be treated as an argument):

```bat
git clone https://github.com/projects-at/login-register-manage.git
cd login-register-manage\jarvis-assistant
powershell -ExecutionPolicy Bypass -File .\install.ps1
.\jarvis.cmd selftest --audio
.\jarvis.cmd knowledge seed
.\jarvis.cmd
```

What each line does: `install.ps1` sets up the environment, pulls models (asks before each
download), and **registers the 24/7 self-education service**; `selftest --audio` verifies every
capability; `knowledge seed` loads the curated security knowledge; the last `.\jarvis.cmd` starts
the terminal interface + voice. The installer also asks "Create a Desktop shortcut? [Y/n]" —
answer that **before** running the next line.

**One-click start.** After install, just **double-click the Desktop "JARVIS" shortcut** (or run
`.\jarvis.cmd` with no arguments). That one action activates the 24/7 continuous-learning service
in the background and then opens the JARVIS terminal — nothing else to start by hand.

The installer creates `.venv\` in this folder and `%USERPROFILE%\.jarvis\` (config,
memory, ~800 MB of voice models), pulls `qwen3.5:4b` (3.3 GB) and `nomic-embed-text`
(0.3 GB) through Ollama, registers the headless learning service, and optionally adds a Desktop
shortcut. It **does not touch** Ollama, Hermes or OpenCode configuration.

### Or build/install the packaged Windows app

Prefer a double-click app over a source checkout? Build the executable + installer in one command
(see [docs/INSTALLATION.md](docs/INSTALLATION.md)):

```powershell
powershell -ExecutionPolicy Bypass -File .\packaging\build.ps1
```

This produces `dist\JARVIS_CYBERSECURITY\JARVIS.exe` and (with Inno Setup installed)
`installer\Output\JARVIS_Setup.exe` — a per-user installer with Desktop + Start-Menu shortcuts
that keeps your `%USERPROFILE%\.jarvis` data across upgrades. The exe is **unsigned** (SmartScreen
warns on first run → *More info → Run anyway*). Ollama and the model are installed separately.

Add `-GpuStt` to install the CUDA libraries that let Whisper run on the GPU (≈1 GB;
optional, since CPU transcription is fine).

Two optional one-time choices:
- **How much runs without asking:** `.\jarvis.cmd power balanced` (auto-runs SAFE/LOW/MEDIUM
  actions; HIGH-risk ones such as shell, delete, installs and pentests always ask). `safe`
  and `careful` (default) are the other presets.
- **Security knowledge:** `knowledge seed` above loads the bundled curated pack; add real
  disclosed reports with `.\jarvis.cmd knowledge pull hackerone-reports`.

## Using it

| Mode | Command |
|---|---|
| **Browser app** (server in CMD → chat in your browser) | double-click **`START_JARVIS.bat`** (or `.\jarvis.cmd serve`) — see [docs/BROWSER.md](docs/BROWSER.md) |
| **One-click start** (activate 24/7 learning, then open JARVIS terminal) | double-click the Desktop **JARVIS** shortcut, or `.\jarvis.cmd` |
| Terminal + voice (default, lightweight) | `.\jarvis.cmd` |
| Also open the optional 3D/web window | `.\jarvis.cmd run --hud` |
| Text only, no voice | `.\jarvis.cmd chat` |
| Push-to-talk instead of a wake word | `.\jarvis.cmd run --push-to-talk` (Enter in the terminal) |
| One-shot from a script | `.\jarvis.cmd ask "what's on my calendar file today?"` |
| System health (Ollama, model, learning, agents, GPU) | `.\jarvis.cmd health` (`--json`) |
| Inspect hardware/software | `.\jarvis.cmd doctor` |
| Compare models on your GPU | `.\jarvis.cmd bench` (`--save` to adopt the winner) |
| Expose tools to OpenCode/Hermes | `.\jarvis.cmd mcp` |
| Security assessment (authorized code/dependency/web scanning) | ask: "authorize this folder, then scan it for vulnerabilities" ([docs](docs/SECURITY_PLATFORM.md)) |
| HERMES specialist agents | `.\jarvis.cmd hermes list`; ask: "ask the pentest agent to assess 192.168.56.101" |
| Bug-bounty specialist + library | ask: "ask the bugbounty agent how this IDOR was found"; `.\jarvis.cmd knowledge harvest bug-bounty-writeups --max 25`; `.\jarvis.cmd learn bugbounty` |
| Authorized lab pentest | ask: "authorize the host 192.168.56.101 (my lab), then run a pentest on it"; say "stop" to halt |
| Security knowledge base (RAG) | `.\jarvis.cmd knowledge seed \| stats \| resources \| pull <name> \| harvest <name>`; ask: "ask security how do I prevent SSRF?" |
| Threat intel + learning | ask: "learn now", "what's trending in ransomware", "learn from the hackerone reports" |
| Continuous research (in-app) | `.\jarvis.cmd research on` (`off`, `status`, `now`); or `/research on` in the terminal |
| 24/7 self-education service (headless, auto-start) | `.\jarvis.cmd learn install` then `learn start`; `learn ensure \| status \| today \| news \| cves \| bugbounty \| training \| pause \| resume` |
| Local fine-tune on your GPU (1.5B, no cloud) | `.\jarvis.cmd learn train --dry-run` (pre-flight), then `learn train` |
| How much runs without asking | `.\jarvis.cmd power show \| safe \| careful \| balanced` |
| Use it from your phone (Tailscale, private) | `.\jarvis.cmd remote on` (`off`, `status`, `rotate`) |
| Use it at your own domain (Cloudflare) | `.\jarvis.cmd public setup` (`status`, `off`) |
| Apple Watch key | `.\jarvis.cmd remote key-add watch` (`key-list`, `key-revoke`) |
| Start with Windows, auto-restart | `.\jarvis.cmd service install` (`start`, `stop`, `status`, `uninstall`) |

**The terminal is the primary interface** (lightweight, no GPU cost beyond the model). It
streams the reply as it is generated, colour-codes JARVIS, tool activity, plans, approvals
and errors, and shows a status header with the model, memory, HERMES agent count and power
mode. Commands: `/help`, `/stop` (interrupt the running task — or Ctrl+C), `/model [name]`
(show or switch the chat model), `/agents` (list the HERMES security agents), `/status`,
`/memory`, `/tools`, `/new`, `/talk`, `/ui` (open the optional window), `/quit`. Approve
actions by typing `y`/`n` (or saying "yes"/"confirm").

**Optional web window.** `.\jarvis.cmd run --hud` (or `/ui`) opens a chromeless Edge "app"
window showing a **lightweight, modern chat UI** (plain HTML/CSS/JS — no WebGL, so it barely
touches the GPU). The same window is what your phone sees over remote access. It is off by
default; the terminal is enough for daily use. Prefer the old Three.js holographic core? Set
`hud.ui = "3d"` in `config.toml`.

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
| Delegation | OpenCode for coding tasks, Hermes CLI for long or skill-based jobs | high |
| Security scanning | Code/dependency/secret SAST, web/TLS/DNS checks, authorized network scan; scope-gated, AI-triaged, **real scanner output only** | medium → high |
| HERMES agents | Eleven scoped security specialists (analyst, pentest, SOC, threat-intel, malware [static], forensics, network, vuln-research, automation, research, bug-bounty) with a router and bounded delegation | varies (per tool) |
| Authorized pentest | nmap → enumerate → scan → validate (sqlmap **detection mode**) → report, against lab targets you authorize; one word stops it | high |
| Learning | RAG knowledge base (curated pack + CVEs + threat feeds + disclosed reports + harvested bug-bounty write-ups), human-gated LoRA fine-tune | low |
| Extensibility | Python plugins (`%USERPROFILE%\.jarvis\plugins`), external MCP servers as tools, JARVIS itself as an MCP server | configurable |

## Cybersecurity workstation (HERMES)

A defensive, authorized-only security platform is built in. It **discovers, scores, explains
and helps you fix** weaknesses; it does **not** exploit, and it reasons over real scanner
output rather than inventing findings. Full details in
[docs/SECURITY_PLATFORM.md](docs/SECURITY_PLATFORM.md); the short version:

* **One rule — authorized scope.** Nothing is scanned until it is in your scope (a folder you
  own, or a host you are explicitly allowed to test). Bare TLDs, `*`, public IPs and
  `.gov`/`.mil` are refused, so it can't be used for mass or unauthorized scanning — even if
  injected text in a scanned file tries to redirect it.
* **Assessment platform.** Code/dependency/secret scanning (built-in + `semgrep`/`trivy`/…
  when installed), web checks (TLS, HTTP headers, DNS, Certificate-Transparency subdomains),
  authorized network scanning (`nmap`/`nuclei`/`nikto`), CVE intelligence (NVD, CISA KEV,
  EPSS), and HTML/CSV/JSON/PDF reports. The local model triages the **real** findings.
* **HERMES specialist agents.** `hermes list` shows eleven roles — Security Analyst, Penetration
  Tester, Vulnerability Researcher, SOC Analyst, Threat Intelligence, **Malware Analyst
  (static-only)**, Network Security, Digital Forensics, Security Automation, Research, and
  **Bug Bounty Hunter** (authorized methodology + the disclosed-write-up library). Each is
  the local model wearing a role persona with its tools *narrowed* to that job; a router picks
  the right one ("ask the pentest agent to…") and agents can delegate sub-tasks. It adds no
  new power: every call still goes through the same approval policy, sandbox and audit log.
* **Authorized lab pentest.** Point it at a lab box you authorized and it chains the real
  tools itself: nmap recon → content discovery → nuclei/nikto → **sqlmap in detection mode**
  (confirms SQLi, never dumps/shells) → correlate → attack-path report. HIGH-risk, so it asks
  before sending traffic; say **"stop"** to halt immediately.
* **Learning (RAG, not retraining).** `knowledge seed` loads a curated, verified pack
  (OWASP/CWE/ATT&CK/NIST); `knowledge pull <name>` adds real disclosed reports
  (`hackerone-reports`, `payloads`, `owasp-cheatsheets`, or any GitHub markdown repo) as
  untrusted community-trust material — retrieval only, **never** used for training.
  `knowledge harvest bug-bounty-writeups` goes further: it indexes a curated index of real
  bug-bounty write-ups **and** fetches the reachable external articles it links to (SSRF-guarded,
  text only; paywalled/blocked/unreachable pages are recorded for review, never pretended-read).
  `ask security <question>` answers from retrieved, cited knowledge. Turn on **continuous research**
  (`jarvis research on`) to refresh feeds + CVEs into the knowledge base every few hours in the
  background. Optional LoRA fine-tuning is a separate, human-gated, verified-only GPU/cloud step
  ([docs/TRAINING.md](docs/TRAINING.md)).
* **Not built, by design:** autonomous exploitation, credential brute-force/cracking, Active
  Directory attacks and wireless attacks. JARVIS validates and explains weaknesses; it does
  not fire exploits or crack credentials on its own. Use only against assets you own or are
  explicitly authorized to test.

## Use it from your phone, laptop or Apple Watch

The same JARVIS (same model, memory, tools, history) running on your PC can be used from
your other devices in two ways. Both can be on at once. Everything still runs on the PC,
so it must be on, awake and online.

| Way in | Address | Who can get in | Good for |
|---|---|---|---|
| **Tailscale** (private) | `https://<pc>.<tailnet>.ts.net:7443` | your own devices with Tailscale on | phone/laptop, full control |
| **Your domain** (public address) | `https://example.com` | only after a Cloudflare login as you | any browser, Apple Watch |

JARVIS listens on 127.0.0.1 only, with a separate port for each way in (7979 PC window,
7980 Tailscale Serve, 7981 Cloudflare Tunnel), so no inbound firewall rule or open router
port is needed. Ollama stays on 127.0.0.1:11434.

### 1. Keep JARVIS running

```bat
jarvis.cmd service install
jarvis.cmd service start
```

JARVIS then starts by itself when you sign in to Windows (no terminal window), restarts
after a crash or if it stops answering (checked every 30 s), and logs to
`%USERPROFILE%\.jarvis\logs\` (links with tokens are never written there).
`service status | stop | uninstall` manage it. Tailscale and cloudflared run as Windows
services and reconnect by themselves after restarts and network drops.
So the PC doesn't fall asleep while plugged in: `powercfg /change standby-timeout-ac 0`.
JARVIS runs as you, not as a Windows service, because it needs your microphone, speakers
and files: after a reboot it starts once you sign in.

### 2. Private: Tailscale

1. Install Tailscale on the PC and on your phone, signed in to the same account.
2. `jarvis.cmd remote on`. The first time, Tailscale may print a link to enable *Serve*
   and *HTTPS*: open it, approve, and the command continues. It prints your link.
3. Open the link on your phone; it remembers you afterwards.

Only your own Tailscale login is accepted (`remote on` writes it to `tailscale_users`).
Requests must carry the identity Tailscale Serve adds (it deletes forged copies), so
Funnel (public) traffic and tagged devices are refused, and port 7443 is not one Funnel
can publish. `remote rotate` makes a new link (old ones stop working at once), `remote
off` turns it off (and retires the link), `remote status` shows the link. The Tailscale
and domain links are separate, so turning one off doesn't affect the other.

### 3. Your own domain: Cloudflare Tunnel + Cloudflare Access

Tailscale Funnel only serves `*.ts.net` names, so a custom domain needs its own HTTPS entry
point. Cloudflare (free plan) provides it: a **Tunnel** (`cloudflared`, an outbound
connection from your PC, no open ports, automatic HTTPS certificates) and **Access**
(Cloudflare asks for your login before any request reaches your PC). JARVIS then checks
Cloudflare's signed login token itself, so a missing or wrong Access policy fails closed.
Cloudflare decrypts and re-encrypts the traffic it relays; the Tailscale way in avoids that.

1. **Cloudflare account and domain.** Sign up at dash.cloudflare.com, *Add a domain*,
   enter your domain, pick the **Free** plan. Cloudflare lists two nameservers.
2. **At your registrar** (e.g. VentraIP: *Domain names → your domain → DNS / Nameservers →
   Custom nameservers*), replace the nameservers with Cloudflare's two. Your registrar
   stays the same. Check the DNS records Cloudflare imported first: keep any you use
   (email!), delete parking records. Cloudflare emails you when the domain is active.
3. **Tunnel.** Cloudflare dashboard → *Zero Trust* (choose a team name; the Free plan) →
   *Networks → Tunnels → Create a tunnel* → *Cloudflared* → name it `jarvis` → choose
   Windows. Install cloudflared (`winget install --id Cloudflare.cloudflared`), then run the
   `cloudflared.exe service install <token>` command it shows **in an Administrator
   Command Prompt**. The token is a secret: paste it only there. cloudflared now runs as a
   Windows service: it starts at boot and reconnects by itself.
4. **Public hostname** (same screen, next step): subdomain empty, your domain, service
   **HTTP** → `127.0.0.1:7981`. Save.
5. **Access application.** *Zero Trust → Access → Applications → Add → Self-hosted*:
   your domain; session duration e.g. 1 month; login method *One-time PIN* (email code)
   or Google. Policy: *Allow*, *Emails* = your email. Save, open the application again
   and copy its **Application Audience (AUD) tag**.
6. **Apple Watch** (optional): *Access → Service auth → Create service token* named
   `apple-watch`; copy the Client ID and Client Secret (the secret is shown once). Add a
   second policy to the application: *Service Auth*, *Service Token* = `apple-watch`.
7. **On the PC:** `jarvis.cmd public setup` asks for the domain, team name, AUD tag, your
   email and (optionally) the Watch's Client ID, checks them with Cloudflare, saves them,
   and prints your first-visit link `https://example.com/?t=…`.

`jarvis.cmd public status` checks the setup; `jarvis.cmd public off` turns it off at once.

### iPhone

Open the link in Safari (Tailscale on, or after the Cloudflare login), then *Share → Add
to Home Screen* for a full-screen JARVIS app. Tap the core to talk: the phone's own
speech recognition listens and JARVIS's replies are spoken by the phone (the PC stays
quiet). *Tap here to type* opens the keyboard. Over Tailscale you can approve actions;
through your public domain you can only **decline** them (approve on the PC or over
Tailscale), so a stolen Cloudflare session can't get anything approved.

### Apple Watch

The Watch can't open web apps, so it uses a Siri Shortcut that talks to JARVIS's
`/api/ask` endpoint with its own key. That key can only ask questions, and those
questions only get information tools: time, weather, web search, calculations, recalling
your memories, reminders, to-dos and PC status. No files, clipboard, screen, apps or
commands, and Watch questions don't enter your conversation history or memory.

1. On the PC: `jarvis.cmd remote key-add watch` and keep the `jk_…` key it shows.
2. On the iPhone, *Shortcuts → +*, name it **Ask Jarvis**, and add these actions:
   * **Dictate Text**
   * **Get Contents of URL**: `https://example.com/api/ask`, Method **POST**, Headers:
     `CF-Access-Client-Id` = the Client ID, `CF-Access-Client-Secret` = the Client Secret,
     `Authorization` = `Bearer jk_…`; Request Body **JSON**: `text` = *Dictated Text*.
   * **Get Dictionary Value**: `answer` from *Contents of URL*
   * **Speak Text**: *Dictionary Value*
3. Shortcut settings (ⓘ): turn on **Show on Apple Watch**.
4. On the Watch: "Hey Siri, Ask Jarvis", or add the shortcut as a complication.

Lost the Watch? `jarvis.cmd remote key-revoke watch` and delete the service token in Cloudflare.

### Optional: Tailscale access controls

With only your own devices in the tailnet the default policy is fine. To be explicit,
in the Tailscale admin console → *Access controls*, allow only your account to reach the
PC's JARVIS port (the PC's Tailscale IP is on its *Machines* page):

```json
"hosts":  {"jarvis-pc": "100.x.y.z"},
"grants": [{"src": ["you@example.com"], "dst": ["jarvis-pc"], "ip": ["tcp:7443"]}]
```

Keep your other rules (a policy with only this grant blocks everything else). Don't tag
the PC itself: a tagged machine has no owner login, so `remote on` couldn't tell whose it is.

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
  malicious page can't make JARVIS call your router, the Ollama API or anything in your
  tailnet (100.64.0.0/10). The interface listens on 127.0.0.1 only and needs the token;
  foreign origins and host headers are rejected (CSRF and DNS-rebinding protection).
* **Remote access** (off by default; see above). Each way in has its own local port,
  claimed exclusively, and its own rules, so a proxy pointed at the wrong port is
  refused. Tailscale: Serve's identity header, your login, this PC's name. Your domain:
  a Cloudflare Access login whose RS256 signature, application (AUD), team, expiry and
  email JARVIS verifies itself. On Windows JARVIS also checks that the program
  connecting is really `tailscaled` / `cloudflared`, so other software on the PC can't
  pose as them. Each way in has its own token (then a `__Host-`, HttpOnly, Secure
  cookie); the PC window has a separate token that is new every run.
  Commands need the token in a request header and the page's own origin (no CSRF).
  Duplicate security headers are refused. Wrong tokens/keys are throttled. Through the
  public domain approvals can only be declined, and can't be given by voice either (a
  page it opened could say "confirm"). Apple Watch requests get information tools only
  and are kept out of your conversation history and memory. At most 3 remote requests
  wait at a time. `off` and `rotate` apply within
  seconds, also to windows already open, and `off` also works if config.toml is broken
  (an unreadable config turns remote access off). Remote commands are logged with the
  login that sent them.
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
  `%USERPROFILE%\.jarvis\hud-token` (only your account can read it). The model's file
  tools can't read anything in JARVIS's own folder except screenshots (not the token,
  keys, config, logs or the window's browser profile), not even by copying a folder or
  through links. Someone with your unlocked phone, signed in, could
  use JARVIS: if a device is lost, `remote rotate`, `remote key-revoke`, and remove the
  device in Tailscale / end its sessions in Cloudflare Access. Through your domain,
  Cloudflare can see the traffic it relays. Local programs running as you are trusted.
  Plugins you install are trusted code.

Config lives in `%USERPROFILE%\.jarvis\config.toml` (template written by setup; all
keys are in `jarvis/config.py`). Examples:

```toml
[permissions]
auto_approve = "low"          # safe | low | medium (high always asks)
                              # or run: jarvis power balanced   (safe | careful | balanced)
allowed_roots = ["~", "D:/Projects"]

[permissions.tools]
run_command = "deny"          # allow | ask | deny, per tool

[security]
tools = "auto"                # auto (show when doing security work) | always | off
max_resource_files = 300      # raise to ingest more of a large learning repo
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

* ~290 automated tests (most offline + live web/intel/RAG + a real-tool pentest): tools,
  permissions and the prompt-injection rules, path sandbox, memory, scheduler, planner, MCP,
  the interface server and the 3D interface in Chromium, voice, error recovery and start-up
  paths, and remote access (Tailscale, Cloudflare Access login checks with real RSA
  signatures, the interface on a phone-sized browser through both, Apple Watch keys, the
  supervisor). The security platform is covered too: scope-gate bypass regressions, scanner
  output parsing, the knowledge base and curated seeding, the HERMES agent layer (role
  scoping can't be escaped, depth-capped delegation, static-only malware triage), the
  learning-resource fetch (github-only, markdown-only, never executes repo code), and the
  permission power-modes. Plus 6 real-model scenarios, including the full
  voice → model → action → speech workflow.
* Every security-sensitive change in this project was reviewed by a `cybersecurity-analyst`
  pass (SSRF, injection, path-traversal, training-set poisoning, agent scope-bypass,
  permission escalation) and the findings fixed with regression tests.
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
* [docs/SECURITY_PLATFORM.md](docs/SECURITY_PLATFORM.md): the AI security-assessment platform, HERMES agents, pentest and learning (authorized testing)
* [docs/TRAINING.md](docs/TRAINING.md): optional, human-gated LoRA/QLoRA fine-tuning on verified knowledge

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
| Phone: "too many attempts" | 10 wrong links/keys in 5 minutes; the right link still works. An old link? `jarvis.cmd remote status` shows the current one. |
| Domain: Cloudflare login works, then "forbidden" | `jarvis.cmd public status`; the email must be in `public.allowed_emails`, and the tunnel must point at `127.0.0.1:7981`. The reason is in `jarvis.log`. |
| Watch: "I'm busy" or no answer | A few requests are already waiting, or the PC is off/asleep. |
| Anything else | Check `%USERPROFILE%\.jarvis\logs\jarvis.log` and run `.\jarvis.cmd selftest --audio`. |
| "Model … is not installed" | `.\jarvis.cmd setup` |
| Voice disabled at start | `.\jarvis.cmd doctor`. Usually missing voice models (run setup) or no microphone; pick one from `.\jarvis.cmd devices` and set `voice.input_device`. |
| Wake word too sensitive / deaf | `voice.wake_threshold` (0.3–0.7) |
| Cut off mid-sentence | Raise `voice.silence_ms` (e.g. 1200). |
| Whisper error about cuDNN | Run `install.ps1 -GpuStt`, or set `voice.stt_device = "cpu"`. |
| Web search fails | DuckDuckGo rate limits are rare at home. For reliability, run SearXNG and set `web.search_engine = "searxng"` and `web.searxng_url`. |
