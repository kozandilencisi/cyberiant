# CYBERIANT — Local Cybersecurity Intelligence Brain

A private, **fully offline** cybersecurity research assistant for Windows. It
pairs a local LLM with a persistent "brain" — structured records, semantic
vectors, and a knowledge graph — so it answers from both the model's own
knowledge **and** a curated security corpus. No account, no cloud, no API keys:
nothing you ask it ever leaves your machine.

![The CYBERIANT console on launch — local model online, a 50,737-node knowledge brain loaded, fully offline](docs/cyberiant-welcome.png)

> ⚠️ **Responsible use.** CYBERIANT ships an uncensored research model and
> offensive reference content for **defensive and educational** use only. Use it
> solely on systems you own or are **authorized in writing** to test. See
> [SECURITY.md](SECURITY.md). You alone are responsible for how you use it.

## Install (one line)

**In a PowerShell window** (prompt starts with `PS`), paste:

```powershell
irm https://raw.githubusercontent.com/kozandilencisi/cyberiant/main/install.ps1 | iex
```

**In Command Prompt / cmd** (prompt starts with `C:\`), paste:

```bat
powershell -NoProfile -ExecutionPolicy Bypass -c "irm https://raw.githubusercontent.com/kozandilencisi/cyberiant/main/install.ps1 | iex"
```

> **`Program 'powershell.exe' failed to run: Access is denied`?** You pasted the
> cmd form into a PowerShell window — it tried to launch a second PowerShell and
> your antivirus blocked it. Use the short `irm … | iex` form above instead.

It downloads the latest release, unpacks it, and runs first-run setup (which
downloads the AI model + embedding backend). Then launch it from the created
desktop shortcut or `Start CYBERIANT.bat`.

![One command installs everything — it downloads the release, unpacks it, and pulls the 4.4 GB model automatically](docs/cyberiant-install.png)

**Or** download `CYBERIANT-Setup-v1.0.0.tar.xz` from [Releases](https://github.com/kozandilencisi/cyberiant/releases)
and unpack it — on Windows 11 right-click → **Extract All**, or in any terminal run
`tar -xf CYBERIANT-Setup-v1.0.0.tar.xz` (`tar` is built into Windows 10 1803+). Then
double-click **`Install CYBERIANT.bat`** → then **`Start CYBERIANT.bat`**.

### ⚠️ Antivirus / SmartScreen (expected — false positive)

CYBERIANT ships an **uncensored research model**, offensive-security reference
content, and **unsigned `llama.cpp` binaries**, so Windows Defender / SmartScreen
may flag it as a hacktool or trojan. This is a **false positive** — the same way
Mimikatz, Metasploit and other legitimate security tools are flagged. To install:

- **`"Access is denied"` while installing** → Defender quarantined a file mid-copy.
  **Re-run the same one-line command in an _Administrator_ PowerShell** (Start → type
  `powershell` → right-click → **Run as administrator**). Run elevated, the installer
  auto-adds a Defender exclusion and installs cleanly.
- **SmartScreen** popup → **More info → Run anyway**.
- **Windows Security** blocked it → **Protection history → Allow on device**, or add
  `%LOCALAPPDATA%\CYBERIANT` under **Virus & threat protection → Exclusions**.

Only install tools whose source you trust — the full code is here for you to review.

### What you need
- Windows 10/11 (64-bit) · ~12 GB free disk
- Internet on **first run only** (to download the model)
- A GPU is optional — it uses NVIDIA / AMD / Intel GPUs (Vulkan) automatically
  when present, and falls back to CPU otherwise.

## How it works
- **Chat model:** a local, abliterated **Qwen2.5-Coder-7B** (default) served by
  `llama.cpp` on `127.0.0.1:8080`. A smaller/faster **3B "mini"** model is
  optional. Switch any time with `/models`.
- **Embeddings:** `nomic-embed-text` via Ollama (768-dim) — independent of the
  chat model, so the semantic memory never changes when the chat LLM does.
- **Retrieval:** hybrid RRF fusion of semantic vectors (`sqlite-vec`) + keyword
  search (SQLite FTS5), expanded through a NetworkX knowledge graph and re-ranked
  with MMR for relevance + diversity.
- **Storage:** one SQLite database (WAL mode) holding records, full-text index,
  and vectors. The brain persists independently of any model or conversation.

## Using it
At the `CYBERIANT//ask >>` prompt, just type a question. Useful commands:

| command | what it does |
|---|---|
| `/models` | switch or add chat models |
| `/settings` | model, answer-depth, mode, and health in one panel |
| `/effort low\|medium\|high` | answer depth vs. speed |
| `/mode ask\|agent\|deepsearch\|search` | change mode |
| `/help` | full command list |
| `/quit` | leave |

Every answer blends the model's own expertise with your local brain and cites the
sources it drew on:

![Answering a security question locally — retrieval-augmented, with cited sources](docs/cyberiant-running.png)

## Privacy & security
- The model server binds **`127.0.0.1` only** — never your network or the
  internet. LAN access is opt-in (`security.bind_host` + `security.allow_lan`).
- **Your documents never leave the machine.** CYBERIANT may *read* the internet
  to augment answers, but an enforced egress guard keeps all internet traffic
  read-only (GET, no request body) — it can never upload or share your knowledge.
  Set `security.allow_internet = false` for a fully air-gapped install. See
  [SECURITY.md](SECURITY.md).
- No credentials are ever stored. Optional `GITHUB_TOKEN` / `X_BEARER_TOKEN` are
  read from the environment at call time and never written to disk or logged.
- At-rest protection is the OS's job: keep the install on a **BitLocker**-encrypted
  volume if you record sensitive engagement data.

## Configuration
Everything runs with sensible defaults. To change the network policy, the chat
model, or retrieval depth, copy [`config.example.toml`](config.example.toml) to
`~/.cyberiant/config.toml` and edit only the keys you want.

## Build from source
```powershell
py -3.12 -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python -m cyberiant status
```
Prebuilt one-click installers are on the
[Releases](https://github.com/kozandilencisi/cyberiant/releases) page; the script
that assembles them is kept with the maintainer's build tree, outside this source repo.

## License
[MIT](LICENSE). Bundled components keep their own licenses: the Qwen2.5 models
(Apache-2.0 / Qwen license), `llama.cpp` (MIT), and Ollama.
