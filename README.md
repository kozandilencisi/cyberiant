<div align="center">

# CYBERIANT

### Your own cybersecurity analyst — a private, fully offline intelligence brain for Windows

[![License: MIT](https://img.shields.io/badge/License-MIT-informational.svg)](LICENSE)
[![Platform: Windows 10/11](https://img.shields.io/badge/Platform-Windows%2010%2F11-0078D6.svg)](#what-you-need)
[![Offline-first](https://img.shields.io/badge/Network-offline--first-success.svg)](SECURITY.md)
[![Install: one line](https://img.shields.io/badge/Install-one%20line-brightgreen.svg)](#install-one-line)
[![Release](https://img.shields.io/github/v/release/kozandilencisi/cyberiant?label=Release)](https://github.com/kozandilencisi/cyberiant/releases)

</div>

CYBERIANT pairs a **local large language model** with a persistent **"brain"** — structured
records, semantic vectors, and a knowledge graph over 50k+ curated security sources — so it
answers from both the model's own expertise **and** your own corpus. It runs on your machine:
**no account, no cloud, no API keys.** Nothing you ask it ever leaves your computer.

It is a research **analyst**, not just a chatbot: it reasons over a hybrid-retrieval knowledge
base, tracks evidence-bound investigations, scans for leaked secrets, and — for **authorized**
engagements — drives a scope-gated toolchain and turns findings into blue-team artifacts.

![The CYBERIANT console on launch — local model online, a 50k-node knowledge brain loaded, fully offline](docs/cyberiant-welcome.png)

> ⚠️ **Responsible use.** CYBERIANT ships an uncensored research model and offensive reference
> content for **defensive and educational** use only. Use it solely on systems you own or are
> **authorized in writing** to test. See [SECURITY.md](SECURITY.md). You alone are responsible
> for how you use it.

---

## Install (one line)

**In a PowerShell window** (prompt starts with `PS`), paste:

```powershell
irm https://raw.githubusercontent.com/kozandilencisi/cyberiant/main/install.ps1 | iex
```

**In Command Prompt / cmd** (prompt starts with `C:\`), paste:

```bat
powershell -NoProfile -ExecutionPolicy Bypass -c "irm https://raw.githubusercontent.com/kozandilencisi/cyberiant/main/install.ps1 | iex"
```

> **`Program 'powershell.exe' failed to run: Access is denied`?** You pasted the cmd form into a
> PowerShell window — it tried to launch a second PowerShell and your antivirus blocked it. Use
> the short `irm … | iex` form above instead.

It downloads the latest release, unpacks it to `%LOCALAPPDATA%\CYBERIANT`, and runs first-run
setup (which downloads the AI model + embedding backend). Then launch it from the created desktop
shortcut or **`Start CYBERIANT.bat`**.

![One command installs everything — it downloads the release, unpacks it, and pulls the 4.4 GB model automatically](docs/cyberiant-install.png)

**Prefer a manual install?** Download the `CYBERIANT-Setup-*.tar.xz` asset from the latest
[Release](https://github.com/kozandilencisi/cyberiant/releases) and unpack it — on Windows 11
right-click → **Extract All**, or in any terminal run `tar -xf CYBERIANT-Setup-*.tar.xz`
(`tar` ships with Windows 10 1803+). Then double-click **`Install CYBERIANT.bat`** →
**`Start CYBERIANT.bat`**.

### ⚠️ Antivirus / SmartScreen (expected — false positive)

CYBERIANT ships an **uncensored research model**, offensive-security reference content, and
**unsigned `llama.cpp` binaries**, so Windows Defender / SmartScreen may flag it as a hacktool or
trojan. This is a **false positive** — the same way Mimikatz, Metasploit and other legitimate
security tools are flagged. To install:

- **`"Access is denied"` while installing** → Defender quarantined a file mid-copy. **Re-run the
  same one-line command in an _Administrator_ PowerShell** (Start → type `powershell` → right-click
  → **Run as administrator**). Run elevated, the installer auto-adds a Defender exclusion and
  installs cleanly.
- **SmartScreen** popup → **More info → Run anyway**.
- **Windows Security** blocked it → **Protection history → Allow on device**, or add
  `%LOCALAPPDATA%\CYBERIANT` under **Virus & threat protection → Exclusions**.

Only install tools whose source you trust — the full code is here for you to review.

### What you need
- Windows 10/11 (64-bit) · ~12 GB free disk
- Internet on **first run only** (to download the model)
- A GPU is optional — it uses NVIDIA / AMD / Intel GPUs (Vulkan) automatically when present, and
  falls back to CPU otherwise.

---

## What it does

| | |
|---|---|
| 🧠 **Offline knowledge brain** | A local LLM answers over 50k+ curated security records using hybrid retrieval, and **cites the sources** it drew on. |
| 🎯 **Domain personas** | `ask` auto-selects an expert lens — web-app, Active Directory, cloud, reversing, network, or analyst — so answers match the problem. |
| 🔬 **Deep reasoning** | `ask --deep` decomposes a hard question into sub-questions, retrieves for each, and map-reduces the evidence into one grounded answer. |
| 🗂️ **Evidence-bound investigations** | Track engagements as a graph of goals, facts and findings that move `hypothesis → supported → verified` — a finding can't be "verified" without evidence. |
| 🛰️ **Scope-gated ops** *(authorized use)* | A **default-deny** engagement engine: tools run **only** against explicitly in-scope targets; destructive tools require approval. For authorized pentests. |
| 🔑 **Offline secret scanner** | `scan` finds leaked credentials (AWS/GitHub/Slack/Stripe/JWT/keys + high-entropy strings) by regex **and** entropy — values are **redacted**, never stored in the clear. |
| 📡 **Detection engineering** | Turn an engagement into deployable blue-team artifacts: **ATT&CK Navigator** layers, **Sigma** rule stubs, and **IoCs** (CSV / MISP). |
| 📚 **Knowledge archive & feeds** | Catalogue security GitHub repos, pull CVE/NVD, security feeds and arXiv cs.CR — all read-only, all local. |
| 🔒 **Privacy by construction** | An enforced egress guard keeps all internet traffic read-only (GET/HEAD, no body). Your documents **cannot** be uploaded — by design. |

---

## How it works

- **Chat model:** a local, abliterated **Qwen2.5-Coder-7B** (default) served by `llama.cpp` on
  **`127.0.0.1:8080` only**. A smaller/faster **3B "mini"** model is optional. Switch any time
  with `/model`.
- **Embeddings:** `nomic-embed-text` via Ollama (768-dim) — independent of the chat model, so the
  semantic memory never changes when the chat LLM does.
- **Retrieval:** hybrid **RRF** fusion of semantic vectors (`sqlite-vec`) + keyword search
  (SQLite **FTS5**), expanded through a **NetworkX** knowledge graph and re-ranked with **MMR**
  (relevance + diversity) and an optional FlashRank cross-encoder.
- **Storage:** one SQLite database (WAL mode) holding records, full-text index, and vectors. The
  brain persists independently of any model or conversation.

---

## Using it

At the `CYBERIANT//ask >>` prompt, just type a question — answers blend the model's own expertise
with your local brain and **cite** what they drew on.

![Answering a security question locally — retrieval-augmented, with cited sources](docs/cyberiant-running.png)

### Console commands

| command | what it does |
|---|---|
| `/ask` · `/agent` · `/deepsearch` · `/search` | switch mode (Q&A · operator · research · fast retrieval) |
| `/model` | switch or add chat models |
| `/settings` | model · effort · mode · health · brain, in one panel |
| `/effort low\|medium\|high` | answer depth vs. speed |
| `/reconnect` | re-check & (re)start the model engine + Ollama |
| `/status` · `/dashboard` | brain + model status · live metrics |
| `/run <cmd>` | run any `cyberiant` subcommand without leaving the console |
| `/help` · `/clear` · `/quit` | reference · clear screen · leave |

### Command-line (power users)

Everything in the console is also a `cyberiant` subcommand you can script:

```powershell
cyberiant status                       # health of model + embeddings + brain
cyberiant ask "how do I find IDOR?"    # cited, retrieval-augmented answer
cyberiant ask "..." --deep             # query-decomposition deep reasoning
cyberiant ask "..." --persona ad       # force a domain persona
cyberiant scan .\path\to\scan          # offline leaked-secret scan (redacted)
cyberiant research "<topic>"           # multi-source research into the brain
cyberiant cve CVE-2024-3094            # look up a CVE locally (+ enrich if online)
```

**Investigations** — build an evidence-bound case:

```powershell
cyberiant investigation new "acme-webapp" --goal "assess login"
cyberiant investigation finding 1 sqli high "injection on /login"
cyberiant investigation show 1        # goals, facts, findings, coverage, gaps
```

**Authorized engagements (`ops`)** — scope-gated offensive workflow:

```powershell
cyberiant ops new "acme" --goal "external test" --scope 203.0.113.0/24
cyberiant ops tools                   # tool catalogue (what's installed)
cyberiant ops run 1 httpx 203.0.113.10   # runs ONLY if in scope
cyberiant ops report 1                # Markdown report (findings by ATT&CK phase)
cyberiant ops export 1 --format navigator   # ATT&CK Navigator / sigma / iocs / misp
```

> `ops` refuses any target that isn't in the engagement's declared scope, and gates destructive
> tools behind an explicit approval — by design. Use it only where you're authorized.

Run `cyberiant --help` (or `cyberiant <group> --help`) for the full surface: `brain`, `memory`,
`archive`, `sources`, `payloads`, `scenario`, `learn`, and more.

---

## Privacy & security

- **The model server binds `127.0.0.1` only** — never your network or the internet. LAN access is
  opt-in (`security.bind_host` + `security.allow_lan`), and `serve` refuses `0.0.0.0` unless you
  explicitly enable it.
- **Your documents never leave the machine.** CYBERIANT may *read* the internet to augment answers,
  but an **enforced egress guard** (`net.py`) keeps all internet traffic read-only (`GET`/`HEAD`,
  no request body) — it can never upload or share your knowledge. Set
  `security.allow_internet = false` for a fully air-gapped install. See [SECURITY.md](SECURITY.md).
- **No credentials are ever stored.** Optional `GITHUB_TOKEN` / `X_BEARER_TOKEN` are read from the
  environment at call time and never written to disk or logged.
- **At-rest protection is the OS's job:** keep the install on a **BitLocker**-encrypted volume if
  you record sensitive engagement data.

Found a vulnerability? Please report it privately — see [SECURITY.md](SECURITY.md#reporting-a-vulnerability).

---

## Configuration

Everything runs with sensible defaults; CYBERIANT works with no config file at all. To change the
network policy, the chat model, or retrieval depth, copy
[`config.example.toml`](config.example.toml) to `~/.cyberiant/config.toml` and edit only the keys
you want.

## Build from source

```powershell
py -3.12 -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python -m cyberiant status
```

Prebuilt one-click installers are on the
[Releases](https://github.com/kozandilencisi/cyberiant/releases) page; the script that assembles
them is kept with the maintainer's build tree, outside this source repo.

## License

[MIT](LICENSE). Bundled components keep their own licenses: the Qwen2.5 models
(Apache-2.0 / Qwen license), `llama.cpp` (MIT), and Ollama.
