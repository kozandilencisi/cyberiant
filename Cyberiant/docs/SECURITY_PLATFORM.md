# CYBERIANT security-assessment platform

A defensive, AI-assisted assessment platform built into CYBERIANT. It **discovers, scores,
explains and helps you fix** weaknesses in code, dependencies and (module 3) network
services you own or are authorized to test. It does **not** attack: there is no
exploitation, spoofing, credential attack, wireless attack or denial-of-service here.
CYBERIANT reasons over real scanner output — it never fabricates findings.

This is delivered in increments. **Modules 1 (code, dependencies, secrets), 2
(intelligence feeds + reports) and 3 (web/network, passive + active) are complete and
tested.** All share the one scope gate below.

## The one rule: authorized scope

Nothing is scanned until it is in your **authorized scope** — a folder you own, or a
host/domain you are explicitly permitted to test. Scope lives in
`~/.cyberiant/security-scope.json` (owner-only) and records *who authorized* each target, so
reports show the basis. There is no wildcard target; bare TLDs, `*`, public IPs and
`.gov`/`.mil` are refused, so the platform can't be used for mass or unauthorized scanning
— including if injected text in a scanned file tries to redirect it.

```
You: "authorize the folder C:\code\myapp for scanning"
You: "authorize the host app.myclient.com, authorized by AcmeVDP (hackerone.com/acme)"
You: "what's in my scanning scope?"
```

## What you can say

| Intent | Example |
|---|---|
| Authorize a target | "authorize the folder C:\projects\shop for scanning" |
| Scan code | "scan C:\projects\shop for vulnerabilities" |
| See results | "show me the critical security findings" |
| Understand one | "explain finding a1b2c3d4" |
| Look up a CVE | "look up CVE-2021-44228" |
| Triage | "mark finding a1b2c3d4 as a false positive" |
| Report | "write a security report as PDF" |
| Coverage | "which security scanners are installed?" |

## Module 1 — code, dependencies, secrets

- **Secrets (built-in, always available):** finds hardcoded API keys, tokens, private
  keys and connection strings. The secret is **never stored in full** — findings and
  reports keep only a masked preview, so they don't become a second copy of your
  credentials. Placeholders (`your-api-key-here`) are filtered out.
- **Dependencies (built-in, uses OSV.dev):** parses lockfiles (`requirements.txt`,
  `poetry.lock`, `Pipfile.lock`, `package-lock.json`, `yarn.lock`, `go.sum`,
  `Gemfile.lock`, `Cargo.lock`, `composer.lock`) and reports known-vulnerable packages
  with their CVEs and fixed versions.
- **External scanners (used when installed):** `semgrep` and `bandit` (SAST),
  `gitleaks` (secrets), `trivy`, `pip-audit`, `osv-scanner` (dependencies, IaC,
  misconfig). CYBERIANT auto-detects them; missing ones only reduce coverage and are listed
  in the scan result — nothing is ever faked.

## The AI security brain

After scanning, the local model triages the **real** findings: it flags likely false
positives, adjusts confidence, writes a short reason for each, and describes **attack
chains** — how findings could combine. It reasons over the findings only; it cannot
invent CVEs or results. If the model is unavailable, the scanner verdicts stand.

## Intelligence feeds (real, public, cached)

- **OSV.dev** — dependency vulnerabilities.
- **CISA KEV** — the Known Exploited Vulnerabilities catalogue; findings on it are
  flagged and ranked to the top (fix these first).
- **FIRST EPSS** — probability a CVE is exploited in the wild.
- **NIST NVD** — CVSS score, CWE and references for a CVE.

Each is cached under `~/.cyberiant/intel-cache` with a TTL, so lookups are fast and a feed
outage degrades to the last good copy. NVD rate-limits hard without an API key; set one
in config if you do heavy CVE lookups.

**Risk score (0–100)** blends severity, EPSS and KEV. It only ranks a list for your
attention — it is not a claim of certainty. Always verify before acting.

## Reports

`security_report` writes to `~/.cyberiant/reports/`:

- **HTML** — self-contained, styled, print-to-PDF ready.
- **PDF** — via `fpdf2` (install the `security` extra).
- **CSV** — for spreadsheets / ticketing.
- **JSON** — for pipelines.

False positives are excluded; triage notes and status are included.

## Install the external scanners (optional, on Windows)

The platform works without them. For deeper coverage:

```
pip install Cyberiant[security]        # fpdf2 for PDF reports
winget install Semgrep.Semgrep                # or: pip install semgrep bandit pip-audit
winget install AquaSecurity.Trivy
winget install gitleaks.gitleaks
```

## Module 3 — web and network (authorized hosts)

Two tools, both scope-gated to hosts you authorized:

- **`scan_web` (passive, non-intrusive):** sends only ordinary requests —
  - **TLS**: protocol version (flags TLS 1.1 and older), certificate trust, hostname
    match, expiry.
  - **HTTP security headers**: HSTS, CSP, X-Content-Type-Options, X-Frame-Options,
    Referrer-Policy; insecure cookies (missing Secure/HttpOnly); server-version disclosure.
  - **DNS security**: SPF, DMARC (and weak `p=none`), CAA, DNSSEC validation.
  - **Attack surface**: subdomains from Certificate Transparency logs (crt.sh) — passive
    OSINT, no traffic to the target.
- **`scan_network` (active, asks first):** runs installed scanners against the target —
  `nmap` (open ports / services, flags exposed telnet/RDP/redis/databases), `nuclei`
  (templated known-vuln checks), `nikto` (web-server issues), OWASP ZAP baseline. This
  sends scan traffic, so it is HIGH risk and CYBERIANT asks before running; it does nothing
  if those tools aren't installed (it tells you which to install).

Example: "authorize the host app.myclient.com (authorized by AcmeVDP), then do a web
assessment" → passive. "now run an active network scan on it" → asks, then runs nmap/nuclei
if installed.

## Learning: knowledge base + experience (RAG)

CYBERIANT keeps a searchable **cybersecurity knowledge base** and gets better over time by
retrieval, not by guessing. New knowledge is usable immediately (no retraining).

- **Seed it first (one command):** `cyberiant knowledge seed` (or say "seed security knowledge",
  or just "learn now" the first time) loads a **bundled, curated knowledge pack** — concise,
  factual, defensive notes grounded in public standards (OWASP Top 10 2021, CWE, MITRE
  ATT&CK, NIST) covering the web vuln classes, auth/sessions/crypto, network hardening,
  static malware triage, STRIDE and incident response — plus the repo's security skill
  references (burp-suite, bug-bounty methodology, threat-modelling). The curated pack ships
  with CYBERIANT and is version-controlled, so it is trusted and marked **verified**; it is the
  one source eligible for the fine-tuning dataset. This makes `ask_security` useful out of
  the box, and the HERMES agents draw on it too.
- **Embeddings** come from Ollama's `nomic-embed-text` on the CPU (VRAM stays free for the
  chat model); storage is SQLite with in-process cosine search — no vector-DB server, no
  telemetry, nothing extra to install. (Keyword search works before embeddings finish, so
  seeding is useful even while Ollama warms up.)
- **Ingests (text only, never executes):** the curated pack, threat-intel items, NVD CVE
  detail, local docs (`ingest the folder …`), and your own confirmed findings and corrections.
- **Quality control:** dedup by hash + near-duplicate cosine; trust levels (official /
  trusted / community / unverified); a fact corroborated by two trusted sources is marked
  **verified**; retrieval can require a minimum trust.
- **Used by the brain:** `ask_security <question>` answers using retrieved, cited knowledge
  (and says so when it has nothing indexed); `knowledge_search` returns passages with sources.

What you can say: "learn now", "what do you know about Kerberoasting?", "ask security how do
I harden SSH?", "teach cyberiant: <fact/correction>", "show the knowledge dashboard".

### The educational learning library (real-world reports + "pages of pages")

CYBERIANT ships a curated **educational learning library** of ~19 free, reputable, text-rich
security sources — and can ingest the whole thing, plus the many external pages the curated
link-lists reference. It covers:

- **Disclosed reports & write-up indexes** — `hackerone-reports`, `bug-bounty-writeups`.
- **OWASP guides & standards** — `owasp-cheatsheets`, `owasp-wstg` (Web Security Testing
  Guide), `owasp-asvs`, `owasp-api-top10`, `owasp-top10`, `owasp-mastg` (mobile).
- **Broad reference knowledge** — `payloads` (PayloadsAllTheThings), `hacktricks`, `h4cker`,
  `pentest-book`, `book-of-secret-knowledge`, `ctf-field-guide`.
- **Curated link lists (URL-rich)** — `awesome-security`, `awesome-hacking`, `awesome-pentest`,
  `awesome-blueteam` (defensive), `awesome-incident-response` (defensive). These are pages of
  pages of external educational URLs that `harvest` can fetch.

Commands:

- `cyberiant knowledge resources` — list the whole library (marks the URL-rich ones).
- `cyberiant knowledge pull <name>` — index one resource (or any `https://github.com/<owner>/<repo>`
  of markdown). `--all` indexes every file.
- `cyberiant knowledge library` — index the **whole library** at once (text only). Resilient:
  a resource that can't be fetched is recorded and the rest still run.
- `cyberiant knowledge harvest <name>` — index a link-list **and** fetch the reachable external
  pages it references. `cyberiant knowledge harvest all` walks the whole library and fetches the
  educational pages its link-lists point to (`--max N` = pages per resource).
- **Keeps growing on its own:** once background research is on (`cyberiant research on`), each
  cycle also pulls **one rotating library resource** (bounded, idempotent), so the knowledge
  base keeps expanding from the internet over time. Tune with `research.library_every` (cycles
  between top-ups; `0` = off) and `research.library_max_files`.

Honesty & safety (unchanged and enforced):

- **Text only, never executed** — only markdown/text is read; repo code is ignored. Cloning is
  a fixed-argument shallow `git clone` (no repo hooks), with an in-memory archive fallback.
- **Community trust (untrusted)** — everything pulled or harvested improves **retrieval only**
  and is **never** used for model training. Only `github.com` HTTPS repos are accepted for
  pulls, and external fetches are **SSRF-guarded**.
- **Blocked is recorded, never faked** — paywalled/anti-bot/unreachable/too-thin pages are
  written to `~/.cyberiant/harvest-skipped.json` (with the resource that referenced them), not
  counted as read. A per-resource report for `library` lands in `~/.cyberiant/library-pull.json`.
- Big repos: raise `security.max_resource_files` (default 300) or `--max-files` to index more.
  A well-curated source helps a 6 GB local model far more than sheer volume.

Optional model fine-tuning (LoRA/QLoRA) is a separate, human-gated, GPU/cloud step — see
[docs/TRAINING.md](TRAINING.md). It is never automatic and never swaps your model without
passing an evaluation.

## Threat-intelligence feeds (keeping CYBERIANT current)

CYBERIANT follows public security feeds so its security brain has current context — what is
being exploited, leaked and patched right now. This is a **living reference it reads**, not
model retraining.

**Why RSS, not X/Twitter:** you can't make CYBERIANT "follow" an X account — X needs a login
and its terms forbid scraping. Almost every such source also publishes an **RSS feed**,
which is the reliable, permitted way to follow it. The account you pointed at
(The Dark Web Informer) publishes `darkwebinformer.com/rss/`, which CYBERIANT follows by default.

**Default feeds:** The Dark Web Informer (breaches/leaks), BleepingComputer, Krebs on
Security, SANS Internet Storm Center (advisories), The Hacker News. Add your own with any
RSS/Atom URL.

What it does:
- Pulls items, extracts any **CVE** ids mentioned, and stores them.
- **Cross-references your findings**: "one of your findings' CVEs is trending in the news."
- Feeds are fetched SSRF-guarded (no internal addresses, https only); feed content is
  treated as untrusted (the tools that return it taint the turn).

What you can say:

| Intent | Example |
|---|---|
| Pull the feeds now | "refresh threat intelligence" |
| See what's current | "what's trending in security", "any ransomware news this week" |
| News on a CVE | "any news on CVE-2026-1234" |
| Tie it to your scan | "are any of my findings in the news?" |
| Follow a new source | "follow the RSS feed https://… as a threat feed" |
| List sources | "what threat feeds do you follow?" |

### Continuous research (background, opt-in)

Turn on a background loop that does this for you: `cyberiant research on` (or `/research on` in
the terminal) refreshes the threat feeds and indexes new intel and CVEs into the knowledge
base **every few hours while CYBERIANT is running** — so it stays current without you asking.

- It is **off by default** (it makes outbound requests). `cyberiant research on|off|status`, or
  `cyberiant research now` to run one cycle immediately; in the terminal, `/research [on|off|now]`.
- Each cycle is **enqueued on the agent's background worker**, which waits for any live turn
  to finish, so research never competes with you for the GPU. It is resource-aware
  (`research.interval_hours`, `research.max_cves` in config) and, on the very first run, seeds
  the curated knowledge pack too.
- It fetches only the same reputable RSS/Atom feeds and NVD as `learn now`, SSRF-guarded, as
  untrusted community-trust text — so nothing it pulls can reach the fine-tuning set.

### 24/7 self-education service (headless, auto-start)

For a learning engine that runs **without an open terminal and without CYBERIANT chat loaded**,
install the standalone service:

```
cyberiant learn install      # auto-start with Windows (a separate Task Scheduler job)
cyberiant learn start        # start it now
cyberiant learn status       # what it is doing, what it learned, hardware, training feasibility
```

- It runs headless as its own process (no microphone, no chat model loaded — embeddings run
  on the CPU, so VRAM stays free), refreshing feeds + CVEs every `learning.cycle_minutes`
  (default 60) and **regenerating the verified training dataset daily**.
- Reliability: single-instance file lock (no competing copies), restarts itself via Task
  Scheduler after a crash, a persistent status file + logs, resumes after reboot, and it
  checks Ollama connectivity and disk space each cycle, backing off and logging on failure
  rather than discarding work.
- Status/control commands: `cyberiant learn status | today | news | cves | training | agents |
  pause | resume | start | stop`. Each does its real job (reads the knowledge base, the
  feeds, the dataset, the HERMES roster).
- **Training is honest and hardware-gated.** `cyberiant learn train` builds the verified-only
  dataset, checks your GPU, and **only** runs a real QLoRA fine-tune when the hardware can do
  it — on a 6 GB GTX 1660 Ti it will tell you a 4B QLoRA won't fit and point you to a smaller
  base or a cloud GPU, rather than pretending it trained. It never reports a model as trained
  unless `train_lora` actually produced one. Dataset generation and evaluation always run
  locally. Full pipeline (adapter → GGUF → Ollama, with before/after evaluation and rollback):
  [docs/TRAINING.md](TRAINING.md).

## Penetration testing (authorized lab targets)

CYBERIANT can run a real, autonomous **assessment** against a target you own or are explicitly
authorized to test — your lab VMs (DVWA, OWASP Juice Shop, Metasploitable), your own hosts.
It executes real tools, interprets their output, and chains them itself; it **validates**
weaknesses but does **not exploit** them.

What "pentest my lab box" does: nmap recon (ports/services/versions) → enumerate → run the
right scanners on each web service (gobuster/ffuf content discovery, nuclei templates, nikto,
and **sqlmap in detection mode** to confirm SQL injection and the DBMS) → host checks
(TLS/HTTP headers/DNS) → correlate → AI attack-path analysis → a professional report with
evidence and every command it ran. Say **"stop"** (or press Stop) to halt immediately.

Natural commands: "authorize the host 192.168.56.101, authorized by me (my lab)", then
"run an authorized penetration test on 192.168.56.101", "test http://lab/app?id=1 for SQL
injection", "discover hidden paths on http://lab", "show the pentest dashboard", "stop",
"write a pentest report".

Guardrails:
- **Authorized scope only** — the target must be in your scanning scope first; the run is
  HIGH-risk so CYBERIANT asks before sending any scan traffic; every command is logged to the
  audit log; one word stops it.
- **Validation, not exploitation.** sqlmap runs in detection mode — the adapter never adds
  `--os-shell`, `--dump`, `--file-read/write` or other exploitation flags, and caps
  `--level`/`--risk`. There is no shell, no data exfiltration, no credential attack.
- **Set up an isolated lab.** Put your deliberately-vulnerable targets on an isolated host-
  only network, separate from any production system, and only point CYBERIANT at them.
  Quick targets: `docker run -p 8080:80 vulnerables/web-dvwa`, OWASP Juice Shop
  (`docker run -p 3000:3000 bkimminich/juice-shop`), or a Metasploitable VM.

**Deliberately not built:** autonomous exploitation (Metasploit shells), online brute-force
(Hydra), password cracking (Hashcat/John), Active Directory attacks (Impacket/BloodHound)
and wireless attacks. An AI that selects and fires exploits or cracks credentials on its own
is exactly the uncontrolled exploitation an authorized-lab policy exists to prevent, and such
an engine would work against any target, not just the lab. CYBERIANT finds and validates
weaknesses and explains how they'd be exploited and fixed; for a specific exploit you want to
run yourself in your lab, it can guide you step by step.

## HERMES — the specialist-agent team

HERMES turns the one security brain into a **team of eleven specialists**. Each agent is the
same local model wearing a role persona, with its tools narrowed to just that specialist's
job. A router sends your request to the right agent, and agents can hand a sub-task to a
teammate.

| Agent (`key`) | Does |
|---|---|
| Security Analyst (`analyst`) | Reviews code and triages findings: severity, false positives, fixes, reports |
| Penetration Tester (`pentest`) | Authorized, non-exploitative lab assessments (recon → scan → validate) |
| Vulnerability Researcher (`vulnresearch`) | CVEs, advisories, exploitation status, affected versions, fixes |
| SOC Analyst (`soc`) | Triages alerts/findings, correlates with current intel, prioritises response |
| Threat Intelligence Analyst (`threatintel`) | Follows public feeds; ties breaches/exploited CVEs to you |
| Malware Analyst (`malware`) | **Static-only** file triage: hashes, type, strings, indicators |
| Network Security Engineer (`netsec`) | Ports/services, TLS, HTTP headers, DNS posture of authorized hosts |
| Digital Forensics Analyst (`forensics`) | **Read-only** investigation of local files, logs and timelines |
| Security Automation Engineer (`automation`) | Writes/runs scripts and routines (sandboxed, approval-gated) |
| Security Researcher (`research`) | Open-ended web/doc research and cited briefings |
| Bug Bounty Hunter (`bugbounty`) | Authorized bug-bounty methodology + the disclosed-write-up library; non-destructive validation, responsible reporting |

**How to use it:** just talk to CYBERIANT — "ask the pentest agent to assess 192.168.56.101",
"have the malware agent triage C:\quarantine\sample.bin", "let HERMES handle this". Or from
a terminal: `cyberiant hermes list`, and `cyberiant hermes ask malware "triage C:\…\sample.bin"`.

**Why this is safe (it adds no new power):** a role is only the model with a *smaller* set of
the existing tools. Every tool it calls still goes through the same permission policy, the
same approval prompts, the shell blocklist, the path sandbox and the audit log — so an agent
can never do more than its tools allow, and HIGH-risk steps still ask you first. Scope is
only ever narrowed, never widened (a locked-down device stays locked down), and routing just
picks a specialist — it can't grant anything. Delegation is depth-capped so agents can't loop.

**Malware triage is static-only.** `analyze_file_static` reads a suspicious file and reports
hashes (MD5/SHA-1/SHA-256), file type, entropy (a packing hint), PE/ELF metadata, embedded
strings and indicators (URLs, IPs, suspicious API names). It **never executes, unpacks-by-
running or launches** the sample; its output is treated as untrusted data so planted strings
can't act as instructions. For dynamic analysis, use an isolated sandbox you control.

## Power mode — how much runs without asking

`cyberiant power <mode>` sets how much CYBERIANT does before asking:

| Mode | Auto-runs without asking | Still always asks |
|---|---|---|
| `safe` | read-only (SAFE) actions only | everything else |
| `careful` (default) | + harmless side effects (open an app, set a timer, remember a fact) | MEDIUM and HIGH |
| `balanced` | + MEDIUM actions (write files, type keys, close apps) | **HIGH-risk** (shell, delete, pentest, installs, power-off) |

No mode ever disables the HIGH-risk approval gate, the shell blocklist, the path sandbox or
the audit log. `cyberiant power show` prints the current mode. (It just sets
`permissions.auto_approve` in your `config.toml`.)

## The security toolkit appears when you need it

The platform adds ~40 tools. Exposing all of them to a small local model every turn hurts
its tool-calling, so by default (`[security] tools = "auto"`) CYBERIANT shows the full toolkit
only once you start security work — detected from your request ("scan…", "any CVEs…",
"harden…", "ask the … agent…") and then kept available for the rest of the session. A few
entry tools (`scan_code`, `scan_web`, `security_scope`, `ask_security`, `hermes`,
`ask_agent`, `list_agents`) are always available to start. Set `tools = "always"` to always
expose them, or `"off"` to hide them (and HERMES) entirely.

## Scope and limits

- Code/dependency analysis is read-only. Network scanning is scope-gated; active
  scans ask before sending traffic. No exploitation at any layer.
- No exploitation, spoofing, credential or wireless attacks, or DoS — by design.
- Findings are decision support, not proof. Confirm before you act on or report them.
- Use only against assets you own or are explicitly authorized to test.
