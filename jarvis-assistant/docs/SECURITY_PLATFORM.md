# JARVIS security-assessment platform

A defensive, AI-assisted assessment platform built into JARVIS. It **discovers, scores,
explains and helps you fix** weaknesses in code, dependencies and (module 3) network
services you own or are authorized to test. It does **not** attack: there is no
exploitation, spoofing, credential attack, wireless attack or denial-of-service here.
JARVIS reasons over real scanner output — it never fabricates findings.

This is delivered in increments. **Modules 1 (code, dependencies, secrets), 2
(intelligence feeds + reports) and 3 (web/network, passive + active) are complete and
tested.** All share the one scope gate below.

## The one rule: authorized scope

Nothing is scanned until it is in your **authorized scope** — a folder you own, or a
host/domain you are explicitly permitted to test. Scope lives in
`~/.jarvis/security-scope.json` (owner-only) and records *who authorized* each target, so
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
  misconfig). JARVIS auto-detects them; missing ones only reduce coverage and are listed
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

Each is cached under `~/.jarvis/intel-cache` with a TTL, so lookups are fast and a feed
outage degrades to the last good copy. NVD rate-limits hard without an API key; set one
in config if you do heavy CVE lookups.

**Risk score (0–100)** blends severity, EPSS and KEV. It only ranks a list for your
attention — it is not a claim of certainty. Always verify before acting.

## Reports

`security_report` writes to `~/.jarvis/reports/`:

- **HTML** — self-contained, styled, print-to-PDF ready.
- **PDF** — via `fpdf2` (install the `security` extra).
- **CSV** — for spreadsheets / ticketing.
- **JSON** — for pipelines.

False positives are excluded; triage notes and status are included.

## Install the external scanners (optional, on Windows)

The platform works without them. For deeper coverage:

```
pip install jarvis-assistant[security]        # fpdf2 for PDF reports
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
  sends scan traffic, so it is HIGH risk and JARVIS asks before running; it does nothing
  if those tools aren't installed (it tells you which to install).

Example: "authorize the host app.myclient.com (authorized by AcmeVDP), then do a web
assessment" → passive. "now run an active network scan on it" → asks, then runs nmap/nuclei
if installed.

## Scope and limits

- Code/dependency analysis is read-only. Network scanning is scope-gated; active
  scans ask before sending traffic. No exploitation at any layer.
- No exploitation, spoofing, credential or wireless attacks, or DoS — by design.
- Findings are decision support, not proof. Confirm before you act on or report them.
- Use only against assets you own or are explicitly authorized to test.
