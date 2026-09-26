# Scanner (DAST)

> **Authorized use only.** Burp Scanner is an active, intrusive tool. Running an audit sends malicious-looking payloads (SQLi, XSS, command injection, SSRF probes, etc.), can create/modify/delete data, trigger emails, lock accounts, and generate load. Only ever point it at systems you own or have **explicit written authorization** to test, and only at hosts inside a scope you have confirmed. Treat every scan as a change to a live system.

Burp Scanner is PortSwigger's Dynamic Application Security Testing (DAST) engine. It combines a **crawler** (which builds a map of the target application by navigating it) with an **auditor** (which analyzes the application for vulnerabilities). This reference targets Burp Suite **2024/2025** releases. Assume **Professional** unless a section notes otherwise.

Official docs:
- Scanner overview: https://portswigger.net/burp/documentation/scanner
- Crawling: https://portswigger.net/burp/documentation/scanner/crawling
- Auditing: https://portswigger.net/burp/documentation/scanner/auditing
- Web Security Academy (free labs/learning): https://portswigger.net/web-security

## Edition differences (Community vs Professional vs Enterprise/DAST)

Burp Scanner is a **paid feature**. This is the single most important fact when planning automated testing.

| Capability | Community | Professional | Enterprise Edition / Burp Suite DAST |
| --- | --- | --- | --- |
| Automated scanner (crawl + audit) | **No** | **Yes** | **Yes** |
| Passive scanning | No | Yes (live + on-demand) | Yes |
| Active scanning | No | Yes | Yes |
| Burp Collaborator (OOB detection) | No (public server not usable for scanning) | Yes | Yes |
| Live scanning from proxy | No | Yes | N/A (agent/CI driven) |
| Scheduled / recurring scans | No | Yes (local task scheduler) | Yes (org-wide, centralized) |
| CI/CD integration & REST API | No | Limited (headless via project files) | Yes (full REST API, CI plugins) |
| Multi-user / centralized dashboard | No | No (single desktop user) | Yes |
| BChecks (custom scan checks) | No (no scanner) | Yes | Yes |

- **Community Edition has no scanner at all.** If you need automated vulnerability detection, you must use Professional (interactive desktop) or Enterprise Edition / Burp Suite DAST (server-based, automated at scale). Do not attempt to substitute the manual tools for the scanner in Community.
- **Professional** is the interactive, single-analyst desktop product. Best for targeted, hands-on authorized testing.
- **Burp Suite DAST** (formerly "Burp Suite Enterprise Edition") is the server product for scheduled, org-wide, CI/CD-integrated scanning with a REST/GraphQL API. See the automation reference file in this skill for CI examples: `07-automation-and-apis.md` (cross-referenced below).

Docs: https://portswigger.net/burp/documentation/desktop/editions and https://portswigger.net/burp/enterprise

## Passive vs active auditing

Burp Scanner performs two fundamentally different classes of checks.

### Passive auditing
Passive checks analyze **requests and responses that already exist** (from the crawl, from proxy traffic, or from a provided request). They send **no additional requests** and make no modifications to the application, so they are non-intrusive and safe to run continuously.

Typical passive findings: security headers missing (CSP, HSTS, X-Content-Type-Options), cookies without `Secure`/`HttpOnly`/`SameSite`, cleartext submission of credentials, information disclosure (stack traces, internal IPs, version banners, comments), autocomplete on password fields, cacheable sensitive responses, TLS/certificate issues, and reflected input (as a hint for active follow-up).

Because passive checks are safe, they are the backbone of **live passive scanning** (see below).

### Active auditing
Active checks **send new, crafted requests** — modifying parameters, headers, cookies, and body content with attack payloads — and analyze the responses (and out-of-band interactions) for evidence of a vulnerability. This is where the scanner detects SQL injection, XSS, OS command injection, SSRF, XXE, path traversal, injection into templates, access-control issues, and so on.

Active auditing is **intrusive**. It can:
- Submit forms repeatedly, creating spurious records or triggering workflows (password resets, emails, SMS).
- Cause errors, exceptions, or denial of service.
- Modify or delete application data through injectable parameters.

Always scope active audits carefully, prefer a non-production or staging target when possible, and coordinate with the application owner.

Docs: https://portswigger.net/burp/documentation/scanner/auditing

## The crawl-and-audit workflow

The standard automated workflow is **crawl, then audit** (older Burp called the crawler the "Spider" — that term is deprecated; use **Crawl**).

1. **Crawl** — Burp navigates the application starting from one or more seed URLs, discovering content and building a site map. The modern crawler builds a **navigational graph** rather than a flat URL list, so it handles volatile URLs, CSRF tokens, and stateful navigation better than the legacy spider.
2. **Audit** — Burp performs passive and active checks against the locations discovered during the crawl.

You can run **crawl only**, **audit only** (against already-discovered content), or **crawl and audit** in one task.

### Starting a scan — the New scan dialog

There are several entry points:
- **Dashboard tab → "New scan"** button (top-left of the Tasks panel).
- Right-click one or more items in **Proxy → HTTP history**, **Target → Site map**, or elsewhere → **"Scan"** or **"Passively scan this branch" / "Actively scan this branch"**.
- Right-click a host/branch in the **Target site map** → **Scan**.

The **New scan** dialog has three (or more) sections in the left rail:

#### 1. Scan details
- **Scan type:** choose **"Crawl and audit"** (default), **"Crawl"** only, or (when launched from selected requests) **"Audit selected items"**.
- **URLs to scan:** the seed URL(s). For a crawl-and-audit, enter the base URL(s), e.g. `https://target.example.com/`. Burp auto-populates a suggested scope from these.
- **Protocol settings:** whether to use HTTP/HTTPS as specified or try both.

#### 2. Scope (Detailed scope configuration)
Controls exactly what Burp is allowed to touch. **This is the most important safety control.** Options:
- **Use suggested scope** — derived from your seed URLs (usually "everything under this host/path").
- **Custom scope** — define **Include in scope** and **Exclude from scope** using URL prefixes or regex (advanced mode). Add exclusions for destructive endpoints: `/logout`, `/admin/delete`, `/account/close`, payment endpoints, anything that emails users, etc.

You can also set the global **Target → Scope** first and then choose "Use the suite-wide scope" in the dialog. Confirm the include list is exactly what you are authorized to test before continuing.

#### 3. Scan configuration
Select a built-in preset or a saved custom configuration (see next section). You can layer multiple configurations — Burp merges them top-to-bottom.

#### 4. Application login (optional but critical for authenticated apps)
Provide credentials and/or a recorded login sequence so the scanner can authenticate and reach protected functionality (see the dedicated section below).

#### 5. Resource pool (optional)
Controls concurrency and request throttling (max concurrent requests, delay between requests, retries). Use a restrictive pool for fragile or rate-limited targets.

Click **OK** to launch. The scan appears as a task in the **Dashboard → Tasks** panel with live progress (locations crawled, requests made, issues found).

Docs: https://portswigger.net/burp/documentation/scanner/scan-launcher

### Setting scan scope

Two layers of scope:
- **Suite-wide scope:** **Target → Scope settings**. Define include/exclude rules once; other tools (Proxy, Scanner) can be told to honor it. Recommended workflow: set suite scope first, then browse/crawl only in-scope.
- **Per-scan scope:** set in the New scan dialog (above). Overrides/refines suite scope for that task.

Scope rules can be **simple** (host/port/file prefixes) or **advanced** (regex on protocol, host, port, file). Use **Exclude** aggressively for anything destructive or out of authorization.

## Scan configurations

A **scan configuration** is a reusable bundle of settings governing crawl behavior and which audit checks run. Manage them under **Burp menu / Settings → Scan configurations** (also **Dashboard → New scan → Scan configuration → "New" / "Select from library"**), and via the **library** where you save your own.

Docs: https://portswigger.net/burp/documentation/scanner/scan-configurations

### Built-in presets

Burp ships with named presets that trade thoroughness against speed. **The exact preset/library names shift between releases** — the list below reflects common current names, but always confirm the live wording in **Settings → Scan configurations** (or the New scan dialog's configuration library) on the build you are running before relying on a specific name in a script or report.

| Preset (name varies — verify in-app) | Crawl depth / coverage | Audit checks | Use when |
| --- | --- | --- | --- |
| **Lightweight** | Very shallow crawl, short time budget | Reduced/fast checks | Quick sanity pass, first look, low-risk footprint |
| **Fast** | Moderate crawl | Common high-value checks, fewer insertion points | Time-boxed testing |
| **Balanced** | Broader crawl | Broad audit coverage (default recommendation) | Most authorized engagements |
| **Deep** | Exhaustive crawl, high time budget | Maximum audit coverage, all insertion points | Thorough pre-release / annual assessment |

There are also **audit-focused** and **crawl-focused** presets you can select or combine. Their exact wording varies by release, but the families are, for example:
- **"Audit checks - passive"** — passive checks only (safe, non-intrusive).
- **"Audit checks - all except JavaScript analysis / time-based detection"** etc. — subsets for tuning noise and runtime.
- **"Audit checks - critical issues only"** — restrict to high-severity classes (e.g., SQLi, RCE, XXE, SSRF) for a fast risk triage.
- **"Crawl strategy - most complete" / "fastest"** — tune crawl thoroughness independently.
- **"Minimize false positives"** vs **"Maximize coverage"** — bias the engine.

Again: these library names are not guaranteed stable across versions — **confirm in Settings → Scan configurations** before quoting them.

You can select **multiple** configurations in the New scan dialog; they merge, with later selections overriding earlier ones for conflicting settings.

### Selecting audit checks

Within a custom scan configuration → **Audit checks**, you can enable/disable checks individually or by category. Categories include (non-exhaustive):
- Injection: SQL injection, OS command injection, server-side template injection (SSTI), XML/SOAP injection, LDAP, expression language, XPath.
- Cross-site scripting: reflected, stored, DOM-based.
- Out-of-band: blind SSRF, blind XXE, external service interaction (Collaborator-driven).
- Client-side: DOM issues, JavaScript analysis, CORS misconfig, clickjacking, open redirection.
- Server-side: path traversal, file path manipulation, HTTP request smuggling, host header injection, access control hints.
- Information disclosure and misconfiguration.

Tuning tips:
- Disable **time-based** checks on high-latency or unstable targets — they are slow and false-positive prone.
- Disable **JavaScript analysis** to speed up large SPAs if not needed.
- To reduce load on fragile apps, reduce the **number of insertion points** and **skip checks unlikely to be vulnerable** (both under audit optimization settings).

### Crawl configuration

Within a custom scan configuration → **Crawl**:
- **Crawl limits:** maximum crawl duration, maximum unique locations, maximum link depth.
- **Crawl strategy:** trade speed vs completeness (fastest ↔ most complete).
- **Handling of forms / login:** whether to submit forms, and how to treat login/registration forms.
- **Session handling & CSRF:** the crawler automatically handles many anti-CSRF tokens.
- **Miscellaneous:** request throttling within the crawl, whether to crawl sitemaps/robots.txt, embedded browser vs. HTTP-only crawling (the modern crawler drives an **embedded Chromium browser** to render JS-heavy apps).

## BChecks — custom scan checks without Java

**BChecks** (Burp 2023.8+) are custom scanner checks written in PortSwigger's dedicated **BCheck DSL** — a small, declarative text format — rather than a Java/Montoya extension. They are the **modern, no-Java way to teach Burp Scanner a new passive or active check**, and they run inside the normal crawl/audit and live-scan pipeline, surfacing as ordinary issues. This makes them ideal for app-specific checks that the built-in library does not cover.

### When to reach for a BCheck
- **Weak/predictable token pattern** — e.g. flag a password-reset or session token that matches a guessable/short/low-entropy regex, or that looks like a timestamp or sequential ID.
- **Missing security header** — e.g. report responses lacking `Content-Security-Policy`, `Strict-Transport-Security`, or a cookie missing `HttpOnly`/`SameSite` where your policy requires it (passive).
- **Verbose error / information disclosure** — e.g. match a stack-trace signature, framework debug banner, or internal hostname in responses (passive).
- **App-specific active probe** — send a crafted request to a known endpoint and report when the response matches a vulnerable signature (active).

### Structure of a BCheck
A BCheck is a plain-text file with a metadata block and one or more `given ... then ...` rules:

```
metadata:
    language: v2-beta
    name: "Missing HttpOnly on session cookie"
    description: "Flags a Set-Cookie for the session cookie without HttpOnly"
    author: "Your Name"
    tags: "passive", "cookies"

given response then
    if {latest.response.headers} matches "Set-Cookie: SESSIONID=" and
       not {latest.response.headers} matches "(?i)httponly" then
        report issue:
            severity: medium
            confidence: firm
            detail: "Session cookie set without the HttpOnly flag."
            remediation: "Add the HttpOnly attribute to the session cookie."
        end if
    end if
```

- `given response` (or `given request`) = **passive** check — evaluated against traffic that already exists, sends nothing extra.
- `given <insertion point> then send ... with ...` = **active** check — issues new requests with your payloads and inspects the responses (and Collaborator interactions).
- Active BChecks can define payloads, use placeholders like `{base.request}`, and correlate **Burp Collaborator** interactions for out-of-band checks.

### Adding and running BChecks
1. **Settings → Scanner → BChecks** (or the **BChecks** tab in Settings).
2. Click **New** and paste/write the check, or **Import** a `.bcheck` file.
3. Toggle it **enabled**. Enabled BChecks run automatically as part of every crawl/audit and live scan.
4. Findings appear in **Issue activity** like any other issue.

Because a passive BCheck sends no traffic, it is safe to run continuously; an **active** BCheck is intrusive like any active check — scope it and get authorization before enabling it against a live target.

Docs: https://portswigger.net/burp/documentation/desktop/tools/bchecks
BChecks library (ready-made and community checks): https://github.com/PortSwigger/BChecks

### Configuring application login (keeping the scanner authenticated)

For any app with a login (like a login/register/account-management app), the scanner **must be able to authenticate** or it will only see the public surface. Configure this in the **New scan dialog → Application login** section, or inside a saved scan configuration.

Two mechanisms:

#### 1. Credentials
Provide one or more username/password pairs. Burp's crawler will attempt to detect the login form and submit these. Provide **dedicated test accounts** — never real user credentials, and never an account whose data you cannot afford to have modified or deleted by active audit checks. Use several accounts with different roles to exercise access-control paths.

#### 2. Recorded login sequences
For complex or multi-step logins (MFA-adjacent flows, JS-driven forms, unusual field names), record the exact steps:

1. In the **Application login** section, click **"New" → "Recorded login"**.
2. Burp launches its **embedded browser**; you manually perform the login (type username, password, click submit, navigate to a known post-login page).
3. Stop recording. Burp saves the sequence of interactions and replays them to establish an authenticated session during the scan.
4. Burp can validate the recording and detect when the session drops, re-running the sequence to re-authenticate.

Recorded logins are the most reliable way to keep the scanner authenticated across a long crawl/audit.

Docs: https://portswigger.net/burp/documentation/scanner/authenticated-scanning and https://portswigger.net/burp/documentation/desktop/tools/scanner/scan-configurations/application-login

**Authorized-use note:** authenticated scanning exercises privileged, state-changing functionality (change password, update profile, delete account). Confirm your authorization explicitly covers authenticated/active testing, exclude irreversibly destructive endpoints from scope, and prefer a staging environment with disposable data.

#### Session handling and macros (advanced)
For token/session quirks the built-in login handling can't cover, use **Settings → Sessions**:
- **Session handling rules** — actions taken before/after requests (run a macro, check/update a session token, use cookies from Burp's jar).
- **Macros** — recorded request sequences (e.g., re-login, fetch a CSRF token) that a rule invokes automatically.
- **Cookie jar** — shared cookie store that tools can read/update.

This lets the scanner recover an expired session mid-audit. Docs: https://portswigger.net/burp/documentation/desktop/settings/sessions

## Live scanning (from proxy traffic)

Live scanning audits traffic **as you browse**, instead of running a discrete crawl. This is ideal for authorized manual testing: you drive the application (so you control exactly what gets touched), and Burp scans what you actually visit.

Two live-task types (create via **Dashboard → New live task**, or right-click traffic → "Do passive/active scan"):

- **Live passive crawl & audit** — safe. Every in-scope request/response passing through the Proxy is passively analyzed. No extra requests are sent. Run this continuously during any authorized engagement.
- **Live audit (active)** — as you browse in-scope, Burp actively audits each new request it sees. Intrusive; use deliberately.

Configuration of a live task:
1. **Dashboard → "New live task"**.
2. **Tools scope:** which sources feed it (Proxy, Repeater, etc.) and which items (in-scope only recommended; you can filter by URL, file extension, MIME type).
3. **Scan configuration:** passive-only, or an audit config.
4. Live tasks show progress and feed issues into the same **Issue activity** view.

Recommended default for interactive work: one **live passive** task scoped to in-scope Proxy traffic, running the whole session; trigger active audits selectively on interesting requests via right-click **"Scan"**.

Docs: https://portswigger.net/burp/documentation/scanner/scan-launcher (live tasks)

## Issues

Findings are called **issues**. Review them on the **Dashboard** and the **Target → Issues** / site map issue views.

### Issue activity
The **Dashboard → Issue activity** panel is a live feed of issues as they are found across all tasks, newest first. Columns: issue name, host/path, **severity**, **confidence**, and time. Click an issue to open its detail: the **Advisory** (description, remediation, references) and the specific **Request/Response** evidence with the relevant payload highlighted.

You can filter the issue list by severity, confidence, and whether an issue is new.

### Issue definitions
The full catalog of everything Burp can report is the **Issue definitions** reference: **Dashboard → Issue definitions** (in-app), or online at https://portswigger.net/kb/issues. Each entry describes the issue class, typical impact, and remediation — useful for understanding a finding independent of a specific scan.

### Severity and confidence

Every issue carries two independent ratings:

| Rating | Values | Meaning |
| --- | --- | --- |
| **Severity** | High, Medium, Low, Information | Potential impact if the issue is real |
| **Confidence** | Certain, Firm, Tentative | How sure Burp is that the finding is a true positive |

Triage the matrix: **High/Certain** first; **Tentative** anything (any severity) needs manual verification before you report it. "Information" severity items are context/notes, not vulnerabilities.

### Advisories and remediation guidance
Each issue's **Advisory** tab provides:
- **Issue detail** — what was found, at which location, with the payload.
- **Issue background** — general explanation of the vulnerability class.
- **Remediation background / detail** — how to fix it.
- **References & CWE/vulnerability classifications** — links to PortSwigger KB, Web Security Academy topics, and CWE IDs.

Use the advisory text as the basis for your report's remediation section, but verify it applies to the specific technology stack.

## False-positive triage methodology

Scanner output must be **verified before reporting**. A disciplined triage process:

1. **Sort by confidence.** Treat **Certain** as likely-true but still verify high-impact ones; treat **Firm** as probable; treat **Tentative** as unverified.
2. **Read the evidence.** Open the issue's request/response. Identify the injected payload and the response feature Burp keyed on (reflected string, error message, timing, Collaborator interaction).
3. **Reproduce manually.** Send the request to **Repeater** (right-click → "Send to Repeater"), re-issue it, and confirm the evidence is stable and reproducible — not a one-off or a coincidental match.
4. **Isolate the cause.** Modify the payload:
   - Remove the payload → the anomaly should disappear.
   - Change/benign-ify the payload → behavior should change predictably.
   - For **reflected XSS**, confirm the payload actually executes in a browser context (correct HTML/JS context, not encoded/neutralized).
   - For **SQLi**, confirm differential/boolean or error behavior maps to real query manipulation, not a generic error page.
5. **Rule out generic causes.** Uniform error pages, WAF blocks, rate-limit pages, and soft-404s commonly cause false positives — check whether *any* input yields the same "evidence."
6. **Confirm out-of-band findings** via the Collaborator interaction record (see next section) — a genuine DNS/HTTP callback from the target is strong evidence and rarely a false positive.
7. **Classify and document.** Mark verified issues confirmed; note dismissed ones as false positives with the reason. Only report verified issues, with reproduction steps.

For access-control / logic issues (which scanners under-detect and over-report), always verify manually with multiple accounts.

## Out-of-band detection with Burp Collaborator

Some vulnerabilities produce **no visible response difference** — the app processes the payload but the attacker-controlled effect happens elsewhere (a DNS lookup, an HTTP/SMTP request to an external host). These are **blind** or **out-of-band (OOB)** vulnerabilities. **Burp Collaborator** detects them.

### How it works
Collaborator is a network service (a DNS/HTTP/SMTP server on a dedicated domain). Burp injects payloads containing a **unique Collaborator subdomain**. If the target (or a back-end system) interacts with that subdomain — a DNS resolution or a full connection — Collaborator records it, proving the payload was processed out-of-band. Burp polls Collaborator and correlates interactions back to the exact scan payload/location.

### What it detects
- **Blind SSRF** — server fetches an attacker-supplied URL (Collaborator gets an HTTP/DNS hit from the server's IP).
- **Blind XXE** — XML parser resolves an external entity pointing at Collaborator.
- **Blind / out-of-band SQL injection** — DB performs a DNS or HTTP lookup (e.g., via `xp_dirtree`, `UTL_HTTP`, `LOAD_FILE`) to Collaborator.
- **Blind OS command injection / RCE** — injected command triggers a callback (`nslookup`, `curl` to the Collaborator domain).
- **External service interaction (general)** and **asynchronous / stored** issues where the effect fires later.

These are collectively the scanner's **interaction-based checks**, and they are among the highest-confidence findings because a genuine callback is hard to fake. Active **BChecks** can also correlate Collaborator interactions, letting you write custom OOB checks.

### Configuration
- **Settings → Collaborator.** By default Burp uses the **public Collaborator server** (`*.oastify.com`). Professional includes this.
- For sensitive/isolated engagements, deploy a **private Collaborator server** (a host you control) and point Burp at it — keeps interaction data off the public server. Docs: https://portswigger.net/burp/documentation/collaborator/deploying
- Requirement: the target's environment must be able to make outbound DNS/HTTP to reach Collaborator; egress-filtered targets may not trigger interactions even when vulnerable.

### Manual use
Generate a payload manually: **Burp menu → Burp Collaborator client** (or "Copy Collaborator payload" in some contexts), paste the unique domain into a suspected sink, then poll for interactions. Great for confirming a scanner OOB finding or testing manually discovered sinks.

**Community note:** Collaborator-based scanning is a Professional/Enterprise feature; Community cannot use it for scanning.

Docs: https://portswigger.net/burp/documentation/collaborator and https://portswigger.net/web-security/ssrf/blind

## Reporting

### Export from Professional (desktop)
1. **Target → Site map** (or **Issues** view), select the host(s)/branch or specific issues.
2. Right-click → **"Report selected issues"** (or **Report issues for this branch**).
3. The **Burp Scanner reporting wizard** opens:
   - **Format:** **HTML** (human-readable, self-contained) or **XML** (machine-readable for import into other tools/ticketing).
   - **Issue selection:** which severities/confidence levels to include.
   - **Detail level:** which sections (issue background, remediation, request/response evidence, HTTP messages) and how much of each.
   - **Request/response inclusion:** full messages, or truncated; base64 or not.
4. Choose an output file and generate.

HTML reports are suited to sharing with stakeholders; XML is suited to ingestion/automation.

### Reporting at scale
Burp Suite DAST / Enterprise produces reports centrally, on schedule, with trend data, and can export in additional formats and push findings to issue trackers. See below and the automation reference (`07-automation-and-apis.md`).

Docs: https://portswigger.net/burp/documentation/desktop/tools/target/site-map/generating-reports

## Burp Suite DAST / Enterprise Edition

For scheduled, org-wide, automated scanning beyond a single analyst's desktop, use **Burp Suite DAST** (the rebranded Enterprise Edition). It runs Burp Scanner on servers/agents, managed from a central web dashboard.

Key capabilities:
- **Scheduled and recurring scans** — define sites, assign scan configurations, and run on a cadence (nightly, weekly) automatically, unattended.
- **Org-wide coverage** — many sites/apps managed centrally, with folders, roles, and RBAC; aggregate dashboards and trend reporting across the portfolio.
- **CI/CD integration** — trigger scans from pipelines (Jenkins, GitLab, GitHub Actions, Azure DevOps) so scans run on deploy; fail builds on new high-severity issues. Plugins/native integrations available.
- **REST and GraphQL API** — create sites, launch scans, poll status, and pull results programmatically. This is the primary automation surface.
- **Kubernetes / scalable agents** — scanning machines scale horizontally for large estates.

For concrete API calls, CI pipeline snippets, `curl` examples, and headless/scheduled automation (including Professional's local task scheduler and project-file-driven headless runs), see the automation reference file in this skill: **`07-automation-and-apis.md`** (cross-reference).

Docs: https://portswigger.net/burp/enterprise , API: https://portswigger.net/burp/documentation/enterprise/api-documentation , CI/CD: https://portswigger.net/burp/documentation/enterprise/work-with-scan-results/ci-cd-integration

## Authorized-scope reminder

- Scan **only** systems you own or are explicitly authorized (in writing) to test.
- Confirm the exact in-scope hosts/paths before launching; encode them in **Scope** and add **Exclusions** for destructive endpoints.
- Active auditing, active BChecks, and authenticated scanning are **intrusive and state-changing** — prefer staging with disposable data, use dedicated test accounts, and coordinate timing with the owner.
- Ensure Collaborator OOB testing complies with your rules of engagement (outbound callbacks leave your environment).
- Keep evidence (scan configs, timestamps, scope) for the engagement record.
