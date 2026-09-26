# Master Checklist

This is the single, phase-ordered checklist for an AI security agent running an **authorized** bug-bounty, VDP, or pentest engagement against a web application. It pulls the key checks from every other file in this skill so you can track coverage on one target end to end.

**How to use it**

- Work top to bottom. The **Authorization / Scope Gate** is a hard pre-flight block — do not send a single crafted request until every box in it is checked.
- Each item is one line and starts with `- [ ]` so it renders as a checkbox. Tick items as you complete them and record evidence (request/response pair, timestamp) for anything confirmed.
- Every item cites the deeper file that explains it: `[N]` = `references/NN-*.md` in this skill; `burp:NN` = `references/NN-*.md` in the `burp-suite` skill (at `.claude/skills/burp-suite/`).
- Prefer **passive over active, non-destructive over destructive, and minimal proof-of-concept over full exploitation**. Confirm a vulnerability with the least intrusive request that proves impact, then stop.
- Never exfiltrate or retain real user data. If a PoC would expose another user's data, prove access to a single non-sensitive field (an ID echoing back, an HTTP 200 where 403 was expected) rather than dumping records.

**Legend for confirmation forms**

| Do this | Not this |
| --- | --- |
| `sleep(5)` / `sleep(0)` timing pair to prove SQLi | `DROP TABLE`, `UPDATE ... WHERE 1=1` |
| Read your own second test account's object (IDOR) | Enumerate and download all users |
| Out-of-band DNS callback to your Collaborator | Reading `/etc/shadow`, pivoting to internal hosts |
| One extra concurrent request to prove a race | Draining a wallet / minting unlimited coupons |
| `alert(document.domain)` for XSS | `document.cookie` beacon to an external server |

---

## Phase 0 — Authorization / Scope Gate (hard pre-flight)

> **STOP.** If any box below is unchecked, you are not authorized to test. Do not proxy, crawl, scan, fuzz, or send any crafted request. Unauthorized testing is illegal regardless of intent (US CFAA, UK Computer Misuse Act, and equivalents). This gate is non-negotiable — see [1] and `burp:01`/`burp:02`.

- [ ] Written authorization exists: a signed pentest agreement, an active bug-bounty/VDP program, or you own the asset. [1]
- [ ] The **exact target URL / host** the requester gave is confirmed to be inside the authorized scope, verbatim. [1]
- [ ] In-scope assets recorded (domains, IPs, apps, API hosts); out-of-scope assets recorded and will never be touched. [1]
- [ ] Allowed vulnerability classes and **explicitly prohibited actions** read and noted (e.g. no automated scanning, no DoS). [1]
- [ ] Rules of engagement captured: testing window, allowed rate/concurrency, required identifying header/user-agent, contact for emergencies. [1]
- [ ] Safe-harbor / legal terms of the program read; you understand what protects you and what voids it. [1]
- [ ] Prohibited techniques acknowledged: no DoS/volumetric attacks, no attacking third-party or out-of-scope assets, no log deletion/defender evasion, no social engineering unless explicitly allowed, no harm to real users. [1]
- [ ] Test accounts provisioned (ideally two same-role accounts + one higher-privilege account) so cross-user tests use *your own* data. [1][4]
- [ ] PII/data-handling rule set: minimal proof only, no exfiltration, no retention, secure deletion of any incidental data. [1]
- [ ] Burp **Target > Scope** configured with the in-scope hosts and **"and restrict to scope"** enabled so out-of-scope hosts are never touched. `burp:02`
- [ ] Your own testing log started (timestamped request/response capture) for accountability and reporting. [1]

---

## Phase 1 — Passive Recon (no packets to the target's app)

See [2] and [11]. Everything here is passive OSINT against the org's *own* assets — stay in scope.

- [ ] Certificate Transparency logs reviewed for subdomains (crt.sh and equivalents). [2]
- [ ] Passive DNS / historical DNS records gathered. [2]
- [ ] ASN and IP ranges owned by the org identified (for confirming scope only). [2]
- [ ] Code/Google dorking for the org's own leaked assets, endpoints, secrets. [2][11]
- [ ] Wayback / URL history mined for old endpoints and parameters. [2]
- [ ] Public repos and paste sites checked for leaked secrets tied to the target. [11]
- [ ] Findings deduped and staged to feed the attack-surface map. [2]

## Phase 2 — Active Recon & Asset Discovery (in scope)

- [ ] Subdomain enumeration run, then filtered to in-scope hosts only. [2]
- [ ] Liveness/resolution check on discovered hosts. [2]
- [ ] Technology fingerprinting (frameworks, servers, WAF, CDN, languages). [2]
- [ ] Port/service discovery **only if explicitly in scope**. [2]
- [ ] JavaScript files pulled and analyzed for endpoints, params, secrets, feature flags. [2][11]
- [ ] Crawling / URL collection to enumerate reachable paths. [2]
- [ ] Content discovery (directory/file brute force) at a courteous rate. [2]
- [ ] Parameter discovery on interesting endpoints. [2]
- [ ] API surface discovered: OpenAPI/Swagger specs, GraphQL endpoint(s). [2][9]

## Phase 3 — Attack-Surface Mapping

See [3]. This is where you turn recon into a prioritized test backlog.

- [ ] Every feature walked deliberately through the proxy; Burp **Site map** populated. [3] `burp:02`
- [ ] Endpoint inventory table built (method, path, params, auth required, state-changing?). [3]
- [ ] Hidden surface reached via content discovery and JS-derived routes. [3]
- [ ] Auth states enumerated (anonymous, self, other-user, low-priv, high-priv, admin). [3][4]
- [ ] Roles / permissions / tenancy matrix drawn. [3][4]
- [ ] State-changing vs read-only actions classified (drives destructive-test caution). [3]
- [ ] Trust boundaries and sensitive functions mapped and prioritized. [3]
- [ ] Data-flow traced source → sink for each input to predict the vuln class. [3]
- [ ] Threat-led prioritization done (impact × likelihood × reward). [3]
- [ ] Test-case backlog / coverage tracker created (Burp **Organizer** + external copy). [3] `burp:08`

## Phase 4 — Baseline Automated Scan (Professional/Enterprise, if permitted)

- [ ] Confirm automated scanning is allowed by the RoE before running any scan. [1]
- [ ] Run **Crawl** to expand the site map, then a scoped **Audit** on in-scope requests. `burp:04`
- [ ] Add app-specific **BChecks** (e.g. weak reset-token format, missing `HttpOnly`, verbose errors). `burp:04`/`burp:06`
- [ ] Triage scanner issues, discard false positives, promote confirmed ones into the backlog. `burp:04`
- [ ] Treat the scan as a starting point, not the finding — manually verify everything below.

---

## Vulnerability-Class Checklists

Each class links to its deep-dive file and the matching Burp workflow. Use Repeater for precise manual iteration and Intruder for controlled fuzzing/enumeration (`burp:03`).

### Access Control & IDOR/BOLA

See [4], `burp:05`. Test cross-user access using **your own** test accounts only.

- [ ] IDOR/BOLA: swap object IDs between your two same-role accounts; expect 403/404, flag 200 on another user's object. [4]
- [ ] Confirm read IDOR non-destructively (fetch your second account's object, not bulk enumeration). [4]
- [ ] Write-action IDOR tested minimally (change a benign field on your own second object, then revert). [4]
- [ ] Predictable identifier enumeration probed at low volume; note pattern, do not harvest data. [4]
- [ ] UUID/GUID references checked for leakage in responses, JS, and referrers. [4]
- [ ] Vertical privilege escalation / BFLA: replay a high-priv function as a low-priv user; expect deny. [4]
- [ ] Client-side trust checked (role in JWT/cookie/hidden field/`X-*` header that server should not trust). [4]
- [ ] Forced browsing to admin/hidden functions without a link. [4]
- [ ] Mass assignment / BOPLA: add privileged fields (`isAdmin`, `role`, `verified`) to a request body. [4][9]
- [ ] Automated cross-role diffing with **Autorize** or **Auth Analyzer** ("enumerate high, replay low"). [4] `burp:06`

### Authentication, Session & JWT

See [5], `burp:05`. Respect lockout: probe rate limiting, do not run real brute force.

- [ ] Authentication surface enumerated (login, register, reset, change-password, MFA, SSO, logout). [5]
- [ ] Account enumeration via message/timing/status differences on login, register, reset. [5]
- [ ] Default/weak credential check limited to a tiny, documented set — no credential stuffing. [5]
- [ ] Rate-limit / lockout behavior *probed* (a few attempts) rather than abused. [5]
- [ ] Rate-limit bypass vectors checked, not abused (IP header spoofing, case/param tricks). [5]
- [ ] Auth race conditions confirmed with the single-packet attack (minimal, e.g. one extra login). [5][10] `burp:03`
- [ ] Password reset: token predictability assessed with **Sequencer**. [5] `burp:08`
- [ ] Host-header / `X-Forwarded-Host` injection into reset links tested (poisoned link, no victim). [5][6]
- [ ] Reset/verify token leakage checked (URL, Referer, logs, response body). [5]
- [ ] Reset/change logic flaws (token reuse, missing old-password, user-ID confusion). [5]
- [ ] MFA/OTP bypass patterns (skip step, reuse, backup-code weakness, response tampering). [5]
- [ ] OTP brute force checked lockout-aware and minimal — do not exhaust the keyspace. [5]
- [ ] Session cookie flags reviewed (`HttpOnly`, `Secure`, `SameSite`, scope, expiry). [5]
- [ ] Session fixation tested (does the ID rotate on login?). [5]
- [ ] Session invalidation on logout / password reset / timeout verified. [5]
- [ ] Concurrent-session handling checked. [5]
- [ ] Session-ID randomness measured with **Sequencer**. [5] `burp:08`
- [ ] JWT: `alg=none` acceptance tested. [5]
- [ ] JWT: algorithm confusion RS256 → HS256 tested. [5]
- [ ] JWT: weak HS256 secret cracked offline against *your own* token only. [5]
- [ ] JWT: `jwk` / `jku` / `kid` header injection tested. [5]
- [ ] JWT: general claim tampering (exp, sub, role, aud) tested. [5]
- [ ] OAuth/OIDC: `redirect_uri` validation, `state`/CSRF, code interception/reuse, implicit-flow issues. [5]
- [ ] CSRF: state-changing requests checked for token presence and validation. [5] `burp:05`/`burp:08`
- [ ] Account-takeover chains assembled from the above where impact warrants. [5]

### Injection

See [6], `burp:03`. Use only the safe confirmation forms — never destructive SQL/OS payloads.

- [ ] SQLi detected (error/boolean/behavior deltas) across params, headers, cookies, JSON. [6]
- [ ] SQLi confirmed non-destructively (boolean inference, `sleep`/time-based pair, or OAST) — no writes. [6]
- [ ] `sqlmap` handoff only if RoE allows, scoped to the single param, low risk/level. [6]
- [ ] NoSQL injection tested (operator injection, auth bypass via `$ne`/`$gt`). [6]
- [ ] ORM / query-builder injection checked. [6]
- [ ] OS command injection detected and confirmed via OAST/timing only — no destructive commands. [6]
- [ ] SSTI: detect → fingerprint engine → escalate carefully with minimal PoC. [6]
- [ ] LDAP injection tested. [6]
- [ ] XPath/XQuery injection tested. [6]
- [ ] Host-header injection tested (cache/reset/routing impact). [6]
- [ ] CRLF injection / response splitting tested. [6]
- [ ] Remaining injection sinks (SMTP, log, SSJS, expression languages) checked from the list. [6]

### XSS & Client-Side

See [7], `burp:08` (DOM Invader). Use `alert(document.domain)` — never a cookie/token beacon.

- [ ] Reflected XSS across every reflected parameter and context. [7]
- [ ] Stored XSS in every field that persists and re-renders. [7]
- [ ] DOM XSS traced source → sink (use **DOM Invader**). [7] `burp:08`
- [ ] Context-aware payloads used (HTML, attribute, JS string, URL, template). [7]
- [ ] Blind XSS via out-of-band callback (authorized, own Collaborator) where fields render elsewhere. [7] `burp:08`
- [ ] CSP reviewed for bypass classes (unsafe-inline, wildcards, JSONP, missing directives). [7]
- [ ] DOM prototype pollution tested. [7]
- [ ] `postMessage` / web-messaging handlers tested. [7]
- [ ] Open redirect tested (safe redirect target you control). [7]
- [ ] Dangling-markup injection confirmed (confirmation only). [7]
- [ ] Reverse tabnabbing checked. [7]
- [ ] CORS misconfiguration tested (reflected origin + credentials). [7][8]
- [ ] Clickjacking checked (framing headers) with a safe PoC. [7][11]

### Server-Side

See [8], `burp:03`/`burp:08` (Collaborator). Out-of-band first; do not pivot into internal networks.

- [ ] SSRF detected and confirmed out-of-band to your own Collaborator first. [8] `burp:08`
- [ ] SSRF filter bypasses tested as methodology (not defender evasion); cloud metadata handled with extreme caution, proof-only. [8]
- [ ] XXE tested (in-band minimal retrieval, SSRF-via-XXE, or OOB blind). [8]
- [ ] XInclude / SVG / OOXML XXE vectors checked where XML is parsed. [8]
- [ ] Insecure deserialization identified by format; confirmed non-RCE first, RCE PoC minimal and safe. [8]
- [ ] File upload matrix run (type/extension/content/path); RCE confirmed minimally, non-exec impacts noted. [8]
- [ ] Path traversal / LFI / RFI tested with safe read targets, not sensitive system files. [8]
- [ ] HTTP request smuggling verified with the non-disruptive timing technique only. [8]
- [ ] Web cache poisoning / cache deception tested carefully to avoid poisoning real users. [8]

### API & GraphQL

See [9], `burp:02`/`burp:03`. Maps to OWASP API Security Top 10 (2023).

- [ ] Real API traffic captured first; API surface mapped from specs + traffic. [9]
- [ ] BOLA/IDOR (API1) tested across your own accounts. [9][4]
- [ ] BFLA (API5) tested (low-priv calling admin functions). [9][4]
- [ ] Excessive data exposure (API3) checked (responses returning more than the UI shows). [9]
- [ ] Mass assignment / autobinding (API3) tested. [9][4]
- [ ] Improper inventory management (API9): old/undocumented API versions probed. [9]
- [ ] Injection & SSRF in APIs (API7/API8) tested. [9][6][8]
- [ ] GraphQL: fingerprinted; introspection queried if enabled. [9]
- [ ] GraphQL: per-resolver authorization (BOLA/BFLA) tested. [9]
- [ ] GraphQL: alias-based rate-limit/brute-force bypass checked (identify, don't abuse). [9]
- [ ] GraphQL: batching abuse checked. [9]
- [ ] GraphQL: deep/cyclic resource-exhausting queries **identified only** — do not run DoS. [9]
- [ ] GraphQL-specific injection/SSRF tested. [9]
- [ ] gRPC endpoints tested if present. [9]
- [ ] WebSocket messages intercepted and tested. [9] `burp:02`
- [ ] Auth-token handling across the API (API2) reviewed (storage, expiry, scope). [9][5]
- [ ] API security misconfiguration (API8) reviewed (CORS, verbose errors, methods). [9]

### Business Logic & Race Conditions

See [10], `burp:03` (single-packet attack / Turbo Intruder).

- [ ] Workflow / step bypass tested (skip or reorder required steps). [10]
- [ ] State-machine abuse and request replay tested. [10]
- [ ] Negative / zero / overflow / wrong-type values tested on quantities and amounts. [10]
- [ ] Price / quantity / currency manipulation tested (minimal, revert any change). [10]
- [ ] Coupon / referral / reward abuse (anti-automation gaps) tested minimally. [10]
- [ ] Limit-overrun race confirmed with Repeater single-packet attack (one extra, then stop). [10] `burp:03`
- [ ] Higher-concurrency races scripted with Turbo Intruder only when needed, minimally. [10] `burp:03`
- [ ] Multi-endpoint (single-request) races tested. [10]
- [ ] Each apparent race re-checked to rule out a simpler bug. [10]

### Information Disclosure, Misconfiguration & Takeover

See [11], `burp:04`/`burp:08`.

- [ ] Client-side secrets in JS reviewed (API keys, tokens, endpoints). [11]
- [ ] Source maps checked for exposed source. [11]
- [ ] `.git` / `.env` / backup files probed. [11]
- [ ] Public repos / paste sites re-checked for org secrets. [11]
- [ ] Exposed cloud buckets discovered; ACL misconfiguration confirmed safely (list, not exfiltrate). [11]
- [ ] Verbose errors / stack traces surfaced and captured. [11]
- [ ] Debug endpoints, actuators, admin dashboards probed. [11]
- [ ] Default/weak credentials on exposed panels checked minimally. [11]
- [ ] Security headers reviewed (`CSP`, `HSTS`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`). [11]
- [ ] Directory listing checked. [11]
- [ ] Subdomain takeover detected (dangling CNAME) and verified safely (claim proof, no malicious content). [11]

---

## Phase 5 — Chaining & Impact Escalation

- [ ] Individually low findings reviewed for chains that raise severity (e.g. open redirect + OAuth = ATO). [5][7]
- [ ] Each chain proven with the minimum steps needed to demonstrate real impact. [1]
- [ ] Impact stated in business terms (what an attacker gains), not just the technical trigger. [10][11]

## Phase 6 — Reporting

See the reporting sections of every class file and [1].

- [ ] Each finding has a clear title, affected endpoint, and vulnerability class (with OWASP mapping). [4][11]
- [ ] Reproduction steps are exact and minimal; a triager can follow them without guessing. [11]
- [ ] Evidence attached: request/response pairs, screenshots, timing pairs — no real user PII. [1]
- [ ] Impact and severity justified (CVSS or program's scale). [11]
- [ ] Remediation guidance included, linking to authoritative references. [10][11]
- [ ] Any incidental data accessed during testing is documented and securely deleted. [1]
- [ ] Report stays within program disclosure rules; no public disclosure before authorized. [1]
- [ ] Your testing log retained for accountability; findings deduped against prior reports. [1][3]

## Phase 7 — Post-Engagement Hygiene

- [ ] Test accounts, uploads, and any created records cleaned up (revert benign changes made during PoCs). [1]
- [ ] Collaborator / OOB interactions reviewed and the client/config torn down. `burp:07`/`burp:08`
- [ ] Burp project file and any captured data stored or destroyed per the data-handling agreement. [1] `burp:01`
- [ ] Coverage tracker finalized so gaps are visible for a future retest. [3]

---

## Coverage Map — File Cross-Reference

| Area | Methodology file | Burp workflow file |
| --- | --- | --- |
| Authorization & scope | [1] `01-authorization-and-scope.md` | `burp:01`, `burp:02` |
| Recon & asset discovery | [2] `02-recon-and-asset-discovery.md` | `burp:02` |
| Attack-surface mapping | [3] `03-attack-surface-mapping.md` | `burp:02`, `burp:08` |
| Access control & IDOR | [4] `04-access-control-and-idor.md` | `burp:05`, `burp:06` |
| Auth, session & JWT | [5] `05-authentication-session-jwt.md` | `burp:05`, `burp:08` |
| Injection | [6] `06-injection.md` | `burp:03` |
| XSS & client-side | [7] `07-xss-and-client-side.md` | `burp:08` |
| Server-side | [8] `08-server-side-vulns.md` | `burp:03`, `burp:08` |
| API & GraphQL | [9] `09-api-and-graphql.md` | `burp:02`, `burp:03` |
| Business logic & race | [10] `10-business-logic-and-race.md` | `burp:03` |
| Disclosure & takeover | [11] `11-disclosure-misconfig-takeover.md` | `burp:04`, `burp:08` |
| Scanning & automation | (all classes) | `burp:04`, `burp:06`, `burp:07` |

## Key Official Resources

- PortSwigger Web Security Academy (free labs, per class): https://portswigger.net/web-security
- PortSwigger "All learning materials" / topic index: https://portswigger.net/web-security/all-materials
- Burp Suite documentation: https://portswigger.net/burp/documentation
- OWASP Web Security Testing Guide (WSTG): https://owasp.org/www-project-web-security-testing-guide/
- OWASP Top 10 (2021): https://owasp.org/Top10/
- OWASP API Security Top 10 (2023): https://owasp.org/API-Security/editions/2023/en/0x00-header/
- OWASP Cheat Sheet Series: https://cheatsheetseries.owasp.org/
- Repeater grouped/parallel send (single-packet race): https://portswigger.net/burp/documentation/desktop/tools/repeater/send-group
