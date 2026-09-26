---
name: bug-bounty-methodology
description: A structured methodology for AUTHORIZED web bug-bounty / VDP / pentest work - recon and asset discovery, attack-surface mapping, and systematic testing across every web and API vulnerability class (access control/IDOR, auth/session/JWT, registration/account-management, CSRF, injection, XSS/client-side, SSRF/server-side, API/GraphQL, business logic/race conditions, disclosure/misconfig/supply-chain), then verification and responsible reporting, plus a Kali Linux toolkit reference and real-world incident/attack-type case studies. Each class maps to the burp-suite skill workflow. Use ONLY against targets you own or that are explicitly in an authorized program scope. Use when planning or running authorized testing of a target, or triaging/reporting findings.
---


# Bug Bounty Methodology

This skill is a structured, repeatable methodology that a security agent (or human tester) follows to perform **authorized** web bug-bounty, Vulnerability Disclosure Program (VDP), and penetration-test work against a single approved target. It takes you from confirming authorization, through reconnaissance and attack-surface mapping, into systematic testing of every major web and API vulnerability class, and out through safe verification, minimal proof-of-concept, and responsible reporting. It is deliberately **methodology only**: it describes *how* to think about and approach a target and each bug class, what to look for, and how to confirm a finding safely - it does not attack anything on its own, and it delegates the actual tooling steps to the companion `burp-suite` skill.

## Authorization & scope gate (read first, every time)

> **STOP. Do not send a single test request until this gate passes.**
>
> - **Authorized targets only.** Apply this methodology *exclusively* to systems you own, or that are explicitly listed as in-scope in a written authorization: a bug-bounty/VDP program scope page, a signed rules-of-engagement (RoE) document, or a penetration-test agreement. Unauthorized testing is illegal in most jurisdictions (e.g. the US CFAA, the UK Computer Misuse Act) regardless of intent.
> - **Confirm scope and RoE FIRST.** Before recon, read the program policy end to end. Record: exact in-scope hosts/domains/IP ranges/apps, explicitly **out-of-scope** assets, permitted vulnerability classes, forbidden classes, testing windows, required test-account provisioning, whether social engineering / physical / DoS are prohibited (they almost always are), and the safe-harbor language.
> - **This playbook does not attack anything on its own.** It is guidance. Every actual request is a deliberate human/agent action inside authorized scope.
> - **No DoS, no volumetric or stress testing, no mass/indiscriminate scanning.** Throttle automated tools. Prefer targeted, low-volume requests over broad brute force. Never run resource-exhaustion or availability-affecting payloads.
> - **Never touch out-of-scope assets** - not third-party SaaS, not sibling domains, not shared infrastructure, not another tenant's data. If a redirect or SSRF points out of scope, stop and document, do not follow it into the third party.
> - **Respect rate limits and safe-harbor terms.** Stay within any stated request-per-second caps and testing windows. If the program says "authenticate with the credentials we provide," use only those.
> - **Access no real user data beyond a minimal PoC.** Use your own test accounts. If you can reach another user's data, prove *only* that access is possible (e.g. one non-sensitive field, or a screenshot of the boundary being crossed) - do not enumerate, download, exfiltrate, or retain real personal data. Delete anything incidental immediately. Any out-of-band exfiltration probe (DNS/HTTP callback) must carry a **fixed non-PII marker**, never real system or user data.
> - **Non-destructive confirmation only.** Where a payload could delete, modify, or corrupt data, or knock a service over, use the safe read-only confirmation form shown in this skill, never the destructive form.
> - **Do not disable, evade, or erase defenses or logs.** Techniques whose primary purpose is evading defenders, tampering with logs, or covering tracks are out of scope for this methodology.
> - **Report responsibly.** Disclose only through the program's channel, under its disclosure timeline; do not publicize before coordinated disclosure.

If any of the above is unclear or unconfirmed, the correct action is to **pause and ask**, not to test.

## Methodology at a glance

```
Authorize & scope
      |
      v
Recon & asset discovery
      |
      v
Attack-surface mapping
      |
      v
Systematic testing by vulnerability class
      |
      v
Verify & minimize PoC
      |
      v
Triage & report
```

| Phase | Goal | Primary output |
| --- | --- | --- |
| **Authorize & scope** | Confirm written authorization; capture in/out-of-scope, RoE, rate limits, safe harbor | Scope record + go/no-go decision |
| **Recon & asset discovery** | Enumerate the authorized attack surface passively first, then actively | Asset inventory (hosts, endpoints, params, tech) |
| **Attack-surface mapping** | Turn assets into a prioritized map of features, roles, trust boundaries, data flows | Ranked target list + test plan |
| **Systematic testing** | Walk each vulnerability class methodically against mapped surface | Candidate findings with evidence |
| **Verify & minimize PoC** | Reproduce reliably; reduce to the smallest safe proof | Confirmed finding + minimal PoC |
| **Triage & report** | Rate impact, deduplicate, write a clear reproducible report | Submitted report |

Track coverage on a single target end to end with the **Master Checklist** (`references/13-master-checklist.md`), which pulls the key checks from every file in this skill into one phase-ordered list.

## How this pairs with the burp-suite skill and other repo skills

This skill answers **"what to test and why"**; the `burp-suite` skill (`.claude/skills/burp-suite`) answers **"how to drive the tool to do it."** For each vulnerability class below, follow the methodology here, then jump to the mapped `burp-suite` reference file for the concrete Burp workflow (Proxy, Repeater, Intruder, Scanner, Sequencer, Collaborator, JWT tooling, CSRF PoC generator, automation, etc.).

- **`burp-suite`** (`.claude/skills/burp-suite/SKILL.md` + `references/01..09`) - the hands-on tooling companion. Every "Burp workflow" pointer in this skill resolves to one of its reference files.
- **`attack-tree-construction`** - build an attack tree for the target before testing to prioritize high-impact paths.
- **`stride-analysis-patterns`** - use STRIDE to reason about which classes are most relevant to each feature/trust boundary.
- **`threat-mitigation-mapping`** - when reporting, map each finding to the control that would fix it.
- **`security-requirement-extraction`** - turn confirmed findings into concrete security requirements/test cases for retest.
- **`sast-configuration` / `security-sast` / `security-dependencies` / `security-hardening`** - white-box companions when source or dependency access is in scope, to corroborate black-box findings.

## No orchestrator is bundled, by design

This skill intentionally ships **no automation, scanner-runner, or orchestrator** that would point tooling at a target on its own. There is no "enter a URL and auto-attack" component anywhere in this repo, and none should be added. A human decides the target is authorized, confirms scope, and applies this methodology deliberately, step by step, throttled and in-scope. Automated help (Burp Scanner, Intruder, the REST/DAST API) is always invoked manually by that human against an already-authorized target, per the `burp-suite` skill.

## Reference-file index

Deeper, class-by-class methodology lives in `references/`. Each maps to the `burp-suite` reference where its concrete tool workflow lives.

| # | Reference file | What's inside | Maps to burp-suite reference |
| --- | --- | --- | --- |
| 01 | `references/01-authorization-and-scope.md` | Reading a program policy, building the scope record, RoE/rate-limit/safe-harbor checklist, test-account provisioning | `02-proxy-and-target.md` (Scope) |
| 02 | `references/02-recon-and-asset-discovery.md` | Passive-first recon, subdomain/host/endpoint/parameter/tech discovery, content discovery, keeping it in-scope and throttled | `02-proxy-and-target.md`, `08-tools-and-utilities.md` (Content discovery) |
| 03 | `references/03-attack-surface-mapping.md` | Feature/role/trust-boundary mapping, data-flow and site-map review, prioritizing high-impact endpoints, building the test plan | `02-proxy-and-target.md` (Site map) |
| 04 | `references/04-access-control-and-idor.md` | Broken access control, IDOR/BOLA, horizontal/vertical privilege escalation, forced browsing | `05-auth-and-session-testing.md` |
| 05 | `references/05-authentication-session-jwt.md` | Login/registration/password-reset/MFA flaws, registration-flow abuse (email-verification bypass, mass assignment, email canonicalization, registration race, weak password policy), CSRF on account actions, session fixation/strength, cookie flags, JWT (`alg`, `jwk`/`jku`) attacks | `05-auth-and-session-testing.md`, `08-tools-and-utilities.md` (Sequencer, CSRF PoC) |
| 06 | `references/06-injection.md` | SQLi, NoSQLi, command/OS injection, LDAP/XPath/template (SSTI), header/host injection - safe confirmation forms | `03-repeater-and-intruder.md`, `04-scanner-and-dast.md` |
| 07 | `references/07-xss-and-client-side.md` | Reflected/stored/DOM XSS, DOM clobbering, prototype pollution, postMessage, CSPT, clickjacking, CSRF cross-reference | `08-tools-and-utilities.md` (DOM Invader, CSRF PoC), `03-repeater-and-intruder.md` |
| 08 | `references/08-server-side-vulns.md` | SSRF, blind SSRF via Collaborator, XXE, insecure deserialization, file upload, path traversal, RCE chains | `08-tools-and-utilities.md` (Collaborator), `03-repeater-and-intruder.md` |
| 09 | `references/09-api-and-graphql.md` | REST/GraphQL testing, OWASP API Top 10, mass assignment, introspection, batching, CORS, OAuth/OIDC | `05-auth-and-session-testing.md`, `07-automation-and-apis.md` |
| 10 | `references/10-business-logic-and-race.md` | Logic flaws, workflow bypass, price/quantity tampering, race conditions via parallel/single-packet send | `03-repeater-and-intruder.md` (parallel send) |
| 11 | `references/11-disclosure-misconfig-takeover.md` | Information disclosure, verbose errors, secrets in JS/source maps, security misconfig, exposed admin/debug, subdomain takeover, vulnerable/leaked dependencies | `04-scanner-and-dast.md`, `02-proxy-and-target.md` |
| 12 | `references/12-triage-verification-reporting.md` | Reproducing reliably, reducing to a minimal non-destructive PoC, evidence capture, false-positive elimination, CVSS/severity, deduplication, writing a clear report, coordinated disclosure, retest | `03-repeater-and-intruder.md` (Repeater), `04-scanner-and-dast.md` (reporting/export) |
| 13 | `references/13-master-checklist.md` | Single, phase-ordered coverage checklist pulling the key checks from every file in this skill, cross-referenced to both skills | all of the above |
| 14 | `references/14-kali-linux-toolkit.md` | The Kali Linux tools that matter for web/API bug bounty, organized by phase (recon, discovery, scanning, injection, API, credentials, automation, reporting), each mapped to methodology and Burp | Burp complements the CLI tools |
| 15 | `references/15-incidents-and-attack-types.md` | Lessons from real-world breaches (Equifax, Capital One, Log4Shell, MOVEit, Optus, Facebook, 2024/2025 API breaches), each tagged by class with how to find & prevent it; MITRE ATT&CK and CISA KEV anchors | maps every case to a class file above |

## Phase 1 - Authorize & scope

**Goal:** never test anything you are not authorized to test. Complete the [Authorization & scope gate](#authorization--scope-gate-read-first-every-time) above, then open the **Authorization / Scope Gate** block of the Master Checklist (`references/13-master-checklist.md`) and tick every box before sending a crafted request.

1. Read the full program policy / RoE. Copy the **in-scope** and **out-of-scope** lists verbatim into a scope record.
2. Record limits: rate caps, testing windows, forbidden classes (DoS, social engineering, physical, automated scanning if disallowed), required credentials, and safe-harbor terms.
3. Provision **test accounts** (usually two per role, so you can test cross-account access - "user A" and "user B"). For a registration/account-management target, register these through the app's own signup flow so you can also exercise Phase 4's registration checks.
4. In Burp, set **Target > Scope** to exactly the authorized hosts and enable "restrict to scope" so out-of-scope hosts are never touched. See `burp-suite` -> `references/02-proxy-and-target.md`.
5. Confirm go/no-go. If anything is ambiguous, ask the program before proceeding.

Reference: `references/01-authorization-and-scope.md`.

## Phase 2 - Recon & asset discovery

**Goal:** enumerate the authorized attack surface, **passive first**, then active and throttled - never straying out of scope.

- **Passive:** certificate transparency logs, public DNS, search engines, code search, the JS bundles the app already serves, `robots.txt`/`sitemap.xml`, wayback data. No load on the target.
- **Active (in-scope, throttled):** resolve and confirm live hosts within scope, spider/browse the app through the proxy, discover endpoints and parameters, fingerprint the tech stack (framework, server, CDN, WAF), and run **content discovery** for hidden paths at a polite rate.
- Build an **asset inventory**: hosts, endpoints, HTTP methods, parameters, cookies/tokens, technologies, and roles.

Burp workflow: proxy + site map + content discovery -> `burp-suite` -> `references/02-proxy-and-target.md` and `references/08-tools-and-utilities.md`.

Reference: `references/02-recon-and-asset-discovery.md`. PortSwigger content discovery https://portswigger.net/burp/documentation/desktop/tools/content-discovery ; OWASP WSTG Information Gathering https://owasp.org/www-project-web-security-testing-guide/

## Phase 3 - Attack-surface mapping

**Goal:** turn the raw inventory into a prioritized, testable map.

- Map **features** (auth, registration, profile, payments, file upload, admin, API) and the **roles** that reach them.
- Draw **trust boundaries** and **data flows**: where does user input cross into a query, a file path, a server-side request, an HTML sink, a template?
- Identify **high-value targets**: anything handling authentication, registration, money, PII, object IDs, redirects, uploads, or server-side fetches.
- Build the **test plan**: which vulnerability classes apply to which endpoints, in what order (highest impact / highest likelihood first). Consider building an attack tree (`attack-tree-construction`) and a STRIDE pass (`stride-analysis-patterns`).

Burp workflow: **Target > Site map** review -> `burp-suite` -> `references/02-proxy-and-target.md`.

Reference: `references/03-attack-surface-mapping.md`.

## Phase 4 - Systematic testing by vulnerability class

Walk each class deliberately against the mapped surface. For every class: read the methodology, use the **safe confirmation form**, then follow the mapped Burp workflow. Full detail per class lives in the reference files above. For a login/registration/account-management target, prioritize 4.1-4.4 (access control, authentication, registration, CSRF) - they carry the highest impact for this application type.

### 4.1 Access control & IDOR (BOLA)

**What to look for:** object identifiers in URLs, bodies, or headers (`/api/orders/1043`, `?user_id=`, `X-Account-Id:`); admin-only functions; unlinked but reachable endpoints.

**How to confirm safely:** with two of *your own* test accounts, authenticate as user A, capture a request that references A's object, then replay it as user B (swap the session, keep A's object id). If B receives A's data, access control is broken. Prove with a **single** non-sensitive field, not a dump.

```http
GET /api/orders/1043 HTTP/1.1
Host: target.example
Cookie: session=<USER_B_SESSION>     ; object 1043 belongs to USER A
```

A `200` returning A's order for B's session confirms IDOR. Do not enumerate the ID range.

Burp workflow: `burp-suite` -> `references/05-auth-and-session-testing.md` (access control / IDOR). Reference: `references/04-access-control-and-idor.md`. Learn: https://portswigger.net/web-security/access-control

### 4.2 Authentication, session & JWT

**What to look for:** username enumeration (differential responses/timing), weak/no rate limiting on login, credential-stuffing exposure, password-reset token weakness (predictable, non-expiring, reusable, host-header poisoned), MFA bypass, session fixation, missing `HttpOnly`/`Secure`/`SameSite`, tokens that survive logout, and JWT flaws (`alg:none`, algorithm confusion, unverified `jwk`/`jku`/`kid` injection). For account-management flows specifically, test **change password without supplying the current password**, and whether privileged actions (change email, disable MFA) are reachable without re-authentication.

**How to confirm safely:** for reset-token strength, collect tokens from *your own* reset requests and measure entropy with Sequencer - never brute-force a victim. For JWT, in Repeater flip `alg` to `none` or tamper a claim on your own token and see if it is accepted.

```http
POST /reset-password HTTP/1.1
Host: target.example
Host: attacker.example          ; duplicate/injected Host - test password-reset poisoning
Content-Type: application/x-www-form-urlencoded

email=my-own-test-account@example.com
```

Confirm poisoning only if *your own* reset link comes back pointing at the injected host - do not send poisoned links to real users.

**Newer authenticators (note where in scope):** WebAuthn/passkey registration and SAML-SSO assertion handling are increasingly common on account apps. If in scope, verify passkey registration binds to the authenticated user and cannot be added to another account, and (for SAML) that the SP validates the assertion signature, `Audience`, and `NotOnOrAfter` (SAML also appears as an XXE vector - see `references/08-server-side-vulns.md`). Follow the program's guidance and keep every actor a test account you own.

Burp workflow: `burp-suite` -> `references/05-auth-and-session-testing.md` and Sequencer in `references/08-tools-and-utilities.md`. Reference: `references/05-authentication-session-jwt.md`. Learn: https://portswigger.net/web-security/authentication , https://portswigger.net/web-security/jwt

### 4.3 Registration & account-management abuse

**What to look for (core for this target type):**

- **Email-verification bypass** - can the account reach authenticated functionality before the verification link is clicked? If so, verification is decorative.
- **Mass assignment at signup** - does `POST /register` honor unexpected fields such as `"role":"admin"`, `"emailVerified":true`, or `"isVerified":true`?
- **Email normalization / canonicalization duplicate bypass** - does the app treat `user@x.com`, `User@x.com`, `user+tag@x.com`, dotted Gmail (`u.s.e.r@gmail.com`), unicode/homoglyph variants, or a trailing space as *different* addresses, allowing duplicate or account-collision registrations?
- **Registration race** - is the "one account per email" uniqueness check atomic with the insert? A small burst of identical `POST /register` requests can create two accounts for one email.
- **Weak password policy** - are trivial passwords (`123456`, the username, single characters) accepted when hitting the API directly (bypassing client-side checks)?
- **Self-service to a privileged role** - can a self-registered user reach a role/tenant they should not?

**How to confirm safely:** exercise each on *your own* freshly registered test accounts. For mass assignment, add the extra field to your own signup/profile-update body and check whether it sticks (read back your own record). For the registration race, use Burp's parallel / single-packet send on a **small** group of requests to your own email, and confirm at most the duplicate effect - keep volume minimal and non-destructive.

```http
POST /register HTTP/1.1
Host: target.example
Content-Type: application/json

{"email":"my-own-test+probe@example.com","password":"...","role":"admin","emailVerified":true}
; then read back your own account and see whether role/emailVerified were honored
```

Burp workflow: `burp-suite` -> `references/05-auth-and-session-testing.md` ("Registration Flow Testing", plus the registration-race note in "Race Conditions & Single-Packet Testing"). Reference: `references/05-authentication-session-jwt.md`. Learn: https://owasp.org/www-project-web-security-testing-guide/ (WSTG Identity Management / Authentication) , https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html

### 4.4 CSRF (cross-site request forgery)

**What to look for:** state-changing requests (change email, change password, delete account, disable MFA, link/unlink social account, change role) that rely only on an ambient session cookie. Missing or unvalidated anti-CSRF tokens, reliance on `SameSite` alone, and endpoints that accept a request method or content type that a cross-site form can produce.

**How to confirm safely (non-destructive):**

- **Token presence/validation.** Take a state-changing request in Repeater and **remove the anti-CSRF token** parameter (or send an empty/other-user token). If it still succeeds, the token is not enforced.
- **Method downgrade.** If the action requires POST, try the same action as GET (or vice versa) and see if the check is bypassed.
- **SameSite reliance.** If there is no token and the defense is `SameSite`, note the cookie's `SameSite` value; `None`/absent with no token is a finding, `Lax`/`Strict` mitigates the classic cross-site form.
- **Generate a CSRF PoC.** Use Burp's **Engagement tools > Generate CSRF PoC** and confirm the action executes when *you* load the PoC while authenticated as *your own* test user. Point it only at your own account; never fire it at a real user.

Prioritize **change-email, change-password, and delete-account** - on an account app these are the highest-impact CSRF targets. CSRF is about forging *writes*; pair it with the CORS reflected-`Origin` check (4.8) which is about stealing *reads*.

Burp workflow: `burp-suite` -> `references/05-auth-and-session-testing.md` ("CSRF Testing") and the **CSRF PoC generator** in `references/08-tools-and-utilities.md`. Methodology home: CSRF is covered in `references/07-xss-and-client-side.md` / `references/05-authentication-session-jwt.md`. Learn: https://portswigger.net/web-security/csrf , https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html

### 4.5 Injection (SQL / NoSQL / command / template / LDAP / XPath)

**What to look for:** any user input reaching a query, command, template, or directory lookup - search boxes, filters, IDs, headers, JSON fields.

**How to confirm safely:** prefer **non-destructive, read-only** probes. Use a boolean/time differential or an out-of-band callback rather than data extraction, and *never* stacked queries that write or drop.

```sql
-- Safe boolean confirmation (compare responses), NOT data theft:
'  -> error or changed response
' AND 1=1 --   -> normal response
' AND 1=2 --   -> different response  => injection confirmed
```

For SSTI, a math probe confirms evaluation without RCE: `{{7*7}}` returning `49` (or `${7*7}`), then stop and report - do not escalate to command execution. For command injection, confirm with an out-of-band DNS/HTTP callback to Burp Collaborator carrying a **fixed non-PII marker** (e.g. `ci-probe-<random>`), never a command that returns system or user data.

Burp workflow: Repeater/Intruder + Scanner -> `burp-suite` -> `references/03-repeater-and-intruder.md`, `references/04-scanner-and-dast.md`; Collaborator in `references/08-tools-and-utilities.md`. Reference: `references/06-injection.md`. Learn: https://portswigger.net/web-security/sql-injection , https://portswigger.net/web-security/server-side-template-injection , https://portswigger.net/web-security/os-command-injection

### 4.6 Cross-site scripting & client-side

**What to look for:** reflected input in HTML/JS/attribute/URL contexts, stored input rendered to other users, DOM sinks (`innerHTML`, `document.write`, `eval`, `location`), prototype pollution, DOM clobbering, unsafe `postMessage` handlers, client-side path traversal, and clickjacking (missing frame protections).

**How to confirm safely:** use a **non-executing, harmless marker** first to prove reflection/context, then a benign proof like `alert(document.domain)` (or a console log / DOM change) - never a payload that steals cookies from or acts on real users.

```
Probe reflection first:  bbXSS9137
Then benign PoC in the right context:  "><img src=x onerror=alert(document.domain)>
```

Use DOM Invader to trace DOM-based sinks. Report with a screenshot/PoC page limited to the domain string. Clickjacking on an account app is highest-impact against state-changing actions (change email/password, delete account, disable MFA) - see the CSRF section (4.4) for the write-forging counterpart.

Burp workflow: DOM Invader -> `burp-suite` -> `references/08-tools-and-utilities.md`; Repeater -> `references/03-repeater-and-intruder.md`. Reference: `references/07-xss-and-client-side.md`. Learn: https://portswigger.net/web-security/cross-site-scripting , https://portswigger.net/web-security/dom-based

### 4.7 SSRF & server-side (XXE, deserialization, upload, traversal)

**What to look for:** parameters that make the server fetch a URL (webhooks, image/PDF fetchers, URL previews, import-from-URL), XML parsers, object deserialization, file upload, and path parameters.

**How to confirm safely:** for SSRF, point the server at a **Burp Collaborator** address you control and confirm the callback - do **not** pivot to cloud metadata, internal services, or out-of-scope hosts. For blind XXE, use an out-of-band entity to Collaborator (fixed marker, not local-file exfiltration of sensitive data). For upload, upload a benign file and confirm handling, not a live webshell on production.

```http
POST /api/fetch-preview HTTP/1.1
Host: target.example
Content-Type: application/json

{"url":"https://<your-subdomain>.oastify.com/ssrf-probe"}
```

A DNS/HTTP hit on your Collaborator confirms SSRF. Stop there; document reachability, do not exploit internal services.

Burp workflow: Collaborator -> `burp-suite` -> `references/08-tools-and-utilities.md`; Repeater -> `references/03-repeater-and-intruder.md`. Reference: `references/08-server-side-vulns.md`. Learn: https://portswigger.net/web-security/ssrf , https://portswigger.net/web-security/xxe , https://portswigger.net/web-security/deserialization , https://portswigger.net/web-security/file-upload

### 4.8 API & GraphQL

**What to look for:** the OWASP API Security Top 10 - BOLA/IDOR (4.1), broken authentication, broken object property level authorization (mass assignment / excessive data exposure), unrestricted resource consumption, function-level authZ, SSRF, misconfig. For GraphQL: introspection enabled, batching abuse, nested-query depth, field-level authZ, injection via arguments. Also CORS misconfig and OAuth/OIDC flow flaws (redirect_uri, state, PKCE). For CSRF on state-changing API requests, see 4.4.

**How to confirm safely:** query introspection read-only; test mass assignment by adding an unexpected field (e.g. `"role":"admin"`) to *your own* profile update and checking whether it sticks; confirm CORS by sending an `Origin` you control and inspecting `Access-Control-Allow-Origin` + `-Allow-Credentials`.

```http
POST /graphql HTTP/1.1
Host: target.example
Content-Type: application/json

{"query":"{ __schema { types { name } } }"}   ; introspection reachable?
```

Burp workflow: `burp-suite` -> `references/05-auth-and-session-testing.md` (GraphQL/CORS/OAuth) and automation in `references/07-automation-and-apis.md`. Reference: `references/09-api-and-graphql.md`. Learn: https://owasp.org/API-Security/editions/2023/en/0x11-t10/ , https://portswigger.net/web-security/graphql , https://portswigger.net/web-security/cors , https://portswigger.net/web-security/oauth

### 4.9 Business logic & race conditions

**What to look for:** assumptions the app makes that a user can break - skipping workflow steps, negative/oversized quantities, price/currency tampering, reusing single-use tokens/coupons, and time-of-check/time-of-use races (apply-coupon-twice, withdraw-twice, register-once, 2FA/reset-token races).

**How to confirm safely:** confirm a logic flaw with a single deliberate deviation on your own account. For races, use Burp's **parallel / single-packet attack** send on a *small* group of requests to your own resource, and confirm a duplicated effect (e.g. a coupon applied twice) - keep volume minimal and non-destructive.

Burp workflow: Repeater grouped/parallel send -> `burp-suite` -> `references/03-repeater-and-intruder.md`. Reference: `references/10-business-logic-and-race.md`. Learn: https://portswigger.net/web-security/logic-flaws , https://portswigger.net/web-security/race-conditions

### 4.10 Information disclosure, misconfiguration, takeover & dependencies

**What to look for:** verbose errors/stack traces, debug endpoints, exposed `.git`/backup/config files, secrets in JS bundles and source maps, directory listing, default credentials, missing security headers, permissive CORS, exposed admin/actuator/management interfaces, version leakage, dangling DNS records pointing at deprovisioned services (**subdomain takeover**), and **vulnerable or leaked front-end dependencies** (identifiable with Retire.js / a component scan of the served JS).

**How to confirm safely:** retrieve only enough to prove exposure (one line of a stack trace, the presence of a `.git/HEAD`, a redacted key prefix). Do not download whole repos or dumps; do not use leaked secrets to access data. For a suspected subdomain takeover, confirm only the fingerprint (an unclaimed-service error page on an in-scope dangling record) and stop - do not actually claim the resource. For dependencies, report the vulnerable version and the advisory; do not run the exploit.

Burp workflow: Scanner + Proxy -> `burp-suite` -> `references/04-scanner-and-dast.md`, `references/02-proxy-and-target.md`. Reference: `references/11-disclosure-misconfig-takeover.md`. Learn: https://portswigger.net/web-security/information-disclosure , https://owasp.org/Top10/A05_2021-Security_Misconfiguration/ , https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/ , subdomain-takeover fingerprint reference https://github.com/EdOverflow/can-i-take-over-xyz

## Phase 5 - Verify & minimize PoC

**Goal:** a finding is only real if it reproduces, and a report is only responsible if the PoC is minimal and non-destructive.

1. **Reproduce** the issue from a clean state (fresh session/account) at least twice to rule out flukes.
2. **Eliminate false positives** - confirm the behavior is a genuine security impact, not an expected response or a scanner artifact.
3. **Minimize** - strip the PoC to the smallest request/step set that demonstrates impact. Replace any destructive payload with its safe confirmation form. Use only test data and your own accounts.
4. **Capture evidence** - request/response pairs, a short screen capture, and the exact steps. Redact any incidentally observed real data.

Burp workflow: iterate in Repeater -> `burp-suite` -> `references/03-repeater-and-intruder.md`. Reference: `references/12-triage-verification-reporting.md`.

## Phase 6 - Triage & report

**Goal:** communicate the finding so it can be understood, reproduced, and fixed - through the authorized channel only.

- **Rate impact** with CVSS and the program's own severity rubric; describe realistic business impact, not theoretical maximums.
- **Deduplicate** against known issues and your own prior reports.
- **Write clearly:** title, affected asset/endpoint, vulnerability class, prerequisites, numbered reproduction steps, the minimal PoC, observed vs expected, impact, and a remediation recommendation (pair with `threat-mitigation-mapping`).
- **Disclose responsibly:** submit through the program platform, honor the disclosure timeline, and do not publicize before coordinated disclosure. Offer to **retest** after a fix, and turn the finding into a durable test case with `security-requirement-extraction`.

Burp workflow: report generation/export -> `burp-suite` -> `references/04-scanner-and-dast.md`. Reference: `references/12-triage-verification-reporting.md`. Confirm end-to-end coverage against `references/13-master-checklist.md` before submitting.

## Key official resources

- PortSwigger Web Security Academy (free labs, all classes): https://portswigger.net/web-security
- PortSwigger "All learning materials" / topic index: https://portswigger.net/web-security/all-topics
- OWASP Web Security Testing Guide (WSTG): https://owasp.org/www-project-web-security-testing-guide/
- OWASP Top 10 (2021): https://owasp.org/Top10/
- OWASP API Security Top 10 (2023): https://owasp.org/API-Security/editions/2023/en/0x00-header/
- OWASP Cheat Sheet Series: https://cheatsheetseries.owasp.org/
- OWASP CSRF Prevention Cheat Sheet (incl. SameSite guidance): https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html
- FIRST CVSS calculator: https://www.first.org/cvss/calculator/4.0
- Burp Suite documentation: https://portswigger.net/burp/documentation
- Companion tooling: the `burp-suite` skill at `.claude/skills/burp-suite`
