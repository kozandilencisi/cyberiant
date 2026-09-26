# Attack-Surface Mapping

> **Authorized testing only.** Everything in this reference assumes the target is
> owned by you, or falls inside an explicit bug-bounty / VDP / pentest scope with
> written permission. Attack-surface mapping is *reconnaissance and modeling* — it
> does not attack anything by itself, and the confirmation steps below are all
> non-destructive. Before you touch a request, read the program's scope, the
> rules-of-engagement (RoE), the rate limits, and the list of prohibited actions.
> When in doubt, do not send the request.

Attack-surface mapping is the disciplined phase between "here is a URL" and "here
is a ranked backlog of test cases." Skipping it is the single most common reason
hunters miss the high-impact bug and burn hours on the low-impact one. The goal
is to build a complete, structured model of *what the application does*, *who can
do it*, *what crosses a trust boundary*, and *where user input reaches a
dangerous sink* — then to turn that model into a prioritized, trackable backlog.

This file maps every step to Burp Suite and cross-references the `burp-suite`
skill at `.claude/skills/burp-suite`. In particular:

- Building the site map, defining scope, and crawling: `.claude/skills/burp-suite/references/02-proxy-and-target.md` (referred to below as **burp-ref-02**).
- Repeater/Intruder for confirmation: `.claude/skills/burp-suite/references/03-repeater-and-intruder.md`.
- Scanner/DAST: `.claude/skills/burp-suite/references/04-scanner-and-dast.md`.
- Auth/session/access-control (incl. **CSRF Testing**): `.claude/skills/burp-suite/references/05-auth-and-session-testing.md`.
- Extensions: `.claude/skills/burp-suite/references/06-extensions.md`.
- Collaborator + **CSRF PoC generator** and other utilities: `.claude/skills/burp-suite/references/08-tools-and-utilities.md` (referred to below as **burp-ref-08**).

For the *full* class-by-class methodology behind the classes modeled here, cross-
reference the sibling methodology files in this skill — in particular
`references/05-authentication-session-jwt.md` (login/registration abuse, **CSRF on
account actions**, session/JWT) and `references/07-xss-and-client-side.md`
(client-side + **CSRF cross-reference**). This file *models and prioritizes* the
surface; those files *test* it.

---

## Rules of Engagement and Scope Discipline

Before mapping, lock down the boundaries. Attack-surface mapping is where you are
most tempted to wander into out-of-scope assets, so the guardrails go first.

### Pre-flight checklist

| Item | Why it matters | Where to record it |
|---|---|---|
| In-scope domains/hosts/IP ranges | Everything you touch must be listed | Burp **Target > Scope** (burp-ref-02, "Scope") |
| Out-of-scope assets (SSO providers, payment processors, marketing sites, third-party APIs) | Testing these can be illegal even inside a program | Burp scope *exclude* rules + a written note |
| Allowed test accounts | You need 2+ accounts per role for access-control testing | Credential vault / notes |
| Rate limits & throttling rules | Automated tooling can trip DoS clauses | Burp **Resource pool** throttle; Scanner concurrency |
| Prohibited techniques | Usually: DoS, social engineering, physical, spam, data exfiltration | RoE document |
| PII / data-handling rules | Never exfiltrate or retain real user data | RoE document |
| Disclosure timeline & contact | For when you actually find something | Program page |

### Non-negotiable operating rules

- **Set Burp scope first**, then enable *"Show only in-scope items"* and configure the
  proxy to drop out-of-scope traffic, so a stray click on a third-party link never
  generates traffic you have to explain. See burp-ref-02, "Scope" and
  *"Show/log only in-scope items."*
- **Confirm, don't exploit.** For every candidate finding, use the *minimal
  proof-of-concept* that a triager will accept. Read one record you are authorized
  to read; do not dump a table. Pop `alert(document.domain)` for XSS, not a
  keylogger. Prove `id=2` returns another user's object; do not enumerate all
  users.
- **Never exfiltrate or retain real user data.** If a PoC would return third-party
  PII, stop at the smallest evidence (e.g., a single field, redacted in your
  report) and note that fuller impact is *demonstrable but withheld*.
- **Throttle everything.** Content discovery, Intruder, and Scanner all get
  Burp resource-pool limits. A "map the site" job must not become a load test.
- **No destructive payloads.** Where a payload class can destroy data (SQLi
  `DROP`/`DELETE`/stacked writes, mass-assignment on delete flags, blind
  command injection), use only the read-only / time-based / boolean confirmation
  form shown in this file and in the class-specific references.

---

## Step 1 — Passive Recon Before You Touch the App

Start with what you can learn without authenticated, state-changing interaction.
Much of this feeds directly into the site map.

### Enumerate the surface breadth

- **Subdomains** (only within scope): `subfinder`, `amass`, `crt.sh`
  certificate transparency. Wildcard scopes (`*.example.com`) mean subdomains are
  in play; a single host does not.
- **Historical URLs / endpoints:** `gau`, `waybackurls`, `katana`. These surface
  forgotten endpoints, old API versions, and parameters that no longer appear in
  the UI.
- **JavaScript analysis:** modern SPAs hide most of their API surface in JS
  bundles. Pull every script, then extract endpoints, parameter names, and
  hardcoded secrets with `LinkFinder`, `xnLinkFinder`, or the built-in
  discovery in Burp. Source maps (`.js.map`) often reveal the full route table.
- **Technology fingerprinting:** `whatweb`, Wappalyzer, response headers, cookie
  names (`connect.sid` → Express, `JSESSIONID` → Java, `csrftoken` → Django,
  `laravel_session` → Laravel). The stack narrows the vuln classes worth
  prioritizing.
- **Public exposure:** GitHub org/code search for leaked keys, `.git`/`.env`
  exposure, Google dorks, and any published API docs (Swagger/OpenAPI,
  GraphQL introspection, Postman collections).

### Feed it into Burp

Route your browser through Burp while you browse the app normally so the **Target
> Site map** populates passively (burp-ref-02, "Target > Site map" and "How the
Site map is built"). Import discovered URLs and JS-extracted endpoints so they
appear as greyed-out (unrequested) nodes you can systematically walk. Then run a
**login-aware crawl** for each auth state (burp-ref-02, "Login-aware
(authenticated) crawling").

**Official resources:**
- PortSwigger Web Security Academy — <https://portswigger.net/web-security>
- OWASP Web Security Testing Guide (WSTG), Information Gathering —
  <https://owasp.org/www-project-web-security-testing-guide/>
- OWASP Amass — <https://owasp.org/www-project-amass/>

---

## Step 2 — Cataloging Features and Endpoints

Now enumerate *what the application actually does*. The unit of work is the
**feature** (a user-facing capability) and the **endpoint** (an HTTP
request that implements part of it).

### Walk every feature deliberately

Click through the whole application as a normal user, with Burp proxying, and
exercise each feature to completion (not just loading the page — submit the form,
complete the flow). This produces real requests in HTTP history and the site map
rather than guesses. For each feature record:

- The **route(s)** it calls (method + path).
- The **parameters** (query, body, headers, cookies, path segments, JSON keys).
- The **content type** (form-encoded, JSON, multipart, GraphQL, XML).
- Whether it **reads** or **changes state**.
- Which **auth state / role** can reach it.

### Endpoint inventory table

Maintain a living inventory. A minimal schema:

| Feature | Method | Path | Params | Auth state | State-changing? | Notes |
|---|---|---|---|---|---|---|
| Login | POST | `/api/auth/login` | `email`, `password` | anon | yes (session) | rate limit? lockout? |
| Register | POST | `/api/auth/register` | `email`, `password`, `role?` | anon | yes | mass-assignment on `role`? |
| Password reset | POST | `/api/auth/reset` | `email`, `token` | anon | yes | token entropy/expiry |
| View profile | GET | `/api/users/{id}` | `id` | user | no | IDOR candidate |
| Update profile | PATCH | `/api/users/{id}` | `id`, `email`, `role?` | user | yes | IDOR + mass-assignment |
| Upload avatar | POST | `/api/users/{id}/avatar` | file | user | yes | file-type / SSRF / path |
| Admin: list users | GET | `/admin/users` | — | admin | no | forced browsing target |

### Reach the hidden surface (content discovery)

The UI only shows sanctioned paths. Discover the rest:

- **Burp content discovery** (Professional): right-click a node → *Engagement
  tools > Discover content* (burp-ref-02, "Content discovery"). It combines
  wordlist guessing with learned naming conventions from the site.
- **Wordlist fuzzing:** `ffuf` / `feroxbuster` with SecLists
  (`raft-*`, `api/`, backup extensions). Always throttle and stay in scope:

```bash
# Directory/endpoint discovery — authorized target, low concurrency, in-scope only
ffuf -u https://TARGET/FUZZ \
     -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt \
     -mc 200,204,301,302,307,401,403 \
     -rate 20 -t 5
```

- **API-spec mining:** request `/swagger.json`, `/openapi.json`,
  `/api-docs`, `/.well-known/`; for GraphQL, test whether introspection is
  enabled (see Step 6). A spec is a complete endpoint map handed to you.
- **Parameter discovery:** `Param Miner` (Burp BApp — burp-ref-06) and `arjun`
  find unlinked parameters that back-end code still reads (a classic source of
  hidden IDOR, mass-assignment, and cache-poisoning bugs).

**Official resource:** WSTG "Enumerate Applications on Webserver" and "Map
Application Architecture" — <https://owasp.org/www-project-web-security-testing-guide/>

---

## Step 3 — Modeling Auth States, Roles, and Tenancy

Access-control bugs are consistently among the highest-value findings, and you
cannot find them without an explicit model of *who is who*.

### Auth states to enumerate

At minimum:

1. **Anonymous** (no session).
2. **Authenticated low-privilege user** (standard account).
3. **Second low-privilege user** (a *different* account, same role — required to
   prove horizontal IDOR).
4. **Elevated / admin user** (if in scope and provided).
5. **Cross-tenant user** (a user in a *different* organization/workspace, for
   multi-tenant apps).

Provision at least two accounts per role. Horizontal access-control bugs are only
provable when you have a second same-role victim object you are authorized to
use.

### Roles, permissions, and tenancy matrix

Build a matrix of sensitive actions × roles, and record the *expected* answer so
you can spot the *actual* deviation:

| Action | Anon | User A | User B | Admin | Cross-tenant |
|---|---|---|---|---|---|
| Read own profile | ✗ | ✓ | ✓ | ✓ | n/a |
| Read *other's* profile | ✗ | ✗ (expect) | ✗ (expect) | ✓ | ✗ (expect) |
| Change *other's* role | ✗ | ✗ | ✗ | ✓ | ✗ |
| Access `/admin/*` | ✗ | ✗ | ✗ | ✓ | ✗ |
| Read other tenant's data | ✗ | ✗ | ✗ | ✗ (usually) | ✗ |

Any cell where the *actual* behavior is more permissive than *expected* is a
finding.

### Capture the states in Burp

- Give each account its own Burp session/profile, or use **session-handling
  rules + macros** to keep each state logged in (burp-ref-05).
- The **Autorize** and **Auth Analyzer** extensions (burp-ref-06) automate the
  core access-control test: replay each request with User B's session (or no
  session) and flag where the response is still authorized. This is the fastest
  way to sweep the whole site map for IDOR/BOLA and missing function-level auth.
- Cross-reference the auth methodology in burp-ref-05 ("Access control (IDOR)"
  sections) for the confirmation workflow.

### Safe IDOR confirmation

Non-destructive, minimal-PoC form: take a request that returns *your* object,
swap the identifier to a neighboring value you are authorized to test against
(your second account's object), and confirm you receive its data.

```http
GET /api/users/1002/orders HTTP/1.1
Host: TARGET
Cookie: session=<USER_A_SESSION>
```

If User A's session returns User B's orders, you have horizontal IDOR. Stop at a
single confirming record — do **not** iterate the ID range to harvest data.
Redact any third-party PII in the report.

**Official resource:** Web Security Academy — Access control vulnerabilities —
<https://portswigger.net/web-security/access-control>

---

## Step 4 — State-Changing vs Read-Only Actions

Classifying every request as read-only or state-changing drives both *risk* and
*test safety*.

### Why the distinction matters

- **State-changing requests** (POST/PUT/PATCH/DELETE, and any GET with
  side-effects) are the targets for CSRF, mass-assignment, race conditions,
  and request-smuggling impact. They are also the ones where a careless payload
  can destroy data — so they get the safe-confirmation treatment.
- **Read-only requests** are the natural home for IDOR/BOLA, information
  disclosure, SSRF-via-URL-params, and injection into query strings.

### How to classify

Walk the site map and tag each node. In Burp, use **comments/highlights** on
HTTP history and site-map entries (burp-ref-02, "Highlighting, notes, and
comments") and the **Organizer** (burp-ref-02, "Organizer") to bucket requests.
A **Bambda** filter can auto-highlight all mutating methods (burp-ref-02,
"Bambdas").

Beware GET requests that change state (e.g., `/account/delete?id=5`) — these are
both a design smell and prime CSRF targets, because a state-changing GET can be
triggered by a plain `<img>`/link with no scripting and no token round-trip. Flag
every one.

**CSRF is a first-class class for this target.** A login / registration / account-
management app is exactly where CSRF on `change-email`, `change-password`,
`delete-account`, and role/MFA changes turns into full account takeover. Model it
here as part of classifying state-changing actions; run the actual token-
presence / token-removal / method-downgrade / SameSite tests and generate the PoC
using the CSRF methodology in `references/05-authentication-session-jwt.md`
("CSRF on account actions") and `references/07-xss-and-client-side.md`, with the
tool workflow in burp-ref-05 ("CSRF Testing") and the **CSRF PoC generator** in
burp-ref-08. The non-destructive confirmation forms are: (1) the request succeeds
with the anti-CSRF token *removed* or *replaced with another user's/a mangled*
token; (2) a state-changing `POST` still succeeds when *downgraded to GET*;
(3) the cookie relies on `SameSite` alone (no per-request token). Confirm on a
*reversible* action or a throwaway account you created — never on a real user's
`delete-account`.

### Safe testing of state-changing actions

- Prefer confirmation that is idempotent or reversible (toggle a setting and
  toggle it back).
- For destructive endpoints, confirm *reachability and missing controls* without
  executing the destruction where possible: e.g., show that a CSRF token is
  absent / not validated by replaying with a mangled token, rather than actually
  deleting the resource. If you must trigger it, use a throwaway resource you
  created.

---

## Step 5 — Trust Boundaries and Sensitive Functions

A **trust boundary** is any point where data or control passes between zones of
differing trust: browser → server, one microservice → another, app → database,
app → third-party API, unauthenticated → authenticated, user → admin, tenant →
tenant. Bugs cluster at these boundaries.

### Sensitive functions to enumerate and prioritize

For each, note the boundary it crosses and the vuln classes it invites:

| Sensitive function | Trust boundary | Priority vuln classes |
|---|---|---|
| **Login** | anon → authenticated | credential stuffing controls, user enumeration, rate-limit/lockout, SQLi, 2FA bypass |
| **Register** | anon → authenticated | mass-assignment (`role`/`isAdmin`/`emailVerified`), email-verification bypass, email normalization/canonicalization duplicate bypass, registration race, weak password policy, self-service to privileged role, user enumeration |
| **Password reset** | anon → account takeover | token entropy/predictability, token leakage (Host header, referrer), no expiry, response manipulation |
| **Change email / change password** | user → account takeover | **CSRF** (change without token), change-password **without current password**, missing re-auth, IDOR on the target account, email-change → takeover |
| **Account deletion** | user → account destruction | **CSRF** (state-changing GET/no token), missing re-auth, IDOR (delete another account) — confirm on a throwaway account only |
| **MFA / passkey (WebAuthn) enrollment & login** | user → auth-factor trust | enroll/remove a factor without re-auth or **CSRF** on enrollment, missing binding of credential to the account, 2FA-skip on a parallel flow, recovery-code weakness |
| **SSO / SAML / OIDC assertion** | IdP → app trust | assertion signature not verified / `SignatureValue` stripping, audience/recipient confusion, `NameID`/email spoofing (account link takeover), replay of a captured assertion, XXE in the SAML XML parser (see burp-ref, file 08) |
| **Profile / account update** | user → user data | IDOR, mass-assignment, stored XSS, **CSRF**, email-change → takeover |
| **Payments / checkout** | user → money | price/quantity tampering, currency confusion, race conditions, IDOR on orders, **CSRF** on the confirm step |
| **File upload** | user → server/storage | unrestricted file type, SSRF via URL fetch, path traversal, XXE (if XML), stored XSS via filename/SVG |
| **Admin panel** | user → admin | forced browsing, missing function-level auth, privilege escalation, **CSRF** on admin actions |
| **Import / export** | user → parser/serializer | XXE, CSV/formula injection, zip-slip, SSRF, deserialization |
| **Search / reporting** | user → datastore | SQLi/NoSQLi, injection, IDOR via filters |
| **Webhooks / integrations** | app → external | SSRF, secret leakage, request forgery |

> **Account-management CSRF, consolidated.** For this target the highest-value
> CSRF chains are `change-email` and `change-password` (→ takeover) and
> `delete-account` (→ destruction). Model each here; test with the CSRF
> methodology in `references/05-authentication-session-jwt.md` (token
> presence/validation, token removal, method downgrade, SameSite reliance) and
> generate the PoC with the burp-ref-08 **CSRF PoC generator**. WebAuthn/passkey
> and SAML/OIDC assertion testing are account-management surface too — the deeper
> workflow lives in `references/05-authentication-session-jwt.md` and
> `references/09-api-and-graphql.md` (OAuth/OIDC); SAML XML-parser XXE is in
> `references/08-server-side-vulns.md`.

### Map boundaries in Burp

Use the site map tree and Organizer to group requests by the boundary they cross,
and add a comment naming the boundary. This becomes the skeleton of your test
plan: each sensitive function is one or more backlog items in Step 8.

**Official resources:**
- Web Security Academy — CSRF <https://portswigger.net/web-security/csrf>
- OWASP CSRF Prevention Cheat Sheet (token + SameSite guidance) —
  <https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html>
- Web Security Academy — SSRF <https://portswigger.net/web-security/ssrf>
- Web Security Academy — File upload <https://portswigger.net/web-security/file-upload>
- Web Security Academy — XXE <https://portswigger.net/web-security/xxe>
- Web Security Academy — OAuth <https://portswigger.net/web-security/oauth>

---

## Step 6 — Data-Flow Tracing: Source to Sink

The core analytic skill of attack-surface mapping is tracing **where user input
(a source) reaches a dangerous operation (a sink).** Every injection-class bug is
a source-to-sink path with insufficient sanitization in between.

### Sources (where attacker-controlled data enters)

- URL path segments and query parameters
- Request body: form fields, JSON keys, XML nodes, multipart parts, filenames
- HTTP headers: `Host`, `Referer`, `User-Agent`, `X-Forwarded-For`,
  `Content-Type`, custom `X-*` headers
- Cookies
- WebSocket messages
- Imported files and their contents
- Data reflected from *another* user (stored/second-order paths)

### Sinks (where it becomes dangerous) and the class it implies

| Sink | Vulnerability class | Safe confirmation signal |
|---|---|---|
| HTML/JS response context | XSS (reflected/stored/DOM) | `alert(document.domain)` fires in scope |
| SQL query | SQL injection | boolean/time-based differential (no data destruction) |
| NoSQL query | NoSQL injection | operator-based auth bypass / boolean differential |
| OS command | Command injection | benign time delay or DNS callback (Collaborator) |
| URL fetched server-side | SSRF | callback to your Collaborator host |
| File path | Path traversal / LFI | read a known-benign file you're authorized to (e.g., app-owned marker) |
| Template engine | SSTI | arithmetic marker (`{{7*7}}` → `49`) |
| Deserializer | Insecure deserialization | benign gadget / detection payload only |
| XML parser | XXE | out-of-band callback (no local file exfiltration of real data) |
| Redirect target | Open redirect | redirect to a benign external host you control |
| LDAP query | LDAP injection | boolean differential |
| Object mapper | Mass assignment | unexpected field accepted (e.g., `role`, `emailVerified`) |
| State-changing action handler (no anti-CSRF binding) | CSRF / state-changing GET | action succeeds when the anti-CSRF token is *removed* or *replaced*, when a `POST` is *downgraded to GET*, or when the app relies on `SameSite` alone — confirm on a reversible action / throwaway account |

> **Modeling note — CSRF is an *action* class, not an input sink.** The rest of
> this table maps *attacker input* to a dangerous *sink*. CSRF (and its close
> relative, the state-changing GET) is different: the vulnerability is that a
> *state-changing request itself* can be forged from another origin because it is
> not bound to an unpredictable, per-request secret. So when tracing surface,
> model **every state-changing request** (identified in Step 4) as a CSRF
> candidate, alongside the input→sink tracing above. Test and generate the PoC
> with `references/05-authentication-session-jwt.md` ("CSRF on account actions"),
> `references/07-xss-and-client-side.md`, burp-ref-05 ("CSRF Testing"), and the
> burp-ref-08 **CSRF PoC generator**; see the OWASP CSRF Prevention Cheat Sheet
> (linked in Step 5) for the token/`SameSite` expectations.

### Tracing methodology

1. For each parameter in your inventory (Step 2), identify **where its value
   appears** in the response and **what it seems to control** server-side.
2. Send a **canary** — a unique, harmless marker string — and search for it in
   the response, in other pages (stored/second-order), and in out-of-band
   channels via **Burp Collaborator** (burp-ref-04 / burp-ref-08).
3. Note the **reflection context** (HTML body, attribute, JS string, URL, header,
   SQL error, template) — the context dictates the payload and the class.
4. Confirm with the **minimal, safe** payload for that context.

### Confirmation examples (safe forms only)

Reflection point discovery with a canary:

```http
GET /search?q=zzq7canary9 HTTP/1.1
Host: TARGET
```

Then search HTTP history / the response for `zzq7canary9`. Reflected in HTML →
XSS candidate; appears in a SQL error → SQLi candidate; echoed into a redirect
`Location` → open-redirect candidate.

XSS — proof only, no data theft:

```
"><img src=x onerror=alert(document.domain)>
```

SQLi — non-destructive boolean/time confirmation (never `DROP`/`DELETE`/stacked
writes):

```
' AND (SELECT 1)=1 --      -> page behaves "true"
' AND (SELECT 1)=2 --      -> page behaves "false"
```

```
'||pg_sleep(5)--           -> ~5s delay confirms injection (read-only)
```

SSTI — arithmetic marker, no RCE payload needed to confirm:

```
{{7*7}}    -> renders 49
${7*7}     -> renders 49
```

SSRF — Collaborator callback (never target internal metadata you're not
authorized to reach; a callback to *your* Collaborator host is sufficient proof):

```http
POST /api/fetch HTTP/1.1
Host: TARGET
Content-Type: application/json

{"url":"https://<your-collaborator-subdomain>"}
```

Path traversal — read a benign, authorized marker rather than sensitive files:

```
GET /download?file=../../../../etc/hostname
```

Use `../etc/hostname` (or an app-owned known file) as the low-sensitivity proof;
do not read `/etc/shadow`, credentials, or other users' files. Note deeper impact
as demonstrable-but-withheld.

### GraphQL and API-specific sources

- Test **introspection**: if enabled, the full schema *is* the attack-surface map.

```json
{"query":"{__schema{types{name fields{name}}}}"}
```

- Look for over-fetching, missing object-level auth (BOLA), and batching/aliasing
  that bypasses rate limits.
- Use `InQL` (Burp BApp — burp-ref-06) to pull the schema into the site map.

### Where Burp does the heavy lifting

- **Collaborator** for all out-of-band detection (SSRF, blind XSS, blind SQLi,
  XXE) — burp-ref-08.
- **Scanner/DAST** to sweep parameters for injection classes automatically, then
  **manually verify** every reported issue in **Repeater** (burp-ref-03,
  burp-ref-04). Never report a raw scanner hit without manual confirmation.
- **Intruder** to fuzz a single parameter across payload lists while you watch for
  differential responses (burp-ref-03) — throttled per RoE.

**Official resource:** Web Security Academy — full topic list —
<https://portswigger.net/web-security/all-topics>

---

## Step 7 — Threat-Led Prioritization (Highest Impact First)

You will never test everything. Prioritize so the first hours cover the bugs that
matter most.

### Prioritize by impact × likelihood × reward

- **Impact:** account takeover, auth bypass, RCE, SSRF into internal network, and
  access to other tenants' data top the list. Reflected XSS on an unauthenticated
  page ranks lower than stored XSS in an admin view.
- **Likelihood:** favor **likely-vulnerable patterns** — custom auth/reset flows,
  hand-rolled access control, numeric object IDs, file uploads, request URLs
  taken from user input, recently shipped features, and anything on a
  non-standard/undocumented endpoint.
- **Reward/scope:** if the program pays more for a given asset or class, weight
  accordingly, while staying within RoE.

### Signal patterns that predict bugs

| Observation | Likely bug to test first |
|---|---|
| Sequential numeric IDs in URLs/bodies | IDOR / BOLA |
| `role`, `isAdmin`, `verified` fields visible in any response | Mass assignment / privilege escalation |
| Custom (non-framework) password-reset flow | Token predictability / account takeover |
| `url=`, `redirect=`, `next=`, `dest=`, `callback=` params | SSRF / open redirect |
| Server fetches a user-supplied URL | SSRF |
| File upload with client-side-only validation | Unrestricted upload / stored XSS / SSRF |
| Reflected input in HTML without encoding | XSS |
| Verbose stack traces / SQL errors | Injection + info disclosure |
| Multiple tenants share an API with tenant ID in body | Cross-tenant BOLA |
| State-changing request (`change-email`/`password`/`delete`) with no per-request token, or a state-changing GET | CSRF → account takeover / destruction |
| `emailVerified`/`isVerified`/`role` accepted or echoed at registration | Email-verification bypass / self-service privilege escalation |
| Same email accepted with `+tag`, dots, unicode, or different case | Email canonicalization duplicate bypass / verification bypass |
| Old API version still reachable (`/v1/` next to `/v2/`) | Deprecated-endpoint bugs, missing fixes |

### Prioritization workflow

1. Pull your endpoint inventory (Step 2) and boundary/function map (Step 5).
2. Score each with a quick impact × likelihood rating (H/M/L each).
3. Sort High-impact/High-likelihood to the top of the backlog (Step 8).
4. Run Burp **Scanner** as a broad net in parallel, but drive *manual* effort by
   the ranked list, not by the scanner's queue.

**Official resource:** OWASP Risk Rating Methodology —
<https://owasp.org/www-community/OWASP_Risk_Rating_Methodology>

---

## Step 8 — Building the Test-Case Backlog / Coverage Tracker

The output of attack-surface mapping is a **coverage tracker**: a backlog that
records every candidate test, its status, and its result, so nothing is missed
and progress is visible. Cross-reference burp-ref-02, "Organizer" and "Target >
Site map."

### Use Burp Organizer as the tracker

Burp's **Organizer** (Professional; burp-ref-02, "Organizer") is purpose-built for
this — it stores full request/response pairs with an editable **status** and
**notes**, independent of HTTP history clearing. Recommended usage:

1. As you walk features, right-click interesting requests → **Send to Organizer**.
2. Set a status per item (e.g., `To test`, `In progress`, `Confirmed`,
   `Not vulnerable`, `Reported`).
3. Add notes: the vuln class, the safe PoC, the expected vs actual behavior.
4. Use the site map's coverage (requested vs. unrequested/greyed nodes) to confirm
   you have exercised the whole surface (burp-ref-02, "Target > Site map").

### Backlog schema (mirror it outside Burp too)

Keep a parallel table (spreadsheet or notes) so the plan survives beyond one Burp
project file:

| ID | Endpoint | Vuln class | Auth state | Priority | Status | Safe PoC / evidence | Notes |
|---|---|---|---|---|---|---|---|
| TC-01 | `POST /api/auth/reset` | Token predictability | anon | High | To test | — | custom flow |
| TC-02 | `GET /api/users/{id}` | IDOR | user A vs B | High | Confirmed | `id=1002` returns B's data | 1-record proof, PII redacted |
| TC-03 | `POST /api/users/{id}/avatar` | Upload/SSRF | user | High | In progress | Collaborator pending | — |
| TC-04 | `GET /search?q=` | Reflected XSS | anon | Med | Not vuln | encoded correctly | — |

### Coverage tracking discipline

- **Every endpoint** from Step 2 gets at least one backlog row per applicable
  vuln class, or an explicit "N/A — reason."
- **Every auth state** (Step 3) is swept against state-changing and sensitive
  endpoints (use Autorize to make this systematic — burp-ref-06).
- **Every source** (Step 6) is traced to its sink or ruled out.
- Mark items `Confirmed` only after **manual** verification in Repeater.
- Re-run the coverage review before you close the engagement: any greyed-out
  site-map node or `To test` row is unfinished work.

### From tracker to report

When an item reaches `Confirmed`, capture the minimal reproducer directly from
Organizer/Repeater: the exact request, the safe PoC, the observed vs expected
response, and clear, non-destructive reproduction steps. Redact any third-party
data. This is the artifact the program's triage team needs — and keeping it in the
tracker from the start means the report is already three-quarters written.

**Official resources:**
- Web Security Academy (free labs for every class above) —
  <https://portswigger.net/web-security>
- OWASP Web Security Testing Guide —
  <https://owasp.org/www-project-web-security-testing-guide/>
- OWASP Top 10 —
  <https://owasp.org/www-project-top-ten/>
- OWASP API Security Top 10 —
  <https://owasp.org/www-project-api-security/>
