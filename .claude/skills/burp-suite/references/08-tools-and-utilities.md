# Decoder, Comparer, Sequencer & Other Utilities

> **Authorized-use note:** Every technique in this reference is intended for use against targets you are explicitly authorized to test and that fall within a signed scope of engagement. Burp's utilities generate live traffic (Collaborator interactions, Sequencer live capture, Content discovery brute-forcing) that can trigger account lockouts, rate limits, or alerts. Confirm scope, throttling, and rules of engagement before running any active tooling.

This reference covers Burp Suite's supporting tools and utilities — the ones outside the core Proxy / Intruder / Repeater workflow. Unless stated otherwise, features are described for **Burp Suite Professional 2024/2025**. Differences between **Community**, **Professional**, and **Enterprise (DAST)** editions are called out inline.

**Modern terminology used throughout:** *Crawl* and *Audit* (not "Spider"/"Scanner"), the *Montoya API* (not the legacy Extender API), and the *built-in Chromium browser* (Burp's embedded browser).

| Feature | Community | Professional | Enterprise / DAST |
|---|---|---|---|
| Decoder | Yes | Yes | N/A (headless) |
| Comparer | Yes | Yes | N/A |
| Sequencer | Yes | Yes | N/A |
| Collaborator client | Public server only | Yes (+ private server) | Yes |
| Clickbandit | No | Yes | N/A |
| CSRF PoC generator | No | Yes | N/A |
| Content discovery | No | Yes | N/A |
| DOM Invader | Yes (built-in browser) | Yes | N/A |
| Logger (all-tools) | Limited | Yes | N/A |
| Organizer | Yes | Yes | N/A |
| Inspector | Yes | Yes | N/A |
| Bambdas (filter/highlight) | Yes | Yes | N/A (desktop UI feature) |

**Related references:** custom scan detections (**BChecks**) and full extension authoring (**Bambdas**, **Montoya API**, **Burp AI**) live in `06-extensions.md`; the scanning engine and issue triage live in `04-scanner-and-dast.md`; JWT / CORS / GraphQL auth attacks live in `05-auth-and-session-testing.md`.

---

## Decoder

Decoder transforms data between encodings and computes hashes. It is a manual, offline workbench — nothing is sent over the network — which makes it safe to use freely during any engagement.

**Location:** Top-level **Decoder** tab. If hidden, enable it via **Settings > (Suite) > User interface** or the tab bar overflow menu (`...`).

### Interface

- **Upper pane:** raw input. Type or paste, or send data here from another tool via **right-click > Send to Decoder**.
- **Lower panes:** each transform you apply adds a new stacked pane, so you can chain operations (e.g. URL-decode, then Base64-decode).
- **Radio toggle (Text / Hex):** view/edit any pane as text or as a hex editor.
- Per-pane drop-downs:
  - **Decode as...** — URL, HTML, Base64, ASCII hex, Octal, Binary, Gzip.
  - **Encode as...** — URL, HTML, Base64, ASCII hex, Octal, Binary, Gzip.
  - **Hash...** — MD5, SHA, SHA-256, and other algorithms available in the JVM.
- **Smart decode** button — Burp inspects the data and recursively applies the decodings it believes were used (see below).

### Common transforms

| Task | Steps |
|---|---|
| URL-decode a parameter | Paste value > **Decode as > URL** |
| Base64-decode a token | Paste > **Decode as > Base64** (view result as Text or Hex) |
| Decode a JWT payload | Paste the middle segment (between the two dots) > **Decode as > Base64** (JWT uses base64url; see note below) |
| HTML-entity decode | Paste `&lt;script&gt;` > **Decode as > HTML** |
| Hex to ASCII | Paste hex > **Decode as > ASCII hex** |
| Decompress a gzip body | Send response body to Decoder > **Decode as > Gzip** |
| Build a URL-encoded XSS payload | Type payload > **Encode as > URL** |
| Hash a candidate password/token | Paste value > **Hash > SHA-256** > read result as Hex |

**Base64url / JWT note:** JWTs use *base64url* (with `-` and `_` instead of `+` and `/`, and no padding). Decoder's Base64 handles standard alphabets; if a decode looks wrong, first replace `-`→`+` and `_`→`/` and pad with `=` to a multiple of 4. For JWTs specifically, prefer the dedicated **JWT Editor** extension (BApp Store) or the Inspector, which decode base64url natively. Once you have decoded a token's header/payload here, take actual token attacks (`alg=none`, weak-secret cracking, RS256→HS256 algorithm confusion, and the `jwk`/`jku`/`kid` header-injection forgeries) to the JWT workflow in **`05-auth-and-session-testing.md` > "JWT Testing (JWT Editor extension)"** — Decoder is only for inspecting the encoded structure, not for forging or signing.

### Smart decode

Click **Smart decode** to have Burp auto-detect and unwind layered encodings. Highlighted colored blocks show which bytes were decoded from which scheme. This is the fastest way to reverse an unknown token, but verify the result — Smart decode can mis-guess on ambiguous inputs (e.g. a hex string that is also valid Base64).

### Practical use in a login/registration app

- **Password-reset / verification tokens** in emails or URLs are frequently Base64 or hex; decode them to reveal timestamps, user IDs, or predictable structure before handing off to Sequencer.
- **"Remember me" cookies** are often Base64-encoded structures — decode to inspect for user-controllable fields (IDOR / privilege escalation candidates).
- **Session/identity tokens that turn out to be JWTs** — decode the three segments here to read the `alg`, `kid`, `iss`, `aud`, and claim structure, then pivot to the JWT attacks in `05-auth-and-session-testing.md` (including `jwk` embedded-key and `jku` attacker-hosted-JWKS forgery).
- Decode `Set-Cookie` and CSRF field values to check whether they are opaque random tokens or encoded predictable data.

**Docs:** https://portswigger.net/burp/documentation/desktop/tools/decoder

---

## Comparer

Comparer performs a visual **diff** of two blocks of data, at word or byte granularity. It is the fastest way to spot the delta between two requests or, more often, two responses.

**Location:** Top-level **Comparer** tab.

### Workflow

1. Load two items. From anywhere (Proxy history, Repeater, Intruder attack results, Logger, site map), **right-click > Send to Comparer**. You can also **Paste** or **Load** from file directly in the Comparer tab.
2. Both items appear in the item list. Select one in the top list and one in the bottom list (Comparer auto-selects the two most recent).
3. Choose the comparison granularity at the bottom-right:
   - **Words** — diff by token; best for HTML/text where you care about content changes.
   - **Bytes** — diff by byte; best for binary or when whitespace/encoding matters.
4. A side-by-side view highlights **Modified**, **Deleted**, and **Added** regions with a color key. Toggle **Sync views** to scroll both panes together.

### High-value use cases for account apps

| Scenario | What to compare | What you're looking for |
|---|---|---|
| Username enumeration | Response to a login/reset with a valid vs. invalid username | Any content-length, wording, or timing difference that leaks account existence |
| Authorization / IDOR | Response for your own resource vs. another user's ID | Whether the app returns other users' data (added/modified regions) |
| Rate-limit / lockout logic | Response before vs. after N failed logins | Presence of a lockout message, header, or status change |
| Registration validation | Response to a taken vs. free email | Differential error messages |
| MFA bypass probing | Response with correct vs. omitted MFA field | Whether the protected content differs |

**Tip:** Intruder's attack table can be sorted by length to find outliers, then send the two candidate responses to Comparer to see exactly what changed. This is the canonical username-enumeration workflow.

**Docs:** https://portswigger.net/burp/documentation/desktop/tools/comparer

---

## Sequencer

Sequencer statistically analyzes the **randomness (entropy)** of a set of tokens. Use it to judge whether session cookies, CSRF tokens, password-reset tokens, or anti-automation nonces are unpredictable enough to resist guessing.

**Location:** Top-level **Sequencer** tab.

**Edition:** Present in Community and Professional.

### Two capture modes

1. **Live capture** — Sequencer repeatedly issues a request that produces a fresh token and harvests the token from each response. This is the primary mode.
2. **Manual load** — Paste or load a pre-collected list of tokens from a file (**Manual load** sub-tab). Use this when tokens come from email links or another channel Burp can't replay.

### Live capture workflow

1. Find a single request whose response issues the token you care about — for a session token, the login response's `Set-Cookie`; for a password-reset token, the "send reset link" response (or the resulting link).
2. **Right-click that request > Send to Sequencer** (from Proxy history, Repeater, etc.).
3. In the **Live capture** sub-tab, under **Token Location Within Response**, tell Sequencer where the token is:
   - **Cookie** — pick the cookie name from the drop-down.
   - **Form field** — pick a named hidden field (e.g. a CSRF token).
   - **Custom location** — define start/end delimiters or a regex to extract a token from anywhere in the response body/headers (use this for reset tokens embedded in JSON or HTML).
4. (Optional) **Live capture options:** set thread count and a request throttle. **Throttle aggressively on production and on anything with lockout/rate-limit logic.**
5. Click **Start live capture**. Burp fires requests and counts tokens in real time.
6. Once you have enough samples, analyze:
   - **Auto analyze** performs analysis periodically as tokens arrive.
   - Click **Analyze now** at any point. PortSwigger recommends **at least ~100 tokens for a preliminary result and ideally 20,000+** for a statistically reliable verdict. Below a few hundred, treat results as indicative only.

### Manual load workflow

1. Collect tokens externally (e.g. trigger 200 password resets in a test environment and scrape the tokens from the mailbox/API).
2. **Sequencer > Manual load** sub-tab > paste them (one per line) or **Load** from file.
3. Click **Analyze now**.

### Interpreting the results

Sequencer applies FIPS-style statistical tests and reports results at both the **character level** and the **bit level** — the bit level is what matters for security.

- **Overall result / Effective entropy:** the headline number, expressed in **bits at a given significance level** (default 1%). More bits = more unpredictable. As a rough guide:
  - Session tokens should have on the order of **100+ bits** of effective entropy to be considered strong.
  - **Under ~20–40 bits** is a serious finding — tokens may be brute-forceable or guessable.
- **Reliability of results:** Sequencer states how confident it is given the sample size. A low-entropy verdict on a tiny sample warrants collecting more before you report.
- **Per-bit / per-character breakdown:** charts show *which* bits carry entropy. A token can be long yet have most bits fixed or correlated (e.g. an encoded timestamp + counter), concentrating real randomness in a few bits. Look for:
  - Large runs of constant bits (structural padding, version prefixes).
  - Bits that fail the FIPS tests (correlation, monobit, poker, runs, long-runs).
- **Character-level analysis:** useful when the token is not evenly encoded (e.g. hex vs. base64) — but always defer to the bit-level entropy for the final judgment.

### When tokens are predictable

Signs a token is weak and worth deeper manual analysis:

- **Low effective entropy** relative to length (real randomness far below the token's bit-length).
- **Sequential or time-based structure** — decode candidates in Decoder; if you see an incrementing counter, a Unix timestamp, or a database row ID, the token is guessable regardless of length.
- **Failed FIPS tests** on many bits.
- **Short reset/verification tokens** (e.g. 6-digit numeric OTPs) — these have only ~20 bits max and rely entirely on rate limiting; report the combination of low entropy *and* any missing rate limit as a critical account-takeover path.

**Recommended remediation to cite:** use a cryptographically secure RNG (CSPRNG), ≥128 bits of entropy for session tokens, single-use time-limited reset tokens, and enforce strict rate limiting / lockout on token submission.

**Docs:** https://portswigger.net/burp/documentation/desktop/tools/sequencer
**Academy (related):** https://portswigger.net/web-security/authentication and https://portswigger.net/web-security/access-control

---

## Burp Collaborator (client)

Burp Collaborator detects **out-of-band (OOB)** interactions — cases where your payload causes the target to make a DNS, HTTP, or SMTP request to an external server you control. This is how you confirm blind vulnerabilities: blind SSRF, blind XXE, blind OS command injection, blind SQLi with OOB exfiltration, asynchronous stored XSS, and email/DNS-based issues.

**Edition:** Professional and Enterprise. (Community cannot use Collaborator.)

### How it works

Burp generates unique subdomains of a Collaborator server (default: the shared PortSwigger-hosted `oastify.com`). When any of these payload domains receives DNS/HTTP/SMTP traffic, the server records it, and your Burp client polls the server to retrieve the interaction, including the source IP, timestamp, protocol, and full request.

### Server options

- **Default public server** (`oastify.com`) — zero setup, works out of the box.
- **Private Collaborator server** — host your own (`burpsuite_pro ... ` server component) for engagements where interactions must not touch third-party infrastructure. Configure under **Settings > (Suite) > Network > Collaborator**. Set the server location, and (recommended) a valid TLS certificate and DNS.
- **Polling:** by default the client polls the same server; a private deployment can separate the polling location for restricted networks.

### Standalone Collaborator client

**Location:** **Burp menu (top-left) > Burp Collaborator client.**

Workflow:

1. Open the client dialog.
2. Set **Number to generate** and click **Copy to clipboard** — you get one or more unique payload hostnames like `abcd1234.oastify.com`.
3. Insert a payload into the target that would cause an OOB call, e.g.:
   ```
   http://abcd1234.oastify.com/         # SSRF test in a URL parameter
   ```
   ```xml
   <!-- Blind XXE OOB -->
   <!DOCTYPE foo [ <!ENTITY xxe SYSTEM "http://abcd1234.oastify.com/xxe"> ]>
   <foo>&xxe;</foo>
   ```
   ```
   ; nslookup abcd1234.oastify.com     # blind OS command injection
   ```
4. Set a **poll interval** (e.g. every 10–60 seconds) or click **Poll now**.
5. Interactions appear in the table with **Time**, **Type** (DNS/HTTP/SMTP), and **Source IP**. Select a row to see the raw request/query.

### Inline use (the common path)

You rarely need the standalone client. Instead:

- **Repeater / Intruder:** right-click in the request editor > **Insert Collaborator payload**. Burp injects a fresh payload domain and automatically correlates any resulting interactions.
- **Active Audit (Scanner):** Burp automatically uses Collaborator for OOB detection during audits; findings that relied on it are labeled accordingly.
- **Intruder:** use the **Collaborator payload type** to place a unique payload per request, then check the Collaborator client for hits mapped back to each request.

### Account-app relevance

- **SSRF via profile-image-URL or webhook fields** in account settings — insert a Collaborator payload and watch for a server-side fetch.
- **Password-reset host-header / link poisoning** — if the reset email's link uses a Host header you control, a Collaborator domain in the Host may show up when the victim (or the mail pipeline) resolves it.
- **JWT `jku` header injection** — host a JWKS document on a Collaborator subdomain and set the token's `jku` to it; a Collaborator hit confirms the server fetched your key (see the `jku` workflow in `05-auth-and-session-testing.md`).
- **Email OOB** — SMTP interactions can confirm email-injection issues in registration flows.

**Docs:** https://portswigger.net/burp/documentation/collaborator
**Academy:** https://portswigger.net/web-security/ssrf and https://portswigger.net/web-security/xxe

---

## Clickbandit (clickjacking PoC generator)

Clickbandit records a real click sequence on the target and generates a working **clickjacking** proof-of-concept HTML file that frames the target and overlays decoy UI.

**Edition:** Professional.

**Location:** **Burp menu (top-left) > Burp Clickbandit.**

### Workflow

1. Open Clickbandit and click **Start**. Burp copies a JavaScript snippet to your clipboard.
2. In the **built-in browser** (or any browser), open the target page you want to test, then open DevTools console, paste the script, and run it. Clickbandit overlays a recording toolbar.
3. Interact with the page as a victim would (click the buttons/links that perform the sensitive action — e.g. "Delete account", "Change email").
4. Click **Finish**. Clickbandit switches to a preview showing your click overlay on top of the framed site.
5. Adjust opacity to design the decoy, then click **Save** to export a self-contained **PoC HTML** file.

### Interpreting the result

- If the PoC successfully frames the page and your overlaid clicks reach the underlying controls, the target is **missing framebusting defenses** — no `X-Frame-Options: DENY/SAMEORIGIN` and no restrictive `Content-Security-Policy: frame-ancestors`.
- For an account app, prioritize clickjacking on **state-changing, unauthenticated-CSRF-adjacent actions**: change email, change password, delete account, disable MFA, grant OAuth consent.

**Remediation to cite:** `Content-Security-Policy: frame-ancestors 'none'` (or an explicit allowlist) and/or `X-Frame-Options: DENY`.

**Docs:** https://portswigger.net/burp/documentation/desktop/tools/clickbandit
**Academy:** https://portswigger.net/web-security/clickjacking

---

## CSRF PoC generator

Generates a standalone HTML page that reproduces a request as a cross-site request, to test whether an endpoint is protected against CSRF.

**Edition:** Professional.

**Location:** Select a request anywhere (Proxy history, Repeater, site map) > **right-click > Engagement tools > Generate CSRF PoC.**

### Workflow

1. Right-click the target request (e.g. `POST /account/change-email`) > **Engagement tools > Generate CSRF PoC**.
2. Burp opens a dialog with the original request on the left and generated PoC HTML on the right.
3. **Options** (gear/Options button):
   - Auto-submit the form on load (`<script>document.forms[0].submit()</script>`).
   - Include an auto-submitting form vs. a fetch/XHR PoC (useful for JSON or `application/json` content types — note that a pure HTML form can only send a limited set of content types, so `fetch` may be required).
4. Click **Regenerate** after changing options, then **Copy HTML** or **Test in browser** (opens it in Burp's built-in browser while your session cookies are live).
5. If the action executes when you load the PoC while authenticated, the endpoint is **vulnerable to CSRF**.

### Notes for account apps

- The most important CSRF targets are **change email**, **change password**, **add/remove MFA**, **link social account**, and **delete account**.
- If the request carries an anti-CSRF token, test whether the token is actually validated: remove it, reuse another user's token, or supply an empty token, then regenerate the PoC. A "protected" form that still succeeds without a valid token is a real finding.
- Content-type matters: forms can only submit `application/x-www-form-urlencoded`, `multipart/form-data`, or `text/plain`. If the endpoint requires `application/json`, use the fetch-based PoC and check whether the server rejects the simple content type (which would mitigate the classic form-based CSRF).
- CSRF and **CORS** are complementary: CSRF is about forging *writes*, CORS misconfiguration is about stealing *reads*. When an account API relies on cookies, test both — the CORS reflected-`Origin` + `Access-Control-Allow-Credentials: true` workflow is in `05-auth-and-session-testing.md`.

**Docs:** https://portswigger.net/burp/documentation/desktop/tools/csrf-poc-generator
**Academy:** https://portswigger.net/web-security/csrf

---

## Content discovery (Pro)

Content discovery brute-forces and derives hidden files and directories, building out the site map beyond what crawling links reveals.

**Edition:** Professional only.

**Location:** In the **site map** (Target tab), select a host or directory node > **right-click > Engagement tools > Discover content.**

### Workflow

1. Right-click the starting directory (scope it tightly — e.g. `https://target/`) > **Engagement tools > Discover content**.
2. In the discovery session window:
   - **Config tab:** choose the wordlists/name derivation (Burp's built-in lists, filename extensions to try, case handling, and whether to derive names from observed content).
   - Set **status filters** and depth.
3. Click **Session is not running > (toggle to) Session is running** to start.
4. Watch the **Site map** sub-tab within the session fill with discovered paths, and the **Discovered items** counter climb. Results are also merged into the main Target site map.
5. Stop the session when the discovery rate flatlines.

### Account-app relevance

- Look for **admin panels, backup files, `/api/` versions, `.git`, staging endpoints, old registration/reset flows, and debug routes** that expose account functionality.
- Combine with Logger and Target > Site map to confirm which discovered endpoints are unauthenticated.

**Throttling caution:** content discovery is high-volume brute force. Keep it in scope, throttle it, and coordinate with the client to avoid WAF blocks or noise.

**Docs:** https://portswigger.net/burp/documentation/desktop/tools/engagement-tools/discover-content

---

## DOM Invader (client-side vulnerability hunting)

DOM Invader is a browser extension pre-installed in Burp's **built-in Chromium browser**. It instruments the DOM to find **DOM-based XSS**, **client-side prototype pollution**, and related client-side sink issues that are extremely hard to spot manually.

**Edition:** Available in Community and Professional (it runs in the embedded browser).

**Location:** Open Burp's browser (**Proxy > Intercept > Open browser**), then open the **DOM Invader** tab in that browser's DevTools, or click the DOM Invader extension icon. Enable it with the toggle.

### DOM XSS hunting

1. In DOM Invader settings, ensure **DOM Invader is on** and set the **canary** (a unique string DOM Invader injects into sources like `location`, `postMessage`, cookies, etc.). Default canary is fine.
2. Browse the target in the built-in browser. DOM Invader auto-injects the canary into every source it controls.
3. Open the **DOM Invader** DevTools tab. When the canary flows into a dangerous **sink** (e.g. `innerHTML`, `eval`, `document.write`, `setTimeout`, jQuery `$()`), it appears in the results with the full **source → sink** stack trace.
4. Click **Exploit** next to a finding — DOM Invader attempts to auto-generate a working XSS payload and inject it, confirming exploitability.
5. Additional toggles:
   - **postMessage interception** — logs and lets you replay `postMessage` calls to find message-handler DOM XSS.
   - **Inject canary into all sources** and **Redirection**/**Attack support** helpers.

### Prototype pollution hunting

1. In DOM Invader settings, enable **Prototype pollution**. Choose scanning of **the URL, and/or JSON via `fetch`/`XHR`**, as needed.
2. Browse the target. DOM Invader tests query-string and JSON inputs for pollution vectors like `__proto__[foo]=bar`, `constructor[prototype][foo]=bar`.
3. Confirmed sources appear in the **Prototype pollution** panel. Click **Scan for gadgets** — DOM Invader searches loaded scripts for gadget properties that turn pollution into DOM XSS or other impact, and can build an end-to-end PoC.

### Account-app relevance

- Login/registration SPAs commonly render user-controlled data (e.g. `returnUrl`, `next`, profile fields) via client-side templating — prime DOM XSS territory.
- OAuth/OIDC flows pass tokens and redirect URLs through `location`/`postMessage`; use the postMessage interceptor to probe handlers.

**Docs:** https://portswigger.net/burp/documentation/desktop/tools/dom-invader
**Academy:** https://portswigger.net/web-security/dom-based and https://portswigger.net/web-security/prototype-pollution

---

## Logger (all-tools logging) and exporting

Logger records **every HTTP request/response that passes through any Burp tool** (Proxy, Repeater, Intruder, Scanner/Audit, Collaborator polling, extensions) in one unified, filterable table. It replaces the need to hunt across separate tool histories.

**Location:** Top-level **Logger** tab. (Formerly shipped as the "Logger++" BApp; the built-in Logger is now native.)

**Edition:** Native Logger is in Professional; Community has a more limited view.

### Using Logger

1. Open the **Logger** tab — logging is on by default for all tools.
2. **Columns:** tool of origin, method, URL, status, length, MIME type, response time, TLS, notes. Right-click the header to add/remove columns (add **Cookies**, **Comment**, **Response time** for auth testing).
3. **Filter bar:** filter by tool, status code, host/scope, MIME, search term, or a custom expression. Restrict to **in-scope only** to cut noise.
4. **View filter / search** lets you regex across request+response bodies — useful to find every place a token, email, or session ID appears.
5. Select a row to see the full request/response in the editor below; **right-click > Send to Repeater/Intruder/Comparer/Organizer** to pivot.

### Bambda filters and highlights in Logger (Burp 2023.10+)

Logger's filter bar accepts a **Bambda** — a tiny Java snippet Burp compiles and runs against the rows already captured (it generates no new traffic, so it is safe to iterate on freely). Click the filter bar's **`{ }` / Bambda** toggle, paste a snippet, and **Apply**. A snippet that returns a `boolean` filters the table; one that sets a highlight colours matching rows. This is the fastest way to carve auth traffic out of a busy Logger table.

**Filter Logger to requests carrying the session cookie:**
```java
return requestResponse.request().hasHeader("Cookie")
    && requestResponse.request().headerValue("Cookie").contains("SESSION=");
```

**Highlight state-changing requests that are missing an anti-CSRF token:**
```java
var req = requestResponse.request();
if (req.method().equals("POST")
        && !req.hasParameter("csrf", HttpParameterType.BODY)
        && !req.hasHeader("X-CSRF-Token")) {
    requestResponse.annotations().setHighlightColor(HighlightColor.RED);
}
return true;
```

The identical snippet mechanism works in **Proxy > HTTP history**, **Organizer**, and **Intruder** results. Save reusable snippets to the **Bambda library** (the editor's **Library** dropdown) to re-apply across tools and projects. Fuller Bambda coverage, more auth-triage recipes, and the community snippet library are in `06-extensions.md`; Proxy-history recipes are in `02-proxy-and-target.md`.

### Exporting

- **Right-click selected rows (or all) > Export** — or use the Logger export control — to save as **CSV** or a structured format for reporting/evidence.
- You can also **copy as curl** / **copy URL** from the right-click menu for including reproductions in a report.
- For full-project evidence, combine Logger exports with the **Organizer** (below) and the project file itself.

**Docs:** https://portswigger.net/burp/documentation/desktop/tools/logger
**Bambdas:** https://portswigger.net/burp/documentation/desktop/extend-burp/bambdas

---

## Organizer

Organizer is a workbench for **saving and tracking interesting requests** during an engagement — a staging area between "I found something" and "I've written it up."

**Location:** Top-level **Organizer** tab.

### Workflow

1. From anywhere, **right-click a request > Send to Organizer** (or select in Repeater/Logger/Proxy).
2. Each item is stored with its full request/response, a **timestamp**, **notes**, and a **status/color** you can set (e.g. To do / In progress / Done).
3. Add **annotations/notes** describing why the item matters (e.g. "reset token appears sequential — confirm with Sequencer").
4. Sort and filter by status/color to manage your testing queue. The filter bar also accepts a **Bambda** (see Logger, above) — e.g. to surface only the account-management endpoints or only items missing a CSRF token.
5. Re-send items to Repeater to continue testing, or use them as the source for report evidence.

Organizer is ideal for tracking the account-app checklist: one saved item per issue candidate (enumeration, CSRF on change-email, weak reset token, missing rate limit, etc.).

**Docs:** https://portswigger.net/burp/documentation/desktop/tools/organizer

---

## Inspector

The Inspector is a context-aware panel that **decomposes and edits** the currently selected request/response into structured components. It appears alongside the message editor in Proxy, Repeater, Intruder, and elsewhere.

**Location:** The **Inspector** panel to the right of any request/response editor (collapse/expand with the side toggle).

### What it shows and lets you edit

- **Request query parameters** — add/edit/delete without hand-editing the raw text.
- **Body parameters** — form fields, multipart parts.
- **Request cookies** — view and edit cookies sent.
- **Request/Response headers** — structured add/edit/delete.
- **Request attributes** — method, path, HTTP version.
- **Response cookies** — inspect `Set-Cookie` attributes (HttpOnly, Secure, SameSite) at a glance.
- **Decoded values** — the Inspector automatically decodes URL/Base64-encoded values inline, so you can read a token without a trip to Decoder, then edit and it re-encodes on the way out. For a value that turns out to be a JWT, decode it here to read the claims, then attack it with JWT Editor per `05-auth-and-session-testing.md`.

### Account-app relevance

- Quickly audit cookie security attributes on the login response (**Secure**, **HttpOnly**, **SameSite**) directly in the Response cookies section.
- Toggle individual parameters (drop the CSRF token, flip a `role` field) without breaking request formatting.

**Docs:** https://portswigger.net/burp/documentation/desktop/functions/inspector

---

## Keyboard shortcuts reference

Defaults for Burp on Windows/Linux (use **Cmd** in place of **Ctrl** on macOS). Defaults shift between Burp versions and OSes, so treat **Settings > User interface > Hotkeys** (a user setting) as the source of truth for your build; you can also customize any binding there.

| Action | Shortcut |
|---|---|
| Send to Repeater | `Ctrl+R` |
| Send to Intruder | `Ctrl+I` |
| Switch to Repeater tab | `Ctrl+Shift+R` |
| Switch to Intruder tab | `Ctrl+Shift+I` |
| Switch to Target tab | `Ctrl+Shift+T` |
| Switch to Proxy tab | `Ctrl+Shift+P` |
| Forward intercepted message (Proxy) | `Ctrl+F` |
| Toggle Proxy intercept on/off | `Ctrl+T` |
| Issue Repeater request / Go | `Ctrl+Space` (or `Ctrl+Enter`) |
| Repeater: go to next / previous tab | `Ctrl+Equals` / `Ctrl+Minus` |
| Cut / Copy / Paste | `Ctrl+X` / `Ctrl+C` / `Ctrl+V` |
| Undo / Redo (in editor) | `Ctrl+Z` / `Ctrl+Y` |
| Select all | `Ctrl+A` |
| Find within message editor | `Ctrl+F` (opens the in-editor search bar) |
| URL-encode selection (key characters) | `Ctrl+U` |
| URL-decode selection | `Ctrl+Shift+U` |
| Base64-encode selection | `Ctrl+B` |
| Base64-decode selection | `Ctrl+Shift+B` |
| Add `\` before metacharacters | `Ctrl+\` |
| Delete selection / whole line | `Ctrl+D` |
| Go to next/previous word | `Ctrl+Left` / `Ctrl+Right` |

**Note on find/search:** in the message editor, **`Ctrl+F`** opens the in-editor find bar (search within the current request/response). This is *not* `Ctrl+S`; earlier drafts of this reference listed `Ctrl+S`, which is incorrect. `Ctrl+Shift+R/I/T/P` are the tab-switch shortcuts (Repeater/Intruder/Target/Proxy) and are correct as listed. Because Burp's default bindings vary by version, verify anything you rely on under **Settings > User interface > Hotkeys**.

**In-editor encode/decode shortcuts** (`Ctrl+U`, `Ctrl+B`, etc.) are the fastest way to transform selected text inside Repeater/Intruder without opening Decoder.

**Docs:** https://portswigger.net/burp/documentation/desktop/settings/user-interface/hotkeys

---

## Useful project and user options

Burp separates **User settings** (apply to you across all projects) from **Project settings** (saved inside the current project file). Access both via **Settings** (the top-right gear, or **Burp menu > Settings**), with a User/Project toggle at the top.

### Project vs. user settings

| Setting type | Scope | Typical contents |
|---|---|---|
| **User settings** | Every project you open | Hotkeys, display/theme, default tool behavior, connected account, BApp preferences |
| **Project settings** | Only the current project file | Target scope, session-handling rules, macros, upstream proxy, TLS/client certs, task defaults |

### High-value settings for an account-app engagement

- **Target > Scope:** define scope precisely (advanced scope control with regex/host lists). Then enable **"Suite scope"** so Proxy/Logger/crawl/audit ignore out-of-scope noise. Right-click a host in the site map > **Add to scope** as a shortcut.
- **Project > Sessions > Session handling rules & Macros:** automate re-login and CSRF-token fetching so Repeater/Intruder/Audit stay authenticated. Create a **macro** that logs in / grabs a fresh CSRF token, then a **session-handling rule** that runs it when a request looks logged-out. Essential for testing anything behind auth.
- **Project > Sessions > Cookie jar:** control which tools share cookies; keep Proxy and Repeater in sync so manual testing uses the live session.
- **Network > Connections > Upstream proxy servers / SOCKS proxy:** route through a client-required proxy or VPN chain.
- **Network > TLS > Client certificates:** load a client cert for mTLS-protected admin/login endpoints.
- **Network > Collaborator:** point at a private Collaborator server (see above).
- **Tasks / Resource pool:** create a throttled resource pool (limit concurrent requests, add delay) and assign audits/intruder to it — critical when the target has lockout or rate limiting.
- **Proxy > Match and replace:** auto-rewrite headers (e.g. inject a testing header, strip a caching header, swap a User-Agent).
- **Proxy > Intercept > Response interception rules** and **Settings > Proxy > HTTP match/replace** for on-the-fly manipulation.
- **User interface > Display > Theme:** dark/light and font sizing.
- **Save/restore:** use a **persistent project file** (`.burp`) rather than a temporary project so history, Organizer items, and settings survive restarts — important for multi-day engagements and evidence integrity.

**Docs:** https://portswigger.net/burp/documentation/desktop/settings
**Scope:** https://portswigger.net/burp/documentation/desktop/settings/project/scope
**Session handling:** https://portswigger.net/burp/documentation/desktop/settings/sessions

---

## Extending and automating these utilities (Montoya API, BChecks, Bambdas, Burp AI)

The tools above cover the built-in manual workbench. When you need to teach Burp new behavior, reach for the lightest option first — full details are in `06-extensions.md`:

- **Bambdas** (Burp 2023.10+) — tiny Java snippets that **filter, highlight, or transform data already in Burp** (Proxy history, Logger, Organizer, Intruder). No build, no traffic. Use them for triage — e.g. auto-highlight every request carrying the session cookie or missing an anti-CSRF token (recipes above and in `06-extensions.md`).
- **BChecks** (Burp 2023.8+) — custom passive/active **scanner checks** in PortSwigger's declarative DSL, with **no Java and no build**. This is the modern way to add an app-specific detection to Crawl/Audit — e.g. flag a weak reset-token pattern, a missing `HttpOnly` flag, or a verbose error message. Authoring lives in `06-extensions.md`; the scanning engine and triage in `04-scanner-and-dast.md`. Docs: https://portswigger.net/burp/documentation/desktop/tools/bchecks · Library: https://github.com/PortSwigger/BChecks
- **Montoya API** — the current, supported extension API (the legacy Extender API is deprecated). Full extensions in Java/Kotlin can drive Decoder-style transforms, register custom `ScanCheck`s, manipulate Collaborator interactions, add context-menu actions and editor tabs, and script session handling. Build against `montoya-api`, load via **Extensions > Installed > Add**, and publish to the **BApp Store**. Reach for Montoya only when a Bambda/BCheck cannot express what you need.
- **Burp AI** (Professional, 2024/2025; requires Burp AI enabled + AI credits) — built-in **Shadow Repeater** (AI-driven variation of your manual Repeater requests) and **Explore Issue** (AI-assisted expansion of a scan finding), plus the **Montoya AI API** (`api.ai()`) for calling Burp's managed AI backend from your own extension. See `06-extensions.md` and `09-resources.md`. Do not paste real credentials/PII into AI prompts, and keep AI output advisory — verify with a real request/response before reporting.

**Docs:** https://portswigger.net/burp/documentation/desktop/extend-burp/extensions/creating and https://portswigger.net/burp/extensibility/montoya
