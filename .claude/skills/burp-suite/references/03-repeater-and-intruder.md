# Repeater & Intruder

> **Authorized use only.** Everything in this reference assumes you are testing a web application you own or have explicit, written permission to test, and that every target host/path is inside your agreed engagement scope. Repeater manually reissues requests; Intruder issues *many* automated requests and can trivially cause account lockouts, denial of service, data corruption, or spurious alerts. The Repeater group-send / single-packet attack described below is a *concurrency* tool that fires many requests deliberately at once — treat it with the same care as Intruder. Confirm scope in **Target > Scope**, respect rate limits, and never point these tools at third-party systems or out-of-scope hosts.

This file covers two of Burp Suite's manual/semi-automated testing tools: **Repeater** (single-request manipulation and reissue) and **Intruder** (automated, parameterized request fuzzing). Editions are called out where behavior differs (Community / Professional / Enterprise a.k.a. Burp Suite DAST). Terminology follows modern Burp (2024/2025): **Crawl and Audit** (not "Spider/Scanner"), the **Montoya API** (not the legacy Extender API), and **BApp Store extensions** (not "plugins").

Primary official references:

- Repeater docs: https://portswigger.net/burp/documentation/desktop/tools/repeater
- Intruder docs: https://portswigger.net/burp/documentation/desktop/tools/intruder
- Web Security Academy (free labs/learning): https://portswigger.net/web-security

---

## Repeater

Repeater is Burp's tool for taking a single HTTP (or WebSocket) message, editing it, and reissuing it as many times as you like while watching the response. It is the workhorse for manually probing a single endpoint: confirming a vulnerability found elsewhere, iterating on a payload by hand, or understanding how a parameter behaves.

Official docs: https://portswigger.net/burp/documentation/desktop/tools/repeater

### Sending requests to Repeater

There is no meaningful edition difference for Repeater itself; it is available in Community and Professional (Community throttles other tools, not Repeater).

Typical ways a request arrives in Repeater:

- From any request view (Proxy > HTTP history, Target > Site map, Intruder, Logger, Search results): right-click the request and choose **Send to Repeater**, or press **Ctrl-R** (macOS **Cmd-R**).
- Create a blank tab and type/paste a raw request directly.
- Paste a URL: right-click in the request editor and use **Paste URL as request**, or paste a raw request captured elsewhere.

Once in Repeater:

1. Edit the request in the left-hand (or top) **Request** panel.
2. Click **Send** (or press **Ctrl-Space** / **Cmd-Space** with focus in the message editor) to issue it.
3. Read the **Response** panel on the right (or bottom).

**Authorized-use note:** each **Send** is a live request against the target. Repeater is manual and low-volume, but repeated destructive actions (e.g. re-submitting a "delete account" request) still execute for real.

### Multiple tabs and tab groups

Repeater keeps every request in its own numbered tab across the top of the tool.

- **New tab:** click the `+` at the end of the tab bar, or send another request with **Ctrl-R**.
- **Rename a tab:** double-click the tab title and type a name (e.g. `login`, `csrf-check`, `pwd-reset`). Naming tabs is essential once you have more than a handful.
- **Reorder:** drag tabs left/right.
- **Close:** click the `x` on the tab, or right-click for **Close**, **Close other tabs**, **Close tabs to the right**.
- **Tab groups (2023.10+):** right-click a tab > **Add tab to group** (or drag a tab onto another) to create a colored, collapsible group. Use groups to organize by feature — e.g. an `auth` group holding `login`, `register`, `reset`, and a `profile` group holding `update-email`, `change-pwd`. Right-click a group tab to rename it, change its color, or ungroup. Tab groups are also what you send **in sequence** or **in parallel** for race-condition testing — see the next section.

Tabs and their contents are saved with the project file, so your Repeater work persists across restarts when using a saved project (Professional; Community is temporary-project only).

### Sending a group: sequenced and parallel (single-packet) sends — race-condition testing

Since **Burp 2023.9**, Repeater can send an entire **tab group** as a coordinated batch, which is the fastest way to test race conditions manually without dropping into Turbo Intruder. Put the requests you want to race into one tab group (each request in its own tab), then use the **send-group** control (the drop-down arrow next to **Send**, or right-click the group tab > **Send group**):

- **Send group in sequence (separate connections)** — issues the tabs one after another, each on its own connection. Ordinary sequential replay.
- **Send group in sequence (single connection)** — pipelines all tabs down one connection, back-to-back. Useful for ordering-sensitive checks and for some HTTP/1.1 request-smuggling setups.
- **Send group in parallel** — fires all tabs at once. On **HTTP/2** targets Burp uses the **single-packet attack** (all requests packed into a single TCP packet so the server processes them simultaneously, eliminating network jitter); on **HTTP/1** targets it falls back to **last-byte synchronization**. This is the mode for race conditions.

**Why this matters for a login/registration/account app.** Race conditions ("time-of-check to time-of-use") are common in exactly the flows this project cares about. The single-packet attack lets you land 20–30 requests within ~1 ms of each other, which is what it takes to slip between a check and its update:

- **Register-once / signup limits** — race two or more `POST /register` with the same email/username to create duplicate accounts the app thinks it prevented.
- **Coupon / promo / gift-card redemption** — race N identical `POST /redeem` to apply a single-use code multiple times (limit-overrun).
- **2FA / OTP bypass** — race multiple `POST /verify-otp` submissions to defeat an attempt counter, or race the OTP-submit against the OTP-invalidation.
- **Password-reset token reuse** — race two `POST /reset` with the same one-time token before it is consumed.
- **Account-balance / points / withdrawal** — race concurrent debits to overspend a balance.

**Workflow:**

1. Get a working request in a Repeater tab (e.g. `POST /redeem` with a valid single-use code and your test session).
2. Duplicate the tab (right-click > **Duplicate tab**) as many times as the number of parallel requests you want — 20+ is typical to overcome the "clock" of the server. Keep every copy identical.
3. Select all those tabs into one tab group (right-click a tab > **Add tab to group**).
4. Click the arrow beside **Send** > **Send group in parallel**.
5. Inspect each tab's response. **Two or more `200 OK`/success responses to a supposedly single-use action is the finding.** Sort by status/length; look for more successes than the app should allow.

Prefer an **HTTP/2** target when possible (Inspector or the tab shows the negotiated version) so Burp uses the true single-packet attack; over HTTP/1 the last-byte-sync fallback is slightly noisier but still effective.

Repeater is the right tool for a *handful* of concurrent requests you can eyeball. For very high concurrency, scripted races, or when you need the last-byte engine tuned, use **Turbo Intruder** instead (see below and the extensions reference, `06-extensions.md`).

Race-condition methodology and labs: https://portswigger.net/web-security/race-conditions

### Follow redirects

By default Repeater shows the raw response, including a `3xx` redirect, without following it. Redirect handling is controlled by the drop-down next to (or the settings icon on) the request panel:

- **Follow redirects** options: `Never`, `On-site only`, `In-scope only`, `Always`, `Same-domain only` (exact wording per version). Set this per-tab.
- **Process cookies in redirects:** a companion toggle so that `Set-Cookie` headers received during a redirect chain are applied to subsequent requests in the chain — important when a login sets a session cookie and immediately `302`s to a dashboard.

For a login flow that returns `302 Found` on success, enabling **Follow redirects: Always** with **Process cookies in redirects** lets you see the final authenticated page in one Send.

### Rendering the response

The Response panel has view tabs:

- **Pretty** — reformatted/indented body (default, easiest to read).
- **Raw** — exact bytes as received.
- **Hex** — byte-level view.
- **Render** — renders the response as a browser would (HTML/CSS, no JS execution by design). Useful to confirm what a user would actually see, e.g. whether a reflected value lands in a visible context. Do not rely on **Render** for XSS proof — it does not execute JavaScript; use the browser + Proxy for that.

Inline search (the search box at the bottom of the editor, **Ctrl-F**) works in both request and response.

### Response diff (comparing responses)

To compare two responses visually inside Repeater:

- The response panel history arrows (**<** / **>**, next to the response) step through previous responses for that tab, and Repeater can highlight what changed between the current and previous response.
- For a full side-by-side/word-level diff, select two messages (e.g. in Proxy history or Logger), right-click > **Send to Comparer**, then open the **Comparer** tool and choose **Words** or **Bytes**. Comparer is the dedicated diffing tool and is the right choice when comparing a "valid user" vs "invalid user" login response to spot username enumeration (subtle length/wording differences).

Comparer docs: https://portswigger.net/burp/documentation/desktop/tools/comparer

### Changing the request method

Repeater edits raw requests, so you can change the method directly by editing the request line, but Burp also automates common conversions:

- **Change request method:** right-click in the request editor > **Change request method**. This toggles between `GET` and `POST`, automatically moving parameters between the query string and the body (and adjusting/removing `Content-Type` as needed). Great for testing whether an endpoint that expects `POST` also honors `GET` (a classic CSRF/param-pollution check on account-management endpoints).

### Content-type conversion

When a body is present, right-click in the request editor > **Change body encoding** (a.k.a. content-type conversion) to convert between:

- `application/x-www-form-urlencoded`
- `multipart/form-data`
- `application/json`

Burp restructures the body and updates the `Content-Type` header. This is invaluable for testing whether a JSON API also accepts form-encoded input (bypassing JSON-only CSRF assumptions) or vice versa on registration/profile-update endpoints.

### WebSocket messages in Repeater

Modern Repeater supports WebSocket messages, not just HTTP:

1. Capture a WebSocket connection via the browser + Proxy; view messages in **Proxy > WebSockets history**.
2. Right-click a message > **Send to Repeater**. Repeater opens a **WebSocket** tab tied to that connection.
3. Edit the message body and click **Send** to transmit it over the live socket. You can send multiple messages and watch server responses in sequence.
4. Reconnect: if the socket has closed, Repeater lets you re-establish the connection (with an editable handshake/upgrade request) before sending.

WebSocket docs: https://portswigger.net/burp/documentation/desktop/tools/websockets

### Burp AI: Shadow Repeater (Professional, AI features)

In Burp Professional with **AI features enabled** (2024/2025), **Shadow Repeater** augments manual Repeater work: as you iterate on a request by hand, it uses AI to generate additional variations of your recent edits in the background and surfaces any that produced interesting/anomalous responses, so you catch input handling you would have missed. It is opt-in, requires AI credits, and (like all AI features) should only be used on authorized targets you are comfortable sending to Burp's AI backend. See the extensions/AI notes in `06-extensions.md` and PortSwigger's AI docs: https://portswigger.net/burp/documentation/desktop/ai

### Useful Repeater hotkeys

| Action | Windows/Linux | macOS |
| --- | --- | --- |
| Send request | Ctrl-Space | Cmd-Space |
| Send to Repeater (from elsewhere) | Ctrl-R | Cmd-R |
| Switch to Repeater tool | Ctrl-Shift-R | Cmd-Shift-R |
| Go to next Repeater tab | Ctrl-Tab / Ctrl-. | Cmd-. |
| Go to previous Repeater tab | Ctrl-Shift-Tab / Ctrl-, | Cmd-, |
| URL-encode selection | Ctrl-U | Cmd-U |
| URL-decode selection | Ctrl-Shift-U | Cmd-Shift-U |
| Find (in-editor search) | Ctrl-F | Cmd-F |
| Cut / Copy / Paste | Ctrl-X / C / V | Cmd-X / C / V |

Hotkeys are configurable under **Settings > User interface > Hotkeys**. If **Ctrl-Space** conflicts with an OS input-method shortcut, rebind Send there. Full list: https://portswigger.net/burp/documentation/desktop/getting-started/hotkeys

---

## Intruder

Intruder automates issuing a base request many times with systematically varied values injected at defined positions. Use it for fuzzing parameters, brute-forcing, enumeration, and any repetitive request-with-varying-input task that Repeater would make tedious.

Official docs: https://portswigger.net/burp/documentation/desktop/tools/intruder

### When to use Intruder (and edition limits)

Use Intruder when you need to:

- Fuzz a single parameter with a wordlist (SQLi/XSS/command-injection payload lists, special characters).
- Enumerate values (user IDs, object IDs — IDOR checks, page numbers).
- Test credential/username behavior at volume (password spraying, username enumeration) — **only against your own accounts / test accounts in scope**.
- Extract data from responses across many requests (via Grep - Extract).
- Test rate limiting / anti-automation controls.

**Edition differences — read before running:**

| Edition | Intruder behavior |
| --- | --- |
| **Community** | Intruder is present but **heavily throttled**: after a short burst it inserts a ~1-second (throttling) delay between requests, and some payload types are restricted. It is intentionally too slow for real attacks — meant for learning only. |
| **Professional** | Full-speed Intruder, all payload types, resource pools, all attack types. |
| **Enterprise / Burp Suite DAST** | Server-side, CI/CD-oriented scanning product; the interactive desktop Intruder is a Professional feature. DAST focuses on automated Crawl and Audit, not manual Intruder runs. |

For high-speed or scripted attacks on Community — or beyond even Pro's built-in speed — use the **Turbo Intruder** extension (see below).

**Authorized-use note:** Intruder sends automated bursts of real requests. Against a login/registration/account app this can lock out accounts, create thousands of junk registrations, trip WAF/fraud systems, or take the service down. Always: confirm scope, use a dedicated test account, cap payload counts, throttle appropriately, and coordinate timing with the app owner.

### Starting an Intruder attack

1. From Proxy history / Repeater / Site map, right-click the base request > **Send to Intruder** (**Ctrl-I** / **Cmd-I**).
2. Open the **Intruder** tool. Each attack has its own numbered tab with sub-tabs: **Positions**, **Payloads**, **Resource pool**, **Settings**.
3. Configure positions, choose an attack type, add payloads and (optionally) grep/processing rules.
4. Click **Start attack**. Results open in a new attack window with a table of requests, payloads, status, length, and any configured grep columns.

### Attack types

Intruder's attack type (chosen on the **Positions** tab) determines how payloads map to positions. Four types exist:

| Attack type | Payload sets | How payloads are placed | Use when |
| --- | --- | --- | --- |
| **Sniper** | 1 | One position at a time; all others reset to their base value. Total requests = positions x payloads. | Fuzzing a single input, or testing several inputs one at a time with the same list. |
| **Battering ram** | 1 | The *same* payload placed into *all* positions simultaneously. Requests = payloads. | The same value must appear in multiple places at once. |
| **Pitchfork** | up to 20 (one per position) | Payload sets iterate *in parallel* — 1st of set A with 1st of set B, etc. Runs until the shortest set ends. | Related pairs that must line up, e.g. a known username/password list. |
| **Cluster bomb** | up to 20 (one per position) | *Every combination* of all payload sets (cartesian product). Requests = product of set sizes. | Trying all combinations, e.g. every username against every password. |

**Concrete examples**

- **Sniper** — fuzz the `username` field of `POST /login` with a special-character list. Mark only the username value. Each payload is tried once in that single spot:
  ```
  POST /login HTTP/1.1
  Host: app.example.test
  Content-Type: application/x-www-form-urlencoded

  username=§admin§&password=x
  ```
  20 payloads -> 20 requests.

- **Battering ram** — a registration form that requires `password` and `confirm_password` to match; put the same payload in both so they always agree while you fuzz password policy:
  ```
  username=tester&password=§x§&confirm_password=§x§
  ```
  Each payload fills both `§...§` markers at once.

- **Pitchfork** — you already have a list of leaked `username:password` pairs (for your own test accounts) and want to try each pair as-is. Two positions, two lists, iterated in lockstep — request 1 uses `user1`/`pass1`, request 2 uses `user2`/`pass2`:
  ```
  username=§user§&password=§pass§
  ```

- **Cluster bomb** — password spraying / brute force: try every username against every password. Two positions, list A (usernames) x list B (passwords) = all combinations:
  ```
  username=§user§&password=§pass§
  ```
  5 usernames x 100 passwords = 500 requests. **This is exactly the kind of run that causes lockouts — use test accounts and expect account-lockout defenses to trigger.**

### Payload positions (section markers)

The **Positions** sub-tab shows the base request with **payload markers** — pairs of `§` characters — that define where payloads get inserted. The text *between* a pair of `§` is a position; Intruder replaces it with each payload.

Controls (right-hand buttons):

- **Add §** — wrap the current text selection in markers to create a position.
- **Clear §** — remove all markers.
- **Auto §** — let Burp guess sensible positions (typically each parameter value, cookie, and body field). Almost always over-marks; use **Clear §** then **Add §** on exactly the fields you intend to test.
- **Refresh** — re-parse the request.

Best practice: **Clear § first**, then select and **Add §** only the specific value(s) you are testing. Leaving Auto-marked positions in place inflates request counts and can hit fields (like CSRF tokens or cookies) you did not mean to fuzz.

Note: `§` markers only delimit *where*; the actual values come from the **Payloads** tab.

### Payload sets and payload types

On the **Payloads** sub-tab, **Payload set** selects which position you are configuring (Sniper/Battering ram = only set 1; Pitchfork/Cluster bomb = one set per position). **Payload type** selects the generator. Common types:

| Payload type | What it produces |
| --- | --- |
| **Simple list** | A manually entered / pasted / loaded list of strings. The most common type. |
| **Runtime file** | Reads payloads line-by-line from a file *at runtime* (doesn't load the whole file into memory) — use for very large wordlists. |
| **Custom iterator** | Builds payloads from multiple positioned lists with separators — e.g. generate structured tokens. |
| **Numbers** | Sequential or random numbers over a range with a step, format, and base (decimal/hex) — great for ID enumeration (IDOR). |
| **Brute forcer** | Every combination of a given character set up to a max length — genuine brute force (huge counts; use sparingly). |
| **Dates** | Dates across a range in a chosen format — e.g. DOB guessing, date-based tokens. |
| **Username generator** | Derives candidate usernames from a list of names/emails using common patterns (jsmith, john.smith, etc.). |
| **Character substitution / Case modification** | Transforms an input list (l33t-speak, case variants). |
| **Character frobber** | Increments each character in the base value one at a time — useful for finding boundary/encoding bugs. |
| **Bit flipper / Character blocks / ECB block shuffler / Copy other payload** | Specialized crypto/format payloads (padding-oracle, block-cipher testing). |
| **Recursive grep** | Uses a value extracted (via Grep - Extract) from the previous response as the next payload — for multi-step token/CSRF chains. |
| **Null payloads** | Sends the base request N times with no change — perfect for rate-limit testing (see example below). |

Payload type reference: https://portswigger.net/burp/documentation/desktop/tools/intruder/configure-attack/payload-types

### Payload processing rules

Below the payload list, **Payload processing** applies an ordered chain of transformations to each payload *before it is sent*. Rules run top-to-bottom. Available rules include:

- **Add prefix** / **Add suffix** — prepend/append a fixed string (e.g. wrap a value in quotes, add a domain suffix to a username).
- **Match/replace** — regex find-and-replace within the payload.
- **Substring** / **Reverse substring** — take part of the payload.
- **Modify case** — upper/lower/etc.
- **Encode** — URL, HTML, Base64, ASCII hex, etc.
- **Decode** — the inverse.
- **Hash** — MD5, SHA-1, SHA-256, etc. (e.g. send hashed passwords when the app hashes client-side).
- **Add raw payload** — re-append the original payload after processing (useful to send both plain and transformed).
- **Skip if matches regex** — drop payloads matching a pattern (filter noise / invalid inputs).
- **Invoke Burp extension** — hand the payload to a Montoya-API extension for custom processing.

Example chain for a client-side-hashed login: **Add suffix** (a per-user salt) then **Hash: SHA-256** then **Encode: Base64**, so each raw wordlist entry is transformed exactly as the client would before submission.

### Payload encoding

Separate from processing rules, the **Payload encoding** section (bottom of the Payloads tab) URL-encodes specific characters within the final payload so they survive transport. By default Intruder URL-encodes characters that are unsafe in the request context (`&`, `=`, `+`, `;`, `?`, space, `#`, etc.). Adjust or disable this when:

- You *want* to inject a raw `&` or `=` (parameter pollution) — remove it from the encode set.
- The app expects already-encoded input and you must not double-encode — disable payload encoding and encode via a processing rule instead.

### Detecting success/failure automatically: Grep

Intruder's **Settings** sub-tab has three grep facilities that add columns to the results table so you can sort/filter thousands of responses instead of eyeballing them.

- **Grep - Match:** flags responses containing (or not containing) specified strings/regexes. Add a checkbox column per item. Classic use: match `Invalid username or password` to instantly see which login attempts *failed* — the odd one out (unchecked) is your hit. Or match `Welcome` / `Dashboard` for success. You can define multiple match items.
- **Grep - Extract:** pulls a specific value out of each response into its own column — e.g. extract a CSRF token, a balance, an error detail, or a reflected value. Use the **Add** dialog's "define start/end" or regex extractor by clicking directly in a sample response. Extracted values also feed the **Recursive grep** payload type.
- **Grep - Payloads:** flags responses that reflect the payload back (checks whether the payload string appears in the response). Ideal for spotting reflected XSS candidates and input reflection during fuzzing; supports case-insensitive and "match against pre-URL-encoded payloads" options.

Workflow tip: after an attack, click a column header (e.g. **Length**, or a Grep-Match column) to sort — anomalies (a different length, a missing "invalid login" match) rise to the top and are your candidates.

Grep docs: https://portswigger.net/burp/documentation/desktop/tools/intruder/configure-attack/settings

### Resource pool, throttling, delay, and concurrency

The **Resource pool** sub-tab governs how aggressively the attack runs and lets multiple tasks share (or isolate) network resources.

- **Resource pool:** create/select a pool. All tasks in a pool share its limits, so you can, e.g., keep a gentle pool for a fragile target and a faster pool for a robust one.
- **Maximum concurrent requests:** how many requests run in parallel. Lower it (even to 1) for fragile apps or when order matters (rate-limit testing).
- **Delay between requests:** fixed milliseconds between requests, with an optional **random variation** to look less mechanical and to avoid tripping simple rate detectors.
- **Automatic throttling / back-off:** on by default in some versions — Burp backs off on errors.

**Community-edition limitation:** In Community, Intruder is deliberately time-throttled — after an initial burst it forces roughly a **1-second delay between every request** and the delay cannot be removed. This makes real-volume attacks impractical on Community by design. Upgrade to Professional, or use Turbo Intruder, for realistic speed.

For **rate-limit testing** specifically, you usually want **1 concurrent request, 0 delay** so requests go sequentially as fast as allowed and you can see exactly at which request number the server starts returning `429`/lockout.

Resource pool docs: https://portswigger.net/burp/documentation/desktop/settings/resource-pool

### Turbo Intruder (extension)

For very large, very fast, or scripted attacks, use **Turbo Intruder** — a PortSwigger BApp that issues requests over a custom, highly concurrent HTTP stack driven by a small Python (Jython) script. It routinely reaches tens of thousands of requests per second and is the go-to for:

- Race-condition testing at high concurrency or when scripted (single-packet attack / last-byte sync) — for a *small* number of concurrent requests you can eyeball, prefer Repeater's **Send group in parallel** (see above); reach for Turbo Intruder when you need many concurrent connections or programmatic control.
- Massive brute force / enumeration beyond Intruder's practical throughput.
- Fully scripted request generation and response handling.

Install via **Extensions > BApp Store > Turbo Intruder**, then right-click a request > **Extensions > Turbo Intruder > Send to turbo intruder**. See the extensions reference file in this skill (`06-extensions.md`) for the setup, the `RequestEngine` config, and example scripts. BApp: https://portswigger.net/bappstore/9abaa233088242e8be252cd4ff534988

---

## Practical authorized examples

> Reminder: run these only against your own in-scope test instance, with a dedicated test account, after confirming scope in **Target > Scope**.

### Example A — Fuzzing a parameter for injection/error behavior

Goal: fuzz the `email` parameter of the account-update endpoint to see how it handles special characters, injection strings, and malformed input.

1. In Proxy history, find `POST /account/update` and **Send to Intruder** (Ctrl-I).
2. **Positions** tab: click **Clear §**, select just the email value, click **Add §**. Attack type: **Sniper**.
   ```
   POST /account/update HTTP/1.1
   Host: app.example.test
   Cookie: session=<your-test-session>
   Content-Type: application/x-www-form-urlencoded

   email=§tester@example.test§
   ```
3. **Payloads** tab: Payload type **Simple list**. Load a fuzzing list — e.g. PortSwigger's built-in lists (click **Add from list**) such as "Fuzzing - SQL injection", "Fuzzing - XSS", plus special chars `'`, `"`, `<`, `>`, `\`, `%00`, an over-long string, and a valid control value.
4. **Payload encoding:** keep URL-encoding on for `&`,`=`,`#`; leave it on unless you specifically need raw metacharacters.
5. **Settings** tab: add **Grep - Match** items for likely error signals (`SQL`, `syntax`, `exception`, `stack trace`, `500`) and a **Grep - Payloads** check for reflection (XSS candidate). Ensure **Store requests/responses** is on so you can inspect hits.
6. **Resource pool:** modest concurrency (e.g. 5) and a small delay to be gentle.
7. **Start attack.** Sort by **Status code** and **Length**; inspect any `500`s, any Grep-Match hit, and any reflected payloads. Open the individual request/response to confirm.

### Example B — Testing rate limiting on the login endpoint

Goal: determine whether `POST /login` enforces rate limiting / lockout, and after how many attempts.

1. Capture a single failed login for your test account and **Send to Intruder**.
2. **Positions:** attack type **Sniper**. You do not actually need to vary credentials to probe rate limiting — mark one position and use a payload type that just repeats the request.
   ```
   POST /login HTTP/1.1
   Host: app.example.test
   Content-Type: application/x-www-form-urlencoded

   username=testuser&password=§wrongpass§
   ```
3. **Payloads:** Payload type **Null payloads** > generate e.g. **100** payloads ("continue indefinitely" or a fixed count). Null payloads send the identical request N times without changing it — perfect for counting how many hits the endpoint allows.
   - Alternative: Payload type **Numbers**, 1..100, if you prefer a visible counter, or a **Simple list** of 100 distinct wrong passwords if you want to also observe lockout-vs-throttle behavior.
4. **Settings:** add **Grep - Match** for `429`, `Too Many Requests`, `locked`, `try again later`, and for the normal `Invalid username or password`. Add **Grep - Extract** on any `Retry-After` header value.
5. **Resource pool:** set **Maximum concurrent requests = 1** and **delay = 0** so requests go strictly sequentially — this makes the "request number where behavior changes" meaningful.
6. **Start attack.** Watch the results table: note the request number at which the response switches from the normal failure message to a `429`/lockout/`Retry-After`. If responses never change across 100 sequential attempts, that itself is a finding — no rate limiting on the login endpoint.
7. Repeat with variations to distinguish per-account lockout (keyed on username) from per-IP throttling (keyed on source IP): change the username each request (cluster bomb / list) and observe whether the counter resets.

**Cleanup / care:** rate-limit testing can genuinely lock out the account you target. Use a disposable test account, know how to unlock it (admin reset), and stop as soon as you have characterized the control.

### Example C — Testing a single-use action for a race condition (Repeater group send)

Goal: confirm whether a supposedly single-use action (single-use coupon, one-time reset token, register-once, OTP attempt limit) can be exploited by concurrent requests.

1. In Repeater, get one working request that performs the action successfully once (e.g. `POST /redeem` with a valid single-use code and your test session).
2. Right-click the tab > **Duplicate tab** ~20 times so you have ~20 identical copies. Do **not** vary them.
3. Select all copies into one tab group (right-click a tab > **Add tab to group**).
4. Click the arrow next to **Send** > **Send group in parallel** (single-packet attack over HTTP/2; last-byte sync over HTTP/1).
5. Review every tab's response. **More successes than the app should allow (e.g. two `200 OK` "coupon applied" responses) is the vulnerability.**
6. To rule out coincidence, repeat the batch; a true race is often intermittent, so several runs may be needed.

**Care:** each run performs the real action concurrently — it can genuinely double-redeem a coupon, create duplicate accounts, or consume balance. Use disposable test data and clean up afterward.

---

## Quick reference: Repeater vs Intruder

| Need | Tool |
| --- | --- |
| Hand-craft and reissue one request, iterate manually | Repeater |
| Compare two responses in detail | Comparer (Send to Comparer) |
| A few concurrent requests for a race condition (register-once, coupon, OTP, reset token) | Repeater — **Send group in parallel** (single-packet attack) |
| Automate the same request with many payloads | Intruder |
| Single parameter, one list | Intruder — Sniper |
| Same value in several spots | Intruder — Battering ram |
| Paired lists in lockstep | Intruder — Pitchfork |
| All combinations of lists | Intruder — Cluster bomb |
| Auto-detect hits across many responses | Intruder — Grep Match/Extract/Payloads |
| Extreme speed / high-concurrency races / scripting | Turbo Intruder (extension) |

Further learning (free, hands-on labs): https://portswigger.net/web-security
Race conditions (methodology + labs): https://portswigger.net/web-security/race-conditions
