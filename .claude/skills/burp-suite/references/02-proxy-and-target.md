# Proxy, Target & Scope

> **Authorized-use note.** Everything in this reference assumes you have explicit, written authorization to test the target web application and that testing stays within an agreed scope and rules of engagement. Burp intercepts, modifies, replays, and discovers content on live systems; running any of it against a host you are not authorized to test is illegal and out of bounds. Always define scope in Burp first (see [Scope](#scope)) and enable "in-scope only" controls before generating traffic so you never touch out-of-scope hosts.

This reference covers the two Burp tools you live in for reconnaissance and traffic manipulation: **Proxy** (intercept and observe HTTP/WebSocket traffic between the browser and the app) and **Target** (the Site map and Scope that organize everything Burp has seen). It is current for Burp Suite 2024/2025 releases. Unless noted, features are assumed **Professional**; Community and Enterprise (DAST) differences are called out inline.

## Edition differences at a glance

| Capability | Community | Professional | Enterprise (DAST) |
|---|---|---|---|
| Proxy intercept, HTTP history, WebSockets | Yes | Yes | N/A (Proxy is an interactive tool; DAST is a scanning platform) |
| Match & replace rules | Yes | Yes | Configurable via scan config |
| Target Site map + Scope | Yes | Yes | Site-level scope in scan config |
| **Bambdas** (custom Java filter/highlight snippets) | Yes | Yes | N/A |
| Automated **Crawl** and **Audit** (scanner) | No | Yes | Yes (headless, scheduled) |
| Engagement tools (content discovery, analyze target, find references) | No | Yes | Partial / different UX |
| Organizer | No | Yes | No |
| Inspector panel | Yes | Yes | N/A |
| Saved/persistent project files | No (temporary only) | Yes | Managed by platform |
| Montoya API extensions | Yes | Yes | Limited |

Key docs:
- Burp Suite documentation home: https://portswigger.net/burp/documentation
- Proxy: https://portswigger.net/burp/documentation/desktop/tools/proxy
- Target tool: https://portswigger.net/burp/documentation/desktop/tools/target
- Scope: https://portswigger.net/burp/documentation/desktop/tools/target/scope
- Bambdas (custom filter/highlight snippets): https://portswigger.net/burp/documentation/desktop/extend-burp/bambdas
- Web Security Academy (free labs/learning): https://portswigger.net/web-security

## Proxy > Intercept

Burp Proxy is a man-in-the-middle between your browser and the target. **Intercept** pauses a message so you can read, edit, forward, or drop it before it reaches its destination.

### First-time setup (do this before intercepting anything)

1. Launch Burp and start using **Burp's embedded browser**: **Proxy > Intercept > Open Browser** (recommended). The embedded Chromium is pre-configured to proxy through Burp with the CA already trusted, so there is nothing to install.
2. If you must use an external browser, point it at the proxy listener `127.0.0.1:8080` (check/change it under **Proxy > Proxy settings > Proxy listeners**) and install Burp's CA certificate so TLS interception works. Download the CA by browsing to `http://burp` (or `http://burpsuite`) from the proxied browser and clicking **CA Certificate**. Reference: https://portswigger.net/burp/documentation/desktop/tools/proxy/configure-browser-to-work-with-burp
3. **Scope your work first** (see [Scope](#scope)) so intercept and history stay limited to authorized hosts.

### Enabling and disabling intercept

- Go to **Proxy > Intercept**.
- The toggle button reads **Intercept is on** or **Intercept is off**. Click it to switch. When on, in-scope (or all, depending on your intercept rules) requests halt at Burp until you act.
- Practical default: keep **Intercept off** for general browsing so traffic flows freely into HTTP history, and turn it **on** only when you need to catch and edit a specific request.

### Forward, Drop, and editing

When a message is intercepted, the **Proxy > Intercept** tab shows it in an editable editor with these controls:

| Control | Effect |
|---|---|
| **Forward** | Send the (possibly edited) message on to its destination. |
| **Drop** | Discard the message entirely; it never reaches the server (or browser). |
| **Intercept is on/off** | Master toggle for interception. |
| **Action** (or right-click) | Open the context menu: send to Repeater/Intruder/etc., add match/replace, do a passive action. |
| **Open Browser** | Launch Burp's embedded browser. |

To edit: click into the message editor, change the request line, headers, or body, then **Forward**. If you change the body length, Burp updates `Content-Length` automatically by default.

### Response interception

By default Burp intercepts requests only. To also catch responses:

1. Open **Settings > Tools > Proxy** (or the gear/**Proxy settings** shortcut inside the Proxy tab), find **Response interception rules**.
2. Enable **Intercept responses based on the following rules** and ensure a rule such as **Or – Request – Was modified** and/or **Or – Request – Was intercepted** is active, or add **And – URL – Is in target scope**.
3. Alternatively, while a request is intercepted, right-click and choose **Response to this request > Intercept** (**Action > Do intercept > Response to this request**) to catch just the matching response.

Editing responses lets you, for example, change a client-side redirect, flip a boolean like `"isAdmin":false` to `true` in an API response the client trusts, or unhide UI elements the server tried to gate client-side. For login/registration apps this is useful to see how the front end behaves when the server "says yes."

### Intercept (match) rules for requests

Control exactly which messages pause, in **Proxy settings > Request interception rules**. Rules are evaluated top to bottom; a message is intercepted if the enabled rules' combined boolean result is true.

Common, safe defaults for authorized testing:

| Enabled | Boolean | Match type | Condition |
|---|---|---|---|
| Yes | (first) | URL | Is in target scope |
| No | And | File extension | Does not match `(^gif$|^jpg$|^png$|^css$|^js$|^ico$|^woff2?$)` |
| No | Or | Request | Contains parameters |
| No | Or | HTTP method | Does not match `(get|post)` |

Tips:
- Add **And – URL – Is in target scope** so you never intercept out-of-scope hosts.
- Exclude static assets by file extension so you are not forwarding hundreds of image/JS/CSS requests.
- Use **Automatically fix missing or superfluous new lines at end of request** and **Automatically update Content-Length header when the request is edited** (both under Proxy settings) to avoid malformed messages.

## HTTP history

**Proxy > HTTP history** is the running log of every HTTP message that passed through the proxy (whether or not intercept was on). This is your primary recon surface.

### Columns

Right-click a column header to add/remove columns. Useful ones: `#`, Host, Method, URL, Params, Edited, Status code, Length, MIME type, Extension, Title, Comment, TLS, IP, Cookies, Time, Listener port, Notes. Click any column header to sort.

### Filtering

Click the filter bar above the table to open the **HTTP history filter**:

- **Filter by request type**: show only in-scope items (**tick "Show only in-scope items"** — do this routinely), only parameterized requests, hide/show items with/without responses.
- **Filter by MIME type**: e.g., show HTML/script/XML/JSON, hide images/CSS/other binary.
- **Filter by status code**: 2xx/3xx/4xx/5xx checkboxes.
- **Filter by search term**: substring or regex against requests/responses.
- **Filter by file extension**: show only or hide specific extensions.
- **Filter by annotation**: show only commented/highlighted items.
- **Filter by listener port**.
- **Filter by Bambda** (Burp 2023.10+): a custom Java expression for filtering logic the built-in checkboxes cannot express (see [Bambdas](#bambdas-custom-filtering-and-highlighting) below).

For a login/register/manage app, a strong starting filter is: **Show only in-scope items** + **Params** requests + hide images/CSS/fonts. That surfaces the login, registration, password-reset, and account-update endpoints quickly.

### Search

Use the search field in the filter, or the global search. In HTTP history you can also right-click and **Search** the response/request. For substring hunting across many messages, the filter's **search term** with **Regex** enabled is fastest (e.g., search for `csrf`, `token`, `password`, `Set-Cookie`).

### Highlighting, notes, and comments

- **Highlight**: right-click a row (or several) > **Highlight** > pick a color; or click the leftmost highlight cell. Use color coding, e.g., red = auth endpoints, green = confirmed-safe, yellow = to-revisit. Automate this with a **highlight Bambda** (below) so the color is applied as traffic arrives, not by hand.
- **Comment/Notes**: double-click the **Comment** cell (or right-click > **Add comment**) and type. Comments are searchable and filterable. Annotate the exact request that, e.g., leaks a token or accepts a weak password.
- Annotations persist in the project file (Professional) so your recon notes survive restarts.

## Bambdas (custom filtering and highlighting)

**Bambdas** (Burp 2023.10+) are short Java snippets Burp compiles and runs per row to make a boolean **filter** decision or to set a **highlight color and note**. They give you programmable control over Proxy **HTTP history** (and WebSockets history), plus the Logger, Organizer, and Intruder tables — anywhere the built-in filter checkboxes are not expressive enough. For an auth/account app they are the single fastest way to surface security-relevant traffic (requests carrying the session cookie, responses setting cookies without the right flags, state-changing POSTs missing an anti-CSRF token) as it flows in, instead of eyeballing thousands of rows.

Each Bambda receives a `RequestResponse` (Montoya API) and returns:
- a **`boolean`** in *filter* mode — return `true` to keep the row visible; and/or
- a **highlight** by calling `requestResponse.annotations().setHighlightColor(...)` and optionally `setNotes(...)`, which colors/labels the row in place.

### Where to write a Bambda

- **HTTP history filter Bambda:** open the **Proxy > HTTP history** filter bar, switch the filter mode to **Bambda**, paste the snippet, and **Apply**. Only rows for which the snippet returns `true` remain.
- **Highlight/annotate Bambda:** **Proxy > HTTP history > (settings/burger menu) > Set highlight/notes with a Bambda** — or the same option in the column-header context menu — runs the snippet against every row to set color and notes without hiding anything.
- Save reusable snippets to the **Bambda library** (the snippet editor's **Library** dropdown) so you can re-apply them across projects. PortSwigger ships a community library at https://github.com/PortSwigger/bambdas (browse under `Proxy/HTTP history/` for filter and highlight examples).

The Montoya types you will touch: `RequestResponse`, `HttpRequest` (`.hasHeader(name)`, `.headerValue(name)`, `.method()`, `.pathWithoutQuery()`, `.contains(str, caseSensitive)`), `HttpResponse` (`.hasHeader(name)`, `.headerValue(name)`, `.statusCode()`), `annotations()` (`.setHighlightColor(HighlightColor.RED)`, `.setNotes(...)`), and the `HighlightColor` enum (`RED`, `ORANGE`, `YELLOW`, `GREEN`, `CYAN`, `BLUE`, `PINK`, `MAGENTA`, `GRAY`).

### Auth-recon recipes

**1. Filter: show only requests carrying the session cookie.** Reveals exactly which endpoints run authenticated (adjust the cookie name to the app's, e.g. `session`, `sid`, `JSESSIONID`, `connect.sid`):

```java
var req = requestResponse.request();
return req.hasHeader("Cookie") && req.headerValue("Cookie").contains("session=");
```

**2. Highlight: color requests that carry the session cookie vs. those that do not.** Instantly separates authenticated traffic from anonymous traffic in one glance:

```java
var req = requestResponse.request();
boolean hasSession = req.hasHeader("Cookie")
        && req.headerValue("Cookie").contains("session=");
requestResponse.annotations().setHighlightColor(
        hasSession ? HighlightColor.GREEN : HighlightColor.GRAY);
return true;
```

**3. Highlight (high value): flag state-changing requests that are MISSING an anti-CSRF token.** These are the CSRF candidates on a login/register/manage app — POST/PUT/PATCH/DELETE with no CSRF token in a header or body param. Adjust the token names to the app's convention (`csrf`, `csrf_token`, `_csrf`, `X-CSRF-Token`, `authenticity_token`, `X-XSRF-TOKEN`):

```java
var req = requestResponse.request();
String method = req.method();
boolean stateChanging = method.equals("POST") || method.equals("PUT")
        || method.equals("PATCH") || method.equals("DELETE");
boolean hasCsrf =
        req.hasHeader("X-CSRF-Token") || req.hasHeader("X-XSRF-TOKEN")
        || req.contains("csrf", false)              // matches csrf / _csrf / csrf_token in body or query
        || req.contains("authenticity_token", false);
if (stateChanging && !hasCsrf) {
    requestResponse.annotations().setHighlightColor(HighlightColor.RED);
    requestResponse.annotations().setNotes("state-changing, no anti-CSRF token");
}
return true;
```

**4. Highlight: flag `Set-Cookie` responses whose session cookie is missing security flags** (`HttpOnly` / `Secure` / `SameSite`). Passive detection of weak cookie hardening straight from history:

```java
if (requestResponse.response() == null) return true;
var resp = requestResponse.response();
if (resp.hasHeader("Set-Cookie")) {
    String sc = resp.headerValue("Set-Cookie");
    boolean weak = !sc.toLowerCase().contains("httponly")
            || !sc.toLowerCase().contains("secure")
            || !sc.toLowerCase().contains("samesite");
    if (weak) {
        requestResponse.annotations().setHighlightColor(HighlightColor.ORANGE);
        requestResponse.annotations().setNotes("Set-Cookie missing HttpOnly/Secure/SameSite");
    }
}
return true;
```

**5. Filter: surface the auth surface only.** Keep just the login/register/reset/account endpoints regardless of method:

```java
var path = requestResponse.request().pathWithoutQuery().toLowerCase();
return path.contains("login") || path.contains("register")
        || path.contains("signup") || path.contains("reset")
        || path.contains("password") || path.contains("account")
        || path.contains("token") || path.contains("auth");
```

> **Notes.** A filter Bambda hides non-matching rows but does not delete them; clear the filter to see everything again. A highlight Bambda re-runs on the visible set — re-apply it (or leave it set) so newly captured rows get colored. Keep snippets null-safe (`response()` can be `null` for in-flight or dropped messages, as recipe 4 guards). Bambdas run only on data already in Burp — they never generate traffic — so they are safe to iterate on freely within any scope. Reference: https://portswigger.net/burp/documentation/desktop/extend-burp/bambdas

## WebSockets history and interception

If the app uses WebSockets (e.g., live notifications, real-time account status), Burp captures them too.

### WebSockets history

- **Proxy > WebSockets history** lists every WebSocket message (direction, URL, length, comment, time). Columns and filtering work like HTTP history, including **Show only in-scope items** and **Bambda** filtering/highlighting.
- Each row shows the message payload; you can highlight, comment, and search.
- Right-click a WebSocket message > **Send to Repeater** to open it in Repeater's WebSocket mode, where you can edit and resend individual frames on a live connection.

### Intercepting WebSocket messages

1. In **Proxy > Intercept**, WebSocket interception is governed by **Proxy settings > WebSocket interception rules**. Enable **Intercept client-to-server messages** and/or **Intercept server-to-client messages**.
2. With intercept on and a WebSocket connection open, matching frames pause in the Intercept tab. Edit the payload and **Forward**, or **Drop** the frame.
3. Use this to tamper with real-time messages the client trusts (e.g., a `{"role":"user"}` frame) within authorized scope.

Reference: https://portswigger.net/burp/documentation/desktop/tools/proxy/websockets

## Binary and gRPC/protobuf message editing

Modern message editors decode more than text. If the in-scope app ships **gRPC-web** or raw **Protocol Buffers** payloads (you will see `Content-Type: application/grpc-web+proto`, `application/grpc-web-text`, or `application/x-protobuf`, often Base64-looking bodies), Burp's editor exposes a **Protobuf** tab that decodes the binary message into an editable tree of field numbers and values. Edit a field there and Burp re-encodes it on **Forward**/**Send**, so you can tamper with fields (e.g. a `role`, `userId`, or `amount`) that would be unreadable in the raw view. This works in Proxy intercept, Repeater, and Intruder. For deeper gRPC work the **`gRPC-Coder`** / **`Protobuf` decoder** BApp Store extensions add full serialization/deserialization and schema support. (The current login/register/manage target does not appear to use gRPC/protobuf — treat this as a "if you see protobuf content types" note.) Reference: https://portswigger.net/burp/documentation/desktop/tools/proxy/http/message-editor

## Match and replace rules

Match/replace automatically rewrites parts of every proxied message so you do not have to intercept each one by hand. Configure at **Proxy settings > Match and replace** (Settings > Tools > Proxy > Match and replace).

### Rule structure

Each rule has:
- **Type**: `Request header`, `Request body`, `Request first line` (request line), `Response header`, `Response body`, `Request param name`, `Request param value`, `Request cookie name`, `Request cookie value`, `Response first line` (status line).
- **Match**: a literal string or regex (leave blank to *add* a header rather than replace).
- **Replace**: the replacement string (leave blank to *delete* a matched header).
- **Regex match**: checkbox to treat Match as a regular expression.
- **Comment** and an enable/disable checkbox.

Rules apply to all traffic passing through the proxy; combine with scope so only authorized hosts are affected.

### Common recipes

**Set/spoof a custom User-Agent (add or replace a request header):**

```
Type:    Request header
Match:   ^User-Agent.*$
Replace: User-Agent: AuthorizedSecTest/1.0 (contact: security@example.com)
Regex:   yes
```

Using an identifiable, contact-carrying User-Agent for authorized testing helps blue teams attribute your traffic.

**Add a header that is not present (leave Match empty):**

```
Type:    Request header
Match:   (leave blank)
Replace: X-Authorized-Test: engagement-1234
Regex:   no
```

**Unhide hidden form fields (rewrite the response body):**

Many apps hide fields with `type="hidden"` or `display:none`. Reveal them so you can edit them in the rendered page:

```
Type:    Response body
Match:   type="hidden"
Replace: type="text"
Regex:   no
```

```
Type:    Response body
Match:   display:\s*none
Replace: display:block
Regex:   yes
```

Revealing a hidden `role`, `userId`, `redirect`, or `price` field on a registration/account form lets you see and test values the UI intended to keep fixed.

**Strip client-side validation (rewrite the response body):**

Remove `maxlength`, `required`, `pattern`, and `disabled` attributes so the browser stops enforcing rules the server should be enforcing:

```
Type:    Response body
Match:   \s(required|disabled)(=".*?")?
Replace: (empty)
Regex:   yes
```

```
Type:    Response body
Match:   maxlength="\d+"
Replace: (empty)
Regex:   yes
```

This is the fastest way to test whether the *server* validates input (length limits, required fields, format) or naively trusts the client — a core check for login/registration robustness.

**Force cache-busting / disable client caching for testing (add response header):**

```
Type:    Response header
Match:   (leave blank)
Replace: Cache-Control: no-store
Regex:   no
```

> **Caution.** Match/replace changes *every* matching message. Scope-limit your traffic, keep rules disabled when not in use, and remember that response-body rewrites change only what your browser sees — the server's actual enforcement is unchanged, which is exactly what you are testing.

Reference: https://portswigger.net/burp/documentation/desktop/tools/proxy/match-and-replace

## Target > Site map

**Target > Site map** is the tree/table of everything Burp has discovered about the target.

### How the Site map is built

- **From proxy traffic (passive):** as you browse the app through the proxy, every requested URL is added to the tree. This is the primary and safest source.
- **Manually:** right-click a host/branch and add items, or paste URLs.
- **From a Crawl (Pro):** an automated crawl walks links and forms and populates the map (see [Crawling](#crawling)).
- **From engagement tools (Pro):** content discovery and "find references" add discovered/linked URLs.

Greyed-out (lighter) items in the tree are URLs Burp *inferred* (e.g., referenced in a page) but has not actually requested. Black items have been requested and have responses.

### Layout and navigation

- **Left tree**: hierarchical by host > path. Select a node to filter the right-hand table.
- **Right table**: requests under the selected branch, with columns like Method, URL, Params, Status, Length, MIME, Title, Comment, Time, plus the request/response viewer below.
- Select a request to see the full request/response and the **Inspector** side panel.

### Organizing and sorting

- Right-click any column header to add/remove columns; click a header to sort.
- Right-click a host or folder for actions: **Add to scope**, **Remove from scope**, **Expand/Collapse branch**, **Crawl this host** (Pro), **Engagement tools** (Pro), **Delete host/branch**, **Save selected items**.
- Use the **Site map filter** bar (top of the tab) to hide out-of-scope items, hide not-found (404) responses, hide empty folders, filter by MIME/status/annotation, and search. **Tick "Show only in-scope items"** to declutter to just the authorized target.
- Highlight and comment nodes just like in HTTP history to track which account/auth endpoints you have reviewed.

Reference: https://portswigger.net/burp/documentation/desktop/tools/target/site-map

## Scope

Scope defines which hosts and URLs Burp treats as "the target." **Getting scope right is the single most important safety and performance step.** Configure at **Target > Scope settings** (older builds: **Target > Scope**).

### Why scope matters

- **Safety / authorization:** with "in-scope only" controls enabled, Burp will not crawl, scan, or (optionally) even proxy out-of-scope hosts, so you cannot accidentally test third-party services (CDNs, analytics, payment providers, OAuth IdPs) you are not authorized to touch.
- **Performance / signal:** history, Site map, and scanning stay focused on the app under test instead of drowning in third-party noise.
- **Automation guardrail:** the crawler and scanner only follow in-scope links, preventing runaway crawls onto external domains.

### Include / exclude rules

Two lists: **Include in scope** and **Exclude from scope**. Exclude wins over include when both match.

Two definition modes (toggle at the top of Scope settings):

1. **Simple scope** (recommended default): add a URL and Burp derives host/protocol/port prefixes. The quickest way is to browse to the app, right-click the host in the Site map, and choose **Add to scope** — Burp offers to also stop sending out-of-scope items to history.
2. **Advanced scope control** (tick **Use advanced scope control**): define each rule with **Protocol** (Any/HTTP/HTTPS), **Host or IP range** (regex), **Port** (regex), and **File** (path regex). Use this when you need precise control, e.g., include only `^app\.example\.com$` on port 443 but exclude `/logout` and `/admin/delete`.

Example advanced include rule for a single app host:

```
Protocol: HTTPS
Host or IP range: ^app\.example\.com$
Port: ^443$
File: ^/
```

Example exclude rules to avoid destructive or noisy endpoints during automated work:

```
Host: ^app\.example\.com$   File: ^/logout$
Host: ^app\.example\.com$   File: ^/account/delete
Host: ^app\.example\.com$   File: ^/api/.*/export
```

Excluding `/logout` is a classic trick so the crawler/scanner does not keep killing your authenticated session.

### "Show/log only in-scope items" and related controls

- **Target > Site map filter** and **Proxy > HTTP history filter**: tick **Show only in-scope items** to hide everything else from view.
- **Settings > Tools > Proxy > Miscellaneous** (or the prompt shown when you first add scope): **Don't send items to Proxy history or other Burp tools if out of scope** — this stops out-of-scope traffic from being logged at all. Enable this for a clean, safe engagement.
- The scanner (Crawl/Audit) always confines itself to in-scope URLs.

Reference: https://portswigger.net/burp/documentation/desktop/tools/target/scope

## Crawling

**Crawl** is the modern automated discovery engine (Professional/Enterprise). It replaced the legacy **Spider** — use Crawl and its terminology, not "Spider." A crawl builds the Site map by navigating the app like a browser: following links, submitting forms, and building a graph of the application's locations.

> **Authorized-use note.** A crawl generates real traffic and submits forms. Confirm scope, exclude destructive endpoints (logout, delete, mass email/export), and confirm the engagement permits automated activity before starting.

### Starting a crawl

1. Define and verify [Scope](#scope) first.
2. **Dashboard > New scan** (top-left **New scan** button).
3. Choose **Crawl** (discovery only) or **Crawl and audit** (discovery + vulnerability scanning). For pure mapping, pick **Crawl**.
4. **Scan details:** paste the start URL(s) (or right-click a host in the Site map > **Scan** / **Crawl this host**). Confirm the "URLs to scan" reflect only in-scope hosts.
5. Pick a **Crawl configuration** (below) and, if authenticated crawling is needed, **Application login** details.
6. Start. Progress shows on the **Dashboard**; results flow into the **Target > Site map**.

### Crawl configurations

Under **Scan configuration**, use a built-in preset or a custom one (manage presets at **Settings > Scan configurations** / the scan launcher's **Select from library**):

| Preset | When to use |
|---|---|
| **Crawl – fastest / lightweight** | Quick map, shallow depth. |
| **Crawl – deeper / thorough** | Maximize coverage; slower, more requests. |
| **Crawl limit – 10/30/60 minutes** | Time-box the crawl. |
| Custom | Tune crawl strategy (fastest…most complete), max link depth, max unique locations, form-submission behavior, and what data to submit into forms. |

Key custom settings to know:
- **Crawl strategy** slider: faster (fewer states) to more complete (models application state, handles volatile content).
- **Maximum link depth** and **maximum unique locations discovered** to bound runaway crawls.
- **Handling of application errors during crawl** (pause/skip).
- **Form submission**: whether to submit forms and what placeholder data to use — relevant so the crawler can get through registration-style forms without creating junk you did not intend.

### Login-aware (authenticated) crawling

To crawl authenticated areas (account management, profile, settings), give Burp credentials so it can log in and stay logged in.

Options, configured in the scan launcher under **Application login**:

1. **Recorded login sequences (recommended for complex logins):** record the exact steps the crawler should replay to authenticate.
   - Install the **Burp Suite Navigation Recorder** browser extension (Chrome), or use the built-in recorder flow.
   - Record: open the login page, type username/password, submit, confirm you land on an authenticated page.
   - Import the recorded sequence JSON in the scan's **Application login > Recorded login sequences**. Burp replays it and detects when it is logged out (re-auth automatically).
2. **Platform-provided credentials:** simply supply username/password pairs; Burp attempts to find and use the login form. Works for simple forms.
3. **Session handling rules** (advanced, **Settings > Sessions**): macros + session-handling rules to re-authenticate, refresh CSRF tokens, or run a login macro before out-of-session requests. Use these when the app has CSRF tokens or short sessions.

For login-aware crawling to stay stable:
- **Exclude `/logout`** from scope so the crawler does not log itself out.
- Provide a **dedicated test account** (never a real user's) with only the privileges the engagement authorizes.
- Verify in HTTP history that authenticated requests carry the session cookie/token after the crawl starts (a session-cookie highlight Bambda from the [Bambdas](#bambdas-custom-filtering-and-highlighting) section makes this check a glance).

References:
- Crawling: https://portswigger.net/burp/documentation/scanner/crawling
- Authenticated scanning / recorded logins: https://portswigger.net/burp/documentation/scanner/authenticated-scanning

## Engagement tools (Professional)

Engagement tools are Pro-only recon helpers. Access by right-clicking a host, branch, or request in **Target > Site map** (or HTTP history) > **Engagement tools**.

### Content discovery

Brute-forces and infers hidden files/directories to expand the attack surface beyond what you have browsed.

1. Right-click a target branch in the Site map > **Engagement tools > Discover content**.
2. In the session dialog, review the **Config** tab: wordlists (built-in + case/extension mutations), file extensions to try, recursion depth, and whether to derive new words from discovered content.
3. Set the **root** to the in-scope path (e.g., `https://app.example.com/`).
4. Click **Session is not running > Start**. Watch the **Site map** and **Discovered items** subtab fill with found paths (e.g., `/admin`, `/backup`, `/api/v1`, `/register.bak`).
5. Discovered in-scope items merge into the main Site map for further testing.

> Content discovery is noisy and hits many URLs quickly. Only run it against explicitly authorized, in-scope hosts, and mind the engagement's rate/impact constraints.

### Find references

Right-click an item > **Engagement tools > Find references**. Burp searches all its data (Site map, Proxy history) for other locations that reference the selected URL — useful to find where a given endpoint (e.g., a password-reset link or an API route) is linked from.

### Analyze target

Right-click a host/branch > **Engagement tools > Analyze target**. Produces a summary of the application's attack surface: counts of **dynamic URLs, static URLs, and parameters**, and a consolidated list of parameters seen. Great for quickly sizing a login/register/manage app: it tells you every parameter name the app uses (usernames, tokens, redirect params, role flags) so you can prioritize testing.

Other engagement tools include **Discover content**, **Schedule task**, **Generate CSRF PoC** (from a request > **Engagement tools > Generate CSRF PoC** — build a proof-of-concept CSRF page to test whether state-changing account actions are protected), and **Simulate manual testing** (for demos).

Reference: https://portswigger.net/burp/documentation/desktop/tools/target/engagement-tools

## Organizer (Professional)

The **Organizer** is a dedicated tab for shelving individual requests you want to keep, annotate, and revisit — think of it as a bookmark queue that survives across the engagement, separate from the noise of HTTP history.

- **Send to Organizer:** right-click any request (Proxy history, Repeater, Site map, Intruder) > **Send to Organizer**, or Ctrl-O.
- **Organizer tab columns:** #, Time, Host, Method, URL, Status, Notes, plus a color highlight. Add notes per item (e.g., "IDOR candidate — account update by id"). You can also drive coloring/notes here with a **Bambda** (the Organizer table supports Bambda highlighting).
- Double-click an item to reopen the full request/response, or send it onward to Repeater/Intruder.
- Use it to curate the key requests of an assessment (the login POST, the registration POST, the password-reset request, the account-update request) so your findings and PoCs are one click away.

Reference: https://portswigger.net/burp/documentation/desktop/tools/organizer

## Inspector panel

The **Inspector** is a context-aware side panel that decomposes the selected message into editable, structured components. It appears alongside the message editor in **Proxy (intercept), Repeater, HTTP history, and Site map**.

The Inspector breaks a request/response into collapsible sections:

| Section | What it shows / lets you do |
|---|---|
| **Request attributes** | Method, path, HTTP version — editable. |
| **Query parameters** | Each URL query param as a name/value row you can add/edit/delete. |
| **Body parameters** | Form/body params (e.g., `username`, `password`, `csrf`) as rows. |
| **Request cookies** | Cookies as rows (spot session tokens quickly). |
| **Request headers** | All headers, add/edit/delete. |
| **Response headers** | (when a response is selected) headers including `Set-Cookie`, `Content-Security-Policy`, etc. |

Why it matters for auth/account testing:
- Editing a parameter in the Inspector automatically keeps the raw message and `Content-Length` consistent, so you can safely tamper with `username`, `role`, `email`, or a hidden `redirect`/`id` field without hand-fixing the body.
- It makes hidden and body parameters visible and editable even when the raw view is cluttered — pairs well with the match/replace "unhide hidden fields" recipe above.
- Use the arrow to **decode/encode** values inline (URL/Base64) when inspecting tokens.

Reference: https://portswigger.net/burp/documentation/desktop/functions/inspector

## Recommended safe recon workflow (putting it together)

1. **Authorize & scope:** confirm written authorization; in **Target > Scope**, add only the in-scope host(s); enable **Don't send out-of-scope items to history** and **Show only in-scope items** everywhere.
2. **Browse the app** through Burp's embedded browser (**Proxy > Open Browser**) as a normal user: register, log in, change account details, log out. HTTP history and the Site map fill passively.
3. **Apply Bambdas** in HTTP history: a session-cookie highlight, a "state-changing request missing anti-CSRF token" highlight, and a "weak Set-Cookie flags" highlight (see [Bambdas](#bambdas-custom-filtering-and-highlighting)) so the security-relevant rows color themselves as you browse.
4. **Annotate** the key auth/account requests (highlight + comment) and **Send to Organizer** for the login, register, reset, and update requests.
5. **Analyze target** on the app host to enumerate all parameters; **Find references** to trace where sensitive endpoints are linked.
6. **Crawl** (Crawl-only first) with a login-aware config and a dedicated test account, `/logout` excluded, to discover any pages you missed.
7. **Content discovery** (if authorized and impact-permitted) to surface hidden paths.
8. Use **match/replace** to unhide fields / strip client validation, then **intercept** and edit specific requests, sending the interesting ones to **Repeater** for careful, in-scope manual testing.

Learn the underlying techniques with the free **Web Security Academy**: https://portswigger.net/web-security
