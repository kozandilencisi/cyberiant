# Extensions (BApp & Montoya API)

> **Authorized-use note:** Every technique, extension, and script in this reference is for testing systems you are explicitly authorized to assess and that are in-scope for the engagement. Extensions, BChecks, and Bambdas run with the full privileges of Burp and can send, modify, and replay live traffic (including active scans and mass request generation) — never point them at hosts outside your written authorization. Confirm scope in **Target > Scope** and keep tools scope-limited before enabling automated extensions.

Extensions add capabilities to Burp Suite: new scanner checks, passive/active audit logic, custom editors, session handling, request generators, and full custom tooling. Burp gives you **four** ways to teach it new behavior, from lightest to heaviest:

1. **Bambdas** — tiny Java snippets that filter, highlight, or transform data already in Burp (Proxy history, Logger, Organizer, Intruder). No project, no build, no runtime. Burp 2023.10+.
2. **BChecks** — custom passive/active **scanner checks** written in PortSwigger's declarative BCheck DSL. No Java, no JAR, no build. Burp 2023.8+. This is the modern no-code way to add most auth/account detections.
3. **The BApp Store** — a curated catalog of community and PortSwigger extensions, installable in one click.
4. **Your own code** — full extensions written against the **Montoya API** (current standard) and loaded manually, including the **Montoya AI API** for calling Burp AI from your extension.

Reach for the lightest tool that does the job: a Bambda for triage/highlighting, a BCheck for a new scan detection, a BApp for an existing capability, and a Montoya extension only when you need custom UI, stateful logic, or engine control that the lighter options cannot express.

Extensions are managed under **Extensions** in the top-level menu (in older builds this was called **Extender**). This reference uses modern terminology throughout: **Crawl/Audit** (not Spider/Scanner-legacy), **Extensions** (not Extender), and the **Montoya API** (not the deprecated `IBurpExtender` API).

**Edition differences:**

| Capability | Community | Professional | Enterprise / DAST |
| --- | --- | --- | --- |
| BApp Store access | Yes | Yes | N/A (no interactive UI in the same way) |
| Install/run most BApps | Yes | Yes | Limited — server-side scanning product |
| Bambdas (Proxy/Logger/Organizer/Intruder filter & highlight) | Yes | Yes | N/A (Bambdas are a desktop UI feature) |
| BChecks (custom scan checks) | No usable Scanner | Yes | Yes (uploaded to the deployment) |
| Extensions that call the Scanner API (active/passive audit) | No (no Scanner in Community) | Yes | Managed centrally |
| Custom scan checks via Montoya `ScanCheck` | No usable Scanner | Yes | Extensions supported via config, not interactive |
| Montoya AI API (Burp AI from extensions) | No | Yes (with AI/credits enabled) | N/A |
| Collaborator-dependent extensions | Limited (public server, rate-limited) | Yes | Yes |
| Load unpacked/compiled extensions | Yes | Yes | Yes (uploaded to the deployment) |

Community edition can load and run extensions and Bambdas, but any extension or BCheck that depends on the **Scanner** (active/passive audit) or heavy Collaborator usage will be degraded or non-functional because those engines are Professional-only.

Official references:

- Extensions documentation: https://portswigger.net/burp/documentation/desktop/extensions
- BApp Store: https://portswigger.net/bappstore
- Creating extensions: https://portswigger.net/burp/documentation/desktop/extend-burp/extensions/creating
- Montoya API Javadoc: https://portswigger.github.io/burp-extensions-montoya-api/javadoc/burp/api/montoya/MontoyaApi.html
- Official example extensions repo: https://github.com/PortSwigger/burp-extensions-montoya-api-examples
- Montoya API source/repo: https://github.com/PortSwigger/burp-extensions-montoya-api
- BChecks documentation: https://portswigger.net/burp/documentation/desktop/tools/bchecks
- BChecks library (ready-made + community checks): https://github.com/PortSwigger/BChecks
- Bambdas documentation: https://portswigger.net/burp/documentation/desktop/extend-burp/bambdas
- Bambda library (community snippets): https://github.com/PortSwigger/bambdas

## The BApp Store

The BApp Store is the built-in catalog of vetted extensions. It is the fastest and safest way to add capability.

### Browsing and installing

1. Go to **Extensions > BApp Store** (top-level **Extensions** menu, then the **BApp Store** tab).
2. The list shows each extension with a **popularity rating**, **last-updated** date, and a **detail pane** on the right describing what it does and its author.
3. Some extensions display a warning icon indicating they **require a specific runtime** (Jython for Python, JRuby for Ruby) or a newer Burp version — the detail pane states the requirement.
4. Select an extension and click **Install**. Burp downloads and loads it automatically; installed extensions appear under **Extensions > Installed** with a checkbox to enable/disable.
5. If an extension needs Jython/JRuby and it is not configured, the **Install** button is disabled and the detail pane shows a link to the environment settings.

You can also browse the catalog on the web at https://portswigger.net/bappstore and read the same descriptions, source links, and requirements before installing.

### Updating extensions

- The BApp Store tab shows an **update available** indicator on extensions with a newer version.
- Select the extension and click **Update** (or **Reinstall**).
- Manually loaded extensions (your own JARs) are **not** managed here — you rebuild and reload those yourself.

### Setting up Jython (Python extensions)

Many older but still-useful BApps are written in Python and need the **Jython** standalone JAR.

1. Download the **Jython standalone** JAR from https://www.jython.org/download (e.g. `jython-standalone-2.7.x.jar`).
2. In Burp, go to **Settings** (gear/**Settings** in the top menu) **> Extensions** (or **Extensions > Installed >** the environment panel, depending on build) and locate **Python environment**.
3. Set **Location of Jython standalone JAR file** to the downloaded JAR.
4. Optionally set a **folder for loading modules** if a Python extension imports extra packages.
5. Once set, Python-based BApps become installable and load correctly.

### Setting up JRuby (Ruby extensions)

1. Download the **JRuby complete** JAR from https://www.jruby.org/download (e.g. `jruby-complete-9.x.x.x.jar`).
2. In **Settings > Extensions**, locate **Ruby environment**.
3. Set **Location of JRuby JAR file** to the downloaded JAR.
4. Ruby-based BApps become installable.

> Java and Kotlin extensions need no runtime setup — Burp runs on the JVM and loads compiled `.jar` files directly.

## Curated must-have extensions

The following are widely used for authorized web-app testing (login / registration / account-management apps benefit especially from the access-control, auth, JWT, and session tooling). Install from the BApp Store unless noted.

| Extension | Purpose |
| --- | --- |
| **Autorize** | Automatic authorization/access-control testing. Replays requests with a low-privileged (or unauthenticated) session and flags where responses match the high-privileged one — finds IDOR / broken access control. Essential for account-management apps. |
| **Auth Analyzer** | Similar goal to Autorize: repeats requests under different sessions/tokens to detect broken authorization and privilege escalation, with fine-grained parameter/token handling. |
| **JWT Editor** | View, edit, sign, and attack JSON Web Tokens. Supports algorithm confusion (RS256→HS256), `none` algorithm, weak-secret signing, and **`jwk` (embedded self-signed key)**, **`jku` (attacker-hosted JWKS URL)**, and `kid` header injection. Critical for token-based login flows. (See `05-auth-and-session-testing.md` for the full self-signed-`jwk` and Collaborator-hosted-`jku` workflow.) |
| **Param Miner** | Discovers hidden/unlinked parameters and headers by guessing against wordlists; finds cache-poisoning and hidden-input issues. |
| **Turbo Intruder** | High-speed, Python-scripted request engine for very fast or complex attacks (credential stuffing simulation, race conditions, brute force). Far faster than native Intruder. For simple in-flight race conditions, prefer Repeater's parallel/single-packet group send first (see `03-repeater-and-intruder.md`). |
| **Logger++** | Advanced, filterable, exportable logging of all Burp traffic across tools, with a powerful grep/filter and a table view. Great for evidence collection. |
| **ActiveScan++** | Extends the active/passive audit with extra checks (host-header attacks, XXE, injection variants, cache poisoning). |
| **Collaborator Everywhere** | Injects Collaborator payloads into requests passing through the proxy to surface out-of-band (SSRF, blind injection) issues passively. Needs Collaborator (Pro). |
| **Backslash Powered Scanner** | Finds server-side injection issues (including unknown/blind classes) using a "probe then confirm" heuristic rather than fixed signatures. |
| **Retire.js** | Passively flags known-vulnerable JavaScript libraries loaded by the target. |
| **Software Vulnerability Scanner** | Passively identifies software/versions and reports associated known CVEs. |
| **InQL / GraphQL Raider** | GraphQL testing: introspection, query generation, and sending/modifying GraphQL operations (InQL for schema/introspection tooling; GraphQL Raider for editing operations in Repeater/Intruder). For auth-specific GraphQL attacks (alias/batching to bypass rate limits and brute-force login/OTP, introspection to enumerate auth mutations), see `05-auth-and-session-testing.md`. |
| **Hackvertor** | Inline tag-based encoding/decoding/encryption transforms applied automatically inside requests — chain conversions, custom hashing, and custom Python/JS transforms. |
| **JS Miner** | Mines JavaScript and source maps for secrets, endpoints, subdomains, and API keys. |
| **Content Type Converter** | Converts request bodies between JSON, XML, and URL-encoded/multipart form formats — useful to bypass filters or test alternate parsers. |
| **HTTP Request Smuggler** | Detects and exploits HTTP request smuggling / desync (CL.TE, TE.CL, TE.TE, HTTP/2 downgrade) vulnerabilities. |
| **Upload Scanner** | Automated testing of file-upload functionality for many file types and bypass techniques. |
| **Flow** | A single chronological view of all HTTP traffic across every Burp tool, with search and replay — complements Logger++. |

Extension catalog pages (descriptions, source, requirements) are all reachable from https://portswigger.net/bappstore by searching the extension name.

### Where they fit a login/registration/account app

- **Broken access control on account endpoints** (view/edit another user's profile, change email, delete account): **Autorize**, **Auth Analyzer**.
- **Session/token attacks** (JWT `jwk`/`jku`/`kid`, algorithm confusion, opaque tokens): **JWT Editor**, **Auth Analyzer**.
- **Auth brute force / credential stuffing (authorized load only)**: **Turbo Intruder**; **GraphQL alias/batching** via **InQL / GraphQL Raider**.
- **Race conditions** (register-once, coupon redemption, 2FA/reset-token reuse): Repeater parallel/single-packet send first, **Turbo Intruder** for scripted races.
- **Hidden params on registration/reset flows**: **Param Miner**.
- **Evidence and traceability**: **Logger++**, **Flow**, plus Bambda highlights (below).

## Bambdas — lightweight Java snippets (Burp 2023.10+)

**Bambdas** are small Java expressions Burp compiles and runs against data **already captured** — they generate no traffic, so they are safe to iterate on freely within any scope. They live wherever Burp shows a snippet-editor button: **Proxy > HTTP history**, **Logger**, **Organizer**, and **Intruder** results. A Bambda body returns a `boolean` (filter/match) or performs a side effect such as setting a highlight color, so a single line turns a noisy table into a focused one.

They are ideal for **auth triage**: auto-highlight every request carrying the session cookie, or flag state-changing requests that are **missing** an anti-CSRF token so they jump out during review.

**Highlight requests that carry the session cookie (Proxy history colouring Bambda):**

```java
if (requestResponse.request().hasHeader("Cookie")
        && requestResponse.request().header("Cookie").value().contains("SESSIONID")) {
    requestResponse.annotations().setHighlightColor(HighlightColor.CYAN);
}
return true;
```

**Filter to state-changing requests missing an anti-CSRF token (Proxy history filter Bambda):**

```java
var req = requestResponse.request();
boolean stateChanging = req.method().equals("POST")
        || req.method().equals("PUT")
        || req.method().equals("DELETE");
boolean hasCsrfToken = req.hasParameter("csrf", HttpParameterType.BODY)
        || req.hasHeader("X-CSRF-Token")
        || req.hasHeader("X-XSRF-Token");
return stateChanging && !hasCsrfToken;   // rows that survive are candidates for CSRF review
```

**Using and saving Bambdas:**

1. Open the tool (e.g. **Proxy > HTTP history**), click the **filter bar / snippet** control, and choose **Bambda** mode (the `{ }` button).
2. Paste the snippet, click **Apply**. A filter Bambda hides non-matching rows (it does not delete them — clear the filter to see everything again); a highlight Bambda re-runs on the visible set, so re-apply or leave it set to colour newly captured rows.
3. Save reusable snippets to the **Bambda library** (the editor's **Library** dropdown) to re-apply them across projects.
4. Keep snippets **null-safe** — `requestResponse.response()` can be `null` for in-flight or dropped messages.

PortSwigger ships a community library at https://github.com/PortSwigger/bambdas (browse `Proxy/HTTP history/` for filter and highlight examples). Docs: https://portswigger.net/burp/documentation/desktop/extend-burp/bambdas. (See `02-proxy-and-target.md` for more Proxy-history Bambda recipes and `08-tools-and-utilities.md` for Logger/Organizer use.)

## BChecks — custom scanner checks without Java (Burp 2023.8+)

**BChecks** are custom passive/active **scanner checks** written in PortSwigger's declarative **BCheck DSL** — a small text format — rather than a Java/Montoya extension. They are the **modern, no-Java, no-build way to teach Burp Scanner a new detection**, and they run inside the normal crawl/audit and live-scan pipeline, surfacing as ordinary issues. **For most auth/account-management detections, reach for a BCheck before writing a Montoya `ScanCheck`** — you skip the whole Gradle/JAR toolchain, and the check is a single readable file you can version-control and share.

BChecks are Professional/Enterprise (they require the Scanner). This section is the extension-authoring view of BChecks; scanning-engine specifics and issue triage live in `04-scanner-and-dast.md`.

### Anatomy of a BCheck

A BCheck has metadata, an optional `given` insertion point, and one or more `if` blocks that raise an issue when a condition matches. Passive checks run against observed responses; active checks `send` a payloaded request first.

**Passive check — weak/predictable password-reset token pattern (auth-relevant):**

```
metadata:
    language: v2-beta
    name: "Weak reset-token pattern in response"
    description: "Flags a password-reset token that looks sequential or timestamp-based."
    author: "Authorized Assessment"
    tags: "auth", "password-reset"

run for each:
    token_param = "reset_token", "token", "code"

given response then
    if {latest.response.body} matches "(reset_token|token|code)=\d{4,10}(&|\"|$)" then
        report issue:
            severity: medium
            confidence: tentative
            detail: "Response contains a short numeric reset/verification token, which may be predictable or brute-forceable."
            remediation: "Use a long, cryptographically random, single-use token with a short expiry."
        end if
```

**Passive check — session cookie missing `HttpOnly`:**

```
metadata:
    language: v2-beta
    name: "Session cookie missing HttpOnly"
    description: "Flags a Set-Cookie for a session identifier that lacks the HttpOnly flag."
    author: "Authorized Assessment"
    tags: "auth", "session", "cookies"

given response then
    if {latest.response.headers} matches "(?i)set-cookie:\s*SESSIONID=[^;]+;(?!.*httponly)" then
        report issue:
            severity: medium
            confidence: firm
            detail: "A session cookie is set without the HttpOnly attribute, exposing it to theft via XSS."
            remediation: "Add the HttpOnly attribute (and Secure, SameSite) to all session cookies."
        end if
```

**Active check — verbose error / stack trace on malformed login (sends a probe):**

```
metadata:
    language: v2-beta
    name: "Verbose error on malformed auth input"
    description: "Injects a malformed value and looks for a leaked stack trace or DB error."
    author: "Authorized Assessment"
    tags: "auth", "error-handling"

given insertion point then
    send payload:
        payload: "'\"\\"
    if {latest.response.body} matches "(SQLSTATE|Traceback \(most recent|java\.lang\.[A-Za-z]+Exception|ORA-\d{5})" then
        report issue:
            severity: high
            confidence: firm
            detail: "A malformed input triggered a verbose error message that discloses server-side implementation details."
            remediation: "Return generic error messages and log details server-side only."
        end if
```

### Authoring, testing, and loading a BCheck

1. **Write** the check in any text editor (`.bcheck` file) using the DSL above, or start from a template in the library.
2. **Load** it: **Settings > (search) BChecks** — or **Scanner/Extensions** depending on build — click **New** to paste/edit inline, or **Import** to add a `.bcheck` file. Each check has an enable/disable toggle.
3. **Validate**: Burp reports syntax errors inline in the BCheck editor. Fix until it validates.
4. **Run**: kick off a Crawl/Audit (or a targeted **Actively scan** / **Passively scan** from a right-click) against an **in-scope, authorized** target; matching checks raise issues in the Dashboard just like built-in ones.
5. **Reuse**: keep `.bcheck` files in your engagement repo and import them per project; upload to Enterprise/DAST for server-side scans.

Grab ready-made and community checks from the library — many auth/session/error-handling checks already exist and are worth adapting rather than writing from scratch.

- Docs: https://portswigger.net/burp/documentation/desktop/tools/bchecks
- Library: https://github.com/PortSwigger/BChecks

## Managing extensions

All installed extensions (BApp and manual) appear under **Extensions > Installed**.

### Enabling / disabling

- Each row has a **Loaded** checkbox. Untick to disable without uninstalling; tick to re-enable. Disabling stops the extension's handlers, editors, and scan checks from running.
- **Remove** unloads and forgets the extension (BApps can be reinstalled from the store; manual extensions must be re-added).

### Load order

- Extensions load top-to-bottom in the **Installed** list, and this order matters for **`HttpHandler`** / **`ProxyRequestHandler`** chains: an earlier extension's modification is seen by a later one.
- Reorder by selecting an extension and using the **Up / Down** buttons (available in current builds) so that, e.g., an encoding extension runs before a logging extension.
- The first registered handler to return an action can short-circuit or transform what downstream handlers receive — order your handlers accordingly when you rely on chaining.

### Performance impact

- Every enabled extension with an `HttpHandler` or `ProxyRequestHandler` runs on **every** in-scope (or all) request/response — heavy extensions add latency to proxying and scanning.
- **Passive** scan-check extensions (ActiveScan++, Retire.js, Software Vulnerability Scanner) add work to each response analyzed.
- Tips to keep Burp responsive:
  - Disable extensions you are not actively using.
  - Restrict traffic with **Target > Scope** and enable **"and URL is in target scope"** filters so handlers process less.
  - Watch the **Extensions > Installed >** per-extension **Output** / **Errors** tabs and the Dashboard **Event log** for slow or erroring extensions.
  - Increase Burp's JVM heap (launch with `-Xmx`) if you run many memory-hungry extensions.

## Writing your own extension with the Montoya API

The **Montoya API** is the current, supported extension API for Burp Suite (introduced in 2022 and standard since). It replaces the legacy `IBurpExtender` / `burp.*` interfaces.

> **Deprecation note:** The legacy **Extender / `IBurpExtender`** API (the `burp.IBurpExtender`, `IBurpExtenderCallbacks`, `IHttpListener`, etc. interfaces) is **deprecated** in favor of Montoya. New extensions should target `burp.api.montoya.*`. Legacy extensions still load for now, but all new development and PortSwigger's examples use Montoya.

Key entry point: your extension implements **`burp.api.montoya.BurpExtension`** and its `initialize(MontoyaApi api)` method. Everything (HTTP, proxy, scanner, UI, Collaborator, persistence, **AI**) hangs off the `MontoyaApi` object.

> **When to write a full extension vs. a BCheck/Bambda:** reach for Montoya only when you need custom UI (editor tabs, panels), stateful logic across requests, session-handling actions, request generation, or engine control. For a new **scan detection**, a **BCheck** is almost always faster and easier; for **triage/highlighting**, a **Bambda** is enough.

- Javadoc: https://portswigger.github.io/burp-extensions-montoya-api/javadoc/burp/api/montoya/MontoyaApi.html
- Examples repo: https://github.com/PortSwigger/burp-extensions-montoya-api-examples

### Project setup (Gradle, Java or Kotlin)

Create a minimal Gradle project and depend on the published Montoya API artifact.

**`build.gradle` (Java):**

```groovy
plugins {
    id 'java'
}

repositories {
    mavenCentral()
}

dependencies {
    // Montoya API — compileOnly: Burp provides it at runtime
    compileOnly 'net.portswigger.burp.extensions:montoya-api:2025.8'
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

// Build a plain JAR; if you add third-party deps, use the shadow plugin to fat-jar them
jar {
    archiveBaseName = 'my-burp-extension'
}
```

> Use the latest `montoya-api` version available on Maven Central (check https://central.sonatype.com/artifact/net.portswigger.burp.extensions/montoya-api). Keep it `compileOnly` — Burp injects the real implementation at load time. Bundle any *other* dependencies into a fat JAR (Gradle Shadow plugin) or they will be missing at runtime.

**Kotlin** works identically — add the `kotlin("jvm")` plugin and write your classes in Kotlin; the same `compileOnly` dependency applies.

Register the entry point so Burp can find it. In `src/main/resources/META-INF/services/`, create a file named exactly:

```
burp.api.montoya.BurpExtension
```

containing the fully-qualified name of your implementation class, e.g.:

```
com.example.MyExtension
```

### Minimal extension skeleton

```java
package com.example;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.logging.Logging;

public class MyExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("My Extension");

        Logging logging = api.logging();
        logging.logToOutput("My Extension loaded.");

        // register handlers, scan checks, context-menu items, editors here...
    }
}
```

### HttpHandler (modify/inspect all HTTP traffic)

`HttpHandler` sees every request/response across Burp tools (Proxy, Repeater, Scanner, etc.).

```java
import burp.api.montoya.http.handler.*;
import static burp.api.montoya.http.handler.RequestToBeSentAction.continueWith;
import static burp.api.montoya.http.handler.ResponseReceivedAction.continueWith;

api.http().registerHttpHandler(new HttpHandler() {
    @Override
    public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent request) {
        // Only touch in-scope traffic (authorized testing hygiene)
        if (!request.isInScope()) {
            return continueWith(request);
        }
        var modified = request.withAddedHeader("X-Test-Marker", "authorized-assessment");
        return continueWith(modified);
    }

    @Override
    public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived response) {
        return continueWith(response);
    }
});
```

### ProxyRequestHandler / ProxyResponseHandler (proxy-only, with interception control)

Use these when you specifically want proxy-stage control (e.g. auto-forward or drop, distinct from the tool-wide `HttpHandler`).

```java
import burp.api.montoya.proxy.http.*;

api.proxy().registerRequestHandler(new ProxyRequestHandler() {
    @Override
    public ProxyRequestReceivedAction handleRequestReceived(InterceptedRequest interceptedRequest) {
        // continueWith = keep going; dropIntercept / doNotIntercept also available
        return ProxyRequestReceivedAction.continueWith(interceptedRequest);
    }

    @Override
    public ProxyRequestToBeSentAction handleRequestToBeSent(InterceptedRequest interceptedRequest) {
        return ProxyRequestToBeSentAction.continueWith(interceptedRequest);
    }
});

// Response side:
api.proxy().registerResponseHandler(new ProxyResponseHandler() {
    @Override
    public ProxyResponseReceivedAction handleResponseReceived(InterceptedResponse interceptedResponse) {
        return ProxyResponseReceivedAction.continueWith(interceptedResponse);
    }
    @Override
    public ProxyResponseToBeSentAction handleResponseToBeSent(InterceptedResponse interceptedResponse) {
        return ProxyResponseToBeSentAction.continueWith(interceptedResponse);
    }
});
```

### Custom Scanner check (ScanCheck) — Professional only

Add passive and/or active audit logic in Java. Passive checks run against observed traffic; active checks can insert payloads. Requires the Scanner engine (Professional).

> **Prefer a BCheck for most detections.** The `ScanCheck` interface below is the right tool when a check needs Java-level logic (parsing a binary token, calling out to another service, complex stateful correlation). For the common auth/account detections — weak reset-token patterns, missing cookie flags, verbose errors, header presence/absence — a **BCheck** (above) is faster to write, easier to review, and needs no build. Write a `ScanCheck` only when the DSL cannot express what you need.

```java
import burp.api.montoya.scanner.*;
import burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPoint;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.http.message.HttpRequestResponse;
import java.util.List;

api.scanner().registerScanCheck(new ScanCheck() {
    @Override
    public AuditResult activeAudit(HttpRequestResponse baseRequestResponse,
                                   AuditInsertionPoint insertionPoint) {
        // Build a payloaded request from insertionPoint, send it, inspect the response.
        return AuditResult.auditResult(List.of());
    }

    @Override
    public AuditResult passiveAudit(HttpRequestResponse baseRequestResponse) {
        if (baseRequestResponse.response() != null
                && baseRequestResponse.response().bodyToString().contains("SQL syntax")) {
            AuditIssue issue = AuditIssue.auditIssue(
                "Possible SQL error message disclosed",
                "The response contains a database error string.",
                null,
                baseRequestResponse.request().url(),
                AuditIssueSeverity.MEDIUM,
                AuditIssueConfidence.TENTATIVE,
                null, null,
                AuditIssueSeverity.MEDIUM,
                baseRequestResponse
            );
            return AuditResult.auditResult(List.of(issue));
        }
        return AuditResult.auditResult(List.of());
    }

    @Override
    public ConsolidationAction consolidateIssues(AuditIssue newIssue, AuditIssue existingIssue) {
        return newIssue.name().equals(existingIssue.name())
                ? ConsolidationAction.KEEP_EXISTING
                : ConsolidationAction.KEEP_BOTH;
    }
});
```

### Calling Burp AI from an extension (Montoya AI API) — Professional, 2024/2025

Recent Burp Suite Professional releases expose **Burp AI** to extension authors through the **Montoya AI API** (`api.ai()` / the `burp.api.montoya.ai.*` packages). This lets your extension run natural-language prompts against Burp's managed AI backend — for example, to classify a response, summarise a suspicious auth flow, or suggest payload mutations — without shipping your own model or API key. AI features require **Burp AI to be enabled** for the user and consume **AI credits**; on builds or accounts where AI is off, the AI API is unavailable, so guard for it.

Typical shape (check the current Javadoc for exact types — the AI API is evolving across 2024/2025 releases):

```java
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.ai.Ai;
import burp.api.montoya.ai.chat.PromptResponse;

public void useAi(MontoyaApi api) {
    Ai ai = api.ai();

    // Only proceed if the user has Burp AI enabled (avoids errors on Community / AI-off builds)
    if (!ai.isEnabled()) {
        api.logging().logToOutput("Burp AI is not enabled; skipping AI-assisted analysis.");
        return;
    }

    // Send a prompt and read the model's reply (exact builder/method names: see Javadoc).
    PromptResponse result = ai.prompt().execute(
        "Classify whether this HTTP response indicates a successful login. "
      + "Answer only YES or NO.\n\n" + responseBodySnippet);

    api.logging().logToOutput("AI verdict: " + result.content());
}
```

> **AI hygiene for authorized testing:** treat prompts and any data you send to Burp AI as leaving your workstation to a managed backend — do **not** paste real credentials, PII, or client secrets into prompts, and confirm the engagement's rules of engagement permit AI-assisted analysis. Keep AI outputs advisory; verify any finding it suggests with a real request/response before reporting.

**Related built-in Burp AI features** (no coding needed, same Pro/AI-credits requirement) worth knowing because they complement extensions:

- **Explore Issue** — an AI-assisted panel on a scanner issue that suggests follow-up requests and investigation steps to confirm/expand a finding.
- **Shadow Repeater** — an AI-driven companion to Repeater that automatically tries variations of your manual request to surface additional behavior. Handy when manually probing an auth or account endpoint.

See `09-resources.md` for the current Burp AI documentation links.

### Context-menu items

Add entries to Burp's right-click menu (e.g. "Send to my tool").

```java
import burp.api.montoya.ui.contextmenu.*;
import javax.swing.*;
import java.util.List;
import java.util.Collections;

api.userInterface().registerContextMenuItemsProvider(new ContextMenuItemsProvider() {
    @Override
    public List<java.awt.Component> provideMenuItems(ContextMenuEvent event) {
        JMenuItem item = new JMenuItem("Send to My Extension");
        item.addActionListener(e -> {
            event.messageEditorRequestResponse().ifPresent(msg -> {
                api.logging().logToOutput("Selected: " + msg.requestResponse().request().url());
            });
        });
        return Collections.singletonList(item);
    }
});
```

### Custom editor tabs (message editor)

Provide a custom tab in the request/response viewer (Proxy, Repeater, etc.) — e.g. to render/decode a proprietary format or a token.

```java
import burp.api.montoya.ui.editor.extension.*;
import burp.api.montoya.core.ByteArray;

api.userInterface().registerHttpRequestEditorProvider(new HttpRequestEditorProvider() {
    @Override
    public ExtensionProvidedHttpRequestEditor provideHttpRequestEditor(EditorCreationContext creationContext) {
        return new MyRequestEditor(api, creationContext);
    }
});
// MyRequestEditor implements ExtensionProvidedHttpRequestEditor:
//   caption(), uiComponent(), isEnabledFor(...), setRequestResponse(...),
//   getRequest(), isModified(), selectedData()
```

You can also add a **whole custom top-level tab** (a Swing panel) with:

```java
api.userInterface().registerSuiteTab("My Tab", myJPanel);
```

### Loading an unpacked / compiled extension

**Compiled Java/Kotlin JAR:**

```bash
# Build with Gradle
./gradlew jar          # or ./gradlew shadowJar for a fat JAR with dependencies

# Output typically at build/libs/my-burp-extension.jar
```

Then in Burp:

1. **Extensions > Installed > Add**.
2. Extension type: **Java**.
3. **Select file**: choose your `.jar`.
4. Click **Next** — Burp loads it and streams **Output** and **Errors** tabs. Fix any stack traces shown there.
5. To reload after a rebuild: untick and re-tick **Loaded**, or **Remove** and **Add** again. (Development tip: keep the Output/Errors tabs open while iterating.)

**Unpacked / scripted extension (Python or Ruby):** choose the corresponding **Python** or **Ruby** type and select the `.py` / `.rb` file (requires Jython/JRuby configured as above).

## Jython / JRuby quickstart (scripting extensions)

For quick tooling or one-off scripts, a Python (Jython) or Ruby (JRuby) extension is fast to write. These use the same Montoya interfaces from a scripting language (legacy `IBurpExtender` also still loads, but prefer Montoya).

**Prerequisites:** configure the Jython or JRuby JAR (see *Setting up Jython/JRuby* above).

### Python (Jython) skeleton — Montoya

```python
# my_extension.py
from burp.api.montoya import BurpExtension
from burp.api.montoya.http.handler import HttpHandler, RequestToBeSentAction, ResponseReceivedAction

class MyExtension(BurpExtension):
    def initialize(self, api):
        api.extension().setName("My Jython Extension")
        api.logging().logToOutput("Loaded from Jython")
        api.http().registerHttpHandler(MyHttpHandler(api))

class MyHttpHandler(HttpHandler):
    def __init__(self, api):
        self._api = api
    def handleHttpRequestToBeSent(self, request):
        return RequestToBeSentAction.continueWith(request)
    def handleHttpResponseReceived(self, response):
        return ResponseReceivedAction.continueWith(response)
```

Load via **Extensions > Installed > Add > Extension type: Python > Select file**.

### Ruby (JRuby) skeleton — Montoya

```ruby
# my_extension.rb
java_import 'burp.api.montoya.BurpExtension'
java_import 'burp.api.montoya.http.handler.HttpHandler'
java_import 'burp.api.montoya.http.handler.RequestToBeSentAction'
java_import 'burp.api.montoya.http.handler.ResponseReceivedAction'

class MyExtension
  include BurpExtension
  def initialize_(api)   # note: 'initialize' is reserved in Ruby; Montoya maps the Java method
    api.extension.setName('My JRuby Extension')
    api.logging.logToOutput('Loaded from JRuby')
  end
end
```

> Ruby's `initialize` collides with the JVM constructor; consult the JRuby examples in the PortSwigger repo for the current idiom for wiring the `BurpExtension.initialize(api)` entry point.

Load via **Extensions > Installed > Add > Extension type: Ruby > Select file**.

## Key official resources

| Resource | URL |
| --- | --- |
| Extensions documentation | https://portswigger.net/burp/documentation/desktop/extensions |
| Creating extensions guide | https://portswigger.net/burp/documentation/desktop/extend-burp/extensions/creating |
| BApp Store (web) | https://portswigger.net/bappstore |
| Montoya API Javadoc | https://portswigger.github.io/burp-extensions-montoya-api/javadoc/burp/api/montoya/MontoyaApi.html |
| Montoya API repository | https://github.com/PortSwigger/burp-extensions-montoya-api |
| Official example extensions | https://github.com/PortSwigger/burp-extensions-montoya-api-examples |
| Montoya API on Maven Central | https://central.sonatype.com/artifact/net.portswigger.burp.extensions/montoya-api |
| BChecks documentation | https://portswigger.net/burp/documentation/desktop/tools/bchecks |
| BChecks library (GitHub) | https://github.com/PortSwigger/BChecks |
| Bambdas documentation | https://portswigger.net/burp/documentation/desktop/extend-burp/bambdas |
| Bambda library (GitHub) | https://github.com/PortSwigger/bambdas |
| Web Security Academy (labs to practice against, authorized) | https://portswigger.net/web-security |
| Jython download | https://www.jython.org/download |
| JRuby download | https://www.jruby.org/download |

> Practice extension development, BChecks, Bambdas, and the attack classes above only against systems you own or are authorized to test — PortSwigger's **Web Security Academy** labs (https://portswigger.net/web-security) are purpose-built and safe for this.
