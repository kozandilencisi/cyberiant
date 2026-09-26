# Resources

> **Authorized use only.** Every tool, workflow, and resource in this reference is intended for security testing that you are explicitly authorized to perform against systems that are in scope. Before running any active scan, crawl, intruder attack, or exploit against the login / registration / account-management application (or any other target), confirm you have written permission, a defined scope, and rules of engagement. Unauthorized testing of systems you do not own or lack permission to test is illegal in most jurisdictions. When in doubt, stop and re-confirm scope.

This document is a curated, current (Burp Suite 2024/2025) index of the official documentation, learning material, cheat sheets, extension/automation APIs, community channels, complementary tooling, certification, and authorized-testing frameworks that matter when using Burp Suite as part of an authorized web application security assessment. Unless otherwise noted, features described assume **Burp Suite Professional**; Community and Enterprise/DAST differences are called out inline.

This skill uses modern Burp terminology throughout: **Crawl and Audit** (not "Spider/Scanner"), the **Montoya API** (not the legacy Extender / `IBurpExtender` API), **BChecks** and **Bambdas** for no-Java customization, and **Burp AI** for the 2024/2025 assistive features.

---

## Edition Overview (Community vs Professional vs Enterprise/DAST)

Knowing which edition you are running determines which resources and features apply. PortSwigger renamed "Burp Suite Enterprise Edition" to **Burp Suite DAST** in 2024; you will see both names in the wild.

| Capability | Community (free) | Professional | Enterprise / DAST |
| --- | --- | --- | --- |
| Proxy / intercept / HTTP history | Yes | Yes | N/A (automated) |
| Repeater (incl. grouped/parallel single-packet send) | Yes | Yes | N/A |
| Intruder | Yes, but **heavily rate-throttled** | Yes, full speed | N/A |
| Crawl and Audit (automated scanner) | No | Yes | Yes (scheduled, at scale) |
| Burp Scanner / active + passive audit | No | Yes | Yes |
| BChecks (custom scan checks) | No (Pro/Enterprise scanner only) | Yes | Yes |
| Bambdas (custom filter/highlight snippets) | Yes | Yes | N/A |
| BApp Store extensions | Yes | Yes | Limited/curated |
| Montoya API extension support | Yes | Yes | N/A (extensions run in scan config where supported) |
| Burp AI (Shadow Repeater, Explore Issue, Montoya AI API) | No | Yes (opt-in, AI credits) | Partial (platform-dependent) |
| Burp Collaborator (OOB) | Public server only | Public or private server | Private server |
| Project files / save state | No (temporary only) | Yes | Managed by platform |
| REST API (drive scans) | No | Yes (local REST API) | Yes (full CI/CD + REST/GraphQL API) |
| CI/CD integration, scheduling, RBAC | No | No | Yes |
| Recorded login sequences | No | Yes | Yes |

- Official comparison: <https://portswigger.net/burp/pro> and <https://portswigger.net/burp/enterprise>
- Community limitations: <https://portswigger.net/burp/documentation/desktop/getting-started>

---

## Official PortSwigger Resources

### Documentation

The canonical documentation lives under the `portswigger.net/burp/documentation` tree. Bookmark these entry points.

| Resource | URL |
| --- | --- |
| Burp Suite documentation home | <https://portswigger.net/burp/documentation> |
| Desktop (Professional/Community) docs | <https://portswigger.net/burp/documentation/desktop> |
| Getting started | <https://portswigger.net/burp/documentation/desktop/getting-started> |
| Tools reference (Proxy, Repeater, Intruder, Scanner, etc.) | <https://portswigger.net/burp/documentation/desktop/tools> |
| Scanning / Crawl and Audit | <https://portswigger.net/burp/documentation/scanner> |
| BChecks (custom scan checks) | <https://portswigger.net/burp/documentation/desktop/tools/bchecks> |
| Bambdas (custom filter/highlight/match-replace snippets) | <https://portswigger.net/burp/documentation/desktop/bambdas> |
| Repeater grouped / parallel send (single-packet attack, race conditions) | <https://portswigger.net/burp/documentation/desktop/tools/repeater/send-group> |
| Burp Collaborator | <https://portswigger.net/burp/documentation/collaborator> |
| Burp AI (assistive features) | <https://portswigger.net/burp/documentation/desktop/ai> |
| Enterprise / DAST docs | <https://portswigger.net/burp/documentation/enterprise> |
| Montoya API (extensions) | <https://portswigger.net/burp/documentation/desktop/extensions> |
| Creating extensions (docs) | <https://portswigger.net/burp/documentation/desktop/extend-burp/extensions/creating> |
| REST API | <https://portswigger.net/burp/documentation/desktop/automated-scanning/rest-api> |

### Release notes

Check release notes to know which features exist in your build and to correlate behavior changes. Burp ships frequent releases across Early Adopter and Stable channels. Several features referenced in this skill are relatively recent: **BChecks** (2023.8+), **Bambdas** (2023.10+), **Repeater grouped/parallel single-packet send** (2023.9+), and the **Burp AI** features (2024/2025).

- Releases / changelog: <https://portswigger.net/burp/releases>
- Update within the app: **Burp menu (top-left) > Check for updates**, or **Settings > Suite > Updates** to switch between Stable and Early Adopter channels.

### Support center

- Support center / knowledge base: <https://portswigger.net/support>
- Contact support (Professional/Enterprise license required for direct support): <https://portswigger.net/support/contact>
- License management / account: <https://portswigger.net/users>

---

## Learning: Web Security Academy

The **PortSwigger Web Security Academy** is a free, hands-on training platform with interactive labs. It is the single best learning resource for the vulnerability classes Burp helps you find, and it maps directly onto the BSCP certification.

- Academy home: <https://portswigger.net/web-security>
- All topics: <https://portswigger.net/web-security/all-topics>
- All labs: <https://portswigger.net/web-security/all-labs>
- Learning paths: <https://portswigger.net/web-security/learning-paths>

### Academy topics organized by area

Especially relevant to a login / registration / account-management application are the **authentication**, **access control**, **session/JWT**, and **account takeover** topics.

| Area | Topic | URL |
| --- | --- | --- |
| **Authn / accounts** | Authentication vulnerabilities | <https://portswigger.net/web-security/authentication> |
| | JWT attacks (incl. `jwk`/`jku` header injection) | <https://portswigger.net/web-security/jwt> |
| | OAuth authentication | <https://portswigger.net/web-security/oauth> |
| | Account takeover / password reset | <https://portswigger.net/web-security/authentication/other-mechanisms> |
| **Access control** | Access control & IDOR | <https://portswigger.net/web-security/access-control> |
| **Injection** | SQL injection | <https://portswigger.net/web-security/sql-injection> |
| | Cross-site scripting (XSS) | <https://portswigger.net/web-security/cross-site-scripting> |
| | OS command injection | <https://portswigger.net/web-security/os-command-injection> |
| | NoSQL injection | <https://portswigger.net/web-security/nosql-injection> |
| **Client-side** | CSRF | <https://portswigger.net/web-security/csrf> |
| | Clickjacking | <https://portswigger.net/web-security/clickjacking> |
| | CORS misconfiguration | <https://portswigger.net/web-security/cors> |
| | DOM-based vulnerabilities | <https://portswigger.net/web-security/dom-based> |
| **Server-side** | SSRF | <https://portswigger.net/web-security/ssrf> |
| | XXE injection | <https://portswigger.net/web-security/xxe> |
| | File upload vulnerabilities | <https://portswigger.net/web-security/file-upload> |
| | Server-side template injection (SSTI) | <https://portswigger.net/web-security/server-side-template-injection> |
| | Path traversal | <https://portswigger.net/web-security/file-path-traversal> |
| | Business logic vulnerabilities | <https://portswigger.net/web-security/logic-flaws> |
| **Advanced** | HTTP request smuggling | <https://portswigger.net/web-security/request-smuggling> |
| | Web cache poisoning | <https://portswigger.net/web-security/web-cache-poisoning> |
| | Web cache deception | <https://portswigger.net/web-security/web-cache-deception> |
| | Insecure deserialization | <https://portswigger.net/web-security/deserialization> |
| | GraphQL API vulnerabilities | <https://portswigger.net/web-security/graphql> |
| | Prototype pollution | <https://portswigger.net/web-security/prototype-pollution> |
| | Race conditions | <https://portswigger.net/web-security/race-conditions> |
| | API testing | <https://portswigger.net/web-security/api-testing> |
| | Web LLM attacks | <https://portswigger.net/web-security/llm-attacks> |

### Recommended learning path

A pragmatic order for someone testing an auth/account app, from foundations to advanced:

1. **Foundations** – How the Academy works, using Burp Proxy + Repeater against a lab. Start here: <https://portswigger.net/web-security/getting-started>
2. **Authentication vulnerabilities** – Directly relevant: password brute force (Intruder), username enumeration, flawed MFA, password reset poisoning.
3. **Access control & IDOR** – Test that account A cannot read/modify account B's data.
4. **Session management & JWT** – Token handling, session fixation, JWT signature/`alg` attacks, and `jwk`/`jku` header injection.
5. **CSRF and CORS** – Especially on state-changing account endpoints (change email, change password) and credentialed cross-origin reads of profile data.
6. **SQL injection** and **XSS** – The two highest-value injection classes; practice both automated (Scanner) and manual (Repeater/Intruder).
7. **Business logic flaws and race conditions** – Registration/coupon/role logic and time-of-check-to-time-of-use flaws that scanners rarely catch.
8. **SSRF, XXE, deserialization, request smuggling** – Advanced server-side classes.
9. **API and GraphQL testing** – If the app exposes REST/GraphQL account APIs (alias/batching abuse, introspection of auth mutations).
10. **Mystery lab challenges** – Unlabeled labs that test whether you can identify the class yourself. Good BSCP prep.

Official mind-map style path with progress tracking: <https://portswigger.net/web-security/learning-paths>

---

## Cheat Sheets

### Burp Suite keyboard shortcuts

Most shortcuts are viewable and rebindable in-app via **Settings > User interface > Hotkeys** (search "hotkeys" in the settings search box). This is a **user setting** and is the source of truth for your build, because defaults shift between Burp versions and OSes.

| Action | Default shortcut (Windows/Linux) | macOS |
| --- | --- | --- |
| Send to Repeater | `Ctrl + R` | `Cmd + R` |
| Send to Intruder | `Ctrl + I` | `Cmd + I` |
| Switch to Proxy tab | `Ctrl + Shift + P` | `Cmd + Shift + P` |
| Switch to Repeater tab | `Ctrl + Shift + R` | `Cmd + Shift + R` |
| Switch to Intruder tab | `Ctrl + Shift + I` | `Cmd + Shift + I` |
| Switch to Target tab | `Ctrl + Shift + T` | `Cmd + Shift + T` |
| Issue request (in Repeater) | `Ctrl + Space` (Send) | `Cmd + Space`* |
| Forward intercepted request | `Ctrl + F` | `Cmd + F` |
| Toggle intercept on/off | `Ctrl + T` | `Cmd + T` |
| URL-encode selection | `Ctrl + U` | `Cmd + U` |
| URL-decode selection | `Ctrl + Shift + U` | `Cmd + Shift + U` |
| Base64-decode selection | `Ctrl + Shift + B` | `Cmd + Shift + B` |
| Copy | `Ctrl + C` | `Cmd + C` |
| Paste | `Ctrl + V` | `Cmd + V` |
| Cut | `Ctrl + X` | `Cmd + X` |
| Undo (message editor) | `Ctrl + Z` | `Cmd + Z` |
| Redo (message editor) | `Ctrl + Y` | `Cmd + Y` |
| Search within message editor | `Ctrl + F` (in-editor find bar) | `Cmd + F` |
| Go to next/previous history item | `Ctrl + . / Ctrl + ,` | `Cmd + . / Cmd + ,` |

**Important shortcut notes (common errors to avoid):**

- `Ctrl + Shift + R` **switches to the Repeater tool/tab**. It does **not** send a request. To send a request to Repeater use `Ctrl + R`; to send to Intruder use `Ctrl + I`.
- The tab-switch shortcuts are `Ctrl + Shift + R` (Repeater), `Ctrl + Shift + I` (Intruder), `Ctrl + Shift + T` (**Target**, not Repeater), and `Ctrl + Shift + P` (Proxy).
- In-editor find is `Ctrl + F`, **not** `Ctrl + S`. Older drafts of this reference listed `Ctrl + S` for search; that is incorrect.

\* On macOS `Cmd + Space` collides with Spotlight; check/rebind in Hotkeys settings. Because defaults shift between versions and OSes, treat **Settings > User interface > Hotkeys** as the source of truth for your build.

- Official hotkeys reference: <https://portswigger.net/burp/documentation/desktop/settings/user-interface/hotkeys>

### Common web-vulnerability cheat sheets (payloads and reference)

Use these for manual testing in Repeater/Intruder. Always test only in-scope targets.

| Cheat sheet | URL |
| --- | --- |
| PortSwigger XSS cheat sheet (interactive) | <https://portswigger.net/web-security/cross-site-scripting/cheat-sheet> |
| PortSwigger SQL injection cheat sheet | <https://portswigger.net/web-security/sql-injection/cheat-sheet> |
| OWASP Cheat Sheet Series (index) | <https://cheatsheetseries.owasp.org/> |
| OWASP Authentication Cheat Sheet | <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html> |
| OWASP Session Management Cheat Sheet | <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html> |
| OWASP Password Storage Cheat Sheet | <https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html> |
| PayloadsAllTheThings (payload collections) | <https://github.com/swisskyrepo/PayloadsAllTheThings> |
| SecLists (wordlists for Intruder/ffuf) | <https://github.com/danielmiessler/SecLists> |
| HackTricks (web pentest methodology) | <https://book.hacktricks.wiki/> |

---

## Extension Development and Customization

Burp supports three layers of customization, from lightest to heaviest:

- **Bambdas** — small Java snippets that filter, highlight, or match/replace in Proxy HTTP history, Logger, Organizer, and Intruder. No project build; you paste a snippet into the column filter. Ideal for auth triage (auto-highlight requests carrying the session cookie or missing an anti-CSRF token).
- **BChecks** — a purpose-built, no-Java DSL (Burp 2023.8+) for adding **passive and active scan checks** to Burp Scanner. Use it to codify app-specific patterns such as a weak reset-token format, a missing `HttpOnly`/`Secure` flag, or a verbose error signature, without writing a full extension.
- **Montoya API extensions** — full Java extensions for anything the above cannot express.

### Bambdas (custom filter/highlight snippets)

| Resource | URL |
| --- | --- |
| Bambdas documentation | <https://portswigger.net/burp/documentation/desktop/bambdas> |
| Community Bambdas repository | <https://github.com/PortSwigger/bambdas> |

### BChecks (custom scan checks)

| Resource | URL |
| --- | --- |
| BChecks documentation | <https://portswigger.net/burp/documentation/desktop/tools/bchecks> |
| Official BChecks library (ready-made and example checks) | <https://github.com/PortSwigger/BChecks> |

Author and manage BChecks under **Settings > Scanner > BChecks** (import a `.bcheck` file or write one inline). See `references/04-scanner-and-dast.md` and `references/06-extensions.md` for authoring workflows.

### Montoya API (Java extensions)

Modern Burp extensions are written against the **Montoya API** (introduced 2022), which replaced the legacy `IBurpExtender` / "Extender" API. Use Montoya for all new development.

| Resource | URL |
| --- | --- |
| Montoya API Javadoc | <https://portswigger.github.io/burp-extensions-montoya-api/javadoc/burp/api/montoya/MontoyaApi.html> |
| Montoya API repository | <https://github.com/PortSwigger/burp-extensions-montoya-api> |
| Official example extensions (Montoya) | <https://github.com/PortSwigger/burp-extensions-montoya-api-examples> |
| Creating extensions (docs) | <https://portswigger.net/burp/documentation/desktop/extend-burp/extensions/creating> |
| BApp Store (browse/publish extensions) | <https://portswigger.net/bappstore> |
| Montoya API on Maven Central | <https://central.sonatype.com/artifact/net.portswigger.burp.extensions/montoya-api> |

### Loading an extension in Burp

**Extensions** tab **> Installed > Add**, choose **Extension type** (Java or Python via Jython / Ruby via JRuby), select the JAR/script, and load. To browse and one-click install from the store: **Extensions > BApp Store**.

### Minimal Montoya extension (Java)

```java
package example;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

public class MyExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("My First Extension");
        api.logging().logToOutput("Hello from Montoya API");
    }
}
```

Add the API as a `compileOnly` dependency (Gradle):

```groovy
// build.gradle
plugins { id 'java' }
repositories { mavenCentral() }
dependencies {
    compileOnly 'net.portswigger.burp.extensions:montoya-api:2025.+'
}
// Build a fat JAR if you bundle dependencies, then load the JAR in Extensions > Add.
```

### Passively flag responses (example handler)

```java
import burp.api.montoya.http.handler.*;
import burp.api.montoya.http.message.responses.HttpResponse;

api.http().registerHttpHandler(new HttpHandler() {
    @Override
    public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent req) {
        return RequestToBeSentAction.continueWith(req);
    }
    @Override
    public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived resp) {
        if (resp.bodyToString().contains("stack trace")) {
            api.logging().logToOutput("Possible verbose error at: " + resp.initiatingRequest().url());
        }
        return ResponseReceivedAction.continueWith(resp);
    }
});
```

> For the same verbose-error check with no Java build, a **BCheck** is often the faster path — see `references/06-extensions.md`.

### Burp AI (2024/2025)

Burp Professional now ships opt-in AI-assisted features (require AI credits, and — like all AI features — should only be used against authorized targets you are comfortable sending to Burp's AI backend):

- **Shadow Repeater** — as you hand-iterate on a request in Repeater, generates additional variations of your recent edits in the background and surfaces anomalous responses.
- **Explore Issue** — AI-driven follow-up investigation of a scanner-reported issue.
- **Montoya AI API** — lets extensions call the model programmatically (`api.ai()`), so custom extensions can incorporate AI reasoning.

Docs: <https://portswigger.net/burp/documentation/desktop/ai>. See `references/03-repeater-and-intruder.md` and `references/06-extensions.md` for usage in context.

---

## Automation and CI/CD

> The full automation workflows, CLI examples, and CI exit-code gating live in `references/07-automation-and-apis.md`. This section is the resource index; URLs here are normalized to match that file.

### REST API (Burp Suite Professional)

Professional exposes a local REST API to programmatically launch scans and retrieve results. Enable it under **Settings > Suite > REST API** — set a bind address/port and generate an API key.

- REST API docs: <https://portswigger.net/burp/documentation/desktop/automated-scanning/rest-api>
- The interactive API definition is served locally (default) at `http://127.0.0.1:1337/` once enabled.

Start a scan with `curl`:

```bash
# Requires REST API enabled in Settings > Suite > REST API; API key if configured.
curl -s -X POST "http://127.0.0.1:1337/v0.1/scan" \
  -H "Content-Type: application/json" \
  -d '{
        "urls": ["https://target.example.com/login"],
        "scope": {
          "include": [{ "rule": "https://target.example.com/" }]
        }
      }'
# Response: 201 Created with a Location header holding the scan task ID.

# Poll status:
curl -s "http://127.0.0.1:1337/v0.1/scan/1"
```

### Burp Suite DAST / Enterprise API

Enterprise/DAST offers full CI/CD orchestration, scheduling, RBAC, and both REST and GraphQL APIs.

- DAST / Enterprise API docs: <https://portswigger.net/burp/documentation/enterprise/api-documentation>
- CI/CD integration overview: <https://portswigger.net/burp/documentation/enterprise/work-with-scan-results/integrations>

### burp-rest-api (community project)

An older but still-referenced community wrapper (originally by VMware, community-maintained) that exposes a headless REST API around older Burp versions for CI use — it predates the official REST API and is useful mainly for legacy pipelines.

- Repo: <https://github.com/vmware/burp-rest-api> (and community forks)

Note: for new automation, prefer the **official REST API** (Professional) or **DAST API** (Enterprise) over `burp-rest-api`, which is largely superseded.

---

## Community and Research

| Resource | URL |
| --- | --- |
| PortSwigger Research (blog) | <https://portswigger.net/research> |
| Daily Swig archive (news, now folded into research) | <https://portswigger.net/daily-swig> |
| PortSwigger user forum | <https://forum.portswigger.net/> |
| Web Security Academy (community discussion within forum) | <https://forum.portswigger.net/> |
| PortSwigger on X/Twitter | <https://twitter.com/PortSwigger> |
| PortSwigger YouTube | <https://www.youtube.com/@PortSwiggerTV> |
| PortSwigger on GitHub | <https://github.com/PortSwigger> |
| "Top 10 web hacking techniques" (annual, research) | <https://portswigger.net/research/top-10-web-hacking-techniques> |

James Kettle's ("albinowax") request smuggling, web cache, single-packet-attack race-condition, and HTTP desync research is published on the PortSwigger Research blog and is essential reading for advanced testing.

---

## Complementary and Alternative Tools (and how they hand off to Burp)

Burp is the hub of a manual assessment, but it pairs well with fast standalone scanners and fuzzers. The typical pattern is: **discover/fuzz with a fast CLI tool → route interesting traffic through Burp Proxy → confirm and exploit manually in Repeater/Intruder.**

### Routing other tools through Burp

Point any tool at Burp's proxy (default `127.0.0.1:8080`) to capture and manipulate its traffic. Export Burp's CA cert from **Proxy > Proxy settings > Import / export CA certificate** and trust it, or pass `-k`/insecure flags where appropriate for testing.

```bash
# Route ffuf through Burp so results appear in HTTP history:
ffuf -w /usr/share/seclists/Discovery/Web-Content/common.txt \
     -u https://target.example.com/FUZZ \
     -x http://127.0.0.1:8080 -k

# Route nuclei through Burp:
nuclei -u https://target.example.com \
       -proxy http://127.0.0.1:8080

# Route sqlmap through Burp (great for confirming an injection Burp Scanner flagged):
sqlmap -u "https://target.example.com/login" --data "user=a&pass=b" \
       --proxy="http://127.0.0.1:8080" --batch
```

### Tool summary

| Tool | Role | Hand-off to Burp | URL |
| --- | --- | --- | --- |
| **OWASP ZAP** | Full open-source alternative to Burp (proxy + active/passive scan + fuzzer) | Chain ZAP <-> Burp via upstream proxy; often used when a free scanner is required | <https://www.zaproxy.org/> |
| **ffuf** | Fast content/parameter/vhost fuzzer | `-x http://127.0.0.1:8080` to send hits into Burp for manual follow-up | <https://github.com/ffuf/ffuf> |
| **nuclei** | Template-based vulnerability scanner (CVEs, misconfigs, exposures) | `-proxy http://127.0.0.1:8080`; confirm findings in Repeater | <https://github.com/projectdiscovery/nuclei> |
| **sqlmap** | Automated SQL injection exploitation | Save the vulnerable request from Burp (`Copy to file` / `-r request.txt`) then `--proxy` back through Burp | <https://github.com/sqlmapproject/sqlmap> |
| **SecLists** | Wordlists for Intruder/ffuf payload positions | Load lists directly into Intruder payloads | <https://github.com/danielmiessler/SecLists> |
| **Amass / subfinder** | Subdomain discovery for scoping | Feed discovered in-scope hosts into Burp's target scope | <https://github.com/owasp-amass/amass> |

Save a request from Burp for sqlmap: right-click a request in Proxy/Repeater **> Copy to file** (or select-all and copy), save as `request.txt`, then:

```bash
sqlmap -r request.txt --batch --risk 2 --level 3 -p username
```

---

## Certification: Burp Suite Certified Practitioner (BSCP)

The **BSCP** is PortSwigger's practical certification proving hands-on web security testing skill with Burp. It is scenario-based: you must find and exploit vulnerabilities across two applications within a time limit, retrieving a specific secret to prove exploitation.

- BSCP home: <https://portswigger.net/web-security/certification>
- Exam details / how it works: <https://portswigger.net/web-security/certification/how-it-works>
- Preparation: complete the Web Security Academy learning paths and all lab topics; the exam draws directly from Academy vulnerability classes.

Practical prep tips:
- Master Repeater and Intruder muscle memory (the exam is time-boxed).
- Know the "mystery" lab format — you must classify the vulnerability yourself.
- Practice the full chain: enumerate low-priv user, escalate to admin, exfiltrate the admin's data.

---

## Authorized-Testing Resources (Scoping, RoE, Methodology)

> Reminder: define and confirm scope **before** touching a target. Keep the authorization letter / statement of work and the rules of engagement available for the duration of the engagement.

### Scoping and rules of engagement

Set the tested scope precisely inside Burp so automated tools stay in-bounds:

1. **Target > Scope settings** (or **Settings > Project > Scope**). Add include rules for the exact hosts/paths in your authorization; add exclude rules for anything explicitly out of scope (e.g., third-party SSO, payment providers, logout/self-destructive endpoints).
2. Enable **"Restrict Burp Proxy to in-scope items"** and configure Scanner/tools to audit in-scope only, so a stray click or crawl does not hit an unauthorized host.
3. For destructive/state-changing endpoints (delete account, mass email), coordinate timing and add exclusions or use manual-only testing per the RoE.

- Burp scope docs: <https://portswigger.net/burp/documentation/desktop/settings/project/scope>

### Rules-of-engagement / scoping references

| Resource | URL |
| --- | --- |
| **OWASP Web Security Testing Guide (WSTG)** | <https://owasp.org/www-project-web-security-testing-guide/> |
| WSTG latest (stable) content | <https://owasp.org/www-project-web-security-testing-guide/stable/> |
| **PTES (Penetration Testing Execution Standard)** | <http://www.pentest-standard.org/> |
| PTES – Pre-engagement Interactions (scoping/RoE) | <http://www.pentest-standard.org/index.php/Pre-engagement> |
| OWASP Application Security Verification Standard (ASVS) | <https://owasp.org/www-project-application-security-verification-standard/> |
| NIST SP 800-115 (Technical Guide to Information Security Testing) | <https://csrc.nist.gov/pubs/sp/800/115/final> |
| OWASP Top 10 | <https://owasp.org/www-project-top-ten/> |
| OWASP API Security Top 10 | <https://owasp.org/API-Security/> |

### Methodology mapping for an auth/account app

Use WSTG identifiers to structure coverage and reporting. High-value categories for a login/registration/account-management app:

- **WSTG-IDNT** – Identity management (registration, account provisioning, username policy/enumeration).
- **WSTG-ATHN** – Authentication (credentials over encrypted channel, default creds, lockout, brute force, remember-me, password reset, MFA).
- **WSTG-ATHZ** – Authorization (path traversal, privilege escalation, IDOR on account resources).
- **WSTG-SESS** – Session management (cookie attributes, fixation, logout, timeout, CSRF).
- **WSTG-INPV** – Input validation (SQLi, XSS, injection on all account fields).
- **WSTG-BUSL** – Business logic (workflow abuse, registration/coupon logic, race conditions).

Cross-reference each WSTG test with the corresponding Web Security Academy topic (above) for exploitation techniques, and reproduce/confirm every finding in Burp Repeater before reporting.

---

## Where each topic is covered in this skill

For the hands-on workflows behind the resources above, open the matching reference file:

| Topic | File |
| --- | --- |
| Install, editions, proxy listener, CA cert, project vs user settings | `references/01-setup.md` |
| Proxy intercept/history, match-replace, **Bambda** filters/highlights, Target scope, crawling | `references/02-proxy-and-target.md` |
| Repeater, **grouped/parallel single-packet send** for races, Intruder attack types | `references/03-repeater-and-intruder.md` |
| Burp Scanner (Crawl and Audit), scan configs, **BChecks**, DAST differences | `references/04-scanner-and-dast.md` |
| Auth/registration/reset/MFA, sessions, IDOR, **JWT (`jwk`/`jku`)**, CSRF, **CORS**, GraphQL auth attacks | `references/05-auth-and-session-testing.md` |
| BApp install, **Montoya API**, **BChecks**, **Bambdas**, **Burp AI** / Montoya AI API | `references/06-extensions.md` |
| REST API, DAST GraphQL API, headless runs, `burp-rest-api`, CI/CD, Turbo Intruder | `references/07-automation-and-apis.md` |
| Decoder, Comparer, Sequencer, Collaborator, Clickbandit, CSRF PoC, Content discovery, DOM Invader, Logger, Organizer, hotkeys | `references/08-tools-and-utilities.md` |
