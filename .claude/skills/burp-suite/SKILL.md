---
name: burp-suite
description: Use Burp Suite for AUTHORIZED web-application security testing - proxying and intercepting HTTP(S)/WebSocket traffic, DAST scanning, Repeater/Intruder, testing authentication, registration, sessions, access control (IDOR) and JWTs, using BApp/Montoya extensions, and automating Burp via the REST/DAST APIs. Use when setting up Burp, testing login/registration/password-reset/session flows, running or triaging scans, cracking session/reset token randomness, or automating Burp in CI.
---

# Burp Suite

Burp Suite is PortSwigger's integrated platform for testing the security of web applications and APIs. It works as an intercepting HTTP(S)/WebSocket proxy that sits between your browser (or client) and the target, letting you observe, capture, modify, and replay every request and response, and then layer on manual and automated attack tooling (Repeater, Intruder, Sequencer, Decoder, Comparer) and, in the paid editions, a full crawler and vulnerability scanner (Crawl/Audit). Burp comes in three editions: **Community** (free; Proxy, Repeater, Decoder, Comparer, Sequencer, manual tools, and a throttled Intruder, but no automated scanner and no saved project files), **Professional** (paid per-user desktop tool; adds the Burp Scanner for automated Crawl/Audit, unrestricted Intruder, the BApp Store, project files, the Montoya extension API, BChecks, Bambdas, and access to the DAST/REST automation API), and **Enterprise Edition / Burp Suite DAST** (server-based, scheduled and CI-driven scanning across many sites, scan scheduling, role-based access, and a full REST/GraphQL API for integration). This skill uses modern Burp terminology throughout: **Crawl and Audit** (not "Spider/Scanner"), the **Montoya API** (not the legacy Extender/`IBurpExtender` API), and **Extensions** (not "Extender").

## Authorized use only

> **Test only systems you own or have explicit written permission to test.** Before running Proxy, Scanner, Intruder, or any automated tool against a target, confirm you have a signed scope/authorization (rules of engagement, penetration-test agreement, or bug-bounty program scope). Keep every request inside the authorized scope defined in **Target > Scope**, enable "and restrict to scope" so out-of-scope hosts are never touched, respect rate limits and testing windows, avoid destructive payloads on production data, and stop immediately if you stray outside scope or encounter systems you were not authorized to reach. Unauthorized testing is illegal in most jurisdictions (e.g. the US CFAA, the UK Computer Misuse Act) regardless of intent. Treat this as a hard gate on every workflow in this skill.

This skill targets a login / registration / account-management application. All examples assume that app is explicitly in scope for authorized testing.

## When to use this skill

Use this skill when you need to:

- **Set up Burp** - install, configure the proxy listener, install the CA certificate, and point a browser or client at Burp.
- **Intercept and inspect traffic** - capture and modify HTTP(S) and WebSocket requests/responses, triage Proxy history, and use **Bambdas** to auto-highlight/filter interesting requests (e.g. those carrying the session cookie or missing an anti-CSRF token).
- **Define scope and build a site map** - set target scope and crawl/browse the application.
- **Scan (Professional/Enterprise)** - run and triage automated Crawl and Audit (DAST) scans, and extend coverage with **BChecks** custom scan checks.
- **Deep-test manually** - use Repeater to iterate on single requests, send a **request group in parallel** (single-packet attack) to probe race conditions, and Intruder to fuzz/brute-force parameters.
- **Test authentication and registration** - login, MFA, registration, password-reset, and account-recovery flows.
- **Test session handling** - session fixation, session token strength (Sequencer), logout, cookie flags.
- **Test access control** - IDOR / broken object-level authorization, privilege escalation, forced browsing.
- **Analyze tokens** - assess randomness of session IDs and reset tokens; decode and attack JWTs (including `jwk`/`jku` header injection).
- **Extend Burp** - install BApp Store extensions, write Montoya API extensions, author **BChecks** and **Bambdas**, or use **Burp AI** features (Shadow Repeater, Explore Issue, Montoya AI API).
- **Automate Burp in CI** - drive scans and integrate results using the REST/DAST/GraphQL API.

## Core end-to-end workflow

The high-level flow for testing the in-scope application:

1. **Configure proxy + CA** - start Burp's Proxy listener (default `127.0.0.1:8080`), route the browser through it (or use Burp's embedded browser), and install/trust Burp's CA certificate so HTTPS is intercepted cleanly.
2. **Define scope** - in **Target > Scope**, add the target host(s) and enable "restrict to scope" so tools and logging ignore everything else.
3. **Browse / crawl to build the site map** - manually walk the login, registration, and account-management flows through the proxy, and (Pro) run a **Crawl** to discover content into **Target > Site map**.
4. **Triage in Proxy history** - review **Proxy > HTTP history**, apply **Bambda** filters/highlights to surface auth traffic, identify interesting requests (auth, tokens, IDs, redirects), and send them onward.
5. **Deep-test in Repeater / Intruder** - use **Repeater** to hand-iterate on individual requests (and send a grouped request in **parallel / single-packet attack** mode for register-once, coupon, 2FA, and reset-token race conditions), and **Intruder** to fuzz or brute-force parameters and enumerate identifiers.
6. **Scan (Professional)** - run an **Audit** on in-scope requests or a combined **Crawl and Audit** task to find vulnerabilities automatically, adding **BChecks** for app-specific patterns (e.g. weak reset-token format, missing `HttpOnly`, verbose errors).
7. **Analyze tokens / auth** - use **Sequencer** to measure session/reset-token randomness, **Decoder** to unpack encodings, and JWT tooling for token attacks.
8. **Report** - collect confirmed findings, use Pro's report generation or export issues, and document evidence with request/response pairs.

## Quick command / hotkey reference

Default keyboard shortcuts and common actions (Windows/Linux; use Cmd on macOS). Defaults shift between versions and OSes, so treat **Settings > User interface > Hotkeys** as the source of truth for your build.

| Action | Shortcut / Location |
| --- | --- |
| Send request to Repeater | `Ctrl+R` |
| Send request to Intruder | `Ctrl+I` |
| Switch to Proxy tab | `Ctrl+Shift+P` |
| Switch to Repeater tab | `Ctrl+Shift+R` |
| Switch to Intruder tab | `Ctrl+Shift+I` |
| Switch to Target tab | `Ctrl+Shift+T` |
| Send request (in Repeater) | `Ctrl+Space` |
| Forward intercepted request | `Ctrl+F` (or Forward button) |
| Toggle intercept on/off | Proxy > Intercept > Intercept is on/off |
| URL-encode selection | `Ctrl+U` |
| Cut / Copy / Paste | `Ctrl+X` / `Ctrl+C` / `Ctrl+V` |
| Search within message editor | `Ctrl+F` (in editor), or bottom Search bar |
| Add to scope | Right-click host in Target > "Add to scope" |
| Open embedded browser | Proxy > Intercept > "Open Browser" |
| Define Intruder payload positions | Select the value, click "Add §"; use "Clear §" to remove all markers (note: `Ctrl+A` only selects all text, it does not clear markers) |

## Reference files

Open the file that matches your current task. Each lives in `references/`.

| File | What's inside |
| --- | --- |
| `references/01-setup.md` | Installing and launching Burp, the three editions in detail, Proxy listener config, CA certificate install/trust, browser and embedded-browser setup, upstream proxies, project files, and user vs project settings. |
| `references/02-proxy-and-target.md` | **Proxy** (intercepting and editing HTTP(S)/WebSocket traffic, HTTP history triage, match/replace rules, filters, and **Bambda** highlight/filter snippets) and **Target** (Site map, Scope and rules of engagement, and crawling into the site map). |
| `references/03-repeater-and-intruder.md` | Manual iteration in **Repeater**, grouped/**parallel send (last-byte sync and single-packet attack) for race conditions**, and **Intruder** attack types (Sniper, Battering ram, Pitchfork, Cluster bomb), payload sets, payload processing, and result analysis. |
| `references/04-scanner-and-dast.md` | **Burp Scanner** (Crawl and Audit), scan configurations, live audit, issue triage, **BChecks** custom scan checks, and DAST/Enterprise scanning differences. |
| `references/05-auth-and-session-testing.md` | Testing login, registration, password reset, MFA, session fixation/logout, cookie flags, access control / IDOR, plus **JWT** attacks (including `jwk`/`jku` header injection), **CSRF**, **OAuth/OIDC**, **CORS** misconfiguration, and GraphQL auth-specific attacks. |
| `references/06-extensions.md` | Installing BApp Store extensions, writing **Montoya API** extensions, authoring **BChecks** and **Bambdas**, custom scan checks, and **Burp AI** / Montoya AI API integration. |
| `references/07-automation-and-apis.md` | Driving Burp programmatically: the Professional REST API, the Enterprise/DAST GraphQL API, headless/config-driven runs, the community `burp-rest-api` project, CI/CD integration and exit-code gating, private Collaborator servers, and Turbo Intruder scripting. |
| `references/08-tools-and-utilities.md` | **Decoder, Comparer, Sequencer**, **Collaborator** client, Clickbandit, CSRF PoC generator, Content discovery, **DOM Invader**, Logger, Organizer, and hotkey/settings reference. |
| `references/09-resources.md` | Curated official PortSwigger documentation, Web Security Academy learning paths, cheat sheets, extension/automation API references, community channels, complementary tooling, certification, and authorized-testing frameworks. |

## Key official resources

- Burp Suite documentation: https://portswigger.net/burp/documentation
- Web Security Academy (free labs): https://portswigger.net/web-security
- BApp Store: https://portswigger.net/bappstore
- Montoya API (extension development): https://portswigger.net/burp/documentation/desktop/extend-burp/extensions/creating
- BChecks (custom scan checks): https://portswigger.net/burp/documentation/scanner/bchecks and the check library at https://github.com/PortSwigger/BChecks
- Bambdas (custom filter/highlight snippets): https://portswigger.net/burp/documentation/desktop/extend-burp/bambdas
- Repeater grouped/parallel send (race conditions): https://portswigger.net/burp/documentation/desktop/tools/repeater/send-group
- Burp Suite REST/DAST API: https://portswigger.net/burp/documentation/enterprise/api-documentation
