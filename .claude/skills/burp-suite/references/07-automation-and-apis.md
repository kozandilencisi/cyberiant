# Automation & APIs

> **Authorized-use note.** Every technique in this reference is intended for testing web applications you own or have explicit, written permission to assess, and only within the agreed scope, rate limits, and testing window. Automated scanning and high-throughput attacks (Burp Scanner, Turbo Intruder, CI-triggered DAST) generate real, potentially destructive traffic — they can create accounts, lock users out, fill databases, and trigger alerts. Never point automation at third-party infrastructure without authorization. Confirm scope before wiring any of this into a pipeline, and prefer non-production or dedicated test environments for the login / registration / account-management app under test.

This reference covers how to drive Burp Suite programmatically: the Professional REST API, the Enterprise / DAST GraphQL (and REST) API, headless and config-driven runs, the community `burp-rest-api` project, CI/CD integration (including PortSwigger's official CI plugins and generic driver), report generation and exit-code gating, running a private Collaborator server, and Turbo Intruder scripting.

**Related references in this skill:** `04-scanner-and-dast.md` (Crawl/Audit scanner configuration and DAST concepts), `06-extensions.md` (Montoya API, BChecks, Bambdas, Burp AI), `03-repeater-and-intruder.md` (Intruder and manual race-condition testing), `09-resources.md` (canonical links).

---

## Edition capability matrix

Automation surface differs sharply by edition. Pick the right tool for the job before writing any glue code.

| Capability | Community | Professional | Enterprise Edition / DAST |
|---|---|---|---|
| Manual tools (Proxy, Repeater, Intruder) | Yes (Intruder throttled) | Yes (full speed) | N/A (server product) |
| Burp Scanner (Crawl & Audit) | No | Yes (interactive, single machine) | Yes (scalable, scheduled) |
| Official REST API | No | Yes (local, single scan model) | Yes (DAST REST API, for migration) |
| GraphQL API | No | No | Yes (primary DAST API) |
| Headless / unattended scans | No | Limited (via REST API + `--unpause-spider-and-scanner`) | Yes (native) |
| Scheduling | No | No | Yes |
| Montoya API extensions | Yes | Yes | Deployed as scan-time extensions |
| Custom scan checks without Java (BChecks) | Yes (loadable) | Yes | Yes (deployable to the scan library) |
| CI/CD integration | No | Via REST API | Native (official Jenkins/TeamCity plugins + generic driver for GitHub Actions, GitLab, Azure DevOps, CircleCI, Bitbucket, Bamboo) |
| Turbo Intruder | Yes (extension) | Yes | N/A |

Key references:
- Burp Suite Professional docs: <https://portswigger.net/burp/documentation/desktop>
- Burp Suite DAST (formerly Enterprise Edition) docs: <https://portswigger.net/burp/documentation/dast>
- Web Security Academy (learning platform): <https://portswigger.net/web-security>

---

## Burp Suite Professional REST API

Burp Professional ships a small, local REST API whose primary job is to start scans and poll their status/results. It is deliberately minimal — it is not a full remote-control API for Proxy/Repeater. For deep extension logic use the Montoya API instead (see `06-extensions.md`).

Official reference (REST API settings and usage): <https://portswigger.net/burp/documentation/desktop/settings/suite/rest-api>
Background / design blog: <https://portswigger.net/blog/burps-new-rest-api>

> **Note on doc paths.** Older paths such as `/desktop/automated-scanning/rest-api` and `/desktop/automation/rest-api` no longer resolve (404). The current canonical page lives under **Settings → Suite → REST API**: `/desktop/settings/suite/rest-api`. The live, version-matched interactive API docs are always served by Burp itself at the API root (see below) — treat that as the authoritative endpoint/field reference for your build.

### Enabling the REST API

1. In Burp, go to **Settings** (top menu) → **Suite** → **REST API**. This is a *user-level* setting (it applies across projects on the machine), not a project setting.
2. Tick **Service running**.
3. Set the **Address** and **Port** (default `127.0.0.1:1337`). Keep it bound to loopback unless you have a specific, firewalled reason to expose it. PortSwigger explicitly warns against binding to non-loopback interfaces on untrusted networks.
4. Under **API keys**, click **New** to generate a key. Copy it immediately — the value is shown only at creation time. Give it a descriptive name (e.g. `ci-scanner`). You can disable/enable individual keys via their checkboxes.
5. Avoid the **Allow access without API key** option; without a key, anyone with network access to the port can drive Burp and read its data.

Security notes:
- The API serves plain HTTP on the bound interface (no built-in TLS). Do not expose it to untrusted networks. If remote access is required, front it with an SSH tunnel or a reverse proxy that terminates TLS and enforces auth.
- Always create a key. Treat keys as secrets — they can only be retrieved at creation time.

### URL structure and authentication

The key is embedded in the URL path, not a header:

```
http://127.0.0.1:1337/{API_KEY}/v0.1/{endpoint}
```

If you allowed access without a key (not recommended), omit that segment:

```
http://127.0.0.1:1337/v0.1/{endpoint}
```

The interactive documentation and version banner are served at the API root — browse this in a browser to get the exact schema for your build:

```
http://127.0.0.1:1337/{API_KEY}/
```

### Endpoints

The v0.1 API is intentionally small:

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/v0.1/` | API metadata / interactive docs |
| `POST` | `/v0.1/scan` | Start a new scan; returns `Location` header with the scan task ID |
| `GET` | `/v0.1/scan/{task_id}` | Retrieve scan status, metrics, and issues found so far |
| `GET` | `/v0.1/knowledge_base/issue_definitions` | List all issue types Burp can report |

### Starting a scan

`POST` a JSON body to `/scan`. Minimal example (crawl + audit of one URL):

```bash
API_KEY="YOUR_API_KEY"
BASE="http://127.0.0.1:1337/${API_KEY}/v0.1"

curl -s -i -X POST "${BASE}/scan" \
  -H "Content-Type: application/json" \
  -d '{
    "urls": ["https://target.example.com/login"]
  }'
```

The response is `201 Created` with a `Location` header like `Location: 1` — that number is the task ID.

A richer, authenticated scan of the login/registration app, using application login credentials, a named scan configuration, and scope control:

```bash
curl -s -i -X POST "${BASE}/scan" \
  -H "Content-Type: application/json" \
  -d '{
    "urls": ["https://target.example.com/"],
    "name": "login-register-manage nightly",
    "scope": {
      "include": [{ "rule": "https://target.example.com/" }],
      "exclude": [{ "rule": "https://target.example.com/logout" }]
    },
    "application_logins": [
      {
        "type": "UsernameAndPasswordLogin",
        "username": "testuser@example.com",
        "password": "TestPassw0rd!"
      }
    ],
    "scan_configurations": [
      { "type": "NamedConfiguration", "name": "Audit checks - light active" }
    ],
    "resource_pool": { "name": "default" }
  }'
```

Notes on the body:
- `urls` — seed URLs. Burp crawls from here subject to scope.
- `name` — free-text label shown in the dashboard.
- `scope.include` / `scope.exclude` — array of rule objects; `rule` is a URL prefix (or a regex when `"rule_type": "regex"` is supported by your build).
- `application_logins` — recorded or credential-based logins so the scanner can reach authenticated flows. For complex login sequences (multi-step, CSRF tokens), record a login sequence in the desktop UI and reference it, rather than plain username/password. See `04-scanner-and-dast.md` for recorded login sequences.
- `scan_configurations` — either `NamedConfiguration` (a config saved in the UI, referenced by name) or `CustomConfiguration` (inline JSON exported from **Settings → export**). Built-in names include `Crawl strategy - fastest`/`most complete`, `Audit checks - all`/`light active`/`critical issues only`, `Minimize false positives`, etc. Custom checks written as **BChecks** (no-Java DSL) are picked up by the audit when loaded/deployed — see "Custom checks in automation" below.
- `resource_pool` — controls concurrency and rate limiting; create pools in **Settings → Resource pools** to throttle politely.

### Retrieving scan status and results

Poll the task ID:

```bash
curl -s "${BASE}/scan/1" | jq .
```

Key response fields:
- `scan_status` — one of `initializing`, `crawling`, `auditing`, `succeeded`, `paused`, `failed`.
- `scan_metrics` — counts: `crawl_requests_made`, `audit_requests_made`, `total_elapsed_time`, `issue_events`, `crawl_and_audit_progress` (0–100).
- `issue_events` — array of found issues, each with `issue.name`, `issue.severity` (`high`/`medium`/`low`/`info`), `issue.confidence` (`certain`/`firm`/`tentative`), `issue.path`, `issue.description`, and evidence.

A polling loop that waits for completion and dumps issues:

```bash
#!/usr/bin/env bash
set -euo pipefail
API_KEY="YOUR_API_KEY"
BASE="http://127.0.0.1:1337/${API_KEY}/v0.1"
TASK_ID="$1"

while :; do
  RESP="$(curl -s "${BASE}/scan/${TASK_ID}")"
  STATUS="$(echo "$RESP" | jq -r '.scan_status')"
  PROGRESS="$(echo "$RESP" | jq -r '.scan_metrics.crawl_and_audit_progress // 0')"
  echo "status=${STATUS} progress=${PROGRESS}%"
  case "$STATUS" in
    succeeded|failed|paused) break ;;
  esac
  sleep 15
done

echo "$RESP" | jq '.issue_events[].issue | {name, severity, confidence, path}'
```

Full Python client for the same flow (start, poll, summarize by severity):

```python
import time
import requests

API_KEY = "YOUR_API_KEY"
BASE = f"http://127.0.0.1:1337/{API_KEY}/v0.1"

def start_scan(target):
    body = {
        "urls": [target],
        "name": "automated scan",
        "scan_configurations": [
            {"type": "NamedConfiguration", "name": "Audit checks - light active"}
        ],
    }
    r = requests.post(f"{BASE}/scan", json=body)
    r.raise_for_status()
    # Task ID is the last path segment of the Location header
    return r.headers["Location"].strip("/")

def wait(task_id, poll=15):
    while True:
        r = requests.get(f"{BASE}/scan/{task_id}")
        r.raise_for_status()
        data = r.json()
        status = data.get("scan_status")
        prog = data.get("scan_metrics", {}).get("crawl_and_audit_progress", 0)
        print(f"status={status} progress={prog}%")
        if status in ("succeeded", "failed", "paused"):
            return data
        time.sleep(poll)

def summarize(data):
    counts = {}
    for ev in data.get("issue_events", []):
        sev = ev["issue"]["severity"]
        counts[sev] = counts.get(sev, 0) + 1
    return counts

if __name__ == "__main__":
    tid = start_scan("https://target.example.com/login")
    result = wait(tid)
    print(summarize(result))
```

### Limitations of the Pro REST API

- One scan model — no site tree, no scheduling, no multi-scan orchestration. That is Enterprise/DAST's job.
- The API only starts scans and returns issues; it does not export a formatted report. For HTML/XML reports from a Pro scan, use the desktop **Report** function or run headless with a project file (see below).
- Burp must be running (GUI or headless) for the API service to respond.

---

## Montoya API (the modern extension API)

The **Montoya API** (package `burp.api.montoya`) is the current, supported Java/Kotlin API for building Burp extensions, replacing the legacy Extender interfaces (`IBurpExtender`, `IBurpExtenderCallbacks`). Use it for custom scan checks, session-handling logic, custom Intruder payloads, and programmatic access to Burp's tools from inside the JVM. Full coverage — including the **Montoya AI API** for calling Burp AI from an extension — is in `06-extensions.md`.

- Docs & Javadoc: <https://portswigger.net/burp/documentation/desktop/extend-burp/extensions/creating> and <https://portswigger.github.io/burp-extensions-montoya-api/javadoc/>
- GitHub (interface + examples): <https://github.com/PortSwigger/burp-extensions-montoya-api> and <https://github.com/PortSwigger/burp-extensions-montoya-api-examples>

Minimal extension entry point:

```java
package example;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

public class MyExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("My Extension");
        api.logging().logToOutput("Loaded.");
        // e.g. register a custom scan check, HTTP handler, or context menu item
    }
}
```

Load via **Extensions → Installed → Add** (select the built JAR). Extensions also run inside Enterprise/DAST scans when uploaded to the extension library.

### Custom checks in automation: BChecks vs Montoya

When you need a scan (interactive, headless, or CI-driven) to flag something Burp does not check out of the box, you have two paths:

- **BChecks** (Burp 2023.8+) — a lightweight, no-Java DSL for passive and active scan checks. Because a BCheck is a plain text file, it is trivial to version-control and deploy: drop it into **Scanner → BChecks** in Pro, or add it to the scan library in DAST/Enterprise, and it participates in every audit automatically — including scans launched by the REST/GraphQL APIs. Ideal for login/registration checks such as a weak/guessable password-reset token pattern, a missing `HttpOnly`/`Secure` flag on the session cookie, or a verbose error that leaks stack traces. Docs: <https://portswigger.net/burp/documentation/desktop/tools/bchecks>. Ready-made + community library: <https://github.com/PortSwigger/BChecks>. Full authoring guide in `06-extensions.md`.
- **Montoya scan checks** — when logic exceeds what the BCheck DSL can express (stateful checks, complex parsing), write a `ScanCheck` extension in Java/Kotlin. See `06-extensions.md`.

For config-as-code, store BCheck files alongside your scan configuration JSON in the repo so custom checks are reviewed and deployed with the pipeline.

---

## Burp Suite Enterprise Edition / DAST GraphQL API

Enterprise Edition (rebranded **Burp Suite DAST** in 2024) is the server product for scheduled, scalable, multi-site scanning. Its primary API is **GraphQL**; a **REST API** is also provided, chiefly as a familiar migration path for teams coming from Burp Professional.

Official references:
- API overview: <https://portswigger.net/burp/documentation/dast/user-guide/api-documentation>
- GraphQL API: <https://portswigger.net/burp/documentation/dast/user-guide/api-documentation/graphql-api>
- Getting started (GraphQL): <https://portswigger.net/burp/documentation/dast/user-guide/api-documentation/graphql-api/getting-started>
- Common tasks (GraphQL): <https://portswigger.net/burp/documentation/dast/user-guide/api-documentation/graphql-api/graphql-common-tasks>
- REST API (DAST): <https://portswigger.net/burp/documentation/dast/user-guide/api-documentation/rest>
- Full GraphQL schema browser: <https://portswigger.net/burp/extensibility/dast/graphql-api/index.html>

> **Note on doc paths.** The old `/burp/documentation/enterprise/api-documentation` path now redirects into the DAST user guide above. Use the `/dast/user-guide/api-documentation` paths.

### Enabling and authenticating

1. In the DAST web UI, an administrator creates a dedicated **API user** (roles apply to API users exactly as to interactive users, so scope the user to only what the pipeline needs).
2. Generate an **API key** for that user. Copy it once — it is shown only at creation.
3. The GraphQL API uses a single endpoint (all operations are `POST`ed here):

```
https://<dast-host>/graphql/v1
```

4. Authenticate with the key in the `Authorization` header:

```
Authorization: <API_KEY>
```

(Confirm the exact scheme against your instance's live API docs page, which matches your version.) PortSwigger recommends building/testing GraphQL calls in **Insomnia**, which integrates with their published schema and can export a request to `curl` or code.

Interactive schema explorer: your instance serves a schema browser under the API area — use it (or the public schema link above) to discover the exact field, query, and mutation names for your version, since the schema evolves.

### Core concepts

| Object | Meaning |
|---|---|
| **Site** | A logical target (a URL scope, login config, scan config). Sites are organized in **folders**. |
| **Scan** | An execution against a site (or ad-hoc URL). |
| **Schedule** | A recurring or one-off trigger that launches scans for a site. |
| **Scan configuration** | Reusable audit/crawl settings (built-in or custom). |
| **Report** | Exportable results (HTML, PDF, XML, CSV) for a scan or site. |

> The GraphQL examples below use representative mutation/field names. Because the schema changes between releases, verify names against your instance's schema browser or the schema link above before wiring them into a pipeline.

### Querying sites

```graphql
query ListSites {
  sites {
    id
    name
    scope { startUrls }
  }
}
```

```bash
curl -s https://dast.example.com/graphql/v1 \
  -H "Authorization: ${DAST_API_KEY}" \
  -H "Content-Type: application/json" \
  -d '{"query":"query { sites { id name scope { startUrls } } }"}' | jq .
```

### Creating a site

```graphql
mutation CreateSite {
  create_site(input: {
    parent_id: "0",
    name: "login-register-manage",
    scope_v2: {
      start_urls: ["https://target.example.com/"],
      in_scope_url_prefixes: ["https://target.example.com/"],
      out_of_scope_url_prefixes: ["https://target.example.com/logout"]
    },
    scan_configuration_ids: ["<builtin-config-id>"]
  }) {
    site { id name }
  }
}
```

### Launching a scan

```graphql
mutation StartScan {
  create_scan(input: {
    site_id: "42",
    scan_configuration_ids: ["<config-id>"]
  }) {
    scan { id status }
  }
}
```

Ad-hoc / scheduled run of a site:

```graphql
mutation AdHoc {
  create_schedule_item(input: {
    site_id: "42",
    scan_configuration_ids: ["<config-id>"],
    schedule: { initial_run_time: "2026-01-01T02:00:00Z" }
  }) {
    schedule_item { id }
  }
}
```

### Polling scan status and issues

```graphql
query ScanStatus($id: ID!) {
  scan(id: $id) {
    id
    status
    metrics {
      crawl_request_count
      audit_request_count
      issue_count_by_severity { severity count }
    }
    issues {
      severity
      confidence
      name
      path
    }
  }
}
```

### Scheduling recurring scans

Schedules attach to a site and define recurrence (RRULE-style or interval, depending on version):

```graphql
mutation Nightly {
  create_schedule_item(input: {
    site_id: "42",
    scan_configuration_ids: ["<config-id>"],
    schedule: {
      rrule: "FREQ=DAILY;BYHOUR=2;BYMINUTE=0",
      timezone: "Australia/Sydney"
    }
  }) {
    schedule_item { id }
  }
}
```

### Generating reports via GraphQL

Enterprise/DAST reports are typically requested per scan and then downloaded:

```graphql
mutation Report {
  create_report(input: {
    scan_id: "999",
    report_type: HTML          # HTML | PDF | XML | CSV depending on version
  }) {
    report { id download_url }
  }
}
```

Then fetch `download_url` with the same `Authorization` header. Some versions expose report generation as a query with a signed URL; check your instance's live API docs.

### DAST REST API (migration path)

For teams already comfortable with the Professional REST API, DAST exposes a REST surface that maps onto the same objects (sites, scans, reports). It is intended to make migration straightforward rather than to replace GraphQL, which remains the fuller-featured, recommended API for new integrations. Reference: <https://portswigger.net/burp/documentation/dast/user-guide/api-documentation/rest>.

### Enterprise headless / config-as-code

DAST/Enterprise also supports **scan configurations as JSON** (exported from the UI or authored by hand) and CI plugins that reference site IDs. For fully declarative "config as code," store the exported scan configuration JSON (and any BCheck files) in your repo and apply it via GraphQL mutations in a bootstrap script.

---

## Headless / unattended runs

### Burp Professional headless

Burp Pro can run without a GUI, which is what makes it usable in CI. Combine headless mode with the REST API to start scans and with project files to capture results.

```bash
java -Djava.awt.headless=true \
  -jar burpsuite_pro.jar \
  --project-file=/work/scan.burp \
  --config-file=/work/burp-config.json \
  --unpause-spider-and-scanner
```

Flags:
- `-Djava.awt.headless=true` — no GUI; required on servers with no display.
- `--project-file=` — creates or opens a project file (`.burp`). Results persist here; you can reopen it in a desktop Burp to browse issues or generate a report.
- `--config-file=` — one or more user/project config JSON files exported from **Settings → Save/Export**. Repeat the flag to layer multiple configs.
- `--unpause-spider-and-scanner` — start any queued crawl/audit tasks immediately (in older terminology "spider"; the flag name is retained for compatibility).
- `--use-defaults` — ignore any saved config and start clean.
- `--disable-extensions` — start without loading extensions (useful for deterministic CI).
- `--auto-repair` — repair a corrupted project file.
- `--diagnostics` — print environment diagnostics.

You still need a license. In headless CI, activate once on the runner or use a floating/loaner license per PortSwigger's licensing guidance; do not bake a license key into a shared image.

Typical CI recipe for Pro:
1. Launch headless Burp with the REST API enabled (configure the API in the config file, or pre-enable it in the saved user settings baked into the project).
2. `POST /scan` to start.
3. Poll `GET /scan/{id}`.
4. Generate a report (open the project file in a reporting step, or parse `issue_events` JSON directly and synthesize your own report / SARIF).
5. Shut Burp down.

Enabling the REST API from a config file (excerpt of an exported user settings JSON) so headless Burp answers on start:

```json
{
  "user_options": {
    "misc": {
      "api": {
        "enabled": true,
        "listen_mode": "loopback_only",
        "port": 1337,
        "insecure_mode": false
      }
    }
  }
}
```

(Field names vary by version — export a working config from a desktop Burp that already has the API enabled, then reuse that JSON as the source of truth.)

### Burp Enterprise / DAST headless

DAST is server-native — scan agents run unattended by design. "Headless" for DAST means driving it entirely through the GraphQL/REST API or a CI plugin; no desktop is involved. Agents scale horizontally; the machine running your pipeline only needs network access to the DAST host and an API key. (CI-driven scans, below, are a distinct mode where an ephemeral scanner runs *inside* the CI job — no persistent site required.)

---

## Config-driven scans

Both editions support externalized configuration so scans are reproducible and reviewable in version control.

- **Scan configuration**: audit checks, crawl aggressiveness, error handling. Export from the **Settings → Scan** area, or use built-in named configs. Custom checks travel here too — reference BCheck files and Montoya scan-check JARs.
- **Project options**: scope, session handling, upstream proxies, TLS.
- **Login sequences**: recorded browser sequences for authenticated crawling — essential for a login/registration app where most functionality is behind auth. Record in the desktop UI (**Settings → Sessions → Recorded login sequences**, or the scan launch dialog) and reference by name or embed in the scan config. See `04-scanner-and-dast.md`.

Store these JSON files in the repo (e.g. `.burp/scan-config.json`, `.burp/scope.json`, `.burp/checks/*.bcheck`) and pass them via `--config-file` (Pro) or apply via GraphQL (DAST). Treat them as code: review changes, and never commit credentials inside them — inject login credentials at runtime from CI secrets.

---

## The community `burp-rest-api` project

`burp-rest-api` (originally by VMware, now archived) is an open-source extension that wrapped older Burp versions to expose a REST API for CI use, from before PortSwigger shipped an official one.

- Canonical repo: <https://github.com/vmware-archive/burp-rest-api> (the original `vmware/burp-rest-api` was renamed to `vmware-archive/` and the repository is **archived / read-only**). Community forks and helpers exist (e.g. `anandtiwarics/python-burp-rest-api`, `0xdevalias/docker-burp-rest-api`).
- It provided endpoints to configure scope, drive the (legacy) spider and scanner, and pull results as JSON/XML/HTML.

**Caveats — read before using:**
- **Largely superseded.** Since Burp Pro shipped the official REST API and the new Crawl/Audit scanner, `burp-rest-api` is mostly of historical/legacy interest. Prefer the official REST API (Pro) or GraphQL/REST (DAST).
- **Compatibility.** It targets older Burp releases and the legacy scanner/spider engine; it may not work with current Burp builds or the modern scanner.
- **Maintenance.** Archived and community-maintained, not officially supported by PortSwigger. Do not assume any security or compatibility updates.
- **Security.** As with any self-hosted API in front of a security tool, bind to loopback, add auth, and never expose it publicly.

Use it only when you are constrained to an old Burp version that lacks the official API, and even then plan a migration path.

---

## CI/CD integration patterns

Goal: on each pipeline run (nightly, or on PR to the login/registration app), trigger a scan, wait for it, and **fail the build if issues at or above a severity threshold are found** — while handling API keys safely.

### General pattern

1. Provision Burp (Pro headless container, or reachable DAST host / CI-driven scanner).
2. Trigger scan via REST (Pro) or GraphQL (DAST), passing scope + login creds from secrets.
3. Poll to completion with a sane timeout.
4. Fetch issues, count by severity, and **exit non-zero** if the threshold is exceeded.
5. Publish the report (and SARIF where available) as a build artifact / code-scanning upload.

### Official DAST CI/CD integrations

PortSwigger ships first-party CI/CD support for DAST/Enterprise. Prefer these over hand-rolled `curl` glue when available:

- **CI-driven scans** — an ephemeral instance of Burp Scanner runs inside a Docker container in your CI job and scans a specified URL locally; results are saved as a **JUnit** or **Burp XML** file that your pipeline (and the DAST dashboard) can consume. This needs no persistent site. Docs: <https://portswigger.net/burp/documentation/dast/user-guide/ci-cd/ci-driven-scans>.
- **Official plugins**: **Jenkins** (<https://portswigger.net/burp/documentation/dast/user-guide/ci-cd/plugins/jenkins>) and **TeamCity** (<https://portswigger.net/burp/documentation/dast/user-guide/ci-cd/plugins/teamcity>) add a native build step that launches a scan and sets the build result from findings.
- **Generic driver** — a platform-agnostic command-line driver integrates DAST with any other CI system, including **GitHub Actions, GitLab CI, Azure DevOps, CircleCI, Bitbucket Pipelines, and Bamboo**; settings are passed as command-line parameters. Overview: <https://portswigger.net/burp/documentation/dast/user-guide/ci-cd/plugins/ci-cd-platform-overview>. CI/CD hub: <https://portswigger.net/burp/documentation/dast/user-guide/ci-cd>.

### Severity gating script (Pro REST API)

```python
#!/usr/bin/env python3
"""Fail the build if any issue >= threshold severity is found."""
import os, sys, time, requests

API_KEY = os.environ["BURP_API_KEY"]
TARGET = os.environ["SCAN_TARGET"]
BASE = f"http://127.0.0.1:1337/{API_KEY}/v0.1"
THRESHOLD = os.environ.get("FAIL_ON", "high")  # high|medium|low

ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3}
gate = ORDER[THRESHOLD]

def start():
    body = {
        "urls": [TARGET],
        "application_logins": [{
            "type": "UsernameAndPasswordLogin",
            "username": os.environ["APP_USER"],
            "password": os.environ["APP_PASS"],
        }],
        "scan_configurations": [
            {"type": "NamedConfiguration", "name": "Audit checks - light active"}
        ],
    }
    r = requests.post(f"{BASE}/scan", json=body); r.raise_for_status()
    return r.headers["Location"].strip("/")

def wait(tid, timeout=3600):
    start_t = time.time()
    while True:
        d = requests.get(f"{BASE}/scan/{tid}").json()
        if d["scan_status"] in ("succeeded", "failed", "paused"):
            return d
        if time.time() - start_t > timeout:
            sys.exit("Scan timed out")
        time.sleep(20)

def gate_build(data):
    offenders = [e["issue"] for e in data.get("issue_events", [])
                 if ORDER.get(e["issue"]["severity"], 0) >= gate]
    for i in offenders:
        print(f"[{i['severity'].upper()}] {i['name']} @ {i['path']}")
    if offenders:
        sys.exit(f"FAIL: {len(offenders)} issue(s) >= {THRESHOLD}")
    print(f"PASS: no issues >= {THRESHOLD}")

if __name__ == "__main__":
    d = wait(start())
    gate_build(d)
```

### GitHub Actions (Burp Pro headless in a container)

```yaml
name: DAST
on:
  schedule: [{ cron: "0 2 * * *" }]
  workflow_dispatch: {}

jobs:
  burp-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Start Burp Pro (headless) with REST API
        env:
          BURP_LICENSE: ${{ secrets.BURP_LICENSE }}   # loaner/floating license
        run: |
          # Launch headless Burp with a config file that enables the REST API.
          nohup java -Djava.awt.headless=true \
            -jar /opt/burp/burpsuite_pro.jar \
            --project-file=/tmp/scan.burp \
            --config-file=$GITHUB_WORKSPACE/.burp/ci-config.json \
            --unpause-spider-and-scanner &
          # Wait for the API to answer.
          for i in $(seq 1 30); do
            curl -sf "http://127.0.0.1:1337/${{ secrets.BURP_API_KEY }}/v0.1/" && break
            sleep 5
          done

      - name: Run scan and gate on severity
        env:
          BURP_API_KEY: ${{ secrets.BURP_API_KEY }}
          SCAN_TARGET: https://staging.target.example.com/
          APP_USER: ${{ secrets.APP_USER }}
          APP_PASS: ${{ secrets.APP_PASS }}
          FAIL_ON: high
        run: python3 .ci/burp_gate.py

      - name: Upload report artifact
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: burp-report
          path: burp-report.*
```

### GitHub Actions (Burp DAST / Enterprise)

For DAST, prefer the CI-driven scan / generic driver (above). The simplest portable form calls the GraphQL API directly:

```yaml
      - name: Trigger DAST scan
        env:
          DAST_KEY: ${{ secrets.DAST_API_KEY }}
          DAST_URL: https://dast.example.com/graphql/v1
        run: |
          SCAN_ID=$(curl -s "$DAST_URL" \
            -H "Authorization: $DAST_KEY" -H "Content-Type: application/json" \
            -d '{"query":"mutation{create_scan(input:{site_id:\"42\",scan_configuration_ids:[\"cfg\"]}){scan{id}}}"}' \
            | jq -r '.data.create_scan.scan.id')
          echo "SCAN_ID=$SCAN_ID" >> "$GITHUB_ENV"
```

### GitLab CI (DAST via GraphQL, generic driver)

```yaml
dast:
  image: curlimages/curl:latest
  variables:
    DAST_URL: "https://dast.example.com/graphql/v1"
  script:
    - |
      SCAN_ID=$(curl -s "$DAST_URL" \
        -H "Authorization: $DAST_API_KEY" -H "Content-Type: application/json" \
        -d '{"query":"mutation{create_scan(input:{site_id:\"42\",scan_configuration_ids:[\"cfg\"]}){scan{id}}}"}' \
        | jq -r '.data.create_scan.scan.id')
      echo "Started scan $SCAN_ID"
  # DAST_API_KEY is a masked + protected CI/CD variable, never committed.
  rules:
    - if: '$CI_PIPELINE_SOURCE == "schedule"'
```

For Azure DevOps, use the same generic-driver approach: run the DAST CLI driver (or the GraphQL call) in a script task and surface the resulting JUnit XML with `PublishTestResults@2` so failures gate the pipeline.

### Jenkins (declarative pipeline, DAST)

DAST ships an official **Jenkins plugin** that adds a build step to launch a site scan and set the build result based on findings. Manual/scripted form:

```groovy
pipeline {
  agent any
  environment {
    BURP_API_KEY = credentials('burp-dast-key')   // Jenkins credentials store
  }
  stages {
    stage('DAST') {
      steps {
        sh '''
          SCAN_ID=$(curl -s https://dast.example.com/graphql/v1 \
            -H "Authorization: $BURP_API_KEY" -H "Content-Type: application/json" \
            -d '{"query":"mutation{create_scan(input:{site_id:\\"42\\",scan_configuration_ids:[\\"cfg\\"]}){scan{id}}}"}' \
            | jq -r '.data.create_scan.scan.id')

          # Poll until finished
          while :; do
            STATUS=$(curl -s https://dast.example.com/graphql/v1 \
              -H "Authorization: $BURP_API_KEY" -H "Content-Type: application/json" \
              -d "{\\"query\\":\\"query{scan(id:\\\\\\"$SCAN_ID\\\\\\"){status metrics{issue_count_by_severity{severity count}}}}\\"}")
            S=$(echo "$STATUS" | jq -r '.data.scan.status')
            echo "status=$S"
            case "$S" in succeeded|failed) break;; esac
            sleep 30
          done

          # Gate: fail if any high severity
          HIGH=$(echo "$STATUS" | jq '[.data.scan.metrics.issue_count_by_severity[]|select(.severity=="high")|.count]|add // 0')
          if [ "$HIGH" -gt 0 ]; then echo "High severity found"; exit 1; fi
        '''
      }
    }
  }
}
```

### Handling secrets / API keys safely (CI note)

- **Never commit** API keys, Burp license keys, or app login credentials. Store them in the platform secret store: GitHub Actions **encrypted secrets** (`secrets.*`), Jenkins **Credentials** binding, GitLab **CI/CD variables** (masked + protected), Azure DevOps **secret variables / library**, or a vault (HashiCorp Vault, cloud secret manager).
- **Inject at runtime** as environment variables scoped to the job; avoid passing secrets on the command line (visible in process lists) — prefer env vars or files with `600` perms.
- **Mask in logs.** Ensure the CI platform masks secret values; do not `echo` them. Beware that scan responses can contain reflected credentials — scrub reports before publishing.
- **Least privilege.** Create a dedicated Burp API key/user per pipeline; rotate on a schedule and on suspected exposure. In DAST, scope the API user's role to only the sites it needs.
- **Bind the Pro REST API to loopback** inside the CI container; do not publish port 1337.
- **Protect the target creds.** The login/registration app test account should be a throwaway with no access to real user data; reset/rotate it regularly.

---

## Report generation via API/CLI, and exit-code gating

### Professional

- **Desktop / project file**: after a headless scan writes to a `.burp` project, open it in a desktop Burp and use **Target → Site map → right-click → Report selected issues** (or the **Dashboard** report action) to export **HTML** or **XML**. This is the canonical Pro report path; there is no first-class "generate report" REST endpoint.
- **Programmatic**: since the REST API returns `issue_events` as JSON, CI commonly **synthesizes its own report** from that JSON — an HTML summary and/or a **SARIF** file for GitHub code scanning. Burp Pro has no native SARIF exporter, so map issues to SARIF yourself (or use a community converter).

Minimal SARIF synthesis from REST results:

```python
import json, sys
data = json.load(open(sys.argv[1]))  # saved GET /scan/{id} JSON
level = {"high": "error", "medium": "warning", "low": "note", "info": "note"}
results = []
for ev in data.get("issue_events", []):
    i = ev["issue"]
    results.append({
        "ruleId": i["name"].replace(" ", "_"),
        "level": level.get(i["severity"], "note"),
        "message": {"text": f'{i["name"]} ({i["confidence"]})'},
        "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": i.get("path", "/")}}}],
    })
sarif = {
    "version": "2.1.0",
    "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
    "runs": [{"tool": {"driver": {"name": "Burp Suite Pro"}}, "results": results}],
}
json.dump(sarif, open("burp.sarif", "w"), indent=2)
```

Upload `burp.sarif` with `github/codeql-action/upload-sarif@v3` to surface findings in the GitHub Security tab.

### Enterprise / DAST

DAST generates formatted reports natively — **HTML, PDF, XML, CSV** — via the UI or the `create_report` GraphQL mutation (see above). Download the resulting URL and archive it as a build artifact. CI-driven scans additionally emit **JUnit XML** (and Burp XML), which most CI systems ingest directly as test results to gate and visualize builds.

### Exit-code gating

The build gate is just: parse issues → compare against a severity threshold → `exit 0` (pass) or `exit 1` (fail). Keep the threshold configurable (`FAIL_ON=high` by default) and consider also gating on **confidence** (e.g. fail only on `certain`/`firm`) to reduce false-positive-driven build breaks. Always publish the report even when the gate fails (`if: always()` in GitHub Actions) so triagers can see what broke.

---

## Deploying a private Burp Collaborator server

Burp Collaborator detects out-of-band interactions (blind SSRF, blind SQLi, XXE, async injection) by giving payloads a domain that pings home. PortSwigger runs a **public** Collaborator by default; running a **private** server keeps interaction data on infrastructure you control — important for sensitive engagements and for CI where public egress may be restricted.

Official guide: <https://portswigger.net/burp/documentation/collaborator/server>

**Requirements**
- A dedicated host (Linux) reachable from the target/network under test.
- A registered **domain name** you control, with the ability to set NS/A records (a dedicated subdomain delegated to the Collaborator host).
- The Burp Suite JAR (Collaborator server ships in the same JAR: `java -jar burpsuite_pro.jar --collaborator-server`).
- Open inbound ports: DNS **53/udp+tcp**, HTTP **80**, HTTPS **443**, and SMTP if email interactions are needed.
- TLS certificate for the Collaborator domain (wildcard `*.collab.example.com`), e.g. from a public CA.

**DNS delegation** — at your registrar / parent zone, delegate the subdomain to the Collaborator host:

```
collab.example.com.     IN  NS    ns.collab.example.com.
ns.collab.example.com.  IN  A     203.0.113.10
```

**Config file** (`collaborator.config`):

```json
{
  "serverDomain": "collab.example.com",
  "workerThreads": 10,
  "eventCapture": {
    "publicAddress": "203.0.113.10",
    "http": { "ports": 80 },
    "https": {
      "ports": 443,
      "certificateFiles": ["/etc/collab/privkey.pem", "/etc/collab/fullchain.pem"]
    },
    "smtp": { "ports": [25, 587] }
  },
  "polling": {
    "publicAddress": "203.0.113.10",
    "https": {
      "ports": 8443,
      "certificateFiles": ["/etc/collab/privkey.pem", "/etc/collab/fullchain.pem"]
    }
  },
  "dns": {
    "interfaces": [{ "address": "203.0.113.10" }]
  }
}
```

**Run the server:**

```bash
java -Xmx512m -jar burpsuite_pro.jar \
  --collaborator-server \
  --collaborator-config=/etc/collab/collaborator.config
```

**Point Burp at it** — desktop: **Settings → Network → Collaborator → Use a private Collaborator server**, enter `collab.example.com` and (if using authenticated polling) the polling location. Test with **"Run health check"**.

Notes:
- Collaborator server can run in Burp Pro; a valid license is required.
- Health-check verifies DNS, HTTP, HTTPS, and polling reachability — fix any red items before trusting results.
- For CI, a private Collaborator lets scans in a locked-down network still catch OOB findings without depending on `oastify.com`.

---

## Turbo Intruder scripting

**Turbo Intruder** is a PortSwigger extension for high-speed, low-overhead HTTP attacks driven by a **Python (Jython) script** — far faster than classic Intruder, and scriptable enough for race conditions, credential stuffing at scale, and complex payload logic. Ideal for a login/registration app: brute-force resistance testing, race conditions in registration/coupon/2FA flows, and rate-limit validation.

> For simpler race tests that don't need scripting, Burp's Repeater can send a group of requests in **parallel** using the single-packet attack — see the race-condition section of `03-repeater-and-intruder.md`. Reach for Turbo Intruder when you need scale, wordlists, or custom response triage.

- Install: **Extensions → BApp Store → Turbo Intruder**.
- Docs: <https://portswigger.net/bappstore/9abaa233088242e8be252cd4ff534988> and <https://github.com/PortSwigger/turbo-intruder>
- Learn race conditions: <https://portswigger.net/web-security/race-conditions>

**Usage**: in Repeater/Proxy, right-click a request → **Extensions → Turbo Intruder → Send to Turbo Intruder**. Mark insertion points with `%s` in the request template, edit the Python script pane, and click **Attack**.

Every script defines `queueRequests(target, wordlists)` (build and queue requests) and optionally `handleResponse(req, interesting)` (triage responses).

### Example: password spray / brute force with a wordlist

```python
def queueRequests(target, wordlists):
    engine = RequestEngine(endpoint=target.endpoint,
                           concurrentConnections=5,
                           requestsPerConnection=100,
                           pipeline=False)
    for word in open('/usr/share/wordlists/passwords.txt'):
        engine.queue(target.req, word.rstrip())

def handleResponse(req, interesting):
    # Flag responses that differ from the "wrong password" baseline
    if 'Invalid credentials' not in req.response:
        table.add(req)
```

The request template would contain the marker, e.g.:

```
POST /login HTTP/1.1
Host: target.example.com
Content-Type: application/x-www-form-urlencoded

username=testuser&password=%s
```

### Example: single-packet / last-byte-sync race condition (register-once, coupon, 2FA bypass)

```python
def queueRequests(target, wordlists):
    # gate holds requests until we release them together (near-simultaneous)
    engine = RequestEngine(endpoint=target.endpoint,
                           concurrentConnections=1,
                           engine=Engine.BURP2)

    # Queue 30 identical requests, all held at the gate
    for i in range(30):
        engine.queue(target.req, gate='race1')

    # Release all queued requests at once to trigger the race window
    engine.openGate('race1')

def handleResponse(req, interesting):
    table.add(req)
```

For HTTP/2 targets, Turbo Intruder supports the **single-packet attack** (`engine=Engine.BURP2` with gating) to eliminate network jitter — the modern technique for reliable race conditions (e.g. bypassing a "one account per email" check, redeeming a coupon multiple times, or double-spending during account management).

### Example: chaining values / stateful login-then-act

```python
def queueRequests(target, wordlists):
    engine = RequestEngine(endpoint=target.endpoint,
                           concurrentConnections=3)
    for user in open('/tmp/usernames.txt'):
        engine.queue(target.req, user.rstrip(), learn=1)

def handleResponse(req, interesting):
    if req.status == 200 and 'Welcome' in req.response:
        table.add(req)
```

**Turbo Intruder tips**
- `concurrentConnections` × `requestsPerConnection` governs throughput — tune down for polite testing and to respect agreed rate limits.
- `pipeline=True` and HTTP/1.1 pipelining boost raw speed for tolerant servers; use single-packet for races.
- Use `table.add(req)` to surface interesting responses; sort the results table by status/length to spot anomalies.
- Because Turbo Intruder can generate enormous traffic, only run it against in-scope hosts within your authorized window, and coordinate with the app owner before load-heavy runs.

---

## Quick reference: which automation surface to use

| You want to... | Use |
|---|---|
| Start a single scan from a script, on one machine | Pro REST API (`POST /scan`) |
| Schedule recurring scans across many sites | DAST GraphQL (`create_schedule_item`) |
| Run a scan inside a CI job with no persistent server | DAST CI-driven scan (Docker) + JUnit output |
| Build a custom scan check without Java | BCheck (`06-extensions.md`) |
| Build a custom scan check or session handler in code | Montoya API extension (`06-extensions.md`) |
| Run in CI and fail on severity | Pro headless + REST + gate script, or official DAST Jenkins/TeamCity plugin / generic driver |
| Catch blind/OOB vulns on a locked-down network | Private Collaborator server |
| High-speed custom attacks / race conditions | Turbo Intruder (Python); or Repeater parallel send for simple races (`03-repeater-and-intruder.md`) |
| Keep results out of PortSwigger's cloud | Private Collaborator + on-prem DAST |
| Legacy Burp with no official API (last resort) | community `burp-rest-api` (archived) |

**Authorized-use reminder.** Reconfirm scope and permission before every automated run, throttle to agreed limits, use throwaway test accounts, and keep all keys/credentials in your CI secret store — never in the repo.
