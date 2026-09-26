# Disclosure, Misconfig & Takeover

Information disclosure, security misconfiguration, and takeover findings are the classes where the
application, its infrastructure, or its supply chain *gives you something for free* — a leaked secret,
an exposed source file, a stack trace, an unauthenticated dashboard, a dangling DNS record, a
world-readable cloud bucket. Individually these range from "informational" to "critical"; combined,
a leaked key plus an exposed admin endpoint is often a full compromise. This reference is a
**methodology** for finding, *safely confirming*, and reporting these classes against a target you
are **authorized** to test. Most of the confirmation forms here are read-only, but a leaked secret or
an accessible bucket can trivially cross into destructive territory — the discipline below is what
keeps a valid report from becoming an incident.

> **Authorization first.** Everything here assumes the target URL is in an active bug-bounty / VDP
> scope, in a signed pentest engagement, or is an asset you own. Read
> `references/01-authorization-and-scope.md` before you act on anything you find. Two traps are
> specific to this class: (1) a leaked secret or exposed bucket may belong to a **third party** or an
> **out-of-scope asset** — finding it in the target's JS does not authorize you to use it against
> another company's account; and (2) a valid credential tempts you to log in and "just check" — a
> single authenticated read can be the line between a report and unauthorized access. Confirm
> existence, not exploitation.

---

## Scope, rules of engagement, and safety

These findings are cheap to discover and easy to over-test. Keep the following hard rules:

- **Confirm existence, not exploitation.** For a leaked secret, prove it is *live* with the single
  least-privileged, non-mutating call the provider offers (e.g. an identity/whoami endpoint), then
  stop. Do **not** enumerate resources, read customer data, or perform any write. For an exposed file,
  retrieve enough to prove sensitivity (a header, a variable name, a few non-secret lines) — never the
  whole database dump.
- **Never exfiltrate or retain real user data.** If a bucket, backup, or debug endpoint exposes PII,
  screenshot the *listing* or the first bytes proving access, redact, and delete anything downloaded.
  Note the count/type of exposed records in the report; do not keep the records.
- **Redact secrets in your own report.** Show the first and last few characters of a key
  (`AKIA…7XQ2`), never the full value. Assume your report may be read by many people.
- **Rotate-and-notify, don't hoard.** The moment you confirm a live secret, treat the clock as
  running: report immediately so the owner can rotate it. Do not stockpile working credentials.
- **No destructive proof.** Subdomain takeover is confirmed by *claiming a harmless proof page on your
  own account* or, better, by demonstrating the dangling record without claiming — never by hosting
  phishing, malware, or anything that serves real users. Bucket write access is confirmed by writing a
  single innocuous file to a path you control (or reading an ACL), never by overwriting or deleting
  existing objects.
- **Respect rate limits.** Content discovery, secret scanning, and DNS enumeration are noisy. Throttle
  (see `.claude/skills/burp-suite/references/03-repeater-and-intruder.md` → *Resource pool,
  throttling, delay, and concurrency*), and keep everything inside **Target > Scope** with "restrict
  to scope" enabled (`.claude/skills/burp-suite/references/02-proxy-and-target.md`).
- **Record everything.** Exact URL, request/response pair, timestamp, the discovery method, and — for
  secrets — the redacted value and the validation call you made. A clean audit trail protects you.

---

## General disclosure methodology

The same loop applies to every class below:

1. **Collect the artifact.** Gather JS bundles, source maps, response bodies, headers, DNS records,
   and known infrastructure from recon (`references/02-recon-and-asset-discovery.md`) and
   attack-surface mapping (`references/03-attack-surface-mapping.md`). Route the whole app through Burp
   so **Proxy > HTTP history** holds every response
   (`.claude/skills/burp-suite/references/02-proxy-and-target.md`).
2. **Scan the artifact for tells.** Regex for secret formats, look for map/backup/VCS filenames, diff
   error responses, fingerprint the tech stack.
3. **Confirm safely.** Retrieve the minimum proof; for secrets, one read-only validation call.
4. **Assess reach and scope.** Is the exposed asset in scope? Whose data/credentials are they?
5. **Report with minimal PoC** and a redacted, non-destructive evidence trail.

---

## Secrets exposure

Secrets leak in client-side code, build artifacts, misconfigured files, and public repositories far
more often than through clever exploitation. This is frequently the highest-value, lowest-effort area
on a target.

### JavaScript and client-side secrets

Modern SPAs ship large bundles that regularly embed API keys, internal endpoints, feature flags, and
occasionally live credentials. In Burp, this is a Proxy-history mining exercise.

**Method:**

1. Browse the whole app through Burp so every `.js` bundle lands in **Proxy > HTTP history**. Filter
   by MIME type `script` (`.claude/skills/burp-suite/references/02-proxy-and-target.md`).
2. Pull the bundles and grep them offline. `JS Link Finder`, `JS Miner`, and `Retire.js` from the
   BApp Store automate link, endpoint, and secret extraction and flag vulnerable libraries
   (`.claude/skills/burp-suite/references/06-extensions.md`).
3. Search for high-signal patterns:

```bash
# Pull every unique script URL from Burp-exported history, then scan
grep -rEo 'https?://[^"]+\.js' history/ | sort -u > js-urls.txt

# High-signal secret patterns (illustrative; use a maintained ruleset in practice)
grep -rEn \
  -e 'AKIA[0-9A-Z]{16}' \
  -e 'AIza[0-9A-Za-z_-]{35}' \
  -e 'ghp_[0-9A-Za-z]{36}' \
  -e 'xox[baprs]-[0-9A-Za-z-]+' \
  -e 'sk_live_[0-9A-Za-z]{24,}' \
  -e '-----BEGIN (RSA|EC|OPENSSH|PGP) PRIVATE KEY-----' \
  -e '(api[_-]?key|secret|token|passwd|password)["'\'' :=]+[0-9A-Za-z/_+\-]{16,}' \
  ./bundles/
```

4. Use dedicated scanners for depth: **TruffleHog** and **Gitleaks** classify and *verify* many secret
   types; **Mantra**/**SecretFinder** target JS specifically.
5. **Validate non-destructively.** Only confirm the secret is live with a read-only identity call, then
   stop. Examples:

```bash
# AWS key — identity only, no resource enumeration
aws sts get-caller-identity   # returns the ARN if live; makes no changes

# GitHub token — who am I / scopes, nothing else
curl -sSI -H "Authorization: token ghp_…" https://api.github.com/user
#   the x-oauth-scopes response header shows what it could do — do NOT then use them

# Google Maps/API key — a single benign metadata request confirms it is enabled
```

Distinguish a **public/publishable** key (e.g. Stripe `pk_…`, a Google Maps browser key restricted by
referrer) from a **secret** key. A restricted publishable key is usually by-design and low/no severity;
report it only if it is unrestricted or grants more than intended.

### Source maps

Source maps (`*.js.map`) reverse-minification and often reproduce the *entire* original source tree —
including comments, internal comments, and secrets stripped from the shipped bundle.

**Method:**

1. Check each bundle's last line for `//# sourceMappingURL=…`, or just request the bundle path with
   `.map` appended.
2. If present, reconstruct the source with a tool such as `sourcemapper` or the browser devtools
   "Sources" panel:

```bash
# Confirm a map is served (look for a 200 and JSON with "sources"/"sourcesContent")
curl -sS https://target.example/static/js/main.8f2c.js.map | head -c 400

# Reconstruct the original tree for review
npx sourcemapper -url https://target.example/static/js/main.8f2c.js.map -output ./src-recovered
```

3. Review the recovered source for endpoints, auth logic, hardcoded secrets, and hidden routes.
   Report the *exposure* of internal source as the finding, plus any secret it revealed.

### `.git`, `.env`, and backup files

A deployed but unprotected VCS directory or an editor/backup file is a direct source and secret leak.

**Method — safe confirmation:**

| Artifact | Confirmation request | What proves it |
| --- | --- | --- |
| Exposed Git dir | `GET /.git/HEAD` | `200` + `ref: refs/heads/…` (not a 404/SPA page) |
| Git config | `GET /.git/config` | `200` + `[core]` / remote URL |
| Env file | `GET /.env` | `200` + `KEY=value` lines |
| Backup | `GET /index.php.bak`, `/app.zip`, `/backup.sql`, `/config.php~` | `200` + source/dump bytes |
| SVN/HG/DS_Store | `GET /.svn/entries`, `/.hg/`, `/.DS_Store` | `200` + structured content |

```bash
# Confirm .git is exposed WITHOUT dumping the whole repo
curl -sS -o /dev/null -w "%{http_code}\n" https://target.example/.git/HEAD
curl -sS https://target.example/.git/HEAD           # expect: ref: refs/heads/main
```

If `.git/HEAD` and `.git/config` are served, that is sufficient proof of the misconfiguration — you do
**not** need to run `git-dumper` and reconstruct the full history to file a valid report. If policy or
triage requires demonstrating source recovery, dump into an isolated directory, extract only the proof
needed, and delete it. Treat any secrets recovered as live (see rotate-and-notify above).

Automate discovery with Burp's content discovery / **Intruder** over a curated wordlist
(`.claude/skills/burp-suite/references/03-repeater-and-intruder.md`), or **ffuf**/**feroxbuster** with
SecLists' `Discovery/Web-Content` lists — but confirm each hit is a real file, not a soft-404 that
returns `200` for everything (compare against a random path baseline).

### Public repositories and paste sites

Secrets leak *outside* the target's own infrastructure — in the org's public GitHub/GitLab repos, in
former employees' personal repos, in CI logs, in npm/PyPI packages, and on paste sites.

**Method (only against assets in scope):**

- GitHub code search and dorks: `org:target "api_key"`, `"target.example" password`,
  `filename:.env target`. Tools: **TruffleHog** (`--org`), **Gitleaks**, **GitHub-dorks**, **gitrob**.
- Search historic commits, not just `HEAD` — a secret removed in a later commit still lives in history.
- Package registries: internal package names hint at **dependency confusion** — report the exposed
  internal namespace and any unclaimed package names via the reporting workflow in
  `references/12-triage-verification-reporting.md`.

> **Scope caution.** A secret found in a public repo may belong to a third party or an out-of-scope
> product. Confirm it maps to an *in-scope* asset before validating, and never test it against systems
> you were not authorized to reach.

### Exposed cloud buckets

Object storage (AWS S3, GCP Cloud Storage, Azure Blob) with permissive ACLs leaks files and sometimes
allows writes. Covered in depth under *Cloud misconfiguration* below; discover bucket names from JS,
DNS (`CNAME` to `*.s3.amazonaws.com`), HTML asset URLs, and error messages.

---

## Verbose errors, debug endpoints, and dashboards

### Verbose errors and stack traces

Detailed errors leak framework, version, file paths, SQL, and internal IPs — each of which feeds other
findings.

**Method:**

1. Induce errors deliberately: malformed input, wrong types (`id=abc` where an int is expected), an
   empty body, an unexpected method, an oversized value, a broken JSON/XML/multipart body.
2. In Burp Repeater, compare the error response to a normal one
   (`.claude/skills/burp-suite/references/03-repeater-and-intruder.md`); **Comparer** highlights the
   leaked lines.
3. Capture stack traces, SQL errors, framework debug pages (Flask/Werkzeug debugger, Symfony/Laravel
   Whoops, Rails, ASP.NET `<customErrors mode="Off">`, Spring). A **live interactive debugger**
   (e.g. Werkzeug with the PIN prompt, or worse without one) is high severity — note it and report;
   do not attempt to execute code through it beyond confirming the console is reachable.

### Debug endpoints, actuators, and admin dashboards

Framework and platform debug/management surfaces are frequently left enabled and unauthenticated.

| Surface | Probe path(s) | Risk if exposed |
| --- | --- | --- |
| Spring Boot Actuator | `/actuator`, `/actuator/env`, `/actuator/heapdump`, `/actuator/health`, `/actuator/mappings` | Config + secrets in `/env`; `heapdump` can contain live tokens (download only if required, treat as sensitive) |
| Django debug | `DEBUG=True` page, `/__debug__/` (debug toolbar) | Settings, SQL, secret key |
| PHP info | `/phpinfo.php`, `/info.php` | Full environment, paths, modules |
| Node/Express | error stack on `500`, `/debug` | Source paths, versions |
| GraphQL introspection | `/graphql` introspection query | Full schema (see `references/09-api-and-graphql.md`) |
| Metrics/health | `/metrics`, `/health`, `/status`, `/server-status` (Apache mod_status) | Internal IPs, request logs, versions |
| Swagger/OpenAPI | `/swagger-ui`, `/openapi.json`, `/api-docs` | Full API map (feed to `references/09-api-and-graphql.md`) |
| Kubernetes/infra | `/version`, `/.well-known/`, kubelet/etcd ports | Cluster info |

```bash
# Confirm an exposed actuator env endpoint (read-only)
curl -sS https://target.example/actuator/env | head -c 300
# A 200 with JSON of property sources = finding. Do NOT dump heapdump unless triage requires it.
```

Enumerate these with Burp content discovery / Intruder or ffuf against an actuator/admin wordlist, and
always verify the response is genuine (not a catch-all `200`).

### Default and weak credentials

Admin panels, databases exposed to the web, routers, CI, and appliances often ship with defaults.

**Method — disciplined, not brute force:**

- Try the *documented vendor default* for the exact product/version you fingerprinted (e.g.
  `admin:admin`, `admin:password`, product-specific pairs), **one or two attempts**, respecting lockout
  and rate-limit rules. This is targeted verification, **not** a credential-stuffing or brute-force
  campaign — see `references/05-authentication-session-jwt.md` for the boundary and for lockout-safe
  testing.
- Never use real breached credentials of real users. Never run a wordlist against a login without
  explicit program permission; it is often out of scope and can lock out legitimate users.
- On success, confirm access with a single read (a dashboard landing page), screenshot, log out, and
  report. Do not explore or change settings.

---

## Security-header review and misconfiguration

Headers are quick wins but severity depends on exploitability — report them tied to concrete impact,
not as a checklist dump.

### What to review

| Header | Missing/weak signal | Impact / how to confirm |
| --- | --- | --- |
| `Content-Security-Policy` | absent, `unsafe-inline`, `unsafe-eval`, wildcard sources | Weakens XSS defense — pair with an XSS finding (`references/07-xss-and-client-side.md`) |
| `Strict-Transport-Security` | absent / short `max-age` / no `includeSubDomains` | TLS downgrade / SSL-strip; check on the HTTPS response |
| `X-Frame-Options` / CSP `frame-ancestors` | absent | Clickjacking — confirm with a PoC frame (below) |
| `X-Content-Type-Options` | not `nosniff` | MIME sniffing |
| `Set-Cookie` flags | missing `HttpOnly`, `Secure`, `SameSite` | Session theft/CSRF — see `references/05-authentication-session-jwt.md` |
| `Access-Control-Allow-Origin` | reflected origin + `Allow-Credentials: true` | Cross-origin data theft — see `.claude/skills/burp-suite/references/05-auth-and-session-testing.md` → *CORS Misconfiguration* |
| `Cache-Control` on sensitive pages | missing `no-store` | Sensitive data cached by shared proxies |
| `Referrer-Policy` | absent/permissive | Token/URL leakage to third parties |
| Version banners | `Server`, `X-Powered-By`, `X-AspNet-Version` | Fingerprinting; feeds known-CVE lookups |

**Method:** Burp Scanner flags most of these automatically
(`.claude/skills/burp-suite/references/04-scanner-and-dast.md`); for manual review, inspect responses
in Proxy history or use a **Bambda** to highlight responses missing key headers
(`.claude/skills/burp-suite/references/02-proxy-and-target.md`). External helpers:
**securityheaders.com**, **testssl.sh**, and **Mozilla Observatory**.

### Clickjacking — safe confirmation

If framing headers are absent, prove it with a minimal local PoC page — do not host it publicly on a
live-user-facing domain:

```html
<!-- Load locally in your own browser; confirms the target renders inside an iframe -->
<!DOCTYPE html>
<iframe src="https://target.example/account/settings"
        style="width:900px;height:700px;opacity:0.6"></iframe>
```

Report only if a *sensitive, state-changing* action (e.g. delete account, change email) is framable —
a framable public marketing page is usually informational.

### Directory listing

An enabled auto-index exposes files never meant to be linked.

**Method:**

```bash
# Look for the auto-index signature in the body
curl -sS https://target.example/uploads/ | grep -iE '<title>Index of|Directory listing for'
```

Signals: `Index of /…` (Apache), `Directory listing for /…` (Python `http.server`), nginx `autoindex`.
Enumerate candidate directories (`/uploads/`, `/backup/`, `/files/`, `/static/`, `/tmp/`) via content
discovery. Report the listing plus the most sensitive file it reveals (backup, config, user upload) —
list access alone is low severity unless it exposes sensitive files.

---

## Subdomain takeover

A subdomain takeover happens when a DNS record (usually a `CNAME`, sometimes `NS`/`A`) points to a
third-party service where the underlying resource has been deleted or was never claimed — letting an
attacker register that resource and serve content on the victim's subdomain.

### Detection

**Method:**

1. Enumerate subdomains (`references/02-recon-and-asset-discovery.md`): passive sources (crt.sh,
   Amass, subfinder), then resolve them all.
2. Identify **dangling** records — a `CNAME` to a third-party host that returns a *service-specific
   "no such site / not found"* fingerprint.

```bash
# 1) Find the CNAME target
dig +short CNAME shop.target.example        # -> target-shop.myshopify.com

# 2) Fetch the page and look for the takeover fingerprint
curl -sS https://shop.target.example/ | grep -iE "no such|not found|no settings were found|NoSuchBucket|there isn't a github page here|do you want to register"
```

3. Match the fingerprint against a maintained signature list. **Tools:** `subjack`, `nuclei` with the
   `takeovers` templates, `can-i-take-over-xyz` (the canonical fingerprint reference:
   <https://github.com/EdOverflow/can-i-take-over-xyz>). Common fingerprints include GitHub Pages
   ("There isn't a GitHub Pages site here"), AWS S3 (`NoSuchBucket`), Heroku ("no such app"),
   Shopify, Fastly, Azure, and unclaimed SaaS CNAMEs.

### Safe verification

> **This is the highest-risk-of-overreach technique in this file.** Claiming a subdomain — even to
> prove a point — puts you in control of a name real users trust. Do it only with program permission
> and only in the safest form.

Preferred verification, in order of decreasing safety:

1. **Fingerprint-only report.** Provide the dangling `CNAME`, the resolved third-party target, and the
   takeover fingerprint. For many programs this is enough, and it involves *no* claiming.
2. **Claim on your own isolated account, serve a harmless proof.** If the program requires a live PoC,
   register the resource on the third-party service using *your own* account, and serve a single
   static page containing a unique proof token and your handle:

```
takeover PoC for shop.target.example
program: <program name> | researcher: <your handle> | date: <date> | nonce: <random>
This subdomain was claimable due to a dangling CNAME. No malicious content served.
```

3. Then **immediately** report and, once acknowledged, release the resource so it cannot be re-abused.

**Never** serve login pages, phishing, cookies-stealing scripts, malware, or anything that interacts
with real users. **Never** set cookies on the parent domain or attempt to steal sessions via the taken
subdomain during a PoC. The proof is *control of the name*, nothing more.

Reference: the canonical takeover-fingerprint list `can-i-take-over-xyz`
(<https://github.com/EdOverflow/can-i-take-over-xyz>). OWASP WSTG covers this under configuration testing
(<https://owasp.org/www-project-web-security-testing-guide/>).

---

## Cloud misconfiguration (bucket ACLs)

Cloud object storage misconfigurations are common and range from public read (data leak) to public
write (defacement / supply-chain injection). Test **only** buckets that belong to an **in-scope**
asset — bucket names are global namespaces, so a name you find may belong to someone else entirely.

### Discovery

- From JS, HTML asset URLs, `CNAME`s, and error bodies (`NoSuchBucket`, `AccessDenied`).
- Guess from naming conventions: `target-assets`, `target-backup`, `target-prod`, `target-dev`,
  `target-uploads`. Tools: **S3Scanner**, **cloud_enum**, **CloudBrute**, **GrayhatWarfare** (indexes
  known-public buckets). Confirm ownership maps to the in-scope target before proceeding.

### Safe confirmation of ACL misconfiguration

Use provider CLIs with `--no-sign-request` for AWS to test *unauthenticated* access — this proves the
ACL, not your credentials:

```bash
# AWS S3 — anonymous LIST (public read of the listing)
aws s3 ls s3://target-assets --no-sign-request
#   a returned object listing = public read misconfiguration

# Anonymous GET of a single object (read one non-sensitive object header only)
curl -sSI https://target-assets.s3.amazonaws.com/robots.txt

# Anonymous WRITE test — confirm with ONE innocuous, uniquely named proof file, then DELETE it
echo "takeover-poc <handle> <date> <nonce>" > poc.txt
aws s3 cp poc.txt s3://target-assets/poc-<nonce>.txt --no-sign-request   # success = public write
aws s3 rm s3://target-assets/poc-<nonce>.txt --no-sign-request           # clean up your own file
```

For GCP: `gsutil ls gs://bucket` and IAM `getIamPolicy`. For Azure: test anonymous container access on
`https://<account>.blob.core.windows.net/<container>?restype=container&comp=list`.

**Rules:**

- **Read proof:** the object *listing* or a single non-sensitive object is enough. If objects contain
  PII, stop at the listing — do not download records.
- **Write proof:** exactly one innocuous file you name and then delete. **Never** overwrite or delete
  an existing object, and never modify `index.html`/JS that real users load (that is a live
  supply-chain injection, not a PoC).
- **Never** read or use any cloud credential you find in a bucket; treat it as a leaked secret
  (rotate-and-notify).
- Related IAM/metadata misconfig (SSRF to `169.254.169.254`) is covered in
  `references/08-server-side-vulns.md` — confirm reachability only, do not read credential paths.

---

## Mapping to Burp Suite

| Task | Burp feature | Reference |
| --- | --- | --- |
| Capture all JS/responses to mine | Proxy > HTTP history, MIME filter | `.claude/skills/burp-suite/references/02-proxy-and-target.md` |
| Extract endpoints/secrets from JS | JS Miner, JS Link Finder, Retire.js (BApp) | `.claude/skills/burp-suite/references/06-extensions.md` |
| Discover `.git`/`.env`/backups/actuators | Content discovery, Intruder (sniper) | `.claude/skills/burp-suite/references/03-repeater-and-intruder.md` |
| Induce & compare verbose errors | Repeater + Comparer | `.claude/skills/burp-suite/references/03-repeater-and-intruder.md` |
| Flag missing security headers | Scanner (Audit) + Bambda highlight | `.claude/skills/burp-suite/references/04-scanner-and-dast.md` |
| Confirm CORS misconfig | Repeater with spoofed `Origin` | `.claude/skills/burp-suite/references/05-auth-and-session-testing.md` |
| Out-of-band confirmation | Burp Collaborator | `.claude/skills/burp-suite/references/04-scanner-and-dast.md` |
| Automate/CI these checks | REST/DAST API, BChecks | `.claude/skills/burp-suite/references/07-automation-and-apis.md` |

Author a **BCheck** for target-specific tells (an exposed actuator path, a known backup filename, a
missing header on sensitive routes) so the scan re-runs them consistently
(`.claude/skills/burp-suite/references/04-scanner-and-dast.md`).

---

## Reporting checklist

For every disclosure / misconfig / takeover finding, include:

- **Class and severity tied to concrete impact** (e.g. "live AWS key with `s3:*` → data access", not
  "secret found").
- The **minimal** request/response or command output proving the issue, with **secrets redacted** and
  **all real user data removed**.
- Exact URL/host/bucket/record, the discovery method, and confirmation it is **in scope**.
- For secrets: the redacted value, the read-only validation you performed, and an urgent note to
  **rotate**.
- For takeover: the dangling record, the third-party fingerprint, and (if claimed) confirmation the
  PoC was harmless and the resource was released.
- For buckets: whether read and/or write, and confirmation that any write PoC file was deleted and no
  existing object was touched.
- Remediation: remove secrets from client code and rotate; block `.git`/`.env`/backup/map paths at the
  web server; disable debug/actuator in production or require auth; add missing headers; remove
  dangling DNS records or reclaim the resource; set bucket ACLs to private and enable
  block-public-access.
- Confirmation that testing was **non-destructive** and stayed **in scope**.

Official references: OWASP Web Security Testing Guide
(<https://owasp.org/www-project-web-security-testing-guide/>), OWASP Top 10 A05 Security
Misconfiguration (<https://owasp.org/Top10/A05_2021-Security_Misconfiguration/>) and A01 relating to
exposure, PortSwigger Information Disclosure
(<https://portswigger.net/web-security/information-disclosure>), and the canonical subdomain-takeover
fingerprint list `can-i-take-over-xyz`
(<https://github.com/EdOverflow/can-i-take-over-xyz>).
