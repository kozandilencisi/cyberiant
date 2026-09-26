# Recon & Asset Discovery

> **Authorization first.** Everything in this reference is for **authorized** testing only: a
> target you own, or one that is explicitly in scope for a bug-bounty program, VDP, or signed
> pentest engagement. Recon *feels* passive, but active enumeration (subdomain brute force,
> port scans, content discovery) generates traffic against the target and its providers. Before
> running anything active, re-read `references/01-authorization-and-scope.md` and confirm the
> asset falls inside the program's stated scope. When in doubt, stay passive.

This reference explains **how** to build an accurate picture of a target's attack surface before
you test any single vulnerability class. Good recon is the force-multiplier of bug bounty: most
high-impact findings come from assets, endpoints, or parameters that other hunters never
discovered, not from a cleverer payload on the homepage everyone already tested.

The workflow is a funnel:

```
Program scope  ->  Passive recon  ->  Active enumeration (in-scope)  ->  Liveness & fingerprint
   ->  Endpoint / parameter / API discovery  ->  Dedup & normalize  ->  Attack-surface map  ->  Testing
```

Each stage feeds the next. Everything ultimately lands in Burp Suite's **Target > Site map** and
**Target > Scope** so that your later testing (Repeater, Intruder, Scanner) operates on a clean,
in-scope inventory. See the burp-suite skill: `.claude/skills/burp-suite/references/02-proxy-and-target.md`
(scope, crawl, content discovery, engagement tools) and
`.claude/skills/burp-suite/references/06-extensions.md` (Param Miner, JS Miner, and other
recon extensions).

---

## Rules of engagement for recon

Recon is where hunters most often drift out of scope or hammer infrastructure. Set these limits
before the first command runs.

### Scope discipline

- Read the program's scope page and record **in-scope** and **out-of-scope** patterns verbatim.
  Wildcards (`*.example.com`) usually include apex plus subdomains, but confirm whether acquired
  companies, staging, and third-party SaaS tenants are in or out.
- Maintain a machine-readable scope file so tools can filter automatically. A simple approach:

  ```
  # scope-in.txt
  .example.com
  .example-cdn.net
  # scope-out.txt
  blog.example.com        # WordPress managed by 3rd party
  status.example.com      # Statuspage.io tenant
  ```

- **Never** test third-party or out-of-scope assets even if you find them during enumeration.
  A subdomain that `CNAME`s to a SaaS provider (Salesforce, Zendesk, Shopify, GitHub Pages) is
  frequently out of scope for the *provider*; only the takeover of the customer-controlled DNS
  record may be in scope. Confirm before acting.

### Rate limiting and courtesy

- Passive sources (crt.sh, DNS, archives, GitHub) query **third-party infrastructure**, not the
  target. Do not overload them either — respect their rate limits and terms.
- For active tools, cap concurrency and request rate. Sensible defaults:

  | Tool | Throttle flag | Conservative value |
  |------|---------------|--------------------|
  | `ffuf` | `-rate`, `-t`, `-p` | `-rate 20 -t 10 -p 0.1` |
  | `dirsearch` | `--max-rate`, `-t` | `--max-rate 20 -t 10` |
  | `httpx` | `-rl`, `-t` | `-rl 50 -t 20` |
  | `subfinder` | `-rl` | `-rl 10` |
  | `amass` | `-max-dns-queries` | `-max-dns-queries 200` |
  | `nuclei` | `-rl`, `-c` | `-rl 50 -c 10` |
  | Burp Intruder | Resource pool throttle | 1 concurrent, fixed delay |

- Prefer a **low-and-slow** first pass. You can always speed up later; you cannot un-DoS a small
  target.
- Do **not** run volumetric or denial-of-service style scanning. Content discovery with huge
  wordlists at high concurrency can behave like a DoS — keep it measured, and stop if the target
  shows signs of stress (5xx spikes, latency growth).

### Data handling

- Recon may surface real secrets, PII, or credentials (in JS, archives, GitHub, error pages).
  **Do not exfiltrate or retain real user data.** Record only what is needed to prove the issue,
  redact secrets in your notes, and report responsibly.
- If you discover live credentials, do not log in beyond the **minimal** non-destructive
  confirmation the program allows (often "confirm the key is valid via a read-only API call")
  and report immediately.

---

## Passive recon

Passive recon collects intelligence **without sending traffic to the target's own servers** (or
sending only what a normal user would). It is the safest starting point and often the richest.

### Certificate transparency (crt.sh and friends)

Every publicly trusted TLS certificate is logged in CT logs. Searching them reveals subdomains
(including internal-sounding hostnames) that were ever issued a certificate.

```bash
# crt.sh JSON API — extract unique names for a domain
curl -s 'https://crt.sh/?q=%25.example.com&output=json' \
  | jq -r '.[].name_value' \
  | sed 's/\*\.//g' \
  | tr '[:upper:]' '[:lower:]' \
  | sort -u > crtsh-example.txt
```

Notes:
- `%25` is URL-encoded `%` (SQL wildcard). `%25.example.com` matches `*.example.com`.
- `name_value` may contain SAN lists with newlines; the `sed`/`sort -u` cleans them.
- Other CT sources: `https://crt.sh`, Censys, `https://ui.ctsearch.entrust.com/ui/ctsearchui`,
  and the aggregate feed used by tools like `subfinder`.

### DNS enumeration

Passive DNS answers "what records exist / have existed" without brute force.

```bash
# Basic record types
dig +short A example.com
dig +short AAAA example.com
dig +short MX example.com
dig +short TXT example.com        # SPF/DKIM/DMARC, verification tokens, cloud hints
dig +short NS example.com
dig +short CNAME www.example.com

# SPF records often list additional owned domains / providers
dig +short TXT example.com | tr ' ' '\n' | grep -E 'include:|ip4:|ip6:'
```

- `TXT` records frequently leak SaaS relationships (`google-site-verification`, `atlassian`,
  `MS=`, `stripe`), which hint at further in-scope assets or integrations.
- Historical/passive DNS providers (SecurityTrails, DNSDumpster, Shodan DNS) show records that
  are no longer live — useful for finding forgotten hosts. Use their APIs within their terms.

### ASN and IP ranges

Knowing which netblocks belong to the org helps you scope IP-based assets and reverse-DNS.

```bash
# Find the org's ASN(s)
whois -h whois.radb.net -- '-i origin AS12345' | grep -Eo '([0-9.]+){4}/[0-9]+' | sort -u

# amass intel can map orgs -> ASNs -> CIDRs (use only for owned/in-scope ranges)
amass intel -org "Example Inc"
amass intel -asn 12345
```

- Confirm ownership before treating a netblock as in scope — shared hosting and cloud IPs are
  rarely owned by the target, and testing them can hit unrelated tenants.
- Reverse DNS on owned ranges can reveal hostnames not found any other way.

### GitHub, Google, and code dorking (org's own assets)

Search for the organization's **own** leaked assets — secrets, internal hostnames, endpoints.

GitHub search operators (web UI or `gh search code`):

```
org:example-inc "api_key"
org:example-inc "AWS_SECRET_ACCESS_KEY"
"example.com" "authorization: bearer"
filename:.env example
org:example-inc path:**/config* password
```

Google dorks (target the org's own domains only):

```
site:example.com ext:txt | ext:log | ext:conf | ext:bak
site:example.com inurl:admin | inurl:login | inurl:dashboard
site:example.com intitle:"index of"
site:*.example.com -www
```

- Purpose-built tools: `trufflehog` and `gitleaks` for secret scanning of repos/orgs;
  GitHub's own secret-scanning where you have access.
- Only act on secrets belonging to the in-scope org. Report leaked live credentials; do not use
  them beyond minimal validation.

### Wayback / URL history

Historical crawls reveal old endpoints, parameters, and files that may still work.

```bash
# gau (getallurls) aggregates Wayback, Common Crawl, URLScan, OTX
gau --subs example.com | sort -u > gau-example.txt

# waybackurls (Wayback only)
echo example.com | waybackurls | sort -u > wayback-example.txt

# Pull the raw Wayback CDX index directly
curl -s 'https://web.archive.org/cdx/search/cdx?url=*.example.com/*&output=text&fl=original&collapse=urlkey' \
  | sort -u > cdx-example.txt
```

- Mine these lists for interesting parameters and paths:

  ```bash
  # Extract unique parameter names seen historically
  cat gau-example.txt | grep -oP '(?<=[?&])[a-zA-Z0-9_\-]+(?==)' | sort -u
  # Find likely-sensitive extensions
  grep -Ei '\.(bak|old|zip|sql|env|log|json|yml|config)(\?|$)' gau-example.txt
  ```

- Historical parameters are prime candidates for Param Miner and manual testing later.

---

## Active recon (within scope)

Active recon sends traffic to the target. Only run it against **in-scope** assets, at a
courteous rate.

### Subdomain enumeration

Combine passive aggregation with (careful) active resolution/brute force.

```bash
# subfinder — fast passive aggregation across many sources
subfinder -d example.com -all -silent -o subfinder-example.txt

# amass — passive by default; enable active/brute only when in scope and rate-limited
amass enum -passive -d example.com -o amass-passive.txt
amass enum -active -d example.com -brute -max-dns-queries 200 -o amass-active.txt

# Merge everything discovered so far
cat crtsh-example.txt subfinder-example.txt amass-passive.txt amass-active.txt \
  | tr '[:upper:]' '[:lower:]' | sort -u > all-subdomains.txt
```

- `amass -brute` uses a wordlist against DNS — treat it as active and throttle it.
- Permutation/altdns tools (`dnsgen`, `gotator`, `alterx`) generate likely names
  (`api-staging`, `dev-app`) from known ones; resolve the output before trusting it.

### Liveness and resolution

Not every enumerated name is live. Resolve and probe before spending effort.

```bash
# dnsx — resolve names, keep only those that answer, capture record data
dnsx -l all-subdomains.txt -a -resp -silent -o resolved.txt

# httpx — probe HTTP/HTTPS, capture status, title, tech, redirects
httpx -l all-subdomains.txt \
  -sc -title -tech-detect -location -ip -cname \
  -rl 50 -t 20 -silent -o httpx-results.txt
```

Useful `httpx` signals:

| Flag | What it gives you |
|------|-------------------|
| `-sc` | HTTP status code |
| `-title` | Page `<title>` (quick triage of parked/error/login pages) |
| `-tech-detect` | Wappalyzer-style tech fingerprint |
| `-cname` | CNAME target (spot SaaS / takeover candidates) |
| `-location` | Redirect target (find login walls, canonical hosts) |
| `-favicon` | favicon hash (pivot to find related hosts via Shodan/FOFA) |

- A dangling `CNAME` to an unclaimed SaaS resource is a classic **subdomain takeover**; confirm
  non-destructively (the provider returns a "no such app / claim this" page) and report — do not
  actually claim/host content on someone else's asset beyond what's needed to prove the issue.
  Cross-reference the fingerprint database at `https://github.com/EdOverflow/can-i-take-over-xyz`
  and the subdomain-takeover methodology in `references/11-disclosure-misconfig-takeover.md`.

### Technology fingerprinting

Knowing the stack focuses your later testing (framework CVEs, default paths, known misconfigs).

```bash
# whatweb — CLI fingerprinting
whatweb -a 3 https://app.example.com

# httpx already gives -tech-detect; nuclei tech templates add depth
nuclei -l httpx-live-urls.txt -t http/technologies/ -rl 50 -c 10
```

- Wappalyzer (browser extension or via `httpx`/`nuclei`) identifies frameworks, CDNs, analytics,
  and CMSs. Map each to its known weak spots (e.g., a CMS -> its admin path and version CVEs).
- Fingerprint results tell you which content-discovery wordlists to use (e.g., `django.txt`,
  `spring-boot.txt`, `graphql.txt`).
- Note client-side dependency versions here too (jQuery, Angular, bootstrap, lodash) — feed them
  into a dependency check (see "Client-side dependency inventory" below) so known-vulnerable
  libraries surface as recon output rather than being missed.

### Port and service discovery (only if in scope)

Only scan ports when the program's scope explicitly permits it. Many web-only programs forbid
network scanning.

```bash
# naabu — fast, throttled TCP port discovery on in-scope hosts only
naabu -l resolved-in-scope.txt -top-ports 1000 -rate 500 -silent -o ports.txt

# Then fingerprint discovered services (nmap service/version, no aggressive scripts)
nmap -sV -Pn -iL live-hosts.txt -oA nmap-services --max-rate 100
```

- Avoid intrusive NSE scripts, brute-force scripts, and `-T5` timing against production.
- Non-standard web ports (8080, 8443, 9000, 3000) often host dev tools, dashboards, and APIs —
  feed anything HTTP back into `httpx` and the site map.

---

## Endpoint and parameter discovery

Once you know which hosts are live, enumerate the reachable surface **inside** each app: routes,
files, parameters, and client-side logic.

### JavaScript analysis

Modern apps ship most of their routing and API contract in JS. Reading it is one of the highest
signal recon activities.

```bash
# Collect JS URLs from crawling/archives
cat gau-example.txt httpx-live-urls.txt | grep -Ei '\.js(\?|$)' | sort -u > js-urls.txt

# LinkFinder — extract endpoints from JS files
python3 linkfinder.py -i https://app.example.com/main.js -o cli

# Pull secrets/endpoints from many JS files (e.g., with a mantra/secretfinder-style tool)
cat js-urls.txt | while read u; do curl -s "$u"; done | grep -Eo \
  '(https?://[^"'\'' ]+|/[a-zA-Z0-9_/\-]+\.(json|php|aspx))' | sort -u
```

What to hunt for in JS:
- API base URLs and route templates (`/api/v2/users/{id}`), including undocumented versions.
- Hardcoded keys/tokens (report; do not abuse). Look for `apiKey`, `token`, `secret`, cloud
  bucket names, and third-party client IDs.
- Feature flags and hidden admin routes gated only on the client.
- Source maps (`.js.map`) — if present, they reconstruct readable source; a strong recon win.
- For an account/registration target specifically: auth/registration/reset/account-management
  route templates (`/api/*/register`, `/verify-email`, `/reset-password`, `/account/email`),
  client-side validation rules (password policy, email normalization), and any `role`/`isAdmin`
  /`emailVerified`-style fields that hint at mass-assignment surface for later testing
  (`references/05-authentication-session-jwt.md`).

In Burp, the **JS Miner** extension automates much of this. See
`.claude/skills/burp-suite/references/06-extensions.md` — it scans proxied JS for endpoints,
secrets, and source maps and raises them as issues in the site map.

### Client-side dependency inventory

Fingerprinting also tells you which third-party JavaScript libraries the app loads. Recording
their versions is recon; it feeds the vulnerable-dependency and supply-chain checks that are
written up in `references/11-disclosure-misconfig-takeover.md`.

```bash
# Retire.js — flag known-vulnerable JS libraries from a URL or a folder of downloaded JS
retire --js --outputformat json --outputpath retire-example.json \
  --path ./downloaded-js/
```

- This is passive/read-only: you are cataloguing library versions, not exploiting anything.
- Note the library, version, and the advisory ID; confirm the vulnerable code path is actually
  reachable before reporting (many flagged versions are not exploitable in context).
- Record any client-side dependencies loaded from **third-party or unclaimed** origins
  (a script `src` pointing at a dead CDN bucket or an unregistered package/subdomain) as a
  supply-chain lead — confirm ownership before acting, and hand off to file 11.

### Crawling and URL collection

```bash
# katana — modern crawler; -jc parses JS, -kf mines known files (robots, sitemap)
katana -u https://app.example.com -jc -kf all -d 3 -rl 30 -o katana-example.txt

# Merge crawl + archive URLs, then de-dup and normalize
cat katana-example.txt gau-example.txt | sort -u > all-urls.txt
```

- `katana -jc` follows endpoints found inside JavaScript, closing the gap between crawling and
  JS analysis.
- Deduplicate near-identical URLs (same path, different IDs) so you test each *pattern* once —
  see "Deduping and normalizing" below.

### Content discovery (directory / file brute force)

Find unlinked routes and files. Choose wordlists by fingerprint; throttle aggressively.

```bash
# ffuf — recursion off first, sane throttle, filter noise
ffuf -u https://app.example.com/FUZZ \
  -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt \
  -mc 200,204,301,302,307,401,403 \
  -rate 20 -t 10 -p 0.1 \
  -o ffuf-example.json -of json

# Auto-calibrate to suppress soft-404s / wildcard responses
ffuf -u https://app.example.com/FUZZ -w wordlist.txt -ac -rate 20 -t 10

# dirsearch alternative
dirsearch -u https://app.example.com \
  -w /usr/share/seclists/Discovery/Web-Content/common.txt \
  --max-rate 20 -t 10 --exclude-status 404
```

- Start with a medium wordlist; only escalate to large lists or recursion on interesting hits.
- Filter false positives with auto-calibration (`-ac`) or by response size/word count (`-fs`,
  `-fw`) once you see the soft-404 signature.
- Recommended lists: SecLists `Discovery/Web-Content` (`raft-*`, `common.txt`), plus
  tech-specific lists based on your fingerprint.

Burp equivalent: **Engagement tools > Content discovery** (Professional) runs a similar
guided brute force scoped to a site-map node. Cross-ref
`.claude/skills/burp-suite/references/02-proxy-and-target.md` (Engagement tools > Content
discovery) — prefer it when you want results to flow straight into the site map.

### Parameter discovery

Hidden parameters are where many injection, IDOR, and mass-assignment bugs live.

```bash
# arjun — brute-force GET/POST/JSON parameters for an endpoint
arjun -u https://app.example.com/api/user -m JSON --stable

# x8 — high-speed hidden parameter discovery
x8 -u https://app.example.com/profile -w /usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt
```

- Seed the wordlist with parameter names harvested from JS and archives (see passive recon) —
  app-specific names beat generic lists.
- In Burp, **Param Miner** (Guess params / Guess headers) discovers hidden parameters and
  unkeyed headers (useful for cache poisoning, too). See
  `.claude/skills/burp-suite/references/06-extensions.md`. Run it from the context menu on a
  proxied request so results attach to the right site-map node.

---

## API discovery

APIs are frequently under-tested and generously scoped. Find and characterize them explicitly.

### REST / OpenAPI / Swagger

Look for machine-readable API definitions — they hand you the whole contract.

```bash
# Common definition/doc locations to probe (throttled)
for p in \
  /swagger.json /swagger/v1/swagger.json /openapi.json /api-docs \
  /v2/api-docs /swagger-ui.html /swagger/index.html /redoc /api/swagger.json ; do
    echo "== $p =="; curl -s -o /dev/null -w '%{http_code}\n' "https://app.example.com$p"
done
```

- A live OpenAPI/Swagger doc lists every endpoint, method, parameter, and auth requirement.
  Import it into Burp (Professional can parse OpenAPI to seed the site map / scan) and into
  Postman for structured testing.
- Enumerate API **versions** (`/v1`, `/v2`, `/internal`) — older versions often lack the newer
  access controls.

### GraphQL

GraphQL is a single endpoint with a rich, self-describing schema.

Find it:

```bash
for p in /graphql /graphql/console /api/graphql /v1/graphql /graphiql /playground ; do
  echo "== $p =="; curl -s -o /dev/null -w '%{http_code}\n' "https://app.example.com$p"
done
```

Confirm introspection (safe, read-only query):

```bash
curl -s https://app.example.com/graphql \
  -H 'Content-Type: application/json' \
  -d '{"query":"{ __schema { queryType { name } } }"}'
```

- If `__schema` returns data, **introspection is enabled** — retrieve the full schema (types,
  queries, mutations) to map the entire API. Tools: `graphql-cop`, `clairvoyance` (infers schema
  when introspection is disabled), InQL (Burp extension, see the extensions reference).
- Introspection itself is read-only and non-destructive. Enumerating the schema is recon;
  testing individual mutations for authz/IDOR comes later and must be non-destructive (prefer
  read queries; avoid mutations that change or delete real data).

Official reference: PortSwigger Web Security Academy — GraphQL API vulnerabilities
(`https://portswigger.net/web-security/graphql`) and API testing
(`https://portswigger.net/web-security/api-testing`).

### Mobile-app and thick-client API backends

When the target ships a mobile app or desktop/thick client, that client is often the best map of
the API — it exercises endpoints, parameters, and API versions that the web front end never
touches, and it frequently embeds base URLs and keys. Treat the **backend API** as the in-scope
asset (confirm it is in scope); the app binary is just the lens.

Non-destructive recon workflow:

1. **Static inspection of the app package (read-only).** Unpack the app and grep the resources
   for endpoints and hints — this sends no traffic to the target.

   ```bash
   # Android: unpack an APK and search decoded resources/smali for URLs and hosts
   apktool d app.apk -o app-src
   grep -rEo 'https?://[a-zA-Z0-9._/-]+' app-src/ | sort -u
   # Look for API bases, hardcoded keys, and firebase/cloud endpoints
   grep -rniE 'api[_-]?key|client[_-]?secret|firebaseio|amazonaws|/v[0-9]+/' app-src/
   ```

   Report any hardcoded secrets; do not use them beyond minimal validation.

2. **Proxy the live client through Burp** to capture the real API traffic and fold it into the
   site map. Route the device/emulator through Burp and install Burp's CA on it; use invisible
   proxying for clients that do not honour an explicit proxy. Full setup (Android/iOS device
   proxy, CA install, invisible proxy) is in the burp-suite skill:
   `.claude/skills/burp-suite/references/01-setup.md` (Mobile testing; Invisible proxying).

3. **Handle certificate pinning conservatively.** Many apps pin certificates, so Burp's CA alone
   will not intercept traffic. Unpinning is only appropriate on a **test device with a build/app
   you are authorized to instrument**, never against another user's device or data — and it is a
   means to observe *your own* authorized session, not to attack the pinning control itself.

4. **Diff web vs. mobile surface.** Endpoints, parameters, or API versions the app uses but the
   website does not are high-value recon output — add them to the attack-surface map and test the
   backend just like any other API (auth, IDOR, mass assignment).

Everything captured this way is ordinary HTTP once it reaches Burp: hand the endpoints to the
per-class references (`references/04-access-control-and-idor.md`,
`references/05-authentication-session-jwt.md`, `references/09-api-and-graphql.md`).

---

## Deduping and normalizing

Raw recon produces enormous, redundant lists. Normalize so you test each **distinct thing** once.

- **Hosts:** lowercase, strip trailing dots, `sort -u`. Keep only in-scope names (filter against
  your `scope-in.txt` / `scope-out.txt`).
- **URLs:** collapse dynamic segments so `/user/1001`, `/user/1002` become one pattern
  (`/user/{id}`). Tools like `uro` remove near-duplicate URLs:

  ```bash
  cat all-urls.txt | uro | sort -u > urls-deduped.txt
  ```

- **Parameters:** build a single deduped list of parameter names across the whole target to feed
  Param Miner / arjun.
- **Endpoints per pattern:** for each unique path pattern, note methods, params, and auth
  requirement. This becomes your attack-surface map.

Keep a canonical, in-scope inventory (a CSV or the Burp Organizer) as the single source of truth.

---

## Feeding results into the attack-surface map

Recon output is only useful once it drives testing. Consolidate into a structured attack-surface
map and load it into Burp.

Suggested schema (one row per distinct endpoint pattern):

| Field | Example |
|-------|---------|
| Host | `app.example.com` |
| Path pattern | `/api/v2/users/{id}` |
| Methods | `GET, PATCH` |
| Auth required | Yes (Bearer JWT) |
| Params | `id (path)`, `fields (query)`, `role (body)` |
| Tech | Node/Express, behind CloudFront |
| Notes / hypotheses | IDOR on `{id}`? mass-assignment on `role`? |
| Source | JS Miner + arjun |

Then push it into Burp so testing is scoped and organized:

1. **Target > Scope:** add in-scope hosts as include rules and out-of-scope hosts as exclude
   rules; enable "Show only in-scope items." See
   `.claude/skills/burp-suite/references/02-proxy-and-target.md` (Scope).
2. **Populate the site map:** browse through the proxy and/or run a login-aware **crawl** so the
   discovered hosts and endpoints appear under Target > Site map. Import OpenAPI/GraphQL schemas
   where you have them.
3. **Content discovery:** run Burp's Engagement tools > Content discovery on key nodes to fold
   brute-forced paths into the site map.
4. **Param Miner / JS Miner:** run these extensions across the in-scope traffic to surface hidden
   parameters, unkeyed headers, and JS-embedded endpoints/secrets — see
   `.claude/skills/burp-suite/references/06-extensions.md`.
5. **Organizer (Professional):** save noteworthy requests for systematic follow-up so nothing in
   the map goes untested.

From here, hand the map to the per-class methodology references (auth, access control/IDOR,
injection, SSRF, etc.), testing each endpoint pattern against its hypotheses using
**non-destructive, minimal proof-of-concept** techniques.

---

## Burp Suite mapping (quick reference)

| Recon activity | Burp feature | Reference |
|----------------|--------------|-----------|
| Define in/out of scope | Target > Scope (include/exclude, show in-scope only) | `.claude/skills/burp-suite/references/02-proxy-and-target.md` |
| Build the inventory | Target > Site map (via proxy + crawl) | `02-proxy-and-target.md` (Site map, Crawling) |
| Authenticated coverage | Login-aware crawl / recorded login | `02-proxy-and-target.md` (Login-aware crawling) |
| Directory/file discovery | Engagement tools > Content discovery (Pro) | `02-proxy-and-target.md` (Engagement tools) |
| Related host pivoting | Engagement tools > Analyze target / Find references | `02-proxy-and-target.md` (Engagement tools) |
| Hidden params & headers | Param Miner extension | `.claude/skills/burp-suite/references/06-extensions.md` |
| JS endpoints/secrets/source maps | JS Miner extension | `06-extensions.md` |
| GraphQL schema mapping | InQL extension | `06-extensions.md` |
| Mobile / thick-client API capture | Device proxy + CA install + invisible proxy | `.claude/skills/burp-suite/references/01-setup.md` (Mobile testing) |
| Organize for follow-up | Organizer (Pro) | `02-proxy-and-target.md` (Organizer) |

---

## Cross-references within this skill

Recon feeds directly into the class-specific methodology files. Each of these exists on disk —
verify the path resolves if you copy a pointer:

- Confirm authorization and scope before any of the above: `references/01-authorization-and-scope.md`.
- Turn this inventory into a prioritized test plan: `references/03-attack-surface-mapping.md`.
- Test discovered object IDs / endpoints for broken access control: `references/04-access-control-and-idor.md`.
- Test discovered auth/registration/reset/account endpoints: `references/05-authentication-session-jwt.md`.
- Vulnerable client-side libraries, subdomain takeover, and supply-chain leads flagged during
  recon are written up in: `references/11-disclosure-misconfig-takeover.md`.

---

## Official resources

- PortSwigger Web Security Academy — Information disclosure:
  `https://portswigger.net/web-security/information-disclosure`
- PortSwigger Web Security Academy — API testing:
  `https://portswigger.net/web-security/api-testing`
- PortSwigger Web Security Academy — GraphQL API vulnerabilities:
  `https://portswigger.net/web-security/graphql`
- PortSwigger — Burp Suite documentation (Target, scope, crawl, engagement tools):
  `https://portswigger.net/burp/documentation/desktop/tools/target`
- PortSwigger — Burp Suite documentation (Testing mobile apps):
  `https://portswigger.net/burp/documentation/desktop/mobile`
- OWASP Web Security Testing Guide — Information Gathering:
  `https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/`
- OWASP Amass Project: `https://owasp.org/www-project-amass/`
- ProjectDiscovery tool docs (subfinder, httpx, dnsx, katana, naabu, nuclei):
  `https://docs.projectdiscovery.io/`
- SecLists (wordlists for content and parameter discovery):
  `https://github.com/danielmiessler/SecLists`
- can-i-take-over-xyz (subdomain-takeover fingerprint database):
  `https://github.com/EdOverflow/can-i-take-over-xyz`
- Retire.js (known-vulnerable JavaScript library detection):
  `https://retirejs.github.io/retire.js/`
- Certificate transparency search — crt.sh: `https://crt.sh/`
- Wayback Machine CDX API:
  `https://web.archive.org/cdx/search/cdx`
