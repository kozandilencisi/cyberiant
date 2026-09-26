# API & GraphQL

Modern web applications are mostly APIs with a thin client painted on top. A single-page app, a
mobile client, a partner integration and an internal microservice mesh all speak to the same REST,
GraphQL, gRPC or WebSocket endpoints — and those endpoints are where the highest-severity,
lowest-noise bug-bounty findings live. Access-control flaws (BOLA/BFLA), excessive data exposure,
mass assignment and forgotten API versions rarely have a visible UI hint; you find them by reading
traffic, reasoning about object ownership, and sending one carefully-chosen request. This reference
is a **methodology** for finding, *safely confirming*, and reporting API and GraphQL vulnerabilities
against a target you are **authorized** to test. It maps every technique to the OWASP API Security
Top 10 (2023) and to the Burp Suite skill at `.claude/skills/burp-suite`.

> **Authorization first.** Everything here assumes the target is in an active bug-bounty / VDP
> scope, in a signed pentest engagement, or is an asset you own. API testing sends
> authenticated requests, iterates identifiers and probes authorization boundaries — all of which
> the application owner and their logging pipeline will see. Read
> `references/01-authorization-and-scope.md` before your first request. Treat any host, subdomain or
> API version not explicitly in scope as out of scope until proven otherwise — APIs frequently proxy
> to third-party and internal services that are **not** yours to test.

---

## Scope, rules of engagement, and safety

APIs are the class where a single loop can cross a boundary you did not mean to cross: iterating an
object ID can touch thousands of real users' records, a mass-assignment probe can flip a live
account to admin, and a GraphQL batch can hammer a resolver into a denial of service. Discipline is
not optional.

- **Confirm, do not harvest.** Your job is to *prove* the boundary is broken — that account B's data
  is returned to account A's token, that a field you should not control was accepted — using the
  **minimum** number of requests. One cross-account object read is proof; enumerating every ID in the
  space is data theft.
- **Never exfiltrate or retain real user data.** When a BOLA read returns another person's PII,
  capture only enough to prove the finding (an ID that is not yours, a name field, an HTTP 200 where
  a 403 was expected), redact it in the report, and delete your copy. Do not download whole tables.
- **Non-destructive proof only.** For any write, delete or state-changing endpoint, prefer a
  read-equivalent (`GET`, a GraphQL query, an `OPTIONS`/`HEAD` probe, an idempotent no-op update that
  sets a field to its current value). Where the only proof is a write, use a resource you own or a
  clearly-marked test object, and describe the destructive escalation in the report rather than
  performing it.
- **Respect rate limits and ID spaces.** API fuzzing and ID iteration generate volume. Throttle
  Intruder, keep concurrency low (see
  `.claude/skills/burp-suite/references/03-repeater-and-intruder.md` → *Resource pool, throttling,
  delay, and concurrency*), iterate a handful of IDs rather than the whole range, and stop the instant
  you have proof.
- **Do not run resource-exhausting queries.** For GraphQL nested/cyclic queries, alias floods and
  batch amplification, *identify* the amplification and demonstrate it structurally (query depth, a
  small controlled batch) — do **not** fire the query that actually exhausts the server. That is a
  denial-of-service attack and is out of scope for this methodology.
- **Stay in scope.** APIs commonly forward to payment processors, mapping providers, auth brokers and
  internal-only services. A parameter that reaches a third party is out of scope; report the SSRF/proxy
  behaviour, do not test the third party.

---

## OWASP API Security Top 10 (2023) mapping

The OWASP API Security Top 10 (2023) is the canonical taxonomy for API bugs; anchor every finding to
it in your report. Official project: <https://owasp.org/API-Security/editions/2023/en/0x11-t10/>.

| ID | Name | What it means in practice | Primary section below |
|----|------|---------------------------|-----------------------|
| API1 | Broken Object Level Authorization (BOLA) | Object ID accepted without checking the caller owns it | REST: BOLA |
| API2 | Broken Authentication | Weak/missing token validation, guessable tokens, no expiry | Auth-token handling |
| API3 | Broken Object Property Level Authorization | Excessive data exposure + mass assignment (merged in 2023) | Excessive data exposure; Mass assignment |
| API4 | Unrestricted Resource Consumption | No rate limit / pagination cap; cost-amplifying queries | Rate limiting; GraphQL cost |
| API5 | Broken Function Level Authorization (BFLA) | Caller can invoke a function/role they should not | REST: BFLA |
| API6 | Unrestricted Access to Sensitive Business Flows | A flow (checkout, invite, signup) usable at scale/automation | Business-flow abuse |
| API7 | Server Side Request Forgery | API fetches a URL the caller controls | Injection & SSRF |
| API8 | Security Misconfiguration | CORS, verbose errors, missing headers, default creds | Misconfiguration |
| API9 | Improper Inventory Management | Old/undocumented versions, staging hosts, shadow APIs | Improper inventory |
| API10 | Unsafe Consumption of APIs | App trusts a third-party API's data without validation | (Report-only; often out of scope) |

Cross-map: BOLA (API1) and BFLA (API5) are the same access-control class covered in
`references/04-access-control-and-idor.md`; authentication (API2) is covered in
`references/05-authentication-session-jwt.md`; injection/SSRF (API7) in `references/06-injection.md`.

---

## Discovering and mapping the API surface

Before testing a single vulnerability class, build an inventory. See
`references/03-attack-surface-mapping.md` for the full workflow; the API-specific steps are:

### Capture real traffic first

1. Proxy the SPA and mobile app through Burp (`.claude/skills/burp-suite/references/02-proxy-and-target.md`).
   Exercise every feature while logged in as **two** separate test accounts you control — you need
   two identities to test authorization.
2. Let **Target → Site map** build. Filter to the API host(s). Right-click the API root →
   *Engagement tools → Analyze target* to see parameters and endpoint families.
3. Look for a machine-readable spec — it is a map of the whole surface:

```
# Common locations for API definitions (request each, in scope only)
GET /openapi.json
GET /swagger.json
GET /swagger/v1/swagger.json
GET /v3/api-docs
GET /api-docs
GET /.well-known/openapi
GET /graphql?query={__typename}     # GraphQL liveness probe
GET /robots.txt   /sitemap.xml       # sometimes leak API paths
```

4. Import any OpenAPI/Swagger spec into Burp with an extension so every documented endpoint becomes a
   testable request (see below). Undocumented endpoints — the ones **not** in the spec — are where
   improper-inventory bugs hide.

### Burp tooling for API mapping

| Tool | BApp / feature | Use |
|------|----------------|-----|
| **OpenAPI Parser** | BApp Store | Import a Swagger/OpenAPI file → generates requests in Site map |
| **Content discovery** | Target → right-click → *Discover content* | Brute-force undocumented paths |
| **Param Miner** | BApp Store | Guess hidden parameters and headers |
| **JS Miner / JS Link Finder** | BApp Store | Pull endpoint paths and keys from JavaScript bundles |
| **Bambdas** | Proxy filter (Burp 2023.10+) | Highlight JSON-only or auth-bearing requests |

See `.claude/skills/burp-suite/references/06-extensions.md` for installing these from the BApp Store.

---

## REST APIs

### Broken Object Level Authorization (BOLA / IDOR) — API1

BOLA is the single most common and most impactful API bug. The server accepts an object identifier
in the path, query, body or header and returns/acts on that object **without verifying the
authenticated caller owns it**.

**Methodology**

1. Log in as **Account A**. Perform an action that references an object you own — e.g.
   `GET /api/v1/orders/1007`. Note the identifier.
2. Send the request to Repeater (`.claude/skills/burp-suite/references/03-repeater-and-intruder.md`).
3. Swap **only the object ID** to one belonging to **Account B** (or an adjacent value). Keep
   Account A's token. Send.
4. **Safe confirmation:** you get a `200` with Account B's data instead of `403`/`404`. Capture one
   field that proves it is not yours (an email, an address), redact it, stop.

```http
# Baseline — Account A's own object (expected 200)
GET /api/v1/orders/1007 HTTP/2
Host: api.example.com
Authorization: Bearer <ACCOUNT_A_TOKEN>

# Confirmation — Account B's object, still Account A's token
GET /api/v1/orders/1008 HTTP/2
Host: api.example.com
Authorization: Bearer <ACCOUNT_A_TOKEN>
# 200 + B's data  ->  BOLA confirmed. Do NOT iterate the whole range.
```

**Where to look for the identifier** — path segments, `?id=`, JSON body fields, `X-User-Id` /
`X-Account-Id` headers, JWT-derived IDs that the server trusts from the body instead of the token,
and IDs hidden inside base64/UUID/hashids (decode them; sequential IDs behind an encoding are still
sequential).

**Automating safely** — use Intruder with a *tiny* payload list (3–5 neighbouring IDs), Grep-Match
on a marker that only appears in someone else's record, throttled. See
`.claude/skills/burp-suite/references/03-repeater-and-intruder.md` → *Detecting success/failure
automatically: Grep* and *Resource pool, throttling*. The **AuthMatrix** / **Autorize** extensions
(`06-extensions.md`) automate the two-account replay: configure Account B's session, browse as
Account A, and Autorize flags any request that also succeeds with B's token. Full IDOR workflow in
`references/04-access-control-and-idor.md`.

- PortSwigger lab: <https://portswigger.net/web-security/access-control>

### Broken Function Level Authorization (BFLA) — API5

BOLA is about *which object*; BFLA is about *which action/role*. A low-privileged user reaches an
admin or privileged function.

**Methodology**

1. Enumerate privileged endpoints from the spec, JS, or by pattern (`/admin/`, `/internal/`,
   `DELETE`, `PUT`, `/users/{id}/role`).
2. As a **low-privileged** account, replay the privileged request in Repeater.
3. Also flip the **HTTP method** — an endpoint may authorize `GET` but not `POST`/`PUT`/`DELETE`
   (see `.claude/skills/burp-suite/references/03-repeater-and-intruder.md` → *Changing the request
   method*).
4. **Safe confirmation:** the function executes for a role that should not have it. For destructive
   verbs, prove it against an object **you own** or use an idempotent value, and describe the impact
   rather than deleting real data.

```http
# Low-priv user invoking an admin-only listing (read == safe proof)
GET /api/v1/admin/users HTTP/2
Host: api.example.com
Authorization: Bearer <LOW_PRIV_TOKEN>
# 200 with the full user list  ->  BFLA confirmed.
```

### Excessive data exposure (part of API3)

The API returns more fields than the client displays, trusting the client to filter. The extra
fields (`passwordHash`, `isAdmin`, `ssn`, internal flags, other users' data in a list) are the bug.

**Methodology**

- Read the **raw JSON** in Burp, not the rendered UI. A profile page may show a name while the
  response also carries `role`, `mfaSecret`, `internalNotes`.
- Compare list vs detail endpoints — list endpoints often over-return.
- Diff responses across roles. Use Repeater's *Response diff* / *Compare* (
  `.claude/skills/burp-suite/references/03-repeater-and-intruder.md` → *Response diff*).

```http
GET /api/v1/users/me HTTP/2
Host: api.example.com
Authorization: Bearer <TOKEN>

# Response leaks fields the UI never shows:
# { "id":42, "email":"me@x", "passwordResetToken":"...", "role":"user", "isInternal":false }
```

### Mass assignment / autobinding (part of API3)

The reverse of excessive exposure: the API **accepts** fields it should not, binding client JSON
straight onto a model. Sending `"role":"admin"` or `"verified":true` where the server should ignore
it is the bug (a.k.a. autobinding, over-posting).

**Methodology**

1. Find sensitive fields from the *read* side (a `GET` that returns `role`, `balance`, `isAdmin`,
   `emailVerified`, `credits`).
2. On the corresponding *write* endpoint (create/update your **own** object), add those fields to the
   JSON body.
3. **Safe confirmation:** set the field to a value that is provable but non-harmful on an object you
   own — e.g. flip your own unverified test account's `emailVerified` to `true`, or set a numeric
   field to a distinctive value — then re-read to confirm it stuck. Do **not** grant yourself admin on
   a shared/production tenant; if `role:admin` is accepted, prove acceptance with a benign field and
   describe the privilege escalation in the report.

```http
PATCH /api/v1/users/me HTTP/2
Host: api.example.com
Authorization: Bearer <MY_TEST_TOKEN>
Content-Type: application/json

{ "displayName": "test", "emailVerified": true }
# Re-read /users/me: emailVerified now true  ->  mass assignment confirmed (benign field).
```

Param Miner (`06-extensions.md`) helps guess accepted-but-undocumented fields.

- PortSwigger lab: <https://portswigger.net/web-security/api-testing/lab-exploiting-mass-assignment-vulnerability>

### Improper inventory management — API9 (old / undocumented versions)

Old API versions and shadow endpoints often lack the fixes and access-control added to the current
version.

**Methodology**

- Version-pivot the path and headers: if you see `/api/v3/`, request `/api/v2/`, `/api/v1/`,
  `/api/beta/`, `/api/internal/`; try `Accept: application/vnd.example.v1+json` and
  `?version=1`.
- Look for non-production hosts in scope: `api-dev.`, `staging-api.`, `sandbox.` (only if the program
  scopes them).
- Retest **every** vulnerability class against the old version — a bug fixed in v3 frequently lives on
  in v1.

```http
# Current version enforces auth; legacy version may not
GET /api/v1/orders/1008 HTTP/2      # (v3 returned 403 here)
Host: api.example.com
Authorization: Bearer <ACCOUNT_A_TOKEN>
```

Use Burp content discovery and the OpenAPI import to reveal versions not linked from the UI.

### Injection & SSRF in APIs — API7 / API8

APIs are just another injection surface: SQL/NoSQL in JSON bodies, command injection, and SSRF via
any field that takes a URL, hostname, webhook, or image/import location.

- Full injection methodology and **safe** confirmation forms (boolean flips, time delays,
  Collaborator OOB) are in `references/06-injection.md`.
- For SSRF, confirm with a Burp Collaborator payload (a DNS/HTTP hit proves the fetch) — never point
  it at cloud metadata or an internal host beyond the minimum needed to prove reachability, and never
  at a third party. See `references/06-injection.md` → SSRF, and
  `.claude/skills/burp-suite/references/06-extensions.md` for Collaborator.

---

## GraphQL

GraphQL exposes a single endpoint (usually `/graphql`) with a typed schema, so classic per-endpoint
authorization assumptions break down: authorization must be enforced **per resolver**, and the whole
schema may be readable via introspection.

### Fingerprinting and introspection

1. Find the endpoint: `/graphql`, `/api/graphql`, `/v1/graphql`, `/query`, `/graphiql`,
   `/playground`. A `POST` with `{"query":"{__typename}"}` returning `{"data":{"__typename":"Query"}}`
   confirms GraphQL.
2. **Introspection** is the map of the entire API. If enabled, pull the schema:

```http
POST /graphql HTTP/2
Host: api.example.com
Content-Type: application/json

{"query":"query{__schema{types{name fields{name}}}}"}
```

3. If full introspection is blocked, try **field suggestions** — GraphQL error messages often say
   *"Did you mean ...?"*, leaking field names (the **Clairvoyance** technique reconstructs a schema
   from these). Report a disabled-introspection endpoint that still leaks via suggestions as an
   info/low finding.

**Burp tooling**

| Extension | Purpose |
|-----------|---------|
| **InQL** (`06-extensions.md`) | Run introspection, browse the schema in a GUI, auto-generate queries/mutations, send to Repeater |
| **GraphQL Raider** | Edit GraphQL requests comfortably inside Repeater/Intruder, manage variables |

- PortSwigger GraphQL labs: <https://portswigger.net/web-security/graphql>

### Authorization per resolver (BOLA/BFLA in GraphQL)

The most valuable GraphQL bugs are the same access-control flaws as REST, but per **field/resolver**.
A user may be blocked from `adminUsers` but able to reach the same data through a nested field on an
object they *can* query, or through a mutation the UI never exposes.

**Methodology**

1. From the introspected schema, list every query/mutation and the sensitive types they return.
2. As a low-privileged / Account-A token, request objects owned by Account B (BOLA) and privileged
   queries/mutations (BFLA) — exactly the REST methodology, expressed as GraphQL.
3. Probe **nested paths**: authorization is often enforced on the top-level resolver but not on a
   nested one (`me { organization { allMembers { email } } }`).

```graphql
# Safe confirmation: Account A's token requesting Account B's node
query { user(id: "<ACCOUNT_B_ID>") { id email } }
# Returns B's email under A's token  ->  GraphQL BOLA confirmed. Capture one field, redact, stop.
```

### Alias-based abuse — rate-limit and brute-force bypass

GraphQL lets you request the same field many times in one document using **aliases**. If the server
rate-limits by *HTTP request* rather than by *operation*, aliases collapse many attempts into one
request, defeating the limit — a common way to bypass OTP/login throttling.

**Safe confirmation:** send a **small, controlled** aliased batch (e.g. 3–5 aliases) against an
authorization/OTP check on a **test account you own**, and show that all aliases were processed in
one request while the per-request limiter counted it once. Do **not** run a full brute-force; prove
the *bypass mechanism*, then report it.

```graphql
# Demonstrating alias processing in a single HTTP request (small, controlled)
mutation {
  a: verifyOtp(code: "0001") { status }
  b: verifyOtp(code: "0002") { status }
  c: verifyOtp(code: "0003") { status }
}
# All three resolved in one request, limiter incremented once  ->  alias rate-limit bypass.
```

Cross-reference the auth-flow rate-limit methodology in
`.claude/skills/burp-suite/references/05-auth-and-session-testing.md` →
*GraphQL: alias/batching to defeat rate limiting* and *Rate Limiting & Account Lockout Testing*.

### Batching abuse

Many GraphQL servers accept a **JSON array** of operations in one HTTP request (query batching). Like
aliasing, this multiplies work per request and can bypass per-request limits.

**Safe confirmation:** send a short array (2–3 operations) and confirm all execute in one response.

```http
POST /graphql HTTP/2
Content-Type: application/json

[ {"query":"{ __typename }"}, {"query":"{ __typename }"} ]
# Array of results returned  ->  batching enabled. Keep the batch tiny; report the amplification risk.
```

### Resource-exhausting deep / cyclic queries — IDENTIFY ONLY

GraphQL schemas with circular relationships (`user -> posts -> author -> posts ...`) allow deeply
nested queries whose cost grows exponentially. Combined with aliases/batching this is a denial-of-
service primitive.

**Do NOT run the exhausting query.** Instead:

1. From the schema, **identify** cycles and expensive edges (list fields returning list fields).
2. Report the *structural* risk: absence of query depth limiting, cost analysis, pagination caps,
   `graphql-depth-limit`/`graphql-cost-analysis`, timeouts, or Automatic Persisted Queries (APQ).
3. If you must demonstrate that depth is unbounded, send a **shallow** query (2–3 levels) and show the
   server accepts arbitrary nesting without rejection — never the query that actually exhausts it.

```graphql
# ILLUSTRATION ONLY — describes the cycle; do NOT expand this to exhaust the server
# query { user { posts { author { posts { author { posts { id } } } } } } }
```

This maps to **API4: Unrestricted Resource Consumption**. Depth/cost limiting is the remediation to
recommend.

### GraphQL-specific injection & SSRF

Arguments feed resolvers that hit databases and downstream services — GraphQL is fully susceptible to
SQL/NoSQL injection and SSRF through its variables. Test them with the safe forms in
`references/06-injection.md`, targeting the resolver arguments rather than URL query strings.

---

## gRPC testing basics

gRPC uses HTTP/2 with Protocol Buffers (binary) payloads, so raw Burp interception shows opaque
bytes. The testing *logic* (BOLA, BFLA, mass assignment, auth) is identical to REST — the challenge is
decoding.

**Methodology**

1. **Get the schema.** Ideal case: obtain the `.proto` files (repo, mobile app bundle, or **server
   reflection** if enabled). Without them you must reverse the message shapes.
2. **Decode/encode in Burp.** Install **grpc-pentest-suite** / a protobuf-decoding extension
   (`.claude/skills/burp-suite/references/06-extensions.md`) so Repeater shows editable fields
   instead of binary. Alternatively proxy `grpcurl` through Burp:

```bash
# List services (server reflection must be enabled), then describe a method — schema recon only
grpcurl example.com:443 list
grpcurl example.com:443 describe api.v1.AccountService
```

3. **Test the same classes** as REST: swap object IDs in the decoded message (BOLA), call
   privileged methods as a low-priv identity (BFLA), add unexpected fields (mass assignment), and
   check auth-token handling (below). Note gRPC-Web (`application/grpc-web+proto`) is base64/binary
   over HTTP/1.1 and is easier to intercept directly.

---

## WebSocket testing basics

WebSockets upgrade an HTTP connection to a persistent bidirectional channel (`ws://`/`wss://`).
Authorization and input validation on WebSocket **messages** are frequently weaker than on the REST
API, because developers assume the channel is "already authenticated" by the handshake.

**Methodology**

1. Intercept the upgrade and message stream in Burp's **WebSockets history** and edit/replay messages
   in Repeater (`.claude/skills/burp-suite/references/03-repeater-and-intruder.md` → *WebSocket
   messages in Repeater*).
2. **Message-level authorization:** after the handshake, send messages that reference other users'
   objects or privileged actions — the per-message BOLA/BFLA test. Confirm safely with a single
   cross-account read.
3. **Injection in messages:** WebSocket message content reaches the same interpreters (SQL, template,
   XSS when reflected back to a browser). Apply `references/06-injection.md` and
   `references/07-xss-and-client-side.md`.
4. **Cross-Site WebSocket Hijacking (CSWSH):** if the handshake authenticates purely via cookies and
   the server does not validate `Origin`, a malicious page can open an authenticated socket.
   **Safe confirmation:** replay the handshake with a modified/absent `Origin` header and observe it
   still upgrades and returns authenticated data — do not host a live exploit page against real users.

```http
GET /socket HTTP/1.1
Host: api.example.com
Upgrade: websocket
Connection: Upgrade
Origin: https://attacker.example      # cross-origin; if it still authenticates -> CSWSH
Cookie: session=<VICTIM_TEST_ACCOUNT_COOKIE>
Sec-WebSocket-Key: <key>
Sec-WebSocket-Version: 13
```

- PortSwigger WebSocket labs: <https://portswigger.net/web-security/websockets>

---

## Auth-token handling across APIs — API2

APIs authenticate every request statelessly, so token handling is the load-bearing control. Test it
everywhere a token appears — REST headers, GraphQL, gRPC metadata, WebSocket handshakes and query
strings. This section is API-specific; the deep methodology (JWT algorithm confusion, `alg:none`,
weak signing keys, `kid` injection, session fixation, reset-token predictability) lives in
`references/05-authentication-session-jwt.md` and in
`.claude/skills/burp-suite/references/05-auth-and-session-testing.md` (session and JWT testing) and
`.claude/skills/burp-suite/references/06-extensions.md` (JWT Editor, JWT extensions).

**API-focused checks**

| Check | How to confirm safely |
|-------|-----------------------|
| **Missing / optional auth** | Remove the `Authorization` header (or `Cookie`) and replay. A `200` with data == unauthenticated access. |
| **Token not validated server-side** | Tamper the JWT payload (`sub`, `role`) without re-signing. If accepted, signature is unchecked — see `05-auth-...` for `alg:none` / JWT Editor. |
| **No expiry / long-lived tokens** | Decode the JWT `exp`; replay an old captured token. Long or absent `exp` is a finding. |
| **Token in URL / query string** | `?access_token=` or `?token=` leaks into logs, Referer, browser history — report as exposure. |
| **Scope not enforced** | Use a token minted for scope/audience A against an endpoint requiring B (OAuth `scope`, JWT `aud`). |
| **Cross-service token reuse** | A token for `api-a.` accepted by `api-b.` (over-broad audience). |
| **Refresh token not rotated / not revoked on logout** | Use a refresh token after logout; if it still mints access tokens, report. |
| **CORS + credentials** | See Misconfiguration below and `05-auth-...` → *CORS Misconfiguration*. |

```http
# 1) Does the endpoint require auth at all? (safest first test)
GET /api/v1/orders/1007 HTTP/2
Host: api.example.com
# (no Authorization header)   ->  200 with data == broken authentication

# 2) Is the signature actually verified? Change payload only, keep old signature
#    (use JWT Editor in Burp; details in 05-auth-and-session-testing.md)
```

Use Burp's **Autorize**/**AuthMatrix** to run the whole site map with (a) no token, (b) a
low-privilege token, and (c) another user's token, flagging every request that still succeeds — the
fastest way to sweep API2/API1/API5 at once (`06-extensions.md`).

---

## Security misconfiguration for APIs — API8

- **CORS:** an API returning `Access-Control-Allow-Origin: <reflected origin>` **with**
  `Access-Control-Allow-Credentials: true` lets any site read authenticated responses. Confirm by
  replaying with `Origin: https://attacker.example` and observing it reflected. Details and safe PoC
  in `.claude/skills/burp-suite/references/05-auth-and-session-testing.md` → *CORS Misconfiguration*.
- **Verbose errors:** stack traces, SQL errors, framework banners in API responses — capture and
  report; they aid other findings.
- **Missing security headers / TLS issues / default credentials on API gateways and dashboards** —
  check with Burp Scanner (`.claude/skills/burp-suite/references/04-scanner-and-dast.md`).
- **HTTP method / verb tampering:** covered under BFLA above.

---

## Reporting checklist

For every API/GraphQL finding, include:

- **OWASP API Top 10 (2023) ID** and a one-line impact statement.
- The **minimal** request/response pair proving the flaw, with all real user data **redacted**.
- The two identities used (which token, which object) for access-control bugs.
- Exact endpoint, method, version, and whether it was documented or shadow.
- Remediation: object/function-level authorization checks, allow-listing writable fields (mass
  assignment), field-level authz and disabled introspection (GraphQL), depth/cost limits and
  operation-based rate limiting (API4), and proper token validation/expiry/scope (API2).
- Confirmation that testing was **non-destructive** and stayed **in scope**.

Official references: OWASP API Security Top 10 2023
(<https://owasp.org/API-Security/editions/2023/en/0x11-t10/>), OWASP WSTG
(<https://owasp.org/www-project-web-security-testing-guide/>), PortSwigger API testing
(<https://portswigger.net/web-security/api-testing>) and GraphQL
(<https://portswigger.net/web-security/graphql>).
