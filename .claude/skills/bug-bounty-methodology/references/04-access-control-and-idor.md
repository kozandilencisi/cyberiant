# Access Control & IDOR

Broken access control is the #1 category in the OWASP Top 10 (A01:2021) and the highest-impact
class in most bug-bounty programs: it is common, it is missed by scanners, and a single confirmed
IDOR can expose every user's data. This reference is a **methodology** for finding, safely
confirming, and reporting access-control flaws against a target you are **authorized** to test.

> **Authorization first.** Everything here assumes the target URL is in an active bug-bounty / VDP
> scope, in a signed pentest engagement, or is an asset you own. Access-control testing means
> *reaching another user's or role's data* — do that only with accounts and objects the program
> permits. See `references/01-authorization-and-scope.md` before you touch a single request. If in
> doubt, the endpoint is out of scope until proven in scope.

---

## Scope, rules of engagement, and safety

Access-control testing is inherently *cross-tenant*: you deliberately try to read or change data that
"belongs" to another identity. That makes discipline non-negotiable.

- **Use your own test accounts.** Register (or have the program provision) at least two accounts you
  control per role: `userA` and `userB` at the same privilege level for horizontal tests, and a
  low-priv + high-priv pair for vertical tests. For a multi-tenant app, get two accounts in two
  *separate* tenants/orgs you own. Never target a real customer's object ID.
- **Non-destructive by default.** Prove access with the *safest* verb available. A `GET` that returns
  another user's record is proof; you almost never need the `DELETE`/`PUT` to demonstrate impact.
  When only a write proves the flaw, write to *your own* second account, or write a harmless,
  reversible value and revert it.
- **Minimal proof-of-control.** Capture just enough to prove the boundary was crossed — a single ID,
  a redacted field, a diff of two responses. **Do not enumerate the whole table, do not exfiltrate
  real user data, do not retain PII.** "I could read record 1006" plus a redacted screenshot beats a
  dump of 50,000 records, and dumping is often itself a policy violation.
- **Respect rate limits.** ID enumeration and forced browsing generate volume. Throttle Intruder,
  keep concurrency low, and stop the moment you have proof. Volumetric behaviour that degrades the
  service is out of scope and can get you banned.
- **Stay in scope.** Only test objects, roles, and hosts the program lists. Do not pivot to
  third-party assets or another tenant you have no authorization for.
- **Record everything.** Keep request/response pairs, timestamps, and the account each request used.
  A clean audit trail is your protection and makes the report writable.

---

## OWASP mapping and terminology

| Term | Meaning | OWASP / API mapping |
|------|---------|---------------------|
| **Broken Access Control** | App does not properly enforce what an authenticated user is allowed to do | OWASP Top 10 **A01:2021** |
| **IDOR** (Insecure Direct Object Reference) | Access-control flaw where a user-supplied identifier points directly at an object with no ownership check | A01 sub-class |
| **BOLA** (Broken Object Level Authorization) | The API term for IDOR — object accessed by ID without an ownership check | OWASP API Security **API1:2023** |
| **BFLA** (Broken Function Level Authorization) | Lower-privileged user can invoke higher-privileged *functions*/endpoints | OWASP API Security **API5:2023** |
| **BOPLA** (Broken Object Property Level Authorization) | Merges mass assignment + excessive data exposure — read/write of properties you shouldn't | OWASP API Security **API3:2023** |
| **Horizontal escalation** | Same privilege level, *different user's* data (userA → userB) | A01 |
| **Vertical escalation** | Lower role → higher role's data/functions (user → admin) | A01 |
| **Cross-tenant / multi-tenancy break** | One org/tenant reaches another org/tenant's objects | A01 / API1:2023 |
| **Forced browsing** | Reaching hidden/unlinked resources directly by URL | A01 |
| **Mass assignment** | Binding attacker-controlled fields to server-side objects (e.g. `isAdmin`) | API3:2023 / A01 / A08 |

**Official references**
- OWASP A01 Broken Access Control: https://owasp.org/Top10/A01_2021-Broken_Access_Control/
- OWASP API Security Top 10 (2023): https://owasp.org/API-Security/editions/2023/en/0x11-t10/
- API1 BOLA: https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/
- API5 BFLA: https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/
- WSTG Authorization Testing: https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/05-Authorization_Testing/
- OWASP Authorization Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html
- PortSwigger Academy — Access control: https://portswigger.net/web-security/access-control
- PortSwigger Academy — IDOR: https://portswigger.net/web-security/access-control/idor

---

## Overall approach to the target

Access control is a *matrix* problem: **(identity) × (object/function) → allowed?** Your job is to
find cells the developer forgot to enforce. Work in this order.

1. **Map identities.** Enumerate roles (anonymous, user, premium, support, admin, service token) and
   register two accounts per relevant level. For multi-tenant apps, add a second tenant/org you own.
   Note how each identity is carried: session cookie, `Authorization: Bearer`, API key, tenant header
   (`X-Tenant-Id`), etc.
2. **Map objects and functions.** Crawl the app *as the highest-privilege account you legitimately
   have* to inventory every endpoint, object identifier, and privileged action. Feed this from
   `references/02-recon-and-asset-discovery.md` (crawling, JS analysis, API/OpenAPI discovery) and the
   prioritized feature/role/trust-boundary map from `references/03-attack-surface-mapping.md`. Hidden
   admin routes often live in JS bundles and Swagger definitions.
3. **Build the access-control matrix.** For each interesting request, record the object ID pattern
   and which role *should* be allowed. This becomes your test plan.
4. **Test each cell.** Replay high-priv/other-user requests under a low-priv/other-user identity and
   observe whether enforcement holds. Automate with **Autorize** / **Auth Analyzer**; confirm the
   interesting hits by hand in **Repeater**.
5. **Confirm safely and report.** Reproduce with a minimal PoC, capture redacted evidence, and write
   it up with the exact requests and the two identities involved.

### Burp Suite mapping (quick reference)

| Task | Burp feature | burp-suite skill file |
|------|--------------|-----------------------|
| Proxy traffic, define scope, inventory the site | Proxy + Target site map + scope | `.claude/skills/burp-suite/references/02-proxy-and-target.md` |
| Replay/tamper single requests, swap IDs | Repeater | `.claude/skills/burp-suite/references/03-repeater-and-intruder.md` |
| Enumerate IDs, forced-browse paths, fuzz params | Intruder (throttled) | `.claude/skills/burp-suite/references/03-repeater-and-intruder.md` |
| Automatic cross-account authz testing | **Autorize**, **Auth Analyzer** (BApp) | `.claude/skills/burp-suite/references/06-extensions.md` |
| Full auth/session/access-control workflow, Autorize + Auth Analyzer setup, manual IDOR | Session testing chapter | `.claude/skills/burp-suite/references/05-auth-and-session-testing.md` |
| Maintain sessions during automated authz runs | Session handling rules, macros, cookie jar | `.claude/skills/burp-suite/references/05-auth-and-session-testing.md` |
| Measure ID/token entropy (guessable "random" IDs) | Sequencer | `.claude/skills/burp-suite/references/05-auth-and-session-testing.md` |

### Related methodology files

Access-control findings frequently chain into (or out of) neighbouring classes; jump to these when
the flow crosses a boundary:

- **CSRF on state-changing account actions** (forging a write against an authenticated victim):
  `references/07-xss-and-client-side.md` and `references/05-authentication-session-jwt.md`.
- **Registration self-service to a privileged role / mass assignment at signup:**
  `references/05-authentication-session-jwt.md` (Registration & account-management abuse).
- **API/GraphQL BOLA, BFLA, CORS and excessive data exposure specifics:**
  `references/09-api-and-graphql.md`.

---

## IDOR / BOLA (object-level authorization)

An IDOR exists when a request references an object by an identifier and the server returns/acts on it
**without verifying the caller owns or may access that object**.

### Where to look

- **Path parameters:** `/api/account/1005`, `/orders/8842`, `/files/download/93a1`.
- **Query parameters:** `?userId=1005`, `?invoice=8842`, `?doc=report_q3.pdf`.
- **Body fields (JSON/form):** `{"accountId": 1005}`, `user_id=1005`.
- **Headers:** `X-User-Id`, `X-Account-Id`, `X-Tenant-Id`, custom auth headers the server trusts.
- **Indirect / encoded references:** base64, hex, hashed, or JWT-embedded IDs — decode first, then
  tamper. An ID wrapped in base64 (`eyJpZCI6MTAwNX0=` → `{"id":1005}`) is still a direct reference.
- **Batch / bulk endpoints:** `POST /api/accounts/bulk` taking a list of IDs — one array element can
  belong to another user.
- **GraphQL:** node lookups by `id`, `node(id:)` global IDs, and aliased/batched queries (see
  `references/09-api-and-graphql.md`).
- **File/report exports, PDF generation, signed-URL endpoints** where the ID selects the document.

### Step-by-step confirmation (horizontal, safe)

1. As **userA**, perform the action and capture the request in Burp (e.g. `GET /api/account/1005`).
2. Send it to **Repeater** (`Ctrl+R`). Note the identifier (`1005`) and the response.
3. In a second account, as **userB**, capture the equivalent request to learn *userB's* own ID
   (e.g. `1006`) and confirm the shape of a legitimate response.
4. In Repeater, take **userA's session** but change the object ID to **userB's** (`1005` → `1006`).
   Resend.
5. **Interpret the result:**
   - `200` with **userB's** data returned to **userA's** session → **confirmed IDOR** (read).
   - `403`/`404`/empty/"not authorized" → enforcement held (note: a `404` can be a *good* control,
     but also verify it isn't just hiding an object that a different verb would expose).
6. **Minimal proof:** capture the single response showing a field that is unmistakably userB's
   (e.g. userB's email, redacted) alongside the request that used userA's token. Stop there — do not
   iterate through other IDs to "see how many."

```http
# SAFE read-only confirmation — userA's session, userB's object id.
# Success = userB's data returned. Do not batch-enumerate other users' ids.
GET /api/account/1006 HTTP/1.1
Host: target.example
Cookie: session=<userA_session>
Accept: application/json
```

### Testing write actions without being destructive

For state-changing IDOR (edit/update/delete), prove *authorization*, not *destruction*:

- **Prefer read.** If a `GET` on the same object already returns it under the wrong identity, you have
  proven broken object-level authz — you rarely need the write at all.
- **Write to your own second account.** Perform the update targeting **userB (your account)** from
  **userA (your account)**, so any change lands on an object you control.
- **Reversible, harmless value.** If a write against a program-provided object is the only proof,
  change a benign field to a tagged marker (e.g. display name `poc-test-<yourhandle>`), screenshot,
  then immediately revert. Never send `DELETE`, never overwrite real data, never touch payment or
  destructive actions on objects you don't own.

```http
# SAFE write PoC pattern: both accounts are YOURS.
# userA session editing userB (also yours) proves cross-account write authz
# without affecting any real user. Revert immediately after capturing proof.
PATCH /api/account/1006 HTTP/1.1
Host: target.example
Cookie: session=<userA_session>
Content-Type: application/json

{"displayName":"poc-test-revert-me"}
```

> A write-side IDOR is distinct from **CSRF**. IDOR abuses a *missing ownership check* using your own
> valid session against another user's object; CSRF abuses a victim's *ambient session* from an
> attacker-controlled page against the victim's own object. Test both on state-changing account
> actions (change email/password, delete account) — CSRF methodology is in
> `references/07-xss-and-client-side.md` / `references/05-authentication-session-jwt.md`.

### Second-order / stored IDOR

Some IDORs don't surface on the request you tamper — the unauthorized reference is *stored* and
resolved later by a different feature (an export job, a notification, an admin view, a "share"
mechanic). Methodology:

1. Submit a reference to **userB's** object through an input that *accepts* an ID (e.g. add userB's
   `documentId` to a share/collection/report request under **userA's** session).
2. Trigger the downstream feature (open the export, load the collection) and check whether userB's
   object is now resolved and returned to userA. Confirm with a single redacted field, then stop.

### Multi-tenant / cross-tenant isolation

For SaaS/B2B apps, the highest-impact break is one tenant reaching another tenant's objects. The
tenant is usually carried in a header, a claim, or a path segment (`X-Tenant-Id`, `org_id` in a JWT,
`/orgs/{orgId}/...`). Using **two tenants you own**:

- Keep tenant A's session but swap the **tenant identifier** to tenant B's (in the header, path, or
  body) while leaving the object ID valid for tenant B. A `200` with tenant B's data is a cross-tenant
  break.
- Test whether the server derives the tenant **from the token/session** (correct) or **trusts a
  client-supplied tenant field** (broken). A trusted client-side tenant header is a clean,
  read-only confirmation.
- Do not touch a *real* tenant. Only ever cross between two orgs you control.

### Predictable identifiers and enumeration

Sequential integers (`1005`, `1006`, `1007`), timestamps, or monotonically increasing IDs make IDOR
trivially exploitable at scale — which is exactly why you **confirm with two IDs and stop**.

- **Confirm the pattern, not the population.** Prove that userA can read *one* other user's object
  (userB, your own account) and note that IDs are sequential/guessable. That is the finding.
- **If the program requires demonstrating range,** use the *smallest* Intruder run that shows it
  (e.g. a handful of IDs), heavily throttled, and only against objects you're authorized to touch —
  never a full sweep of real users. See Intruder throttling in
  `.claude/skills/burp-suite/references/03-repeater-and-intruder.md`.
- **Report the enumerability as its own weakness:** predictable IDs turn any missing check into a
  full-database exposure, so recommend unguessable identifiers *and* server-side ownership checks
  (defence in depth — random IDs alone are not access control).

### UUID / GUID references and their leakage

Random UUIDs (`f47ac10b-58cc-4372-a567-0e02b2c3d479`) are *not* an access-control mechanism — they
are only obscurity. An IDOR behind a UUID is still an IDOR; it just needs the attacker to *obtain*
the UUID. Hunt for places the UUID leaks to a lower-privileged or other identity:

- **In other API responses:** a list endpoint, search result, notification, or activity feed that
  returns *other users'* UUIDs, which you then replay against the object endpoint.
- **In URLs shared cross-user:** referral links, shared documents, `@mentions`, autocomplete.
- **In client-side code / bundles:** hardcoded admin/service UUIDs in JS.
- **In predictable UUID versions:** UUIDv1 embeds a timestamp and MAC — potentially guessable;
  sequential/short IDs masquerading as GUIDs; low-entropy custom IDs (test entropy in Burp
  **Sequencer**, see `.claude/skills/burp-suite/references/05-auth-and-session-testing.md`).
- **In error messages, logs, or verbose responses** that echo an object's UUID before the authz
  check runs.

Methodology: **collect UUIDs visible to a low-priv/other identity, then replay them against the
object endpoint under that identity.** If a UUID obtained from a public/low-priv surface unlocks a
protected object, that is a reportable IDOR chain.

---

## Vertical privilege escalation & BFLA (function-level authorization)

Vertical escalation = a lower-privileged identity performing a **function** reserved for a higher
role. In API terms this is **BFLA (API5:2023)**.

### What to look for

- **Admin/privileged routes** discovered by crawling as an admin account or found in JS/OpenAPI:
  `/admin`, `/api/admin/*`, `/api/users`, `/api/users/{id}/role`, `/internal/*`, `/api/v1/config`.
- **Method-based gaps:** `GET /api/users/{id}` is protected but `PUT`/`DELETE`/`PATCH` on the same
  path is not — or vice versa. Always test *all* verbs, plus `OPTIONS` to reveal allowed methods.
- **UI-hidden functionality:** buttons/links removed from a low-priv UI but the endpoint still lives.
  This is classic **forced browsing** — the control is only in the front end.
- **Role/flag parameters the client sends and the server trusts:** `role=admin`, `?admin=true`,
  `"isAdmin":true`, `X-Role: admin`, `X-Forwarded-...` role headers.
- **Function toggles by referer/origin** or by a client-side feature flag.

### Step-by-step (safe)

1. As the **admin/high-priv** account, exercise the privileged function and capture the request
   (e.g. `GET /api/admin/users`, or `POST /api/users/1006/role {"role":"support"}`).
2. Send to Repeater. Replace the admin session with the **low-priv user's** session; keep everything
   else identical. Resend.
3. **Prefer read-only privileged endpoints for the first proof** (e.g. can a normal user *list* all
   users, *read* the admin dashboard JSON?). A `200` with privileged data under a low-priv token is a
   clean, non-destructive BFLA confirmation.
4. For state-changing admin functions, demonstrate authorization safely: target **your own second
   account** as the object of the privileged action (e.g. low-priv userA elevates userB — your
   account — and you revert), rather than modifying real users or global config.
5. Also replay with **no session at all** (unauthenticated) to catch endpoints missing auth entirely.

```http
# SAFE BFLA confirmation: low-priv user hitting an admin-only READ endpoint.
# Success = privileged listing returned. Read-only; capture proof and stop.
GET /api/admin/users HTTP/1.1
Host: target.example
Cookie: session=<low_priv_user_session>
Accept: application/json
```

```http
# Forced browsing / method tampering probe (read-only first).
# UI hides this from normal users; test whether the server enforces it.
OPTIONS /api/admin/settings HTTP/1.1
Host: target.example
Cookie: session=<low_priv_user_session>
```

### Client-side trust and parameter/header pollution

Test whether the server derives authorization from attacker-controlled input:

```http
# Does the server trust a client-supplied role? Test in the SAFEST form:
# add the field to a read/self endpoint first and see if the response changes scope.
GET /api/me HTTP/1.1
Host: target.example
Cookie: session=<low_priv_user_session>
X-Role: admin
```

Also try body role fields (`{"role":"admin"}`), duplicate parameters (HTTP parameter pollution:
`?role=user&role=admin`), and JSON key case/duplication tricks. If any of these change what you can
see or do, the server is trusting the client for authorization. When the client-supplied field is a
*role at signup* rather than at an existing endpoint, follow the registration abuse methodology in
`references/05-authentication-session-jwt.md`.

---

## Forced browsing & missing function-level access control

Forced browsing = requesting resources directly that the app never linked for your identity.

- Take the **full endpoint inventory** you built from admin-account crawling, JS analysis, sitemap,
  Swagger/OpenAPI, and `robots.txt`, and replay each interesting URL as the **low-priv /
  unauthenticated** identity.
- Use Burp **Intruder** (throttled) or the **Autorize** unauthenticated replay to sweep a *known,
  in-scope* list of paths — do not brute-force random paths at volume.
- Test predictable siblings of authorized resources: `/report/2024/09` → `/report/2024/08`;
  `/user/settings` → `/admin/settings`.
- Confirm with a single successful unauthorized `GET` and a redacted response; don't harvest.

See directory/endpoint discovery in `references/02-recon-and-asset-discovery.md` for building the
candidate list, and Intruder throttling in
`.claude/skills/burp-suite/references/03-repeater-and-intruder.md`.

---

## Mass assignment / auto-binding (BOPLA / API3)

Frameworks that automatically bind request fields to model properties (Rails `params`, Spring
`@ModelAttribute`/`@RequestBody`, Django/DRF serializers, Node/Mongoose spreads, Laravel
`$fillable`/`$guarded` gaps) let you set properties the UI never exposes — including privilege and
ownership fields.

### Where to look

- **Object-creation and profile-update endpoints:** registration, "edit profile", "create order",
  "update settings" — anywhere the server accepts a JSON/form object. (Registration-specific
  mass assignment — `emailVerified`, `role` at signup — is detailed in
  `references/05-authentication-session-jwt.md`.)
- **Sensitive properties to probe:** `role`, `isAdmin`, `is_admin`, `admin`, `permissions`,
  `verified`, `emailVerified`, `accountType`, `plan`, `balance`, `credit`, `price`, `discount`,
  `status`, `owner`, `userId`, `tenantId`, `id`.

### Step-by-step (safe)

1. Capture a legitimate write request (e.g. `PUT /api/me` updating your own display name). Note the
   fields the client normally sends.
2. **Discover the hidden field names.** Compare with the corresponding `GET`/read response, which
   often exposes the *full* object model (the property list you can try to write). OpenAPI/Swagger
   schemas and JS models reveal them too.
3. In Repeater, add a candidate privileged field to the JSON on **your own account** and send:

```http
# SAFE mass-assignment probe: writing a privileged flag to YOUR OWN account.
# If the read-back shows role/plan changed, mass assignment is confirmed
# without affecting any other user. Revert immediately.
PATCH /api/me HTTP/1.1
Host: target.example
Cookie: session=<your_low_priv_session>
Content-Type: application/json

{"displayName":"poc","role":"admin"}
```

4. **Confirm via read-back on your own account:** `GET /api/me` (or attempt a now-privileged
   read-only endpoint). If your role/plan/flag actually changed, you have a confirmed mass-assignment
   privilege escalation. **Revert the value immediately** and report.
5. Keep it self-contained: probe on the account you own; never mass-assign fields onto other users'
   or global objects.

Academy: https://portswigger.net/web-security/api-testing/lab-exploiting-mass-assignment-vulnerabilities
· OWASP API3:2023: https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/
· OWASP Mass Assignment Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html

---

## Automated methodology: enumerate high, replay low

The core, high-yield technique for the whole category:

> **Browse and inventory as the high-privilege / owning identity, then automatically replay every
> request under a low-privilege / other-user / unauthenticated identity and diff the results.**

Two Burp extensions implement this; run both for cross-validation. Full setup lives in
`.claude/skills/burp-suite/references/05-auth-and-session-testing.md` (section "Access Control /
Authorization (Autorize & Auth Analyzer)") and `.claude/skills/burp-suite/references/06-extensions.md`.

### Autorize workflow

1. Install **Autorize** from the BApp Store (`Extensions > BApp Store > Autorize`).
2. Log in as the **low-privilege** user; copy that user's session cookie(s) and/or `Authorization`
   header into Autorize's configuration box — this is the identity Autorize *downgrades to*.
3. Now browse the app as the **high-privilege / other** user. Autorize replays each request with the
   low-priv token substituted, and also does an **unauthenticated** replay.
4. Read the enforcement column:
   - **Bypassed!** (red) — low-priv identity got the privileged response → broken access control.
   - **Enforced!** (green) — denied as expected.
   - **Is enforced??? (please configure)** (yellow) — set the **Enforcement Detector** to the string
     or status that marks a denied response (e.g. `403`, "Access denied").
5. Triage every **Bypassed!** by hand in Repeater before reporting — filter out false positives
   (static assets, endpoints with no data, already-public resources).

### Auth Analyzer workflow

1. Install **Auth Analyzer** from the BApp Store.
2. Create a **Session per role** (`user-B`, `unauth`, `support`, …), pasting each role's
   headers/cookies. Configure **auto-extraction** of dynamic values (CSRF tokens, per-user IDs) from
   responses so they're re-injected into subsequent requests — essential for apps with CSRF tokens or
   rotating IDs.
3. Start the analyzer, browse as the primary high-priv user. Each session replays and reports
   **SAME / DIFFERENT / ENFORCED** per role.
4. For **IDOR specifically:** mark the object identifier as a parameter and let Auth Analyzer swap in
   user-B's ID, confirming whether user A can read/modify user B's objects.

### Keeping sessions valid during automated runs

Long authz sweeps need live sessions. Use Burp **session-handling rules**, a **login macro**, and the
**cookie jar** (`Settings > Sessions`) so replays re-authenticate when tokens expire — see
`.claude/skills/burp-suite/references/05-auth-and-session-testing.md`. Throttle everything and keep
the run scoped to in-scope hosts only.

### Manual precision in Repeater

When you want certainty or the extensions can't model the flow, do it by hand (as above): capture as
one identity, swap the ID/session, resend, diff. Repeater is the source of truth for the final PoC.

---

## Non-destructive proof-of-concept and reporting

A good access-control report proves the boundary was crossed with the **least possible intrusion**.

**PoC checklist**
- [ ] Two identities you control, clearly labelled (e.g. userA = attacker, userB = victim, both your
      test accounts; for cross-tenant, two orgs you own).
- [ ] The exact request that crossed the boundary, with the identity/token it used.
- [ ] The response proving unauthorized access, **redacted** to the minimum field that proves it
      (one email/name is enough; black out the rest).
- [ ] A one-line statement of impact ("any authenticated user can read any other user's full account
      record via sequential ID"), *not* a data dump.
- [ ] Evidence you did **not** enumerate real users or retain PII.
- [ ] Reproduction steps a triager can follow with their own two accounts.

**Impact framing (for the writeup)**
- Horizontal read of PII → high severity; scale it by whether IDs are predictable.
- Cross-tenant read/write → typically critical for B2B/SaaS (tenant isolation is the core promise).
- Vertical escalation to admin functions → critical.
- Mass assignment to `role`/`isAdmin` → critical (self-service admin).
- Combine chains: leaked UUID (low-priv surface) + object IDOR = full read; state its aggregate
  impact.

**What NOT to put in a report or do while testing**
- No bulk dumps, no "I extracted 40k records," no retained victim data.
- No destructive proof on objects you don't own (deletes, irreversible edits, payments).
- No testing of out-of-scope objects, tenants, or hosts to "show more impact."

**Remediation to recommend**
- Enforce **object-level ownership checks server-side on every request** (deny by default).
- Enforce **function-level authorization** on every privileged endpoint and **every HTTP method**.
- Derive the **tenant/owner from the authenticated session or token**, never from a client-supplied
  field.
- Treat identifiers as **untrusted input**; unguessable IDs are defence-in-depth, never the control.
- Use **allow-lists for bindable properties** (explicit DTOs / `attr_accessible` / serializer
  `fields`) to kill mass assignment.
- Centralize authorization (policy/middleware) rather than per-controller checks that get forgotten.

---

## Quick reference resources

- OWASP A01 Broken Access Control — https://owasp.org/Top10/A01_2021-Broken_Access_Control/
- OWASP API Security Top 10 (2023) — https://owasp.org/API-Security/editions/2023/en/0x11-t10/
- OWASP WSTG Authorization Testing — https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/05-Authorization_Testing/
- OWASP Authorization Cheat Sheet — https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html
- OWASP Mass Assignment Cheat Sheet — https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html
- PortSwigger Academy — Access control & privilege escalation — https://portswigger.net/web-security/access-control
- PortSwigger Academy — IDOR — https://portswigger.net/web-security/access-control/idor
- PortSwigger Academy — API testing (BOLA/BFLA/mass assignment) — https://portswigger.net/web-security/api-testing
- Burp access-control workflow (this repo) — `.claude/skills/burp-suite/references/05-auth-and-session-testing.md`
- Burp extensions (Autorize, Auth Analyzer) — `.claude/skills/burp-suite/references/06-extensions.md`
</content>
</invoke>
