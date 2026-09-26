# Authentication, Session & JWT

Methodology reference for **authorized** bug-bounty, VDP, and pentest testing of
authentication, session management, and token handling. This file describes *how*
to approach a target and each vulnerability class step by step, what to look for,
how to confirm findings **safely and non-destructively**, and how each technique
maps to Burp Suite.

This document does not attack anything by itself. It is a playbook to be run only
against assets you own or that are explicitly in scope for an authorized
engagement.

---

## How to Use This Reference

This file is the auth/session/JWT companion to the recon and attack-surface
references in this skill and to the Burp Suite skill:

- **Prerequisites:** complete `references/01-authorization-and-scope.md` (confirm
  in-scope), `references/02-recon-and-asset-discovery.md`, and
  `references/03-attack-surface-mapping.md` (auth states, roles, tenancy matrix)
  before running anything here.
- **Primary Burp cross-reference:** `.claude/skills/burp-suite/references/05-auth-and-session-testing.md`
  is the tool-level companion to this file. Nearly every subsection below has a
  concrete Burp workflow there — those cross-refs are called out as
  **Burp 05 →** throughout.
- **Supporting Burp files:**
  - `.claude/skills/burp-suite/references/03-repeater-and-intruder.md` — Repeater
    replay, Intruder attack types, payload positions.
  - `.claude/skills/burp-suite/references/04-scanner-and-dast.md` — passive/active
    scan coverage and triage.
  - `.claude/skills/burp-suite/references/06-extensions.md` — JWT Editor,
    Autorize, Auth Analyzer, Turbo Intruder, Param Miner.
  - `.claude/skills/burp-suite/references/07-automation-and-apis.md` — headless
    Sequencer/Intruder, CI integration.
  - `.claude/skills/burp-suite/references/08-tools-and-utilities.md` — companion
    CLIs (jwt_tool, hashcat, ffuf).

### Guiding Principles (Rules of Engagement)

These apply to **every** technique in this file. They are not optional.

| Principle | What it means in practice |
| --- | --- |
| **Scope first** | Only test hosts, apps, and accounts explicitly in scope. Auth flows often redirect to SSO/IdP domains that are *out of scope* — check the program policy before touching them. |
| **Rate-limit awareness** | Brute force, credential stuffing, and OTP testing generate load and can trigger lockouts affecting real users. Throttle, cap attempts, and prefer a proof-of-concept over exhaustive runs. |
| **Use your own accounts** | Register 2+ test accounts (`victim` and `attacker`) that you own. Never target another real user's account, reset another user's password, or read another user's data. |
| **Minimal PoC** | Prove the vulnerability with the smallest possible demonstration. One IDOR read of *your own second account*, not a mass dump. One forged token, not a session hijack of a live user. |
| **Non-destructive** | Confirm without deleting, corrupting, or persisting changes. Where a payload could be destructive, use the safe confirmation form shown here. |
| **No data exfiltration/retention** | If you incidentally access real user data, stop, do not save it, and report it. Never exfiltrate or retain PII. |
| **Log, don't erase** | Never disable, evade, or clear the target's logging/monitoring. Your job is to find bugs, not to hide from defenders. |
| **Stay in-band** | No DoS, no volumetric attacks, no attacking third-party or out-of-scope infrastructure (mail servers, IdPs, CDNs) even when the app depends on them. |

---

## Step 0 — Enumerate the Authentication Surface

Before testing any single flaw, inventory every auth-related entry point. Walk the
app manually through Burp's proxy so everything lands in the site map and proxy
history (**Burp 05 → "Setup: Scope, Interception, and a Clean Baseline"**).

**Auth-surface inventory checklist:**

- [ ] Login (`/login`, `/signin`, API `POST /api/auth/login`)
- [ ] Registration (`/register`, `/signup`)
- [ ] Password reset request + reset confirm (`/forgot`, `/reset?token=`)
- [ ] Password change (authenticated)
- [ ] Email/phone change and verification
- [ ] MFA enroll, MFA challenge, backup/recovery codes
- [ ] Logout / session termination
- [ ] "Remember me" / persistent tokens
- [ ] OAuth/OIDC/SSO entry points (`/oauth/authorize`, `/.well-known/openid-configuration`)
- [ ] Token endpoints and refresh (`/oauth/token`, `/api/refresh`)
- [ ] Account recovery via support/alternate channels
- [ ] Any JWTs, session cookies, API keys, or bearer tokens issued

Record the auth-state and role/tenancy matrix from
`references/03-attack-surface-mapping.md`. You need at least two accounts and,
where roles exist, at least one of each role to test authorization later.

**Official learning resources** (use these to deepen any class below):

- PortSwigger Web Security Academy — Authentication: https://portswigger.net/web-security/authentication
- OWASP WSTG — Authentication Testing: https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/04-Authentication_Testing/
- OWASP WSTG — Session Management Testing: https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/06-Session_Management_Testing/
- OWASP ASVS v4.0/v5.0 — V2 (Authentication), V3 (Session Management): https://owasp.org/www-project-application-security-verification-standard/

---

## Account Enumeration

**Impact:** Information disclosure that seeds credential stuffing and phishing.
Often low-severity alone, but a force multiplier — always check.

### What to look for

Any observable difference between "valid user" and "invalid user" responses across:

| Channel | Tell |
| --- | --- |
| Login | "Invalid password" vs "Unknown user"; different HTTP status; different redirect |
| Registration | "Email already registered" |
| Password reset | "If the account exists…" vs an explicit "no such user" |
| Response timing | Valid user path runs bcrypt (slow); invalid short-circuits (fast) |
| Response length | Byte-count differences even when text looks identical |

### How to test safely

Use a small, controlled wordlist mixing usernames you *know* exist (your test
accounts) with ones you know don't. You are looking for a *difference*, not
harvesting real accounts.

1. Send the login/reset request to Intruder (**Burp 05 → "Username / Account
   Enumeration"**; Burp 03 for Intruder mechanics).
2. Mark the username as the single payload position (Sniper).
3. Add **Grep - Match** rules for candidate strings ("Invalid password",
   "already exists"), and enable the **Length** and **Response received** (timing)
   columns.
4. Run with low concurrency. Sort by length/status/timing to spot the oracle.

```
POST /api/auth/login HTTP/1.1
Host: target.example
Content-Type: application/json

{"username":"§candidate§","password":"WrongButConstant123!"}
```

For **timing-based** enumeration, compare a known-valid username against a
known-invalid one over ~20 requests each and look at the median. A consistent
delta (e.g., valid users always ~250 ms slower because the hash is computed only
for real accounts) is the finding. Keep volume minimal — this is a measurement,
not a scan.

**Confirm:** demonstrate the differing response for one valid vs one invalid
username. That is the whole PoC.

**Reference:** https://portswigger.net/web-security/authentication/password-based#username-enumeration

---

## Credential Stuffing, Brute Force & Weak Credentials

**Authorized only. Lockout-aware. Minimal volume.** The goal is to prove *absence
of rate limiting / lockout* or *acceptance of weak credentials* — not to
compromise accounts.

### Before you send a single request

- Confirm the program permits automated login testing (many restrict it).
- Warn: brute force can lock out **real** users. Test against **your own**
  account so any lockout only affects you.
- Cap attempts. A dozen requests is usually enough to demonstrate no lockout.

### Default / weak credentials

Try a *tiny* list of well-known defaults against admin/test endpoints and your own
account: `admin:admin`, `admin:password`, `test:test`, vendor defaults for the
stack in use, and the app's own documented demo creds. One hit is the finding.

### Rate-limit / lockout probing (the real test)

The valuable finding is usually "no lockout / no rate limit," which you prove
without actually cracking anything:

1. Send `POST /login` for **your** account with the *wrong* password N times.
2. Observe whether attempt N+1 is throttled (429), delayed, CAPTCHA-gated, or the
   account locks. If nothing changes after 20+ wrong attempts, that is the
   finding.
3. Then confirm the correct password still works (proves it's not a silent lock).

**Burp:** Intruder with the password position (**Burp 05 → "Credential Stuffing &
Password Brute Force"** and **"Rate Limiting & Account Lockout Testing"**). Use
**Sniper** for one-account/many-passwords, **Cluster bomb** for a small
user×pass matrix (credential stuffing). Add Grep-Match on the success indicator.

```
POST /api/auth/login HTTP/1.1
Host: target.example
Content-Type: application/json

{"username":"your-test-account","password":"§candidate§"}
```

### Bypasses that defeat naive rate limiting (check, don't abuse)

Programs frequently reward these. Confirm with *minimal* requests:

- **Header spoofing:** does `X-Forwarded-For`, `X-Real-IP`, or `X-Client-IP`
  reset the per-IP counter? Send a handful of attempts each with a different
  spoofed IP.
- **Case/format variation of the username** creating separate buckets.
- **GraphQL aliasing/batching:** one HTTP request carrying many login mutations
  under different aliases, bypassing per-request limits (**Burp 05 → "GraphQL:
  alias/batching to defeat rate limiting"**). Prove with a *small* batch.
- **Race condition on the limiter** — see next section.

**Do NOT** run a full dictionary. The finding is the *weakness*, proven with a
handful of requests.

### Race conditions in auth (single-packet attack)

A limiter that checks-then-increments non-atomically can be beaten by firing many
requests simultaneously. Use Burp Repeater's **"Send group in parallel"**
(single-packet attack, Burp 2023.9+) or Turbo Intruder (**Burp 05 → "Race
Conditions & Single-Packet Testing"**). Confirm with the *smallest* group that
demonstrates the extra allowed attempts; do not weaponize into a bulk attack.

**Reference:** https://portswigger.net/web-security/authentication/password-based#brute-force-attacks
and https://portswigger.net/web-security/race-conditions

---

## Password Reset Flaws

The reset flow is a top source of account-takeover (ATO) bugs. Always test with a
reset for **your own** test account.

### Reset-token predictability

Weak tokens (sequential, timestamp-based, short, low-entropy) let an attacker
guess another user's reset token.

1. Trigger several resets for your own account and collect the tokens.
2. Feed them to **Burp Sequencer** for an entropy/randomness analysis
   (**Burp 05 → "Reset-token predictability (analyze with Sequencer)"**; Burp 08
   for the FIPS/statistical tests). Live capture from the reset-email link or the
   token-issuing response.
3. Look for structure: is it Base64 of an incrementing integer? A UNIX timestamp?
   A truncated hash? If you can predict the next token from prior ones, that is
   the finding — demonstrate by *predicting your own next token*, not a victim's.

**Confirm safely:** show two of your captured tokens and the derivation. Do not
guess a real user's token.

### Host-header / `X-Forwarded-Host` injection (poisoned reset link)

If the app builds the reset URL from the incoming Host header, an attacker can
make the emailed link point to their own server and capture the token.

```
POST /api/auth/forgot HTTP/1.1
Host: attacker-controlled.example
X-Forwarded-Host: attacker-controlled.example
Content-Type: application/json

{"email":"your-test-account@example.com"}
```

**Confirm safely:** request a reset for **your own** account with the injected
host, then check whether *your* reset email contains a link pointing at the
injected host. You are observing your own email — no third party involved. Do
**not** trigger resets for other users. (**Burp 05 → "Host-header injection
(poisoned reset link)"**; Param Miner can discover which headers the app honors.)

**Reference:** https://portswigger.net/web-security/host-header/exploiting/password-reset-poisoning

### Token leakage

- **Referer leakage:** after clicking the reset link, does the page load
  third-party resources (analytics, ads) while the token is still in the URL? The
  token then leaks in the `Referer` header. Check proxy history for outbound
  requests carrying the token.
- **Logs / history:** tokens in URLs get logged and cached. Note the design flaw.
- **Response reflection:** does any API response echo the token back?

### Logic flaws in reset/change

Test these against your own account:

- **Reset without proving old password / without the token:** can you `POST` the
  new-password endpoint directly, skipping token validation?
- **Token not bound to the user:** request a token as user A, then submit it while
  changing user B's password (both your accounts). Does the server bind the token
  to the account?
- **Token reuse:** is a used token invalidated? Replay it.
- **No expiry:** does an old token still work hours later?
- **Password change doesn't require the current password** while authenticated
  (chains with XSS/CSRF into ATO).
- **User-ID parameter tampering** in the reset-confirm body (`{"user_id":123,...}`).

**Reference:** https://portswigger.net/web-security/authentication/other-mechanisms#resetting-user-passwords

---

## MFA / 2FA Bypass, OTP & Backup Codes

Test with your own MFA-enrolled account.

### MFA bypass patterns

| Pattern | How to check (safely) |
| --- | --- |
| **Skip the second step** | After step 1 (password), browse *directly* to a post-login page/API. If it loads, the MFA step wasn't enforced server-side. |
| **Response tampering** | Change `{"mfa_required":true}` → `false`, or a `403`→`200` in the MFA-challenge response (Burp's Match & Replace / Repeater). |
| **Token/state reuse** | Does the pre-MFA session token already grant access to protected resources? |
| **Forced browsing to MFA-disable** | Can you hit the "disable MFA" endpoint without re-auth? |
| **Backup/recovery code weakness** | Are backup codes short, sequential, or not invalidated after use? Are they brute-forceable (no rate limit)? |
| **Remember-this-device flaw** | Is the "trusted device" cookie predictable or transferable to another session? |

(**Burp 05 → "MFA / 2FA Testing"**.)

### OTP brute force (lockout-aware, minimal)

A 4–6 digit OTP with no rate limit is brute-forceable.

1. Trigger an OTP for **your** account.
2. In Intruder, position the OTP field, payload = numbers over a *small* window
   (e.g., a few hundred, not the full 000000–999999) just to demonstrate the
   *absence of a limit* — you generally don't need to actually land the real
   code. If throttling/lockout kicks in early, that's the good outcome (defense
   present).

```
POST /api/auth/verify-otp HTTP/1.1
Host: target.example
Content-Type: application/json

{"session":"<your-mfa-session>","otp":"§000000§"}
```

- Watch for OTP-specific limiter bypasses: does re-requesting an OTP reset the
  attempt counter? Does a new session let you keep guessing? Prove with a handful
  of requests.
- Check OTP **length/expiry/reuse** and whether the same OTP validates multiple
  times.

**Keep it minimal.** The finding is "no/weak rate limiting on OTP," provable
without exhausting the keyspace.

**Reference:** https://portswigger.net/web-security/authentication/multi-factor

---

## Session Management

Test both an unauthenticated and an authenticated session captured in Burp.

### Cookie flags & attributes

Inspect every auth/session cookie (Burp proxy history, or the response `Set-Cookie`).

| Flag | Should be | Risk if missing |
| --- | --- | --- |
| `HttpOnly` | set on session cookies | JS/XSS can read the cookie |
| `Secure` | set | cookie sent over plain HTTP |
| `SameSite` | `Lax` or `Strict` (or `None` + `Secure` w/ justification) | CSRF exposure |
| `Domain`/`Path` | narrowest scope | over-broad sharing across subdomains |
| `Expires`/`Max-Age` | reasonable; short for sensitive | long-lived hijack window |

Burp's passive scanner flags missing `HttpOnly`/`Secure` automatically
(**Burp 04**; **Burp 05 → "Cookie flags"**).

### Session fixation

Does the session ID **change** after login? If the pre-auth session ID is still
valid post-auth, an attacker who plants a known ID can ride the victim's
authenticated session.

**Confirm safely:** note your session ID before login, log in, compare. If it's
unchanged and still authenticated, that's the finding. (**Burp 05 → "Session
fixation"**.)

**Reference:** https://owasp.org/www-community/attacks/Session_fixation

### Invalidation on logout / password reset / timeout

Critical and frequently broken:

1. Capture an authenticated request (send to Repeater).
2. Log out (or reset your password) in the browser.
3. Replay the captured request from Repeater. If it **still succeeds**, the
   server didn't invalidate the session — a real finding.

Also test: idle timeout, absolute timeout, and whether a password change/reset
kills *all other* active sessions.

### Concurrent sessions

Log in from two clients (two browsers or a browser + Burp). Does the app allow
unlimited concurrent sessions with no visibility/limit? Depending on the app's
security requirements this may be a finding (esp. for sensitive apps). Also check
whether logging out one session affects the other.

### Predictable / weak session IDs

Feed many session tokens to **Burp Sequencer** and analyze entropy (**Burp 05 →
"Predictable session IDs (Sequencer)"**; Burp 08 for interpreting results). Low
effective entropy or visible structure = predictable-session finding.

**Reference:** https://portswigger.net/web-security/all-topics#session-management

---

## JWT Attacks

If the app issues JSON Web Tokens (auth bearer, session, or reset), test the token
handling thoroughly. Decode any JWT (Base64URL — the `xxx.yyy.zzz` structure) to
read the header and claims. Use **Burp's JWT Editor extension** for signing and
header manipulation (**Burp 05 → "JWT Testing (JWT Editor extension)"**; Burp 06
for install; `jwt_tool` as a CLI companion in Burp 08).

Always forge tokens for **your own** account/claims to confirm — never mint a
token impersonating a real user beyond what's needed for the PoC.

### `alg=none`

If the server accepts an unsigned token, you can drop the signature and forge
claims.

```
# Header:  {"alg":"none","typ":"JWT"}
# Payload: {"sub":"your-test-account","role":"user"}   <-- change role to admin to test
# Signature: (empty)
eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJ5b3VyLXRlc3QtYWNjb3VudCIsInJvbGUiOiJhZG1pbiJ9.
```

**Confirm:** in JWT Editor, set `alg` to `none`, remove the signature, change a
claim (e.g., your own `role`), and send. If the server honors it, that's a
critical finding. Try `none`, `None`, `NONE`, `nOnE` (case bypass).

**Reference:** https://portswigger.net/web-security/jwt#accepting-tokens-with-no-signature

### Algorithm confusion (RS256 → HS256)

If the server verifies RS256 tokens with the public key but can be tricked into
using HS256, you can sign a forged token using the *public* key as the HMAC
secret.

1. Obtain the server's RSA public key (from `/.well-known/jwks.json`, an X.509
   cert, or derive it from two tokens with the same key using `jwt_tool`).
2. In JWT Editor, load the public key, switch the token's `alg` to `HS256`, and
   sign using the public key bytes as the HMAC key.
3. Change a claim and send. Acceptance = confirmed.

(**Burp 05 → "Algorithm confusion (RS256 → HS256)"**.)

**Reference:** https://portswigger.net/web-security/jwt/algorithm-confusion

### Weak-secret cracking (HS256)

If the token is HMAC-signed with a weak/guessable secret, crack it offline.

```
# Extract the JWT, then crack with hashcat mode 16500 (JWT):
hashcat -a 0 -m 16500 token.jwt /path/to/wordlist.txt

# Or with jwt_tool against a wordlist:
python3 jwt_tool.py <JWT> -C -d /path/to/wordlist.txt
```

Once cracked, re-sign a token with an altered claim (your own account) in JWT
Editor to confirm. Report the weak secret; do not use it against real users.
(**Burp 05 → "Weak-secret cracking (HS256)"**; Burp 08 for hashcat.)

**Reference:** https://portswigger.net/web-security/jwt#brute-forcing-secret-keys

### `jwk` header injection

Some libraries trust a public key embedded in the token's `jwk` header. Embed your
own key, sign with your matching private key.

**Confirm:** JWT Editor's "Attack → Embedded JWK" — it generates a key, embeds it
in the header, and signs. Alter a claim and send. (**Burp 05 → "jwk header
injection"**.)

### `jku` header injection

If the server fetches the verification key from a `jku` (JWK Set URL) in the token
header, point it at a JWKS **you host** (must be reachable and in-scope for the
test), sign with your key.

- Note the SSRF/scope angle: the server makes an outbound request to your `jku`.
  Ensure your callback host is permitted by the program and do not target
  third-party infra.

```
# Header:
{"alg":"RS256","typ":"JWT","jku":"https://your-authorized-callback.example/jwks.json"}
```

(**Burp 05 → "jku header injection"**.) **Reference:**
https://portswigger.net/web-security/jwt#injecting-self-signed-jwts-via-the-jku-parameter

### `kid` (Key ID) injection

The `kid` header selects which key to verify with. If used unsafely it enables:

- **Path traversal:** `"kid":"../../../../dev/null"` → verify against an
  empty/known file, forge with a matching empty secret.
- **SQL injection:** if `kid` looks up a key in a DB, inject to return an
  attacker-known value.

Confirm with a token forged to a *known* key per the injection. (**Burp 05 →
"kid injection"**.) **Reference:**
https://portswigger.net/web-security/jwt#injecting-self-signed-jwts-via-the-kid-parameter

### Claim tampering (general)

Once you can sign (via any flaw above, or if signatures aren't checked at all),
test the business logic of the claims — always on your own token:

- Privilege: `role`, `isAdmin`, `scope`, `groups`, `permissions`.
- Identity: `sub`, `user_id`, `email` (does changing it impersonate?).
- Expiry/temporal: remove/extend `exp`, `nbf`, `iat`.
- Audience/issuer: `aud`, `iss` (does the app validate them?).
- `kid`/`jti` for reuse and injection.

Also check the simplest case: **is the signature verified at all?** Change a claim
*without* re-signing and send — if accepted, verification is missing entirely.

**Reference:** https://portswigger.net/web-security/jwt and OWASP JWT Cheat Sheet:
https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html

---

## OAuth 2.0 / OIDC / SSO

OAuth/OIDC flows chain into some of the highest-impact ATO bugs. **Scope
caution:** these flows redirect to IdP domains (Google, Okta, Auth0, the app's own
SSO). Test only the parts in scope; do not attack the IdP itself. Capture the full
flow in Burp — every redirect, param, and token (**Burp 05 → "OAuth 2.0 / OIDC
Testing"**).

First, map the flow: read `/.well-known/openid-configuration` to find
`authorization_endpoint`, `token_endpoint`, `jwks_uri`, supported flows, and
`redirect_uri` rules.

### `redirect_uri` validation

The classic OAuth ATO. If `redirect_uri` validation is weak, the authorization
code/token gets sent to an attacker-controlled URL.

Test these variations of `redirect_uri` in the `/authorize` request (use a host
**you control and that's in scope** as the "attacker" endpoint):

| Bypass | Example |
| --- | --- |
| Open redirect chain | `redirect_uri=https://legit.example/redirect?url=https://yours.example` |
| Path append | `https://legit.example.attacker.example` / `https://legit.example@yours.example` |
| Subdomain/localhost | `https://localhost.attacker.example`, `https://legit.example.yours.example` |
| Path traversal | `https://legit.example/callback/../../evil` |
| Extra params/fragment | `https://legit.example/callback%23@yours.example` |
| `localhost`/loopback | allowed in dev but shipped to prod |

**Confirm safely:** observe whether the code/token is delivered to your
controlled, in-scope host. That is the PoC — you don't need to then hijack a real
account. (**Burp 05 → "redirect_uri validation"**.)

**Reference:** https://portswigger.net/web-security/oauth

### `state` parameter / CSRF

`state` binds the authorization request to the user's session (CSRF defense for
the callback).

- Is `state` present, unpredictable, and **validated** on return? Remove it or
  replay it — does the flow still complete? Missing/unchecked `state` = login CSRF
  / account-linking CSRF (attacker links their IdP account to a victim's app
  account, or vice versa).
- Check the related `nonce` (OIDC) for replay protection on the ID token.

**Reference:** https://portswigger.net/web-security/oauth#flawed-csrf-protection

### Authorization-code interception & reuse

- **Code reuse:** is a one-time `code` actually one-time? Capture the callback,
  let it complete, then replay the `code` to the token endpoint from Repeater. A
  second success = reusable code.
- **Code leakage:** does the code appear in `Referer`, browser history, or logs?
- **PKCE:** for public clients, is PKCE (`code_challenge`/`code_verifier`)
  enforced? Can you complete the flow without it, or downgrade
  `code_challenge_method` from `S256` to `plain`?
- **Cross-client code use:** can a code issued for client A be redeemed by
  client B?

(**Burp 05 → "Authorization-code interception & reuse"**.)

### Implicit flow issues

The implicit flow (`response_type=token`) returns the access token in the URL
fragment and is deprecated (OAuth 2.1 removes it). If in use, tokens leak via
history/Referer and there's no client authentication. Note its presence and the
token-in-URL exposure. **Reference:**
https://portswigger.net/web-security/oauth#oauth-implicit-grant-type

### Account-takeover chains to test

- **Pre-account-takeover:** register the victim's email via OAuth before they do
  (or vice versa); when accounts auto-link by email, control transfers.
- **Email not verified by IdP but trusted by app:** if the app links accounts on
  an unverified email claim, an attacker with an IdP that lets them set an
  arbitrary email can take over.
- **`redirect_uri` + open redirect + `state` gaps** chained into full code theft.
- **ID-token/JWT flaws** (see JWT section) applied to the OIDC `id_token`
  (`alg=none`, alg confusion, unvalidated `aud`/`iss`).

Confirm each with your own two test accounts, demonstrating the link/takeover
between accounts *you own*.

**References:**
- https://portswigger.net/web-security/oauth/openid
- OWASP WSTG OAuth testing: https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/04-Authentication_Testing/
- OAuth 2.0 Security Best Current Practice (RFC 9700): https://datatracker.ietf.org/doc/rfc9700/

---

## Cross-Reference: Burp Suite Skill

Every technique above has a hands-on counterpart in the Burp Suite skill. The
authoritative mapping is
`.claude/skills/burp-suite/references/05-auth-and-session-testing.md`:

| This file's section | Burp 05 section |
| --- | --- |
| Step 0 / Setup | "Setup: Scope, Interception, and a Clean Baseline"; Bambdas for auth workflows |
| Account Enumeration | "Username / Account Enumeration" (Intruder + Grep-Match, timing) |
| Credential stuffing / brute force | "Credential Stuffing & Password Brute Force"; "Rate Limiting & Account Lockout Testing"; "GraphQL: alias/batching" |
| Race conditions | "Race Conditions & Single-Packet Testing" |
| Registration | "Registration Flow Testing" |
| Password reset | "Password Reset Flow Testing" (Sequencer, host-header injection, Referer leakage, logic flaws) |
| MFA/OTP | "MFA / 2FA Testing" |
| Session management | "Session Management" (cookie flags, fixation, invalidation, Sequencer) |
| CSRF/CORS (chains) | "CSRF Testing"; "CORS Misconfiguration" |
| JWT | "JWT Testing (JWT Editor extension)" |
| Access control / IDOR | "Access Control / Authorization (Autorize & Auth Analyzer)" |
| OAuth/OIDC | "OAuth 2.0 / OIDC Testing" |
| Automation | "Session-Handling Rules & Macros"; and Burp 07 for headless runs |

Supporting: Burp 03 (Repeater/Intruder mechanics), Burp 04 (Scanner passive/active
coverage), Burp 06 (JWT Editor, Autorize, Auth Analyzer, Param Miner, Turbo
Intruder install), Burp 07 (headless Sequencer/Intruder, CI), Burp 08 (jwt_tool,
hashcat, ffuf).

---

## Reporting Notes

For each confirmed finding, capture (see `references/01-authorization-and-scope.md`
for the disclosure workflow):

- **Class + severity** (map to OWASP Top 10 2021: A07 Identification &
  Authentication Failures, A01 Broken Access Control, A02 Cryptographic Failures,
  A08 Software & Data Integrity for JWT).
- **Exact request/response** (Burp: copy or "Save item"), minimized to the PoC.
- **Reproduction steps** using *your own* test accounts only.
- **Impact** (what an attacker gains) and **remediation** (link the relevant
  OWASP Cheat Sheet / ASVS control).
- **Confirmation that no real user data was accessed or retained**, and that
  testing stayed within scope and rate limits.

**Remediation references:**
- OWASP Authentication Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html
- OWASP Session Management Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html
- OWASP Forgot Password Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html
- OWASP JSON Web Token Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html
