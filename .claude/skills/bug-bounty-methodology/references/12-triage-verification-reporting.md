# Triage, Verification & Reporting

Finding a candidate bug is the easy half. The half that decides whether a report gets accepted,
duplicated, or closed as noise is what happens *after* the first anomalous response: reproducing it
reliably, stripping the proof down to the smallest safe demonstration, proving that it has real
impact, checking it is not already known, rating it honestly, and writing it up so a triager can
confirm it in two minutes. This reference is the **methodology** for that final phase. It assumes the
target URL is in an active bug-bounty / VDP scope, a signed pentest engagement, or is an asset you
own, and that you have already read `references/01-authorization-and-scope.md`.

> **Authorization and safety still apply here.** Verification means *re-sending* requests and often
> escalating a probe into a proof. That is still live testing against the target. Stay in scope, stay
> within the program's rate limits and testing windows, keep every actor a test account you control,
> and use the non-destructive confirmation form of every payload. A proof-of-concept exists to
> convince a triager, not to cause damage — the moment you have enough evidence, stop.

---

## The phase in one picture

```
Candidate finding (anomalous response)
        |
        v
Verify: reproduce reliably (clean session, minimal request)
        |
        v
Minimize: smallest safe PoC, remove noise
        |
        v
Confirm impact: what can an attacker actually do? (safe form)
        |
        v
Deduplicate: program known-issues + your own prior reports
        |
        v
Rate: CVSS 3.1/4.0 + business impact + program's own scale
        |
        v
Report: title, asset, repro, PoC, impact, remediation
        |
        v
Disclose responsibly; handle triage outcome gracefully
```

| Step | Question it answers | Output |
| --- | --- | --- |
| Verify | Does it happen every time, from a clean state? | Deterministic repro steps |
| Minimize | What is the *smallest* request that still triggers it? | Minimal PoC |
| Confirm impact | What does this let a real attacker do? | Impact statement + safe evidence |
| Deduplicate | Is this already known / already reported by me? | Novelty decision |
| Rate | How severe, by three yardsticks? | CVSS vector + business + program severity |
| Report | Can a triager reproduce it in 2 minutes? | Submitted report |
| Disclose | Did I follow the rules and behave well? | Coordinated, professional handling |

---

## Verify before you report

A report you cannot reproduce on demand is a report that will be closed. Verification is the
discipline of turning "I saw something weird once" into "this happens every time, and here is exactly
why."

### Reproduce reliably

1. **Start from a known-clean state.** Log out, clear cookies and local/session storage, and open a
   fresh browser profile or a fresh Burp session. Many false positives are stale-session artifacts —
   a cached response, a token from a previous test, a header your extension injected. If it only
   reproduces in your working session, it is probably not a bug.
2. **Reproduce it twice, independently.** Once in the tool where you found it (usually **Burp
   Repeater** — see `.claude/skills/burp-suite/references/03-repeater-and-intruder.md`) and once in a
   second channel: a clean browser, `curl`, or a second Repeater tab. If both agree, it is real.
3. **Pin down the trigger.** Change one variable at a time. Is it the specific value, the header, the
   HTTP method, the account role, the ordering of steps, or a timing window? Note the exact
   precondition. "Only reproduces when the `role` cookie is `user` and the object belongs to another
   tenant" is a finding; "sometimes returns other data" is not.
4. **Record the raw evidence as you go.** Save the full request and response (Burp: right-click →
   *Copy to file* or *Save item*, or use the Logger). Capture timestamps. If it is timing- or
   state-dependent, screen-record it. You will need this verbatim in the report, and you cannot
   re-capture a race after the app is patched.

### Rule out false positives

Before you believe your own finding, try to kill it:

- **Reflected value ≠ executed value.** A payload appearing in the response body is reflection, not
  XSS. Confirm actual execution (an `alert`/`print` firing, DNS/Collaborator callback, DOM mutation)
  — see `references/07-xss-and-client-side.md`.
- **Error message ≠ injection.** A stack trace is information disclosure at best; confirm the actual
  injection (boolean/time differential for SQLi, out-of-band callback for SSRF) before you claim it —
  see `references/06-injection.md` and `references/08-server-side-vulns.md`.
- **Self-XSS, self-CSRF, self-IDOR.** If the only victim is your own account with no cross-user or
  cross-privilege effect, it is almost always informational. Prove the cross-boundary case with a
  *second* account.
- **Scanner output is a lead, not a finding.** Burp Scanner issues (see
  `.claude/skills/burp-suite/references/04-scanner-and-dast.md`) must be manually confirmed before
  reporting. Never paste a raw scanner issue into a report.
- **Intended behavior.** Re-read the docs and the feature's purpose. "Admins can see all users" is
  not broken access control if the account is an admin.

### Confirm real impact (safely)

A bug is only worth a report if it lets an attacker do something they should not. Escalate the probe
into a *proof of impact* using the **safe confirmation form**, never the destructive one.

- **IDOR / BOLA:** prove you can read or change *another* test account's object, then stop at one
  record. Do not enumerate the whole range. (`references/04-access-control-and-idor.md`)
- **SQLi:** confirm with a boolean or time differential, or extract a single harmless fact like the
  DBMS version — never dump tables. Safe confirmation form:

  ```
  # Safe, non-destructive: proves boolean control of the query, extracts nothing sensitive
  id=1 AND 1=1      -> normal response
  id=1 AND 1=2      -> different response
  ```

- **SSRF:** prove the server makes a request you control with an out-of-band callback to your own
  Collaborator/interactsh host. Do not pivot into internal services or cloud metadata beyond the
  minimal proof, and never follow an SSRF into out-of-scope infrastructure.

  ```
  # Safe confirmation: server-side fetch of an attacker-controlled, in-your-control host
  url=https://<your-collaborator-id>.oastify.com/ssrf-poc
  ```

- **XSS:** prove execution with a benign, non-persistent payload. Prefer a harmless marker over a
  cookie stealer.

  ```
  <!-- Safe PoC: proves script execution, exfiltrates nothing -->
  "><img src=x onerror=alert(document.domain)>
  ```

- **Race conditions / logic:** confirm by overrunning a limit by *one* (e.g. redeem a one-time coupon
  twice), capture the evidence, then immediately revert (cancel/refund/delete). See
  `references/10-business-logic-and-race.md`.

> **Never exfiltrate or retain real user data.** If a flaw exposes another person's data, stop at the
> single record that proves the boundary was crossed, redact it in the report, and delete any copy.
> Proving access is possible is the finding; harvesting the data is a violation.

---

## Deduplicate before you submit

Duplicates are the single most common reason a valid finding earns nothing. Do the dedup work *before*
writing the report.

### Against the program's known issues

- **Re-read the policy and known-issues list.** Most programs publish out-of-scope classes, accepted
  risks, and "we already know about X" notes. A finding that matches one of these is closed instantly.
- **Check the program's disclosed/resolved reports** where the platform (HackerOne, Bugcrowd,
  Intigriti, YesWeHack) exposes them. Search by asset and vulnerability class.
- **Watch for recently-shipped fixes.** If the behavior changed mid-test, the bug may already be in
  remediation. Re-verify on the current state.
- **Common "informational" buckets** many programs explicitly exclude: missing security headers with
  no demonstrated impact, self-XSS, CSRF on non-state-changing or unauthenticated endpoints, verbose
  version banners, clickjacking on pages with no sensitive action, best-practice TLS nits, and rate-
  limiting on non-authentication endpoints. Only report these if you can attach concrete impact.

### Against your own prior findings

- **Keep a findings log** per target: asset, endpoint, class, parameter, status, report ID. Before
  submitting, grep it. Re-reporting your own accepted bug as new is noise.
- **Collapse variants into one report.** The same root cause reachable via five parameters is one bug,
  not five reports — describe the root cause once and list the affected endpoints. Splitting one issue
  into many reports to inflate count is discouraged and often penalized.
- **Separate genuinely distinct root causes.** Two different vulnerabilities that happen to share an
  endpoint are two reports. Judge by root cause and fix, not by URL.

---

## Rate severity honestly

Use three yardsticks and let them agree or explain the gap: a formal CVSS vector, the real business
impact, and the program's own severity scale (which is the one that pays).

### CVSS 3.1 and 4.0

Provide a CVSS vector so triagers can see your reasoning, but treat it as a starting point, not the
verdict. CVSS 4.0 (2023) is the current standard and better separates exploitability from impact;
many programs still request 3.1, so supply whichever the program uses, or both.

- **CVSS 3.1 calculator:** https://www.first.org/cvss/calculator/3.1
- **CVSS 4.0 calculator:** https://www.first.org/cvss/calculator/4.0
- **Specification:** https://www.first.org/cvss/

Common metric mistakes to avoid:

| Metric | Frequent error | Do this instead |
| --- | --- | --- |
| Attack Vector (AV) | Marking an internal-only endpoint as Network | Use the reachable vector for a real attacker |
| Privileges Required (PR) | Claiming None when a valid account is needed | If it needs a logged-in user, PR is at least Low |
| User Interaction (UI) | Ignoring the click a reflected XSS needs | Reflected XSS usually requires UI |
| Scope / (4.0) Subsequent systems | Inflating scope change with no cross-boundary impact | Only when the vuln affects resources beyond its security scope |
| Confidentiality/Integrity | Rating "High" for one non-sensitive field | Match to what the safe PoC actually demonstrated |

### Business impact

CVSS does not know your target's business. State plainly what an attacker gains: account takeover of
arbitrary users, access to PII/financial records, unauthorized fund movement, privilege escalation to
admin, or pre-auth remote code execution. Tie it to the affected data and the number/kind of users at
risk. A "medium" CVSS on the primary authentication flow can matter more to the business than a
"high" on an obscure feature — say so.

### The program's own rating

The program's severity table (often Critical/High/Medium/Low with dollar bands) is the rating that
determines the reward. Map your finding to it explicitly and cite the criteria you matched. If your
CVSS and the program's scale disagree, present both and make the case; do not argue the reward in the
initial report — argue the *facts* that drive severity.

---

## Write the report

A good report is concise and reproducible, not a filled-in template. A triager should be able to
confirm the bug from your steps alone, on the first try. Optimize for their two minutes.

### Structure

1. **Title** — one line: `[vuln class] in [feature] allows [impact]`. Example: *"IDOR in
   `/api/v2/accounts/{id}` allows any authenticated user to read arbitrary users' profile data."*
2. **Affected asset** — exact host, URL/endpoint, HTTP method, parameter, and the app version/build
   or date if visible. Name the in-scope asset precisely.
3. **Preconditions** — what an attacker needs: an account (which role?), a victim account, a specific
   state, a browser. Note the test accounts you used.
4. **Steps to reproduce** — numbered, copy-pasteable, deterministic. Start from a clean, logged-in
   (or logged-out) state and walk to the anomaly. Include exact requests.
5. **Proof of concept** — the minimal request(s)/response(s) or a short screen recording. Show the
   *safe* confirmation form only. Redact any real data.
6. **Impact** — what a real attacker achieves, tied to business and data. One tight paragraph.
7. **Remediation** — specific, actionable fix guidance, linked to authoritative references.
8. **Severity** — your CVSS vector(s), business impact note, and the program-scale mapping.

### A minimal PoC in the report

Give the triager the exact request. A raw HTTP request block reproduces cleanly and is tool-agnostic:

```http
GET /api/v2/accounts/1337/profile HTTP/1.1
Host: target.example.com
Authorization: Bearer <attacker-account-token>
Accept: application/json

# Expected: 403 for another user's account.
# Actual: 200 with victim (test account #1337) profile fields — cross-user read confirmed.
# Only account 1337 (a tester-controlled account) was accessed; no further IDs enumerated.
```

Or a `curl` one-liner the triager can paste (use test accounts and redact tokens):

```bash
curl -s https://target.example.com/api/v2/accounts/1337/profile \
  -H "Authorization: Bearer <ATTACKER_TEST_TOKEN>"
# -> 200 OK, returns test account 1337's profile while authenticated as a different test user
```

### Remediation guidance

Point to the fix and to an authoritative reference so the team can act. Useful sources:

- **OWASP Cheat Sheet Series:** https://cheatsheetseries.owasp.org/
- **OWASP Top 10 (2021):** https://owasp.org/Top10/
- **OWASP API Security Top 10 (2023):** https://owasp.org/API-Security/editions/2023/en/0x00-introduction/
- **OWASP Web Security Testing Guide (WSTG):** https://owasp.org/www-project-web-security-testing-guide/
- **PortSwigger Web Security Academy** (per-class remediation): https://portswigger.net/web-security

Example remediation phrasings by class: enforce object-level authorization on every request server-
side (IDOR/BOLA); use parameterized queries / prepared statements (SQLi); contextual output encoding
plus a strict CSP (XSS); allowlist and validate outbound URLs, block link-local/metadata ranges
(SSRF).

### Report quality checklist

- [ ] Title states class, location, and impact in one line.
- [ ] Exact asset, endpoint, method, parameter named.
- [ ] Steps start from a clean state and are deterministic.
- [ ] PoC is minimal and in safe confirmation form; no destructive payload.
- [ ] No real user data included; anything incidental is redacted and was deleted.
- [ ] Impact ties to business and data, not just a CVSS number.
- [ ] CVSS vector(s) + program-scale mapping provided.
- [ ] Deduplicated against known issues and your own prior reports.
- [ ] Remediation is specific and references an authoritative source.

---

## Map to Burp Suite

The triage phase leans on the same Burp tooling used to find the bug — now driven for *proof* and
*capture* rather than discovery. See the `burp-suite` skill at `.claude/skills/burp-suite`.

| Triage task | Burp tool | Reference file |
| --- | --- | --- |
| Re-send and iterate a single request to reproduce | Repeater | `.claude/skills/burp-suite/references/03-repeater-and-intruder.md` |
| Reproduce a race with a grouped parallel / single-packet send | Repeater (request group, parallel) | `.claude/skills/burp-suite/references/03-repeater-and-intruder.md` |
| Confirm a scanner lead manually before reporting | Scanner issue → Repeater | `.claude/skills/burp-suite/references/04-scanner-and-dast.md` |
| Capture clean request/response evidence | Proxy history, Logger, *Save item* / *Copy to file* | `.claude/skills/burp-suite/references/02-proxy-and-target.md` |
| Out-of-band proof (SSRF/blind XSS/OOB SQLi) | Burp Collaborator | `.claude/skills/burp-suite/references/08-tools-and-utilities.md` |
| Prove token weakness underpinning a finding | Sequencer / Decoder | `.claude/skills/burp-suite/references/05-auth-and-session-testing.md` |
| Diff a normal vs. anomalous response | Comparer | `.claude/skills/burp-suite/references/08-tools-and-utilities.md` |
| Attach a repeatable check for the program/retest | BCheck / automation API | `.claude/skills/burp-suite/references/07-automation-and-apis.md` |

Practical capture flow in Burp: reproduce in **Repeater** from a clean session, right-click the
request → **Copy to file** (or select in **Proxy > HTTP history** and *Save item*) for the verbatim
request/response, use **Comparer** to show the normal-vs-anomalous difference, and paste the minimal
request block into the report. Keep **Target > Scope** with *restrict to scope* enabled throughout so
verification never strays out of the authorized asset.

---

## Responsible disclosure and program etiquette

The last mile is behaving well. It protects you legally, keeps the program open to researchers, and
determines whether triagers trust your next report.

### Disclose through the right channel, on the right timeline

- **Use only the program's channel** (platform report, security@, VDP form). Never disclose publicly
  before coordinated disclosure, and follow the program's stated timelines (commonly 90 days, or
  whatever the policy sets).
- **One report, then wait.** Submit, then give triage time before nudging. A single polite status
  request after a reasonable interval is fine; repeated pings are not.
- **Stay inside safe harbor.** Do exactly what the safe-harbor language permits and no more. If the
  program has no safe harbor, be more conservative, not less.

### Avoid harm; do not access or retain real user data

- Use test accounts you control for every actor. Prove cross-user impact against *your own* second
  account wherever possible.
- If you incidentally reach real user data, stop at the minimal proof, redact it in the report, and
  delete every copy. Do not enumerate, download, or store it.
- Never run destructive, DoS/volumetric, or availability-affecting tests. Never disable, evade, or
  erase defenses or logs — those are out of scope for this methodology.
- Do not touch out-of-scope or third-party assets, even when a redirect, SSRF, or subdomain points
  at them. Document and stop at the boundary.

### When to stop

- **The moment you have a reproducible PoC that demonstrates impact.** More exploitation adds risk,
  not evidence.
- **When continuing would harm real users, real data, or availability.**
- **When you leave scope** — stop immediately and document where the boundary was crossed.
- **When you hit a rate limit or testing-window edge** — back off and resume within the rules.
- **When the program says stop** — comply at once.

### Handling duplicates and informational outcomes gracefully

- **Duplicate:** it means someone got there first, not that your work was wrong. Ask (politely, once)
  for confirmation or the original's disclosure if that helps you learn. Move on.
- **Informational / N/A:** if you disagree, make the *impact* case with new evidence — a concrete
  attack scenario, a cross-boundary PoC, chained impact — rather than arguing severity or reward.
  Provide facts, accept the final call, keep the tone professional.
- **Need more info:** respond quickly and completely; reproduce on the current build if they could
  not. Fast, clear follow-ups build reputation.
- **Accepted:** offer to retest after the fix if the program wants it, and honor the disclosure
  timeline before any public write-up.

Professional, factual, low-drama communication is a compounding asset: it is what turns a one-off
finding into a standing invitation to keep testing.

### Authoritative references

- PortSwigger Web Security Academy: https://portswigger.net/web-security
- OWASP Web Security Testing Guide: https://owasp.org/www-project-web-security-testing-guide/
- OWASP Top 10: https://owasp.org/Top10/ and API Security Top 10: https://owasp.org/API-Security/
- CVSS calculators: https://www.first.org/cvss/calculator/3.1 and https://www.first.org/cvss/calculator/4.0
- CVE / disclosure coordination (CERT/CC guidance): https://vuls.cert.org/confluence/display/CVD
