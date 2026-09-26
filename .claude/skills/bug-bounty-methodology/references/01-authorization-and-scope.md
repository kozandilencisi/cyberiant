# Authorization & Scope

> **This is methodology for AUTHORIZED testing only.** Every technique in the bug-bounty-methodology skill assumes the target is a system you own, or that you are covered by explicit written permission (a signed penetration-test agreement) or a published bug-bounty / VDP program whose scope includes the target. This document, and this skill as a whole, does not attack anything by itself: it describes how to *approach* a target lawfully and how to confirm findings **non-destructively with a minimal proof-of-concept**. If you cannot point to a concrete authorization for the exact asset in front of you, stop — do not test.

This reference is the **gate you clear before any other reference in this skill runs.** It pairs with the `burp-suite` skill's "Authorized use only" section (`.claude/skills/burp-suite/SKILL.md`) and its scope-configuration steps (`.claude/skills/burp-suite/references/02-proxy-and-target.md`). Nothing in Repeater, Intruder, Scanner, or any automation (`.claude/skills/burp-suite/references/03-repeater-and-intruder.md`, `04-scanner-and-dast.md`, `07-automation-and-apis.md`) touches the target until the checklist at the end of this file is complete.

---

## What counts as authorization

You have authorization to test a specific asset only when **at least one** of the following is true, and you can produce evidence of it:

| Basis | What it means | Evidence to keep |
| --- | --- | --- |
| **Ownership** | You own the application, infrastructure, and data, and no third party's data or systems are involved. | Account/registration records, hosting/DNS ownership, an internal test environment you provisioned. |
| **Explicit written permission** | A signed contract (pentest agreement, statement of work, rules of engagement) from the asset owner, naming the assets, the window, and the allowed activities. | Signed SOW/RoE, authorization letter, named point of contact, start/end dates. |
| **Published bug-bounty / VDP program** | A public or invited program (HackerOne, Bugcrowd, Intigriti, YesWeHack, or a self-hosted `security.txt` / VDP page) that lists the asset **in scope** and states the rules you agree to by testing. | The program brief/policy URL, the in-scope asset list, and the date you accepted the terms. |

Important nuances:

- **Authorization is per-asset and time-bound.** Permission for `app.example.com` is *not* permission for `admin.example.com`, `api.example.com`, a partner's SSO provider, or the CDN. Re-check scope for every host, subdomain, API, and mobile backend.
- **A `security.txt` file alone is an invitation to report, not always an invitation to test.** Read the linked policy. Some organizations only want reports of incidentally discovered issues, not active probing. `security.txt` is served at `https://<domain>/.well-known/security.txt` (RFC 9116).
- **Ownership does not extend to shared/third-party services.** If your app is hosted on a SaaS platform, testing the *platform* itself usually needs that provider's separate authorization. Test *your* configuration and data, not their infrastructure.
- **"It's public" is not authorization.** A login page being reachable on the internet grants no testing rights whatsoever.

### Recording authorization before you start

Before the first request, write down, in your engagement notes:

- The authorization basis (ownership / written permission / program) and a link or file reference to the proof.
- The exact in-scope assets (hosts, IP ranges, API base URLs, mobile app package names).
- The out-of-scope list.
- The testing window (if any) and any required testing-hours restrictions.
- The program's severity/reward model (bounty vs VDP) and any special rules (rate limits, required headers, test-account requirements).
- A point of contact for emergencies (e.g. if you accidentally cause an outage).

Map the in-scope hosts directly into Burp's **Target > Scope** with "and restrict to scope" enabled (see `.claude/skills/burp-suite/references/02-proxy-and-target.md`) so Proxy history, Crawl, Audit, and Intruder physically cannot fire at anything you did not list.

---

## Reading a program brief

Every bug-bounty / VDP brief is a contract. Read the **whole** policy before touching the target, and re-read it whenever the program updates it. Extract these fields:

### In-scope vs out-of-scope

- **In-scope assets** — the specific domains, wildcard domains (`*.example.com`), IP ranges, APIs, mobile apps, and sometimes source repositories that you may test. Wildcards still often carve out exceptions.
- **Out-of-scope assets** — hosts and services you must never touch (marketing sites on third-party platforms, staging you weren't invited to, acquired-company domains, vendor SSO). Treat the out-of-scope list as a hard blocklist.
- **Third-party dependencies** — email providers, payment processors, analytics, chat widgets. Findings *in* those services are usually out of scope and should be reported to that vendor, not the program, unless the brief says otherwise.

### Allowed vulnerability classes and prohibited actions

- **Accepted classes** — what the program will reward or accept (e.g. injection, access control, auth flaws). Some programs explicitly *exclude* classes (e.g. self-XSS, missing security headers, best-practice-only issues, clickjacking on non-sensitive pages, rate-limiting on non-auth endpoints).
- **Prohibited actions** — near-universal prohibitions include denial-of-service / volumetric testing, social engineering of staff or users, physical intrusion, spam, automated mass scanning beyond stated limits, and accessing/modifying/deleting other users' data beyond a minimal PoC.
- **Known/duplicate issues** — many programs list already-known issues that won't be rewarded.

### Bounty vs VDP

| | **Bug bounty** | **VDP (Vulnerability Disclosure Program)** |
| --- | --- | --- |
| Reward | Monetary bounties per valid finding. | Usually no payment; recognition/thanks. |
| Intent | Incentivized, competitive testing. | "See something, say something" reporting. |
| Rigor of rules | Detailed scope, severity tables, SLAs. | Often lighter, but safe-harbor language matters more. |
| Your posture | Same care — minimal PoC, no data exfiltration — regardless of reward. | Same care. |

The safety obligations are identical either way: **minimal, non-destructive proof, no real user data retained.**

### Requirements anchors (what "secure" means for this target)

A program brief tells you what you may test; a **security-requirements standard** tells you what the target is *supposed* to do, which sharpens both your test plan and your remediation advice. For a login / registration / account-management target, anchor your expectations in:

- **OWASP ASVS (Application Security Verification Standard)** — the authoritative, testable requirements catalogue. Its authentication (V2/V6), session-management (V3/V7), and access-control (V4/V8) chapters map almost one-to-one onto this skill's auth, session, and access-control references, and give each finding a concrete "the app should have done X" reference for the report. <https://owasp.org/www-project-application-security-verification-standard/>
- **OWASP Web Security Testing Guide (WSTG)** — the matching *test procedures* for those requirements.

Cite the relevant ASVS requirement number in a finding when you can; it turns "this feels wrong" into "this violates ASVS V2.x" and gives the fixer an unambiguous target. Pair this with `security-requirement-extraction` to turn confirmed findings into durable retest cases.

---

## Safe harbor and legal terms

Most mature programs include a **safe harbor** (a.k.a. "authorization" or "legal") clause stating that the organization will not pursue legal action for good-faith testing that stays within scope and follows the rules. This clause is what turns "hacking their site" into "authorized security research."

Read it carefully and note:

- **What good-faith requires** — usually: stay in scope, avoid privacy violations and data destruction, don't degrade service, and report promptly through the official channel.
- **What voids it** — going out of scope, using findings for extortion, public disclosure before coordinated timelines, or accessing data beyond what's needed to prove the bug.
- **Its limits** — safe harbor is a promise from *that organization only*. It does not bind other affected third parties, and it cannot override criminal law in every jurisdiction.

> **Plain caution (not legal advice):** Unauthorized access to computer systems is a crime. In the United States the **Computer Fraud and Abuse Act (CFAA)** applies; the United Kingdom has the **Computer Misuse Act 1990**; the EU has the **Directive 2013/40/EU on attacks against information systems**; Australia has the **Criminal Code Act 1995 (Cth) Part 10.7**; and most countries have equivalents. Testing without a clear authorization basis — even with good intentions, even when "nothing broke" — can expose you to criminal and civil liability. When authorization is ambiguous, treat it as absent and stop. If you need certainty about your legal position, consult a qualified lawyer; this document is a caution, not legal advice.

Useful official references:

- disclose.io safe-harbor / terms templates: <https://github.com/disclose/dioterms>
- CISA Vulnerability Disclosure Policy guidance (BOD 20-01): <https://www.cisa.gov/resources-tools/resources/vulnerability-disclosure-policy-template>
- RFC 9116 (`security.txt`): <https://www.rfc-editor.org/rfc/rfc9116>

---

## Rules of engagement

These are the operating constraints you honor on every request, whether the brief spells them out or not. When the brief is stricter than this list, the brief wins.

### Traffic volume and rate limiting

- **Respect stated rate limits.** If the program caps requests per second/minute, configure your tools below that cap. In Burp, throttle Intruder via **Resource pool** settings (concurrent requests + delay) and avoid the "Cluster bomb" blowups on large lists — see `.claude/skills/burp-suite/references/03-repeater-and-intruder.md`.
- **No denial-of-service, no volumetric or stress testing.** Never attempt to exhaust CPU, memory, bandwidth, connection pools, or storage. Do not "test" rate limiting by actually flooding the service; confirm a *missing* rate limit with the smallest burst that demonstrates the control is absent, then stop.
- **No disallowed automated mass scanning.** Many programs forbid or restrict active scanners. Only run Burp's **Crawl/Audit** (`.claude/skills/burp-suite/references/04-scanner-and-dast.md`) when the program permits automated scanning, scoped strictly to in-scope hosts, and throttled. Prefer targeted, manual confirmation over broad automated sweeps.

### People, systems, and data you must not touch

- **No social engineering** of employees, contractors, or users (no phishing, no pretexting, no vishing) unless the engagement explicitly authorizes it.
- **No physical intrusion** or attacks on physical facilities unless explicitly authorized.
- **Use test accounts you created**, not real users' accounts. Where the program provides credentials, use those. Create the minimum number of accounts needed (typically two low-privilege accounts and, where allowed, one higher-privilege account to test access-control boundaries).
- **Do not access, modify, or delete other users' data beyond a minimal PoC.** If you can read one field of another account to prove an IDOR, that is enough — do not enumerate the whole table. Prefer proving cross-account access *between two accounts you both control.*

### PII and data handling

- **Never exfiltrate or retain real user data.** If a bug exposes PII, capture only the minimum needed to prove impact (e.g. a single redacted record, a screenshot with sensitive values masked), record *that you could* access more without actually pulling it, and delete any incidental sensitive data from your machine and tooling afterward.
- **Redact** secrets, tokens, and personal data in reports and evidence. Store evidence encrypted and delete it when the report is resolved (or per the program's data-handling requirements).
- **Stop and report immediately** if you stumble onto large-scale exposure of real user data, credentials, or a system you were not authorized to reach. Do not "explore further."

### Destructive vs safe confirmation

Where a payload could be destructive, **only ever use the safe confirmation form.** Some worked examples:

- **SQL injection** — confirm with a boolean/time-based read-only probe, not a data-modifying or `DROP` statement.

  ```
  # Safe confirmation: boolean-based difference (read-only)
  id=1 AND 1=1     -> normal response
  id=1 AND 1=2     -> different response  (indicates injectable, no data changed)

  # Safe time-based confirmation (single, short delay - do NOT chain many)
  id=1'||pg_sleep(5)--        # one 5s delay proves execution; no data touched
  ```

  Never demonstrate SQLi with `UPDATE`, `DELETE`, `DROP`, stacked writes, or by dumping full tables. Reading a version banner or a single controlled boolean is sufficient proof.

- **Server-side request forgery / command execution** — prove with an out-of-band callback to a collaborator server you control (e.g. Burp Collaborator, see `.claude/skills/burp-suite/references/08-tools-and-utilities.md`) or a harmless, non-mutating read (e.g. `id`), never a payload that writes files, opens shells persistently, or reaches internal metadata endpoints to steal live credentials. **Keep any out-of-band exfiltration to a fixed, non-PII marker** — send a constant token you chose (e.g. `poc-<your-handle>.oastify.com`), never live command output, hostnames, environment variables, or anything that could carry real data or secrets off the target. The callback landing is the proof; the payload must not carry a payload.

- **Stored XSS** — confirm with a benign, self-identifying marker rather than a data-stealing payload.

  ```html
  <!-- Safe PoC: proves script execution to yourself, steals nothing -->
  <img src=x onerror="console.log('xss-poc-<your-handle>')">
  ```

  Do not deploy payloads that capture other users' cookies, sessions, or keystrokes on shared/production pages.

- **CSRF / state-changing actions** — demonstrate on your *own* test account only. For a login/registration/account-management target these are exactly the high-impact actions to prove carefully and non-destructively: **change email, change password, disable MFA, delete account.** Generate the proof-of-concept with Burp's CSRF PoC generator and confirm it against your own account (Burp workflow: `.claude/skills/burp-suite/references/05-auth-and-session-testing.md` "CSRF Testing" and `08-tools-and-utilities.md` "CSRF PoC generator"; methodology detail lives in this skill's client-side/auth references). Never fire a CSRF PoC at another user. Prevention reference: OWASP CSRF Prevention Cheat Sheet — <https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html>.
- **File upload** — upload a harmless proof file (a text/image with a benign marker), not a web shell that stays live on the server. If you must prove code execution, use the smallest, self-cleaning proof and delete the artifact.

> **Excluded from this skill entirely:** techniques whose primary purpose is evading defenders or disabling/erasing logs, denial-of-service or volumetric attacks, attacking third-party or out-of-scope assets, or harming real users. These are out of bounds regardless of the target.

---

## Recording authorization and keeping logs of your own testing

Good record-keeping protects you (proof of good-faith, in-scope testing) and produces the evidence your report needs.

- **Keep a testing log.** Route all testing through Burp so **Proxy > HTTP history** is a complete, timestamped record of every request you sent (`.claude/skills/burp-suite/references/02-proxy-and-target.md`). Save the Burp **project file** (Pro) per engagement.
- **Log the authorization** alongside the engagement: the basis, the proof link/file, the scope snapshot (programs change scope — save a dated copy of the brief), and the window.
- **Timestamp significant actions**, especially anything that could look destructive out of context, so you can show intent and boundaries.
- **Capture minimal reproducible evidence**: the exact request/response pair (from Repeater), a short description of impact, and screenshots with sensitive data redacted. Note *what further access was possible* without actually taking it.
- **Do not tamper with the target's logs.** You keep *your* logs; you never touch *theirs*. Deleting or evading a target's logging is explicitly out of scope for this skill.
- **After reporting**, securely delete retained sensitive data per the program's rules.

---

## Pre-flight checklist

Complete **every** item before sending a single test request. If any item fails, do not proceed.

- [ ] **Authorization basis identified** — ownership, signed written permission, or a published bug-bounty/VDP program, with proof saved.
- [ ] **Exact asset is in scope** — the specific host / subdomain / API / app is on the in-scope list (not merely the parent domain), and is not on the out-of-scope list.
- [ ] **Program brief fully read** — allowed vulnerability classes, prohibited actions, known issues, and bounty-vs-VDP terms noted.
- [ ] **Safe-harbor / legal terms reviewed** — you understand what keeps you covered and what voids it.
- [ ] **Testing window and rate limits noted** — and your tools are configured within them (Intruder resource pool / delays set; automated scanning only if permitted).
- [ ] **Rules of engagement understood** — no DoS/volumetric, no social engineering/physical (unless explicitly allowed), no disallowed mass scanning, minimal PoC only, no access to other users' data beyond minimal proof.
- [ ] **Test accounts prepared** — created your own (or received program-provided) accounts; identified two accounts for access-control testing where allowed.
- [ ] **Burp scope configured** — target host(s) added under **Target > Scope** with "and restrict to scope" enabled; logging/Crawl/Audit/Intruder restricted to scope (`.claude/skills/burp-suite/references/02-proxy-and-target.md`).
- [ ] **Evidence & data-handling plan ready** — Proxy history/project file capturing your traffic; a plan to keep PoCs minimal, redact PII, and delete real user data.
- [ ] **Emergency contact known** — you know how to reach the program/owner if something breaks.
- [ ] **Destructive-payload discipline confirmed** — you will use only the safe confirmation form of any potentially destructive test, including a fixed non-PII marker for any out-of-band callback.

Only when every box is checked do you move on to the target-reconnaissance and per-vulnerability-class references in this skill, mapping each step to the corresponding Burp workflow.

---

## Key official resources

- PortSwigger Web Security Academy (free, authoritative labs & methodology): <https://portswigger.net/web-security>
- PortSwigger — All learning materials / topic index: <https://portswigger.net/web-security/all-topics>
- OWASP Web Security Testing Guide (WSTG): <https://owasp.org/www-project-web-security-testing-guide/>
- OWASP Application Security Verification Standard (ASVS): <https://owasp.org/www-project-application-security-verification-standard/>
- OWASP Top 10: <https://owasp.org/www-project-top-ten/>
- OWASP API Security Top 10: <https://owasp.org/API-Security/>
- OWASP CSRF Prevention Cheat Sheet: <https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html>
- disclose.io (safe-harbor terms & program directory): <https://disclose.io/>
- RFC 9116 `security.txt`: <https://www.rfc-editor.org/rfc/rfc9116>
- Burp Suite documentation (scope, tools, automation): <https://portswigger.net/burp/documentation>
