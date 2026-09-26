# Incidents & Attack Types — Lessons from Real-World Breaches

> **Why this file exists.** A senior analyst tests with real attacker patterns in mind. This is a defensive
> case-study library: how notable breaches actually happened, which vulnerability class each maps to, how you
> would *find* the same flaw in authorized testing, and how it is prevented. Use it to prioritize what to look
> for. Everything here is public post-incident knowledge, framed for authorized testing and defense.

## How to read this

Every incident below is tagged with its **class** (matching the reference files in this skill) so you can turn
a headline into a test. The recurring lesson across almost all of them: **the exploited flaw was findable**
before the breach — an unpatched component, an unauthenticated endpoint, an over-trusted input, a missing
access check. That is exactly what bug bounty exists to catch first.

## Frameworks to anchor your thinking

- **MITRE ATT&CK** — adversary tactics & techniques (Initial Access → Impact). For web, focus on
  *Exploit Public-Facing Application (T1190)*, *Valid Accounts (T1078)*, *Exploitation for Privilege
  Escalation*, *Credential Access*. https://attack.mitre.org/
- **CISA Known Exploited Vulnerabilities (KEV)** — what attackers are *actually* exploiting right now; the
  catalog grew ~20% in 2025 (to ~1,484 entries). Test for KEV-listed CVEs in the target's stack first.
  https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- **OWASP Top 10 (web) & API Top 10** — the class taxonomy this skill is built around.
- **Verizon DBIR / IBM X-Force** — in recent years the top initial-access vectors are a near-tie between
  **exploiting public-facing applications** and **use of valid/stolen credentials** (~30% each).

---

## Case studies by class

### A01 / API — Broken access control & IDOR/BOLA

- **Facebook "View As" (2018):** chained bugs in the *View As* feature minted valid access tokens for other
  users — ~50M accounts. *Class:* broken access control + logic chain. *Find it:* test every token/session
  issuance path across features (`04-access-control-and-idor.md`, `05`).
- **Optus (Australia, 2022):** an **unauthenticated API endpoint** exposed millions of customer records with
  enumerable identifiers. *Class:* BOLA + missing authentication (API1/API2). *Find it:* hit API objects with
  no/again-another-user's token; increment IDs (`09-api-and-graphql.md`).
- **French retailers — Boulanger/Cultura/Truffaut (2024):** poorly configured API rules on a shared
  e-commerce backend allowed access to other customers' accounts, orders, and payment data. *Class:* BOLA /
  misconfigured API authz.
- **Bug bounty staple:** IDOR/BOLA and subdomain takeover remain among the most-reported high-impact classes
  on HackerOne/Bugcrowd. Always replay a high-priv request as a low-priv/other user (Autorize).

### A02 — Cryptographic failures / sensitive data exposure

- **Lesson pattern:** tokens and reset links that are predictable or leak (Referer, logs, host-header
  injection). *Find it:* analyze session/reset token randomness with Burp **Sequencer** (`05`, `08`).

### A03 — Injection

- **Equifax (2017):** unpatched **Apache Struts2 OGNL injection (CVE-2017-5638)** via a crafted `Content-Type`
  header → RCE → 147M records. *Class:* injection + vulnerable component (A06). *Find it:* fingerprint the
  stack, check versions against KEV, test injection points (`06-injection.md`).
- **MOVEit Transfer (2023, CVE-2023-34362):** **SQL injection** in the file-transfer app, mass-exploited by
  the CL0P group across thousands of orgs. *Class:* SQLi. *Find it:* the full SQLi methodology in `06`.
- **Log4Shell (2021, CVE-2021-44228):** JNDI lookup injection in Log4j → unauthenticated RCE from a logged
  string (e.g. a User-Agent). *Class:* injection into a logging sink. *Find it:* inject OOB payloads
  (Collaborator/interactsh) into headers and fields and watch for callbacks.

### A05 — Security misconfiguration

- **Recurring pattern:** exposed admin/debug endpoints, default credentials, verbose errors, open cloud
  buckets, missing security headers. *Find it:* `11-disclosure-misconfig-takeover.md` + `nuclei` misconfig
  templates.

### A06 — Vulnerable & outdated components

- **Equifax (Struts)** and most **CISA KEV** entries fall here: attackers weaponize known CVEs in exposed
  software (Oracle EBS pre-auth RCE CVE-2025-61882, Citrix "CitrixBleed 2" CVE-2025-5777, Ivanti CVE-2025-0282
  were all actively exploited in 2025). *Find it:* fingerprint versions, cross-check KEV & Retire.js, report
  the outdated component.

### A07 — Identification & authentication failures

- **Uber (2016):** AWS credentials committed to a private repo were used to reach an S3 store with 57M
  records. *Class:* secrets exposure + valid-credential abuse. *Find it:* hunt secrets in JS/repos
  (`trufflehog`, `gitleaks`) (`11`).
- **Twitter/X (2022):** an API flaw let anyone map an email/phone to an account (mass enumeration). *Class:*
  auth/enumeration + API. *Find it:* enumeration testing in `05`.
- **Credential stuffing at scale:** stolen-credential reuse is a top initial-access vector every year. *Find
  it:* test for missing rate limiting / MFA / lockout (`05`).

### A10 — Server-side request forgery (SSRF)

- **Capital One (2019):** **SSRF** against the EC2 instance-metadata service (IMDSv1) let an attacker retrieve
  IAM credentials and exfiltrate ~100M records from S3. *Class:* SSRF → cloud metadata → cred theft. *Find
  it:* SSRF methodology + OOB confirmation in `08-server-side-vulns.md`; note the IMDSv2 remediation.

### Supply chain & integrity (A08)

- **SolarWinds (2020):** malicious code planted in a software build/update pipeline reached thousands of
  downstream orgs. *Class:* supply-chain compromise. Mostly out of bug-bounty scope, but drives why you check
  dependency provenance, package namespaces (**dependency confusion**), and integrity controls (`11`).

---

## Attack-type quick reference (find it / prevent it)

| Attack type | How it happens | How you find it (authorized) | Core prevention |
| --- | --- | --- | --- |
| SQL injection | Unparameterized queries | `06`, Burp Repeater/Intruder, `sqlmap` | Parameterized queries / ORM |
| Broken access control / IDOR/BOLA | Missing per-object authz | Autorize replay, ID swapping (`04`,`09`) | Server-side authz on every object |
| SSRF | Server fetches user-controlled URL | OOB via Collaborator/interactsh (`08`) | Allow-lists, block metadata, IMDSv2 |
| XSS | Unencoded output | DOM Invader, reflected/stored probes (`07`) | Output encoding, CSP |
| Auth/session flaws | Weak tokens, no MFA/lockout | Sequencer, enumeration, JWT attacks (`05`) | Strong tokens, MFA, rate limits |
| Injection into sinks (Log4Shell, SSTI, cmd) | User input reaches interpreter | OOB payloads in headers/fields (`06`) | Sanitize, patch, sandbox |
| Vulnerable components | Unpatched CVEs exposed | Version fingerprint vs KEV/Retire.js (`11`) | Patch management, SCA |
| Secrets exposure | Keys in JS/repos/buckets | `trufflehog`/`gitleaks`, JS analysis (`11`) | Secret management, rotation |
| Business logic / race | Workflow abuse, double-spend | Single-packet attack, step-skips (`10`) | Server-side invariants, locks |
| Subdomain takeover | Dangling DNS to unclaimed service | `can-i-take-over-xyz` fingerprints (`11`) | Remove stale DNS, claim resources |

---

## The 10-year-analyst mindset (what the incidents teach)

1. **Attackers exploit the known first.** Fingerprint the stack and check it against CISA KEV before anything
   clever — Equifax and half of 2024/2025's breaches were known-CVE exploitation of public-facing apps.
2. **Authorization is the #1 web bug class.** Optus, Facebook, the French retailers — test access control on
   *every* object and function, as every role.
3. **Identity is the other half.** Stolen/weak credentials tie with app exploitation as the top entry vector;
   test enumeration, rate limiting, MFA, and reset flows hard.
4. **Follow the data flow to a sink.** SSRF (Capital One), Log4Shell, SQLi (MOVEit) are all "user input reached
   somewhere it shouldn't." Trace inputs to queries, fetches, parsers, and logs.
5. **Chain low-severity into high.** Real ATOs (Facebook) come from chains: IDOR + weak reset + verbose error.
6. **Verify out-of-band.** Blind bugs (SSRF, blind SQLi, Log4Shell) only prove out via a callback host — make
   Collaborator/interactsh routine.
7. **Report so it gets fixed.** Minimal non-destructive PoC + clear impact + concrete remediation (`12`).

## Resources

- MITRE ATT&CK: https://attack.mitre.org/
- CISA KEV catalog: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- OWASP Top 10: https://owasp.org/www-project-top-ten/ · API Top 10: https://owasp.org/API-Security/
- OWASP WSTG: https://owasp.org/www-project-web-security-testing-guide/
- Verizon DBIR: https://www.verizon.com/business/resources/reports/dbir/
- PortSwigger research: https://portswigger.net/research
- HackerOne Hacktivity (disclosed reports): https://hackerone.com/hacktivity
