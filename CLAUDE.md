# Claude Code guidance

## Security work

This repo bundles a cybersecurity toolkit in `.claude/`, taken from the
`security-scanning` plugin of [wshobson/agents](https://github.com/wshobson/agents)
(the most-starred Claude Code agent collection on GitHub, MIT licensed).

- For a fast, defensive code-review pass on any change touching user input,
  authentication, API endpoints, or sensitive data — secrets, SSRF, injection,
  unsafe crypto, OWASP Top 10 — delegate to the **`senior-security-analyst`**
  subagent. Run it proactively after writing such code.
- For deeper security audits, vulnerability assessment, auth/session handling
  reviews (login, registration, password reset, account management), OWASP Top 10
  checks, or compliance questions, delegate to the **`cybersecurity-analyst`**
  subagent.
- For architecture-level threat modeling (STRIDE, attack trees, PASTA), use the
  **`threat-modeling-expert`** subagent.
- Review any change that touches authentication, authorization, password storage,
  sessions, cookies, tokens, or user input handling with `cybersecurity-analyst`
  before committing it.

Slash commands:

- `/security-sast`: static analysis of the codebase for vulnerabilities
- `/security-dependencies`: scan dependencies for vulnerabilities and build an SBOM
- `/security-hardening <target>`: a multi-phase hardening workflow run by several agents

Skills (loaded when relevant): `burp-suite`, `bug-bounty-methodology`, `stride-analysis-patterns`,
`attack-tree-construction`, `threat-mitigation-mapping`,
`security-requirement-extraction`, `sast-configuration`.

### Burp Suite

`.claude/skills/burp-suite/` is a comprehensive Burp Suite reference (a `SKILL.md`
router plus nine `references/*.md` files covering setup, proxy/scope, Repeater/Intruder,
DAST scanning, authentication/session/access-control testing, extensions, automation,
utilities, and resources). Use the `burp-suite` skill for any web-app security testing
of this login/registration/account-management app — intercepting traffic, DAST scans,
testing auth/registration/password-reset/session flows, IDOR, JWTs, or CI automation.
The `senior-security-analyst` agent has no Skill tool, so it reads those files directly;
the other agents invoke the skill.

### Bug bounty

`.claude/skills/bug-bounty-methodology/` is a methodology playbook (a `SKILL.md` router
plus 13 `references/*.md` files) for AUTHORIZED bug-bounty / VDP / pentest work: the
authorization+scope gate, recon, attack-surface mapping, and systematic testing of every
web/API vulnerability class, then triage, verification and responsible reporting. Each
class maps to the matching `burp-suite` reference. It is methodology only — there is no
orchestrator or live-target automation. Apply it ONLY to targets you own or that are
explicitly in an authorized program's scope, and follow the rules of engagement; keep
tests non-destructive and PoCs minimal.

### Threat-intel knowledge base

`threat-intel/` is a living reference the agents read (not model training). `intel.json`
is a structured feed of recent bug-bounty writeups & techniques; a recurring collector
Routine refreshes it every 4 hours and the Analyst Workbench shows it in its **Intel** tab.
To stop the collector, ask Claude to "stop the intel collector" (deletes the Routine).

Use these for defensive and authorized testing only.
