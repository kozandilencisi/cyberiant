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

Skills (loaded when relevant): `burp-suite`, `stride-analysis-patterns`,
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

Use these for defensive and authorized testing only.
