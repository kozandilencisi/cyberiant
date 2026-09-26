# Senior Cybersecurity Analyst — Agent Capability Profile

> **What this is.** An honest capability profile for the *security agent configuration*
> bundled in this repository's `.claude/` directory. It documents what the configured
> agents and skills are trained to cover, at a senior-analyst level of breadth.
>
> **What this is not.** It is **not** an academic degree, an accredited certification, or a
> credential for any person. It certifies nothing about a human and is not issued by any
> institution. It is a description of an AI agent toolkit. Do not present it as a
> qualification.

- **Profile:** Senior Cybersecurity Analyst (defensive review + authorized offensive testing)
- **Runtime:** Claude Code subagents and skills in `.claude/`
- **Scope of practice:** defensive code review, security auditing, threat modeling, and
  **authorized** web/API security testing only
- **Last updated:** 2026-09-26

---

## Agents

| Agent | Role | Model | Tools |
| --- | --- | --- | --- |
| `senior-security-analyst` | Fast defensive code review — secrets, injection, SSRF, unsafe crypto, OWASP Top 10 | sonnet | Read, Grep, Glob, Bash |
| `cybersecurity-analyst` | Deep security audit, DevSecOps, auth/session review, compliance (GDPR/HIPAA/SOC2/PCI), incident response | opus | all |
| `threat-modeling-expert` | STRIDE / PASTA / attack-tree threat modeling and secure-by-design review | opus | all |

Sources: the auditor agents are vendored from
[wshobson/agents](https://github.com/wshobson/agents) (MIT) and
[affaan-m/ECC](https://github.com/affaan-m/ECC) (MIT), the two most-starred Claude Code
agent projects on GitHub, then adapted for this repo.

## Skills (trained methods)

| Skill | Coverage |
| --- | --- |
| `burp-suite` | Full Burp Suite reference — setup, proxy/scope, Repeater/Intruder, DAST scanning, auth/session/access-control testing, extensions (BApp + Montoya API + BChecks), automation/APIs, utilities, resources (10 files) |
| `bug-bounty-methodology` | Authorized bug-bounty/VDP methodology — scope gate, recon, attack-surface mapping, every web/API vuln class, triage & reporting (14 files) |
| `sast-configuration` | Static analysis tooling setup (Semgrep/CodeQL/SonarQube) |
| `stride-analysis-patterns` | STRIDE threat identification |
| `attack-tree-construction` | Attack-path modeling |
| `threat-mitigation-mapping` | Mapping threats to controls |
| `security-requirement-extraction` | Turning threats into security requirements |

Slash commands: `/security-sast`, `/security-dependencies`, `/security-hardening <target>`.

## Coverage matrix

**OWASP Top 10 (2021):** A01 Broken Access Control · A02 Cryptographic Failures ·
A03 Injection · A04 Insecure Design · A05 Security Misconfiguration ·
A06 Vulnerable & Outdated Components · A07 Identification & Authentication Failures ·
A08 Software & Data Integrity Failures · A09 Security Logging & Monitoring Failures ·
A10 SSRF.

**OWASP API Security Top 10 (2023):** BOLA, broken authentication, BOPLA,
unrestricted resource consumption, BFLA, unrestricted access to sensitive business
flows, SSRF, security misconfiguration, improper inventory management, unsafe API
consumption.

**Testing disciplines:** recon & asset discovery · attack-surface mapping ·
access control / IDOR · authentication, session & JWT · registration & account abuse ·
CSRF · injection (SQL/NoSQL/command/SSTI/LDAP/XPath/header) · XSS & client-side ·
SSRF & server-side (XXE, deserialization, upload, traversal, request smuggling) ·
API & GraphQL · business logic & race conditions · disclosure, misconfig & takeover ·
triage, verification & responsible reporting.

**Frameworks & references:** OWASP Top 10 / API Top 10 / ASVS / WSTG · STRIDE / PASTA ·
CVSS 3.1/4.0 · PortSwigger Web Security Academy · CWE.

## Rules of practice (authorized use only)

1. Test only systems you own or that are explicitly in an authorized program's scope.
2. Confirm scope and rules of engagement **before** any testing; stay in scope.
3. No DoS/volumetric attacks, no indiscriminate mass scanning, no attacking out-of-scope
   or third-party assets, no defender/detection evasion for its own sake.
4. Keep tests non-destructive; minimize proof-of-concept; never access or retain real
   user data beyond the minimum needed to demonstrate impact.
5. Disclose responsibly and follow each program's safe-harbor terms.

These agents produce plans, payloads, and per-step tool actions; a human runs them
against an authorized target. There is no bundled automation that attacks a URL on its
own.
