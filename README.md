# login-register-manage

## Cybersecurity analyst agent for Claude Code

`.claude/` contains a cybersecurity analyst agent and supporting tools, vendored from the
`security-scanning` plugin (v1.3.2) of [wshobson/agents](https://github.com/wshobson/agents),
the most-starred Claude Code subagent collection on GitHub (upstream commit `eb0f966`).
Claude Code loads them automatically when you open this repo.

| Path | Type | Purpose |
| --- | --- | --- |
| `.claude/agents/cybersecurity-analyst.md` | Subagent | Security auditing, OWASP, auth, DevSecOps, compliance, incident response (upstream `security-auditor`) |
| `.claude/agents/threat-modeling-expert.md` | Subagent | STRIDE, PASTA, and attack-tree threat modeling |
| `.claude/commands/security-sast.md` | `/security-sast` | Static application security testing |
| `.claude/commands/security-dependencies.md` | `/security-dependencies` | Dependency CVE scan and SBOM |
| `.claude/commands/security-hardening.md` | `/security-hardening` | Multi-phase hardening workflow |
| `.claude/skills/*` | Skills | STRIDE, attack trees, mitigation mapping, security requirements, SAST setup |

Usage examples:

```
> Use the cybersecurity-analyst agent to audit the login and registration flow
/security-sast
/security-hardening "user account service" --depth standard --compliance owasp
```

Changes from upstream: the auditor is renamed `cybersecurity-analyst` (and so are
the references to it in `/security-hardening`), and three links to skills that
aren't in this plugin were removed. The upstream license is at
`.claude/THIRD_PARTY_LICENSE-wshobson-agents`.

To track upstream instead of vendoring, run
`/plugin marketplace add wshobson/agents` and then `/plugin install security-scanning`.
