# login-register-manage

A cybersecurity-analyst toolkit for Claude Code: security subagents, a Burp Suite skill,
a full authorized bug-bounty methodology, a live threat-intel feed, a hosted planning
workbench, and a local runner that executes tools on your Kali box.

> Also in this repo: **[`jarvis-assistant/`](jarvis-assistant/README.md)**, a local,
> voice-controlled JARVIS-style assistant for Windows built on Ollama (wake word,
> Whisper, Kokoro TTS, long-term memory, permission-gated PC automation, and
> OpenCode/Hermes integration).

## Quick start — local runner (real execution, on Kali)

```bash
cd local-workbench
cp .env.example .env          # add your ANTHROPIC_API_KEY
./run.sh                       # sets up a venv, installs deps, serves http://127.0.0.1:2000
```

Open `http://127.0.0.1:2000`, enter a target you are **authorized** to test, confirm
authorization, then run tools and click **Analyze with Claude**. Details and the safety
model are in [`local-workbench/README.md`](local-workbench/README.md).

Hosted planning workbench (no execution, plans + prompts only): open the Analyst Workbench
artifact link from the chat that created it.

## Cybersecurity analyst agent for Claude Code

`.claude/` contains a cybersecurity analyst agent and supporting tools, vendored from the
`security-scanning` plugin (v1.3.2) of [wshobson/agents](https://github.com/wshobson/agents),
the most-starred Claude Code subagent collection on GitHub (upstream commit `eb0f966`).
Claude Code loads them automatically when you open this repo.

| Path | Type | Purpose |
| --- | --- | --- |
| `.claude/agents/senior-security-analyst.md` | Subagent | Fast defensive code review — secrets, injection, SSRF, unsafe crypto, OWASP Top 10 (from [affaan-m/ECC](https://github.com/affaan-m/ECC), the most-starred Claude Code repo on GitHub, MIT; upstream `security-reviewer`) |
| `.claude/agents/cybersecurity-analyst.md` | Subagent | Security auditing, OWASP, auth, DevSecOps, compliance, incident response (upstream `security-auditor`) |
| `.claude/agents/threat-modeling-expert.md` | Subagent | STRIDE, PASTA, and attack-tree threat modeling |
| `.claude/commands/security-sast.md` | `/security-sast` | Static application security testing |
| `.claude/commands/security-dependencies.md` | `/security-dependencies` | Dependency CVE scan and SBOM |
| `.claude/commands/security-hardening.md` | `/security-hardening` | Multi-phase hardening workflow |
| `.claude/skills/burp-suite/*` | Skill | Comprehensive Burp Suite reference — setup, proxy/scope, Repeater/Intruder, DAST, auth/session/access-control testing, extensions, automation, utilities, resources (10 files, ~5k lines) |
| `.claude/skills/bug-bounty-methodology/*` | Skill | Authorized bug-bounty methodology — scope gate, recon, attack-surface mapping, every web/API vuln class, triage & reporting, Kali Linux toolkit & real-world incident case studies (16 files); methodology only, no live-target automation |
| `.claude/skills/*` | Skills | STRIDE, attack trees, mitigation mapping, security requirements, SAST setup |
| `tools/security-analyst-workbench.html` | HTML UI | Workbench that drives the agents through an authorized engagement (recon→report), with SQLi/per-class steps, agent-prompt generation, coverage tracking & report export |
| `threat-intel/` | Knowledge base | Living feed of bug-bounty writeups & techniques (`intel.json`) the agents read; refreshed every 4h by a collector Routine and shown in the workbench Intel tab |

Usage examples:

```
> Use the cybersecurity-analyst agent to audit the login and registration flow
/security-sast
/security-hardening "user account service" --depth standard --compliance owasp
```

Changes from upstream: the `security-scanning` auditor is renamed
`cybersecurity-analyst` (and so are the references to it in `/security-hardening`),
and three links to skills that aren't in this plugin were removed; the ECC
`security-reviewer` is renamed `senior-security-analyst` with its trailing skill
reference pointed at the bundled skills. Upstream licenses are at
`.claude/THIRD_PARTY_LICENSE-wshobson-agents` (Apache/MIT collection, MIT) and
`.claude/THIRD_PARTY_LICENSE-affaan-m-ECC` (MIT).

To track upstream instead of vendoring, run
`/plugin marketplace add wshobson/agents` and then `/plugin install security-scanning`.
