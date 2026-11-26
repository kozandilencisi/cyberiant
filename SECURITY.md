# Security Policy & Responsible Use

## Responsible use

CYBERIANT is a **defensive and educational** cybersecurity research tool. It
ships with an uncensored ("abliterated") local language model and offensive
reference content for one purpose: helping defenders, learners, and authorized
testers understand attacks in order to prevent them.

Use it **only** to:
- learn and research, and
- test systems you **own** or are **explicitly authorized in writing** to test.

Do **not** use it to access, attack, or disrupt systems without authorization.
Unauthorized computer access is illegal in most jurisdictions. **You alone are
responsible** for complying with all applicable laws. The authors accept no
liability for misuse.

## Network exposure

The local model server binds to **`127.0.0.1` (localhost) only** by default and
is never exposed to your network or the internet. LAN/remote access is **opt-in**
(`security.bind_host` + `security.allow_lan` in `config.toml`) and, if enabled,
you are responsible for adding authentication and firewalling it yourself.

## Secrets

CYBERIANT never stores credentials. Optional API tokens (`GITHUB_TOKEN`,
`X_BEARER_TOKEN`) are read from environment variables at call time and are never
written to disk, logged, or committed.

## Reporting a vulnerability

Please report security issues privately via GitHub's **"Report a vulnerability"**
(Security advisories) on this repository, rather than opening a public issue.
We aim to acknowledge reports within a few days.
