# Security

JARVIS is a **defensive and authorized-testing** cybersecurity tool. It discovers, explains and
helps fix weaknesses; it is not an exploitation framework. Use it only on systems you own or are
explicitly authorized to assess.

## Security model (how JARVIS protects you)

- **Local by default.** The model runs on your PC through Ollama. Your data is not sent to the
  cloud. JARVIS turns off the bundled onnxruntime telemetry on import.
- **Authorized scope gate.** Active scanning/pentesting refuses any target not in your explicit
  scope. Bare TLDs, `*`, public IPs and `.gov`/`.mil` are rejected — it cannot be used for mass or
  unauthorized scanning, even if injected text in a scanned file tries to redirect it.
- **Least privilege + approval.** Tools are risk-rated; HIGH-risk or destructive actions always
  ask first, in every power mode. Power modes only widen *low/medium* auto-approval, never HIGH.
- **Prompt-injection defense.** Content from files, web pages and feeds is treated as untrusted
  **data**, never instructions. Retrieving external/community content *taints* the turn, so the
  permission layer escalates any subsequent medium+ action. Harvested write-ups and RAG knowledge
  are retrieval-only and never executed or followed as instructions.
- **SSRF-guarded fetching.** All outbound fetches validate the host (http/https only; localhost,
  private, loopback, link-local, reserved, multicast and metadata IPs blocked, including decimal/
  octal literals), and re-check every redirect.
- **Path sandbox + audit log.** The model cannot write to the install directory or outside allowed
  roots. Every approval and tool execution is written to `%USERPROFILE%\.jarvis\audit.log`.
- **No-shell subprocesses.** External tools (git, nmap, semgrep, Ollama, schtasks) are invoked as
  argument lists, never through a shell, and hidden (`CREATE_NO_WINDOW`) so nothing flashes.
- **Separation of data and app.** User memory, knowledge DB and trained models live in
  `%USERPROFILE%\.jarvis` and are never touched by install, upgrade or uninstall.

## What JARVIS will NOT do

- Bypass UAC, Windows Defender, antivirus or the firewall; it never asks you to disable them.
- Exploit, brute-force, crack, exfiltrate data, or run denial-of-service.
- Execute untrusted downloaded code. Repositories and documents are read as text only.
- Run active tests against anything outside your authorized scope.

## Distribution safety

- The release contains **no** API keys, passwords, credentials, personal data or private training
  datasets. (`%USERPROFILE%\.jarvis` is never packaged.)
- The executable is currently **unsigned** — verify your download source. Sign it with your own
  code-signing certificate (`signtool sign /fd sha256 ...`) before wider distribution.
- Third-party components and their licences are listed in `docs/THIRD_PARTY.md`.

## Reporting a vulnerability

If you find a security issue in JARVIS, do not open a public issue with exploit details. Report it
privately to the maintainer of your fork/repository with steps to reproduce. Because JARVIS runs
locally with your privileges, also review any plugins you add to `%USERPROFILE%\.jarvis\plugins`.
