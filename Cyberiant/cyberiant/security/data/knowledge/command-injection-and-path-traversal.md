# OS Command Injection (CWE-78) and Path Traversal (CWE-22)

**OS command injection** happens when untrusted input reaches a shell or command line, letting
an attacker run arbitrary commands on the server (e.g. input placed into a shell string with
metacharacters like `;`, `|`, `&`, backticks, `$()`).

Defences:
- **Never build a shell command from untrusted input.** Call programs directly with an
  argument vector (no shell), so arguments cannot be reinterpreted as syntax.
- Use language-native APIs instead of shelling out; allow-list arguments; avoid `shell=True`.
- Drop privileges; sandbox; validate strictly.

**Path traversal** (directory traversal) uses sequences like `../` or absolute paths to read
or write files outside the intended directory (e.g. reaching /etc/passwd or app config).

Defences:
- **Canonicalise** the resolved path and confirm it stays within the intended base directory
  (compare the real/resolved path, not the raw input).
- Reject `..`, absolute paths and symlinks that escape the base; use safe file APIs.
- Store user files by generated id, not by user-supplied filename.

CYBERIANT's own PathGuard applies exactly this pattern: it resolves the real path, confirms it is
within allowed roots, blocks secret-looking names, and never follows escaping symlinks.
