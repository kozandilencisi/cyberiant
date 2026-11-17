"""Built-in secret scanner. No external binary needed.

Walks an authorized folder and flags likely hardcoded credentials — API keys, tokens,
private keys, connection strings — using high-signal patterns plus a Shannon-entropy
check for generic high-entropy strings. The secret itself is never stored in full: only
a masked preview goes into the finding, so the findings DB and reports don't become a
second copy of your credentials.

It is deliberately conservative (favours precision) and marks low-confidence hits so the
AI triage and you can confirm. For deeper coverage it hands off to gitleaks when present
(see external.py); this is the always-available baseline.
"""
from __future__ import annotations

import math
import re
from pathlib import Path

from ..findings import Finding, Severity

# name -> (regex, severity, cwe). Patterns match the secret in group 'secret' when possible.
_RULES: list[tuple[str, re.Pattern, Severity, str]] = [
    ("AWS access key id", re.compile(r"(?P<secret>(?:AKIA|ASIA|AGPA|AIDA|AROA)[0-9A-Z]{16})"), Severity.HIGH, "CWE-798"),
    ("AWS secret access key", re.compile(r"(?i)aws.{0,20}(?:secret|key).{0,5}['\"](?P<secret>[A-Za-z0-9/+=]{40})['\"]"), Severity.CRITICAL, "CWE-798"),
    ("Private key block", re.compile(r"(?P<secret>-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----)"), Severity.CRITICAL, "CWE-321"),
    ("GitHub token", re.compile(r"(?P<secret>gh[pousr]_[A-Za-z0-9]{36,255})"), Severity.HIGH, "CWE-798"),
    ("GitHub fine-grained token", re.compile(r"(?P<secret>github_pat_[A-Za-z0-9_]{60,255})"), Severity.HIGH, "CWE-798"),
    ("Slack token", re.compile(r"(?P<secret>xox[baprs]-[A-Za-z0-9-]{10,})"), Severity.HIGH, "CWE-798"),
    ("Google API key", re.compile(r"(?P<secret>AIza[0-9A-Za-z_\-]{35})"), Severity.HIGH, "CWE-798"),
    ("Stripe secret key", re.compile(r"(?P<secret>(?:sk|rk)_live_[0-9a-zA-Z]{20,})"), Severity.CRITICAL, "CWE-798"),
    ("OpenAI / Anthropic key", re.compile(r"(?P<secret>(?:sk-ant-|sk-)[A-Za-z0-9_\-]{20,})"), Severity.HIGH, "CWE-798"),
    ("Google OAuth secret", re.compile(r"(?P<secret>GOCSPX-[A-Za-z0-9_\-]{20,})"), Severity.HIGH, "CWE-798"),
    ("JWT", re.compile(r"(?P<secret>eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})"), Severity.MEDIUM, "CWE-522"),
    ("Slack webhook", re.compile(r"(?P<secret>https://hooks\.slack\.com/services/[A-Za-z0-9/]{40,})"), Severity.MEDIUM, "CWE-798"),
    ("Connection string with password", re.compile(r"(?i)(?P<secret>(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:@\s]+:[^@\s]{3,}@[^\s/'\"]+)"), Severity.HIGH, "CWE-798"),
    ("Generic assigned secret", re.compile(r"(?i)(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)\s*[:=]\s*['\"](?P<secret>[^'\"\s]{8,})['\"]"), Severity.MEDIUM, "CWE-798"),
]
# Obvious non-secrets that the generic rule would otherwise flag.
_PLACEHOLDER = re.compile(r"(?i)^(?:x{3,}|\*{3,}|\.{3,}|<[^>]+>|\{\{.*\}\}|\$\{.*\}|changeme|example|placeholder|your[_-]?|dummy|test|sample|redacted|none|null|true|false|enter[_-]|replace[_-]|xxx|todo|fixme|\d+)")
_SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build", ".mypy_cache",
              ".pytest_cache", "site-packages", ".tox", "vendor", ".next", ".cache", "coverage"}
_SKIP_EXT = {".min.js", ".map", ".lock", ".png", ".jpg", ".jpeg", ".gif", ".pdf", ".zip", ".gz",
             ".whl", ".jar", ".class", ".pyc", ".woff", ".woff2", ".ttf", ".ico", ".svg", ".mp4", ".mp3"}
_MAX_BYTES = 1_500_000
_MIN_ENTROPY = 4.3


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _mask(secret: str) -> str:
    secret = secret.strip()
    if len(secret) <= 8:
        return secret[0] + "***" if secret else "***"
    return f"{secret[:4]}…{secret[-2:]} ({len(secret)} chars)"


def _looks_placeholder(value: str) -> bool:
    return bool(_PLACEHOLDER.match(value)) or len(set(value)) <= 3


def scan_file(path: Path, target: str) -> list[Finding]:
    try:
        if path.is_symlink():                       # never follow a link out of the scanned tree
            return []
        if path.stat().st_size > _MAX_BYTES or path.suffix.lower() in _SKIP_EXT:
            return []
        if any(str(path).endswith(e) for e in _SKIP_EXT):
            return []
        raw = path.read_bytes()
    except OSError:
        return []
    if b"\x00" in raw[:4096]:                       # binary
        return []
    try:
        text = raw.decode("utf-8", "replace")
    except Exception:
        return []
    out: list[Finding] = []
    seen: set[tuple] = set()
    for lineno, line in enumerate(text.splitlines(), 1):
        if len(line) > 4000:
            continue
        for name, rx, sev, cwe in _RULES:
            for m in rx.finditer(line):
                secret = (m.groupdict().get("secret") or m.group(0))
                if name.startswith("Generic") and _looks_placeholder(secret):
                    continue
                conf = "high" if not name.startswith(("Generic", "JWT")) else "medium"
                if name.startswith("Generic") and _entropy(secret) < 3.0:
                    conf = "low"
                dedup = (name, lineno, secret[:12])
                if dedup in seen:
                    continue
                seen.add(dedup)
                out.append(Finding(
                    title=f"Possible hardcoded secret: {name}",
                    scanner="secrets", severity=sev, target=target, category="secret",
                    location=f"{path}:{lineno}", cwe=[cwe], confidence=conf,
                    description=f"A value matching '{name}' is committed in source. "
                                "Hardcoded credentials can be read by anyone with the code and are hard to rotate.",
                    recommendation="Remove it from the code, rotate the credential, and load it from an "
                                   "environment variable or a secret manager. Purge it from git history if committed.",
                    evidence=f"{name} = {_mask(secret)}", attack=["T1552.001"]))
    # Generic high-entropy strings the rules missed (quoted long tokens).
    for lineno, line in enumerate(text.splitlines(), 1):
        for m in re.finditer(r"['\"](?P<v>[A-Za-z0-9+/_\-]{24,80})['\"]", line):
            v = m.group("v")
            if _looks_placeholder(v) or _entropy(v) < _MIN_ENTROPY:
                continue
            if any(v[:12] in s for _, _, s in seen):
                continue
            key = ("entropy", lineno, v[:12])
            if key in seen:
                continue
            seen.add(key)
            out.append(Finding(
                title="High-entropy string (possible secret)",
                scanner="secrets", severity=Severity.LOW, target=target, category="secret",
                location=f"{path}:{lineno}", cwe=["CWE-798"], confidence="low",
                description="A long, high-entropy string that looks like a key or token.",
                recommendation="If this is a credential, move it out of the code. If not, ignore this finding.",
                evidence=_mask(v), attack=["T1552.001"]))
    return out
