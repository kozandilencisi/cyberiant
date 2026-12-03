"""Secret scanner — regex + entropy detection of leaked credentials in files and
directories, run fully OFFLINE over CYBERIANT's own / ingested content. Matches
are redacted in output; nothing is uploaded (the egress guard is untouched).

Turns ingestion/archive into an active capability: when you archive a target's
repo or a dumped document set, leaked API keys, tokens, private keys and
high-entropy secrets surface as findings instead of sitting unnoticed.
"""
from __future__ import annotations

import math
import re
from collections import Counter
from pathlib import Path

# (name, compiled regex) — group(lastindex) is the secret if a capture group exists.
RULES: list[tuple[str, re.Pattern]] = [
    ("AWS Access Key ID",       re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}\b")),
    ("AWS Secret Access Key",   re.compile(r"(?i)aws_?secret_?access_?key['\"\s:=]+([A-Za-z0-9/+]{40})")),
    ("GitHub Token",            re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}\b")),
    ("GitLab Token",            re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}\b")),
    ("Slack Token",             re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("Slack Webhook",           re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/]+")),
    ("Google API Key",          re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Stripe Key",              re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{20,}\b")),
    ("OpenAI Key",              re.compile(r"\bsk-[A-Za-z0-9]{32,}\b")),
    ("Private Key Block",       re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("JWT",                     re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b")),
    ("DB Connection String",    re.compile(r"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s'\"]{8,}")),
    ("Password Assignment",     re.compile(r"(?i)(?:password|passwd|pwd)['\"\s:=]{1,3}([^\s'\"]{6,})")),
    ("Generic API Key/Secret",  re.compile(r"(?i)(?:api[_-]?key|secret[_-]?key|access[_-]?token)['\"\s:=]{1,3}([A-Za-z0-9_\-]{16,})")),
]

TEXT_EXT = {".txt", ".md", ".env", ".json", ".yaml", ".yml", ".ini", ".conf", ".cfg", ".toml",
            ".py", ".js", ".ts", ".php", ".rb", ".go", ".java", ".sh", ".ps1", ".bat", ".xml",
            ".properties", ".tf", ".sql", ".cs", ".html", ".config"}


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in Counter(s).values())


def _redact(m: str) -> str:
    m = (m or "").strip()
    return (m[:4] + "…" + m[-4:]) if len(m) > 9 else (m[:1] + "***")


def scan_text(text: str, *, entropy_min: float = 4.3, min_len: int = 20) -> list[dict]:
    """Return redacted secret hits: [{rule, line, match, entropy}]."""
    hits: list[dict] = []
    for i, line in enumerate((text or "").splitlines(), 1):
        if len(line) > 4000:
            line = line[:4000]
        for name, rx in RULES:
            for m in rx.finditer(line):
                raw = m.group(m.lastindex) if m.lastindex else m.group(0)
                hits.append({"rule": name, "line": i, "match": _redact(raw),
                             "entropy": round(shannon_entropy(raw), 2)})
        # generic high-entropy tokens catch unknown key formats
        for tok in re.findall(r"[A-Za-z0-9+/_\-]{%d,}" % min_len, line):
            if shannon_entropy(tok) >= entropy_min and re.search(r"[a-z]", tok) and re.search(r"[A-Z0-9]", tok):
                hits.append({"rule": "High-entropy string", "line": i, "match": _redact(tok),
                             "entropy": round(shannon_entropy(tok), 2)})
    seen, out = set(), []
    for h in hits:
        key = (h["rule"], h["line"], h["match"])
        if key not in seen:
            seen.add(key)
            out.append(h)
    return out


def scan_file(path: Path, **kw) -> list[dict]:
    try:
        return scan_text(Path(path).read_text(encoding="utf-8", errors="replace"), **kw)
    except Exception:
        return []


def scan_path(root: Path, **kw) -> list[dict]:
    root = Path(root)
    results: list[dict] = []
    if root.is_file():
        for h in scan_file(root, **kw):
            h["file"] = str(root)
            results.append(h)
        return results
    for p in root.rglob("*"):
        try:
            if p.is_file() and p.suffix.lower() in TEXT_EXT and p.stat().st_size < 2_000_000:
                for h in scan_file(p, **kw):
                    h["file"] = str(p)
                    results.append(h)
        except Exception:
            continue
    return results
