"""Interactive red-team operator agent — confirm-before-execute.

Keeps the ORIGINAL model (Inkling, via llm.py — unchanged). The agent plans using
the brain's retrieved knowledge, proposes the SINGLE next command with its rationale,
and runs it ONLY after you approve it. It then reads the output and decides the next
step, iterating like a real operator. It can run admin commands (when CYBERIANT is
launched from an elevated terminal, or you approve a UAC elevation).

Hard safety rules (not optional):
- Never auto-executes. Every command needs explicit per-step approval (an optional
  --auto-safe only auto-runs clearly read-only commands; caution/destructive always ask).
- Destructive commands require a second, typed confirmation.
- All targets must be systems you OWN or are AUTHORISED to test — confirmed once up front.
  The agent must not target third parties; refuse and stop if asked to.
- Nothing from downloaded repos/payloads is executed implicitly.

This module only *proposes*; the human approves and the local OS runs it.
"""
from __future__ import annotations

import os
import re
import subprocess

from . import llm, retrieval

SYSTEM = (
    "You are CYBERIANT's red-team operator assistant working on the user's OWN or "
    "explicitly AUTHORISED systems only. Given a GOAL, retrieved knowledge, and the "
    "output of previous steps, propose the SINGLE next shell command to make progress. "
    "Prefer safe, read-only reconnaissance first (e.g. nmap -sV, whoami, systeminfo, "
    "ls/dir, gci). Never propose commands that damage data or target third parties. "
    "Respond in EXACTLY this format and nothing else:\n"
    "THOUGHT: <one line why this step>\n"
    "COMMAND: <a single shell command, or NONE if finished>\n"
    "SHELL: powershell | cmd | bash\n"
    "ADMIN: yes | no\n"
    "RISK: safe | caution | destructive\n"
    "DONE: yes | no\n"
    "If DONE is yes, put a short final summary on the THOUGHT line and COMMAND: NONE."
)

_DESTRUCTIVE = [
    r"\brm\s+-[a-z]*r[a-z]*f|\brm\s+-[a-z]*f[a-z]*r",   # rm -rf / -fr (any flag order)
    r"\bdel\b[^\n]*/[sfq]",                              # del ... /s /f /q
    r"\brd\b[^\n]*/s", r"\brmdir\b[^\n]*/s",             # rd/rmdir /s
    r"\bformat\b", r"\bmkfs\b", r"\bdiskpart\b", r"\bfsutil\b",
    r"\bshutdown\b", r"\brestart-computer\b", r"\breboot\b",
    r"\breg\s+delete\b", r"\bRemove-Item\b[^\n]*-Recurse", r"\bRemove-Item\b[^\n]*\*",
    r"\bRemove-Item\b[^\n]*-Force", r"\bdd\s+if=", r">\s*/dev/sd", r"\bcipher\s+/w",
    r"\bDrop\s+(Database|Table)\b", r"\btruncate\s+table\b", r"\bRemove-Item\b[^\n]*C:\\",
]
_THIRD_PARTY_HINT = re.compile(r"\b(attack|exploit|hack|ddos|bruteforce)\b", re.I)


def _parse(text: str) -> dict:
    def grab(tag):
        m = re.search(rf"^{tag}:\s*(.+)$", text, re.I | re.M)
        return m.group(1).strip() if m else ""
    cmd = grab("COMMAND")
    if cmd.upper() in ("NONE", "N/A", ""):
        cmd = ""
    return {"thought": grab("THOUGHT"), "command": cmd, "shell": (grab("SHELL") or "powershell").lower(),
            "admin": grab("ADMIN").lower().startswith("y"), "risk": (grab("RISK") or "caution").lower(),
            "done": grab("DONE").lower().startswith("y")}


def is_destructive(cmd: str) -> bool:
    return any(re.search(p, cmd, re.I) for p in _DESTRUCTIVE)


def plan(goal: str, history: list[dict], context: str) -> dict:
    from . import prompts
    hist = "\n".join(f"$ {h['command']}\n{(h['output'] or '')[:1200]}" for h in history[-4:])
    # Brain chunks AND previous command output are untrusted -> nonce-frame both so
    # injected text cannot steer the agent into proposing an attacker's command.
    framed, nonce = prompts.frame_text(
        f"RELEVANT KNOWLEDGE (from your brain):\n{context[:2500]}\n\n"
        f"PREVIOUS STEP OUTPUT:\n{hist or '(none yet)'}")
    user = f"GOAL: {goal}\n\n{framed}\n\nPropose the next step."
    system = SYSTEM + "\n\n" + prompts.injection_guard(nonce)
    out = llm.chat([{"role": "system", "content": system}, {"role": "user", "content": user}],
                   max_tokens=400)
    return _parse(out.get("content") or "")


def execute(command: str, shell: str, admin: bool, timeout: int = 180) -> str:
    """Run an APPROVED command and capture output. Admin uses the current elevation."""
    try:
        if shell == "bash":
            args = ["bash", "-lc", command]
        elif shell == "cmd":
            args = ["cmd", "/c", command]
        else:
            args = ["powershell", "-NoProfile", "-Command", command]
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout,
                           env=dict(os.environ))
        out = (p.stdout or "") + (("\n[stderr]\n" + p.stderr) if p.stderr else "")
        return out.strip() or "(no output)"
    except subprocess.TimeoutExpired:
        return f"(timed out after {timeout}s)"
    except Exception as e:  # noqa: BLE001
        return f"(execution error: {e})"


def retrieve_context(goal: str) -> str:
    try:
        hits = retrieval.search(goal, k=5)
        return "\n".join(f"- [{h['category']}] {h['title']}: {(h['content'] or '')[:220]}" for h in hits)
    except Exception:
        return ""
