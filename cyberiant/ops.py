"""Offensive Operations — scope-gated pentest tool orchestration for AUTHORIZED
engagements.

CYBERIANT's active-testing layer. The operator defines an engagement's in-scope
targets (investigation.engagements.scope); ops then plans and runs standard,
externally-installed pentest tools against ONLY those targets, with per-action
operator approval (destructive actions are flagged), and records every result as
evidence (facts/findings) in the engagement graph. Targets are DEFAULT-DENY: an
action on anything not explicitly in scope is refused.

Intended for systems you own or are explicitly authorized in writing to test.
ops orchestrates tools the operator already has installed; it does not bundle
offensive binaries, and it never auto-runs a destructive action without consent.
"""
from __future__ import annotations

import ipaddress
import json
import re
import shlex
import shutil
import subprocess
from urllib.parse import urlparse

from . import investigation
from .db import now_iso


# ── tool catalogue ───────────────────────────────────────────────────────────
# Standard, publicly-available pentest tools. CYBERIANT plans + runs them with
# approval; it does not ship them. {bin, arg template, phase, desc, destructive}.
TOOLS: dict[str, dict] = {
    "nmap":       {"phase": "recon",   "bin": "nmap",        "args": "-sV -Pn {target}",                    "desc": "port/service scan"},
    "naabu":      {"phase": "recon",   "bin": "naabu",       "args": "-host {target} -silent",              "desc": "fast port scan"},
    "httpx":      {"phase": "recon",   "bin": "httpx",       "args": "-u {target} -sc -title -td -silent",  "desc": "HTTP probe/fingerprint"},
    "whatweb":    {"phase": "recon",   "bin": "whatweb",     "args": "{target}",                            "desc": "web fingerprint"},
    "wafw00f":    {"phase": "recon",   "bin": "wafw00f",     "args": "{target}",                            "desc": "WAF detection"},
    "subfinder":  {"phase": "recon",   "bin": "subfinder",   "args": "-d {target} -silent",                 "desc": "subdomain enumeration"},
    "dnsx":       {"phase": "recon",   "bin": "dnsx",        "args": "-d {target} -silent",                 "desc": "DNS resolution"},
    "gobuster":   {"phase": "enum",    "bin": "gobuster",    "args": "dir -u {target} -w {wordlist} -q",    "desc": "content discovery", "needs_wordlist": True},
    "ffuf":       {"phase": "enum",    "bin": "ffuf",        "args": "-u {target}/FUZZ -w {wordlist} -s",   "desc": "fuzzing / content discovery", "needs_wordlist": True},
    "feroxbuster":{"phase": "enum",    "bin": "feroxbuster", "args": "-u {target} -w {wordlist} -q",        "desc": "recursive content discovery", "needs_wordlist": True},
    "nikto":      {"phase": "vuln",    "bin": "nikto",       "args": "-h {target}",                         "desc": "web server vuln scan"},
    "nuclei":     {"phase": "vuln",    "bin": "nuclei",      "args": "-u {target} -silent",                 "desc": "templated vulnerability scan"},
    "testssl":    {"phase": "vuln",    "bin": "testssl.sh",  "args": "{target}",                            "desc": "TLS/SSL audit"},
    "sslscan":    {"phase": "vuln",    "bin": "sslscan",     "args": "{target}",                            "desc": "TLS/SSL scan"},
    "dalfox":     {"phase": "vuln",    "bin": "dalfox",      "args": "url {target}",                        "desc": "XSS scanner"},
    "wpscan":     {"phase": "vuln",    "bin": "wpscan",      "args": "--url {target}",                      "desc": "WordPress scan"},
    "sqlmap":     {"phase": "exploit", "bin": "sqlmap",      "args": "-u {target} --batch",                 "desc": "SQLi detection/exploitation", "destructive": True},
}


class ScopeError(Exception):
    """Raised when an action targets a host outside the engagement's authorized scope."""


def tool_installed(name: str) -> bool:
    """True if the tool can run LOCALLY (on PATH)."""
    spec = TOOLS.get(name)
    return bool(spec and shutil.which(spec["bin"]))


def tool_backend(name: str) -> str | None:
    """Where this tool can run: 'local', 'kali' (remote over SSH), or None.
    Local takes precedence; the remote Kali is the fallback for the many tools a
    Windows host does not have."""
    spec = TOOLS.get(name)
    if not spec:
        return None
    if shutil.which(spec["bin"]):
        return "local"
    try:
        from . import remote
        if remote.has_tool(spec["bin"]):
            return "kali"
    except Exception:
        pass
    return None


def catalogue() -> list[dict]:
    rows = []
    for name, spec in sorted(TOOLS.items(), key=lambda kv: (kv[1]["phase"], kv[0])):
        backend = tool_backend(name)
        rows.append({"tool": name, "phase": spec["phase"], "desc": spec["desc"],
                     "installed": backend is not None, "backend": backend,
                     "destructive": spec.get("destructive", False)})
    return rows


# ── engagement scope (default-deny) ──────────────────────────────────────────
def _engagement(eid: int) -> dict:
    conn = investigation._conn()
    try:
        r = conn.execute("SELECT * FROM engagements WHERE id=?", (eid,)).fetchone()
        if not r:
            raise investigation.InvestigationError(f"no engagement {eid}")
        d = dict(r)
        d["scope"] = json.loads(d.get("scope") or "[]")
        return d
    finally:
        conn.close()


def get_scope(eid: int) -> list[str]:
    return _engagement(eid)["scope"]


def set_scope(eid: int, targets: list[str]) -> list[str]:
    conn = investigation._conn()
    try:
        if not conn.execute("SELECT 1 FROM engagements WHERE id=?", (eid,)).fetchone():
            raise investigation.InvestigationError(f"no engagement {eid}")
        scope = sorted({t.strip() for t in targets if t and t.strip()})
        conn.execute("UPDATE engagements SET scope=?,updated_at=? WHERE id=?",
                     (json.dumps(scope), now_iso(), eid))
        conn.commit()
        return scope
    finally:
        conn.close()


def add_scope(eid: int, targets: list[str]) -> list[str]:
    return set_scope(eid, sorted(set(get_scope(eid)) | {t.strip() for t in targets if t.strip()}))


def _host_of(target: str) -> str:
    t = (target or "").strip()
    if "://" in t:
        return (urlparse(t).hostname or "").lower()
    return t.split("/")[0].split(":")[0].lower()


def in_scope(eid: int, target: str) -> bool:
    """Default-DENY: True only if `target`'s host matches an authorized scope entry
    (exact host, parent domain / *.domain, or an IP inside a CIDR)."""
    host = _host_of(target)
    if not host:
        return False
    for raw in get_scope(eid):
        e = raw.strip().lower()
        if not e:
            continue
        try:  # CIDR or bare IP range
            net = ipaddress.ip_network(e, strict=False)
            try:
                if ipaddress.ip_address(host) in net:
                    return True
            except ValueError:
                pass
            continue
        except ValueError:
            pass
        base = e[2:] if e.startswith("*.") else e
        if host == base or host.endswith("." + base):
            return True
    return False


# ── input validation (argument-injection & scope-bypass defense) ─────────────
# The scope gate must not be defeatable by smuggling extra argv tokens. A value
# that becomes a single argv token is rejected if it carries whitespace/control
# chars (which would split into extra arguments) or starts with '-' (option
# injection). Free-form `extra` flags are screened for file/script/exec flags,
# and EVERY host-bearing token in the final argv is scope-checked — not just the
# `target` argument. Flags that read/write files or execute scripts/code could
# defeat the scope gate or reach the local filesystem / RCE, so they are refused
# in free-form extra.
_DANGEROUS_FLAGS = {
    "-il", "-ir", "--script", "--stylesheet", "--datadir",
    "-on", "-ox", "-og", "-oa", "-os", "-o", "--output",
    "-r", "--eval", "--os-shell", "--os-cmd", "--os-pwn", "--sql-shell",
    "--file-read", "--file-write", "--file-dest", "--load-cookies",
    "-c", "--config", "-t", "--templates", "--template", "-w", "--wordlist",
}


def _has_unsafe_chars(v: str) -> bool:
    return any(c.isspace() or ord(c) < 0x20 for c in v)


def _validate_single_token(label: str, value: str) -> None:
    """A value that must become exactly ONE argv token."""
    if not value:
        return
    if _has_unsafe_chars(value):
        raise ScopeError(f"{label} {value!r} contains whitespace or control characters — refused "
                         f"(it would inject extra command-line arguments).")
    if value.lstrip().startswith("-"):
        raise ScopeError(f"{label} {value!r} must not start with '-' — refused (option injection).")


def _looks_like_host(token: str) -> bool:
    """A positional token that denotes a host/IP/URL (so it must be in scope).
    Deliberately conservative so numeric flag values (ports, rates) aren't flagged."""
    if not token or token.startswith("-"):
        return False
    if "://" in token:
        return True
    h = _host_of(token)
    if not h:
        return False
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return "." in h and any(c.isalpha() for c in h)


def _validate_extra(extra: str) -> None:
    """Screen free-form extra flags: reject control chars and file/script/exec flags."""
    if not extra:
        return
    try:
        toks = shlex.split(extra, posix=False)
    except ValueError as e:
        raise ScopeError(f"extra flags could not be parsed ({e}) — refused.")
    for tok in toks:
        if any(ord(c) < 0x20 for c in tok):
            raise ScopeError("extra contains control characters — refused.")
        if tok.split("=", 1)[0].lower() in _DANGEROUS_FLAGS:
            raise ScopeError(f"extra flag {tok!r} is not allowed "
                             f"(file/script/exec/output flags are refused).")


# ── scoped tool runner ───────────────────────────────────────────────────────
def build_cmd(tool: str, target: str, extra: str = "", wordlist: str = "") -> str:
    spec = TOOLS[tool]
    args = spec["args"].format(target=target, wordlist=wordlist or "/usr/share/wordlists/dirb/common.txt")
    cmd = f'{spec["bin"]} {args}'
    return f"{cmd} {extra}".strip() if extra else cmd


def run_tool(eid: int, tool: str, target: str, *, extra: str = "", wordlist: str = "",
             timeout: int = 600, approve=None, record: bool = True) -> dict:
    """Run an external tool against an IN-SCOPE target and record its output as a
    fact in the engagement graph.

    `approve(cmd, destructive)` is called for operator consent; returning False
    skips the run. Raises ScopeError for out-of-scope targets (default-deny).
    Returns {ok, cmd, output, fact_id} or {ok: False, error/skipped}.
    """
    if tool not in TOOLS:
        raise ValueError(f"unknown tool {tool!r} (see ops.catalogue())")
    # 1) validate inputs BEFORE building any command (argument-injection defense)
    _validate_single_token("target", target)
    _validate_single_token("wordlist", wordlist)
    _validate_extra(extra)
    # 2) scope is the security gate — enforce it on the target FIRST (default-deny)
    if not in_scope(eid, target):
        raise ScopeError(f"{target!r} is OUT OF SCOPE for engagement {eid} — add it to the "
                         f"engagement scope first (authorized targets only).")
    destructive = TOOLS[tool].get("destructive", False)
    cmd = build_cmd(tool, target, extra=extra, wordlist=wordlist)
    argv = shlex.split(cmd, posix=False)
    # 3) defense in depth: EVERY host-bearing token in the final argv must be in
    #    scope — not just the `target` argument (closes extra/wordlist smuggling).
    #    (All scope/approval gates run BEFORE the practical 'is it installed' check.)
    for tok in argv[1:]:
        if _looks_like_host(tok) and not in_scope(eid, tok):
            raise ScopeError(f"{tok!r} in the built command is OUT OF SCOPE for engagement {eid} — refused.")
    # 4) destructive tools are default-deny: never run without an explicit approver
    if destructive and approve is None:
        return {"ok": False,
                "error": f"'{tool}' is destructive and requires explicit approval (no approver supplied)."}
    # 5) pick an execution backend: local PATH first, else the remote Kali (if the
    #    tool is installed there). SSH carries only this argv — never your data.
    backend = tool_backend(tool)
    if backend is None:
        return {"ok": False,
                "error": f"'{TOOLS[tool]['bin']}' is not installed locally or on the remote Kali backend"}
    if approve is not None and not approve(cmd, destructive):
        return {"ok": False, "skipped": True, "cmd": cmd}
    try:
        if backend == "local":
            p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
            output = ((p.stdout or "") + (("\n[stderr]\n" + p.stderr) if p.stderr else "")).strip() or "(no output)"
        else:  # remote Kali over SSH
            from . import remote
            r = remote.run(argv, timeout=timeout)
            if not r.ok and not r.stdout and not r.stderr:
                return {"ok": False, "error": f"remote exec failed: {r.error or 'no output'}", "cmd": cmd}
            output = r.output or "(no output)"
    except subprocess.TimeoutExpired:
        output = f"(timed out after {timeout}s)"
    except FileNotFoundError:
        return {"ok": False, "error": f"'{TOOLS[tool]['bin']}' not found on PATH", "cmd": cmd}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": str(e), "cmd": cmd}
    fact_id = None
    if record:
        investigation._conn().close()  # ensure schema exists
        fact_id = investigation.add_fact(eid, f"[{tool} vs {target} @ {backend}] $ {cmd}\n{output[:4000]}",
                                         source=f"ops:{tool}:{backend}")
    return {"ok": True, "cmd": cmd, "output": output, "fact_id": fact_id, "backend": backend}


# ── LLM planner (the autonomous loop) ────────────────────────────────────────
_PLAN_RE = {k: re.compile(rf"^{k}:\s*(.+)$", re.I | re.M) for k in
            ("TOOL", "TARGET", "ARGS", "REASON", "DONE")}


def _parse_plan(text: str) -> dict:
    def g(k):
        m = _PLAN_RE[k].search(text or "")
        return m.group(1).strip() if m else ""
    tool = g("TOOL")
    if tool.upper() in ("NONE", "N/A", ""):
        tool = ""
    args = g("ARGS")
    if args in ("-", "N/A"):
        args = ""
    return {"tool": tool, "target": g("TARGET"), "args": args,
            "reason": g("REASON"), "done": g("DONE").lower().startswith("y")}


def plan_next(eid: int, max_facts: int = 12) -> dict:
    """Ask the local model for the single next in-scope action given the evidence."""
    from . import llm, prompts
    eng = _engagement(eid)
    conn = investigation._conn()
    try:
        facts = [json.loads(r["payload"] or "{}").get("text", "") for r in conn.execute(
            "SELECT payload FROM exploration_nodes WHERE engagement_id=? AND kind='fact' "
            "AND state!='origin' ORDER BY id DESC LIMIT ?", (eid, max_facts))]
    finally:
        conn.close()
    installed = [t["tool"] for t in catalogue() if t["installed"]]
    framed, nonce = prompts.frame_text("\n\n".join(f for f in facts if f))  # tool output is untrusted
    system = (
        "You are CYBERIANT's offensive-operations planner for an AUTHORIZED penetration-test engagement. "
        "Given the goal, the in-scope authorized targets, the installed tools, and the evidence gathered so "
        "far, propose the SINGLE most useful next tool action, or declare the objective met. Only ever target "
        "a host that is in scope. Prefer recon before enumeration before vuln/exploit. "
        "Reply in EXACTLY this format and nothing else:\n"
        "TOOL: <one tool name from the list, or NONE>\n"
        "TARGET: <in-scope host or url>\n"
        "ARGS: <extra flags, or ->\n"
        "REASON: <one short line>\n"
        "DONE: <yes|no>\n" + prompts.injection_guard(nonce))
    user = (f"GOAL: {eng['goal'] or '(general assessment)'}\n"
            f"IN-SCOPE TARGETS: {', '.join(eng['scope']) or '(none set)'}\n"
            f"INSTALLED TOOLS: {', '.join(installed) or '(none installed)'}\n\n"
            f"EVIDENCE SO FAR:\n{framed or '(none yet)'}\n\nPropose the next action.")
    out = llm.chat([{"role": "system", "content": system}, {"role": "user", "content": user}],
                   max_tokens=250)
    return _parse_plan(out.get("content") or "")
