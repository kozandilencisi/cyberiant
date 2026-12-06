"""Remote execution transport — run security tools on a remote Linux/Kali host.

The Windows host CYBERIANT runs on usually lacks the offensive toolset (nmap,
nuclei, ffuf, …). When the operator has a Linux/Kali box reachable over the
network (e.g. a Tailscale node), this module lets CYBERIANT run those tools
*there* over SSH and read the results back — so "Kali-first" becomes real
without installing anything on Windows.

SECURITY — the egress guarantee still holds:
  * net.py guards HTTP egress (documents never uploaded, internet read-only).
    SSH is a different channel, so this module enforces the SAME spirit by
    construction: it only ever transmits an explicit argv (a tool name + its
    external-target arguments) that the CALLER built. It NEVER reads the brain's
    database, knowledge, or any local document, and it offers NO file-upload /
    scp helper. There is simply no code path here that could send your data to
    the remote host — only commands to run against authorized external targets.
  * Scope enforcement is the caller's job (ops / autops are default-deny); this
    module is the transport, not the policy.
  * Commands are passed as a quoted argv (shlex.join, POSIX) so a target string
    can never inject extra shell tokens on the remote side.

Pure stdlib (subprocess + the system `ssh`). Degrades gracefully: every helper
returns a safe "unreachable/not-configured" result instead of raising, so a
down or unauthorized Kali box never breaks a scan — it just falls back to the
Python-native engines.
"""
from __future__ import annotations

import os
import shutil
import socket
import subprocess
from dataclasses import dataclass

from . import config


@dataclass
class RemoteResult:
    rc: int
    stdout: str
    stderr: str
    error: str = ""

    @property
    def ok(self) -> bool:
        return self.rc == 0 and not self.error

    @property
    def output(self) -> str:
        out = (self.stdout or "").rstrip()
        if self.stderr:
            out += ("\n[stderr] " + self.stderr.strip())
        return out.strip()


def cfg() -> dict:
    """The resolved remote.kali config block (defaults merged with config.toml)."""
    c = config.get("remote.kali", {}) or {}
    return {
        "enabled": bool(c.get("enabled", False)),
        "host": str(c.get("host", "") or "").strip(),
        "user": str(c.get("user", "kali") or "kali").strip(),
        "port": int(c.get("port", 22) or 22),
        "key": str(c.get("key", "") or "").strip(),
        "connect_timeout": int(c.get("connect_timeout", 12) or 12),
        "exec_timeout": int(c.get("exec_timeout", 300) or 300),
    }


def configured() -> bool:
    """True if a Kali backend is switched on and has a host to reach."""
    c = cfg()
    return c["enabled"] and bool(c["host"])


def _ssh_exe() -> str | None:
    exe = shutil.which("ssh")
    if exe:
        return exe
    # Windows ships OpenSSH here even when it isn't on PATH.
    for cand in (r"C:\Windows\System32\OpenSSH\ssh.exe",
                 r"C:\WINDOWS\System32\OpenSSH\ssh.exe"):
        if os.path.exists(cand):
            return cand
    return None


def _key_path(c: dict) -> str | None:
    if c["key"]:
        return c["key"] if os.path.exists(c["key"]) else c["key"]  # pass through; ssh will report
    default = os.path.join(os.path.expanduser("~"), ".ssh", "cyberiant_kali")
    return default if os.path.exists(default) else None


def _ssh_base(c: dict) -> list[str] | None:
    exe = _ssh_exe()
    if not exe:
        return None
    base = [exe,
            "-o", "BatchMode=yes",                     # never prompt — fail fast instead of hanging
            "-o", "StrictHostKeyChecking=accept-new",
            "-o", f"ConnectTimeout={c['connect_timeout']}",
            "-o", "IdentitiesOnly=yes",
            "-p", str(c["port"])]
    key = _key_path(c)
    if key:
        base += ["-i", key]
    base.append(f"{c['user']}@{c['host']}")
    return base


def _tcp_reachable(host: str, port: int, timeout: float = 3.0) -> bool:
    """Fast preflight so an unreachable box fails in ~timeout, not ConnectTimeout."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False


def _quote_remote(command) -> str:
    """Turn a caller argv (list) into one safely-quoted POSIX command string.
    A str is passed through verbatim (caller's responsibility)."""
    if isinstance(command, (list, tuple)):
        import shlex
        return shlex.join(str(a) for a in command)
    return str(command)


def run(command, *, timeout: int | None = None) -> RemoteResult:
    """Run `command` (an argv list — preferred — or a prebuilt string) on the
    remote host over SSH. Returns a RemoteResult; never raises for ordinary
    network/auth failures (they come back as .error)."""
    c = cfg()
    if not c["host"]:
        return RemoteResult(-1, "", "", "remote.kali.host is not set")
    base = _ssh_base(c)
    if not base:
        return RemoteResult(-1, "", "", "no ssh client found (install OpenSSH)")
    remote_cmd = _quote_remote(command)
    argv = base + ["--", remote_cmd]
    to = int(timeout if timeout is not None else c["exec_timeout"])
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=to)
        return RemoteResult(p.returncode, p.stdout or "", p.stderr or "")
    except subprocess.TimeoutExpired:
        return RemoteResult(-1, "", "", f"timed out after {to}s")
    except FileNotFoundError:
        return RemoteResult(-1, "", "", "ssh executable not found")
    except Exception as e:  # noqa: BLE001
        return RemoteResult(-1, "", "", f"{type(e).__name__}: {str(e)[:160]}")


# ── reachability / capability probes (cached per process) ────────────────────
_CHECK_CACHE: dict | None = None


def check(force: bool = False) -> dict:
    """Probe the remote host. Returns
    {configured, reachable, authenticated, user, uname, host, error}.
    Cached for the process so repeated calls in one command are cheap."""
    global _CHECK_CACHE
    if _CHECK_CACHE is not None and not force:
        return _CHECK_CACHE
    c = cfg()
    res = {"configured": configured(), "reachable": False, "authenticated": False,
           "user": "", "uname": "", "host": c["host"], "error": ""}
    if not configured():
        res["error"] = "not configured (set remote.kali.enabled + host)"
        _CHECK_CACHE = res
        return res
    if not _tcp_reachable(c["host"], c["port"], timeout=min(c["connect_timeout"], 4)):
        res["error"] = f"{c['host']}:{c['port']} not reachable (TCP)"
        _CHECK_CACHE = res
        return res
    res["reachable"] = True
    r = run(["sh", "-c", "id -un; uname -sr"], timeout=min(c["connect_timeout"] + 6, 20))
    if r.ok:
        lines = [ln for ln in r.stdout.splitlines() if ln.strip()]
        res["authenticated"] = True
        res["user"] = lines[0].strip() if lines else ""
        res["uname"] = lines[1].strip() if len(lines) > 1 else ""
    else:
        res["error"] = (r.stderr or r.error or "command failed").strip()[:200]
    _CHECK_CACHE = res
    return res


def available() -> bool:
    """True only if the remote host is reachable AND authenticated (ready to run)."""
    return check().get("authenticated", False)


# Per-tool cache: name → remote path, or "" for a confirmed absence. A tool is
# only cached once a probe actually SUCCEEDED, so an unreachable box is re-probed
# on the next call rather than being remembered as "missing".
_WHICH_CACHE: dict[str, str] = {}


def which(tools: list[str]) -> dict[str, str]:
    """Return {tool: remote_path} for the subset of `tools` installed remotely.
    Probes any names not yet known in ONE SSH round-trip; caches presence AND
    absence per tool (so a later which([x]) for a different tool still probes)."""
    want = [t for t in tools if t]
    if not want or not available():
        return {}
    unknown = [t for t in want if t not in _WHICH_CACHE]
    if unknown:
        # Probe only names we haven't seen; map testssl.sh → testssl too.
        probe = "; ".join(
            f'p=$(command -v {t.replace(".sh", "")} 2>/dev/null); [ -n "$p" ] && echo "{t}=$p"'
            for t in unknown)
        r = run(["sh", "-c", probe], timeout=20)
        if r.ok:
            found: dict[str, str] = {}
            for ln in r.stdout.splitlines():
                if "=" in ln:
                    name, path = ln.split("=", 1)
                    found[name.strip()] = path.strip()
            for t in unknown:            # cache absences too — but only on a good probe
                _WHICH_CACHE[t] = found.get(t, "")
        # probe failed → leave unknowns uncached so the next call retries
    return {t: _WHICH_CACHE[t] for t in want if _WHICH_CACHE.get(t)}


def has_tool(tool: str) -> bool:
    return bool(which([tool]))


def reset_cache() -> None:
    """Forget cached probes (used by tests and after a config change)."""
    global _CHECK_CACHE, _WHICH_CACHE
    _CHECK_CACHE = None
    _WHICH_CACHE = {}


def status_line() -> str:
    """One-line human summary for banners/diagnostics."""
    c = cfg()
    if not configured():
        return "remote Kali: not configured"
    ch = check()
    if ch["authenticated"]:
        return f"remote Kali: {c['user']}@{c['host']} ready ({ch.get('uname') or 'linux'})"
    if ch["reachable"]:
        return f"remote Kali: {c['host']} reachable but not authenticated ({ch.get('error') or 'add the key'})"
    return f"remote Kali: {c['host']} unreachable ({ch.get('error') or ''})".strip()
