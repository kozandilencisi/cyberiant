"""Shell access. Always high risk: every command needs your explicit approval
(unless you deliberately set ``permissions.tools.run_command = "allow"``), and a
blocklist rejects commands that could wreck the system even if approved."""
from __future__ import annotations

import re
import shutil
import subprocess

from .. import platform as plat
from .context import ToolContext, ToolError
from .registry import Risk, tool

BLOCKED = [
    r"\bformat(-volume)?\b\s+[a-z]:", r"\bdiskpart\b", r"\bbcdedit\b", r"\bcipher\s+/w",
    r"\bvssadmin\b.*\bdelete\b", r"\bwbadmin\b.*\bdelete\b", r"\breg(\.exe)?\s+delete\s+hklm",
    r"remove-item\b.*-recurse.*\s[a-z]:\\?\s*$", r"\brm\s+-rf?\s+(/|~|\$home|c:)\s*$",
    r"\brd\s+/s\s+/q\s+[a-z]:\\?\s*$", r"\bdel\s+/[sfq].*\s[a-z]:\\\*?", r"set-mppreference.*disable",
    r"\bmkfs\b", r"\bdd\s+if=.*of=/dev/", r":\(\)\s*\{.*\};\s*:", r"\bshutdown\b", r"\bstop-computer\b",
    r"\brestart-computer\b", r"\bclear-disk\b", r"\binitialize-disk\b", r"\bnet\s+user\b.*\s/add",
    r"invoke-expression.*(downloadstring|iwr|invoke-webrequest)", r"\biex\s*\(.*(iwr|irm|downloadstring)",
    r"\bschtasks\b.*/create", r"\bsc(\.exe)?\s+(delete|config)\b",
    r"\b(curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b.*\|\s*(sh|bash|iex|powershell)",
]


def blocked_reason(command: str) -> str | None:
    lowered = command.lower()
    for pattern in BLOCKED:
        if re.search(pattern, lowered):
            return pattern
    return None


@tool("Run a shell command (PowerShell on Windows) and return its output. Use for tasks no "
      "other tool covers, e.g. 'git status', 'pip list', 'Get-Process'. Requires approval.",
      risk=Risk.HIGH, params={"command": "the exact command line",
                              "working_directory": "folder to run in (default: home)",
                              "timeout_seconds": "max runtime (default 60, max 600)"},
      available=lambda: True, group="system",
      describe=lambda a: f"Run command: {a.get('command')}"
                         + (f"  (in {a['working_directory']})" if a.get("working_directory") else ""))
def run_command(ctx: ToolContext, command: str, working_directory: str = "~",
                timeout_seconds: int = 60) -> str:
    if not ctx.cfg.get("permissions.shell_enabled", True):
        raise ToolError("shell commands are disabled in settings")
    reason = blocked_reason(command)
    if reason:
        raise ToolError("this command is on CYBERIANT's blocklist of destructive operations; "
                        "run it yourself if you really mean it")
    cwd = ctx.paths.resolve(working_directory)
    if not cwd.is_dir():
        raise ToolError(f"{cwd} is not a folder")
    timeout = max(5, min(600, int(timeout_seconds)))
    if plat.IS_WINDOWS:
        exe = shutil.which("pwsh") or shutil.which("powershell") or "powershell"
        args = [exe, "-NoProfile", "-NonInteractive", "-Command",
                "[Console]::OutputEncoding=[Text.Encoding]::UTF8; " + command]
    else:
        args = ["/bin/bash", "-lc", command]
    try:
        proc = plat.run_hidden(args, timeout=timeout, cwd=str(cwd))
    except subprocess.TimeoutExpired:
        raise ToolError(f"command timed out after {timeout}s")
    out = (proc.stdout or "").strip()
    err = (proc.stderr or "").strip()
    parts = [f"exit code {proc.returncode}"]
    if out:
        parts.append(f"stdout:\n{out}")
    if err:
        parts.append(f"stderr:\n{err}")
    return "\n".join(parts)
