"""Hand work to the agents you already have installed.

* OpenCode (``opencode run``) for coding tasks in a project folder.
* Hermes Agent (``hermes -z``) for long-running/self-improving agent work.

Both are found automatically. Neither one's configuration is modified.
Note: ``hermes -z`` auto-bypasses Hermes's own approvals, so CYBERIANT always asks
you first (risk HIGH) before delegating.
"""
from __future__ import annotations

import subprocess
from pathlib import Path

from .. import platform as plat
from .context import ToolContext, ToolError
from .registry import Risk, tool


def find_opencode(ctx: ToolContext | None = None) -> str | None:
    configured = ctx.cfg.get("integrations.opencode_path") if ctx else ""
    return configured or plat.find_executable("opencode", plat.home_tool_dirs())


def find_hermes(ctx: ToolContext | None = None) -> str | None:
    configured = ctx.cfg.get("integrations.hermes_path") if ctx else ""
    return configured or plat.find_executable("hermes", plat.home_tool_dirs())


_CMD_META = set('"&|<>^%!\r\n`')


def _check_shim(exe: str, *texts: str) -> None:
    """npm-style .cmd/.bat shims route arguments through cmd.exe, which Python cannot
    quote safely (BatBadBut). Refuse text with cmd metacharacters in that case."""
    if exe.lower().endswith((".cmd", ".bat")):
        for text in texts:
            if any(ch in _CMD_META for ch in text):
                raise ToolError("this task text contains characters (quotes, &, |, <, >, ^, %, !) that "
                                "cannot be passed safely to a .cmd launcher; rephrase without them")


def _run(ctx: ToolContext, args: list[str], cwd: str) -> str:
    timeout = int(ctx.cfg.get("integrations.task_timeout", 900))
    if ctx.say:
        ctx.say("Delegating that now; this can take a few minutes.")
    try:
        proc = plat.run_hidden(args, timeout=timeout, cwd=cwd)
    except subprocess.TimeoutExpired:
        raise ToolError(f"the delegated task exceeded {timeout}s and was stopped")
    except FileNotFoundError:
        raise ToolError(f"{args[0]} is not installed")
    out = (proc.stdout or "").strip()
    if proc.returncode != 0:
        err = (proc.stderr or "").strip()[-1500:]
        raise ToolError(f"{args[0]} exited with {proc.returncode}: {err or out[-1500:]}")
    return out[-6000:] or "(finished with no output)"


@tool("Delegate a coding task to OpenCode (edits code, runs tests) in a project folder.",
      risk=Risk.HIGH, params={"task": "clear description of the coding task",
                              "project_folder": "project directory"},
      available=lambda: find_opencode() is not None, group="integrations",
      describe=lambda a: f"Let OpenCode work in {a.get('project_folder')}: {a.get('task', '')[:3000]}")
def opencode_task(ctx: ToolContext, task: str, project_folder: str) -> str:
    exe = find_opencode(ctx)
    if not exe:
        raise ToolError("OpenCode was not found on this computer")
    folder = ctx.paths.resolve(project_folder, write=True)
    if not folder.is_dir():
        raise ToolError(f"{folder} is not a folder")
    # The task travels in an attached file, so it can't be mistaken for flags and never
    # passes through a cmd.exe command line.
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        task_file = Path(tmp) / "cyberiant-task.md"
        task_file.write_text(task, encoding="utf-8")
        args = [exe, "run", "--dir", str(folder), "--file", str(task_file)]
        if ctx.cfg.get("integrations.opencode_auto_approve"):
            args.append("--auto")
        args += ["--", "Carry out the task described in the attached cyberiant-task.md file."]
        _check_shim(exe, str(folder), str(task_file))
        return _run(ctx, args, str(folder))


@tool("Delegate a task to Hermes Agent, which has its own skills, memory and tools. Use when "
      "the user asks for Hermes, or for long multi-tool jobs.", risk=Risk.HIGH,
      params={"task": "what Hermes should do", "toolsets": "optional comma list of Hermes toolsets"},
      available=lambda: find_hermes() is not None, group="integrations",
      describe=lambda a: f"Send to Hermes Agent (runs without its own approvals)"
                         f"{' with toolsets ' + a['toolsets'] if a.get('toolsets') else ''}: "
                         f"{a.get('task', '')[:3000]}")
def hermes_task(ctx: ToolContext, task: str, toolsets: str = "") -> str:
    exe = find_hermes(ctx)
    if not exe:
        raise ToolError("Hermes Agent was not found on this computer")
    if task.lstrip().startswith("-"):
        task = " " + task  # never parsed as a flag
    _check_shim(exe, task, toolsets)
    args = [exe] + (["-t", toolsets] if toolsets else []) + ["-z", task]
    return _run(ctx, args, str(ctx.paths.allowed[0]))
