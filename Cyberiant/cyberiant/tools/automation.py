"""Automation: Python scripts, documents, software installs, folder organising,
recent files and saved routines (repeatable multi-step workflows)."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from datetime import datetime, timedelta
from pathlib import Path

from .. import platform as plat
from .context import ToolContext, ToolError
from .files import _SKIP_DIRS, EXECUTABLE, _ext, _size
from .registry import Risk, tool

# --------------------------------------------------------------------------- python
MAX_REVIEW_CHARS = 3000


def _clip(text: str, limit: int = 1500) -> str:
    text = str(text or "")
    return text if len(text) <= limit else text[:limit] + f"\n…[{len(text) - limit} more characters NOT shown]"


def _python_summary(a: dict) -> str:
    args = " ".join(a.get("args") or [])
    if a.get("script_path"):
        return f"Run Python script {a['script_path']}" + (f" with arguments: {args}" if args else "")
    return ("Run this Python code" + (f" with arguments: {args}" if args else "") + ":\n"
            + _clip(a.get("code", ""), MAX_REVIEW_CHARS))


@tool("Run a Python script (code you write, or an existing .py file) and return its output. "
      "Use for calculations, data processing, file conversions and automation no other tool "
      "covers. Requires approval.", risk=Risk.HIGH,
      params={"code": "Python source to run (leave empty to run script_path)",
              "script_path": "existing .py file to run instead of code",
              "args": "command-line arguments for the script",
              "timeout_seconds": "max runtime (default 60, max 600)"},
      group="automation", taints=True, describe=_python_summary)
def run_python(ctx: ToolContext, code: str = "", script_path: str = "", args: list[str] | None = None,
               timeout_seconds: int = 60) -> str:
    if not code and not script_path:
        raise ToolError("give either code or script_path")
    if len(code) > MAX_REVIEW_CHARS:
        raise ToolError(f"code longer than {MAX_REVIEW_CHARS} characters can't be shown in full for "
                        "approval; save it to a .py file and run it with script_path")
    timeout = max(5, min(600, int(timeout_seconds)))
    workdir = ctx.cfg.home / "scripts"
    workdir.mkdir(parents=True, exist_ok=True)
    if script_path:
        script = ctx.paths.resolve(script_path)
        if script.suffix.lower() != ".py" or not script.is_file():
            raise ToolError(f"{script} is not a .py file")
        cwd = script.parent
    else:
        script = workdir / f"cyberiant-{time.strftime('%Y%m%d-%H%M%S')}.py"
        script.write_text(code, encoding="utf-8")
        cwd = Path.home()
    try:
        proc = plat.run_hidden([sys.executable, "-I", str(script), *(args or [])], timeout=timeout,
                               cwd=str(cwd))
    except subprocess.TimeoutExpired:
        raise ToolError(f"script timed out after {timeout}s")
    parts = [f"exit code {proc.returncode}"]
    if proc.stdout.strip():
        parts.append("stdout:\n" + proc.stdout.strip()[-3000:])
    if proc.stderr.strip():
        parts.append("stderr:\n" + proc.stderr.strip()[-1500:])
    return "\n".join(parts)


# ------------------------------------------------------------------------ documents


@tool("Edit a text file by replacing exact text (use read_file first to see the content).",
      risk=Risk.MEDIUM, risk_fn=lambda a: Risk.HIGH if _ext(a.get("path", "")) in EXECUTABLE else Risk.MEDIUM,
      params={"path": "file to edit", "find": "exact text to replace",
              "replace": "replacement text", "replace_all": "replace every occurrence"},
      group="files",
      describe=lambda a: f"Edit {a.get('path')}:\nreplace:\n{_clip(a.get('find', ''))}\nwith:\n{_clip(a.get('replace', ''))}")
def edit_file(ctx: ToolContext, path: str, find: str, replace: str, replace_all: bool = False) -> str:
    p = ctx.paths.resolve(path, write=True)
    if not p.is_file():
        raise ToolError(f"{p} is not a file")
    text = p.read_text(encoding="utf-8")
    count = text.count(find)
    if not find or count == 0:
        raise ToolError("the text to replace was not found; read the file and copy it exactly")
    if count > 1 and not replace_all:
        raise ToolError(f"the text occurs {count} times; add more context or set replace_all=true")
    backup = ctx.cfg.home / "backups" / f"{p.name}.{time.strftime('%Y%m%d-%H%M%S')}-{time.time_ns() % 10**9}.bak"
    backup.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(p, backup)
    p.write_text(text.replace(find, replace) if replace_all else text.replace(find, replace, 1),
                 encoding="utf-8")
    return f"Edited {p} ({count if replace_all else 1} change(s)); backup saved as {backup.name}."


@tool("Create a new document: Word (.docx), Markdown (.md) or text (.txt). Use headings with "
      "'# ' and bullet points with '- ' in content.", risk=Risk.LOW,
      params={"path": "new file, e.g. 'Documents/Report.docx'", "title": "document title",
              "content": "body text; lines starting with '# ' become headings, '- ' bullets"},
      group="files", describe=lambda a: f"Create document {a.get('path')}")
def create_document(ctx: ToolContext, path: str, content: str, title: str = "") -> str:
    p = ctx.paths.resolve(path, write=True)
    if p.suffix.lower() not in (".docx", ".md", ".txt"):
        raise ToolError("documents can be .docx, .md or .txt")
    if p.exists():
        raise ToolError(f"{p} already exists; choose another name")
    p.parent.mkdir(parents=True, exist_ok=True)
    if p.suffix.lower() == ".docx":
        try:
            import docx
        except ImportError:
            raise ToolError("creating Word files needs python-docx (pip install python-docx)")
        d = docx.Document()
        if title:
            d.add_heading(title, level=0)
        for line in content.splitlines():
            s = line.rstrip()
            if s.startswith("### "):
                d.add_heading(s[4:], level=3)
            elif s.startswith("## "):
                d.add_heading(s[3:], level=2)
            elif s.startswith("# "):
                d.add_heading(s[2:], level=1)
            elif s.startswith(("- ", "* ")):
                d.add_paragraph(s[2:], style="List Bullet")
            elif s:
                d.add_paragraph(s)
        d.save(str(p))
    else:
        body = (f"# {title}\n\n" if title and p.suffix.lower() == ".md" else
                f"{title}\n\n" if title else "") + content
        p.write_text(body, encoding="utf-8")
    return f"Created {p}."


# --------------------------------------------------------------------- software


def _winget() -> str:
    exe = shutil.which("winget")
    if not exe:
        raise ToolError("winget (Windows Package Manager) is not available on this PC")
    return exe


@tool("Search for installable applications with winget (Windows Package Manager).",
      params={"query": "app name, e.g. 'VLC' or 'Visual Studio Code'"}, group="apps", taints=True)
def search_apps(ctx: ToolContext, query: str) -> str:
    query = query.strip()
    if not query or query.startswith("-"):
        raise ToolError("give an application name to search for")
    proc = plat.run_hidden([_winget(), "search", "--query", query, "--source", "winget",
                            "--accept-source-agreements",
                            "--disable-interactivity"], timeout=90)
    out = (proc.stdout or proc.stderr).strip()
    return out[-3000:] or "No results."


@tool("Install an application with winget. Use search_apps first to get the exact package id. "
      "Always asks for confirmation.", risk=Risk.HIGH,
      params={"package_id": "exact winget id, e.g. 'VideoLAN.VLC'"}, group="apps",
      describe=lambda a: f"Install the application '{a.get('package_id')}' with winget")
def install_app(ctx: ToolContext, package_id: str) -> str:
    if not package_id or package_id.startswith("-") or " " in package_id.strip():
        raise ToolError("give the exact winget package id (no spaces), e.g. VideoLAN.VLC")
    if ctx.say:
        ctx.say(f"Installing {package_id}; this can take a few minutes.")
    try:
        proc = plat.run_hidden([_winget(), "install", "--id", package_id, "--exact", "--source", "winget",
                                "--silent",
                                "--accept-package-agreements", "--accept-source-agreements",
                                "--disable-interactivity"], timeout=1800)
    except subprocess.TimeoutExpired:
        raise ToolError("installation timed out")
    tail = (proc.stdout or proc.stderr).strip()[-1200:]
    if proc.returncode != 0:
        raise ToolError(f"winget failed (code {proc.returncode}): {tail}")
    return f"Installed {package_id}.\n{tail}"


@tool("Uninstall an application with winget. Always asks for confirmation.", risk=Risk.HIGH,
      params={"package_id": "exact winget id or name as shown by winget list"}, group="apps",
      describe=lambda a: f"UNINSTALL the application '{a.get('package_id')}'")
def uninstall_app(ctx: ToolContext, package_id: str) -> str:
    if not package_id or package_id.startswith("-"):
        raise ToolError("give the package id or name")
    proc = plat.run_hidden([_winget(), "uninstall", "--id", package_id, "--exact", "--silent",
                            "--accept-source-agreements", "--disable-interactivity"], timeout=900)
    tail = (proc.stdout or proc.stderr).strip()[-1200:]
    if proc.returncode != 0:
        raise ToolError(f"winget failed (code {proc.returncode}): {tail}")
    return f"Uninstalled {package_id}.\n{tail}"


# ----------------------------------------------------------- organise & recent files
CATEGORIES = {
    "Documents": {".pdf", ".doc", ".docx", ".odt", ".rtf", ".txt", ".md", ".xls", ".xlsx", ".ods",
                  ".csv", ".ppt", ".pptx", ".odp", ".epub"},
    "Images": {".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".svg", ".heic", ".tif", ".tiff", ".ico"},
    "Videos": {".mp4", ".mkv", ".avi", ".mov", ".wmv", ".webm", ".m4v"},
    "Audio": {".mp3", ".wav", ".flac", ".m4a", ".aac", ".ogg", ".wma"},
    "Archives": {".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".xz", ".iso"},
    "Installers": {".exe", ".msi", ".msix", ".appx", ".appinstaller"},
    "Code": {".py", ".js", ".ts", ".json", ".html", ".css", ".java", ".c", ".cpp", ".cs", ".go",
             ".rs", ".ipynb", ".sql", ".xml", ".yaml", ".yml", ".ps1", ".sh"},
}
PARTIAL = {".crdownload", ".part", ".partial", ".download", ".tmp", ".opdownload"}


def _inside(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _category(path: Path) -> str:
    ext = path.suffix.lower()
    for name, exts in CATEGORIES.items():
        if ext in exts:
            return name
    return "Other"


def plan_organize(folder: Path, min_age_seconds: float = 120) -> list[tuple[Path, Path]]:
    now = time.time()
    moves = []
    for p in sorted(folder.iterdir()):
        if not p.is_file() or p.name.startswith(".") or p.name.lower() == "desktop.ini":
            continue
        if p.suffix.lower() in PARTIAL or now - p.stat().st_mtime < min_age_seconds:
            continue  # still downloading
        dest_dir = folder / _category(p)
        dest = dest_dir / p.name
        n = 1
        while dest.exists():
            dest = dest_dir / f"{p.stem} ({n}){p.suffix}"
            n += 1
        moves.append((p, dest))
    return moves


@tool("Organise a folder (default Downloads) by moving loose files into Documents, Images, "
      "Videos, Audio, Archives, Installers, Code and Other subfolders. Undo with undo_organize.",
      risk=Risk.SAFE, params={"folder": "folder to tidy", "dry_run": "only report what would move"},
      risk_fn=lambda a: Risk.SAFE if a.get("dry_run") else Risk.MEDIUM, group="files",
      describe=lambda a: f"Organise the files in {a.get('folder', 'Downloads')} into subfolders")
def organize_folder(ctx: ToolContext, folder: str = "Downloads", dry_run: bool = False) -> dict:
    root = ctx.paths.resolve(folder, write=not dry_run)
    if not root.is_dir():
        raise ToolError(f"{root} is not a folder")
    moves = plan_organize(root)
    summary: dict[str, int] = {}
    for _, dest in moves:
        summary[dest.parent.name] = summary.get(dest.parent.name, 0) + 1
    if dry_run or not moves:
        return {"folder": str(root), "would_move" if dry_run else "moved": len(moves), "by_category": summary}
    done, skipped = [], 0
    for src, dest in moves:
        dest.parent.mkdir(exist_ok=True)
        if not _inside(dest.parent.resolve(), root):
            skipped += 1  # category folder is a link/junction pointing elsewhere: never follow it
            continue
        ctx.paths.check(dest.parent.resolve(), write=True)
        shutil.move(str(src), str(dest))
        done.append([str(src), str(dest)])
    undo_dir = ctx.cfg.home / "undo"
    undo_dir.mkdir(parents=True, exist_ok=True)
    (undo_dir / f"organize-{time.strftime('%Y%m%d-%H%M%S')}.json").write_text(
        json.dumps({"root": str(root), "moves": done}), encoding="utf-8")
    if skipped:
        summary["skipped (redirected folder)"] = skipped
    return {"folder": str(root), "moved": len(done), "by_category": summary,
            "undo": "say 'undo the organising' to put everything back"}


@tool("Undo the most recent organize_folder run (moves the files back).", risk=Risk.MEDIUM,
      group="files", describe=lambda a: "Move files back to where they were before the last organise")
def undo_organize(ctx: ToolContext) -> str:
    undo_dir = ctx.cfg.home / "undo"
    logs = sorted(undo_dir.glob("organize-*.json")) if undo_dir.is_dir() else []
    if not logs:
        raise ToolError("there is nothing to undo")
    data = json.loads(logs[-1].read_text(encoding="utf-8"))
    root = Path(data["root"]).resolve() if isinstance(data, dict) else None
    moved = data["moves"] if isinstance(data, dict) else data
    if root is None:
        raise ToolError("this undo record is from an older version and can't be verified")
    restored = 0
    for src, dest in reversed(moved):
        s, d = Path(src), Path(dest)
        # Both ends must be inside the organised folder and allowed by the sandbox.
        if not (_inside(s.resolve(), root) and _inside(d.resolve(), root)):
            continue
        ctx.paths.check(s.resolve(), write=True)
        ctx.paths.check(d.resolve(), write=True)
        if d.exists() and not s.exists():
            shutil.move(str(d), str(s))
            restored += 1
    for folder in {Path(d).parent for _, d in moved}:
        if folder.resolve().parent == root and folder.name in (*CATEGORIES, "Other"):
            try:
                folder.rmdir()  # only removes now-empty category folders
            except OSError:
                pass
    logs[-1].rename(logs[-1].with_suffix(".undone"))
    return f"Restored {restored} of {len(moved)} files."


@tool("List the most recently modified or downloaded files in a folder, newest first. "
      "Use for 'the file I downloaded yesterday'.", taints=True,
      params={"folder": "folder (default Downloads)", "days": "how many days back (1 = since yesterday)",
              "limit": "maximum files"}, group="files")
def recent_files(ctx: ToolContext, folder: str = "Downloads", days: int = 1, limit: int = 15) -> list[str]:
    root = ctx.paths.resolve(folder)
    if not root.is_dir():
        raise ToolError(f"{root} is not a folder")
    since = (datetime.now() - timedelta(days=max(1, int(days)))).replace(hour=0, minute=0, second=0).timestamp()
    found = []
    deadline = time.monotonic() + 10
    from .files import _check_real, _is_link
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if not d.startswith(".") and d not in _SKIP_DIRS
                       and not _is_link(Path(dirpath) / d)]
        if time.monotonic() > deadline:
            break
        for name in filenames:
            p = Path(dirpath) / name
            try:
                _check_real(ctx, p)
                st = p.stat()
            except (OSError, PermissionError):
                continue
            t = max(st.st_mtime, getattr(st, "st_birthtime", 0) or 0)
            if t >= since and p.suffix.lower() not in PARTIAL:
                found.append((t, p, st.st_size))
        if len(found) > 2000:
            break
    found.sort(reverse=True)
    return [f"{datetime.fromtimestamp(t).strftime('%a %d %b %H:%M')}  {p}  ({_size(size)})"
            for t, p, size in found[:max(1, min(50, int(limit)))]] or ["No files changed in that period."]


# ------------------------------------------------------------------------ routines


@tool("Save a routine: a named list of instructions CYBERIANT can repeat later, e.g. name "
      "'start work' with steps ['open Outlook', 'open VS Code', 'show my to-do list'].",
      risk=Risk.LOW, params={"name": "short routine name", "steps": "instructions, in order",
                             "replace": "true to overwrite an existing routine with this name"},
      group="automation",
      describe=lambda a: (f"Save routine '{a.get('name')}'" + (" (REPLACES the existing one)" if a.get("replace") else "")
                          + ":\n" + "\n".join(f"{i + 1}. {s}" for i, s in enumerate(a.get("steps") or []))))
def save_routine(ctx: ToolContext, name: str, steps: list[str], replace: bool = False) -> str:
    steps = [s.strip() for s in steps if s and s.strip()][:12]
    if not steps:
        raise ToolError("a routine needs at least one step")
    if ctx.memory is None:
        raise ToolError("memory is disabled")
    key = name.strip().lower()
    if not replace and any(r["name"] == key for r in ctx.memory.routines()):
        raise ToolError(f"a routine called '{name}' already exists; ask the user before replacing it")
    ctx.memory.save_routine(key, steps)
    return f"Saved routine '{name}' with {len(steps)} steps."


@tool("Run a saved routine by name (each step still follows the normal approval rules).",
      risk=Risk.LOW, params={"name": "routine name"}, group="automation")
def run_routine(ctx: ToolContext, name: str) -> str:
    if ctx.memory is None or ctx.run_steps is None:
        raise ToolError("routines are unavailable")
    if ctx.turn.routine_depth:
        raise ToolError("a routine cannot run another routine")
    steps = ctx.memory.get_routine(name.strip().lower())
    if steps is None:
        names = ", ".join(r["name"] for r in ctx.memory.routines()) or "none saved yet"
        raise ToolError(f"no routine called '{name}' (routines: {names})")
    # Stored steps are data that may have come from anywhere: replay them as untrusted,
    # so every step above read-only still needs approval.
    ctx.turn.tainted = True
    ctx.turn.routine_depth += 1
    try:
        return ctx.run_steps(f"Run the routine '{name}'", steps)
    finally:
        ctx.turn.routine_depth -= 1


@tool("List saved routines.", group="automation", taints=True)
def list_routines(ctx: ToolContext) -> list[str]:
    if ctx.memory is None:
        return ["Memory is disabled."]
    return [f"{r['name']}: {' → '.join(r['steps'])} (run {r['runs']}x)" for r in ctx.memory.routines()] \
        or ["No routines saved yet."]


@tool("Delete a saved routine.", risk=Risk.LOW, params={"name": "routine name"}, group="automation")
def delete_routine(ctx: ToolContext, name: str) -> str:
    if ctx.memory is None or not ctx.memory.delete_routine(name.strip().lower()):
        raise ToolError(f"no routine called '{name}'")
    return f"Deleted routine '{name}'."
