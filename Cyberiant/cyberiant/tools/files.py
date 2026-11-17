"""File access, confined to the allowed folders (see permissions.allowed_roots).

Paths may be absolute, relative to your home folder, or start with a known
folder name: "Desktop/notes.txt", "Downloads", "Documents/Projects".
"""
from __future__ import annotations

import fnmatch
import os
import shutil
import time
from pathlib import Path

from .. import platform as plat
from .context import ToolContext, ToolError
from .registry import Risk, tool

_SKIP_DIRS = {"node_modules", ".git", "__pycache__", ".venv", "venv", "AppData", "$RECYCLE.BIN",
              "System Volume Information", ".cache", ".cyberiant"}
TEXT_LIMIT = 200_000
# Files Windows will execute when opened or that change system behaviour.
EXECUTABLE = {".exe", ".bat", ".cmd", ".com", ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf",
              ".ws", ".wsh", ".msi", ".msp", ".scr", ".pif", ".lnk", ".url", ".hta", ".jar", ".reg",
              ".cpl", ".msc", ".inf", ".application", ".appref-ms", ".settingcontent-ms",
              ".library-ms", ".gadget", ".xll", ".dll", ".sys", ".scf", ".chm", ".pth", ".py", ".pyw"}
SAFE_TO_OPEN = {".txt", ".md", ".pdf", ".docx", ".doc", ".xlsx", ".xls", ".csv", ".pptx", ".ppt",
                ".odt", ".ods", ".rtf", ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".svg",
                ".mp3", ".wav", ".flac", ".m4a", ".ogg", ".mp4", ".mkv", ".avi", ".mov", ".webm",
                ".json", ".xml", ".log", ".html", ".htm", ".zip", ".epub"}


def _ext(path: str) -> str:
    return Path(str(path or "")).suffix.lower()


def _dest_risk(key: str, base: Risk):
    def fn(args: dict) -> Risk:
        return Risk.HIGH if _ext(args.get(key, "")) in EXECUTABLE else base
    return fn


def _size(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.0f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


@tool("List the contents of a folder.", taints=True, params={
    "path": "folder, e.g. 'Desktop', 'Downloads', 'Documents/Projects' or a full path",
    "pattern": "optional glob filter like '*.pdf'"}, group="files")
def list_directory(ctx: ToolContext, path: str = "~", pattern: str = "*") -> dict:
    folder = ctx.paths.resolve(path)
    if not folder.is_dir():
        raise ToolError(f"{folder} is not a folder")
    entries = []
    for p in sorted(folder.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower())):
        if not fnmatch.fnmatch(p.name.lower(), pattern.lower()) or p.name.startswith("."):
            continue
        try:
            if p.is_dir():
                entries.append(f"[folder] {p.name}")
            else:
                st = p.stat()
                entries.append(f"{p.name}  ({_size(st.st_size)}, "
                               f"{time.strftime('%Y-%m-%d', time.localtime(st.st_mtime))})")
        except OSError:
            continue
    return {"folder": str(folder), "count": len(entries), "entries": entries[:100]}


@tool("Read a file: text, code, csv, logs, markdown, Word (.docx) or PDF.", taints=True, params={
    "path": "file path", "offset": "character offset to start from for long files"},
    group="files")
def read_file(ctx: ToolContext, path: str, offset: int = 0) -> str:
    p = ctx.paths.resolve(path)
    if not p.is_file():
        raise ToolError(f"{p} is not a file")
    text = extract_text(p)
    limit = max(1000, int(ctx.cfg.get("assistant.tool_result_chars", 4000)) - 400)
    chunk = text[offset: offset + min(limit, TEXT_LIMIT)]
    more = len(text) - (offset + len(chunk))
    suffix = f"\n…[{more} more characters; call again with offset={offset + len(chunk)}]" if more > 0 else ""
    return f"File {p} ({len(text)} chars):\n{chunk}{suffix}"


def extract_text(p: Path) -> str:
    """Text of a plain-text file, a Word document (.docx) or a PDF."""
    suffix = p.suffix.lower()
    if suffix == ".docx":
        try:
            import docx
        except ImportError:
            raise ToolError("reading Word files needs python-docx (pip install python-docx)")
        d = docx.Document(str(p))
        parts = [para.text for para in d.paragraphs]
        for table in d.tables:
            for row in table.rows:
                parts.append(" | ".join(cell.text for cell in row.cells))
        return "\n".join(parts)
    if suffix == ".pdf":
        try:
            from pypdf import PdfReader
        except ImportError:
            raise ToolError("reading PDFs needs pypdf (pip install pypdf)")
        reader = PdfReader(str(p))
        return "\n\n".join((page.extract_text() or "") for page in reader.pages[:200])
    with open(p, "rb") as fh:
        head = fh.read(4096)
    if b"\0" in head:
        raise ToolError(f"{p.name} is a binary file; I can read text, Word (.docx) and PDF files")
    return p.read_text(encoding="utf-8", errors="replace")


def _write_risk(args: dict) -> Risk:
    if _ext(args.get("path", "")) in EXECUTABLE:
        return Risk.HIGH  # writing scripts/shortcuts is how malware persists
    mode = args.get("mode", "create")
    return Risk.LOW if mode == "create" else Risk.MEDIUM


@tool("Write text to a file. mode=create (new file only), overwrite or append.",
      risk=Risk.LOW, risk_fn=_write_risk, params={
          "path": "file path, e.g. 'Desktop/todo.txt'", "content": "text to write",
          "mode": "create | overwrite | append"}, group="files",
      describe=lambda a: f"{a.get('mode', 'create').title()} file {a.get('path')} "
                         f"({len(a.get('content', ''))} chars)")
def write_file(ctx: ToolContext, path: str, content: str, mode: str = "create") -> str:
    suffix = Path(str(path)).suffix.lower()
    if suffix == ".docx":
        if mode != "create":
            raise ToolError("existing Word documents can't be edited as text; create a new .docx")
        from .automation import create_document
        return create_document(ctx, path, content)
    if suffix in (".pdf", ".xlsx", ".xls", ".pptx", ".doc"):
        raise ToolError(f"{suffix} files can't be written as plain text; use create_document for .docx/.md/.txt")
    p = ctx.paths.resolve(path, write=True)
    mode = mode.lower()
    if mode not in ("create", "overwrite", "append"):
        raise ToolError("mode must be create, overwrite or append")
    if mode == "create" and p.exists():
        raise ToolError(f"{p} already exists; use mode='overwrite' or 'append' if intended")
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "a" if mode == "append" else "w", encoding="utf-8", newline="") as fh:
        fh.write(content)
    return f"{'Appended to' if mode == 'append' else 'Wrote'} {p} ({len(content)} chars)."


@tool("Create a folder (and any missing parents).", risk=Risk.LOW,
      params={"path": "folder to create"}, group="files")
def create_folder(ctx: ToolContext, path: str) -> str:
    p = ctx.paths.resolve(path, write=True)
    p.mkdir(parents=True, exist_ok=True)
    return f"Folder ready: {p}"


@tool("Find files by name under a folder (recursive). Use wildcards like '*.pdf' or '*invoice*'.",
      taints=True, params={"pattern": "file name pattern", "folder": "where to search (default: home)",
              "max_results": "limit"}, group="files")
def find_files(ctx: ToolContext, pattern: str, folder: str = "~", max_results: int = 25) -> dict:
    root = ctx.paths.resolve(folder)
    if not any(ch in pattern for ch in "*?["):
        pattern = f"*{pattern}*"
    pat = pattern.lower()
    hits: list[str] = []
    deadline = time.monotonic() + 12
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS and not d.startswith(".")
                       and not _is_link(Path(dirpath) / d)]
        for name in filenames:
            if fnmatch.fnmatch(name.lower(), pat):
                full = Path(dirpath) / name
                try:
                    _check_real(ctx, full)
                except PermissionError:
                    continue
                hits.append(str(full))
                if len(hits) >= max_results:
                    return {"matches": hits, "truncated": True}
        if time.monotonic() > deadline:
            return {"matches": hits, "truncated": True, "note": "search time limit reached"}
    return {"matches": hits, "truncated": False}


@tool("Search inside text files of a folder for a word or phrase.", taints=True, params={
    "text": "text to look for (case-insensitive)", "folder": "folder to search",
    "file_pattern": "which files, e.g. '*.py' or '*.txt'"}, group="files")
def search_in_files(ctx: ToolContext, text: str, folder: str = "Documents",
                    file_pattern: str = "*") -> dict:
    root = ctx.paths.resolve(folder)
    needle = text.lower()
    results = []
    deadline = time.monotonic() + 15
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS and not d.startswith(".")
                       and not _is_link(Path(dirpath) / d)]
        for name in filenames:
            if not fnmatch.fnmatch(name.lower(), file_pattern.lower()):
                continue
            full = Path(dirpath) / name
            try:
                _check_real(ctx, full)
                if full.stat().st_size > 2_000_000:
                    continue
                with open(full, encoding="utf-8", errors="ignore") as fh:
                    for lineno, line in enumerate(fh, 1):
                        if needle in line.lower():
                            results.append(f"{full}:{lineno}: {line.strip()[:160]}")
                            break
            except (OSError, PermissionError):
                continue
            if len(results) >= 30 or time.monotonic() > deadline:
                return {"matches": results, "truncated": True}
    return {"matches": results, "truncated": False}


@tool("Show size and dates for a file or folder.", params={"path": "file or folder"},
      group="files")
def file_info(ctx: ToolContext, path: str) -> dict:
    p = ctx.paths.resolve(path)
    st = p.stat()
    info = {"path": str(p), "type": "folder" if p.is_dir() else "file",
            "modified": time.strftime("%Y-%m-%d %H:%M", time.localtime(st.st_mtime)),
            "created": time.strftime("%Y-%m-%d %H:%M", time.localtime(st.st_ctime))}
    if p.is_file():
        info["size"] = _size(st.st_size)
    return info


@tool("Move or rename a file or folder.", risk=Risk.MEDIUM, risk_fn=_dest_risk("destination", Risk.MEDIUM),
      params={
    "source": "existing path", "destination": "new path or target folder"}, group="files",
      describe=lambda a: f"Move {a.get('source')} → {a.get('destination')}")
def move_path(ctx: ToolContext, source: str, destination: str) -> str:
    src = ctx.paths.resolve(source, write=True)
    dst = ctx.paths.resolve(destination, write=True)
    if not src.exists():
        raise ToolError(f"{src} does not exist")
    if dst.is_dir():
        dst = dst / src.name
    if dst.exists():
        raise ToolError(f"{dst} already exists")
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(src), str(dst))
    return f"Moved {src} → {dst}"


def _is_link(p: Path) -> bool:
    return p.is_symlink() or _is_junction(p)


def _check_real(ctx: ToolContext, p: Path) -> None:
    """Check a file found while walking a folder, and also where it really is, so a link
    inside an allowed folder can't lead into a protected one."""
    if _is_link(p):
        raise PermissionError(f"{p} is a link")
    ctx.paths.check(p)
    ctx.paths.check(p.resolve())


def _is_junction(p: Path) -> bool:
    """Windows junctions are links that is_symlink() doesn't report."""
    if hasattr(os.path, "isjunction"):
        return os.path.isjunction(p)
    try:   # mount point (junction) or symlink; not OneDrive's cloud placeholders
        return getattr(os.lstat(p), "st_reparse_tag", 0) in (0xA0000003, 0xA000000C)
    except OSError:
        return False


@tool("Copy a file or folder.", risk=Risk.LOW, risk_fn=_dest_risk("destination", Risk.LOW), params={
    "source": "existing path", "destination": "new path or target folder"}, group="files",
      describe=lambda a: f"Copy {a.get('source')} → {a.get('destination')}")
def copy_path(ctx: ToolContext, source: str, destination: str) -> str:
    src = ctx.paths.resolve(source)
    dst = ctx.paths.resolve(destination, write=True)
    if dst.is_dir():
        dst = dst / src.name
    if dst.exists():
        raise ToolError(f"{dst} already exists")
    if src.is_dir():
        # Check everything inside first: copying a folder must not lift protected files
        # (keys, CYBERIANT's token/config, browser profiles) out to a readable place.
        for dirpath, dirnames, filenames in os.walk(src):
            for name in dirnames + filenames:
                p = Path(dirpath) / name
                if p.is_symlink() or _is_junction(p):
                    raise ToolError(f"not copied: {p} is a link; copy its target folder directly")
                try:
                    ctx.paths.check(p)
                    ctx.paths.check(p.resolve())
                except PermissionError as exc:
                    raise ToolError(f"not copied: {exc}") from None
        shutil.copytree(src, dst, symlinks=True)
    else:
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
    return f"Copied {src} → {dst}"


@tool("Delete a file or folder by moving it to the Recycle Bin (recoverable).", risk=Risk.HIGH,
      params={"path": "file or folder to delete"}, group="files",
      describe=lambda a: f"Move {a.get('path')} to the Recycle Bin")
def delete_path(ctx: ToolContext, path: str) -> str:
    p = ctx.paths.resolve(path, write=True)
    if not p.exists():
        raise ToolError(f"{p} does not exist")
    for root in ctx.paths.allowed:
        if p == root:
            raise ToolError("refusing to delete an entire allowed root folder")
    plat.impl.recycle(p)
    return f"Moved {p} to the Recycle Bin."


def _open_risk(args: dict) -> Risk:
    ext = _ext(args.get("path", ""))
    return Risk.LOW if (not ext or ext in SAFE_TO_OPEN) else Risk.MEDIUM


@tool("Open a file or folder with its default application (e.g. a PDF, a photo, a folder).",
      risk=Risk.LOW, risk_fn=_open_risk, taint_ok=True, params={"path": "file or folder"}, group="files",
      describe=lambda a: f"Open {a.get('path')}")
def open_path(ctx: ToolContext, path: str) -> str:
    p = ctx.paths.resolve(path)
    if not p.exists():
        raise ToolError(f"{p} does not exist")
    if p.suffix.lower() in EXECUTABLE:
        raise ToolError("opening executables/scripts is blocked; use run_command if intended")
    plat.impl.start_file(str(p))
    return f"Opened {p}."
