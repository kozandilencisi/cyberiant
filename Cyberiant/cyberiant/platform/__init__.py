"""OS integration layer. Windows is the primary target; POSIX has fallbacks so
the assistant (and its tests) also run on Linux/macOS."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

IS_WINDOWS = sys.platform == "win32"

if IS_WINDOWS:  # pragma: no cover - exercised by `cyberiant selftest` on Windows
    from . import windows as impl
else:
    from . import posix as impl  # type: ignore[no-redef]

_KNOWN = {
    "desktop": "Desktop", "documents": "Documents", "docs": "Documents",
    "my documents": "Documents", "downloads": "Downloads", "download": "Downloads",
    "pictures": "Pictures", "photos": "Pictures", "music": "Music",
    "videos": "Videos", "movies": "Videos", "home": "", "~": "",
}


def known_folder(name: str) -> Path | None:
    key = (name or "").strip().lower().rstrip(":\\/")
    if key not in _KNOWN:
        return None
    if _KNOWN[key] == "":
        return Path.home()
    path = impl.known_folder(_KNOWN[key])
    return path or Path.home() / _KNOWN[key]


def run_hidden(args: list[str], *, timeout: float = 30, input_text: str | None = None,
               cwd: str | None = None, env: dict | None = None) -> subprocess.CompletedProcess:
    """Run a process without flashing a console window on Windows."""
    kwargs: dict = {}
    if IS_WINDOWS:
        kwargs["creationflags"] = 0x08000000  # CREATE_NO_WINDOW
    if env:
        kwargs["env"] = {**os.environ, **env}
    return subprocess.run(args, input=input_text, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=timeout, cwd=cwd, **kwargs)


def powershell(script: str, *, timeout: float = 30, input_text: str | None = None,
               env: dict | None = None) -> subprocess.CompletedProcess:
    """Run a constant PowerShell script. Pass any data through ``env`` (read in the script as
    $env:NAME) or ``input_text``; never format data into ``script`` (quote-injection risk)."""
    exe = shutil.which("powershell") or shutil.which("pwsh") or "powershell"
    # Windows PowerShell otherwise talks in the console code page (e.g. cp857 on Turkish
    # Windows), which garbles names like "Hesap Makinesi"/"Ayarlar" with ş, ğ, ı.
    utf8 = ("[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; "
            "[Console]::InputEncoding=[System.Text.Encoding]::UTF8; "
            "$OutputEncoding=[System.Text.Encoding]::UTF8; ")
    return run_hidden([exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                       "-Command", utf8 + script], timeout=timeout, input_text=input_text, env=env)


def find_executable(name: str, extra_dirs: list[Path] | None = None) -> str | None:
    """Find an installed program. Known absolute install folders win; a PATH hit is only
    accepted if it is absolute and not in the current folder (Windows searches the
    current folder first, so a planted ollama.bat/.com there must never be run)."""
    for d in extra_dirs or []:
        if not d.is_absolute():
            continue
        for candidate in (d / f"{name}.exe", d / name, d / f"{name}.cmd", d / f"{name}.bat"):
            if candidate.is_file():
                return str(candidate)
    found = shutil.which(name)
    if found:
        p = Path(found)
        if p.is_absolute() and p.parent.resolve() != Path.cwd().resolve():
            return found
    return None


def home_tool_dirs() -> list[Path]:
    """Common install folders for CLI tools such as opencode and hermes."""
    home = Path.home()
    dirs = [home / ".local" / "bin", home / ".opencode" / "bin", home / "bin",
            home / ".hermes" / "bin", home / ".bun" / "bin", home / ".npm-global" / "bin"]
    local = os.environ.get("LOCALAPPDATA")
    appdata = os.environ.get("APPDATA")
    if local:
        dirs += [Path(local) / "hermes" / "bin", Path(local) / "hermes" / "venv" / "Scripts",
                 Path(local) / "Programs" / "opencode", Path(local) / "opencode" / "bin",
                 Path(local) / "Microsoft" / "WinGet" / "Links"]
    if appdata:
        dirs += [Path(appdata) / "npm"]
    return dirs
