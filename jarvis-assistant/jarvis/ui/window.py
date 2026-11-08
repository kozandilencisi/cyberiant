"""Open the 3D interface as a chromeless desktop window.

Uses Microsoft Edge's (or Chrome's) "app" mode with a separate, empty profile, so
it looks like a native window, needs no extra install, and never touches your
normal browser profile. Falls back to the default browser.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import webbrowser
from pathlib import Path


def _candidates() -> list[str]:
    if sys.platform == "win32":
        roots = [os.environ.get(k, "") for k in ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA")]
        paths = []
        for root in filter(None, roots):
            paths += [Path(root) / "Microsoft" / "Edge" / "Application" / "msedge.exe",
                      Path(root) / "Google" / "Chrome" / "Application" / "chrome.exe"]
        return [str(p) for p in paths if p.exists()]
    found = []
    for name in ("microsoft-edge", "google-chrome", "chromium", "chromium-browser"):
        exe = shutil.which(name)
        if exe:
            found.append(exe)
    return found


def open_window(url: str, profile_dir: Path, width: int = 1100, height: int = 820,
                log=print) -> subprocess.Popen | None:
    for exe in _candidates():
        try:
            profile_dir.mkdir(parents=True, exist_ok=True)
            args = [exe, f"--app={url}", f"--user-data-dir={profile_dir}",
                    f"--window-size={width},{height}", "--no-first-run", "--no-default-browser-check",
                    "--disable-features=Translate,msEdgeSidebarV2", "--autoplay-policy=no-user-gesture-required",
                    # keep this private window quiet: no sync, pings, update or reporting traffic
                    "--disable-background-networking", "--disable-sync", "--no-pings",
                    "--disable-component-update", "--disable-domain-reliability", "--disable-breakpad"]
            flags = 0x08000000 if sys.platform == "win32" else 0  # no console window
            return subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                    creationflags=flags)
        except OSError as exc:
            log(f"[ui] could not start {exe}: {exc}")
    log("[ui] Edge/Chrome not found; opening the interface in your default browser")
    webbrowser.open(url)
    return None
