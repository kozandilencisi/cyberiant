# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for JARVIS — the local cybersecurity AI workstation.

Builds a **onedir** application: a folder `JARVIS_CYBERSECURITY/` containing `JARVIS.exe` and an
`_internal/` folder with the Python runtime, the `jarvis` package and all bundled data. onedir is
deliberate — it starts fast, never extracts to a temp folder on launch (which is slow and trips
antivirus), and keeps data beside the exe.

Build (from the repo's `jarvis-assistant/` folder, inside the build venv):

    pyinstaller packaging/jarvis.spec --noconfirm

Output: `dist/JARVIS_CYBERSECURITY/JARVIS.exe`. The same spec produces a Linux binary on Linux
(used to verify data-bundling and frozen-path logic) and `JARVIS.exe` on Windows.

User data (config, memory, knowledge DB, trained models, logs) lives in `%USERPROFILE%\\.jarvis\\`
and is NOT part of this bundle, so application upgrades never touch it.
"""
import os
import sys
from pathlib import Path

from PyInstaller.utils.hooks import collect_submodules, collect_data_files

SPEC_DIR = Path(SPECPATH).resolve()            # noqa: F821  (SPECPATH injected by PyInstaller)
ROOT = SPEC_DIR.parent                         # the jarvis-assistant/ folder
REPO_ROOT = ROOT.parent                        # the git repo root (holds .claude/)

# ------------------------------------------------------------------ bundled data
# Each tuple is (source on disk, destination path inside the bundle). The destinations mirror
# the package layout so the existing `Path(__file__)`-relative lookups keep working when frozen
# (PyInstaller points __file__ at these notional paths under the bundle root).
datas = []

def _add(src: Path, dest: str):
    if src.exists():
        datas.append((str(src), dest))

_add(ROOT / "jarvis" / "security" / "data" / "knowledge", "jarvis/security/data/knowledge")
_add(ROOT / "jarvis" / "ui" / "hud.html", "jarvis/ui")
_add(ROOT / "jarvis" / "ui" / "lite.html", "jarvis/ui")
_add(ROOT / "jarvis" / "ui" / "static", "jarvis/ui/static")
_add(ROOT / "plugins", "plugins")
_add(ROOT / "VERSION", ".")
_add(ROOT / "README.md", ".")

# The curated security-skill references (burp-suite, bug-bounty methodology, threat-modelling,
# ...). They live at the repo root's .claude/skills and are seeded as trusted knowledge. Bundled
# so the packaged app has the same reference library; skipped cleanly if the folder is absent.
SECURITY_SKILLS = (
    "burp-suite", "bug-bounty-methodology", "stride-analysis-patterns",
    "attack-tree-construction", "threat-mitigation-mapping",
    "security-requirement-extraction", "sast-configuration",
)
for skill in SECURITY_SKILLS:
    _add(REPO_ROOT / ".claude" / "skills" / skill, f".claude/skills/{skill}")

# python-docx ships a default template that must travel with it.
try:
    datas += collect_data_files("docx")
except Exception:
    pass

# ------------------------------------------------------------------ imports
# Collect every jarvis submodule: many are imported lazily (inside functions) or via the tool
# registry / plugin loader, which static analysis can miss.
hiddenimports = collect_submodules("jarvis") + [
    "psutil", "docx", "pypdf", "sqlite3", "ctypes", "xml.sax.saxutils",
]

# Keep the bundle lean: exclude heavy GUI/plotting/test stacks that are never used at runtime.
excludes = [
    "tkinter", "matplotlib", "PyQt5", "PyQt6", "PySide2", "PySide6", "wx",
    "pytest", "_pytest", "IPython", "notebook", "pandas", "scipy",
]

ICON = SPEC_DIR / "JARVIS.ico"
VERSION_INFO = SPEC_DIR / "version_info.txt"

block_cipher = None

a = Analysis(
    [str(SPEC_DIR / "jarvis_entry.py")],
    pathex=[str(ROOT)],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=excludes,
    noarchive=False,
    cipher=block_cipher,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="JARVIS",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,                      # the terminal IS the interface
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=str(ICON) if ICON.exists() else None,
    # The version resource is a Windows PE feature; applied only on a Windows build.
    version=str(VERSION_INFO) if (VERSION_INFO.exists() and sys.platform == "win32") else None,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="JARVIS_CYBERSECURITY",       # the single application folder
)
