"""Backup and restore of the whole brain (~/.cyberiant) as a single zip.

The SQLite WAL is checkpointed before backup so the .db file is self-consistent.
Restore overwrites the current brain, so the CLI gates it behind --yes.
"""
from __future__ import annotations

import zipfile
from datetime import datetime, timezone
from pathlib import Path

from .paths import BACKUPS_DIR, HOME


def _checkpoint() -> None:
    try:
        from . import db
        conn = db.connect()
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        conn.close()
    except Exception:
        pass


def create_backup() -> Path:
    BACKUPS_DIR.mkdir(parents=True, exist_ok=True)
    _checkpoint()
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    out = BACKUPS_DIR / f"cyberiant-backup-{stamp}.zip"
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for p in HOME.rglob("*"):
            if not p.is_file():
                continue
            if BACKUPS_DIR in p.parents:          # don't back up the backups
                continue
            if p.suffix in (".lock", ".db-wal", ".db-shm"):  # transient
                continue
            z.write(p, p.relative_to(HOME))
    return out


def list_backups() -> list[Path]:
    BACKUPS_DIR.mkdir(parents=True, exist_ok=True)
    return sorted(BACKUPS_DIR.glob("cyberiant-backup-*.zip"))


def restore_backup(zip_path: Path) -> dict:
    n = 0
    with zipfile.ZipFile(zip_path) as z:
        for member in z.namelist():
            z.extract(member, HOME)
            n += 1
    return {"restored": n, "home": str(HOME)}
