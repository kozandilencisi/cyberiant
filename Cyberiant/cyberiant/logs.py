"""Rotating application log at ~/.cyberiant/logs/cyberiant.log (errors with tracebacks,
start-up details, what was heard). Tool executions are in audit.log."""
from __future__ import annotations

import logging
import re
from logging.handlers import RotatingFileHandler
from pathlib import Path

log = logging.getLogger("cyberiant")
_SECRET = re.compile(r"(nvapi-[A-Za-z0-9_\-]{8,}|sk-[A-Za-z0-9_\-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}"
                     r"|AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9._\-]{12,})")


class _Redact(logging.Filter):
    """Defence in depth: never write anything that looks like an API key."""

    def filter(self, record: logging.LogRecord) -> bool:
        msg = record.getMessage()
        if _SECRET.search(msg):
            record.msg, record.args = _SECRET.sub("[redacted]", msg), ()
        if record.exc_info and not record.exc_text:
            record.exc_text = logging.Formatter().formatException(record.exc_info)
        if record.exc_text:
            record.exc_text = _SECRET.sub("[redacted]", record.exc_text)
        return True


def setup_logging(home: Path, level: int = logging.INFO) -> Path:
    folder = home / "logs"
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / "cyberiant.log"
    for h in list(log.handlers):
        if isinstance(h, RotatingFileHandler) and Path(h.baseFilename) != path.resolve():
            log.removeHandler(h)          # pointed at another CYBERIANT home: switch to this one
            h.close()
    if not any(isinstance(h, RotatingFileHandler) for h in log.handlers):
        handler = RotatingFileHandler(path, maxBytes=2_000_000, backupCount=3, encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(threadName)s: %(message)s"))
        handler.addFilter(_Redact())
        log.addHandler(handler)
        log.setLevel(level)
        log.propagate = False
    return path
