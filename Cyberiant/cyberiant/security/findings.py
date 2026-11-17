"""The normalized finding model and its store.

Every scanner, whichever external tool it wraps, turns its output into `Finding`
objects, so the AI triage, the dashboard and the reports all speak one language.
Findings are kept in ~/.cyberiant/security.db, deduplicated by a stable fingerprint, so
re-running a scan updates existing findings (last_seen, status) instead of piling up.
"""
from __future__ import annotations

import enum
import hashlib
import json
import sqlite3
import threading
import time
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


class Severity(enum.IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: Any) -> Severity:
        if isinstance(value, Severity):
            return value
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return cls.from_cvss(float(value))
        s = str(value or "").strip().lower()
        table = {"info": cls.INFO, "informational": cls.INFO, "none": cls.INFO, "unknown": cls.INFO,
                 "note": cls.INFO, "low": cls.LOW, "minor": cls.LOW, "warning": cls.MEDIUM,
                 "medium": cls.MEDIUM, "moderate": cls.MEDIUM, "high": cls.HIGH, "error": cls.HIGH,
                 "important": cls.HIGH, "critical": cls.CRITICAL, "crit": cls.CRITICAL}
        return table.get(s, cls.INFO)

    @classmethod
    def from_cvss(cls, score: float) -> Severity:
        if score >= 9.0:
            return cls.CRITICAL
        if score >= 7.0:
            return cls.HIGH
        if score >= 4.0:
            return cls.MEDIUM
        if score > 0.0:
            return cls.LOW
        return cls.INFO

    @property
    def label(self) -> str:
        return self.name.capitalize()


# A finding's status as a person triages it.
STATUSES = ("open", "confirmed", "false_positive", "fixed", "accepted_risk")


@dataclass
class Finding:
    title: str
    scanner: str                       # which tool/engine produced it (e.g. "secrets", "osv", "semgrep")
    severity: Severity = Severity.INFO
    target: str = ""                   # the authorized target this belongs to (path, host, repo)
    category: str = ""                 # short class, e.g. "dependency", "secret", "sast", "tls"
    location: str = ""                 # file:line, URL, package@version — where it is
    description: str = ""
    recommendation: str = ""
    cve: list[str] = field(default_factory=list)
    cwe: list[str] = field(default_factory=list)
    attack: list[str] = field(default_factory=list)   # MITRE ATT&CK technique IDs
    cvss: float | None = None
    epss: float | None = None          # probability of exploitation in the wild (0..1)
    kev: bool = False                  # on CISA's Known Exploited Vulnerabilities list
    references: list[str] = field(default_factory=list)
    evidence: str = ""                 # the exact matched text/line (redacted for secrets)
    status: str = "open"
    confidence: str = "medium"         # low | medium | high (set by scanner / AI triage)
    ai_note: str = ""                  # the AI brain's correlation / false-positive note
    raw: dict = field(default_factory=dict)   # the original tool record, for evidence
    first_seen: float = 0.0
    last_seen: float = 0.0

    def __post_init__(self) -> None:
        self.severity = Severity.parse(self.severity)
        if self.cvss is not None and self.severity == Severity.INFO:
            self.severity = Severity.from_cvss(self.cvss)

    def fingerprint(self) -> str:
        """Stable identity: same weakness in the same place => same fingerprint."""
        key = "\x1f".join([self.scanner, self.target, self.category, self.location,
                           self.title, ",".join(sorted(self.cve))]).lower()
        return hashlib.sha256(key.encode("utf-8", "replace")).hexdigest()[:16]

    def risk_score(self) -> float:
        """0..100, blending severity, exploit probability (EPSS) and known exploitation (KEV).
        Used only to rank a list for human attention — never to claim certainty."""
        base = {Severity.INFO: 2, Severity.LOW: 20, Severity.MEDIUM: 45,
                Severity.HIGH: 72, Severity.CRITICAL: 90}[self.severity]
        if self.kev:
            base = max(base, 95)
        if self.epss is not None:
            base = min(100.0, base + self.epss * 10.0)
        if self.confidence == "low":
            base *= 0.8
        return round(base, 1)

    def to_row(self) -> dict:
        d = asdict(self)
        d["severity"] = int(self.severity)
        for k in ("cve", "cwe", "attack", "references"):
            d[k] = json.dumps(d[k])
        d["raw"] = json.dumps(d["raw"], default=str)[:20000]
        d["fingerprint"] = self.fingerprint()
        return d

    @classmethod
    def from_row(cls, row: sqlite3.Row | dict) -> Finding:
        d = dict(row)
        d.pop("fingerprint", None)
        d["severity"] = Severity(int(d["severity"]))
        for k in ("cve", "cwe", "attack", "references"):
            d[k] = json.loads(d.get(k) or "[]")
        d["raw"] = json.loads(d.get("raw") or "{}")
        return cls(**{k: v for k, v in d.items() if k in cls.__dataclass_fields__})


_SCHEMA = """
CREATE TABLE IF NOT EXISTS findings(
    fingerprint TEXT PRIMARY KEY,
    title TEXT, scanner TEXT, severity INTEGER, target TEXT, category TEXT,
    location TEXT, description TEXT, recommendation TEXT,
    cve TEXT, cwe TEXT, attack TEXT, cvss REAL, epss REAL, kev INTEGER,
    references_ TEXT, evidence TEXT, status TEXT, confidence TEXT, ai_note TEXT,
    raw TEXT, first_seen REAL, last_seen REAL, scan_id TEXT
);
CREATE INDEX IF NOT EXISTS idx_findings_target ON findings(target);
CREATE INDEX IF NOT EXISTS idx_findings_sev ON findings(severity);
CREATE TABLE IF NOT EXISTS scans(
    scan_id TEXT PRIMARY KEY, kind TEXT, target TEXT, started REAL, finished REAL,
    tool TEXT, summary TEXT
);
"""


class FindingStore:
    """Thread-safe store for findings and scan records in ~/.cyberiant/security.db."""

    def __init__(self, db_path: Path | str):
        self.db_path = str(db_path)
        self._lock = threading.Lock()
        self.conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")      # background service + CLI share this DB
        self.conn.execute("PRAGMA busy_timeout=30000")
        self.conn.executescript(_SCHEMA)
        self.conn.commit()

    # `references` is reserved-ish; stored in column references_.
    @staticmethod
    def _to_db(row: dict) -> dict:
        row = dict(row)
        row["references_"] = row.pop("references")
        row["kev"] = 1 if row["kev"] else 0
        return row

    def upsert(self, findings: Iterable[Finding], scan_id: str = "") -> int:
        now = time.time()
        rows = []
        for f in findings:
            if not f.first_seen:
                f.first_seen = now
            f.last_seen = now
            r = self._to_db(f.to_row())
            r["scan_id"] = scan_id
            rows.append(r)
        if not rows:
            return 0
        cols = [c for c in rows[0] if c != "first_seen"]
        with self._lock:
            for r in rows:
                # Keep the earliest first_seen and any human-set status on re-scan.
                self.conn.execute(
                    f"INSERT INTO findings (fingerprint, first_seen, {', '.join(cols)}) "
                    f"VALUES (:fingerprint, :first_seen, {', '.join(':' + c for c in cols)}) "
                    f"ON CONFLICT(fingerprint) DO UPDATE SET "
                    f"{', '.join(f'{c}=excluded.{c}' for c in cols if c not in ('status', 'ai_note'))}, "
                    f"status=CASE WHEN findings.status IN ('false_positive','fixed','accepted_risk','confirmed') "
                    f"THEN findings.status ELSE excluded.status END", r)
            self.conn.commit()
        return len(rows)

    def record_scan(self, scan_id: str, kind: str, target: str, started: float,
                    finished: float, tool: str, summary: str) -> None:
        with self._lock:
            self.conn.execute("INSERT OR REPLACE INTO scans VALUES (?,?,?,?,?,?,?)",
                              (scan_id, kind, target, started, finished, tool, summary))
            self.conn.commit()

    def list(self, target: str | None = None, min_severity: Severity = Severity.INFO,
             status: str | None = None, limit: int = 500) -> list[Finding]:
        q = "SELECT * FROM findings WHERE severity >= ?"
        args: list[Any] = [int(min_severity)]
        if target:
            q += " AND target = ?"
            args.append(target)
        if status:
            q += " AND status = ?"
            args.append(status)
        q += " ORDER BY severity DESC, kev DESC, epss DESC NULLS LAST, last_seen DESC LIMIT ?"
        args.append(limit)
        with self._lock:
            rows = self.conn.execute(q, args).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["references"] = d.pop("references_")
            out.append(Finding.from_row(d))
        return out

    def get(self, fingerprint: str) -> Finding | None:
        with self._lock:
            row = self.conn.execute("SELECT * FROM findings WHERE fingerprint=?", (fingerprint,)).fetchone()
        if not row:
            return None
        d = dict(row)
        d["references"] = d.pop("references_")
        return Finding.from_row(d)

    def set_status(self, fingerprint: str, status: str) -> bool:
        if status not in STATUSES:
            raise ValueError(f"status must be one of {STATUSES}")
        with self._lock:
            cur = self.conn.execute("UPDATE findings SET status=? WHERE fingerprint=?",
                                    (status, fingerprint))
            self.conn.commit()
            return cur.rowcount > 0

    def set_triage(self, fingerprint: str, ai_note: str = "", confidence: str = "",
                   status: str = "") -> bool:
        sets, args = [], []
        if ai_note:
            sets.append("ai_note=?")
            args.append(ai_note[:2000])
        if confidence:
            sets.append("confidence=?")
            args.append(confidence)
        if status and status in STATUSES:
            sets.append("status=?")
            args.append(status)
        if not sets:
            return False
        args.append(fingerprint)
        with self._lock:
            cur = self.conn.execute(f"UPDATE findings SET {', '.join(sets)} WHERE fingerprint=?", args)
            self.conn.commit()
            return cur.rowcount > 0

    def stats(self, target: str | None = None) -> dict:
        q = "SELECT severity, COUNT(*) n FROM findings WHERE status NOT IN ('fixed','false_positive')"
        args: list[Any] = []
        if target:
            q += " AND target=?"
            args.append(target)
        q += " GROUP BY severity"
        with self._lock:
            rows = self.conn.execute(q, args).fetchall()
            kev = self.conn.execute(
                "SELECT COUNT(*) FROM findings WHERE kev=1 AND status NOT IN ('fixed','false_positive')"
                + (" AND target=?" if target else ""), args).fetchone()[0]
        counts = {s.label: 0 for s in Severity}
        total = 0
        for r in rows:
            counts[Severity(r["severity"]).label] = r["n"]
            total += r["n"]
        return {"by_severity": counts, "total": total, "kev": kev}

    def close(self) -> None:
        with self._lock:
            self.conn.close()
