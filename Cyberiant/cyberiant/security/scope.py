"""Authorized-scope gate.

Nothing in this platform scans a target until it is in scope: a path you own, or a
host/domain you are explicitly authorized to test. This operationalizes the one rule the
bug-bounty and pentest skills already state — only targets you own or that are in an
authorized program's scope — so a scan can't be pointed somewhere it shouldn't be, by
accident or by injected text.

Scope is stored in ~/.cyberiant/security-scope.json (owner-only) with, for each entry, who
authorized it and a note, so reports can show the authorization basis. There is no
wildcard target: "*", bare TLDs and IP ranges are refused, so mass scanning is not possible.
"""
from __future__ import annotations

import ipaddress
import json
import re
import time
from dataclasses import asdict, dataclass
from pathlib import Path

from ..ui.remote import write_secret  # owner-only, atomic writer

_HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
# Public hosts whose owners have NOT authorized blanket scanning: never allow as scope.
_FORBIDDEN_HOSTS = {"localhost"}
_FORBIDDEN_SUFFIXES = (".gov", ".mil", ".gov.uk", ".mil.uk", ".gov.au", ".mil.au", ".gc.ca",
                       ".gov.in", ".gob.mx", ".govt.nz")
# Common multi-label public suffixes: authorizing one of these bare would put an entire
# registrar namespace in scope, so a target must have a label BELOW it (example.co.uk, not co.uk).
_PUBLIC_SUFFIXES = {
    "co.uk", "org.uk", "me.uk", "ltd.uk", "plc.uk", "net.uk", "sch.uk", "ac.uk", "gov.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "id.au", "asn.au",
    "co.nz", "net.nz", "org.nz", "govt.nz", "ac.nz", "co.za", "org.za", "web.za",
    "com.br", "net.br", "org.br", "gov.br", "co.in", "net.in", "org.in", "gov.in", "ac.in",
    "co.jp", "or.jp", "ne.jp", "ac.jp", "go.jp", "com.cn", "net.cn", "org.cn", "gov.cn",
    "com.mx", "gob.mx", "com.sg", "edu.sg", "gov.sg", "com.hk", "org.hk", "co.kr", "or.kr",
    "github.io", "gitlab.io", "pages.dev", "web.app", "firebaseapp.com", "herokuapp.com",
    "netlify.app", "vercel.app", "cloudfront.net", "azurewebsites.net", "appspot.com",
    "s3.amazonaws.com", "blogspot.com", "wordpress.com", "amazonaws.com", "r2.dev",
}


class ScopeError(Exception):
    """Raised when a target is not in the authorized scope."""


@dataclass
class ScopeEntry:
    kind: str               # "path" | "host" | "repo"
    value: str              # normalized path / host / repo
    authorized_by: str      # who gave permission (you, program name, client)
    note: str = ""          # program URL, ticket, rules-of-engagement reference
    added: float = 0.0

    def display(self) -> str:
        who = f" (authorized by {self.authorized_by})" if self.authorized_by else ""
        return f"{self.kind}: {self.value}{who}"


def _norm_host(value: str) -> str:
    v = (value or "").strip().lower().rstrip(".")
    v = re.sub(r"^[a-z]+://", "", v).split("/")[0].split(":")[0]
    return v


class Scope:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.entries: list[ScopeEntry] = []
        self._load()

    def _load(self) -> None:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            self.entries = [ScopeEntry(**{k: e.get(k) for k in ScopeEntry.__dataclass_fields__})
                            for e in data.get("scope", []) if isinstance(e, dict)]
        except (OSError, ValueError, TypeError):
            self.entries = []

    def _save(self) -> None:
        write_secret(self.path, json.dumps({"scope": [asdict(e) for e in self.entries]}, indent=1))

    # -------------------------------------------------------------- authorizing
    def authorize_path(self, raw_path: str, authorized_by: str, note: str = "") -> ScopeEntry:
        p = Path(raw_path).expanduser().resolve()
        if not p.exists():
            raise ScopeError(f"{p} does not exist")
        if p == Path(p.anchor) or p == Path.home():
            raise ScopeError("refusing to authorize a whole drive or your home folder; name a project folder")
        entry = ScopeEntry("path", str(p), authorized_by or "self", note, time.time())
        self._add(entry)
        return entry

    def authorize_host(self, raw_host: str, authorized_by: str, note: str = "") -> ScopeEntry:
        host = _norm_host(raw_host)
        if not authorized_by:
            raise ScopeError("a host needs an authorization source (your name, or the program that authorizes it)")
        try:
            ip = ipaddress.ip_address(host)
            if not (ip.is_private or ip.is_loopback):
                raise ScopeError(f"{host} is a public IP; authorize it by the hostname the program lists, "
                                 "or confirm you own this IP")
            entry = ScopeEntry("host", host, authorized_by, note, time.time())
            self._add(entry)
            return entry
        except ValueError:
            pass
        if not _HOST_RE.match(host) or host in _FORBIDDEN_HOSTS:
            raise ScopeError(f"{host!r} is not a specific hostname")
        if host.count(".") < 1 or host.endswith(_FORBIDDEN_SUFFIXES):
            raise ScopeError(f"{host} is too broad or not permitted for automated scope")
        if host in _PUBLIC_SUFFIXES:
            raise ScopeError(f"{host} is a public suffix (a whole registrar namespace); authorize a "
                             f"specific domain under it, e.g. yoursite.{host}")
        entry = ScopeEntry("host", host, authorized_by, note, time.time())
        self._add(entry)
        return entry

    def _add(self, entry: ScopeEntry) -> None:
        self.entries = [e for e in self.entries if not (e.kind == entry.kind and e.value == entry.value)]
        self.entries.append(entry)
        self._save()

    def remove(self, value: str) -> bool:
        v = value.strip()
        before = len(self.entries)
        self.entries = [e for e in self.entries
                        if e.value != v and e.value != _norm_host(v) and e.value != str(Path(v).expanduser())]
        if len(self.entries) != before:
            self._save()
            return True
        return False

    # -------------------------------------------------------------- checking
    def check_path(self, raw_path: str) -> Path:
        """Return the resolved path if it is within an authorized path, else raise."""
        p = Path(raw_path).expanduser().resolve()
        for e in self.entries:
            if e.kind == "path":
                root = Path(e.value)
                if p == root or root in p.parents:
                    return p
        raise ScopeError(
            f"{p} is not in your authorized scope. Add it first (with your authorization): "
            f"\"authorize the folder {p} for scanning\". Current scope: "
            f"{', '.join(e.value for e in self.entries if e.kind == 'path') or 'empty'}")

    def check_host(self, raw_host: str) -> str:
        host = _norm_host(raw_host)
        for e in self.entries:
            if e.kind == "host" and (host == e.value or host.endswith("." + e.value)):
                return host
        raise ScopeError(
            f"{host} is not in your authorized scope. Authorize it first, citing your permission: "
            f"\"authorize the host {host}, authorized by <program/you>\".")

    def entry_for_host(self, raw_host: str) -> ScopeEntry | None:
        host = _norm_host(raw_host)
        for e in self.entries:
            if e.kind == "host" and (host == e.value or host.endswith("." + e.value)):
                return e
        return None

    def summary(self) -> list[str]:
        return [e.display() for e in self.entries]
