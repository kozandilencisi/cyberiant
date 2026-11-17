"""Permission and security controls.

* Every tool has a risk level; anything above ``permissions.auto_approve`` needs
  explicit approval (voice "yes", the HUD button, or ``y`` in the terminal).
* Per-tool overrides (allow / ask / deny) live in config.
* After untrusted content (web pages, files, clipboard, screen) enters a turn,
  only read-only (``safe``) tools and a few harmless ones (``taint_ok``: volume,
  media keys, ...) keep running automatically; everything else asks, so injected
  instructions cannot silently act. URLs on hosts that neither the user nor the
  search results mentioned also need approval then (exfiltration guard).
* File access is confined to ``allowed_roots`` minus ``deny_paths`` /
  ``deny_patterns``; CYBERIANT's own folder is read-only to the model so it can
  never rewrite its own permissions.
* Every decision and execution is appended to ``~/.cyberiant/audit.log``.
"""
from __future__ import annotations

import fnmatch
import json
import os
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from .tools.registry import Risk, Tool


@dataclass
class ApprovalRequest:
    tool: str
    summary: str
    risk: Risk
    args: dict


class Approver(Protocol):
    def request(self, req: ApprovalRequest, timeout: float) -> bool: ...


class DenyAllApprover:
    def request(self, req: ApprovalRequest, timeout: float) -> bool:
        return False


class ApproveAllApprover:
    """Only for tests and for tools the user explicitly allowed."""

    def request(self, req: ApprovalRequest, timeout: float) -> bool:
        return True


class AuditLog:
    def __init__(self, path: Path | None):
        self.path = path
        self._lock = threading.Lock()

    def write(self, **entry) -> None:
        if not self.path:
            return
        entry.setdefault("ts", time.strftime("%Y-%m-%dT%H:%M:%S"))
        line = json.dumps(entry, ensure_ascii=False, default=str)
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")


class PathGuard:
    def __init__(self, allowed_roots: list[str], deny_paths: list[str],
                 deny_patterns: list[str], readonly_roots: list[Path] | None = None,
                 known_folder=None, private: tuple[Path, list[Path]] | None = None):
        self.known_folder = known_folder
        self.private = (Path(private[0]).expanduser().resolve(),
                        [Path(p).expanduser().resolve() for p in private[1]]) if private else None
        self.allowed = [self._expand(p) for p in allowed_roots]
        self.denied = [self._expand(p) for p in deny_paths]
        self.patterns = [p.lower() for p in deny_patterns]
        self.readonly = [Path(p).expanduser().resolve() for p in (readonly_roots or [])]

    @staticmethod
    def _expand(raw: str) -> Path:
        return Path(os.path.expandvars(os.path.expanduser(raw))).resolve()

    def resolve(self, raw: str, *, write: bool = False) -> Path:
        if not raw or not str(raw).strip():
            raise PermissionError("empty path")
        text = str(raw).strip().strip('"').strip("'")
        text = os.path.expandvars(os.path.expanduser(text))
        path = Path(text)
        if not path.is_absolute():
            first, *rest = path.parts or ("",)
            base = self.known_folder(first) if self.known_folder else None
            path = (base / Path(*rest)) if base and rest else (base or Path.home() / path)
        path = path.resolve()
        self.check(path, write=write)
        return path

    def check(self, path: Path, *, write: bool = False) -> None:
        if not any(_is_within(path, root) for root in self.allowed):
            roots = ", ".join(str(r) for r in self.allowed)
            raise PermissionError(f"{path} is outside the folders CYBERIANT may use ({roots})")
        for d in self.denied:
            if _is_within(path, d):
                raise PermissionError(f"{path} is a protected location")
        if self.private and _is_within(path, self.private[0]) and \
                not any(_is_within(path, ok) for ok in self.private[1]):
            raise PermissionError(f"{path} is in CYBERIANT's private folder")
        for part in path.parts[-3:]:
            if any(fnmatch.fnmatch(part.lower(), pat) for pat in self.patterns):
                raise PermissionError(f"{path.name} looks like a secret/credential file; access blocked")
        if write and any(_is_within(path, r) for r in self.readonly):
            raise PermissionError(f"{path} is CYBERIANT's own data and is read-only to the assistant")


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


class PermissionPolicy:
    def __init__(self, auto_approve: str = "low", overrides: dict | None = None,
                 approver: Approver | None = None, timeout: float = 60,
                 audit: AuditLog | None = None):
        self.auto_level = Risk.parse(auto_approve) if auto_approve != "none" else Risk.SAFE
        if self.auto_level >= Risk.HIGH:
            self.auto_level = Risk.MEDIUM  # high-risk actions always ask
        self.overrides = {k: str(v).lower() for k, v in (overrides or {}).items()}
        self.approver: Approver = approver or DenyAllApprover()
        self.timeout = timeout
        self.audit = audit or AuditLog(None)

    def decide(self, t: Tool, args: dict, *, tainted: bool = False,
               floor: Risk = Risk.SAFE) -> tuple[str, Risk]:
        risk = max(t.effective_risk(args), floor)
        override = self.overrides.get(t.name)
        if override == "deny":
            return "deny", risk
        if override == "allow" and not (tainted and risk >= Risk.MEDIUM):
            return "allow", risk   # your explicit choice; still never after untrusted input
        if tainted:
            level = min(self.auto_level, Risk.LOW) if t.taint_ok else Risk.SAFE
        else:
            level = self.auto_level
        if override in ("ask", "allow"):
            return "ask", risk
        if risk <= level:
            return "allow", risk
        return "ask", risk

    def authorize(self, t: Tool, args: dict, *, tainted: bool = False,
                  floor: Risk = Risk.SAFE) -> tuple[bool, str]:
        decision, risk = self.decide(t, args, tainted=tainted, floor=floor)
        summary = t.summary(args)
        if decision == "deny":
            self.audit.write(event="denied_by_policy", tool=t.name, args=args, risk=risk.name)
            return False, "This action is disabled in CYBERIANT's permission settings."
        if decision == "allow":
            return True, ""
        ok = False
        try:
            ok = bool(self.approver.request(ApprovalRequest(t.name, summary, risk, args), self.timeout))
        except Exception:
            ok = False
        self.audit.write(event="approval", tool=t.name, args=args, risk=risk.name, approved=ok,
                         summary=summary)
        if not ok:
            return False, "The user did not approve this action. Do not retry it; ask what they want instead."
        return True, ""
