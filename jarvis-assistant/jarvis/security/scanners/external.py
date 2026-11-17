"""Adapters for external code scanners, used when they are installed.

Each adapter runs a real tool against an authorized path and parses its machine output
into Findings. If the tool is not installed, the orchestrator skips it and says so — it
never pretends a scan ran. Parsing is separated from running so the parsers are unit-
tested against each tool's documented JSON, without the binary present.

Covered: semgrep (SAST), bandit (Python SAST), gitleaks (secrets), pip-audit and
osv-scanner and trivy fs (dependencies / IaC / misconfig).
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

from ..findings import Finding, Severity
from .secrets import _RULES, _mask

_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0   # CREATE_NO_WINDOW: no console flash


def _redact(text: str) -> str:
    """Mask anything that looks like a secret in a raw source line before storing it, so an
    external scanner's evidence can't become an unmasked copy of a credential."""
    if not text:
        return text
    for _name, rx, _sev, _cwe in _RULES:
        for m in rx.finditer(text):
            secret = m.groupdict().get("secret") or m.group(0)
            if len(secret) >= 6:
                text = text.replace(secret, _mask(secret))
    return text

TOOLS = ("semgrep", "bandit", "gitleaks", "pip-audit", "osv-scanner", "trivy")


def available() -> dict[str, bool]:
    return {t: shutil.which(t) is not None for t in TOOLS}


def _run(cmd: list[str], cwd: str | None = None, timeout: float = 600) -> tuple[int, str, str]:
    proc = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout,
                          creationflags=_NO_WINDOW)
    return proc.returncode, proc.stdout, proc.stderr


# --------------------------------------------------------------------- semgrep
def parse_semgrep(data: dict, target: str) -> list[Finding]:
    out = []
    for r in data.get("results", []):
        extra = r.get("extra", {})
        meta = extra.get("metadata", {})
        sev = {"ERROR": Severity.HIGH, "WARNING": Severity.MEDIUM, "INFO": Severity.LOW}.get(
            extra.get("severity", "INFO"), Severity.LOW)
        cwe = meta.get("cwe") or []
        if isinstance(cwe, str):
            cwe = [cwe]
        out.append(Finding(
            title=f"{r.get('check_id', 'semgrep').split('.')[-1]}", scanner="semgrep",
            severity=sev, target=target, category="sast",
            location=f"{r.get('path')}:{r.get('start', {}).get('line')}",
            description=extra.get("message", "")[:1500],
            recommendation=(meta.get("fix") or extra.get("fix") or
                            "Review the flagged code against the rule's guidance.")[:800],
            cwe=[c if str(c).startswith("CWE") else f"CWE-{c}" for c in _cwe_ids(cwe)],
            references=meta.get("references", [])[:5],
            attack=_owasp_to_attack(meta.get("owasp", [])),
            evidence=_redact((extra.get("lines") or "")[:400]), confidence="medium",
            raw={"check_id": r.get("check_id")}))
    return out


def _cwe_ids(cwe_list):
    ids = []
    for c in cwe_list:
        import re
        m = re.search(r"CWE-?(\d+)", str(c))
        if m:
            ids.append(m.group(1))
    return ids


def _owasp_to_attack(owasp) -> list[str]:
    return []   # OWASP category text isn't a 1:1 ATT&CK map; left to AI triage.


def run_semgrep(path: str, target: str, timeout: float = 900) -> list[Finding]:
    rc, out, err = _run(["semgrep", "scan", "--config", "auto", "--json", "--quiet", path], timeout=timeout)
    if not out.strip():
        raise RuntimeError(f"semgrep produced no output ({err.strip()[:200]})")
    return parse_semgrep(json.loads(out), target)


# --------------------------------------------------------------------- bandit
def parse_bandit(data: dict, target: str) -> list[Finding]:
    out = []
    for r in data.get("results", []):
        sev = {"HIGH": Severity.HIGH, "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW}.get(
            r.get("issue_severity", "LOW"), Severity.LOW)
        cwe = r.get("issue_cwe", {})
        cwe_id = f"CWE-{cwe.get('id')}" if cwe.get("id") else ""
        out.append(Finding(
            title=r.get("test_name", r.get("test_id", "bandit")), scanner="bandit",
            severity=sev, target=target, category="sast",
            location=f"{r.get('filename')}:{r.get('line_number')}",
            description=r.get("issue_text", "")[:1500],
            recommendation="Review and fix the flagged pattern; see the Bandit rule reference.",
            cwe=[cwe_id] if cwe_id else [], references=[cwe.get("link")] if cwe.get("link") else [],
            evidence=_redact((r.get("code") or "")[:400]),
            confidence=r.get("issue_confidence", "medium").lower(), raw={"test_id": r.get("test_id")}))
    return out


def run_bandit(path: str, target: str, timeout: float = 600) -> list[Finding]:
    rc, out, err = _run(["bandit", "-r", "-f", "json", "-q", path], timeout=timeout)
    if not out.strip():
        raise RuntimeError(f"bandit produced no output ({err.strip()[:200]})")
    return parse_bandit(json.loads(out), target)


# --------------------------------------------------------------------- gitleaks
def parse_gitleaks(data: list, target: str) -> list[Finding]:
    out = []
    for r in data or []:
        out.append(Finding(
            title=f"Secret: {r.get('RuleID', 'gitleaks')}", scanner="gitleaks",
            severity=Severity.HIGH, target=target, category="secret",
            location=f"{r.get('File')}:{r.get('StartLine')}",
            description=r.get("Description", "A secret was detected by gitleaks.")[:800],
            recommendation="Rotate the credential and remove it from the code and git history.",
            cwe=["CWE-798"], attack=["T1552.001"],
            evidence=f"{r.get('RuleID')} (match redacted)", confidence="high",
            raw={"rule": r.get("RuleID"), "commit": r.get("Commit")}))
    return out


def run_gitleaks(path: str, target: str, timeout: float = 600) -> list[Finding]:
    import tempfile
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf:
        report = tf.name
    _run(["gitleaks", "detect", "--no-banner", "--source", path, "--report-format", "json",
          "--report-path", report, "--redact"], timeout=timeout)
    try:
        data = json.loads(Path(report).read_text() or "[]")
    finally:
        Path(report).unlink(missing_ok=True)
    return parse_gitleaks(data, target)


# --------------------------------------------------------------------- pip-audit
def parse_pip_audit(data, target: str) -> list[Finding]:
    deps = data.get("dependencies", data) if isinstance(data, dict) else data
    out = []
    for dep in deps or []:
        name, version = dep.get("name"), dep.get("version")
        for v in dep.get("vulns", []) or []:
            cves = [a for a in v.get("aliases", []) if str(a).upper().startswith("CVE-")]
            fix = ", ".join(v.get("fix_versions", []) or [])
            out.append(Finding(
                title=f"{name} {version} - {v.get('id')}", scanner="pip-audit",
                severity=Severity.MEDIUM, target=target, category="dependency",
                location=f"{name}@{version}", cve=cves,
                description=(v.get("description") or "")[:1500],
                recommendation=f"Upgrade {name} to {fix}." if fix else f"Update {name}.",
                evidence=f"{name}@{version} ({v.get('id')})", attack=["T1195.001"], confidence="high"))
    return out


def run_pip_audit(path: str, target: str, timeout: float = 600) -> list[Finding]:
    req = Path(path) / "requirements.txt" if Path(path).is_dir() else Path(path)
    cmd = ["pip-audit", "-f", "json"]
    cmd += ["-r", str(req)] if req.exists() else []
    rc, out, err = _run(cmd, cwd=path if Path(path).is_dir() else None, timeout=timeout)
    if not out.strip():
        raise RuntimeError(f"pip-audit produced no output ({err.strip()[:200]})")
    return parse_pip_audit(json.loads(out), target)


# --------------------------------------------------------------------- osv-scanner
def parse_osv_scanner(data: dict, target: str) -> list[Finding]:
    out = []
    for res in data.get("results", []):
        for pkg in res.get("packages", []):
            info = pkg.get("package", {})
            name, version = info.get("name"), info.get("version")
            for v in pkg.get("vulnerabilities", []):
                cves = [a for a in v.get("aliases", []) if str(a).upper().startswith("CVE-")]
                out.append(Finding(
                    title=f"{name} {version} - {v.get('summary') or v.get('id')}"[:160],
                    scanner="osv-scanner", severity=Severity.parse(
                        (v.get("database_specific") or {}).get("severity", "medium")),
                    target=target, category="dependency", location=f"{name}@{version}", cve=cves,
                    description=(v.get("details") or "")[:1500],
                    recommendation="Update to a fixed version per the advisory.",
                    evidence=f"{name}@{version} ({v.get('id')})", attack=["T1195.001"], confidence="high"))
    return out


def run_osv_scanner(path: str, target: str, timeout: float = 600) -> list[Finding]:
    rc, out, err = _run(["osv-scanner", "--format", "json", "-r", path], timeout=timeout)
    if not out.strip():
        return []
    return parse_osv_scanner(json.loads(out), target)


# --------------------------------------------------------------------- trivy fs
def parse_trivy(data: dict, target: str) -> list[Finding]:
    out = []
    for res in data.get("Results", []) or []:
        where = res.get("Target", "")
        for v in res.get("Vulnerabilities", []) or []:
            cvss = None
            for src in (v.get("CVSS") or {}).values():
                cvss = src.get("V3Score") or src.get("V2Score") or cvss
            out.append(Finding(
                title=f"{v.get('PkgName')} {v.get('InstalledVersion')} - {v.get('VulnerabilityID')}",
                scanner="trivy", severity=Severity.parse(v.get("Severity", "UNKNOWN")),
                target=target, category="dependency", location=f"{where}: {v.get('PkgName')}",
                cve=[v["VulnerabilityID"]] if str(v.get("VulnerabilityID", "")).startswith("CVE-") else [],
                cvss=cvss, description=(v.get("Description") or "")[:1500],
                recommendation=f"Upgrade to {v.get('FixedVersion')}." if v.get("FixedVersion")
                               else "Update the package per the advisory.",
                references=(v.get("References") or [])[:5],
                evidence=f"{v.get('PkgName')}@{v.get('InstalledVersion')}", attack=["T1195.001"],
                confidence="high"))
        for m in res.get("Misconfigurations", []) or []:
            out.append(Finding(
                title=f"{m.get('ID')}: {m.get('Title')}", scanner="trivy", category="misconfig",
                severity=Severity.parse(m.get("Severity", "LOW")), target=target, location=where,
                description=(m.get("Description") or "")[:1000],
                recommendation=m.get("Resolution", "")[:800], confidence="high"))
    return out


def run_trivy_fs(path: str, target: str, timeout: float = 900) -> list[Finding]:
    rc, out, err = _run(["trivy", "fs", "--quiet", "--format", "json",
                         "--scanners", "vuln,secret,misconfig", path], timeout=timeout)
    if not out.strip():
        raise RuntimeError(f"trivy produced no output ({err.strip()[:200]})")
    return parse_trivy(json.loads(out), target)


RUNNERS = {
    "semgrep": run_semgrep, "bandit": run_bandit, "gitleaks": run_gitleaks,
    "pip-audit": run_pip_audit, "osv-scanner": run_osv_scanner, "trivy": run_trivy_fs,
}
