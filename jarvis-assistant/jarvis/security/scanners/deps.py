"""Dependency vulnerability scanner.

Parses lockfiles / manifests for pinned package versions and asks OSV.dev which of them
have known vulnerabilities. Needs no external binary — only the OSV API (cached). When a
richer tool (trivy, osv-scanner, pip-audit) is installed, external.py uses it instead;
this is the always-available baseline and the parser the AI triage relies on.

Exact versions are required to judge a vulnerability, so unpinned manifests (a bare
`package.json`, `requirements.txt` with `>=`) yield a note rather than false certainty.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from ..findings import Finding, Severity
from ..intel import Intel

# filename -> ecosystem (OSV name)
LOCKFILES = {
    "requirements.txt": "PyPI", "poetry.lock": "PyPI", "Pipfile.lock": "PyPI",
    "package-lock.json": "npm", "yarn.lock": "npm", "pnpm-lock.yaml": "npm",
    "go.sum": "Go", "Gemfile.lock": "RubyGems", "Cargo.lock": "crates.io",
    "composer.lock": "Packagist",
}
_CVSS_RE = re.compile(r"/?AV:")


def _cvss_from_vector(vector: str) -> float | None:
    """A rough base score is not recomputed here; OSV gives a vector, NVD gives the score.
    We leave cvss None and let enrichment/severity-word decide, to avoid inventing numbers."""
    return None


def parse_pinned(path: Path) -> list[tuple[str, str, str]]:
    """Return [(ecosystem, name, version)] with exact versions from a lockfile."""
    name = path.name
    eco = LOCKFILES.get(name)
    if not eco:
        return []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    out: list[tuple[str, str, str]] = []
    try:
        if name == "requirements.txt":
            for line in text.splitlines():
                line = line.split("#")[0].strip()
                m = re.match(r"^([A-Za-z0-9_.\-]+)\s*==\s*([0-9][^\s;]*)", line)
                if m:
                    out.append(("PyPI", m.group(1), m.group(2)))
        elif name == "Pipfile.lock":
            d = json.loads(text)
            for section in ("default", "develop"):
                for pkg, meta in (d.get(section) or {}).items():
                    v = (meta.get("version") or "").lstrip("=")
                    if v:
                        out.append(("PyPI", pkg, v))
        elif name == "poetry.lock":
            for block in text.split("[[package]]"):
                nm = re.search(r'name\s*=\s*"([^"]+)"', block)
                vs = re.search(r'version\s*=\s*"([^"]+)"', block)
                if nm and vs:
                    out.append(("PyPI", nm.group(1), vs.group(1)))
        elif name == "package-lock.json":
            d = json.loads(text)
            pkgs = d.get("packages") or {}
            if pkgs:
                for p, meta in pkgs.items():
                    if p.startswith("node_modules/") and meta.get("version"):
                        out.append(("npm", p.split("node_modules/")[-1], meta["version"]))
            for p, meta in (d.get("dependencies") or {}).items():
                if meta.get("version"):
                    out.append(("npm", p, meta["version"]))
        elif name == "yarn.lock":
            for m in re.finditer(r'^"?([^@\n"]+)@[^\n]*:\n(?:\s+.*\n)*?\s+version "?([^"\n]+)"?',
                                 text, re.M):
                out.append(("npm", m.group(1), m.group(2)))
        elif name == "go.sum":
            for m in re.finditer(r"^(\S+)\s+v(\S+?)(?:/go\.mod)?\s+h1:", text, re.M):
                out.append(("Go", m.group(1), m.group(2)))
        elif name == "Gemfile.lock":
            for m in re.finditer(r"^\s{4}([A-Za-z0-9_\-]+) \(([0-9][^\s)]*)\)", text, re.M):
                out.append(("RubyGems", m.group(1), m.group(2)))
        elif name == "Cargo.lock":
            for block in text.split("[[package]]"):
                nm = re.search(r'name\s*=\s*"([^"]+)"', block)
                vs = re.search(r'version\s*=\s*"([^"]+)"', block)
                if nm and vs:
                    out.append(("crates.io", nm.group(1), vs.group(1)))
        elif name == "composer.lock":
            d = json.loads(text)
            for pkg in (d.get("packages") or []) + (d.get("packages-dev") or []):
                if pkg.get("name") and pkg.get("version"):
                    out.append(("Packagist", pkg["name"], pkg["version"].lstrip("v")))
    except (ValueError, KeyError):
        return out
    # de-dup, capped so a hostile lockfile can't trigger tens of thousands of OSV calls
    return sorted(set(out))[:2000]


def _severity_of(vuln: dict) -> Severity:
    # OSV database_specific.severity is often a word; severity[] holds CVSS vectors.
    ds = (vuln.get("database_specific") or {}).get("severity")
    if ds:
        return Severity.parse(ds)
    for s in vuln.get("severity", []) or []:
        score = (s.get("score") or "")
        m = re.search(r"/?C:|AV:", score)
        # Can't parse a base score from a vector safely without a CVSS lib; default MEDIUM.
        if m:
            return Severity.MEDIUM
    return Severity.MEDIUM


def scan_manifest(path: Path, target: str, intel: Intel) -> tuple[list[Finding], int]:
    """Return (findings, packages_checked) for one lockfile/manifest."""
    pkgs = parse_pinned(path)
    findings: list[Finding] = []
    for eco, name, version in pkgs:
        vulns = intel.osv_query(eco, name, version)
        for v in vulns:
            cves = sorted({a for a in v.get("aliases", []) if a.upper().startswith("CVE-")})
            ghsa = next((a for a in v.get("aliases", []) if a.startswith("GHSA")), v.get("id"))
            fixed = _fixed_versions(v, name)
            findings.append(Finding(
                title=f"{name} {version} - {v.get('summary') or v.get('id')}"[:160],
                scanner="osv", severity=_severity_of(v), target=target, category="dependency",
                location=f"{path.name}: {name}@{version}", cve=cves,
                references=[r["url"] for r in v.get("references", []) if r.get("url")][:6] or
                           [f"https://osv.dev/vulnerability/{v.get('id')}"],
                description=(v.get("details") or v.get("summary") or "")[:1500],
                recommendation=(f"Upgrade {name} to {fixed}." if fixed else
                                f"Update {name} to a fixed version (see the advisory)."),
                evidence=f"{name}@{version} ({eco})  advisory {ghsa}",
                attack=["T1195.001"], confidence="high",
                raw={"id": v.get("id"), "aliases": v.get("aliases", [])}))
    return findings, len(pkgs)


def _fixed_versions(vuln: dict, name: str) -> str:
    fixes = []
    for aff in vuln.get("affected", []):
        if aff.get("package", {}).get("name", "").lower() != name.lower():
            continue
        for rng in aff.get("ranges", []):
            for ev in rng.get("events", []):
                if ev.get("fixed"):
                    fixes.append(ev["fixed"])
    return ", ".join(sorted(set(fixes))[:3])


def find_manifests(root: Path, limit: int = 200) -> list[Path]:
    out: list[Path] = []
    skip = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", "vendor"}
    import os
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in skip and not d.startswith(".")
                       and not os.path.islink(os.path.join(dirpath, d))]
        for fn in filenames:
            if fn in LOCKFILES and not os.path.islink(os.path.join(dirpath, fn)):
                out.append(Path(dirpath) / fn)
                if len(out) >= limit:
                    return out
    return out
