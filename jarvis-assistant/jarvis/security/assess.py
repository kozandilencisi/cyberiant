"""Assessment orchestrator and the AI triage brain.

`assess_code()` runs every available code-side scanner over a scope-checked path, merges
findings that the different tools report for the same weakness, enriches them with EPSS /
KEV / CVSS, and asks the local model to triage: flag likely false positives, note how
findings relate (attack chains), and explain impact — reasoning over the real findings,
never inventing new ones. Results go to the FindingStore.
"""
from __future__ import annotations

import json
import re
import time
import uuid
from collections.abc import Callable
from pathlib import Path

from .findings import Finding, FindingStore, Severity
from .intel import Intel
from .scanners import deps, external, secrets

Progress = Callable[[str], None]


def _noop(_s: str) -> None:
    pass


def _within(root: Path, p: Path) -> bool:
    """True only if p is a real (non-symlink) file whose resolved path stays within root."""
    try:
        if p.is_symlink():
            return False
        rp = p.resolve()
        return rp == root or root in rp.parents
    except OSError:
        return False


# --------------------------------------------------------------- correlation
def _norm_loc(loc: str) -> str:
    return re.sub(r"@[^@]+$", "", loc.split(":")[0].strip().lower().replace("\\", "/").split("/")[-1])


def correlate(findings: list[Finding]) -> list[Finding]:
    """Merge findings from different scanners that describe the same weakness.

    Dependency findings are merged by shared CVE; secret/sast findings by category plus
    location. The richest record wins and the others' CVEs/references fold into it, so
    'trivy + osv both found CVE-X in lodash' becomes one finding, not two.
    """
    groups: dict[tuple, list[Finding]] = {}
    singles: list[Finding] = []
    for f in findings:
        if f.category == "dependency" and f.cve:
            key = ("dep", frozenset(c.upper() for c in f.cve), _norm_loc(f.location))
        elif f.category in ("secret", "sast"):
            key = (f.category, _norm_loc(f.location), f.title.split(":")[-1].strip().lower()[:40])
        else:
            singles.append(f)
            continue
        groups.setdefault(key, []).append(f)
    merged: list[Finding] = []
    pref = {"high": 2, "medium": 1, "low": 0}
    for group in groups.values():
        group.sort(key=lambda f: (int(f.severity), pref.get(f.confidence, 1),
                                  f.scanner != "secrets"), reverse=True)
        best = group[0]
        for other in group[1:]:
            best.cve = sorted(set(best.cve) | set(other.cve))
            best.cwe = sorted(set(best.cwe) | set(other.cwe))
            best.references = list(dict.fromkeys(best.references + other.references))[:8]
        if len(group) > 1:
            best.raw["also_found_by"] = sorted({f.scanner for f in group})
        merged.append(best)
    return merged + singles


# --------------------------------------------------------------- AI triage
_TRIAGE_SYS = (
    "You are a security triage assistant. You are given REAL findings from security "
    "scanners. Judge each one; never invent findings, CVEs or facts not present in the input. "
    "For each finding id, decide a confidence (low|medium|high) that it is a true positive, "
    "whether it is likely a false_positive, and give a one-sentence reason. Also list any "
    "attack_chains: short descriptions of how two or more findings (by id) could combine. "
    "Reply as JSON only."
)
_TRIAGE_FMT = {
    "type": "object",
    "properties": {
        "findings": {"type": "array", "items": {
            "type": "object",
            "properties": {
                "id": {"type": "string"},
                "confidence": {"type": "string", "enum": ["low", "medium", "high"]},
                "false_positive": {"type": "boolean"},
                "reason": {"type": "string"},
            },
            "required": ["id", "confidence", "reason"],
        }},
        "attack_chains": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["findings"],
}


def ai_triage(ctx, findings: list[Finding], max_items: int = 40) -> list[str]:
    """Let the local model adjust confidence / flag false positives and spot attack chains.
    Returns the attack-chain notes. Mutates findings' confidence/ai_note/status in place.
    Degrades silently (leaves scanner verdicts) if the model is unavailable."""
    if not findings or ctx is None:
        return []
    ranked = sorted(findings, key=lambda f: f.risk_score(), reverse=True)[:max_items]
    compact = [{"id": f.fingerprint(), "title": f.title[:120], "scanner": f.scanner,
                "severity": f.severity.label, "location": f.location[:120],
                "category": f.category, "cve": f.cve[:3], "evidence": f.evidence[:160]}
               for f in ranked]
    prompt = ("Triage these findings. Return JSON with 'findings' (id, confidence, "
              "false_positive, reason) and 'attack_chains'.\n\n" + json.dumps(compact, indent=1))
    try:
        raw = ctx.ask_llm(prompt, system=_TRIAGE_SYS, max_tokens=1200, fmt=_TRIAGE_FMT)
        data = json.loads(raw)
    except Exception:
        return []
    by_id = {f.fingerprint(): f for f in ranked}
    for item in data.get("findings", []):
        f = by_id.get(item.get("id"))
        if not f:
            continue
        if item.get("confidence") in ("low", "medium", "high"):
            f.confidence = item["confidence"]
        note = str(item.get("reason", ""))[:480]
        # The model only ADVISES. It never sets status (a planted file must not be able to
        # hide the weakness it carries). A human confirms via set_finding_status.
        if item.get("false_positive") is True:
            f.ai_note = ("AI suspects this may be a false positive — verify: " + note)[:500]
            if f.confidence == "high":
                f.confidence = "medium"
        else:
            f.ai_note = note
    return [str(c)[:300] for c in data.get("attack_chains", [])][:10]


# --------------------------------------------------------------- orchestration
def assess_code(path: Path, target: str, store: FindingStore, intel: Intel, ctx=None, *,
                use_external: bool = True, triage: bool = True, progress: Progress = _noop) -> dict:
    """Run the code/dependency/secret assessment over an already scope-checked path."""
    scan_id = uuid.uuid4().hex[:12]
    started = time.time()
    findings: list[Finding] = []
    tools_run: list[str] = []
    skipped: list[str] = []

    progress("Scanning for hardcoded secrets…")
    import os
    root = path.resolve()
    sfiles = 0
    for dirpath, dirnames, filenames in os.walk(path):          # os.walk does not descend symlinked dirs
        dirnames[:] = [d for d in dirnames if d not in secrets._SKIP_DIRS and not d.startswith(".")
                       and not os.path.islink(os.path.join(dirpath, d))]
        for fn in filenames:
            fp = Path(dirpath) / fn
            if not _within(root, fp):                            # never follow a symlink out of scope
                continue
            findings += secrets.scan_file(fp, target)
            sfiles += 1
            if sfiles % 400 == 0:
                progress(f"  …{sfiles} files")
    tools_run.append(f"built-in secrets ({sfiles} files)")

    progress("Checking dependencies against OSV…")
    manifests = [m for m in deps.find_manifests(path) if _within(root, m)]
    pkg_count = 0
    for m in manifests:
        f, n = deps.scan_manifest(m, target, intel)
        findings += f
        pkg_count += n
        if len(findings) > 5000:                                 # bound memory/time on huge trees
            skipped.append("dependency scan truncated at 5000 findings")
            break
    tools_run.append(f"OSV dependencies ({len(manifests)} manifests, {pkg_count} packages)")

    if use_external:
        avail = external.available()
        for tool, ok in avail.items():
            if not ok:
                skipped.append(tool)
                continue
            progress(f"Running {tool}…")
            try:
                findings += external.RUNNERS[tool](str(path), target)
                tools_run.append(tool)
            except Exception as exc:
                skipped.append(f"{tool} (error: {str(exc)[:80]})")

    progress("Correlating and de-duplicating…")
    findings = correlate(findings)
    progress("Enriching with EPSS / CISA KEV…")
    try:
        intel.enrich(findings)
    except Exception:
        pass

    chains: list[str] = []
    if triage and ctx is not None:
        progress("AI triage…")
        chains = ai_triage(ctx, findings)

    store.upsert(findings, scan_id)
    finished = time.time()
    counts = {s.label: 0 for s in Severity}
    for f in findings:
        if f.status != "false_positive":
            counts[f.severity.label] += 1
    summary = (f"{len(findings)} findings "
               f"(Critical {counts['Critical']}, High {counts['High']}, Medium {counts['Medium']}, "
               f"Low {counts['Low']})")
    store.record_scan(scan_id, "code", target, started, finished,
                      ", ".join(tools_run), summary)
    return {
        "scan_id": scan_id, "target": target, "summary": summary,
        "counts": counts, "total": len(findings),
        "tools_run": tools_run, "skipped_not_installed": skipped,
        "attack_chains": chains, "seconds": round(finished - started, 1),
        "top": [{"severity": f.severity.label, "title": f.title, "location": f.location,
                 "cve": f.cve[:2], "epss": f.epss, "kev": f.kev, "risk": f.risk_score(),
                 "confidence": f.confidence, "id": f.fingerprint()}
                for f in sorted(findings, key=lambda f: f.risk_score(), reverse=True)[:15]
                if f.status != "false_positive"],
    }


# --------------------------------------------------------------- web / network
def assess_web(host: str, target: str, store: FindingStore, intel: Intel, ctx=None, *,
               subdomains: bool = True, active: bool = False, triage: bool = True,
               progress: Progress = _noop) -> dict:
    """Assess an already scope-checked host. Passive by default (TLS, headers, DNS, CT logs);
    active=True additionally runs installed network scanners (caller must have approval)."""
    from .scanners import netdiscovery, netscan, web
    scan_id = uuid.uuid4().hex[:12]
    started = time.time()
    findings: list[Finding] = []
    tools_run: list[str] = []
    skipped: list[str] = []
    base_host = host.split("//")[-1].split("/")[0].split(":")[0]

    progress("Checking TLS configuration…")
    findings += web.check_tls(base_host)
    tools_run.append("TLS")
    progress("Checking HTTP security headers…")
    findings += web.check_http_headers(base_host)
    tools_run.append("HTTP headers")
    progress("Checking DNS security (SPF/DMARC/CAA/DNSSEC)…")
    findings += netdiscovery.check_dns_security(base_host)
    tools_run.append("DNS")

    if subdomains:
        progress("Discovering subdomains from certificate transparency…")
        subs, sub_findings = netdiscovery.discover_subdomains(base_host)
        findings += sub_findings
        tools_run.append(f"CT logs ({len(subs)} subdomains)")

    if active:
        avail = netscan.available()
        for tool, ok in avail.items():
            if not ok:
                skipped.append(tool)
                continue
            progress(f"Running {tool} (active)…")
            try:
                findings += netscan.RUNNERS[tool](base_host, target)
                tools_run.append(tool)
            except Exception as exc:
                skipped.append(f"{tool} (error: {str(exc)[:80]})")
    else:
        skipped += [f"{t} (active scan not requested)" for t in netscan.TOOLS]

    progress("Correlating…")
    findings = correlate(findings)
    try:
        intel.enrich(findings)
    except Exception:
        pass
    chains: list[str] = []
    if triage and ctx is not None:
        progress("AI triage…")
        chains = ai_triage(ctx, findings)

    store.upsert(findings, scan_id)
    finished = time.time()
    counts = {s.label: 0 for s in Severity}
    for f in findings:
        if f.status != "false_positive":
            counts[f.severity.label] += 1
    summary = (f"{len(findings)} findings "
               f"(Critical {counts['Critical']}, High {counts['High']}, Medium {counts['Medium']}, "
               f"Low {counts['Low']}, Info {counts['Info']})")
    store.record_scan(scan_id, "web" if not active else "web+active", target, started, finished,
                      ", ".join(tools_run), summary)
    return {"scan_id": scan_id, "target": target, "summary": summary, "counts": counts,
            "total": len(findings), "tools_run": tools_run, "skipped_not_installed": skipped,
            "attack_chains": chains, "seconds": round(finished - started, 1),
            "top": [{"severity": f.severity.label, "title": f.title, "location": f.location,
                     "cve": f.cve[:2], "risk": f.risk_score(), "id": f.fingerprint()}
                    for f in sorted(findings, key=lambda f: f.risk_score(), reverse=True)[:15]
                    if f.status != "false_positive"]}
