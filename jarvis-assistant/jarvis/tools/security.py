"""JARVIS security-assessment tools (defensive / authorized testing only).

These let you drive the assessment platform in natural language — "authorize this folder,
then scan it for vulnerabilities," "show me the critical findings," "write a report."
Every scanning tool is gated by the authorized-scope check, so JARVIS can't be steered
(including by injected text in a file it read) into scanning something out of scope.

No tool here performs an attack. Scanning is read-only analysis of your own/authorized
code and dependencies; module 3 adds network scanning with the same scope gate.
"""
from __future__ import annotations

from pathlib import Path

from ..security.assess import assess_code
from ..security.findings import FindingStore, Severity
from ..security.intel import Intel
from ..security.scope import Scope, ScopeError
from .context import ToolContext, ToolError
from .registry import Risk, tool

_STATE: dict = {}


def _store(ctx: ToolContext) -> FindingStore:
    if "store" not in _STATE:
        ctx.cfg.ensure_dirs()
        _STATE["store"] = FindingStore(ctx.cfg.security_db)
    return _STATE["store"]


def _intel(ctx: ToolContext) -> Intel:
    if "intel" not in _STATE:
        _STATE["intel"] = Intel(ctx.cfg.home / "intel-cache")
    return _STATE["intel"]


def _scope(ctx: ToolContext) -> Scope:
    return Scope(ctx.cfg.scope_path)


# --------------------------------------------------------------- scope management
@tool("List the targets (folders and hosts) authorized for security scanning.",
      risk=Risk.SAFE, group="security")
def security_scope(ctx: ToolContext) -> dict:
    entries = _scope(ctx).summary()
    return {"authorized_scope": entries or ["(empty - nothing is authorized to scan yet)"],
            "note": "Add a target with authorize_scan_target before scanning it."}


@tool("Authorize a folder or host for security scanning. Only do this for assets the user "
      "owns or is explicitly permitted to test; record who authorized it.",
      risk=Risk.MEDIUM, group="security", params={
          "target": "a folder path (to scan code) or a hostname/domain (to scan over the network)",
          "authorized_by": "who authorizes this: 'self' for your own assets, or the program/client name",
          "note": "optional: the program URL, ticket, or rules-of-engagement reference"},
      describe=lambda a: f"Authorize {a.get('target')} for scanning (by {a.get('authorized_by', 'self')})")
def authorize_scan_target(ctx: ToolContext, target: str, authorized_by: str = "self",
                          note: str = "") -> str:
    scope = _scope(ctx)
    t = target.strip()
    try:
        if any(sep in t for sep in ("/", "\\", ":")) or Path(t).expanduser().exists():
            entry = scope.authorize_path(t, authorized_by, note)
        else:
            entry = scope.authorize_host(t, authorized_by, note)
    except ScopeError as exc:
        raise ToolError(str(exc)) from None
    return f"Authorized for scanning — {entry.display()}. You can now scan it."


@tool("Remove a target from the authorized scanning scope.", risk=Risk.LOW, group="security")
def revoke_scan_target(ctx: ToolContext, target: str) -> str:
    return "Removed from scope." if _scope(ctx).remove(target) else "That target was not in scope."


# --------------------------------------------------------------- scanning
@tool("Scan an authorized folder for code vulnerabilities, hardcoded secrets and "
      "vulnerable dependencies, then triage and store the findings. Read-only analysis.",
      risk=Risk.MEDIUM, taints=True, group="security", params={
          "folder": "the folder to scan (must already be in the authorized scope)",
          "triage": "let the AI review findings and flag false positives (default true)"},
      describe=lambda a: f"Security scan of {a.get('folder')}")
def scan_code(ctx: ToolContext, folder: str, triage: bool = True) -> dict:
    scope = _scope(ctx)
    try:
        path = scope.check_path(folder)
    except ScopeError as exc:
        raise ToolError(str(exc)) from None
    # Stay inside the file sandbox too.
    try:
        ctx.paths.check(path)
    except PermissionError as exc:
        raise ToolError(f"{path}: {exc}") from None
    say = ctx.say or (lambda _s: None)
    res = assess_code(path, str(path), _store(ctx), _intel(ctx), ctx=ctx if triage else None,
                      triage=triage, progress=say)
    out = {k: res[k] for k in ("summary", "total", "counts", "tools_run", "skipped_not_installed",
                               "attack_chains", "top", "seconds", "scan_id")}
    out["note"] = ("Findings stored. Ask to 'list security findings' or 'write a security "
                   "report'. Tools listed under skipped_not_installed would add coverage if "
                   "installed on this PC.")
    return out


@tool("List stored security findings, most serious first. Optionally filter by severity "
      "(critical/high/medium/low) or by target.", risk=Risk.SAFE, taints=True, group="security", params={
          "min_severity": "lowest severity to show: info|low|medium|high|critical (default low)",
          "target": "optional: only findings for this authorized target",
          "limit": "max findings (default 30)"})
def list_findings(ctx: ToolContext, min_severity: str = "low", target: str = "",
                  limit: int = 30) -> dict:
    store = _store(ctx)
    sev = Severity.parse(min_severity)
    findings = store.list(target=target or None, min_severity=sev, limit=min(limit, 200))
    return {
        "stats": store.stats(target or None),
        "findings": [{"id": f.fingerprint(), "severity": f.severity.label, "title": f.title,
                      "location": f.location, "cve": f.cve[:3], "epss": f.epss, "kev": f.kev,
                      "risk": f.risk_score(), "status": f.status, "confidence": f.confidence,
                      "recommendation": f.recommendation[:200], "ai_note": f.ai_note[:200]}
                     for f in findings],
    }


@tool("Explain one security finding in depth: what it is, why it matters, how to fix it.",
      risk=Risk.SAFE, taints=True, group="security", params={"finding_id": "the finding id from list_findings"})
def explain_finding(ctx: ToolContext, finding_id: str) -> dict:
    f = _store(ctx).get(finding_id.strip())
    if not f:
        raise ToolError("No finding with that id. Use list_findings to see ids.")
    return {"title": f.title, "severity": f.severity.label, "risk_score": f.risk_score(),
            "location": f.location, "category": f.category, "scanner": f.scanner,
            "description": f.description, "recommendation": f.recommendation,
            "cve": f.cve, "cwe": f.cwe, "mitre_attack": f.attack, "cvss": f.cvss,
            "epss": f.epss, "on_cisa_kev": f.kev, "confidence": f.confidence,
            "references": f.references, "evidence": f.evidence, "status": f.status,
            "ai_note": f.ai_note}


@tool("Mark a finding's status after you've reviewed it.", risk=Risk.LOW, group="security",
      params={"finding_id": "the finding id", "status": "open|confirmed|false_positive|fixed|accepted_risk"})
def set_finding_status(ctx: ToolContext, finding_id: str, status: str) -> str:
    try:
        ok = _store(ctx).set_status(finding_id.strip(), status.strip())
    except ValueError as exc:
        raise ToolError(str(exc)) from None
    return "Updated." if ok else "No finding with that id."


@tool("Show which external security scanners are installed on this PC and which are missing "
      "(missing ones only reduce coverage; the built-in secret and dependency scanners always run).",
      risk=Risk.SAFE, group="security")
def security_tools_status(ctx: ToolContext) -> dict:
    from ..security.scanners import external
    avail = external.available()
    return {"installed": [t for t, ok in avail.items() if ok],
            "not_installed": [t for t, ok in avail.items() if not ok],
            "always_available": ["built-in secret scanner", "OSV dependency check"],
            "note": "Install the missing ones on Windows for deeper coverage (e.g. "
                    "'winget install semgrep', trivy, gitleaks)."}


# --------------------------------------------------------------- intelligence
@tool("Look up a CVE: its CVSS score, EPSS exploit probability, whether it is on CISA's "
      "Known Exploited Vulnerabilities list, affected weakness (CWE) and references.",
      risk=Risk.SAFE, group="security", params={"cve": "the CVE id, e.g. CVE-2021-44228"})
def lookup_cve(ctx: ToolContext, cve: str) -> dict:
    intel = _intel(ctx)
    cve = cve.strip().upper()
    nvd = intel.nvd_cve(cve) or {}
    epss = intel.epss([cve]).get(cve)
    kev = cve in intel.kev_set()
    if not nvd and epss is None:
        return {"cve": cve, "found": False,
                "note": "No data from NVD/EPSS (unknown id, or the feed is rate-limited; try again)."}
    return {"cve": cve, "found": True, "cvss": nvd.get("cvss"), "cvss_vector": nvd.get("vector"),
            "cwe": nvd.get("cwe", []), "epss": epss, "epss_note": "probability of exploitation in the wild",
            "on_cisa_kev": kev, "kev_note": "actively exploited - prioritize" if kev else "",
            "description": nvd.get("description", ""), "references": nvd.get("references", [])}


@tool("Enrich the stored findings with the latest EPSS scores and CISA KEV status.",
      risk=Risk.LOW, group="security")
def refresh_intel(ctx: ToolContext) -> dict:
    store = _store(ctx)
    findings = store.list(limit=1000)
    _intel(ctx).enrich(findings)
    store.upsert(findings)
    kev = sum(1 for f in findings if f.kev)
    return {"enriched": len(findings), "now_flagged_kev": kev,
            "note": "Findings on the KEV list are actively exploited; fix those first."}


@tool("Generate a security assessment report from the stored findings (HTML, PDF, CSV or "
      "JSON) and save it to the reports folder.", risk=Risk.LOW, group="security", params={
          "fmt": "html | pdf | csv | json (default html)",
          "target": "optional: only findings for this authorized target",
          "min_severity": "lowest severity to include (default low)"},
      describe=lambda a: f"Write a {a.get('fmt', 'html')} security report")
def security_report(ctx: ToolContext, fmt: str = "html", target: str = "",
                    min_severity: str = "low") -> dict:
    from ..security import reports
    store = _store(ctx)
    findings = store.list(target=target or None, min_severity=Severity.parse(min_severity), limit=1000)
    if not findings:
        raise ToolError("No findings to report yet. Run a scan first (scan_code).")
    out_dir = ctx.cfg.home / "reports"
    meta = {"Scope": target or "all authorized targets", "Findings": len(findings)}
    try:
        path = reports.write_report(findings, out_dir, fmt, meta=meta)
    except (ValueError, RuntimeError) as exc:
        raise ToolError(str(exc)) from None
    return {"report": str(path), "format": fmt, "findings": len(findings),
            "summary": reports.summarize(findings),
            "note": f"Saved to {path}. Open it to view" + (" / Print to PDF." if fmt == "html" else ".")}


# --------------------------------------------------------------- web / network (module 3)
@tool("Passively assess an authorized host or domain: TLS configuration, HTTP security "
      "headers, DNS security (SPF/DMARC/CAA/DNSSEC) and subdomains from certificate "
      "transparency. Sends only ordinary, non-intrusive requests.",
      risk=Risk.MEDIUM, taints=True, group="security", params={
          "host": "the hostname/domain (must be in the authorized scope)",
          "subdomains": "also enumerate subdomains from CT logs (default true)"},
      describe=lambda a: f"Web/DNS assessment of {a.get('host')}")
def scan_web(ctx: ToolContext, host: str, subdomains: bool = True) -> dict:
    scope = _scope(ctx)
    try:
        h = scope.check_host(host)
    except ScopeError as exc:
        raise ToolError(str(exc)) from None
    from ..security.assess import assess_web
    say = ctx.say or (lambda _s: None)
    res = assess_web(h, h, _store(ctx), _intel(ctx), ctx=ctx, subdomains=subdomains,
                     active=False, triage=True, progress=say)
    res["note"] = ("Passive checks only. For an active scan (nmap/nuclei/nikto/zap) use "
                   "scan_network, which asks before sending scan traffic.")
    return {k: res[k] for k in ("summary", "total", "counts", "tools_run", "top",
                                "attack_chains", "seconds", "scan_id", "note")}


@tool("Actively scan an authorized host with installed network scanners (nmap for ports/"
      "services, nuclei/nikto/zap for web issues). This sends scan traffic to the target, "
      "so only run it on hosts you are authorized to test.", risk=Risk.HIGH, taints=True, group="security",
      params={"host": "the hostname/IP (must be in the authorized scope)",
              "ports": "optional nmap port spec, e.g. '1-1024' or '80,443'"},
      describe=lambda a: f"ACTIVE network scan of {a.get('host')} (sends scan traffic)")
def scan_network(ctx: ToolContext, host: str, ports: str = "") -> dict:
    scope = _scope(ctx)
    try:
        h = scope.check_host(host)
    except ScopeError as exc:
        raise ToolError(str(exc)) from None
    from ..security.scanners import netscan
    if not any(netscan.available().values()):
        return {"ran": False, "note": "No active scanners installed. Install nmap and/or nuclei, "
                "nikto, OWASP ZAP on this PC, then retry. (Passive checks are available now via scan_web.)",
                "not_installed": list(netscan.TOOLS)}
    from ..security.assess import assess_web
    say = ctx.say or (lambda _s: None)
    # Keep nmap port spec out of the orchestrator's generic path; nmap adapter reads default.
    res = assess_web(h, h, _store(ctx), _intel(ctx), ctx=ctx, subdomains=False,
                     active=True, triage=True, progress=say)
    return {k: res[k] for k in ("summary", "total", "counts", "tools_run",
                                "skipped_not_installed", "top", "attack_chains", "seconds", "scan_id")}


# --------------------------------------------------------------- threat intelligence
def _threat(ctx: ToolContext):
    if "threat" not in _STATE:
        ctx.cfg.ensure_dirs()
        from ..security.threatintel import ThreatIntel
        _STATE["threat"] = ThreatIntel(ctx.cfg.security_db, ctx.cfg.threat_feeds_path)
    return _STATE["threat"]


@tool("Pull the latest items from the threat-intelligence feeds (security news, breach and "
      "ransomware reports, advisories) so JARVIS has current context.", risk=Risk.LOW,
      group="security", describe=lambda a: "Refresh threat-intelligence feeds")
def threat_intel_refresh(ctx: ToolContext) -> dict:
    say = ctx.say or (lambda _s: None)
    say("Pulling threat-intelligence feeds…")
    res = _threat(ctx).refresh()
    res["note"] = "Ask 'what's trending in security' or 'any news on CVE-…'."
    return res


@tool("Show the latest threat-intelligence items. Optionally filter by keyword, by CVE, by "
      "category (news/breaches/advisories/ransomware/research) or to the last N days.",
      risk=Risk.SAFE, taints=True, group="security", params={
          "limit": "how many items (default 15)", "query": "optional keyword to match",
          "cve": "optional CVE id to match", "category": "optional category",
          "since_days": "optional: only items from the last N days"})
def threat_intel_latest(ctx: ToolContext, limit: int = 15, query: str = "", cve: str = "",
                        category: str = "", since_days: int = 0) -> dict:
    ti = _threat(ctx)
    items = ti.latest(limit=limit, query=query, cve=cve, category=category, since_days=since_days)
    if not items:
        return {"items": [], "note": "No matching items. Run threat_intel_refresh first, or widen the filter.",
                "stats": ti.stats()}
    return {"items": [{"feed": i["feed"], "title": i["title"], "published": i["published_iso"][:10],
                       "cves": i["cves"], "link": i["link"], "category": i["category"]} for i in items],
            "stats": ti.stats()}


@tool("Find recent threat-intelligence / news items that mention a specific CVE.",
      risk=Risk.SAFE, taints=True, group="security", params={"cve": "the CVE id"})
def threat_intel_for_cve(ctx: ToolContext, cve: str) -> dict:
    items = _threat(ctx).latest(limit=20, cve=cve.strip())
    return {"cve": cve.strip().upper(), "mentions": len(items),
            "items": [{"feed": i["feed"], "title": i["title"], "published": i["published_iso"][:10],
                       "link": i["link"]} for i in items],
            "note": "If this CVE affects your systems, its public discussion raises the priority."}


@tool("Cross-reference your stored security findings with current threat intelligence: which "
      "of your findings' CVEs are being discussed in the news right now.", risk=Risk.SAFE,
      taints=True, group="security")
def findings_in_the_news(ctx: ToolContext) -> dict:
    findings = _store(ctx).list(limit=1000)
    hits = _threat(ctx).correlate_findings(findings)
    return {"matches": len(hits), "items": hits[:25],
            "note": "These findings reference CVEs currently in the security news — prioritize them."}


@tool("List the threat-intelligence feeds JARVIS follows.", risk=Risk.SAFE, group="security")
def threat_feeds(ctx: ToolContext) -> dict:
    feeds = _threat(ctx).feeds()
    return {"feeds": [f.to_dict() for f in feeds],
            "note": "Add one with add_threat_feed (an RSS/Atom URL). X/Twitter can't be followed "
                    "directly (it needs login and forbids scraping); use a source's RSS feed."}


@tool("Add a threat-intelligence RSS/Atom feed to follow. Use the source's feed URL (not an "
      "X/Twitter page, which can't be scraped).", risk=Risk.LOW, group="security", params={
          "name": "a short name for the feed", "url": "the RSS/Atom feed URL (https)",
          "category": "news | breaches | advisories | ransomware | research"},
      describe=lambda a: f"Follow threat feed {a.get('name')} ({a.get('url')})")
def add_threat_feed(ctx: ToolContext, name: str, url: str, category: str = "news") -> str:
    try:
        feed = _threat(ctx).add_feed(name, url, category)
    except (ValueError, RuntimeError) as exc:
        raise ToolError(str(exc)) from None
    return f"Now following {feed.name} ({feed.url}). Run threat_intel_refresh to pull it."


@tool("Stop following a threat-intelligence feed (by its name or URL).", risk=Risk.LOW, group="security")
def remove_threat_feed(ctx: ToolContext, name_or_url: str) -> str:
    return "Removed." if _threat(ctx).remove_feed(name_or_url.strip()) else \
        "No custom feed by that name/URL (built-in feeds can't be removed, only added to)."
