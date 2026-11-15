"""Attack-surface discovery and DNS security — passive, read-only.

* Subdomain discovery from Certificate Transparency logs (crt.sh): passive OSINT, no
  traffic to the target, so it is safe for any authorized domain.
* DNS security posture over DNS-over-HTTPS: SPF, DMARC, CAA, DNSSEC, wildcard — the
  email-spoofing and certificate-issuance controls, which are configuration, not attacks.

Active, intrusive scanning (port scans, web fuzzing) lives in netscan.py and needs
approval; this module touches only public logs and the DNS system.
"""
from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request

from ..findings import Finding, Severity

CRTSH = "https://crt.sh/?q=%25.{domain}&output=json"
DOH = "https://dns.google/resolve"
_UA = "JARVIS-security-assessment"
_HOST_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_\-.]{0,253}[a-z0-9_])?$")


def _get_json(url: str, timeout: float = 25, retries: int = 1):
    import time
    last: Exception | None = None
    for attempt in range(retries + 1):
        req = urllib.request.Request(url, headers={"User-Agent": _UA, "Accept": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read(8_000_000))
        except (urllib.error.URLError, OSError, ValueError, TimeoutError) as exc:
            last = exc
            if attempt < retries:
                time.sleep(2 * (attempt + 1))
    raise last if last else RuntimeError("request failed")


def _dns(name: str, rtype: str) -> dict:
    return _get_json(f"{DOH}?name={urllib.parse.quote(name)}&type={rtype}")


def _answers(name: str, rtype: str) -> list[str]:
    try:
        d = _dns(name, rtype)
    except (urllib.error.URLError, OSError, ValueError, TimeoutError):  # noqa: F821
        return []
    return [a.get("data", "").strip('"') for a in d.get("Answer", []) if a.get("type")]


def discover_subdomains(domain: str, limit: int = 500) -> tuple[list[str], list[Finding]]:
    """Passively enumerate subdomains of an authorized domain via CT logs."""
    domain = domain.lower().strip(".")
    subs: set[str] = set()
    unavailable = False
    try:
        for row in _get_json(CRTSH.format(domain=urllib.parse.quote(domain)), timeout=40, retries=2) or []:
            for nm in str(row.get("name_value", "")).splitlines():
                nm = nm.strip().lower().lstrip("*.")
                if nm.endswith("." + domain) or nm == domain:
                    if _HOST_RE.match(nm):
                        subs.add(nm)
            if len(subs) >= limit:
                break
    except (urllib.error.URLError, OSError, ValueError, TimeoutError):  # noqa: F821
        unavailable = True
    hosts = sorted(subs)[:limit]
    findings: list[Finding] = []
    if unavailable and not hosts:
        findings.append(Finding(
            title="Certificate-transparency lookup was unavailable", scanner="ct-logs",
            severity=Severity.INFO, target=domain, category="attack-surface", location=domain,
            confidence="high", description="crt.sh did not respond (it is often rate-limited). "
            "This is not a result for the domain — retry later.",
            recommendation="Re-run subdomain discovery in a few minutes."))
    if len(hosts) > 1:
        findings.append(Finding(
            title=f"{len(hosts)} subdomains found in certificate transparency logs",
            scanner="ct-logs", severity=Severity.INFO, target=domain, category="attack-surface",
            location=domain, attack=["T1596.001"], confidence="high",
            description="Public CT logs reveal these names. Each is a potential entry point; check "
                        "that none are forgotten, unmaintained or staging hosts exposed by mistake.",
            evidence=", ".join(hosts[:25]) + (" …" if len(hosts) > 25 else ""),
            recommendation="Review the list; decommission or protect any host you don't expect to be public.",
            raw={"subdomains": hosts}))
    return hosts, findings


def check_dns_security(domain: str) -> list[Finding]:
    """SPF / DMARC / CAA / DNSSEC posture — email-spoofing and cert-issuance controls."""
    domain = domain.lower().strip(".")
    findings: list[Finding] = []
    txt = _answers(domain, "TXT")
    has_mx = bool(_answers(domain, "MX"))
    spf = [t for t in txt if t.lower().startswith("v=spf1")]
    if has_mx and not spf:
        findings.append(Finding(title="No SPF record", scanner="dns", severity=Severity.MEDIUM,
            target=domain, category="dns", location=domain, cwe=["CWE-290"], attack=["T1566"],
            description="This domain receives mail but has no SPF record, so others can more easily "
                        "spoof mail from it.",
            recommendation="Publish an SPF TXT record listing authorized senders (e.g. 'v=spf1 include:… -all').",
            confidence="high"))
    elif spf and "+all" in spf[0].lower():
        findings.append(Finding(title="SPF record allows any sender (+all)", scanner="dns",
            severity=Severity.MEDIUM, target=domain, category="dns", location=domain, attack=["T1566"],
            description="An SPF record ending in '+all' authorizes every sender, defeating its purpose.",
            recommendation="End the SPF record with '-all' (or '~all').", evidence=spf[0], confidence="high"))
    dmarc = _answers("_dmarc." + domain, "TXT")
    dmarc_rec = [t for t in dmarc if t.lower().startswith("v=dmarc1")]
    if has_mx and not dmarc_rec:
        findings.append(Finding(title="No DMARC record", scanner="dns", severity=Severity.MEDIUM,
            target=domain, category="dns", location="_dmarc." + domain, cwe=["CWE-290"], attack=["T1566"],
            description="No DMARC policy, so receivers get no instruction on handling spoofed mail.",
            recommendation="Publish a DMARC record, starting with 'v=DMARC1; p=none' to monitor, then enforce.",
            confidence="high"))
    elif dmarc_rec and re.search(r"p=none", dmarc_rec[0], re.I):
        findings.append(Finding(title="DMARC policy is 'none' (monitor only)", scanner="dns",
            severity=Severity.LOW, target=domain, category="dns", location="_dmarc." + domain,
            description="DMARC is set to p=none, which only reports; it does not block spoofed mail.",
            recommendation="Move to 'p=quarantine' then 'p=reject' once your legitimate senders pass.",
            evidence=dmarc_rec[0], confidence="high"))
    caa = _answers(domain, "CAA")
    if not caa:
        findings.append(Finding(title="No CAA record", scanner="dns", severity=Severity.LOW,
            target=domain, category="dns", location=domain, cwe=["CWE-295"],
            description="Without a CAA record, any CA may issue certificates for this domain.",
            recommendation="Add a CAA record naming the CA(s) you use.", confidence="high"))
    # DNSSEC: the AD flag on a DoH response indicates validated DNSSEC.
    try:
        ad = _dns(domain, "A").get("AD", False)
        if not ad:
            findings.append(Finding(title="DNSSEC not validated", scanner="dns", severity=Severity.INFO,
                target=domain, category="dns", location=domain, attack=["T1557.002"],
                description="Responses are not DNSSEC-signed/validated, so DNS answers are easier to spoof.",
                recommendation="Enable DNSSEC at your DNS provider and registrar.", confidence="medium"))
    except (urllib.error.URLError, OSError, ValueError):  # noqa: F821
        pass
    return findings
