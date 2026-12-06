"""Autonomous operator — the agent that ACTS, not just explains.

Given a GOAL and an authorized SCOPE, the local model drives a loop: it picks the
next built-in action, CYBERIANT runs it (no per-step approval), reads the result,
and chooses the next step until it has an answer — then writes a findings report.
This is the ARTEX-style "it does the work" mode.

Design / safety:
  * Built-in, Python-native tools — nothing to install (recon, DNS, HTTP probe,
    TLS cert, TCP port scan, CVE lookup, RDAP whois). Active but NON-DESTRUCTIVE.
  * Scope is DEFAULT-DENY. Every action that touches a host is checked against the
    authorized scope; assets discovered under an in-scope domain (its subdomains
    and the IPs they resolve to) are auto-added so the agent can pivot, but it can
    never wander off the authorized target's own footprint.
  * Authorization is confirmed ONCE up front by the caller (CLI), then the loop is
    fully autonomous — matching how a human operator works an engagement.
  * Data-destructive / exploitation tooling (sqlmap --dump, metasploit, …) is NOT
    in this registry; that stays in the approval-gated `ops` engine. And net.py's
    guarantee holds throughout: documents are never uploaded, internet stays
    read-only.
"""
from __future__ import annotations

import concurrent.futures as _f
import ipaddress
import json
import re
import socket
import ssl
from urllib.parse import urlsplit

from . import llm, recon


# ── scope (default-deny, with discovery-driven expansion) ────────────────────
class Scope:
    def __init__(self, targets: list[str]):
        self.domains: set[str] = set()
        self.hosts: set[str] = set()
        self.ips: set[str] = set()
        self.cidrs: list = []
        for t in targets:
            self.add(t, seed=True)

    @staticmethod
    def _norm(t: str) -> str:
        t = (t or "").strip().lower()
        if "://" in t:
            t = urlsplit(t).hostname or t
        return t.split("/")[0].split("@")[-1].split(":")[0].strip(".")

    def add(self, t: str, seed: bool = False) -> None:
        raw = (t or "").strip().lower()
        if seed and "/" in raw and raw.count(".") >= 1:
            try:
                self.cidrs.append(ipaddress.ip_network(raw, strict=False))
                return
            except ValueError:
                pass
        h = self._norm(t)
        if not h:
            return
        try:
            ipaddress.ip_address(h)
            self.ips.add(h)
            return
        except ValueError:
            pass
        # a bare registrable-looking seed is treated as a domain (covers subdomains)
        if seed and h.count(".") >= 1:
            self.domains.add(h)
        self.hosts.add(h)

    def allows(self, target: str) -> bool:
        h = self._norm(target)
        if not h:
            return False
        try:
            ip = ipaddress.ip_address(h)
            if h in self.ips:
                return True
            return any(ip in n for n in self.cidrs)
        except ValueError:
            pass
        if h in self.hosts:
            return True
        return any(h == d or h.endswith("." + d) for d in self.domains)

    def describe(self) -> str:
        parts = sorted(self.domains) + sorted(self.hosts - self.domains) + \
            sorted(self.ips) + [str(c) for c in self.cidrs]
        return ", ".join(dict.fromkeys(parts)) or "(empty)"


# ── built-in tools (each returns concise structured text the model can read) ──
_DEFAULT_PORTS = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445,
                  993, 995, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200]


def _tool_recon(args, scope: Scope) -> str:
    dom = recon.normalize_domain(args.get("domain") or args.get("target") or "")
    if not dom or not scope.allows(dom):
        return f"[refused] '{dom}' is out of scope."
    data = recon.enumerate_domain(dom, do_resolve=True, limit=int(args.get("limit") or 0) or 0)
    for h in data["hosts"]:
        scope.hosts.add(h["host"])
        for ip in h["ips"]:
            scope.ips.add(ip)
    lines = [f"recon {dom}: {data['stats']['subdomains']} subdomains, "
             f"{data['stats']['distinct_ips']} distinct IPs."]
    for h in data["hosts"][:60]:
        lines.append(f"  {h['host']} -> {', '.join(h['ips']) or '(no A/AAAA)'}")
    if data["by_ip"]:
        lines.append("shared IPs:")
        for ip, hs in list(data["by_ip"].items())[:15]:
            lines.append(f"  {ip}: {', '.join(hs)}")
    return "\n".join(lines)


def _tool_dns(args, scope: Scope) -> str:
    host = Scope._norm(args.get("host") or args.get("target") or "")
    if not host or not scope.allows(host):
        return f"[refused] '{host}' is out of scope."
    ips = recon.resolve_host(host)
    for ip in ips:
        scope.ips.add(ip)
    # Reverse DNS can block on the OS resolver with no socket timeout; run it in a
    # daemon thread with a hard wall-clock cap so a blackholed PTR server can never
    # stall the autonomous loop (constraint: slow lookups must not hang the scan).
    import threading
    rev: list[str] = []

    def _do_ptr() -> None:
        for ip in ips[:4]:
            try:
                rev.append(f"{ip} -> {socket.gethostbyaddr(ip)[0]}")
            except Exception:
                pass

    th = threading.Thread(target=_do_ptr, daemon=True)
    th.start()
    th.join(timeout=4.0)
    out = [f"dns {host}: {', '.join(ips) or '(no record)'}"]
    rev_snapshot = list(rev)
    if rev_snapshot:
        out.append("ptr: " + "; ".join(rev_snapshot))
    return "\n".join(out)


def _tool_http(args, scope: Scope) -> str:
    import httpx
    url = (args.get("url") or args.get("target") or "").strip()
    if url and "://" not in url:
        url = "https://" + url
    host = Scope._norm(url)
    if not host or not scope.allows(host):
        return f"[refused] '{host}' is out of scope."
    try:
        r = httpx.get(url, timeout=15, follow_redirects=True,
                      headers={"User-Agent": "cyberiant-operator"})
        title = ""
        m = re.search(r"<title[^>]*>(.*?)</title>", r.text, re.I | re.S)
        if m:
            title = " ".join(m.group(1).split())[:120]
        hdr = r.headers
        tech = ", ".join(f"{k}={hdr[k]}" for k in ("server", "x-powered-by", "via") if k in hdr)
        return (f"http {url} -> {r.status_code} (final {r.url})\n"
                f"  title: {title or '(none)'}\n  {tech or 'no server/tech headers'}")
    except Exception as e:  # noqa: BLE001
        return f"http {url}: error {type(e).__name__}: {str(e)[:120]}"


def _tool_tls(args, scope: Scope) -> str:
    host = Scope._norm(args.get("host") or args.get("target") or "")
    port = int(args.get("port") or 443)
    if not host or not scope.allows(host):
        return f"[refused] '{host}' is out of scope."
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                cert = ss.getpeercert()
        subj = dict(x[0] for x in cert.get("subject", [])).get("commonName", "?")
        issuer = dict(x[0] for x in cert.get("issuer", [])).get("commonName", "?")
        sans = [v for (t, v) in cert.get("subjectAltName", []) if t == "DNS"]
        return (f"tls {host}:{port} CN={subj} issuer={issuer} "
                f"valid {cert.get('notBefore')}..{cert.get('notAfter')}\n"
                f"  SAN: {', '.join(sans[:20])}")
    except Exception as e:  # noqa: BLE001
        return f"tls {host}:{port}: error {type(e).__name__}: {str(e)[:120]}"


def _scan_one(host: str, port: int, timeout: float = 1.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False


def _tool_ports(args, scope: Scope) -> str:
    host = Scope._norm(args.get("host") or args.get("target") or "")
    if not host or not scope.allows(host):
        return f"[refused] '{host}' is out of scope."
    ports = args.get("ports")
    if isinstance(ports, str):
        ports = [int(p) for p in re.findall(r"\d+", ports)]
    if not ports:
        ports = _DEFAULT_PORTS
    ports = [p for p in ports if 0 < int(p) < 65536][:200]
    open_ports: list[int] = []
    with _f.ThreadPoolExecutor(max_workers=50) as ex:
        fut = {ex.submit(_scan_one, host, p): p for p in ports}
        for f in _f.as_completed(fut):
            if f.result():
                open_ports.append(fut[f])
    open_ports.sort()
    named = {21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
             110: "pop3", 135: "msrpc", 139: "netbios", 143: "imap", 443: "https",
             445: "smb", 993: "imaps", 995: "pop3s", 1433: "mssql", 1521: "oracle",
             3306: "mysql", 3389: "rdp", 5432: "postgres", 5900: "vnc", 6379: "redis",
             8080: "http-alt", 8443: "https-alt", 9200: "elasticsearch"}
    if not open_ports:
        return f"ports {host}: none open (of {len(ports)} scanned)"
    return f"ports {host}: " + ", ".join(f"{p}/{named.get(p, '?')}" for p in open_ports)


def _tool_cve(args, scope: Scope) -> str:
    cid = (args.get("id") or args.get("cve") or args.get("target") or "").upper().strip()
    if not re.match(r"CVE-\d{4}-\d+", cid):
        return "[bad args] cve needs an id like CVE-2024-3094."
    try:
        from . import research
        rec = research.fetch_cve(cid)
        if not rec:
            return f"cve {cid}: not found / no network."
        return (f"cve {cid}: severity={rec.get('severity')} CVSS={rec.get('cvss')} "
                f"vector={rec.get('attack_vector')} CWE={rec.get('root_cause')}\n"
                f"  {(rec.get('description') or '')[:300]}")
    except Exception as e:  # noqa: BLE001
        return f"cve {cid}: error {type(e).__name__}: {str(e)[:120]}"


def _tool_rdap(args, scope: Scope) -> str:
    import httpx
    dom = recon.normalize_domain(args.get("domain") or args.get("target") or "")
    if not dom or not scope.allows(dom):
        return f"[refused] '{dom}' is out of scope."
    try:
        r = httpx.get(f"https://rdap.org/domain/{dom}", timeout=15, follow_redirects=True,
                      headers={"User-Agent": "cyberiant-operator"})
        if r.status_code != 200:
            return f"rdap {dom}: HTTP {r.status_code}"
        d = r.json()
        events = {e.get("eventAction"): e.get("eventDate") for e in d.get("events", [])}
        ns = [n.get("ldhName", "") for n in d.get("nameservers", [])]
        return (f"rdap {dom}: status={','.join(d.get('status', []) or [])}\n"
                f"  registered={events.get('registration')} expires={events.get('expiration')}\n"
                f"  nameservers: {', '.join(ns[:8])}")
    except Exception as e:  # noqa: BLE001
        return f"rdap {dom}: error {type(e).__name__}: {str(e)[:120]}"


def _tool_fingerprint(args, scope: Scope) -> str:
    from . import fingerprint
    host = Scope._norm(args.get("host") or args.get("target") or "")
    if not host or not scope.allows(host):
        return f"[refused] '{host}' is out of scope."
    ports = args.get("ports")
    if isinstance(ports, str):
        ports = [int(p) for p in re.findall(r"\d+", ports)]
    try:
        fp = fingerprint.fingerprint_host(host, ports or None)
    except Exception as e:  # noqa: BLE001
        return f"fingerprint {host}: error {type(e).__name__}: {str(e)[:120]}"
    for ip in fp["ips"]:
        scope.ips.add(ip)
    return fingerprint.summarize(fp)


def _tool_cvematch(args, scope: Scope) -> str:
    from . import fingerprint, vulnmatch
    product = (args.get("product") or "").strip()
    version = (args.get("version") or "").strip()
    if product:
        prods = [{"product": product, "version": version,
                  "evidence": "operator-specified", "confidence": 0.7}]
    else:
        host = Scope._norm(args.get("host") or args.get("target") or "")
        if not host or not scope.allows(host):
            return f"[refused] '{host}' is out of scope."
        try:
            fp = fingerprint.fingerprint_host(host)
        except Exception as e:  # noqa: BLE001
            return f"cvematch {host}: fingerprint error {type(e).__name__}: {str(e)[:120]}"
        prods = fp["products"]
        if not prods:
            return f"cvematch {host}: no product/version fingerprinted — nothing to correlate."
    try:
        res = vulnmatch.correlate(prods, max_cves_per=4, max_products=4)
    except Exception as e:  # noqa: BLE001
        return f"cvematch: correlation error {type(e).__name__}: {str(e)[:120]}"
    findings, errs = res["findings"], res["errors"]
    if not findings:
        if errs:   # a failed lookup is NOT 'no CVEs' — say so truthfully
            return "cvematch: CVE lookup unavailable (not a clean result) — " + "; ".join(errs[:2])
        return "cvematch: no candidate CVEs found via NVD/KEV."
    lines = [f"cvematch: {len(findings)} candidate CVE(s) — version-based inference, UNPROVEN on this host:"]
    for f in findings[:12]:
        kev = " [CISA-KEV: exploited in the wild]" if f["known_exploited"] else ""
        mk = " (cpe)" if f.get("match") == "cpe" else ""
        lines.append(f"  {f['cve_id']}{mk} {f['product']} {f['version']} sev={f['severity']} "
                     f"cvss={f['cvss']}{kev}: {f['summary'][:130]}")
    if errs:
        lines.append(f"  [note] some lookups failed (results incomplete): {errs[0]}")
    return "\n".join(lines)


# ── remote-Kali-backed tools (registered only when the Kali box is live) ─────
def _tool_nmap(args, scope: Scope) -> str:
    from . import remote
    host = Scope._norm(args.get("host") or args.get("target") or "")
    if not host or not scope.allows(host):
        return f"[refused] '{host}' is out of scope."
    ports = args.get("ports")
    extra = ["--top-ports", "200"]
    if ports:
        if isinstance(ports, (list, tuple)):
            plist = ",".join(str(int(p)) for p in ports)
        else:
            plist = ",".join(re.findall(r"\d+", str(ports)))
        if plist:
            extra = ["-p", plist]
    r = remote.run(["nmap", "-sV", "-Pn", "-T4"] + extra + [host], timeout=300)
    if not r.ok and not r.output:
        return f"nmap {host}: remote exec failed ({r.error or 'no output'})"
    return f"nmap {host} (on kali):\n{r.output[:3000]}"


def _tool_nuclei(args, scope: Scope) -> str:
    from . import remote
    url = (args.get("url") or args.get("target") or "").strip()
    if url and "://" not in url:
        url = "https://" + url
    host = Scope._norm(url)
    if not host or not scope.allows(host):
        return f"[refused] '{host}' is out of scope."
    sev = ",".join(s for s in re.split(r"[,\s]+", str(args.get("severity") or "medium,high,critical"))
                   if s in ("info", "low", "medium", "high", "critical")) or "medium,high,critical"
    r = remote.run(["nuclei", "-u", url, "-silent", "-nc", "-rl", "50",
                    "-timeout", "5", "-severity", sev], timeout=300)
    if not r.ok and not r.output:
        return f"nuclei {url}: remote exec failed ({r.error or 'no output'})"
    return f"nuclei {url} (on kali):\n{(r.output.strip() or '(no findings)')[:3000]}"


TOOLS: dict[str, dict] = {
    "recon": {"fn": _tool_recon, "desc": "map a DOMAIN's subdomains + their IPs (CT logs + DNS). args: {domain}"},
    "dns":   {"fn": _tool_dns,   "desc": "resolve a HOST to A/AAAA + reverse PTR. args: {host}"},
    "http":  {"fn": _tool_http,  "desc": "HTTP GET a URL: status, title, server/tech headers. args: {url}"},
    "tls":   {"fn": _tool_tls,   "desc": "read a host's TLS certificate (CN/issuer/SAN/validity). args: {host, port?}"},
    "ports": {"fn": _tool_ports, "desc": "TCP connect-scan common ports on a HOST (active, non-destructive). args: {host, ports?}"},
    "fingerprint": {"fn": _tool_fingerprint, "desc": "fingerprint a HOST's services → product/version from banners + HTTP headers. args: {host, ports?}"},
    "cvematch": {"fn": _tool_cvematch, "desc": "correlate fingerprinted software with NVD + CISA KEV → candidate CVEs (inference, NOT proof). args: {host} or {product, version}"},
    "cve":   {"fn": _tool_cve,   "desc": "look up a specific CVE by id from NVD. args: {id}"},
    "rdap":  {"fn": _tool_rdap,  "desc": "RDAP whois for a DOMAIN (registrar, dates, nameservers). args: {domain}"},
}

# Higher-fidelity tools that need a real toolset — added to the active set only
# when the remote Kali backend is reachable + authenticated. Still non-destructive.
_KALI_TOOLS: dict[str, dict] = {
    "nmap":   {"fn": _tool_nmap,   "desc": "nmap -sV service/version scan on the remote KALI box (active, non-destructive). args: {host, ports?}"},
    "nuclei": {"fn": _tool_nuclei, "desc": "nuclei templated vulnerability scan on the remote KALI box (non-destructive detection). args: {url, severity?}"},
}


def _active_tools() -> dict[str, dict]:
    """Base Python-native tools, plus the Kali-backed ones when the box is live."""
    active = dict(TOOLS)
    try:
        from . import remote
        if remote.available():
            active.update(_KALI_TOOLS)
    except Exception:
        pass
    return active


def _system_prompt(scope: Scope, tools: dict | None = None) -> str:
    tools = tools or TOOLS
    cat = "\n".join(f"  - {n}: {t['desc']}" for n, t in tools.items())
    return (
        "You are CYBERIANT operating AUTONOMOUSLY on the user's OWN or explicitly "
        "AUTHORIZED targets. You accomplish the GOAL by calling built-in tools and "
        "reading their output — you DO the work, you do not just describe it.\n\n"
        f"AUTHORIZED SCOPE: {scope.describe()}\n"
        "Only act on hosts/domains within scope (and assets discovered under them). "
        "Never target anything else.\n\n"
        "AVAILABLE TOOLS:\n" + cat + "\n\n"
        "Respond with EXACTLY these lines and nothing else:\n"
        "THOUGHT: <one line: what you learned and why this next step>\n"
        "ACTION: <one tool name from the list, or DONE>\n"
        "ARGS: <a single-line JSON object of arguments, or {}>\n"
        "Call ONE tool per turn. Start broad (recon/rdap), then resolve, probe, scan, "
        "and look up CVEs for anything you fingerprint. When the GOAL is met, use "
        "ACTION: DONE and put the final findings summary on the THOUGHT line."
    )


_TAG = re.compile(r"^(THOUGHT|ACTION|ARGS):\s*(.*)$", re.I | re.M)


def _parse(text: str) -> dict:
    g = {m.group(1).upper(): m.group(2).strip() for m in _TAG.finditer(text or "")}
    # strip() then strip("`") can leave "" (e.g. ACTION line is just ```), so split
    # defensively — never index [0] on a possibly-empty list.
    _act_parts = (g.get("ACTION") or "").strip().strip("`").split()
    action = _act_parts[0].lower() if _act_parts else ""
    raw_args = g.get("ARGS") or "{}"
    args: dict = {}
    try:
        args = json.loads(raw_args)
        if not isinstance(args, dict):
            args = {}
    except Exception:
        m = re.search(r"\{.*\}", raw_args, re.S)
        if m:
            try:
                args = json.loads(m.group(0))
            except Exception:
                args = {}
    return {"thought": g.get("THOUGHT", ""), "action": action, "args": args,
            "done": action in ("done", "finish", "stop", "")}


# ── independent verification analyst (spec §7 / §C / §11) ───────────────────
FINDING_STATUS = ("discovered", "identified", "suspected", "validated", "demonstrated")

SYSTEM_VERIFY = (
    "You are CYBERIANT's INDEPENDENT VERIFICATION ANALYST. A separate discovery "
    "agent ran reconnaissance and scans against an AUTHORIZED target; its raw tool "
    "OUTPUT is below. Your job is to CHALLENGE that output and produce an "
    "evidence-bound findings list — never to trust it on faith.\n"
    "RULES:\n"
    "1. Every finding MUST quote the exact evidence line(s) from OUTPUT that support "
    "it. If no line in OUTPUT supports it, DO NOT emit that finding.\n"
    "2. NEVER invent ports, versions, CVEs, hosts, or results that are not in OUTPUT.\n"
    "3. 'status' is exactly one of: discovered (an asset/host/IP was observed), "
    "identified (a service or software was identified), suspected (a weakness is "
    "plausible but UNPROVEN by this OUTPUT), validated (the OUTPUT itself proves the "
    "issue). Never use 'validated' or 'demonstrated' without proof present in OUTPUT.\n"
    "4. 'confidence' is 0.0-1.0 and must reflect how directly the evidence supports "
    "the claim; a 'suspected' item must stay low.\n"
    "Respond with ONLY a JSON array and no other text:\n"
    '[{"title":"..","status":"..","confidence":0.0,"evidence":"..","impact":"..",'
    '"recommendation":".."}]'
)


def _verify(goal: str, transcript: list[dict]) -> list[dict]:
    """Adversarial second pass: turn raw tool output into evidence-bound,
    confidence-scored findings. Returns [] rather than ever fabricating."""
    if not transcript:
        return []
    evidence = "\n\n".join(f"$ {t['action']} {json.dumps(t['args'])}\n{t['result']}"
                           for t in transcript)[:9000]
    try:
        out = llm.chat([{"role": "system", "content": SYSTEM_VERIFY},
                        {"role": "user", "content":
                         f"GOAL: {goal}\n\nOUTPUT:\n{evidence}\n\nEmit the findings JSON array now."}],
                       max_tokens=1300)
    except Exception:
        return []
    m = re.search(r"\[.*\]", out.get("content") or "", re.S)
    if not m:
        return []
    try:
        raw = json.loads(m.group(0))
    except Exception:
        return []
    # Grounding backstops for the strongest status tiers (truthfulness constraint):
    #  (a) anti-fabrication — 'validated'/'demonstrated' must be backed by tokens
    #      that actually appear in the raw tool transcript.
    #  (b) inference cap — a CVE association is proof ONLY if an ACTIVE check
    #      (nuclei) confirmed it; a version→CVE correlation (cvematch/cve) is
    #      inference and can never self-promote to 'validated'/'demonstrated'.
    _stop = {"ports", "http", "https", "open", "this", "that", "with", "from", "tcp",
             "the", "and", "server", "title", "host", "none", "port"}
    tnorm = " ".join(" ".join(f"{t['action']} {t['result']}" for t in transcript).lower().split())
    nuclei_norm = " ".join(" ".join(t["result"] for t in transcript
                                    if t.get("action") == "nuclei").lower().split())

    def _grounded(ev: str) -> bool:
        toks = {t for t in re.findall(r"[a-z0-9][a-z0-9.:/_-]{3,}", (ev or "").lower()) if t not in _stop}
        return bool(toks) and sum(1 for t in toks if t in tnorm) >= max(1, len(toks) // 3)

    findings = []
    for f in raw if isinstance(raw, list) else []:
        if not isinstance(f, dict) or not f.get("title"):
            continue
        status = str(f.get("status", "discovered")).lower().strip()
        if status not in FINDING_STATUS:
            status = "suspected"
        ev = str(f.get("evidence", ""))[:400]
        try:
            conf = max(0.0, min(1.0, float(f.get("confidence", 0.5))))
        except Exception:
            conf = 0.5
        if status in ("validated", "demonstrated") and not _grounded(ev):
            status = "suspected"                       # (a) unsupported strong claim → unproven
        if status in ("validated", "demonstrated"):
            cids = re.findall(r"CVE-\d{4}-\d{4,}", ev.upper())
            if cids and not any(c.lower() in nuclei_norm for c in cids):
                status = "suspected"                   # (b) CVE inference is not proof
        if status == "suspected":
            conf = min(conf, 0.6)   # unproven cannot read as high-confidence
        findings.append({
            "title": str(f.get("title"))[:160], "status": status, "confidence": round(conf, 2),
            "evidence": ev, "impact": str(f.get("impact", ""))[:300],
            "recommendation": str(f.get("recommendation", ""))[:300],
        })
    sev = {s: i for i, s in enumerate(FINDING_STATUS)}   # validated/demonstrated rank highest
    findings.sort(key=lambda x: (sev.get(x["status"], 0), x["confidence"]), reverse=True)
    return findings


def run(goal: str, targets: list[str], *, max_steps: int = 14, verify: bool = True, on_event=None) -> dict:
    """Drive the autonomous loop. on_event(kind, payload) streams progress:
    'plan'(thought), 'action'(name,args), 'result'(text), 'done'(summary),
    'findings'(list), 'warn'(text)."""
    scope = Scope(targets)
    active = _active_tools()

    def emit(kind, **kw):
        if on_event:
            try:
                on_event(kind, kw)
            except Exception:
                pass

    if set(active) - set(TOOLS):
        emit("warn", text="remote Kali backend live — nmap/nuclei enabled")
    system = _system_prompt(scope, active)
    history: list[str] = []
    transcript: list[dict] = []
    seen: dict[str, int] = {}
    summary = ""

    for step in range(1, max_steps + 1):
        hist = "\n\n".join(history[-6:]) or "(no actions yet)"
        user = (f"GOAL: {goal}\n\nACTIONS SO FAR AND THEIR OUTPUT:\n{hist}\n\n"
                "Propose the next step.")
        out = llm.chat([{"role": "system", "content": system},
                        {"role": "user", "content": user}], max_tokens=500)
        plan = _parse(out.get("content") or "")
        emit("plan", step=step, thought=plan["thought"])

        if plan["done"] or not plan["action"]:
            summary = plan["thought"] or "done."
            emit("done", summary=summary)
            break
        if plan["action"] not in active:
            history.append(f"[step {step}] invalid action '{plan['action']}' — choose a listed tool.")
            continue

        key = plan["action"] + "|" + json.dumps(plan["args"], sort_keys=True)
        seen[key] = seen.get(key, 0) + 1
        if seen[key] > 2:
            history.append(f"[step {step}] already ran {plan['action']} with those args — move on or finish.")
            continue

        emit("action", step=step, name=plan["action"], args=plan["args"])
        try:
            result = active[plan["action"]]["fn"](plan["args"], scope)
        except Exception as e:  # noqa: BLE001
            result = f"[tool error] {type(e).__name__}: {str(e)[:160]}"
        emit("result", step=step, name=plan["action"], text=result)
        transcript.append({"step": step, "action": plan["action"], "args": plan["args"],
                           "thought": plan["thought"], "result": result})
        history.append(f"[step {step}] {plan['action']} {json.dumps(plan['args'])}\n{result}")
    else:
        # ran out of steps — ask the model for a closing summary
        try:
            out = llm.chat([{"role": "system", "content": system},
                            {"role": "user", "content":
                             f"GOAL: {goal}\n\nFINDINGS:\n" + "\n\n".join(history[-8:]) +
                             "\n\nWrite a concise findings summary."}], max_tokens=600)
            summary = (out.get("content") or "").strip()
        except Exception:
            summary = "(step budget reached)"
        emit("done", summary=summary)

    findings = _verify(goal, transcript) if verify else []
    if findings:
        emit("findings", findings=findings)

    return {"goal": goal, "scope": scope.describe(), "steps": transcript,
            "summary": summary, "findings": findings,
            "ips": sorted(scope.ips), "hosts": sorted(scope.hosts)}
