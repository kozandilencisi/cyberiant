"""Passive subdomain + IP reconnaissance — the part that actually *digs*.

Unlike tools.py (reference docs) and ops.py/agent.py (which only orchestrate
externally-installed binaries like subfinder/dnsx), this module PERFORMS the work
itself, with nothing to install:

  * Subdomain discovery via Certificate Transparency (crt.sh JSON) — a plain HTTP
    GET, which the egress guard (net.py) already permits (read-only internet). No
    document leaves the machine; we only pull public CT log data IN.
  * IP resolution via the stdlib resolver (socket.getaddrinfo) — DNS over UDP/53,
    not HTTP, so it works regardless of the HTTP egress policy.

The result is grouped by IP so shared-hosting / infrastructure clustering is
obvious ("which subdomains answer on the same address"). OSINT only: CT logs and
DNS are public data, and nothing here sends traffic to the target's own services
beyond ordinary name resolution. Use on domains you own or are authorized to map.
"""
from __future__ import annotations

import concurrent.futures as _f
import socket
from urllib.parse import urlsplit


def normalize_domain(raw: str) -> str:
    """Accept a URL, host, or bare domain and return the lowercase registrable host."""
    s = (raw or "").strip().lower()
    if "://" in s:
        s = urlsplit(s).hostname or s
    else:
        s = s.split("/")[0]
    s = s.split("@")[-1].split(":")[0]          # drop user@ and :port
    return s.strip(".").lstrip("*.")


def _keep(name: str, domain: str, into: set[str]) -> None:
    """Normalise a raw cert name and keep it if it belongs under *domain*."""
    for n in str(name or "").replace(",", "\n").splitlines():
        n = n.strip().lower().lstrip("*.").strip(".")
        if not n or "@" in n:
            continue
        if n == domain or n.endswith("." + domain):
            into.add(n)


def _ct_crtsh(domain: str, names: set[str], timeout: float, attempts: int = 3) -> bool:
    """crt.sh — the primary CT source. Retries on the empty/429 responses crt.sh
    hands out when rate-limited. Returns True if it got usable data."""
    import json
    import time

    import httpx

    from . import net
    for i in range(attempts):
        try:
            r = httpx.get("https://crt.sh/", params={"q": f"%.{domain}", "output": "json"},
                          timeout=timeout, follow_redirects=True,
                          headers={"User-Agent": "cyberiant-recon"})
        except net.EgressBlocked:
            raise
        except Exception:
            r = None
        if r is not None and r.status_code == 200 and r.text.strip():
            try:
                rows = r.json()
            except Exception:
                rows = [json.loads(ln) for ln in r.text.splitlines() if ln.strip().startswith("{")]
            for row in rows or []:
                _keep(row.get("name_value"), domain, names)
                _keep(row.get("common_name"), domain, names)
            return True
        if i < attempts - 1:
            time.sleep(2.0 * (i + 1))            # back off a rate-limited crt.sh
    return False


def _ct_certspotter(domain: str, names: set[str], timeout: float) -> bool:
    """certspotter — fallback CT source (used only if crt.sh yields nothing)."""
    import httpx

    from . import net
    try:
        r = httpx.get("https://api.certspotter.com/v1/issuances",
                      params={"domain": domain, "include_subdomains": "true",
                              "expand": "dns_names"},
                      timeout=timeout, follow_redirects=True,
                      headers={"User-Agent": "cyberiant-recon"})
        if r.status_code != 200 or not r.text.strip():
            return False
        for issuance in r.json() or []:
            for n in issuance.get("dns_names") or []:
                _keep(n, domain, names)
        return True
    except net.EgressBlocked:
        raise
    except Exception:
        return False


def _ct_names(domain: str, timeout: float = 45.0) -> set[str]:
    """Discover subdomains of *domain* from Certificate Transparency logs.

    Primary source crt.sh (with backoff on its rate limiting); falls back to
    certspotter only if crt.sh returns nothing. Best-effort: on no usable data it
    returns an empty set. An EgressBlocked (internet off) propagates so the caller
    can report it."""
    from . import net
    net.install()                                # ensure the egress policy is active
    names: set[str] = set()
    try:
        got = _ct_crtsh(domain, names, timeout)
        if not got or not names:
            _ct_certspotter(domain, names, timeout)
    except net.EgressBlocked:
        raise
    except Exception:
        pass
    return names


def resolve_host(host: str, timeout: float = 3.0) -> list[str]:
    """Resolve *host* to its A/AAAA addresses via the system resolver. [] on failure."""
    ips: set[str] = set()
    old = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(timeout)
        for info in socket.getaddrinfo(host, None):
            addr = info[4][0]
            if addr:
                ips.add(addr)
    except Exception:
        pass
    finally:
        socket.setdefaulttimeout(old)
    return sorted(ips, key=lambda a: (":" in a, a))   # IPv4 first, then IPv6


def enumerate_domain(domain: str, do_resolve: bool = True, limit: int = 0,
                     workers: int = 25, progress=None) -> dict:
    """Full passive map of *domain*.

    Returns {domain, subdomains:[...], hosts:[{host, ips:[...]}], by_ip:{ip:[hosts]},
             unresolved:[...], stats:{...}, ct_error:bool}.
    *progress*, if given, is called with short status strings.
    """
    domain = normalize_domain(domain)

    def _say(m):
        if progress:
            try:
                progress(m)
            except Exception:
                pass

    ct_error = False
    _say(f"querying Certificate Transparency logs for {domain} …")
    try:
        found = _ct_names(domain)
    except Exception:
        found = set()
        ct_error = True
    found.add(domain)                            # always include the apex
    subdomains = sorted(found)
    _say(f"found {len(subdomains)} unique hostname(s) in CT logs")

    hosts: list[dict] = []
    by_ip: dict[str, list[str]] = {}
    unresolved: list[str] = []

    if do_resolve and subdomains:
        targets = subdomains[:limit] if limit and limit > 0 else subdomains
        _say(f"resolving {len(targets)} host(s) to IPs …")
        results: dict[str, list[str]] = {}
        with _f.ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
            fut = {ex.submit(resolve_host, h): h for h in targets}
            for f in _f.as_completed(fut):
                results[fut[f]] = f.result()
        for h in targets:
            ips = results.get(h, [])
            hosts.append({"host": h, "ips": ips})
            if ips:
                for ip in ips:
                    by_ip.setdefault(ip, []).append(h)
            else:
                unresolved.append(h)
        for ip in by_ip:
            by_ip[ip] = sorted(set(by_ip[ip]))

    stats = {
        "subdomains": len(subdomains),
        "resolved": len([h for h in hosts if h["ips"]]),
        "unresolved": len(unresolved),
        "distinct_ips": len(by_ip),
    }
    return {
        "domain": domain, "subdomains": subdomains, "hosts": hosts,
        "by_ip": dict(sorted(by_ip.items(), key=lambda kv: (-len(kv[1]), kv[0]))),
        "unresolved": unresolved, "stats": stats, "ct_error": ct_error,
    }
