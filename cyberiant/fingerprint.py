"""Service & technology fingerprinting (spec §4 / §7 input).

Turns what a host actually exposes — TCP service banners, HTTP response
headers, a <meta generator> tag — into concrete (product, version) observations
that the CVE/KEV correlation layer (vulnmatch.py) can act on.

Non-fabrication is the rule: a product/version is only ever emitted when the
observed text LITERALLY contains it. A generic `name/version` token is kept at
low confidence; nothing is inferred or invented. Pure stdlib + httpx (GET/HEAD
only, so net.py's read-only egress guarantee covers the HTTP probes).
"""
from __future__ import annotations

import re
import socket
import ssl

from . import recon

# Ports we know how to speak to, and how.
HTTP_PORTS = {80, 8080, 8000, 8888, 591}
HTTPS_PORTS = {443, 8443, 9443}
_SERVICE = {21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
            110: "pop3", 143: "imap", 443: "https", 465: "smtps", 587: "submission",
            993: "imaps", 995: "pop3s", 3306: "mysql", 5432: "postgres", 6379: "redis",
            8080: "http-alt", 8443: "https-alt", 9200: "elasticsearch", 27017: "mongodb"}
_DEFAULT_PORTS = [21, 22, 25, 80, 110, 143, 443, 3306, 5432, 6379, 8080, 8443, 9200]

# (regex, product) — matched against banners and header values. The FIRST capture
# group is the version. Ordered most-specific first.
_RULES: list[tuple[re.Pattern, str]] = [
    (re.compile(r"OpenSSH[_/]([0-9][^\s,;]*)", re.I), "OpenSSH"),
    (re.compile(r"\bnginx/([\d.]+)", re.I), "nginx"),
    (re.compile(r"Apache/([\d.]+)", re.I), "Apache httpd"),
    (re.compile(r"Microsoft-IIS/([\d.]+)", re.I), "Microsoft IIS"),
    (re.compile(r"\bPHP/([\d.]+)", re.I), "PHP"),
    (re.compile(r"OpenSSL/([\w.]+)", re.I), "OpenSSL"),
    (re.compile(r"\bProFTPD\s+([\d.]+)", re.I), "ProFTPD"),
    (re.compile(r"\bvsftpd\s+([\d.]+)", re.I), "vsftpd"),
    (re.compile(r"Postfix", re.I), "Postfix"),
    (re.compile(r"Exim\s+([\d.]+)", re.I), "Exim"),
    (re.compile(r"\bMySQL[\s/]*([\d.]+)", re.I), "MySQL"),
    (re.compile(r"\bRedis[\s_]*(?:server[\s_]*)?v?=?([\d.]+)", re.I), "Redis"),
    (re.compile(r"Jetty\(([\d.]+)", re.I), "Jetty"),
    (re.compile(r"Tomcat/?([\d.]+)?", re.I), "Apache Tomcat"),
    (re.compile(r"\bWordPress\s+([\d.]+)", re.I), "WordPress"),
    (re.compile(r"Drupal\s*([\d.]+)?", re.I), "Drupal"),
]
# Low-confidence generic fallback: "product/1.2.3".
_GENERIC = re.compile(r"\b([A-Za-z][\w.+-]{1,30})/([0-9]+(?:\.[0-9]+){0,3}[A-Za-z0-9.+_-]*)")


def _extract(text: str, source: str) -> list[dict]:
    """Pull (product, version) observations out of a single banner/header value."""
    if not text:
        return []
    out: list[dict] = []
    seen: set[tuple[str, str]] = set()
    snippet = " ".join(text.split())[:200]
    for rx, product in _RULES:
        m = rx.search(text)
        if m:
            ver = (m.group(1) if m.groups() else "") or ""
            key = (product.lower(), ver)
            if key not in seen:
                seen.add(key)
                out.append({"product": product, "version": ver, "evidence": snippet,
                            "source": source, "confidence": 0.85 if ver else 0.6})
    if not out:  # generic fallback only if nothing specific matched
        for m in _GENERIC.finditer(text):
            prod, ver = m.group(1), m.group(2)
            if prod.lower() in ("mozilla", "text", "charset"):  # noise
                continue
            key = (prod.lower(), ver)
            if key not in seen:
                seen.add(key)
                out.append({"product": prod, "version": ver, "evidence": snippet,
                            "source": source, "confidence": 0.4})
            if len(out) >= 4:
                break
    return out


def _recv_banner(host: str, port: int, timeout: float = 4.0) -> str:
    """Grab a plaintext service greeting (ssh/ftp/smtp/pop/imap speak first)."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            try:
                data = s.recv(256)
            except Exception:
                data = b""
            if not data:  # some services wait for a nudge
                try:
                    s.sendall(b"\r\n")
                    data = s.recv(256)
                except Exception:
                    data = b""
            return data.decode("latin-1", errors="replace").strip()
    except Exception:
        return ""


def _http_probe(host: str, scheme: str, port: int, timeout: float = 10.0) -> dict:
    """GET the root over HTTP(S); return headers of interest + a generator tag."""
    import httpx
    url = f"{scheme}://{host}" + ("" if port in (80, 443) else f":{port}")
    try:
        r = httpx.get(url, timeout=timeout, follow_redirects=True,
                      headers={"User-Agent": "cyberiant-fingerprint"})
    except Exception as e:  # noqa: BLE001 — egress block or network error is non-fatal
        return {"error": f"{type(e).__name__}", "url": url}
    hdr = r.headers
    interesting = {}
    for k in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version",
              "x-generator", "x-drupal-cache", "via", "x-runtime"):
        if k in hdr:
            interesting[k] = hdr[k]
    gen = ""
    m = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', r.text or "", re.I)
    if m:
        gen = m.group(1).strip()
    return {"url": str(r.url), "status": r.status_code, "headers": interesting, "generator": gen}


def fingerprint_host(host: str, ports: list[int] | None = None, *, timeout: float = 5.0) -> dict:
    """Fingerprint one host: resolve, probe the given/default ports, and extract
    product/version observations. Returns
    {host, ips, services:[{port, service, open, banner/http, products}], products}."""
    host = recon.normalize_domain(host) or host.strip()
    ips = recon.resolve_host(host)
    scan = [int(p) for p in (ports or _DEFAULT_PORTS) if 0 < int(p) < 65536]
    services: list[dict] = []
    all_products: list[dict] = []

    def add_products(prods: list[dict]):
        for p in prods:
            if not any(p["product"].lower() == q["product"].lower() and p["version"] == q["version"]
                       for q in all_products):
                all_products.append(p)

    for port in scan:
        svc = {"port": port, "service": _SERVICE.get(port, "?"), "open": False, "products": []}
        if port in HTTP_PORTS or port in HTTPS_PORTS:
            scheme = "https" if port in HTTPS_PORTS else "http"
            info = _http_probe(host, scheme, port, timeout=timeout + 5)
            if "error" not in info:
                svc["open"] = True
                svc["http"] = {"status": info["status"], "headers": info["headers"],
                               "generator": info["generator"]}
                prods: list[dict] = []
                for hk, hv in info["headers"].items():
                    prods += _extract(hv, f"http:{hk}")
                if info["generator"]:
                    prods += _extract(info["generator"], "http:generator")
                svc["products"] = prods
                add_products(prods)
        else:
            banner = _recv_banner(host, port, timeout=timeout)
            if banner:
                svc["open"] = True
                svc["banner"] = banner[:200]
                prods = _extract(banner, f"banner:{port}")
                svc["products"] = prods
                add_products(prods)
        if svc["open"]:
            services.append(svc)

    return {"host": host, "ips": ips, "services": services, "products": all_products}


def summarize(fp: dict) -> str:
    """Compact human-readable summary of a fingerprint result."""
    lines = [f"fingerprint {fp['host']} ({', '.join(fp['ips']) or 'no A/AAAA'}): "
             f"{len(fp['services'])} open service(s)"]
    for s in fp["services"]:
        tag = ", ".join(f"{p['product']} {p['version']}".strip() for p in s["products"]) or \
            (s.get("banner") or (f"HTTP {s.get('http', {}).get('status')}" if "http" in s else "open"))
        lines.append(f"  {s['port']}/{s['service']}: {tag}")
    return "\n".join(lines)
