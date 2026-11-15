"""Built-in web/TLS checks. No external binary needed.

Non-intrusive, read-only analysis of a host you are authorized to test: the TLS
certificate and protocol configuration, and HTTP security headers. These are ordinary
client requests (a TLS handshake and a HEAD/GET), not an attack or a port flood — the
active scanners (nmap, nuclei, zap) live in netscan.py and need approval. Module 3 uses
this as its always-available baseline.
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request

from ..findings import Finding, Severity

WEAK_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}
_SECURITY_HEADERS = {
    "strict-transport-security": ("HSTS not set", Severity.MEDIUM, "CWE-319",
        "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' so browsers only use HTTPS."),
    "content-security-policy": ("No Content-Security-Policy", Severity.MEDIUM, "CWE-693",
        "Add a Content-Security-Policy to limit script sources and reduce XSS impact."),
    "x-content-type-options": ("X-Content-Type-Options not 'nosniff'", Severity.LOW, "CWE-693",
        "Add 'X-Content-Type-Options: nosniff' to stop MIME sniffing."),
    "x-frame-options": ("No clickjacking protection", Severity.LOW, "CWE-1021",
        "Add 'X-Frame-Options: DENY' or a CSP frame-ancestors directive."),
    "referrer-policy": ("No Referrer-Policy", Severity.INFO, "CWE-200",
        "Add a Referrer-Policy (e.g. 'no-referrer' or 'strict-origin-when-cross-origin')."),
}


def check_tls(host: str, port: int = 443, timeout: float = 10) -> list[Finding]:
    target = f"{host}:{port}"
    findings: list[Finding] = []
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE                 # we inspect the cert ourselves, don't reject
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                cert = ss.getpeercert(binary_form=False)
                der = ss.getpeercert(binary_form=True)
                version = ss.version()
                cipher = ss.cipher()
    except (socket.gaierror, socket.timeout, ConnectionError, ssl.SSLError, OSError) as exc:
        return [Finding(title=f"Could not complete TLS handshake with {target}", scanner="tls",
                        severity=Severity.INFO, target=host, category="tls", location=target,
                        description=f"{type(exc).__name__}: {exc}", confidence="high",
                        recommendation="Confirm the host serves HTTPS on this port.")]
    # protocol version
    if version in WEAK_PROTOCOLS:
        findings.append(Finding(
            title=f"Weak TLS protocol offered: {version}", scanner="tls", severity=Severity.HIGH,
            target=host, category="tls", location=target, cwe=["CWE-327"], attack=["T1557"],
            description=f"The server negotiated {version}, which is deprecated and has known weaknesses.",
            recommendation="Disable TLS 1.1 and older; require TLS 1.2+ (prefer 1.3).",
            evidence=f"Negotiated {version} with {cipher[0] if cipher else '?'}", confidence="high"))
    # validate trust/hostname separately for a clear finding
    try:
        vctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as s2:
            with vctx.wrap_socket(s2, server_hostname=host):
                pass
    except ssl.SSLCertVerificationError as exc:
        findings.append(Finding(
            title="TLS certificate is not trusted / hostname mismatch", scanner="tls",
            severity=Severity.HIGH, target=host, category="tls", location=target, cwe=["CWE-295"],
            attack=["T1557"], description=f"Certificate verification failed: {exc.verify_message}",
            recommendation="Install a valid certificate from a trusted CA that matches the hostname.",
            confidence="high"))
    except (ssl.SSLError, OSError):
        pass
    # expiry
    not_after = _cert_not_after(cert, der)
    if not_after is not None:
        days = (not_after - dt.datetime.now(dt.timezone.utc)).days
        if days < 0:
            findings.append(Finding(title="TLS certificate has expired", scanner="tls",
                severity=Severity.HIGH, target=host, category="tls", location=target, cwe=["CWE-298"],
                description=f"The certificate expired {-days} days ago.",
                recommendation="Renew the certificate immediately.", confidence="high"))
        elif days < 21:
            findings.append(Finding(title=f"TLS certificate expires in {days} days", scanner="tls",
                severity=Severity.MEDIUM, target=host, category="tls", location=target,
                description="The certificate will expire soon; renew it to avoid an outage.",
                recommendation="Renew and automate renewal.", confidence="high"))
    return findings


def _cert_not_after(cert: dict, der: bytes):
    try:
        if cert and cert.get("notAfter"):
            return dt.datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(
                tzinfo=dt.timezone.utc)
    except (ValueError, KeyError):
        pass
    return None


def _resolves_private(host: str) -> bool:
    try:
        for info in socket.getaddrinfo(host, None):
            ip = ipaddress.ip_address(info[4][0].split("%")[0])
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_unspecified:
                return True
    except (socket.gaierror, ValueError, OSError):
        return False
    return False


class _SameHostRedirect(urllib.request.HTTPRedirectHandler):
    """Only follow redirects that stay on the same host and don't point at a private/
    loopback/link-local address. A scanned host is authorized but not trusted, so an
    off-host or metadata-IP redirect (e.g. 169.254.169.254) must not be followed."""

    def __init__(self, base_host: str):
        self.base_host = base_host.lower()

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = (urllib.parse.urlparse(newurl).hostname or "").lower()
        if target != self.base_host or _resolves_private(target):
            return None             # stop; urllib returns the 3xx response for us to inspect
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def check_http_headers(host: str, timeout: float = 12, allow_private: bool = False) -> list[Finding]:
    if not allow_private and _resolves_private(host):
        return [Finding(title=f"{host} resolves to a private/internal address", scanner="http",
                        severity=Severity.INFO, target=host, category="http", location=host,
                        confidence="high", description="Skipped HTTP checks: the host points at an "
                        "internal address. Pass allow_private=True for an authorized lab target.",
                        recommendation="Scan internal hosts only deliberately, in an authorized lab.")]
    scheme = "https"
    url = f"{scheme}://{host}/"
    req = urllib.request.Request(url, method="GET", headers={"User-Agent": "JARVIS-security-assessment"})
    opener = urllib.request.build_opener(_SameHostRedirect(host))
    try:
        with opener.open(req, timeout=timeout) as resp:
            headers = {k.lower(): v for k, v in resp.headers.items()}
            set_cookies = resp.headers.get_all("Set-Cookie") or []
    except urllib.error.HTTPError as exc:
        headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        set_cookies = []
    except (urllib.error.URLError, socket.timeout, OSError) as exc:
        return [Finding(title=f"Could not fetch {url}", scanner="http", severity=Severity.INFO,
                        target=host, category="http", location=url, confidence="high",
                        description=f"{type(exc).__name__}: {exc}")]
    return analyze_http(headers, set_cookies, host, url)


def analyze_http(headers: dict, set_cookies: list[str], host: str, url: str = "") -> list[Finding]:
    """Turn response headers into findings. Pure — unit-testable without a network call."""
    url = url or f"https://{host}/"
    findings: list[Finding] = []
    headers = {k.lower(): v for k, v in headers.items()}
    for name, (title, sev, cwe, rec) in _SECURITY_HEADERS.items():
        val = headers.get(name)
        missing = val is None
        if name == "x-content-type-options" and val and val.lower().strip() == "nosniff":
            missing = False
        elif name == "x-content-type-options" and val:
            missing = True
        if missing:
            findings.append(Finding(title=title, scanner="http", severity=sev, target=host,
                category="http", location=url, cwe=[cwe], recommendation=rec, confidence="high",
                description=f"The response from {url} is missing or weak on '{name}'."))
    # server banner version disclosure
    server = headers.get("server", "")
    if any(ch.isdigit() for ch in server):
        findings.append(Finding(title=f"Server version disclosed: {server}", scanner="http",
            severity=Severity.LOW, target=host, category="http", location=url, cwe=["CWE-200"],
            description="The Server header reveals software and version, helping an attacker find exploits.",
            recommendation="Suppress or genericize the Server header.", evidence=server, confidence="high"))
    # insecure cookies
    for c in set_cookies:
        low = c.lower()
        flags = []
        if "secure" not in low:
            flags.append("Secure")
        if "httponly" not in low:
            flags.append("HttpOnly")
        if flags:
            cname = c.split("=", 1)[0]
            findings.append(Finding(title=f"Cookie '{cname}' missing {', '.join(flags)}", scanner="http",
                severity=Severity.MEDIUM if "Secure" in flags else Severity.LOW, target=host,
                category="http", location=url, cwe=["CWE-614", "CWE-1004"],
                description=f"The cookie '{cname}' is set without the {', '.join(flags)} flag(s).",
                recommendation="Set Secure and HttpOnly (and SameSite) on session cookies.",
                evidence=f"{cname}=…", confidence="high"))
    return findings
