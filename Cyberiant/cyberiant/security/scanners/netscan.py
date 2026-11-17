"""Adapters for active network/web scanners, used when installed and after approval.

These send traffic to the target, so they run only against an authorized host and the
agent tool that calls them is HIGH risk (asks before running). Each adapter parses a real
tool's machine output into Findings; parsing is separated so it is unit-tested without the
binary. No exploitation — these are scanners (port/service discovery, known-vuln checks,
web misconfig), not attack tools.

Covered: nmap (ports/services, with -sV), nuclei (templated vuln checks), nikto (web
server issues), OWASP ZAP (baseline passive scan via zap-cli/zap-baseline JSON).
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET

from ..findings import Finding, Severity

TOOLS = ("nmap", "nuclei", "nikto", "zap-baseline.py")
_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0   # CREATE_NO_WINDOW: no console flash


def available() -> dict[str, bool]:
    return {t: shutil.which(t) is not None for t in TOOLS}


def _run(cmd: list[str], timeout: float = 1800) -> tuple[int, str, str]:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                          creationflags=_NO_WINDOW)
    return proc.returncode, proc.stdout, proc.stderr


# --------------------------------------------------------------------- nmap
def parse_nmap_xml(xml_text: str, target: str) -> list[Finding]:
    out: list[Finding] = []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return out
    for host in root.findall("host"):
        addr_el = host.find("address")
        addr = addr_el.get("addr") if addr_el is not None else target
        open_ports = []
        for port in host.findall(".//port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            svc = port.find("service")
            portid = port.get("portid")
            proto = port.get("protocol")
            name = svc.get("name", "") if svc is not None else ""
            product = " ".join(filter(None, [svc.get("product", ""), svc.get("version", "")])) if svc is not None else ""
            open_ports.append((portid, proto, name, product))
            # Risky exposed services get their own finding.
            risky = {"telnet": Severity.HIGH, "ftp": Severity.MEDIUM, "rlogin": Severity.HIGH,
                     "vnc": Severity.HIGH, "rdp": Severity.MEDIUM, "ms-wbt-server": Severity.MEDIUM,
                     "smb": Severity.MEDIUM, "microsoft-ds": Severity.MEDIUM, "mysql": Severity.MEDIUM,
                     "postgresql": Severity.MEDIUM, "mongodb": Severity.MEDIUM, "redis": Severity.HIGH,
                     "elasticsearch": Severity.HIGH, "memcached": Severity.HIGH}
            if name in risky:
                out.append(Finding(
                    title=f"Exposed service: {name} on port {portid}", scanner="nmap",
                    severity=risky[name], target=target, category="exposure",
                    location=f"{addr}:{portid}/{proto}", attack=["T1046"],
                    description=f"{name} ({product or 'version unknown'}) is reachable on {addr}:{portid}. "
                                "Exposed management/database services are common entry points.",
                    recommendation="Restrict this port to trusted networks (firewall/VPN), or disable it "
                                   "if not needed; require authentication and encryption.",
                    evidence=f"{portid}/{proto} {name} {product}".strip(), confidence="high"))
        if open_ports:
            out.append(Finding(
                title=f"{len(open_ports)} open port(s) on {addr}", scanner="nmap",
                severity=Severity.INFO, target=target, category="attack-surface",
                location=addr, attack=["T1046"], confidence="high",
                description="Open ports and detected services (attack surface).",
                evidence="; ".join(f"{p}/{pr} {n} {pd}".strip() for p, pr, n, pd in open_ports[:30]),
                recommendation="Confirm each open port is intended and protected.",
                raw={"ports": open_ports}))
    return out


_PORTS_RE = re.compile(r"^(?:[TU]:)?[0-9]{1,5}(?:-[0-9]{1,5})?(?:,(?:[TU]:)?[0-9]{1,5}(?:-[0-9]{1,5})?)*$")


_HOSTARG = re.compile(r"^(?:[A-Za-z0-9_](?:[A-Za-z0-9_\-.]{0,253}[A-Za-z0-9_])?|\[[0-9A-Fa-f:]+\])$")


def _safe_host(host: str) -> str:
    """A host that is safe to place in a scanner's argv (no leading dash, no metacharacters)."""
    h = (host or "").strip()
    import ipaddress
    try:
        ipaddress.ip_address(h.strip("[]"))
        return h
    except ValueError:
        pass
    if not _HOSTARG.match(h) or h.startswith("-"):
        raise ValueError(f"unsafe scan target {h!r}")
    return h


def run_nmap(host: str, target: str, ports: str = "", timeout: float = 1800) -> list[Finding]:
    host = _safe_host(host)
    cmd = ["nmap", "-sV", "-Pn", "--open", "-oX", "-"]
    if ports:
        if not _PORTS_RE.match(ports.strip()):
            raise ValueError("invalid nmap port spec; use e.g. '80,443' or '1-1024'")
        cmd += ["-p", ports.strip()]
    cmd.append(host)
    rc, out, err = _run(cmd, timeout=timeout)
    if not out.strip():
        raise RuntimeError(f"nmap produced no output ({err.strip()[:200]})")
    return parse_nmap_xml(out, target)


# --------------------------------------------------------------------- nuclei
def parse_nuclei(lines: str, target: str) -> list[Finding]:
    out = []
    for line in lines.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            r = json.loads(line)
        except ValueError:
            continue
        info = r.get("info", {})
        cls = info.get("classification", {}) or {}
        cves = [c.upper() for c in (cls.get("cve-id") or []) if str(c).upper().startswith("CVE-")]
        cwes = [str(c).upper() for c in (cls.get("cwe-id") or [])]
        out.append(Finding(
            title=info.get("name", r.get("template-id", "nuclei")), scanner="nuclei",
            severity=Severity.parse(info.get("severity", "info")), target=target,
            category="web", location=r.get("matched-at") or r.get("host", target),
            cve=cves, cwe=[c if c.startswith("CWE") else f"CWE-{c}" for c in cwes],
            description=(info.get("description") or "")[:1500],
            recommendation=(info.get("remediation") or "Review per the template reference.")[:800],
            references=(info.get("reference") or [])[:5],
            cvss=(cls.get("cvss-score") if isinstance(cls.get("cvss-score"), (int, float)) else None),
            evidence=(r.get("extracted-results") or [r.get("matcher-name", "")])[0] if r.get("extracted-results") else "",
            confidence="high", raw={"template": r.get("template-id")}))
    return out


def run_nuclei(host: str, target: str, timeout: float = 1800) -> list[Finding]:
    url = host if host.startswith("http") else f"https://{host}"
    rc, out, err = _run(["nuclei", "-u", url, "-jsonl", "-silent", "-duc"], timeout=timeout)
    return parse_nuclei(out, target)


# --------------------------------------------------------------------- nikto
def parse_nikto(data, target: str) -> list[Finding]:
    obj = data if isinstance(data, dict) else {}
    vulns = obj.get("vulnerabilities", [])
    out = []
    for v in vulns:
        out.append(Finding(
            title=(v.get("msg") or v.get("id", "nikto finding"))[:160], scanner="nikto",
            severity=Severity.LOW, target=target, category="web",
            location=f"{obj.get('host', target)}{v.get('url', '')}",
            description=v.get("msg", "")[:1000], references=[v.get("references")] if v.get("references") else [],
            recommendation="Review the reported web-server issue.", confidence="medium",
            raw={"id": v.get("id")}))
    return out


def run_nikto(host: str, target: str, timeout: float = 1800) -> list[Finding]:
    import tempfile
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf:
        rep = tf.name
    _run(["nikto", "-h", host, "-Format", "json", "-output", rep], timeout=timeout)
    from pathlib import Path
    try:
        data = json.loads(Path(rep).read_text() or "{}")
    except (ValueError, OSError):
        data = {}
    finally:
        Path(rep).unlink(missing_ok=True)
    return parse_nikto(data, target)


# --------------------------------------------------------------------- OWASP ZAP (baseline)
def parse_zap(data: dict, target: str) -> list[Finding]:
    out = []
    risk_map = {"3": Severity.HIGH, "2": Severity.MEDIUM, "1": Severity.LOW, "0": Severity.INFO}
    for site in data.get("site", []):
        for alert in site.get("alerts", []):
            cwe = alert.get("cweid")
            out.append(Finding(
                title=alert.get("name", "ZAP alert"), scanner="zap",
                severity=risk_map.get(str(alert.get("riskcode", "0")), Severity.INFO),
                target=target, category="web", location=site.get("@name", target),
                cwe=[f"CWE-{cwe}"] if cwe and str(cwe).isdigit() and int(cwe) > 0 else [],
                description=_strip_html(alert.get("desc", ""))[:1500],
                recommendation=_strip_html(alert.get("solution", ""))[:800],
                references=[r for r in _strip_html(alert.get("reference", "")).split("\n") if r][:4],
                confidence="medium", raw={"pluginid": alert.get("pluginid")}))
    return out


def _strip_html(s: str) -> str:
    import re
    return re.sub(r"<[^>]+>", "", s or "").strip()


def run_zap(host: str, target: str, timeout: float = 1800) -> list[Finding]:
    import tempfile
    from pathlib import Path
    url = host if host.startswith("http") else f"https://{host}"
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf:
        rep = tf.name
    _run(["zap-baseline.py", "-t", url, "-J", rep], timeout=timeout)
    try:
        data = json.loads(Path(rep).read_text() or "{}")
    except (ValueError, OSError):
        data = {}
    finally:
        Path(rep).unlink(missing_ok=True)
    return parse_zap(data, target)


RUNNERS = {"nmap": run_nmap, "nuclei": run_nuclei, "nikto": run_nikto, "zap-baseline.py": run_zap}


# --------------------------------------------------------------------- sqlmap (SQLi detect/validate)
# Flags that would turn detection into exploitation (RCE, file/registry access, data dump) are
# NEVER added by the adapter. It confirms injectability and the DBMS as controlled validation.
_SQLMAP_FORBIDDEN = ("--os-shell", "--os-pwn", "--os-cmd", "--os-bof", "--file-read", "--file-write",
                     "--file-dest", "--sql-shell", "--sql-query", "--priv-esc", "--reg-read",
                     "--reg-add", "--reg-del", "--eval", "--dump", "--dump-all", "--passwords",
                     "--crack")


def parse_sqlmap(stdout: str, target: str, url: str) -> list[Finding]:
    out = []
    # Positive confirmation only: "is vulnerable" or "... is/appears to be ... injectable".
    # (Avoids matching sqlmap's negative "... not injectable".)
    if "is vulnerable" not in stdout and not re.search(
            r"\b(is|appears to be)\b[^\n]{0,90}injectable", stdout):
        return out
    param = ""
    m = re.search(r"parameter ['\"]?([A-Za-z0-9_\[\]]+)['\"]? (?:is|appears)", stdout)
    if m:
        param = m.group(1)
    types = sorted(set(re.findall(r"Type:\s*([^\n]+)", stdout)))
    dbms = ""
    md = re.search(r"back-end DBMS:\s*([^\n]+)", stdout) or re.search(r"the back-end DBMS is ['\"]?([A-Za-z0-9 .]+)", stdout)
    if md:
        dbms = md.group(1).strip()
    out.append(Finding(
        title=f"SQL injection confirmed in '{param or 'a parameter'}'", scanner="sqlmap",
        severity=Severity.CRITICAL, target=target, category="web", location=url,
        cwe=["CWE-89"], attack=["T1190"], confidence="high",
        description=f"sqlmap confirmed SQL injection in parameter '{param}'"
                    + (f" (DBMS: {dbms})" if dbms else "") + ". Techniques: "
                    + ("; ".join(types) if types else "detected") + ".",
        recommendation="Use parameterized queries / prepared statements; validate and least-privilege "
                       "the DB account. Do not build SQL by string concatenation.",
        evidence=f"sqlmap: parameter '{param}' injectable" + (f"; DBMS {dbms}" if dbms else ""),
        raw={"types": types, "dbms": dbms}))
    return out


def run_sqlmap(url: str, target: str, param: str = "", level: int = 1, risk: int = 1,
               timeout: float = 900) -> list[Finding]:
    """Detect/validate SQL injection with sqlmap in a controlled, non-destructive mode."""
    import tempfile
    level = max(1, min(int(level), 3))
    risk = max(1, min(int(risk), 2))         # risk 3 adds OR-based tests that can modify data
    out_dir = tempfile.mkdtemp(prefix="cyberiant-sqlmap-")
    cmd = [*_sqlmap(), "-u", url, "--batch", "--flush-session", "--disable-coloring",
           f"--level={level}", f"--risk={risk}", "--technique=BEUST", "--output-dir", out_dir]
    if param:
        cmd += ["-p", param]
    # Defense in depth: never let a forbidden (exploitation) flag through (survives python -O).
    if any(f in cmd for f in _SQLMAP_FORBIDDEN):
        raise RuntimeError("refusing: an exploitation flag reached the sqlmap command")
    try:
        rc, so, se = _run(cmd, timeout=timeout)
    finally:
        import shutil as _sh
        _sh.rmtree(out_dir, ignore_errors=True)   # sqlmap logs can hold request/response data
    return parse_sqlmap(so + "\n" + se, target, url)


def _sqlmap() -> list[str]:
    """Resolve sqlmap as an argv prefix: the CLI if on PATH, else next to this interpreter,
    else `python -m sqlmap`."""
    import sys
    from pathlib import Path
    exe = shutil.which("sqlmap")
    if exe:
        return [exe]
    local = Path(sys.executable).with_name("sqlmap")
    if local.exists():
        return [str(local)]
    return [sys.executable, "-m", "sqlmap"]


# --------------------------------------------------------------------- gobuster / ffuf (content discovery)
# A small built-in wordlist so discovery works with no external file; a user wordlist can be passed.
COMMON_PATHS = ["admin", "login", "backup", "config", "config.php", ".git", ".env", "api", "dashboard",
                "uploads", "test", "dev", "old", "db", "sql", "phpmyadmin", "wp-admin", "robots.txt",
                "server-status", "status", "debug", "console", "actuator", "swagger", "graphql",
                ".htaccess", "backup.zip", "users", "private", "tmp", "logs"]


def parse_gobuster(stdout: str, target: str, base_url: str) -> list[Finding]:
    out = []
    clean = re.sub(r"\x1b\[[0-9;]*[A-Za-z]|\r", "", stdout)   # strip ANSI/CR progress noise
    for m in re.finditer(r"(/\S+)\s+\(Status:\s*(\d+)\)", clean):
        path, status = m.group(1), m.group(2)
        sev = Severity.MEDIUM if any(k in path.lower() for k in
              (".git", ".env", "backup", "config", "admin", "phpmyadmin", "sql")) else Severity.INFO
        out.append(Finding(
            title=f"Discovered path: {path} ({status})", scanner="gobuster", severity=sev,
            target=target, category="web", location=base_url.rstrip("/") + path, attack=["T1595.003"],
            description=f"Content discovery found {path} responding {status}. Review whether it should "
                        "be publicly reachable.",
            recommendation="Remove or protect exposed admin/backup/config/VCS paths.",
            evidence=f"{path} -> HTTP {status}", confidence="high"))
    return out


def _write_wordlist(words: list[str]) -> str:
    import tempfile
    fd, path = tempfile.mkstemp(prefix="cyberiant-wl-", suffix=".txt")
    import os
    with os.fdopen(fd, "w") as fh:
        fh.write("\n".join(words))
    return path


def run_gobuster(url: str, target: str, wordlist: str = "", timeout: float = 600) -> list[Finding]:
    import os
    wl = wordlist if wordlist and os.path.isfile(wordlist) else _write_wordlist(COMMON_PATHS)
    try:
        rc, so, se = _run(["gobuster", "dir", "-u", url, "-w", wl, "-q", "--no-color", "-t", "20"],
                          timeout=timeout)
    finally:
        if not wordlist:
            try:
                os.unlink(wl)
            except OSError:
                pass
    return parse_gobuster(so, target, url)


def parse_ffuf(data: dict, target: str, base_url: str) -> list[Finding]:
    out = []
    for r in data.get("results", []):
        path = "/" + str(r.get("input", {}).get("FUZZ", "")).lstrip("/")
        status = r.get("status")
        sev = Severity.MEDIUM if any(k in path.lower() for k in
              (".git", ".env", "backup", "config", "admin")) else Severity.INFO
        out.append(Finding(title=f"Discovered path: {path} ({status})", scanner="ffuf", severity=sev,
            target=target, category="web", location=r.get("url", base_url), attack=["T1595.003"],
            description=f"ffuf found {path} responding {status}.",
            recommendation="Remove or protect exposed sensitive paths.",
            evidence=f"{path} -> HTTP {status}", confidence="high"))
    return out


def run_ffuf(url: str, target: str, wordlist: str = "", timeout: float = 600) -> list[Finding]:
    import json as _json
    import os
    import tempfile
    wl = wordlist if wordlist and os.path.isfile(wordlist) else _write_wordlist(COMMON_PATHS)
    fuzz_url = url.rstrip("/") + "/FUZZ"
    _fd, out_json = tempfile.mkstemp(suffix=".json")
    os.close(_fd)
    try:
        _run(["ffuf", "-u", fuzz_url, "-w", wl, "-of", "json", "-o", out_json, "-mc",
              "200,204,301,302,307,401,403", "-s"], timeout=timeout)
        data = _json.loads(open(out_json).read() or "{}")
    except (OSError, ValueError):
        data = {}
    finally:
        for p in (out_json, wl if not wordlist else None):
            if p:
                try:
                    os.unlink(p)
                except OSError:
                    pass
    return parse_ffuf(data, target, url)
