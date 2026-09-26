"""Allowlisted security tools for the local Analyst Workbench.

Every command is built from a fixed template with argument arrays (never a shell
string), and always targets ONLY the authorized target/host stored server-side.
This prevents command injection and keeps testing scoped to what the operator
confirmed they are authorized to test.
"""
from urllib.parse import urlparse


def host_of(target: str) -> str:
    """Return the bare hostname for a target URL or host string."""
    t = (target or "").strip()
    if "://" not in t:
        t = "http://" + t
    h = urlparse(t).hostname or ""
    return h


def url_of(target: str) -> str:
    t = (target or "").strip()
    if "://" not in t:
        t = "http://" + t
    return t


# name -> spec. `argv` is a function (target) -> list[str]. `intrusive` tools
# require the operator to have enabled intrusive testing at authorization time.
TOOLS = {
    # ---- passive / recon (non-intrusive) ----
    "subfinder": {
        "group": "Recon", "intrusive": False, "bin": "subfinder",
        "desc": "Passive subdomain enumeration",
        "argv": lambda t: ["subfinder", "-d", host_of(t), "-silent"],
    },
    "gau": {
        "group": "Recon", "intrusive": False, "bin": "gau",
        "desc": "Historic URLs from Wayback / CommonCrawl",
        "argv": lambda t: ["gau", host_of(t)],
    },
    "whatweb": {
        "group": "Recon", "intrusive": False, "bin": "whatweb",
        "desc": "Technology fingerprinting",
        "argv": lambda t: ["whatweb", "--color=never", url_of(t)],
    },
    "httpx": {
        "group": "Recon", "intrusive": False, "bin": "httpx",
        "desc": "Probe host: status, title, tech",
        "argv": lambda t: ["httpx", "-u", url_of(t), "-sc", "-title", "-tech-detect", "-silent"],
    },
    "katana": {
        "group": "Recon", "intrusive": False, "bin": "katana",
        "desc": "Crawl for endpoints (JS-aware)",
        "argv": lambda t: ["katana", "-u", url_of(t), "-jc", "-silent"],
    },
    # ---- scanning (intrusive) ----
    "nuclei": {
        "group": "Scan", "intrusive": True, "bin": "nuclei",
        "desc": "Templated vuln/misconfig scan (medium+)",
        "argv": lambda t: ["nuclei", "-u", url_of(t), "-severity", "medium,high,critical", "-silent"],
    },
    "nmap": {
        "group": "Scan", "intrusive": True, "bin": "nmap",
        "desc": "Service/version scan of common ports",
        "argv": lambda t: ["nmap", "-sV", "-T3", "--top-ports", "1000", host_of(t)],
    },
    # ---- web app testing (intrusive, non-destructive defaults) ----
    "sqlmap": {
        "group": "Injection", "intrusive": True, "bin": "sqlmap",
        "desc": "SQLi detection (non-destructive: no dump, low risk)",
        "argv": lambda t: ["sqlmap", "-u", url_of(t), "--batch", "--level=1",
                            "--risk=1", "--technique=BEUST", "--crawl=1", "--flush-session"],
    },
    "dalfox": {
        "group": "Injection", "intrusive": True, "bin": "dalfox",
        "desc": "XSS discovery (benign markers)",
        "argv": lambda t: ["dalfox", "url", url_of(t), "--silence"],
    },
}


def list_tools(which):
    import shutil
    out = []
    for name, spec in TOOLS.items():
        out.append({
            "name": name, "group": spec["group"], "intrusive": spec["intrusive"],
            "desc": spec["desc"], "installed": shutil.which(spec["bin"]) is not None,
        })
    return out
