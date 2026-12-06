"""Environment & capability detection (spec §1 / §12.1-2).

Before CYBERIANT plans or runs anything, it must know the ground truth of where
it is executing: the host OS, whether a Linux/Kali environment is reachable
(WSL2 or Docker), the hardware budget, and which security tools actually exist
and where. Everything downstream (orchestration, autonomous ops) routes off this
so the platform never claims a capability the machine doesn't have.

Pure stdlib, cross-platform, read-only — detection must be safe to run anywhere.
"""
from __future__ import annotations

import os
import platform
import shutil
import subprocess

# Tool catalogue: name -> (category, how-to-install). Mirrors the spec's §3 stack.
TOOL_CATALOG: dict[str, tuple[str, str]] = {
    "nmap":        ("network-recon", "apt install nmap  /  winget install Insecure.Nmap"),
    "masscan":     ("network-recon", "apt install masscan"),
    "rustscan":    ("network-recon", "cargo install rustscan / apt"),
    "nuclei":      ("vuln-scan",     "apt install nuclei  /  go install .../nuclei"),
    "openvas":     ("vuln-scan",     "Greenbone/OpenVAS (gvm) on Kali"),
    "zap.sh":      ("web",           "apt install zaproxy"),
    "nikto":       ("web",           "apt install nikto"),
    "ffuf":        ("web",           "apt install ffuf"),
    "feroxbuster": ("web",           "apt install feroxbuster"),
    "gobuster":    ("web",           "apt install gobuster"),
    "whatweb":     ("web",           "apt install whatweb"),
    "wafw00f":     ("web",           "pipx install wafw00f"),
    "subfinder":   ("network-recon", "go install .../subfinder"),
    "dnsx":        ("network-recon", "go install .../dnsx"),
    "naabu":       ("network-recon", "go install .../naabu"),
    "httpx":       ("network-recon", "go install .../httpx"),
    "amass":       ("network-recon", "apt install amass"),
    "sqlmap":      ("exploit",       "apt install sqlmap"),
    "msfconsole":  ("exploit",       "apt install metasploit-framework"),
    "searchsploit":("research",      "apt install exploitdb"),
    "testssl.sh":  ("tls",           "apt install testssl.sh"),
    "sslscan":     ("tls",           "apt install sslscan"),
    "tshark":      ("network",       "apt install tshark"),
    "tcpdump":     ("network",       "apt install tcpdump"),
    "semgrep":     ("appsec",        "pipx install semgrep"),
    "trivy":       ("appsec",        "winget install AquaSecurity.Trivy / apt"),
    "gitleaks":    ("appsec",        "winget install Gitleaks.Gitleaks / apt"),
    "bandit":      ("appsec",        "pipx install bandit"),
}


def _run(args: list[str], timeout: float = 10.0) -> tuple[int, bytes]:
    try:
        p = subprocess.run(args, capture_output=True, timeout=timeout)
        return p.returncode, (p.stdout or b"") + (p.stderr or b"")
    except Exception:
        return -1, b""


def host() -> dict:
    ram_gb = None
    try:
        if os.name == "nt":
            import ctypes

            class MS(ctypes.Structure):
                _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                            ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                            ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                            ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                            ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]
            m = MS(); m.dwLength = ctypes.sizeof(MS)
            ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m))
            ram_gb = round(m.ullTotalPhys / (1024 ** 3), 1)
        else:
            pages = os.sysconf("SC_PHYS_PAGES"); psize = os.sysconf("SC_PAGE_SIZE")
            ram_gb = round(pages * psize / (1024 ** 3), 1)
    except Exception:
        pass
    return {"os": platform.system(), "release": platform.release(),
            "platform": platform.platform(), "arch": platform.machine(),
            "cpu": os.cpu_count(), "ram_gb": ram_gb,
            "admin": _is_admin()}


def _is_admin() -> bool:
    try:
        if os.name == "nt":
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return False


def wsl_distros() -> list[dict]:
    """Parse `wsl.exe -l -v` (UTF-16). Returns [{name, state, version, kali}]."""
    if os.name != "nt" or not shutil.which("wsl.exe"):
        return []
    rc, out = _run(["wsl.exe", "-l", "-v"])
    if rc != 0 and not out:
        return []
    text = out.decode("utf-16le", errors="ignore").replace("\x00", "")
    distros = []
    for line in text.splitlines():
        s = line.replace("*", " ").strip()
        if not s or s.lower().startswith("name"):
            continue
        parts = s.split()
        if len(parts) >= 3:
            name, state, ver = parts[0], parts[1], parts[-1]
            distros.append({"name": name, "state": state, "version": ver,
                            "kali": "kali" in name.lower()})
    return distros


def docker_running() -> bool:
    if not shutil.which("docker") and not (os.name == "nt" and shutil.which("docker.exe")):
        return False
    rc, _ = _run(["docker", "info"], timeout=8)
    return rc == 0


def _tool_names() -> list[str]:
    names = list(TOOL_CATALOG)
    # testssl is 'testssl.sh' or 'testssl'
    return names


def windows_tools() -> dict:
    found = {}
    for name in _tool_names():
        src = shutil.which(name) or (shutil.which(name.replace(".sh", "")) if name.endswith(".sh") else None)
        if src:
            found[name] = src
    return found


def linux_tools(distro: str | None) -> dict:
    """Probe a WSL distro for the catalogue tools in ONE call. {} if no usable distro."""
    if os.name != "nt" or not distro:
        return {}
    probe = "; ".join(f'command -v {t.replace(".sh","")} >/dev/null 2>&1 && echo {t}'
                      for t in _tool_names())
    rc, out = _run(["wsl.exe", "-d", distro, "--", "bash", "-lc", probe], timeout=20)
    if rc != 0 and not out:
        return {}
    text = out.decode("utf-8", errors="ignore")
    return {ln.strip(): f"wsl:{distro}" for ln in text.splitlines() if ln.strip() in TOOL_CATALOG}


def remote_kali() -> dict:
    """Probe a configured remote Linux/Kali backend (over SSH). Fast + safe:
    returns {configured, reachable, authenticated, user, host, uname, tools}
    with tools={} unless the box is reachable and authenticated."""
    try:
        from . import remote
    except Exception:
        return {"configured": False, "reachable": False, "authenticated": False,
                "user": "", "host": "", "uname": "", "tools": {}}
    ch = remote.check()
    tools = remote.which(list(TOOL_CATALOG)) if ch.get("authenticated") else {}
    return {**{k: ch.get(k) for k in ("configured", "reachable", "authenticated",
                                      "user", "host", "uname")}, "tools": tools}


def detect() -> dict:
    h = host()
    distros = wsl_distros()
    # a usable linux distro = a WSL2 distro that is not the docker-desktop helper
    usable = [d for d in distros if d["name"].lower() not in ("docker-desktop", "docker-desktop-data")]
    kali = next((d for d in distros if d["kali"]), None)
    probe_distro = (kali or (usable[0] if usable else None))
    probe_name = probe_distro["name"] if probe_distro else None
    win = windows_tools()
    lin = linux_tools(probe_name)
    rem = remote_kali()
    rtools = rem.get("tools", {})
    rlabel = f"kali:{rem.get('host') or 'remote'}"
    tools = {}
    for name, (cat, how) in TOOL_CATALOG.items():
        where = []
        if name in win:
            where.append("windows")
        if name in lin:
            where.append(lin[name])
        if name in rtools:
            where.append(rlabel)
        tools[name] = {"category": cat, "where": where, "install": how,
                       "available": bool(where)}
    docker = docker_running()
    return {"host": h, "wsl": distros, "usable_linux": usable, "kali": probe_name if (kali) else None,
            "docker_running": docker, "remote_kali": rem, "tools": tools,
            "best_env": _best_env(h, kali, usable, docker, rem)}


def _best_env(h: dict, kali, usable: list, docker: bool, rem: dict | None = None) -> str:
    rem = rem or {}
    # A reachable+authenticated remote Kali that actually has offensive tooling is
    # the strongest backend — prefer it over local WSL/Docker.
    if rem.get("authenticated") and rem.get("tools"):
        return f"remote-kali:{rem.get('host') or 'remote'}"
    if kali:
        return f"kali-wsl:{kali['name']}"
    if usable:
        return f"linux-wsl:{usable[0]['name']}"
    if docker:
        return "docker"
    return h["os"].lower()  # e.g. 'windows' — python-native engines only


def recommendations(d: dict) -> list[str]:
    recs = []
    rem = d.get("remote_kali", {}) or {}
    if rem.get("authenticated"):
        host_s = rem.get("host") or "remote"
        ntools = len(rem.get("tools", {}))
        recs.append(f"Remote Kali ready: {rem.get('user')}@{host_s} ({rem.get('uname') or 'linux'}), "
                    f"{ntools} catalogue tool(s) detected — scans route there automatically.")
    elif rem.get("reachable") and not rem.get("authenticated"):
        recs.append(f"Remote Kali at {rem.get('host')} is reachable but not authenticated — "
                    "authorize the CYBERIANT key (append it to ~/.ssh/authorized_keys on the box).")
    elif not d["kali"] and not rem.get("configured"):
        if any(x["name"].lower() in ("docker-desktop",) for x in d["wsl"]):
            recs.append("No Kali environment. Options: (a) point CYBERIANT at a remote Kali over "
                        "SSH/Tailscale (set remote.kali in config), or (b) `wsl --install -d kali-linux` "
                        "then `sudo apt install -y kali-linux-headless`.")
        else:
            recs.append("No Linux environment. Options: a remote Kali over SSH (set remote.kali in "
                        "config) or local WSL2 + Kali (`wsl --install` then `wsl --install -d kali-linux`).")
    missing_core = [t for t in ("nmap", "nuclei", "ffuf", "whatweb", "sqlmap")
                    if not d["tools"][t]["available"]]
    if missing_core:
        where = "on the Kali box" if rem.get("authenticated") else "in Kali once it is set up"
        recs.append("Core offensive tools missing: " + ", ".join(missing_core) + f" — install them {where}.")
    if not d["docker_running"] and not rem.get("authenticated"):
        recs.append("Docker daemon is not running — start Docker Desktop to use containerised "
                    "scanners (e.g. the official Kali image or OWASP ZAP).")
    recs.append("CYBERIANT's Python-native engines (recon, auto, fingerprint) need NONE of the above "
                "and work on bare Windows now; external tools extend coverage when present.")
    return recs
