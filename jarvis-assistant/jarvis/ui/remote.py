"""Remote access to the 3D interface over Tailscale Serve, private to your tailnet.

How it is protected:
* JARVIS still listens on 127.0.0.1 only. Tailscale Serve proxies your tailnet to it on
  HTTPS port 7443. Funnel (the public-internet feature) is limited to ports 443, 8443 and
  10000 by default, so it cannot publish this port.
* Every proxied request must carry the identity that Tailscale Serve adds
  (``Tailscale-User-Login``). Serve deletes forged copies a client sends, and never adds
  it for Funnel traffic or tagged devices, so those are refused even if Funnel is on.
* Only the Tailscale users listed in ``hud.tailscale_users`` are accepted (empty = any
  person in your tailnet).
* The Host must be this computer's own Tailscale name, and POSTs must come from it.
* The interface token is required on every request, exactly as on the PC.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlparse

from .. import platform as plat

LOCAL_HOSTS = ("127.0.0.1", "localhost")
# Any of these means the request came through a proxy (normally Tailscale Serve).
_PROXY_HEADERS = ("X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "Forwarded",
                  "Tailscale-User-Login", "Tailscale-User-Name", "Tailscale-Funnel-Request",
                  "Tailscale-Headers-Info")
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{24,128}$")


def _hostname(value: str | None) -> str:
    v = (value or "").strip().lower()
    if v.startswith("["):                       # IPv6 literal: never one of ours
        return v.split("]")[0] + "]"
    return v.split(":")[0].rstrip(".")


class RemotePolicy:
    def __init__(self, cfg, machine_host: str | None = None):
        self.mode = str(cfg.get("hud.remote", "off")).strip().lower()
        self.users = {str(u).strip().lower() for u in cfg.get("hud.tailscale_users", []) if str(u).strip()}
        self.extra_hosts = {_hostname(str(h)) for h in cfg.get("hud.remote_hosts", []) if str(h).strip()}
        self.machine_host = _hostname(machine_host) or None

    @property
    def enabled(self) -> bool:
        return self.mode == "tailscale"

    def _host_ok(self, host: str) -> bool:
        if not host:
            return False
        if host in self.extra_hosts:
            return True
        if self.machine_host:                   # pinned to this computer's Tailscale name
            return host == self.machine_host
        return host.endswith(".ts.net")

    def check(self, headers) -> tuple[bool, str]:
        """(allowed, who): who is 'local', the Tailscale login, or the reason for refusing."""
        host = _hostname(headers.get("Host"))
        if not any(headers.get(h) for h in _PROXY_HEADERS):
            return host in LOCAL_HOSTS, "local"  # direct connection from this computer
        if not self.enabled:
            return False, "remote access is off"
        if headers.get("Tailscale-Funnel-Request"):
            return False, "public (Funnel) traffic is never accepted"
        login = (headers.get("Tailscale-User-Login") or "").strip().lower()
        if not login:
            return False, "no Tailscale identity (not from a person's device via Tailscale Serve)"
        if self.users and login not in self.users:
            return False, f"{login} is not in hud.tailscale_users"
        forwarded = _hostname(headers.get("X-Forwarded-Host") or headers.get("Host"))
        if not self._host_ok(host) or forwarded != host:
            return False, f"unexpected host {host or '(none)'}"
        return True, login

    def origin_ok(self, origin: str, headers, who: str) -> bool:
        o = urlparse(origin)
        host = (o.hostname or "").lower()
        if who == "local":
            return host in LOCAL_HOSTS
        return o.scheme == "https" and host == _hostname(headers.get("Host")) and self._host_ok(host)


def token_path(home: Path) -> Path:
    return home / "hud-token"


def load_token(home: Path, persistent: bool) -> str:
    """A new token per run, or a stable one when remote access is on (so a bookmark on
    your phone keeps working). Change it with `jarvis remote rotate`."""
    if not persistent:
        return secrets.token_urlsafe(18)
    path = token_path(home)
    try:
        token = path.read_text(encoding="utf-8").strip()
        if _TOKEN_RE.match(token):
            return token
    except OSError:
        pass
    token = secrets.token_urlsafe(24)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(token)
    os.replace(tmp, path)
    return token


# ----------------------------------------------------------------- tailscale CLI
def tailscale_exe() -> str | None:
    extra = []
    if sys.platform == "win32":
        for var in ("ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"):
            if os.environ.get(var):
                extra.append(Path(os.environ[var]) / "Tailscale")
    else:
        extra += [Path("/usr/bin"), Path("/usr/local/bin"), Path("/opt/homebrew/bin")]
    return plat.find_executable("tailscale", extra)


def _need_exe() -> str:
    exe = tailscale_exe()
    if not exe:
        raise RuntimeError("Tailscale is not installed. Get it from https://tailscale.com/download/windows, "
                           "sign in, then run:  jarvis.cmd remote on")
    return exe


def tailnet_identity() -> tuple[str | None, str | None]:
    """(this computer's tailnet name, the Tailscale login it is signed in with)."""
    try:
        proc = plat.run_hidden([_need_exe(), "status", "--json"], timeout=15)
        data = json.loads(proc.stdout or "{}")
        me = data.get("Self") or {}
        dns = _hostname(me.get("DNSName", "")) or None
        user = (data.get("User") or {}).get(str(me.get("UserID")), {})
        login = str(user.get("LoginName") or "").strip().lower() or None
        return dns, login
    except (RuntimeError, ValueError, OSError, subprocess.SubprocessError, AttributeError, TypeError):
        return None, None


def machine_dns_name() -> str | None:
    """This computer's name in the tailnet, e.g. my-pc.tail1234.ts.net (None if unknown)."""
    return tailnet_identity()[0]


def serve_on(remote_port: int, local_port: int) -> int:
    """Start Tailscale Serve in the background. Output is shown as-is, because the first
    time Tailscale may print a link to enable Serve/HTTPS for your tailnet."""
    cmd = [_need_exe(), "serve", "--bg", f"--https={int(remote_port)}", f"http://127.0.0.1:{int(local_port)}"]
    try:
        return subprocess.run(cmd, timeout=600).returncode
    except subprocess.TimeoutExpired:
        return 1


def serve_off(remote_port: int) -> subprocess.CompletedProcess:
    """Remove only JARVIS's Serve entry; other Serve settings you have are left alone."""
    return plat.run_hidden([_need_exe(), "serve", f"--https={int(remote_port)}", "off"], timeout=60)


def serve_status() -> str:
    proc = plat.run_hidden([_need_exe(), "serve", "status"], timeout=15)
    return (proc.stdout or proc.stderr or "").strip()


def _hud_section(text: str) -> tuple[int, int] | None:
    section = re.search(r"(?m)^\[hud\][ \t]*(#.*)?$", text)
    if not section:
        return None
    start = section.end()
    nxt = re.search(r"(?m)^[ \t]*\[", text[start:])
    return start, start + (nxt.start() if nxt else len(text) - start)


def hud_has_key(config_path: Path, key: str) -> bool:
    text = config_path.read_text(encoding="utf-8") if config_path.exists() else ""
    span = _hud_section(text)
    return bool(span and re.search(rf"(?m)^[ \t]*{re.escape(key)}[ \t]*=", text[span[0]:span[1]]))


def set_hud_option(config_path: Path, key: str, value) -> None:
    """Set one single-line ``key = value`` under ``[hud]`` in config.toml, keeping the rest."""
    assert re.fullmatch(r"[a-z_]+", key) and isinstance(value, (str, list))
    line = f"{key} = {json.dumps(value, ensure_ascii=False)}"   # JSON strings/lists are valid TOML
    text = config_path.read_text(encoding="utf-8") if config_path.exists() else ""
    span = _hud_section(text)
    pattern = rf"(?m)^[ \t]*{re.escape(key)}[ \t]*=.*$"
    if span:
        start, end = span
        body = text[start:end]
        if re.search(pattern, body):
            body = re.sub(pattern, lambda _m: line, body, count=1)
        else:
            body = "\n" + line + body
        text = text[:start] + body + text[end:]
    else:
        text = text.rstrip("\n") + ("\n\n" if text.strip() else "") + f"[hud]\n{line}\n"
    config_path.parent.mkdir(parents=True, exist_ok=True)
    config_path.write_text(text, encoding="utf-8")


def set_remote_mode(config_path: Path, mode: str) -> None:
    """Set ``remote = "<mode>"`` under ``[hud]`` in config.toml, keeping everything else."""
    assert mode in ("off", "tailscale")
    set_hud_option(config_path, "remote", mode)


# ----------------------------------------------------------------- `jarvis remote`
def cli(cfg, action: str) -> int:
    local_port = int(cfg.get("hud.port", 7979))
    remote_port = int(cfg.get("hud.remote_port", 7443))
    config_path = cfg.path or cfg.home / "config.toml"
    enabled = str(cfg.get("hud.remote", "off")).lower() == "tailscale"

    def show_url(dns: str | None, token: str) -> None:
        if dns:
            print(f"\n  Open this on your phone/laptop (signed in to Tailscale):\n\n"
                  f"    https://{dns}:{remote_port}/?t={token}\n")
            print("  Keep this link private: it works like a password. New link: jarvis.cmd remote rotate")
        else:
            print("  Could not read this computer's Tailscale name. Is Tailscale running and signed in?")

    try:
        if action == "status":
            print(f"Remote access in config.toml: {'tailscale' if enabled else 'off'}")
            print(serve_status() or "(Tailscale Serve has nothing configured)")
            if enabled and token_path(cfg.home).exists():
                show_url(machine_dns_name(), load_token(cfg.home, persistent=True))
            return 0
        if action == "off":
            set_remote_mode(config_path, "off")   # JARVIS refuses proxied requests from now on
            proc = serve_off(remote_port)
            msg = (proc.stdout or proc.stderr or "").strip()
            print(msg or f"Stopped Tailscale Serve on port {remote_port}.")
            print("Remote access is off. Restart JARVIS if it is running.")
            return 0
        if action == "rotate":
            token_path(cfg.home).unlink(missing_ok=True)
            token = load_token(cfg.home, persistent=True)
            print("New link created; the old one no longer works once JARVIS restarts.")
            show_url(machine_dns_name(), token)
            return 0
        if action == "on":
            _need_exe()
            dns, login = tailnet_identity()
            if not dns:
                print("Tailscale is installed but not connected. Open Tailscale, sign in, then run this again.")
                return 1
            print(f"Starting Tailscale Serve: https://{dns}:{remote_port} -> this PC's JARVIS (port {local_port})")
            print("If Tailscale prints a link to enable Serve or HTTPS for your tailnet, open it, approve, "
                  "and this continues.\n")
            if serve_on(remote_port, local_port) != 0:
                print("\nTailscale Serve did not start (see the message above). Nothing was changed.")
                return 1
            set_remote_mode(config_path, "tailscale")
            users = list(cfg.get("hud.tailscale_users", []))
            if not users and login and not hud_has_key(config_path, "tailscale_users"):
                set_hud_option(config_path, "tailscale_users", [login])   # only you, by default
                users = [login]
            token = load_token(cfg.home, persistent=True)
            print("\nRemote access is ON, private to your tailnet (never public).")
            show_url(dns, token)
            print("  Works anywhere (home Wi-Fi, mobile data, abroad) while Tailscale is on in that device.")
            print(f"  Allowed Tailscale accounts: {', '.join(users) if users else 'anyone in your tailnet'}"
                  f"  (tailscale_users in {config_path})")
            print("  Start or restart JARVIS on this PC (jarvis.cmd) for it to take effect.")
            return 0
    except RuntimeError as exc:
        print(exc)
        return 1
    print("usage: jarvis remote on | off | status | rotate")
    return 2
