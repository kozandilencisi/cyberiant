"""Remote access to the 3D interface. Three separate listeners, all on 127.0.0.1 only:

* local   (hud.port, 7979)          the window on this PC. Refuses anything that came
                                     through a proxy.
* tailnet (hud.tailnet_port, 7980)  behind ``tailscale serve --https=7443``: private to your
                                     tailnet. Needs the identity Tailscale Serve adds
                                     (``Tailscale-User-Login``; Serve deletes forged copies and
                                     never adds it for Funnel or tagged devices), an allowed login
                                     (your own by default), this PC's Tailscale name as Host.
* public  (public.port, 7981)       behind a Cloudflare Tunnel for your own domain. Needs a
                                     Cloudflare Access login, verified here (see public.py).

The PC window has its own token, new every run; the remote ports share a separate,
persistent one (or, for /api/ask only, a device key). Each listener has its own policy,
so a proxy pointed at the wrong port fails closed. `remote off` / `public off` also drop
a kill-switch file, so they work even if config.toml is broken.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlparse

from .. import platform as plat
from ..logs import log

LOCAL_HOSTS = ("127.0.0.1", "localhost")
# Present on anything that came through a reverse proxy or tunnel.
PROXY_HEADERS = ("X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "Forwarded", "Via",
                 "Tailscale-User-Login", "Tailscale-User-Name", "Tailscale-Funnel-Request",
                 "Tailscale-Headers-Info", "Cf-Connecting-Ip", "Cf-Ray", "Cf-Access-Jwt-Assertion",
                 "Cdn-Loop")
TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{24,128}$")
SECRET_FILES = ("hud-token", "config.toml", "ui-profile", "remote-keys.json")
# Headers that must appear at most once on a request (duplicates are refused).
SINGLE_HEADERS = ("Host", "Origin", "Cookie", "Authorization", "X-Cyberiant-Token", "X-Forwarded-Host",
                  "Tailscale-User-Login", "Tailscale-Funnel-Request", "Cf-Access-Jwt-Assertion")


def _hostname(value: str | None) -> str:
    v = (value or "").strip().lower()
    if v.startswith("["):                       # IPv6 literal: never one of ours
        return v.split("]")[0] + "]"
    return v.split(":")[0].rstrip(".")


def _netloc(value: str | None, default_port: int) -> str | None:
    """'host:port' with the default port made explicit, for exact Host/Origin comparison."""
    v = (value or "").strip().lower()
    if not v or v.startswith("[") or v.count(":") > 1:
        return None
    host, _, port = v.partition(":")
    if not host or (port and not port.isdigit()):
        return None
    return f"{host.rstrip('.')}:{port or default_port}"


def proxied(headers) -> bool:
    return any(headers.get(h) is not None for h in PROXY_HEADERS)


def origin_matches(origin: str, headers, scheme: str) -> bool:
    """POSTs must come from the page's own origin: same scheme, host and port as Host."""
    o = urlparse(origin or "")
    if o.scheme != scheme or not o.hostname:
        return False
    default = 443 if scheme == "https" else 80
    a, b = _netloc(o.netloc, default), _netloc(headers.get("Host"), default)
    return a is not None and a == b


def duplicate_header(headers) -> str | None:
    for h in SINGLE_HEADERS:
        if len(headers.get_all(h) or []) > 1:
            return h
    return None


def kill_path(home: Path, zone: str) -> Path:
    return home / f"{zone}-off"


def set_killed(home: Path, zone: str, killed: bool) -> None:
    p = kill_path(home, zone)
    if killed:
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("Remote access switched off. `cyberiant remote on` / `cyberiant public setup` removes this.\n")
    else:
        p.unlink(missing_ok=True)


# ----------------------------------------------------------------- policies
class LocalPolicy:
    zone = "local"
    scheme = "http"

    def check(self, headers) -> tuple[bool, str]:
        if proxied(headers):
            return False, "proxied request on the local-only port (point Serve/tunnels at their own ports)"
        return _hostname(headers.get("Host")) in LOCAL_HOSTS, "local"


class TailnetPolicy:
    """Tailscale Serve -> 127.0.0.1:<hud.tailnet_port>."""
    zone = "tailnet"
    scheme = "https"

    def __init__(self, cfg, machine_host: str | None = None, owner: str | None = None):
        self.enabled = str(cfg.get("hud.remote", "off")).strip().lower() == "tailscale"
        raw = cfg.get("hud.tailscale_users", [])
        self.invalid = not isinstance(raw, list) or any("tailscale_users" in p for p in cfg.problems)
        users = {str(u).strip().lower() for u in raw if str(u).strip()} if isinstance(raw, list) else set()
        self.anyone = "*" in users
        users.discard("*")
        if not users and owner and not self.anyone:
            users = {owner.strip().lower()}          # default: only the PC owner's account
        self.users = users
        self.extra_hosts = {_hostname(str(h)) for h in cfg.get("hud.remote_hosts", []) if str(h).strip()}
        self.machine_host = _hostname(machine_host) or None

    def _host_ok(self, host: str) -> bool:
        if not host:
            return False
        if host in self.extra_hosts:
            return True
        if self.machine_host:
            return host == self.machine_host
        return False                                 # unknown name: refuse until it is known

    def check(self, headers) -> tuple[bool, str]:
        if not self.enabled:
            return False, "remote access is off"
        if self.invalid:
            return False, "hud.tailscale_users in config.toml is not a list; fix it (refusing everyone)"
        if headers.get("Tailscale-Funnel-Request") is not None:
            return False, "public (Funnel) traffic is never accepted on the tailnet port"
        if headers.get("Cf-Access-Jwt-Assertion") is not None or headers.get("Cf-Ray") is not None:
            return False, "Cloudflare traffic belongs on the public port"
        login = (headers.get("Tailscale-User-Login") or "").strip().lower()
        if not login:
            return False, "no Tailscale identity (not from a person's device via Tailscale Serve)"
        if not self.anyone and login not in self.users:
            return False, (f"not in hud.tailscale_users: {login}" if self.users else
                           "could not read this PC's Tailscale account; allowed users unknown")
        host = _hostname(headers.get("Host"))
        forwarded = _hostname(headers.get("X-Forwarded-Host") or headers.get("Host"))
        if not self._host_ok(host) or forwarded != host:
            return False, f"unexpected host: {host or '(none)'}"
        return True, login


# ----------------------------------------------------------------- secret files
def write_secret(path: Path, text: str) -> None:
    """Write a file only you can read: owner-only mode (POSIX) or ACL (Windows), atomically.
    The permissions are set before anything secret is written into it."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    fh = os.fdopen(fd, "w", encoding="utf-8")
    try:
        with fh:
            os.chmod(tmp, 0o600)
            if not _restrict_windows_acl(tmp):
                raise RuntimeError(f"could not make {path.name} private (Windows permissions); not saved")
            fh.write(text)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


_SID: list[str] = []


def _user_sid() -> str | None:
    if not _SID:
        try:
            whoami = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "whoami.exe"
            out = plat.run_hidden([str(whoami), "/user", "/fo", "csv", "/nh"], timeout=20).stdout or ""
            sid = out.strip().split(",")[-1].strip().strip('"')
            if re.fullmatch(r"S-1-[0-9-]+", sid):
                _SID.append(sid)
        except Exception:
            return None
    return _SID[0] if _SID else None


def _restrict_windows_acl(path: str, folder: bool = False) -> bool:
    """Only you and SYSTEM may open it (by SID, so it works on any Windows language)."""
    if sys.platform != "win32":
        return True
    icacls = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "icacls.exe"
    sid = _user_sid()
    if not icacls.exists() or not sid:
        log.warning("could not restrict access to %s (icacls/SID unavailable)", path)
        return False
    inherit = "(OI)(CI)" if folder else ""
    try:
        proc = plat.run_hidden([str(icacls), path, "/inheritance:r", "/grant:r", f"*{sid}:{inherit}F",
                                "/grant:r", f"*S-1-5-18:{inherit}F"], timeout=30)
    except Exception as exc:
        log.warning("could not restrict access to %s: %s", path, exc)
        return False
    if proc.returncode != 0:
        log.warning("could not restrict access to %s: %s", path, (proc.stderr or proc.stdout).strip())
    return proc.returncode == 0


def secure_home(home: Path) -> None:
    """If CYBERIANT_HOME is outside your Windows profile (which is private by default), make
    the folder private too: it holds the token, keys, config and logs."""
    if sys.platform != "win32":
        return
    profile = os.environ.get("USERPROFILE")
    try:
        if profile and Path(home).resolve().is_relative_to(Path(profile).resolve()):
            return
    except OSError:
        pass
    _restrict_windows_acl(str(home), folder=True)


def rotate_token(home: Path, zone: str = "tailnet") -> str:
    token = secrets.token_urlsafe(24)
    write_secret(token_path(home, zone), token)
    return token


def token_path(home: Path, zone: str = "tailnet") -> Path:
    """Each remote way in has its own token, so turning one off doesn't break the other."""
    return home / ("public-token" if zone == "public" else "hud-token")


def read_token(home: Path, zone: str = "tailnet") -> str | None:
    try:
        token = token_path(home, zone).read_text(encoding="utf-8").strip()
    except OSError:
        return None
    return token if TOKEN_RE.match(token) else None


def load_token(home: Path, persistent: bool, zone: str = "tailnet") -> str:
    """A new token per run, or a stable one while remote access is on (so a bookmark keeps
    working). Change it with `cyberiant remote rotate`; running CYBERIANT picks that up at once."""
    if not persistent:
        return secrets.token_urlsafe(18)
    path = token_path(home, zone)
    token = read_token(home, zone)
    if token:
        if os.name == "posix":
            try:
                if path.stat().st_mode & 0o077:
                    os.chmod(path, 0o600)
            except OSError:
                pass
        return token
    token = secrets.token_urlsafe(24)
    write_secret(path, token)
    return token


# ----------------------------------------------------------------- config.toml editing
def _section_span(text: str, section: str) -> tuple[int, int] | None:
    m = re.search(rf"(?m)^[ \t]*\[[ \t]*{re.escape(section)}[ \t]*\][ \t]*(#.*)?$", text)
    if not m:
        return None
    start = m.end()
    nxt = re.search(r"(?m)^[ \t]*\[", text[start:])
    return start, start + (nxt.start() if nxt else len(text) - start)


def has_option(config_path: Path, section: str, key: str) -> bool:
    import tomllib
    try:
        data = tomllib.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return False
    return isinstance(data.get(section), dict) and key in data[section]


def set_option(config_path: Path, section: str, key: str, value) -> None:
    """Set ``[section] key = value`` in config.toml, keeping everything else. The result is
    parsed before it is saved; if it would not read back exactly, nothing is changed."""
    import tomllib
    assert re.fullmatch(r"[a-z_]+", section) and re.fullmatch(r"[a-z_]+", key)
    assert isinstance(value, (str, list, bool, int)) and not isinstance(value, float)
    rendered = ("true" if value else "false") if isinstance(value, bool) else \
        str(value) if isinstance(value, int) else json.dumps(value, ensure_ascii=False)
    line = f"{key} = {rendered}"
    old = config_path.read_text(encoding="utf-8") if config_path.exists() else ""
    span = _section_span(old, section)
    pattern = rf"(?m)^[ \t]*{re.escape(key)}[ \t]*=.*$"
    if span:
        start, end = span
        body = old[start:end]
        body = re.sub(pattern, lambda _m: line, body, count=1) if re.search(pattern, body) \
            else "\n" + line + body
        new = old[:start] + body + old[end:]
    else:
        new = old.rstrip("\n") + ("\n\n" if old.strip() else "") + f"[{section}]\n{line}\n"
    try:
        parsed = tomllib.loads(new)
        ok = isinstance(parsed.get(section), dict) and parsed[section].get(key) == value
        if old.strip():
            before = tomllib.loads(old)
            before.setdefault(section, {})[key] = value
            ok = ok and before == parsed
    except tomllib.TOMLDecodeError:
        ok = False
    if not ok:
        raise RuntimeError(f"could not safely edit {config_path}. Set it by hand: under [{section}] "
                           f"put  {line}")
    config_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=config_path.parent, prefix=".config.", suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(new)
    os.replace(tmp, config_path)


def set_remote_mode(config_path: Path, mode: str) -> None:
    assert mode in ("off", "tailscale")
    set_option(config_path, "hud", "remote", mode)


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
                           "sign in, then run:  cyberiant.cmd remote on")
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
    return tailnet_identity()[0]


def serve_on(remote_port: int, backend_port: int) -> int:
    """Start Tailscale Serve in the background (it survives restarts). Output is shown as-is,
    because the first time Tailscale may print a link to enable Serve/HTTPS."""
    cmd = [_need_exe(), "serve", "--bg", f"--https={int(remote_port)}", f"http://127.0.0.1:{int(backend_port)}"]
    try:
        return subprocess.run(cmd, timeout=600).returncode
    except subprocess.TimeoutExpired:
        return 1


def serve_off(remote_port: int) -> subprocess.CompletedProcess:
    """Remove only CYBERIANT's Serve entry; other Serve settings you have are left alone."""
    return plat.run_hidden([_need_exe(), "serve", f"--https={int(remote_port)}", "off"], timeout=60)


def serve_status() -> str:
    proc = plat.run_hidden([_need_exe(), "serve", "status"], timeout=15)
    return (proc.stdout or proc.stderr or "").strip()


# ----------------------------------------------------------------- `cyberiant remote`
def cli(cfg, action: str, name: str | None = None) -> int:
    from .public import DeviceKeys
    remote_port = int(cfg.get("hud.remote_port", 7443))
    backend = int(cfg.get("hud.tailnet_port", 7980))
    config_path = cfg.path or cfg.home / "config.toml"
    enabled = str(cfg.get("hud.remote", "off")).lower() == "tailscale"

    def show_url(dns: str | None, token: str) -> None:
        if dns:
            print(f"\n  Open this on your phone/laptop (Tailscale on):\n\n"
                  f"    https://{dns}:{remote_port}/?t={token}\n")
            print("  Keep this link private: it works like a password. New link: cyberiant.cmd remote rotate")
        else:
            print("  Could not read this computer's Tailscale name. Is Tailscale running and signed in?")

    try:
        if action == "status":
            print(f"Remote access (Tailscale) in config.toml: {'on' if enabled else 'off'}")
            print(serve_status() or "(Tailscale Serve has nothing configured)")
            if enabled and read_token(cfg.home):
                show_url(machine_dns_name(), read_token(cfg.home))
            return 0
        if action == "off":
            # The kill switch works at once, even if config.toml can't be read or edited.
            set_killed(cfg.home, "tailnet", True)
            rotate_token(cfg.home)               # old links and cookies never come back
            rc = 0
            try:
                set_remote_mode(config_path, "off")
            except RuntimeError as exc:
                print(f"(config.toml not edited: {exc})")
            try:
                proc = serve_off(remote_port)
                msg = (proc.stdout or proc.stderr or "").strip()
                if proc.returncode != 0:
                    print(f"Tailscale did not remove the Serve entry: {msg or 'unknown error'}\n"
                          f"Retry, or run:  tailscale serve --https={remote_port} off")
                    rc = 1
                else:
                    print(msg or f"Stopped Tailscale Serve on port {remote_port}.")
            except RuntimeError as exc:
                print(exc)
            print("Remote access is off; CYBERIANT refuses tailnet requests now. Links made before stop working.")
            return rc
        if action == "rotate":
            rotate_token(cfg.home)
            print("New link created. Old links (and phones signed in with them) stop working now.")
            if enabled:
                show_url(machine_dns_name(), read_token(cfg.home))
            return 0
        if action in ("key-add", "key-list", "key-revoke"):
            keys = DeviceKeys(cfg.home)
            if action == "key-list":
                rows = keys.list()
                print("\n".join(f"  {r['name']}  (created {r['created']})" for r in rows) or "No device keys.")
                return 0
            if not name or not re.fullmatch(r"[A-Za-z0-9 _.-]{1,40}", name):
                print("Give the device a short name, e.g.:  cyberiant.cmd remote key-add watch")
                return 2
            if action == "key-revoke":
                print(f"Revoked {name}." if keys.revoke(name) else f"No key named {name}.")
                return 0
            key = keys.add(name)
            print(f"\nDevice key for {name} (shown once, store it in the Shortcut, never share it):\n\n"
                  f"    {key}\n\nIt only lets that device ask questions (/api/ask). "
                  f"Remove it with:  cyberiant.cmd remote key-revoke {name}")
            return 0
        if action == "on":
            _need_exe()
            dns, login = tailnet_identity()
            if not dns:
                print("Tailscale is installed but not connected. Open Tailscale, sign in, then run this again.")
                return 1
            print(f"Starting Tailscale Serve: https://{dns}:{remote_port} -> CYBERIANT (127.0.0.1:{backend})")
            print("If Tailscale prints a link to enable Serve or HTTPS for your tailnet, open it, approve, "
                  "and this continues.\n")
            if serve_on(remote_port, backend) != 0:
                print("\nTailscale Serve did not start (see the message above). Nothing was changed.")
                return 1
            set_remote_mode(config_path, "tailscale")
            set_killed(cfg.home, "tailnet", False)
            if login and not has_option(config_path, "hud", "tailscale_users"):
                set_option(config_path, "hud", "tailscale_users", [login])   # only you, by default
            users = cfg.get("hud.tailscale_users") or ([login] if login else [])
            token = load_token(cfg.home, persistent=True)
            print("\nRemote access is ON, private to your tailnet (never public).")
            show_url(dns, token)
            print("  Works anywhere (home Wi-Fi, mobile data, abroad) while Tailscale is on in that device.")
            print(f"  Allowed Tailscale accounts: {', '.join(users) or 'yours'}  (hud.tailscale_users)")
            print("  CYBERIANT picks this up at once if it is running; otherwise start it (cyberiant.cmd).")
            return 0
    except RuntimeError as exc:
        print(exc)
        return 1
    print("usage: cyberiant remote on | off | status | rotate | key-add NAME | key-list | key-revoke NAME")
    return 2


def log_refusal(zone: str, reason: str) -> None:
    log.warning("%s request refused: %s", zone, reason)
