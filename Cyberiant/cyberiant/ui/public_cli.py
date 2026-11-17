"""`cyberiant public setup | status | off`: reach CYBERIANT at your own domain through a
Cloudflare Tunnel protected by Cloudflare Access. See README "Your own domain"."""
from __future__ import annotations

import re
import shutil
import sys
import urllib.error
import urllib.request

from . import remote
from .public import AccessVerifier, normalize_team

_HOST_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_EMAIL_RE = re.compile(r"^[^@\s,]+@[^@\s,]+\.[^@\s,]+$")


def _ask(prompt: str, default: str = "", ask=input) -> str:
    shown = f" [{default}]" if default else ""
    value = ask(f"{prompt}{shown}: ").strip()
    return value or default


def setup(cfg, ask=input, fetch_keys=None) -> int:
    config_path = cfg.path or cfg.home / "config.toml"
    print("Public access through your own domain (Cloudflare Tunnel + Cloudflare Access).")
    print("Do the Cloudflare steps in the README first; this asks for what they give you.\n")
    host = _ask("Your domain (as typed in the browser, e.g. example.com)",
                cfg.get("public.hostname", ""), ask).lower().rstrip(".")
    if not _HOST_RE.match(host):
        print(f"'{host}' is not a valid domain name.")
        return 1
    team = normalize_team(_ask("Cloudflare Zero Trust team name (before .cloudflareaccess.com)",
                               cfg.get("public.cloudflare_team", ""), ask))
    aud = _ask("Application Audience (AUD) tag of the Access application",
               cfg.get("public.cloudflare_aud", ""), ask).lower()
    _dns, login = remote.tailnet_identity() if remote.tailscale_exe() else (None, None)
    default_emails = ", ".join(cfg.get("public.allowed_emails", []) or ([login] if login else []))
    emails = [e.strip().lower() for e in _ask("Email(s) allowed to use it, comma-separated",
                                              default_emails, ask).split(",") if e.strip()]
    tokens = [t.strip() for t in _ask("Service token Client ID for the Apple Watch (Enter to skip)",
                                      ", ".join(cfg.get("public.service_tokens", [])), ask).split(",")
              if t.strip()]
    if not emails or not all(_EMAIL_RE.match(e) for e in emails):
        print("Enter at least one valid email address.")
        return 1
    verifier = AccessVerifier(team, aud, emails, tokens, fetch_keys=fetch_keys)
    if verifier.problem:
        print(f"Not saved: {verifier.problem}")
        return 1
    try:
        keys = (fetch_keys or verifier._fetch_keys)()
        if not keys.get("keys"):
            raise ValueError("no keys")
        print(f"✔ Cloudflare Access team {team} found.")
    except Exception as exc:
        print(f"Could not read the signing keys of {team} ({exc}). Check the team name.")
        return 1
    for key, value in (("hostname", host), ("cloudflare_team", team), ("cloudflare_aud", aud),
                       ("allowed_emails", emails), ("service_tokens", tokens), ("enabled", True)):
        remote.set_option(config_path, "public", key, value)
    remote.set_killed(cfg.home, "public", False)
    token = remote.load_token(cfg.home, persistent=True, zone="public")
    port = int(cfg.get("public.port", 7981))
    print(f"\nSaved. In the Cloudflare Tunnel, the public hostname {host} must point to:\n"
          f"    Service type HTTP,  URL 127.0.0.1:{port}\n")
    print("Then open this once on each device (after the Cloudflare login it remembers you):\n")
    print(f"    https://{host}/?t={token}\n")
    print("Keep that link private. CYBERIANT picks this up at once if it is running.")
    if tokens:
        print("For the Apple Watch shortcut, also create a device key:  cyberiant.cmd remote key-add watch")
    return 0


def status(cfg) -> int:
    enabled = bool(cfg.get("public.enabled", False))
    host = cfg.get("public.hostname", "")
    print(f"Public access: {'on' if enabled else 'off'}   domain: {host or '(not set)'}   "
          f"local port: 127.0.0.1:{cfg.get('public.port', 7981)}")
    v = AccessVerifier(cfg.get("public.cloudflare_team", ""), cfg.get("public.cloudflare_aud", ""),
                       cfg.get("public.allowed_emails", []), cfg.get("public.service_tokens", []))
    print(f"Cloudflare Access settings: {'OK' if not v.problem else v.problem}")
    print(f"Allowed: {', '.join(cfg.get('public.allowed_emails', [])) or '-'}"
          f"{'  + Apple Watch service token' if cfg.get('public.service_tokens') else ''}")
    exe = shutil.which("cloudflared") or (r"C:\Program Files (x86)\cloudflared\cloudflared.exe"
                                          if sys.platform == "win32" else None)
    print(f"cloudflared: {'found' if exe else 'not found (winget install --id Cloudflare.cloudflared)'}")
    token = remote.read_token(cfg.home, "public")
    if enabled and host and token:
        print(f"Your link (keep it private): https://{host}/?t={token}")
    if enabled and host:
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            opener.open(f"https://{host}/healthz", timeout=10)
            print(f"https://{host}: reachable")
        except urllib.error.HTTPError as exc:
            # Cloudflare Access answers unauthenticated requests with a login redirect/403.
            print(f"https://{host}: reachable (answered {exc.code}; a login is required, as it should be)")
        except Exception as exc:
            print(f"https://{host}: NOT reachable from this PC ({exc})")
    return 0


def off(cfg) -> int:
    remote.set_killed(cfg.home, "public", True)       # works even if config.toml is broken
    remote.rotate_token(cfg.home, "public")           # old links and cookies never come back
    try:
        remote.set_option(cfg.path or cfg.home / "config.toml", "public", "enabled", False)
    except RuntimeError as exc:
        print(f"(config.toml not edited: {exc})")
    print("Public access is off; CYBERIANT refuses requests from your domain at once.")
    print("To also stop the tunnel: stop the 'cloudflared' service (services.msc) or delete the tunnel.")
    return 0


def cli(cfg, action: str) -> int:
    try:
        return {"setup": setup, "status": status, "off": off}[action](cfg)
    except RuntimeError as exc:
        print(exc)
        return 1
    except (EOFError, KeyboardInterrupt):
        print("\nCancelled; nothing changed.")
        return 1
