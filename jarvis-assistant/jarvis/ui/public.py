"""Public access through your own domain: Cloudflare Tunnel + Cloudflare Access.

Cloudflare Access makes you log in (email code or Google) before a request reaches your
PC, then signs a JWT (``Cf-Access-Jwt-Assertion``). JARVIS checks that JWT itself, so a
missing or misconfigured Access policy fails closed instead of opening your PC:
RS256 signature against your team's published keys, the application's AUD tag, issuer,
expiry, and that the identity is one you allowed (your email, or a service token for
the Apple Watch shortcut). The interface token / a device key is still required after.
"""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import json
import math
import re
import secrets
import threading
import time
import urllib.request
from pathlib import Path

from .remote import _hostname, write_secret

_TEAM_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}\.cloudflareaccess\.com$")
_AUD_RE = re.compile(r"^[a-f0-9]{32,128}$")
_SHA256_DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")
LEEWAY = 60


def _b64url(data: str) -> bytes:
    if not re.fullmatch(r"[A-Za-z0-9_-]*", data or ""):
        raise ValueError("not base64url")
    return base64.b64decode(data + "=" * (-len(data) % 4), altchars=b"-_", validate=True)


def rs256_verify(n: int, e: int, signing_input: bytes, signature: bytes) -> bool:
    """RSASSA-PKCS1-v1_5 / SHA-256 verification. The expected encoding is rebuilt in full and
    compared, rather than parsed, which rules out the classic lax-padding forgeries."""
    k = (n.bit_length() + 7) // 8
    if k < 256 or len(signature) != k or e < 3:          # 2048-bit keys or larger
        return False
    s = int.from_bytes(signature, "big")
    if s >= n:
        return False
    em = pow(s, e, n).to_bytes(k, "big")
    t = _SHA256_DIGEST_INFO + hashlib.sha256(signing_input).digest()
    expected = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
    return hmac.compare_digest(em, expected)


def normalize_team(team: str) -> str:
    t = (team or "").strip().lower().removeprefix("https://").split("/")[0]
    if t and "." not in t:
        t += ".cloudflareaccess.com"
    return t


class AccessVerifier:
    def __init__(self, team: str, aud: str, emails: list[str], service_tokens: list[str],
                 fetch_keys=None):
        self.team = normalize_team(team)
        self.aud = (aud or "").strip().lower()
        self.emails = {str(x).strip().lower() for x in emails if str(x).strip()}
        self.service_tokens = {str(x).strip() for x in service_tokens if str(x).strip()}
        self.problem = None
        if not _TEAM_RE.match(self.team):
            self.problem = "public.cloudflare_team is not set (e.g. \"yourteam\" from yourteam.cloudflareaccess.com)"
        elif not _AUD_RE.match(self.aud):
            self.problem = "public.cloudflare_aud is not set (the Application Audience tag in Cloudflare Access)"
        elif not self.emails and not self.service_tokens:
            self.problem = "public.allowed_emails is empty"
        self._fetch = fetch_keys or self._fetch_keys
        self._keys: dict[str, tuple[int, int]] = {}
        self._fetched = 0.0
        self._lock = threading.Lock()

    def _fetch_keys(self) -> dict:
        url = f"https://{self.team}/cdn-cgi/access/certs"
        with urllib.request.urlopen(url, timeout=10) as resp:     # noqa: S310 (fixed https host)
            return json.loads(resp.read(200_000))

    def _key(self, kid: str) -> tuple[int, int] | None:
        with self._lock:                  # one fetch at a time; others use the keys we have
            stale = time.time() - self._fetched > 6 * 3600
            fetch = (kid not in self._keys or stale) and time.time() - self._fetched > 30
            if fetch:
                self._fetched = time.time()
        if fetch:
            try:
                data = self._fetch()
                keys = {}
                for k in data.get("keys", []):
                    if k.get("kty") == "RSA" and k.get("kid") and k.get("n") and k.get("e"):
                        keys[str(k["kid"])] = (int.from_bytes(_b64url(k["n"]), "big"),
                                               int.from_bytes(_b64url(k["e"]), "big"))
                if keys:
                    with self._lock:
                        self._keys = keys
            except Exception:              # network trouble: keep the keys we have
                pass
        return self._keys.get(kid)

    def verify(self, token: str | None) -> tuple[bool, str]:
        if self.problem:
            return False, self.problem
        if not token:
            return False, "no Cloudflare Access login (is the Access application set up?)"
        try:
            h64, p64, s64 = token.split(".")
            header = json.loads(_b64url(h64))
            claims = json.loads(_b64url(p64))
            sig = _b64url(s64)
        except (ValueError, TypeError, json.JSONDecodeError):
            return False, "malformed Access token"
        if not isinstance(header, dict) or not isinstance(claims, dict) or header.get("alg") != "RS256":
            return False, "Access token is not RS256"
        key = self._key(str(header.get("kid", "")))
        if not key or not rs256_verify(key[0], key[1], f"{h64}.{p64}".encode(), sig):
            return False, "Access token signature is not valid"
        now = time.time()
        aud = claims.get("aud")
        auds = aud if isinstance(aud, list) else [aud]
        if self.aud not in [str(a).lower() for a in auds]:
            return False, "Access token is for a different application (AUD tag)"
        if claims.get("iss") != f"https://{self.team}":
            return False, "Access token from a different Cloudflare team"
        try:
            exp = float(claims["exp"])
            nbf = float(claims.get("nbf", claims.get("iat", 0)))
            if not (math.isfinite(exp) and math.isfinite(nbf)):
                raise ValueError
            if exp < now - LEEWAY or nbf > now + LEEWAY:
                return False, "Access login expired"
        except (KeyError, TypeError, ValueError):
            return False, "Access token has no valid expiry"
        email = str(claims.get("email") or "").strip().lower()
        if email:
            return (True, email) if email in self.emails else (False, f"not in public.allowed_emails: {email}")
        cn = str(claims.get("common_name") or "").strip()
        if cn and cn in self.service_tokens:
            return True, f"service:{cn.split('.')[0][:12]}"
        return False, "Access identity not allowed (email or service token)"


class PublicPolicy:
    zone = "public"
    scheme = "https"

    def __init__(self, cfg, verifier: AccessVerifier | None = None):
        self.enabled = bool(cfg.get("public.enabled", False))
        self.hostname = _hostname(cfg.get("public.hostname", ""))
        self.verifier = verifier or AccessVerifier(
            cfg.get("public.cloudflare_team", ""), cfg.get("public.cloudflare_aud", ""),
            cfg.get("public.allowed_emails", []), cfg.get("public.service_tokens", []))

    def check(self, headers) -> tuple[bool, str]:
        if not self.enabled:
            return False, "public access is off"
        if not self.hostname:
            return False, "public.hostname is not set"
        if headers.get("Tailscale-User-Login") is not None or headers.get("Tailscale-Funnel-Request") is not None:
            return False, "Tailscale traffic belongs on the tailnet port"
        if _hostname(headers.get("Host")) != self.hostname:
            return False, f"unexpected host: {_hostname(headers.get('Host')) or '(none)'}"
        return self.verifier.verify(headers.get("Cf-Access-Jwt-Assertion"))


class DeviceKeys:
    """Keys for devices that can't keep a browser session, such as an Apple Watch shortcut.
    A key only allows /api/ask. Stored as SHA-256 hashes; shown once when created."""

    def __init__(self, home: Path):
        self.path = home / "remote-keys.json"

    def _load(self) -> list[dict]:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            return [k for k in data.get("keys", []) if isinstance(k, dict) and "sha256" in k]
        except (OSError, ValueError, AttributeError):
            return []

    def _save(self, keys: list[dict]) -> None:
        write_secret(self.path, json.dumps({"keys": keys}, indent=1))

    def add(self, name: str) -> str:
        key = "jk_" + secrets.token_urlsafe(32)
        keys = [k for k in self._load() if k.get("name") != name]
        keys.append({"name": name, "sha256": hashlib.sha256(key.encode()).hexdigest(),
                     "created": dt.date.today().isoformat()})
        self._save(keys)
        return key

    def revoke(self, name: str) -> bool:
        keys = self._load()
        left = [k for k in keys if k.get("name") != name]
        if len(left) == len(keys):
            return False
        self._save(left)
        return True

    def list(self) -> list[dict]:
        return [{"name": k.get("name"), "created": k.get("created")} for k in self._load()]

    def verify(self, key: str | None) -> str | None:
        if not key or not key.startswith("jk_") or len(key) > 200:
            return None
        digest = hashlib.sha256(key.encode("utf-8", "ignore")).hexdigest()
        found = None
        for k in self._load():
            if hmac.compare_digest(digest, str(k.get("sha256", ""))):
                found = str(k.get("name"))
        return found
