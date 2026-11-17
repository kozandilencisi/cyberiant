"""Server for the browser interface (stdlib only). Listens on 127.0.0.1 only, on up to three
ports, one per way in (see remote.py): the local browser, Tailscale Serve, and a
Cloudflare Tunnel for your own domain. Each port has its own policy. The local page has
its own per-run token; the remote ports share a separate persistent one (or a device key
for /api/ask). POSTs need the token in a header and the page's own origin, so other
websites cannot send commands (CSRF / DNS-rebinding protection).
"""
from __future__ import annotations

import json
import queue
import secrets
import socket
import sys
import threading
import time
from collections.abc import Callable
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from ..logs import log
from . import remote
from .public import DeviceKeys, PublicPolicy

LITE_PATH = Path(__file__).with_name("lite.html")    # the browser chat interface
STATIC_DIR = Path(__file__).with_name("static")
_STATIC_TYPES = {".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8"}
_FORWARD = {"user", "token", "assistant", "state", "tool_start", "tool_end", "tool_denied",
            "approval_request", "approval_resolved", "plan", "plan_step", "memory", "reminder",
            "notice", "speaking", "wake", "status", "audio", "pentest"}
COOKIE = "__Host-cyberiant_t"          # __Host-: Secure, this exact host only, no Domain
MAX_FAILURES, FAILURE_WINDOW = 10, 300
MAX_STREAMS = 8                  # open live-update streams per way in
MAX_BODY = 100_000


def peer_process(client_port: int, server_port: int) -> str | None:
    """Name of the program on this PC that opened a connection to us (tailscaled.exe,
    cloudflared.exe, ...), so other local programs can't pose as Tailscale or Cloudflare."""
    try:
        import psutil
        for c in psutil.net_connections(kind="tcp"):
            if c.laddr and c.raddr and c.laddr.port == client_port and c.raddr.port == server_port:
                if not c.pid:
                    return None
                return psutil.Process(c.pid).name().lower().removesuffix(".exe")
    except Exception:
        return None
    return None


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    # On Windows SO_REUSEADDR lets another program take over a port in use; claim it
    # exclusively instead, so nothing else can sit on a CYBERIANT port while CYBERIANT runs.
    allow_reuse_address = sys.platform != "win32"

    def server_bind(self):
        if sys.platform == "win32" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


class HudServer:
    def __init__(self, jv, submit: Callable[[str, str], bool | None], broker, host: str = "127.0.0.1",
                 port: int = 7979, on_ptt: Callable[[], None] | None = None,
                 ask: Callable[[str, str, float], str | bool | None] | None = None):
        self.jv = jv
        self.submit = submit
        self.broker = broker
        self.on_ptt = on_ptt
        self.ask = ask
        self.host = host if host in ("127.0.0.1", "localhost") else "127.0.0.1"
        self.port = port
        self.clients: list[queue.Queue] = []
        self.lock = threading.Lock()
        self._closing = threading.Event()
        self.history: list[dict] = []
        self.keys = DeviceKeys(jv.cfg.home)
        self._failures: dict[str, list[float]] = {}
        self._fail_lock = threading.Lock()
        self._logged: dict[tuple, float] = {}
        self._mtimes: tuple = ()
        self._identity_at = 0.0
        self.token = secrets.token_urlsafe(18)        # the PC window's token: new every run
        self.remote_tokens: dict[str, str | None] = {"tailnet": None, "public": None}
        self.streams = {"local": 0, "tailnet": 0, "public": 0}
        self.cfg = jv.cfg
        self.policies: dict = {"local": remote.LocalPolicy()}
        self._apply_config(jv.cfg)
        jv.bus.subscribe(self._on_event)
        self.servers: dict[str, ThreadingHTTPServer] = {}
        self._listen("local", port)
        self.port = self.servers["local"].server_address[1]

    # ------------------------------------------------------------ configuration
    def _apply_config(self, cfg, broken: bool = False) -> None:
        was = {z: getattr(self.policies.get(z), "enabled", False) for z in ("tailnet", "public")}
        self.cfg = cfg
        home = cfg.home
        check = str(cfg.get("hud.proxy_check", "auto")).lower()
        self.proxy_names = {}
        if check == "on" or (check == "auto" and sys.platform == "win32"):
            self.proxy_names = {
                "tailnet": {str(n).lower().removesuffix(".exe") for n in cfg.get("hud.proxy_process", [])},
                "public": {str(n).lower().removesuffix(".exe") for n in cfg.get("public.proxy_process", [])}}
        tail = remote.TailnetPolicy(cfg)
        if broken or remote.kill_path(home, "tailnet").exists():
            tail.enabled = False
        if tail.enabled:
            dns, owner = remote.tailnet_identity()
            self._identity_at = time.time()
            tail = remote.TailnetPolicy(cfg, machine_host=dns, owner=owner)
            log.info("tailnet access on (host %s, users %s)", tail.machine_host or "unknown yet",
                     "anyone in tailnet" if tail.anyone else sorted(tail.users) or "none")
        self.policies["tailnet"] = tail
        pub = PublicPolicy(cfg)
        if broken or remote.kill_path(home, "public").exists():
            pub.enabled = False
        if pub.enabled:
            log.info("public access on for %s%s", pub.hostname or "(no hostname)",
                     f" - NOT READY: {pub.verifier.problem}" if pub.verifier.problem else "")
        self.policies["public"] = pub
        if tail.enabled or pub.enabled:
            remote.secure_home(home)
        for zone, policy in (("tailnet", tail), ("public", pub)):
            try:
                if was[zone] and not policy.enabled:
                    remote.rotate_token(home, zone)       # turned off: old links never come back
                self.remote_tokens[zone] = remote.load_token(home, True, zone) if policy.enabled else None
            except (OSError, RuntimeError) as exc:
                log.error("%s token: %s; that way in stays closed", zone, exc)
                self.remote_tokens[zone] = None

    def _watch(self) -> None:
        """Pick up `cyberiant remote on/off/rotate`, `public off` and config edits at once."""
        while not self._closing.wait(2):
            try:
                self._refresh()
            except Exception:
                log.exception("interface settings refresh")

    def _refresh(self) -> None:
        home = self.cfg.home
        cfg_path = self.cfg.path or home / "config.toml"
        files = (cfg_path, remote.token_path(home, "tailnet"), remote.token_path(home, "public"),
                 remote.kill_path(home, "tailnet"), remote.kill_path(home, "public"))
        mt = tuple(p.stat().st_mtime_ns if p.exists() else 0 for p in files)
        if mt != self._mtimes:
            first = not self._mtimes
            self._mtimes = mt
            if not first:
                from ..config import Config, ConfigError
                try:
                    fresh = Config.load(cfg_path) if cfg_path.exists() else Config({}, home)
                    fresh.home, fresh.path = home, cfg_path
                    self._apply_config(fresh)
                except ConfigError as exc:
                    log.error("config.toml can't be read (%s); remote access is OFF until it is fixed", exc)
                    self._apply_config(self.cfg, broken=True)
        tail = self.policies["tailnet"]
        if tail.enabled and (not tail.machine_host or not (tail.users or tail.anyone)) \
                and time.time() - self._identity_at > 60:
            self._apply_config(self.cfg)
        self._ensure_listeners()

    def _ensure_listeners(self) -> None:
        wanted = {"tailnet": (self.policies["tailnet"].enabled, int(self.cfg.get("hud.tailnet_port", 7980))),
                  "public": (self.policies["public"].enabled, int(self.cfg.get("public.port", 7981)))}
        for zone, (on, port) in wanted.items():
            if on and zone not in self.servers and not self._closing.is_set():
                try:
                    self._listen(zone, port)
                    threading.Thread(target=self.servers[zone].serve_forever, name=f"cyberiant-{zone}",
                                     daemon=True).start()
                    log.info("%s listener on 127.0.0.1:%s", zone, port)
                except OSError as exc:
                    log.error("%s port %s is taken by another program (%s). Remote access through it "
                              "is NOT safe until that program is closed.", zone, port, exc)

    def _listen(self, zone: str, port: int) -> None:
        httpd = _Server((self.host, port), self._handler())
        httpd.zone = zone
        self.servers[zone] = httpd

    # ------------------------------------------------------------ helpers
    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}/?t={self.token}"

    @property
    def remote_url(self) -> str | None:
        """Link for your tailnet devices (shown in an interactive terminal only, never logged)."""
        tail, token = self.policies["tailnet"], self.remote_tokens["tailnet"]
        if not (tail.enabled and tail.machine_host and token):
            return None
        return f"https://{tail.machine_host}:{int(self.cfg.get('hud.remote_port', 7443))}/?t={token}"

    @property
    def public_url(self) -> str | None:
        pub, token = self.policies["public"], self.remote_tokens["public"]
        if not (pub.enabled and pub.hostname and token):
            return None
        return f"https://{pub.hostname}/?t={token}"

    def zone_token(self, zone: str) -> str | None:
        return self.token if zone == "local" else self.remote_tokens.get(zone)

    def locked(self, zone: str) -> bool:
        now = time.time()
        with self._fail_lock:
            recent = [t for t in self._failures.get(zone, []) if now - t < FAILURE_WINDOW]
            self._failures[zone] = recent
            return len(recent) >= MAX_FAILURES

    def failed(self, zone: str) -> None:
        if zone == "local":
            return
        with self._fail_lock:
            self._failures.setdefault(zone, []).append(time.time())
        if self.locked(zone):
            self.note(zone, "too many wrong tokens/keys; wrong ones are refused for 5 minutes")

    def note(self, zone: str, reason: str) -> None:
        """Log a refusal, at most once a minute per kind of reason (so nobody can flood the
        log by varying what they send)."""
        key, now = (zone, reason.split(":")[0][:40]), time.time()
        if now - self._logged.get(key, 0) > 60:
            if len(self._logged) > 64:
                self._logged.clear()
            self._logged[key] = now
            remote.log_refusal(zone, reason)

    def _on_event(self, kind: str, data: dict) -> None:
        if kind not in _FORWARD:
            return
        payload = {"kind": kind, **data}
        try:
            msg = json.dumps(payload, default=str)
        except (TypeError, ValueError):
            return
        if kind in ("user", "assistant", "tool_start", "tool_end", "memory", "reminder"):
            self.history = ([*self.history, payload])[-60:]
        with self.lock:
            for q in list(self.clients):
                try:
                    q.put_nowait(msg)
                except queue.Full:
                    pass

    def status(self) -> dict:
        cfg = self.jv.cfg
        wake = str(cfg.get("voice.wake_word", "hey_jarvis"))
        wake = "your custom wake word" if wake.endswith(".onnx") else \
            wake.removesuffix("_v0.1").replace("_", " ").title()
        st = {"model": cfg.get("llm.model"), "tools": len(self.jv.registry.enabled()), "wake": wake,
              "name": cfg.get("assistant.name"), "auto_approve": cfg.get("permissions.auto_approve")}
        if self.jv.memory:
            st["memory"] = self.jv.memory.stats()
        # Live indicators for the browser status row (all best-effort; never raise).
        try:
            self.jv.llm.version()
            st["ollama"] = True
        except Exception:
            st["ollama"] = False
        try:
            hermes = getattr(getattr(self.jv, "executor", None), "ctx", None)
            hermes = getattr(hermes, "hermes", None)
            st["agents"] = len(hermes.roster()) if hermes is not None else 0
        except Exception:
            st["agents"] = 0
        st["learning"] = bool(cfg.get("research.enabled", False))
        try:
            import psutil
            st["cpu"] = round(psutil.cpu_percent(interval=None))
            st["ram"] = round(psutil.virtual_memory().percent)
        except Exception:
            pass
        return st

    def models(self) -> dict:
        """The three approved models for the selector, each with availability + size/context."""
        from .. import models as M
        installed: set[str] = set()
        try:
            for m in self.jv.llm.list_models():
                n = m.get("name") if isinstance(m, dict) else None
                if n:
                    installed.add(n)
                    if n.endswith(":latest"):
                        installed.add(n[: -len(":latest")])
        except Exception:
            pass
        current = self.jv.cfg.get("llm.model")
        out = []
        for m in M.APPROVED_MODELS:
            out.append({**m, "available": m["id"] in installed, "selected": m["id"] == current})
        return {"current": current, "models": out}

    def agents(self) -> list[dict]:
        """The HERMES specialist roster for the agent selector."""
        hermes = getattr(self.jv.executor.ctx, "hermes", None)
        if hermes is None:
            return []
        return [{"key": r.key, "name": r.name, "summary": r.summary} for r in hermes.roster()]

    def set_model(self, name: str) -> bool:
        """Switch the chat model at runtime (no restart). ONLY to one of the three approved
        models; an unapproved id is refused. Frees VRAM by unloading the previous model so only
        one is resident at a time (for a 6 GB GPU)."""
        from .. import models as M
        name = str(name or "").strip()
        if not M.is_approved(name):
            return False
        prev = self.jv.cfg.get("llm.model")
        if not M.set_active_model(self.jv.cfg, name):
            return False
        if prev and prev != name:
            try:
                self.jv.llm.unload(prev)      # one model at a time: unload the old one
            except Exception:
                pass
        log.info("chat model switched to %s via the browser", name)
        return True

    # ------------------------------------------------------------ HTTP
    def _handler(self):
        hud = self

        class Handler(BaseHTTPRequestHandler):
            who = "local"
            via_key = None
            supplied = ""
            token_from = ""

            def log_message(self, *args):
                pass

            @property
            def zone(self) -> str:
                return self.server.zone

            def _supplied_token(self, allow: tuple[str, ...]) -> tuple[str, str]:
                q = parse_qs(urlparse(self.path).query)
                if "header" in allow and self.headers.get("X-Cyberiant-Token"):
                    return self.headers["X-Cyberiant-Token"], "header"
                if "query" in allow and q.get("t"):
                    return q["t"][0], "query"
                if "cookie" in allow and self.zone != "local":
                    cookie = SimpleCookie()
                    try:
                        cookie.load(self.headers.get("Cookie") or "")
                    except Exception:
                        pass
                    if COOKIE in cookie:
                        return cookie[COOKIE].value, "cookie"
                return "", ""

            def _identify(self) -> bool:
                dup = remote.duplicate_header(self.headers)
                policy = hud.policies.get(self.zone)
                ok, who = (False, f"duplicate header: {dup}") if dup else \
                    policy.check(self.headers) if policy else (False, "no policy")
                expected = hud.proxy_names.get(self.zone)
                if ok and expected is not None:
                    name = peer_process(self.client_address[1], self.server.server_address[1])
                    if name not in expected:
                        ok, who = False, (f"not from {'/'.join(sorted(expected)) or 'an allowed program'}: "
                                          f"{name or 'unknown program'}")
                if not ok:
                    if self.zone != "local":
                        hud.note(self.zone, who)
                    return False
                self.who = who
                return True

            def _token_ok(self, allow=("header", "query", "cookie")) -> bool:
                self.supplied, self.token_from = self._supplied_token(allow)
                expected = hud.zone_token(self.zone)
                good = bool(expected) and secrets.compare_digest(
                    self.supplied.encode("utf-8", "ignore"), expected.encode())
                if not good and self.supplied and self.token_from != "cookie":
                    hud.failed(self.zone)      # stale cookies don't count (and can't lock you out)
                return good

            def _authorized(self) -> bool:
                return self._identify() and self._token_ok()

            def _send(self, code: int, body: bytes, ctype: str = "application/json",
                      cookie: str | None = None) -> None:
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Content-Security-Policy",
                                 "default-src 'self'; style-src 'self' 'unsafe-inline'; "
                                 "script-src 'self'; connect-src 'self'; frame-ancestors 'none'")
                if self.zone != "local":
                    self.send_header("Strict-Transport-Security", "max-age=31536000")
                if cookie:
                    self.send_header("Set-Cookie", cookie)
                self.end_headers()
                self.wfile.write(body)

            def _forbidden(self):
                # Valid credentials always work; only wrong ones are throttled.
                if hud.locked(self.zone):
                    return self._send(429, b'{"error":"too many attempts, try again later"}')
                return self._send(403, b'{"error":"forbidden"}')

            def do_GET(self):
                path = urlparse(self.path).path
                if path == "/healthz" and self.zone == "local" and self._identify():
                    return self._send(200, b'{"ok":true}')
                if not self._authorized():
                    return self._forbidden()
                if path == "/":
                    token = hud.zone_token(self.zone)
                    html = LITE_PATH.read_text(encoding="utf-8") \
                        .replace("__STATICQ__", f"?t={token}" if self.zone == "local" else "") \
                        .replace("__TOKEN__", token).replace("__ZONE__", self.zone)
                    cookie = None
                    if self.zone != "local" and self.token_from == "query":
                        cookie = (f"{COOKIE}={hud.zone_token(self.zone)}; Path=/; HttpOnly; Secure; "
                                  f"SameSite=Lax; Max-Age={30 * 86400}")
                    return self._send(200, html.encode(), "text/html; charset=utf-8", cookie)
                if path.startswith("/static/"):
                    name = path[len("/static/"):]
                    allowed = {p.name: p for p in STATIC_DIR.iterdir()} if STATIC_DIR.is_dir() else {}
                    if name not in allowed or Path(name).suffix not in _STATIC_TYPES:
                        return self._send(404, b'{"error":"not found"}')
                    return self._send(200, allowed[name].read_bytes(), _STATIC_TYPES[Path(name).suffix])
                if path == "/api/status":
                    return self._send(200, json.dumps(hud.status(), default=str).encode())
                if path == "/api/models":
                    return self._send(200, json.dumps(hud.models(), default=str).encode())
                if path == "/api/agents":
                    return self._send(200, json.dumps(hud.agents(), default=str).encode())
                if path == "/api/history":
                    return self._send(200, json.dumps(hud.history, default=str).encode())
                if path == "/events":
                    return self._events()
                return self._send(404, b'{"error":"not found"}')

            def _still_allowed(self) -> bool:
                """Open streams are re-checked, so `remote off`, `rotate`, an allowlist edit or
                an expired Cloudflare login also cuts off windows that are already open."""
                policy = hud.policies.get(self.zone)
                if policy is None or (self.zone != "local" and not policy.enabled):
                    return False
                if not policy.check(self.headers)[0]:
                    return False
                expected = hud.zone_token(self.zone)
                return bool(expected) and secrets.compare_digest(
                    self.supplied.encode("utf-8", "ignore"), expected.encode())

            def _events(self):
                q: queue.Queue = queue.Queue(maxsize=2000)
                with hud.lock:
                    if hud.streams[self.zone] >= MAX_STREAMS:
                        return self._send(503, b'{"error":"too many open windows"}')
                    hud.streams[self.zone] += 1
                    hud.clients.append(q)
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-store, no-transform")
                self.send_header("X-Accel-Buffering", "no")
                self.end_headers()
                try:
                    self.wfile.write(b": connected\n\n")
                    self.wfile.flush()
                    last_check = time.monotonic()
                    while not hud._closing.is_set():
                        if time.monotonic() - last_check > 5:
                            if not self._still_allowed():
                                break
                            last_check = time.monotonic()
                        try:
                            msg = q.get(timeout=5)
                            if msg is None:          # server shutting down
                                break
                            if not self._still_allowed():
                                break
                            self.wfile.write(f"data: {msg}\n\n".encode())
                        except queue.Empty:
                            self.wfile.write(b": ping\n\n")
                        self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, OSError):
                    pass
                finally:
                    with hud.lock:
                        if q in hud.clients:
                            hud.clients.remove(q)
                        hud.streams[self.zone] -= 1
                return None

            def _device_key_ok(self) -> bool:
                auth = self.headers.get("Authorization") or ""
                if self.zone == "local" or not auth.lower().startswith("bearer "):
                    return False
                name = hud.keys.verify(auth[7:].strip())
                if not name:
                    hud.failed(self.zone)
                    return False
                self.via_key = name
                return True

            def _read_body(self) -> bytes | None:
                if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
                    data = b""
                    while True:          # tunnels may forward bodies chunked
                        line = self.rfile.readline(64)
                        try:
                            size = int(line.split(b";")[0].strip() or b"0", 16)
                        except ValueError:
                            return None
                        if size < 0:
                            return None
                        if size == 0:
                            self.rfile.readline(64)
                            return data
                        if len(data) + size > MAX_BODY:
                            return None
                        data += self.rfile.read(size)
                        self.rfile.readline(64)
                try:
                    length = int(self.headers.get("Content-Length") or 0)
                except ValueError:
                    return None
                if length < 0 or length > MAX_BODY:
                    return None
                return self.rfile.read(length)

            def do_POST(self):
                path = urlparse(self.path).path
                if not self._identify():
                    return self._forbidden()
                # Commands need the token in a header (pages send it; forms and links can't),
                # or, for /api/ask only, a device key.
                key_ok = path == "/api/ask" and self._device_key_ok()
                if not key_ok and not self._token_ok(allow=("header",)):
                    return self._forbidden()
                origin = self.headers.get("Origin")
                if origin is not None and not remote.origin_matches(
                        origin, self.headers, hud.policies[self.zone].scheme):
                    return self._send(403, b'{"error":"bad origin"}')
                if self.zone != "local":
                    log.info("%s %s from %s%s", self.zone, path, self.who,
                             f" (device {self.via_key})" if self.via_key else "")
                raw = self._read_body()
                try:
                    if raw is None:
                        raise ValueError
                    data = json.loads(raw or b"{}")
                    if not isinstance(data, dict):
                        raise ValueError
                except (json.JSONDecodeError, ValueError, UnicodeDecodeError):
                    return self._send(400, b'{"error":"bad request body"}')
                if path == "/api/ask":
                    return self._ask(data)
                if path == "/api/send":
                    text = str(data.get("text", "")).strip()[:4000]
                    channel = {"local": "hud", "tailnet": "remote", "public": "public"}[self.zone]
                    if text and hud.submit(text, channel) is False:
                        return self._send(429, b'{"error":"busy, try again in a moment"}')
                    return self._send(200, b'{"ok":true}')
                if path == "/api/approve":
                    if not isinstance(data.get("id"), int):
                        return self._send(400, b'{"error":"approval id required"}')
                    if self.zone == "public" and data.get("approved") is True:
                        # Through the public domain you can decline, not approve: approve on
                        # the PC or over Tailscale.
                        return self._send(403, b'{"error":"approve on your PC or over Tailscale"}')
                    ok = hud.broker.answer(data.get("approved") is True, data["id"])
                    return self._send(200, json.dumps({"ok": ok}).encode())
                if path == "/api/model":
                    if self.zone != "local":      # switch the model on the PC, not remotely
                        return self._send(403, b'{"error":"switch the model on the PC"}')
                    ok = hud.set_model(data.get("model", ""))
                    return self._send(200 if ok else 400,
                                      json.dumps({"ok": ok, "model": hud.jv.cfg.get("llm.model")}).encode())
                if path == "/api/stop":
                    hud.jv.agent.cancel.set()
                    hud.jv.bus.emit("notice_stop")
                    return self._send(200, b'{"ok":true}')
                if path == "/api/ptt":
                    if self.zone != "local":      # remote pages use their own microphone
                        return self._send(403, b'{"error":"push-to-talk is for the PC window"}')
                    if hud.on_ptt:
                        hud.on_ptt()
                    return self._send(200, json.dumps({"ok": bool(hud.on_ptt)}).encode())
                return self._send(404, b'{"error":"not found"}')

            def _ask(self, data: dict):
                text = str(data.get("text", "")).strip()[:4000]
                if not text:
                    return self._send(400, b'{"error":"text required"}')
                if hud.ask is None:
                    return self._send(503, b'{"error":"not available"}')
                answer = hud.ask(text, "watch", 90.0)
                if answer is False:
                    return self._send(429, json.dumps({"answer": "I'm busy, try again in a moment.",
                                                       "done": False}).encode())
                if answer is None:
                    return self._send(202, json.dumps({
                        "answer": "Still working on that. The result will be in the CYBERIANT app.",
                        "done": False}).encode())
                return self._send(200, json.dumps({"answer": answer, "done": True}).encode())

        return Handler

    def start(self) -> None:
        threading.Thread(target=self.servers["local"].serve_forever, name="cyberiant-hud", daemon=True).start()
        self._refresh()
        threading.Thread(target=self._watch, name="cyberiant-hud-watch", daemon=True).start()

    def stop(self) -> None:
        """Stop serving and end every open event stream, so windows show 'offline'."""
        if self._closing.is_set():
            return
        self._closing.set()
        with self.lock:
            for q in self.clients:
                try:
                    q.put_nowait(None)
                except queue.Full:
                    pass
        for httpd in list(self.servers.values()):
            httpd.shutdown()
            httpd.server_close()
