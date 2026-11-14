"""Local server for the 3D interface at http://127.0.0.1:7979 (stdlib only).

Security: binds to localhost only, every request must carry the interface token,
and POSTs must come from the interface's own origin, so other websites open in
your browser cannot send commands to JARVIS (CSRF / DNS-rebinding protection).
Optional remote access goes through Tailscale Serve only (see remote.py).
"""
from __future__ import annotations

import json
import queue
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Callable
from urllib.parse import parse_qs, urlparse

from ..logs import log

HTML_PATH = Path(__file__).with_name("hud.html")
STATIC_DIR = Path(__file__).with_name("static")
_STATIC_TYPES = {".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8"}
_FORWARD = {"user", "token", "assistant", "state", "tool_start", "tool_end", "tool_denied",
            "approval_request", "approval_resolved", "plan", "plan_step", "memory", "reminder",
            "notice", "speaking", "wake", "status", "audio"}


class HudServer:
    def __init__(self, jv, submit: Callable[[str, str], None], broker, host: str = "127.0.0.1",
                 port: int = 7979, on_ptt: Callable[[], None] | None = None):
        self.jv = jv
        self.submit = submit
        self.broker = broker
        self.on_ptt = on_ptt
        from . import remote
        self.remote = remote.RemotePolicy(jv.cfg)
        if self.remote.enabled:                 # pin to this computer's Tailscale name
            self.remote = remote.RemotePolicy(jv.cfg, machine_host=remote.machine_dns_name())
            log.info("remote access via Tailscale Serve enabled (host %s, users %s)",
                     self.remote.machine_host or "*.ts.net", sorted(self.remote.users) or "any in tailnet")
        self.token = remote.load_token(jv.cfg.home, persistent=self.remote.enabled)
        self.clients: list[queue.Queue] = []
        self.lock = threading.Lock()
        self._closing = threading.Event()
        self.host = host
        self.port = port
        self.history: list[dict] = []
        jv.bus.subscribe(self._on_event)
        self.httpd = ThreadingHTTPServer((host, port), self._handler())
        self.httpd.daemon_threads = True
        self.port = self.httpd.server_address[1]

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}/?t={self.token}"

    @property
    def remote_url(self) -> str | None:
        """The link for your other devices when remote access is on (terminal only, never logged)."""
        if not (self.remote.enabled and self.remote.machine_host):
            return None
        return f"https://{self.remote.machine_host}:{int(self.jv.cfg.get('hud.remote_port', 7443))}/?t={self.token}"

    def _on_event(self, kind: str, data: dict) -> None:
        if kind not in _FORWARD:
            return
        payload = {"kind": kind, **data}
        try:
            msg = json.dumps(payload, default=str)
        except (TypeError, ValueError):
            return
        if kind in ("user", "assistant", "tool_start", "tool_end", "memory", "reminder"):
            self.history = (self.history + [payload])[-60:]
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
        return st

    def _handler(self):
        hud = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            who = "local"

            def _authorized(self) -> bool:
                q = parse_qs(urlparse(self.path).query)
                supplied = self.headers.get("X-Jarvis-Token") or (q.get("t") or [""])[0]
                allowed, self.who = hud.remote.check(self.headers)
                if not allowed:
                    if self.who != "local":
                        log.warning("interface request refused: %s", self.who)
                    return False  # DNS rebinding / not via Tailscale Serve / unknown user
                return secrets.compare_digest(supplied, hud.token)

            def _send(self, code: int, body: bytes, ctype: str = "application/json") -> None:
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("Content-Security-Policy",
                                 "default-src 'self'; style-src 'self' 'unsafe-inline'; "
                                 "script-src 'self'; connect-src 'self'")
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                path = urlparse(self.path).path
                if not self._authorized():
                    return self._send(403, b'{"error":"forbidden"}')
                if path == "/":
                    html = HTML_PATH.read_text(encoding="utf-8").replace("__TOKEN__", hud.token)
                    return self._send(200, html.encode(), "text/html; charset=utf-8")
                if path.startswith("/static/"):
                    name = path[len("/static/"):]
                    allowed = {p.name: p for p in STATIC_DIR.iterdir()} if STATIC_DIR.is_dir() else {}
                    if name not in allowed or Path(name).suffix not in _STATIC_TYPES:
                        return self._send(404, b'{"error":"not found"}')
                    return self._send(200, allowed[name].read_bytes(), _STATIC_TYPES[Path(name).suffix])
                if path == "/api/status":
                    return self._send(200, json.dumps(hud.status(), default=str).encode())
                if path == "/api/history":
                    return self._send(200, json.dumps(hud.history, default=str).encode())
                if path == "/events":
                    q: queue.Queue = queue.Queue(maxsize=2000)
                    with hud.lock:
                        hud.clients.append(q)
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Cache-Control", "no-store")
                    self.end_headers()
                    try:
                        self.wfile.write(b": connected\n\n")
                        self.wfile.flush()
                        while not hud._closing.is_set():
                            try:
                                msg = q.get(timeout=15)
                                if msg is None:          # server shutting down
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
                    return None
                return self._send(404, b'{"error":"not found"}')

            def do_POST(self):
                if not self._authorized():
                    return self._send(403, b'{"error":"forbidden"}')
                origin = self.headers.get("Origin")
                if origin and not hud.remote.origin_ok(origin, self.headers, self.who):
                    return self._send(403, b'{"error":"bad origin"}')
                if self.who != "local":
                    log.info("remote %s from %s", urlparse(self.path).path, self.who)
                length = min(int(self.headers.get("Content-Length") or 0), 100_000)
                try:
                    data = json.loads(self.rfile.read(length) or b"{}")
                except json.JSONDecodeError:
                    return self._send(400, b'{"error":"bad json"}')
                path = urlparse(self.path).path
                if path == "/api/send":
                    text = str(data.get("text", "")).strip()[:4000]
                    if text:
                        hud.submit(text, "hud")
                    return self._send(200, b'{"ok":true}')
                if path == "/api/approve":
                    if not isinstance(data.get("id"), int):
                        return self._send(400, b'{"error":"approval id required"}')
                    ok = hud.broker.answer(data.get("approved") is True, data["id"])
                    return self._send(200, json.dumps({"ok": ok}).encode())
                if path == "/api/stop":
                    hud.jv.agent.cancel.set()
                    hud.jv.bus.emit("notice_stop")
                    return self._send(200, b'{"ok":true}')
                if path == "/api/ptt":
                    if hud.on_ptt:
                        hud.on_ptt()
                    return self._send(200, json.dumps({"ok": bool(hud.on_ptt)}).encode())
                return self._send(404, b'{"error":"not found"}')

        return Handler

    def start(self) -> None:
        threading.Thread(target=self.httpd.serve_forever, name="jarvis-hud", daemon=True).start()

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
        self.httpd.shutdown()
        self.httpd.server_close()
