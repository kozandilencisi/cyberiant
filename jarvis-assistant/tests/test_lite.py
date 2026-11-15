"""The lightweight web UI: the HudServer serves lite.html by default (3d when configured),
the client script is served and parseable, and the JSON endpoints answer. No browser needed —
this checks the server contract the lite page relies on."""
import json
import socket
import threading
import urllib.request

from jarvis.approvals import ApprovalBroker
from jarvis.config import Config
from jarvis.events import EventBus
from jarvis.tools.registry import REGISTRY, load_builtin_tools
from jarvis.ui.hud import HudServer

load_builtin_tools()


def _free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def _server(tmp_path, **hud):
    class Agent:
        cancel = threading.Event()

    class JV:
        pass
    jv = JV()
    jv.bus = EventBus()
    jv.cfg = Config({"hud": hud} if hud else {}, home=tmp_path)
    jv.registry, jv.memory, jv.agent = REGISTRY, None, Agent()
    sent = []
    hud_srv = HudServer(jv, lambda text, ch: (sent.append((text, ch)) or True), ApprovalBroker(jv.bus),
                        port=_free_port())
    hud_srv.start()
    return hud_srv, sent


def _get(url):
    with urllib.request.urlopen(url, timeout=5) as r:
        return r.status, r.read().decode(), r.headers.get("Content-Type", "")


def test_serves_lite_page_by_default(tmp_path):
    hud, _ = _server(tmp_path)
    try:
        code, body, ctype = _get(f"http://127.0.0.1:{hud.port}/?t={hud.token}")
        assert code == 200 and "text/html" in ctype
        assert "/static/lite.js" in body and "JARVIS" in body
        assert "jarvis-ui.js" not in body               # not the 3D page
        # token/zone are injected for the client
        assert hud.token in body and 'name="jarvis-zone" content="local"' in body
    finally:
        hud.stop()


def test_serves_3d_page_when_configured(tmp_path):
    hud, _ = _server(tmp_path, ui="3d")
    try:
        _code, body, _ = _get(f"http://127.0.0.1:{hud.port}/?t={hud.token}")
        assert "jarvis-ui.js" in body and "/static/lite.js" not in body
    finally:
        hud.stop()


def test_lite_js_is_served_and_sane(tmp_path):
    hud, _ = _server(tmp_path)
    try:
        code, body, ctype = _get(f"http://127.0.0.1:{hud.port}/static/lite.js?t={hud.token}")
        assert code == 200 and "javascript" in ctype
        for needed in ("EventSource", "/api/send", "X-Jarvis-Token", "textContent"):
            assert needed in body
        # XSS-safe: text is only ever written with textContent, never assigned to innerHTML
        assert "innerHTML =" not in body and "innerHTML=" not in body
    finally:
        hud.stop()


def test_status_endpoint(tmp_path):
    hud, _ = _server(tmp_path)
    try:
        code, body, _ = _get(f"http://127.0.0.1:{hud.port}/api/status?t={hud.token}")
        data = json.loads(body)
        assert code == 200 and data.get("model") and "tools" in data
    finally:
        hud.stop()


def test_send_requires_token_but_works_with_header(tmp_path):
    hud, sent = _server(tmp_path)
    try:
        # no token -> forbidden
        req = urllib.request.Request(f"http://127.0.0.1:{hud.port}/api/send", method="POST",
                                     data=b'{"text":"hi"}', headers={"Content-Type": "application/json"})
        try:
            urllib.request.urlopen(req, timeout=5); forbidden = False
        except urllib.error.HTTPError as e:
            forbidden = e.code == 403
        assert forbidden
        # with the token header -> accepted and forwarded to submit()
        req2 = urllib.request.Request(f"http://127.0.0.1:{hud.port}/api/send", method="POST",
                                      data=b'{"text":"scan my lab"}',
                                      headers={"Content-Type": "application/json", "X-Jarvis-Token": hud.token})
        with urllib.request.urlopen(req2, timeout=5) as r:
            assert r.status == 200
        assert sent and sent[-1] == ("scan my lab", "hud")
    finally:
        hud.stop()
