"""Integration tests: web parsing + SSRF guard, MCP server/client round trip, HUD auth."""
import io
import json
import socket
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from cyberiant.config import Config
from cyberiant.events import EventBus
from cyberiant.memory import Memory
from cyberiant.permissions import AuditLog, DenyAllApprover, PathGuard, PermissionPolicy
from cyberiant.tools import web
from cyberiant.tools.context import ToolContext, ToolError, ToolExecutor
from cyberiant.tools.registry import REGISTRY, Registry, load_builtin_tools

load_builtin_tools()
ROOT = Path(__file__).resolve().parent.parent


def _ctx(tmp_path):
    cfg = Config({}, home=tmp_path / ".cyberiant")
    return ToolContext(cfg=cfg, llm=None, paths=PathGuard([str(tmp_path)], [], []), bus=EventBus(),
                       memory=Memory(":memory:"))


def test_html_to_text_strips_chrome():
    title, text = web.html_to_text("""<html><head><title>T &amp; C</title><style>x{}</style></head>
      <body><nav>menu</nav><h1>Heading</h1><p>First <b>para</b>.</p><script>evil()</script>
      <footer>foot</footer></body></html>""")
    assert title == "T & C"
    assert "Heading" in text and "First para." in text
    assert "evil" not in text and "menu" not in text and "foot" not in text


def test_ddg_lite_parser(tmp_path, monkeypatch):
    page = """<a rel="nofollow" href="https://ollama.com/library/qwen3.5" class='result-link'>qwen3.5 - Ollama</a>
      <td class='result-snippet'><b>Qwen3.5</b> is a multimodal model.</td>
      <a rel="nofollow" href="https://duckduckgo.com/y.js?ad=1" class='result-link'>Ad</a>
      <td class='result-snippet'>advert</td>"""
    monkeypatch.setattr(web, "http_get", lambda ctx, url, **kw: (url, "text/html", page))
    res = web._ddg_lite(_ctx(tmp_path), "qwen", 5)
    assert res == [{"title": "qwen3.5 - Ollama", "url": "https://ollama.com/library/qwen3.5",
                    "snippet": "Qwen3.5 is a multimodal model."}]


def test_ddg_lite_parser_on_real_page(tmp_path, monkeypatch):
    page = (ROOT / "tests" / "fixtures" / "ddg_lite.html").read_text(encoding="utf-8")
    monkeypatch.setattr(web, "http_get", lambda ctx, url, **kw: (url, "text/html", page))
    res = web._ddg_lite(_ctx(tmp_path), "ollama qwen3.5", 5)
    assert len(res) == 5
    assert res[0]["url"] == "https://ollama.com/library/qwen3.5:9b"
    assert res[0]["title"] == "qwen3.5:9b - ollama.com" and "Qwen3.5" in res[0]["snippet"]


def test_ddg_challenge_page_is_reported(tmp_path, monkeypatch):
    monkeypatch.setattr(web, "http_get", lambda ctx, url, **kw: (url, "text/html", "<p>anomaly detected</p>"))
    with pytest.raises(ToolError, match="rate-limiting"):
        web._ddg_lite(_ctx(tmp_path), "x", 5)


@pytest.mark.parametrize("url", ["http://127.0.0.1:11434/api/tags", "http://localhost/", "http://10.0.0.1/",
                                 "http://192.168.1.1/admin", "http://169.254.169.254/latest/meta-data",
                                 "file:///etc/passwd", "ftp://example.com/x"])
def test_ssrf_guard_blocks_local_targets(tmp_path, url):
    with pytest.raises(ToolError):
        web.http_get(_ctx(tmp_path), url)


def test_weather_formatting():
    place = {"name": "London", "admin1": "England", "country": "United Kingdom"}
    data = {"current": {"temperature_2m": 11.2, "apparent_temperature": 9.0, "relative_humidity_2m": 80,
                        "weather_code": 61, "wind_speed_10m": 14},
            "daily": {"time": ["2026-11-07"], "weather_code": [3], "temperature_2m_max": [12.4],
                      "temperature_2m_min": [6.1], "precipitation_probability_max": [40]}}
    out = web.format_weather(place, data)
    assert out["now"].startswith("light rain, 11.2°C")
    assert out["forecast"] == ["2026-11-07: overcast, 6–12°C, rain chance 40%"]


@pytest.mark.skipif(not __import__("os").environ.get("CYBERIANT_NET_TESTS"), reason="set CYBERIANT_NET_TESTS=1")
def test_live_web_fetch_and_search(tmp_path):
    ctx = _ctx(tmp_path)
    page = web.fetch_url.tool.func(ctx, "https://en.wikipedia.org/wiki/J.A.R.V.I.S.", 2000)
    assert "J.A.R.V.I.S" in page or "CYBERIANT" in page
    try:
        results = web.search(ctx, "Iron Man CYBERIANT fictional AI", 3)
    except ToolError as exc:  # shared CI/cloud IPs get bot-checked; that path is tested above
        pytest.skip(f"search back-ends rate-limited here: {exc}")
    assert results and results[0]["url"].startswith("http")


# --------------------------------------------------------------------- MCP
class _FakeCyberiant:
    def __init__(self, tmp_path):
        ctx = _ctx(tmp_path)
        self.registry = REGISTRY
        self.executor = ToolExecutor(REGISTRY, PermissionPolicy("low", approver=DenyAllApprover()),
                                     ctx, AuditLog(None))


def test_mcp_server_protocol(tmp_path):
    from cyberiant.mcp import serve
    reqs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "calculate", "arguments": {"expression": "6*7"}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "run_command", "arguments": {"command": "dir"}}},
        {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "type_text", "arguments": {"text": "x"}}},
    ]
    out = io.StringIO()
    serve(_FakeCyberiant(tmp_path), io.StringIO("\n".join(json.dumps(r) for r in reqs) + "\n"), out)
    replies = {r["id"]: r for r in map(json.loads, out.getvalue().splitlines())}
    assert replies[1]["result"]["serverInfo"]["name"] == "cyberiant"
    names = {t["name"] for t in replies[2]["result"]["tools"]}
    assert "calculate" in names and "read_file" in names
    for unsafe in ("run_command", "hermes_task", "remember", "write_file", "open_url", "set_reminder"):
        assert unsafe not in names  # only read-only tools are served
    assert replies[3]["result"]["content"][0]["text"] == "6*7 = 42"
    assert "error" in replies[4]  # never exposed
    assert "error" in replies[5]


def test_mcp_client_attaches_external_server(tmp_path):
    """CYBERIANT's own MCP server, launched as a subprocess, consumed by the MCP client."""
    from cyberiant.mcp import attach_mcp_servers
    server = tmp_path / "srv.py"
    server.write_text(
        f"import sys; sys.path.insert(0, {str(ROOT)!r})\n"
        "from tests.test_integration import _FakeCyberiant\n"
        "from cyberiant.mcp import serve\nfrom pathlib import Path\nimport tempfile\n"
        "serve(_FakeCyberiant(Path(tempfile.mkdtemp())))\n")
    cfg = Config({"mcp_servers": [{"name": "loop", "command": [sys.executable, str(server)],
                                   "risk": "safe"}]}, home=tmp_path / ".cyberiant")
    reg = Registry()
    clients = attach_mcp_servers(cfg, reg, log=lambda s: None)
    try:
        assert clients and "loop_calculate" in reg.tools
        t = reg.get("loop_calculate")
        assert t.source == "mcp:loop" and t.parameters["expression"]["type"] == "string"
        assert t.func(None, expression="2+2") == "2+2 = 4"
    finally:
        for c in clients:
            c.close()


# --------------------------------------------------------------------- HUD
class _HudCyberiant:
    def __init__(self, tmp_path):
        self.bus = EventBus()
        self.cfg = Config({}, home=tmp_path)
        self.registry = REGISTRY
        self.memory = None

        class A:
            cancel = threading.Event()
        self.agent = A()


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def test_hud_requires_token_and_origin(tmp_path):
    from cyberiant.approvals import ApprovalBroker
    from cyberiant.ui.hud import HudServer
    jv = _HudCyberiant(tmp_path)
    sent = []
    hud = HudServer(jv, lambda text, ch: sent.append((text, ch)), ApprovalBroker(jv.bus), port=_free_port())
    hud.start()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    base = f"http://127.0.0.1:{hud.port}"
    try:
        with pytest.raises(urllib.error.HTTPError) as e:
            opener.open(base + "/")
        assert e.value.code == 403
        page = opener.open(hud.url).read().decode()
        assert "Cyberiant" in page and hud.token in page
        req = urllib.request.Request(base + "/api/send", data=b'{"text": "hello"}', method="POST",
                                     headers={"X-Cyberiant-Token": hud.token, "Content-Type": "application/json"})
        assert json.loads(opener.open(req).read())["ok"]
        assert sent == [("hello", "hud")]
        no_id = urllib.request.Request(base + "/api/approve", data=b'{"approved": true}', method="POST",
                                       headers={"X-Cyberiant-Token": hud.token})
        with pytest.raises(urllib.error.HTTPError) as e:
            opener.open(no_id)
        assert e.value.code == 400
        evil = urllib.request.Request(base + "/api/send", data=b'{"text": "rm"}', method="POST",
                                      headers={"X-Cyberiant-Token": hud.token, "Origin": "https://evil.example"})
        with pytest.raises(urllib.error.HTTPError) as e:
            opener.open(evil)
        assert e.value.code == 403
        bad_host = urllib.request.Request(hud.url, headers={"Host": "attacker.example"})
        with pytest.raises(urllib.error.HTTPError):
            opener.open(bad_host)
        assert sent == [("hello", "hud")]
    finally:
        hud.stop()
