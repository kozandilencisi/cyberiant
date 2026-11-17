"""3D interface tests in a real browser engine (Playwright + Chromium, WebGL via SwiftShader).

Skipped automatically when Playwright or a Chromium build is not available.
"""
import socket
import threading

import pytest

from cyberiant.approvals import ApprovalBroker
from cyberiant.config import Config
from cyberiant.events import EventBus
from cyberiant.permissions import ApprovalRequest
from cyberiant.tools.registry import REGISTRY, Risk, load_builtin_tools

pw = pytest.importorskip("playwright.sync_api")
load_builtin_tools()


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@pytest.fixture()
def ui(tmp_path):
    from cyberiant.ui.hud import HudServer

    class Agent:
        cancel = threading.Event()

    class JV:
        pass

    jv = JV()
    jv.bus, jv.cfg, jv.registry, jv.memory, jv.agent = EventBus(), Config({}, home=tmp_path), REGISTRY, None, Agent()
    sent, ptt = [], []
    broker = ApprovalBroker(jv.bus)
    hud = HudServer(jv, lambda text, ch: sent.append((text, ch)), broker, port=_free_port(),
                    on_ptt=lambda: ptt.append(1))
    hud.start()
    try:
        p = pw.sync_playwright().start()
        try:
            browser = p.chromium.launch(args=["--use-gl=angle", "--use-angle=swiftshader",
                                              "--enable-unsafe-swiftshader"])
        except Exception as exc:
            p.stop()
            pytest.skip(f"no Chromium available: {exc}")
        # The harness's wait_for_function needs eval, which CYBERIANT's CSP (rightly) forbids;
        # test_core_renders_under_strict_csp checks the shipped policy separately.
        page = browser.new_context(bypass_csp=True, viewport={"width": 1280, "height": 800}).new_page()
        page.browser_ref = browser
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
        page.goto(hud.url)
        page.wait_for_function("window.__cyberiant !== undefined")
        page.wait_for_function("!document.body.classList.contains('offline')")
        yield page, jv, broker, sent, ptt, errors, hud
        browser.close()
        p.stop()
    finally:
        try:
            hud.stop()
        except Exception:
            pass


def _state(page):
    return page.evaluate("[document.body.dataset.state, document.getElementById('label').textContent]")


def test_core_renders_under_strict_csp(ui):
    page, *_rest, errors, hud = ui
    assert page.evaluate("!!document.getElementById('core').getContext('webgl2')")
    strict = page.browser_ref.new_context(viewport={"width": 1280, "height": 800}).new_page()
    problems = []
    strict.on("pageerror", lambda e: problems.append(str(e)))
    strict.on("console", lambda m: problems.append(m.text) if m.type == "error" else None)
    response = strict.goto(hud.url)
    assert "script-src 'self'" in response.headers["content-security-policy"]
    strict.wait_for_timeout(1500)
    assert strict.text_content("#label") == "standby"   # app booted and connected under the CSP
    assert problems == [] and errors == []


def test_states_follow_events(ui):
    page, jv, *_ = ui
    for state, label in [("listening", "listening"), ("thinking", "thinking"), ("idle", "standby")]:
        jv.bus.emit("state", state=state)
        page.wait_for_function(f"document.body.dataset.state === '{state}'")
        assert _state(page) == [state, label]
    jv.bus.emit("tool_start", tool="system_status", summary="Checking system performance")
    page.wait_for_function("document.body.dataset.state === 'executing'")
    assert _state(page)[1] == "Checking system performance"
    jv.bus.emit("tool_end", tool="system_status", ok=True, seconds=0.2, preview="")
    page.wait_for_function("document.body.dataset.state === 'thinking'")
    jv.bus.emit("speaking", active=True)
    page.wait_for_function("document.body.dataset.state === 'speaking'")
    for _ in range(10):
        jv.bus.emit("audio", level=0.6, bands=[0.5] * 16, source="tts")
    jv.bus.emit("user", text="Check my system", channel="voice")
    page.wait_for_function("document.getElementById('you').textContent === 'Check my system'")
    for piece in ("All ", "systems ", "nominal."):
        jv.bus.emit("token", text=piece, channel="voice")
    page.wait_for_function("document.getElementById('caption').textContent.includes('nominal')")


def test_approve_and_deny_buttons(ui):
    page, jv, broker, *_ = ui
    for button, expected in (("#ap-no", False), ("#ap-yes", True)):
        result = {}
        req = ApprovalRequest("install_app", "Install VLC", Risk.HIGH, {})
        t = threading.Thread(target=lambda r=result, q=req: r.update(ok=broker.request(q, 10)))
        t.start()
        page.wait_for_function("document.body.classList.contains('asking')")
        assert "Install VLC" in page.text_content("#ap-text")
        page.click(button)
        t.join(5)
        assert result["ok"] is expected
        page.wait_for_function("!document.body.classList.contains('asking')")


def test_keyboard_and_click_controls(ui):
    page, jv, broker, sent, ptt, errors, hud = ui
    page.keyboard.press("Space")
    page.wait_for_timeout(300)
    assert len(ptt) == 1
    page.click("#core")
    page.wait_for_timeout(300)
    assert len(ptt) == 2
    page.keyboard.press("Escape")
    page.wait_for_timeout(300)
    assert jv.agent.cancel.is_set()
    page.keyboard.press("/")
    assert page.evaluate("document.body.classList.contains('typing')")
    page.keyboard.type("organise my downloads")
    page.keyboard.press("Enter")
    page.wait_for_timeout(300)
    assert sent == [("organise my downloads", "hud")]
    assert not page.evaluate("document.body.classList.contains('typing')")


def test_shows_offline_when_cyberiant_stops(ui):
    page, jv, broker, sent, ptt, errors, hud = ui
    hud.stop()
    page.wait_for_function("document.body.classList.contains('offline')", timeout=15000)
    assert _state(page)[1] == "offline"
