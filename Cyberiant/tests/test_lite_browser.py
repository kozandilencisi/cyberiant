"""Render the lightweight web UI in a real browser (Playwright) and drive the event flow:
it must load with zero JS/console errors, connect to the live stream, render user/assistant/
tool/approval updates, and POST what you type. Skipped when Playwright/Chromium is absent."""
import socket
import threading

import pytest

from cyberiant.approvals import ApprovalBroker
from cyberiant.config import Config
from cyberiant.events import EventBus
from cyberiant.tools.registry import REGISTRY, load_builtin_tools

pw = pytest.importorskip("playwright.sync_api")
load_builtin_tools()


def _free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


@pytest.fixture()
def ui(tmp_path):
    from cyberiant.ui.hud import HudServer

    class Agent:
        cancel = threading.Event()

    class JV:
        pass
    jv = JV()
    jv.bus, jv.cfg, jv.registry, jv.memory, jv.agent = EventBus(), Config({}, home=tmp_path), REGISTRY, None, Agent()
    sent = []
    hud = HudServer(jv, lambda text, ch: (sent.append((text, ch)) or True), ApprovalBroker(jv.bus),
                    port=_free_port())
    hud.start()
    try:
        p = pw.sync_playwright().start()
        try:
            browser = p.chromium.launch()
        except Exception as exc:
            p.stop(); pytest.skip(f"no Chromium: {exc}")
        page = browser.new_page()
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
        page.goto(hud.url)
        page.wait_for_selector("#wrap")
        yield page, jv, sent, errors
        browser.close(); p.stop()
    finally:
        try:
            hud.stop()
        except Exception:
            pass


def test_loads_and_connects_without_errors(ui):
    page, jv, sent, errors = ui
    page.wait_for_function("!document.body.classList.contains('offline')", timeout=8000)
    assert page.text_content(".brand").startswith("CYBERIANT")
    assert not page.evaluate("document.body.classList.contains('offline')")
    assert errors == []


def test_renders_conversation_and_tools(ui):
    page, jv, sent, errors = ui
    page.wait_for_function("!document.body.classList.contains('offline')", timeout=8000)
    jv.bus.emit("user", text="scan my lab box", channel="hud")
    page.wait_for_function("document.querySelector('.msg.user .bubble') && "
                           "document.querySelector('.msg.user .bubble').textContent === 'scan my lab box'")
    jv.bus.emit("state", state="thinking")
    for piece in ("Running ", "the ", "assessment."):
        jv.bus.emit("token", text=piece, channel="hud")
    page.wait_for_function("document.querySelector('.msg.cyberiant .bubble') && "
                           "document.querySelector('.msg.cyberiant .bubble').textContent.includes('assessment')")
    jv.bus.emit("tool_start", tool="pentest", summary="Recon: nmap service scan")
    page.wait_for_function("[...document.querySelectorAll('.act')].some(a => a.textContent.includes('nmap'))")
    jv.bus.emit("assistant", text="", seconds=2.4, channel="hud")
    page.wait_for_function("!document.querySelector('.msg.cyberiant .bubble.cursor')")   # stream finalised
    assert errors == []


def test_approval_card_and_send(ui):
    page, jv, sent, errors = ui
    page.wait_for_function("!document.body.classList.contains('offline')", timeout=8000)
    jv.bus.emit("approval_request", id=1, tool="run_command", summary="Run: nmap -sV 10.0.0.5", risk="HIGH")
    page.wait_for_function("document.getElementById('approval').classList.contains('show')")
    assert "nmap -sV" in page.text_content("#ap-what")
    page.click("#ap-no")
    page.wait_for_function("!document.getElementById('approval').classList.contains('show')")
    # typing and sending posts to /api/send (the server records it)
    page.fill("#input", "ask the soc agent what to fix first")
    page.click("#send")
    page.wait_for_function("document.getElementById('input').value === ''")
    import time
    for _ in range(50):
        if sent:
            break
        time.sleep(0.1)
    assert sent and sent[-1] == ("ask the soc agent what to fix first", "hud")
    assert errors == []
