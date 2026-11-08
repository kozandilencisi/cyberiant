"""Tests for the automation tools and the 3D interface server."""
import json
import os
import socket
import threading
import time
import urllib.error
import urllib.request

import numpy as np
import pytest

from jarvis.config import Config
from jarvis.events import EventBus
from jarvis.memory import Memory
from jarvis.permissions import ApproveAllApprover, AuditLog, DenyAllApprover, PathGuard, PermissionPolicy
from jarvis.tools.context import ToolContext, ToolExecutor
from jarvis.tools.registry import REGISTRY, Risk, load_builtin_tools

load_builtin_tools()


def _ex(tmp_path, approver=None):
    home = tmp_path / ".jarvis"
    cfg = Config({}, home=home)
    guard = PathGuard([str(tmp_path)], [], ["*.pem"], readonly_roots=[home])
    ctx = ToolContext(cfg=cfg, llm=None, paths=guard, bus=EventBus(), memory=Memory(":memory:"))
    policy = PermissionPolicy("low", approver=approver or DenyAllApprover())
    return ToolExecutor(REGISTRY, policy, ctx, AuditLog(None))


def _old(path, seconds=600):
    t = time.time() - seconds
    os.utime(path, (t, t))


def test_new_tools_have_honest_risk_levels():
    t = REGISTRY.tools
    assert t["run_python"].risk == Risk.HIGH
    assert t["install_app"].risk == Risk.HIGH and t["uninstall_app"].risk == Risk.HIGH
    assert t["organize_folder"].effective_risk({}) == Risk.MEDIUM
    assert t["organize_folder"].effective_risk({"dry_run": True}) == Risk.SAFE
    assert t["edit_file"].effective_risk({"path": "x.txt"}) == Risk.MEDIUM
    assert t["edit_file"].effective_risk({"path": "x.bat"}) == Risk.HIGH
    assert t["recent_files"].taints and t["search_apps"].taints


def test_organize_and_undo(tmp_path):
    dl = tmp_path / "Downloads"
    dl.mkdir()
    for name in ("report.pdf", "photo.jpg", "song.mp3", "setup.exe", "notes.xyz", "big.zip"):
        (dl / name).write_text("x")
        _old(dl / name)
    (dl / "movie.mp4.crdownload").write_text("partial")      # still downloading: left alone
    (dl / "fresh.pdf").write_text("just arrived")              # too new: left alone
    ex = _ex(tmp_path, ApproveAllApprover())
    dry = json.loads(ex.execute("organize_folder", {"folder": str(dl), "dry_run": True}).content)
    assert dry["would_move"] == 6 and (dl / "report.pdf").exists()
    out = ex.execute("organize_folder", {"folder": str(dl)})
    assert out.ok, out.content
    assert (dl / "Documents" / "report.pdf").exists() and (dl / "Images" / "photo.jpg").exists()
    assert (dl / "Installers" / "setup.exe").exists() and (dl / "Other" / "notes.xyz").exists()
    assert (dl / "movie.mp4.crdownload").exists() and (dl / "fresh.pdf").exists()
    out = ex.execute("undo_organize", {})
    assert out.ok and "Restored 6 of 6" in out.content
    assert (dl / "report.pdf").exists() and not (dl / "Documents").exists()


def test_organize_needs_approval(tmp_path):
    (tmp_path / "Downloads").mkdir()
    assert _ex(tmp_path).execute("organize_folder", {"folder": str(tmp_path / "Downloads")}).denied


def test_recent_files_newest_first(tmp_path):
    dl = tmp_path / "Downloads"
    dl.mkdir()
    (dl / "old.txt").write_text("a")
    _old(dl / "old.txt", 10 * 86400)
    (dl / "yesterday.pdf").write_text("b")
    _old(dl / "yesterday.pdf", 3600)
    (dl / "now.zip").write_text("c")
    out = _ex(tmp_path).execute("recent_files", {"folder": str(dl), "days": 1}).content
    assert "now.zip" in out and "yesterday.pdf" in out and "old.txt" not in out
    assert out.index("now.zip") < out.index("yesterday.pdf")


def test_create_read_and_edit_documents(tmp_path):
    ex = _ex(tmp_path, ApproveAllApprover())
    out = ex.execute("create_document", {"path": str(tmp_path / "Report.docx"), "title": "Weekly report",
                                          "content": "# Summary\n- shipped the 3D interface\nAll good."})
    assert out.ok, out.content
    text = ex.execute("read_file", {"path": str(tmp_path / "Report.docx")}).content
    assert "Weekly report" in text and "shipped the 3D interface" in text
    assert not ex.execute("create_document", {"path": str(tmp_path / "Report.docx"), "content": "x"}).ok
    (tmp_path / "plan.md").write_text("Launch on Monday.\n")
    out = ex.execute("edit_file", {"path": str(tmp_path / "plan.md"), "find": "Monday", "replace": "Friday"})
    assert out.ok and (tmp_path / "plan.md").read_text() == "Launch on Friday.\n"
    assert list((tmp_path / ".jarvis" / "backups").glob("plan.md.*.bak"))


def test_read_pdf(tmp_path):
    pytest.importorskip("pypdf")
    from pypdf import PdfWriter
    from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject
    w = PdfWriter()
    page = w.add_blank_page(width=300, height=200)
    font = DictionaryObject({NameObject("/Type"): NameObject("/Font"),
                             NameObject("/Subtype"): NameObject("/Type1"),
                             NameObject("/BaseFont"): NameObject("/Helvetica")})
    page[NameObject("/Resources")] = DictionaryObject({NameObject("/Font"): DictionaryObject(
        {NameObject("/F1"): w._add_object(font)})})
    stream = DecodedStreamObject()
    stream.set_data(b"BT /F1 12 Tf 20 100 Td (Invoice total 42 GBP) Tj ET")
    page[NameObject("/Contents")] = w._add_object(stream)
    with open(tmp_path / "invoice.pdf", "wb") as fh:
        w.write(fh)
    out = _ex(tmp_path).execute("read_file", {"path": str(tmp_path / "invoice.pdf")}).content
    assert "Invoice total 42 GBP" in out


def test_run_python_requires_approval_and_runs(tmp_path):
    assert _ex(tmp_path).execute("run_python", {"code": "print(1)"}).denied
    out = _ex(tmp_path, ApproveAllApprover()).execute("run_python", {"code": "print(sum(range(10)))"})
    assert out.ok and "45" in out.content


def test_install_app_validates_package_id(tmp_path):
    ex = _ex(tmp_path, ApproveAllApprover())
    for bad in ("--source evil", "VLC media player"):
        assert not ex.execute("install_app", {"package_id": bad}).ok


def test_routines_round_trip(tmp_path):
    ex = _ex(tmp_path, ApproveAllApprover())
    ran = []
    ex.ctx.run_steps = lambda goal, steps: ran.append(steps) or "done"
    assert ex.execute("save_routine", {"name": "Start Work", "steps": ["open Outlook", "show my to-do list"]}).ok
    assert "start work" in ex.execute("list_routines", {}).content
    assert ex.execute("run_routine", {"name": "start work"}).content.endswith("done")
    assert ran == [["open Outlook", "show my to-do list"]]
    assert ex.execute("delete_routine", {"name": "start work"}).ok


def test_audio_features_for_visualiser():
    from jarvis.voice.audio import audio_features
    t = np.arange(1280) / 16000
    lv_silence, bands_silence = audio_features(np.zeros(1280, np.int16))
    tone = (0.3 * np.sin(2 * np.pi * 440 * t) * 32767).astype(np.int16)
    lv, bands = audio_features(tone)
    assert lv_silence == 0.0 and len(bands) == 16
    assert lv > 0.5 and max(bands) == max(bands[4:8])          # 440 Hz lands in the low-mid bands


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def test_interface_serves_bundle_with_token_only(tmp_path):
    from jarvis.approvals import ApprovalBroker
    from jarvis.ui.hud import HudServer

    class JV:
        bus = EventBus()
        cfg = Config({}, home=tmp_path)
        registry = REGISTRY
        memory = None

        class agent:
            cancel = threading.Event()

    hud = HudServer(JV(), lambda *a: None, ApprovalBroker(JV.bus), port=_free_port())
    hud.start()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    base = f"http://127.0.0.1:{hud.port}"
    try:
        page = opener.open(hud.url).read().decode()
        assert 'name="jarvis-token"' in page and "/static/jarvis-ui.js" in page
        js = opener.open(f"{base}/static/jarvis-ui.js?t={hud.token}")
        assert js.headers["Content-Type"].startswith("text/javascript") and len(js.read()) > 100_000
        with pytest.raises(urllib.error.HTTPError):
            opener.open(f"{base}/static/jarvis-ui.js")                      # no token
        with pytest.raises(urllib.error.HTTPError):
            opener.open(f"{base}/static/..%2Fhud.py?t={hud.token}")         # no traversal
    finally:
        hud.stop()
