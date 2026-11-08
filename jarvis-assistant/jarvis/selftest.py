"""Non-destructive capability check to run on the real Windows PC.

    python -m jarvis selftest            # safe checks only
    python -m jarvis selftest --audio    # also speak, record 3 s from the mic, run STT
    python -m jarvis selftest --all      # also media key + keyboard typing into Notepad

Every check prints PASS / FAIL / SKIP so you can see exactly what works.
"""
from __future__ import annotations

import base64
import tempfile
import time
import traceback
from pathlib import Path

from . import platform as plat
from .config import Config

results: list[tuple[str, str, str]] = []


def check(name: str):
    def deco(fn):
        def run(*args, **kwargs):
            t = time.perf_counter()
            try:
                detail = fn(*args, **kwargs) or ""
                status = "SKIP" if str(detail).startswith("SKIP") else "PASS"
            except Exception as exc:
                status, detail = "FAIL", f"{type(exc).__name__}: {exc}"
                if "--trace" in __import__("sys").argv:
                    traceback.print_exc()
            results.append((status, name, f"{detail} ({time.perf_counter() - t:.1f}s)"))
            print(f"  {status:4s}  {name:34s} {detail}")
        return run
    return deco


@check("known folders (Desktop, Downloads)")
def t_folders():
    d, dl = plat.known_folder("desktop"), plat.known_folder("downloads")
    assert d and d.exists(), f"Desktop not found ({d})"
    return f"{d} | {dl}"


@check("installed apps (Start menu)")
def t_apps():
    apps = plat.impl.list_apps(refresh=True)
    assert apps, "no apps found"
    return f"{len(apps)} apps, e.g. {', '.join(a['name'] for a in apps[:3])}"


@check("volume read/write (restores level)")
def t_volume():
    before = plat.impl.get_volume()
    after = plat.impl.set_volume(before)
    assert abs(after - before) <= 2, f"{before} -> {after}"
    return f"volume {before}%"


@check("clipboard round-trip (restores)")
def t_clipboard():
    try:
        original = plat.impl.clipboard_get()
    except Exception:
        original = None
    plat.impl.clipboard_set("JARVIS selftest ✓")
    got = plat.impl.clipboard_get()
    if original is not None:
        plat.impl.clipboard_set(original)
    assert got.strip() == "JARVIS selftest ✓", repr(got)
    return "ok"


@check("window list + foreground title")
def t_windows():
    wins = plat.impl.list_windows()
    return f"{len(wins)} windows; foreground: {plat.impl.foreground_window_title()[:40]!r}"


@check("screenshot")
def t_screenshot(cfg: Config):
    path = Path(tempfile.gettempdir()) / "jarvis-selftest.png"
    plat.impl.screenshot(path, max_width=1280)
    head = path.read_bytes()[:8]
    path.unlink(missing_ok=True)
    assert head.startswith(b"\x89PNG"), "not a PNG"
    return "PNG ok"


@check("recycle bin delete")
def t_recycle(cfg: Config):
    p = cfg.home / "selftest-delete-me.txt"
    p.write_text("temporary file created by jarvis selftest")
    plat.impl.recycle(p)
    assert not p.exists(), "file still exists"
    return "moved to Recycle Bin"


@check("Ollama chat + tool call")
def t_ollama(cfg: Config):
    from .llm import Ollama
    from .tools.registry import REGISTRY, load_builtin_tools
    load_builtin_tools()
    llm = Ollama(cfg.get("llm.host"))
    tools = [REGISTRY.get("get_time").schema(), REGISTRY.get("open_app").schema()]
    res = llm.chat(cfg.get("llm.model"), [{"role": "user", "content": "Open the calculator app."}],
                   tools=tools, think=False, options={"num_ctx": 4096}, keep_alive="10m")
    names = [c["function"]["name"] for c in res.tool_calls]
    assert names and names[0] == "open_app", f"got {names or res.content[:80]}"
    gpu = ""
    for m in llm.running():
        if m["name"].startswith(cfg.get("llm.model").split(":")[0]):
            gpu = f", {m.get('size_vram', 0) / max(1, m['size']) * 100:.0f}% on GPU"
    return f"{cfg.get('llm.model')} called open_app, {res.tokens_per_second:.0f} tok/s{gpu}"


@check("vision (screenshot -> model)")
def t_vision(cfg: Config):
    from .llm import Ollama
    llm = Ollama(cfg.get("llm.host"))
    if "vision" not in llm.show(cfg.get("llm.model")).get("capabilities", []):
        return "SKIP model has no vision"
    path = Path(tempfile.gettempdir()) / "jarvis-selftest-v.png"
    plat.impl.screenshot(path, max_width=1024)
    img = base64.b64encode(path.read_bytes()).decode()
    path.unlink(missing_ok=True)
    res = llm.chat(cfg.get("llm.model"), [{"role": "user", "content": "In one sentence, what is on this screen?",
                                           "images": [img]}], think=False, options={"num_ctx": 4096})
    assert res.content.strip(), "empty answer"
    return res.content.strip()[:80]


@check("memory (embeddings + search)")
def t_memory(cfg: Config):
    from .llm import Ollama
    from .memory import Memory
    mem = Memory(":memory:", Ollama(cfg.get("llm.host")), cfg.get("llm.embed_model"))
    mem.add_fact("The user's dog is called Biscuit.", "contact")
    hits = mem.search_facts("what's my pet's name?", k=1, min_similarity=0.3)
    assert hits and "Biscuit" in hits[0].text, hits
    return f"semantic={mem.semantic}"


@check("text-to-speech synthesis")
def t_tts(cfg: Config, play: bool):
    from .voice.tts import make_engine
    engine = make_engine(cfg, log=lambda s: None)
    assert engine is not None, "no TTS engine available"
    t = time.perf_counter()
    audio = engine.synth("Good evening. All systems are operational.")
    took = time.perf_counter() - t
    if play:
        from .voice.audio import Player
        Player(cfg.get("voice.output_device")).play(audio, engine.rate)
    return f"{type(engine).__name__}: {len(audio) / engine.rate:.1f}s audio in {took:.1f}s"


@check("speech-to-text on synthesized speech")
def t_stt(cfg: Config):
    from .voice.audio import resample
    from .voice.stt import SpeechToText
    from .voice.tts import make_engine
    engine = make_engine(cfg, log=lambda s: None)
    audio = engine.synth("What is the weather like in London today?")
    audio16 = resample(audio, engine.rate, 16000)
    stt = SpeechToText(cfg.get("voice.stt_model"), cfg.get("voice.stt_device"), "auto", cfg.models_dir)
    t = time.perf_counter()
    text = stt.transcribe(audio16)
    assert "weather" in text.lower(), repr(text)
    return f"{stt.device}/{stt.compute_type} {time.perf_counter() - t:.1f}s: {text!r}"


@check("wake word on synthesized 'Hey Jarvis'")
def t_wake(cfg: Config):
    import numpy as np
    from .voice.audio import resample
    from .voice.tts import make_engine
    from .voice.wakeword import WakeWord
    engine = make_engine(cfg, log=lambda s: None)
    audio = resample(engine.synth("Hey Jarvis!"), engine.rate, 16000)
    pcm = np.concatenate([np.zeros(16000, np.float32), audio, np.zeros(16000, np.float32)])
    pcm = (np.clip(pcm, -1, 1) * 32767).astype(np.int16)
    ww = WakeWord(cfg.models_dir / "openwakeword")
    best = max(ww.process(pcm[i:i + 1280]) for i in range(0, len(pcm) - 1280, 1280))
    assert best >= 0.5, f"best score {best:.2f}"
    return f"peak score {best:.2f}"


@check("microphone level (3 s, speak now)")
def t_mic(cfg: Config):
    import numpy as np
    from .voice.audio import MicStream
    mic = MicStream(cfg.get("voice.input_device"))
    mic.start()
    blocks = []
    t = time.time()
    while time.time() - t < 3:
        b = mic.read(1.0)
        if b is not None:
            blocks.append(b)
    mic.stop()
    assert blocks, "no audio received from the microphone"
    peak = int(np.abs(np.concatenate(blocks)).max())
    return f"peak level {peak}/32767" + ("  (very quiet - check mic)" if peak < 800 else "")


@check("documents (Word create/read, PDF)")
def t_documents(cfg: Config):
    import docx
    from .tools.files import extract_text
    path = Path(tempfile.gettempdir()) / "jarvis-selftest.docx"
    d = docx.Document()
    d.add_heading("JARVIS selftest", level=1)
    d.add_paragraph("Documents work.")
    d.save(str(path))
    text = extract_text(path)
    path.unlink(missing_ok=True)
    import importlib.util
    assert importlib.util.find_spec("pypdf"), "pypdf is not installed"
    assert "Documents work." in text, text
    return "docx round-trip ok, pypdf available"


@check("recent files + organise (dry run, Downloads)")
def t_files(cfg: Config):
    from .tools.automation import plan_organize
    downloads = plat.known_folder("downloads")
    if not downloads or not downloads.is_dir():
        return "SKIP no Downloads folder"
    moves = plan_organize(downloads)
    newest = max((p.stat().st_mtime for p in downloads.iterdir() if p.is_file()), default=0)
    when = time.strftime("%Y-%m-%d %H:%M", time.localtime(newest)) if newest else "none"
    return f"{len(moves)} files would be sorted (nothing moved); newest file {when}"


@check("3D interface server + bundle")
def t_interface(cfg: Config):
    import threading
    import urllib.request
    from .approvals import ApprovalBroker
    from .events import EventBus
    from .tools.registry import REGISTRY, load_builtin_tools
    from .ui.hud import HudServer
    load_builtin_tools()

    class _JV:
        bus, registry, memory = EventBus(), REGISTRY, None

        class agent:
            cancel = threading.Event()

    _JV.cfg = cfg
    hud = HudServer(_JV(), lambda *a: None, ApprovalBroker(_JV.bus), port=0)
    hud.start()
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        page = opener.open(hud.url, timeout=5).read()
        js = opener.open(f"http://127.0.0.1:{hud.port}/static/jarvis-ui.js?t={hud.token}", timeout=5).read()
        assert b"jarvis-token" in page and len(js) > 100_000
    finally:
        hud.stop()
    from .ui.window import _candidates
    browsers = _candidates()
    return f"served OK; window via {Path(browsers[0]).name if browsers else 'default browser'}"


@check("single-instance lock")
def t_lock(cfg: Config):
    from .instance import InstanceLock
    a = InstanceLock(cfg.home / "selftest.lock")
    b = InstanceLock(cfg.home / "selftest.lock")
    assert a.acquire() and not b.acquire()
    a.release()
    return "a second JARVIS would be refused"


@check("media play/pause key")
def t_media():
    plat.impl.media_key("media_play_pause")
    time.sleep(0.5)
    plat.impl.media_key("media_play_pause")
    return "sent twice (toggle + restore)"


@check("keyboard typing into Notepad")
def t_keyboard():
    import subprocess
    proc = subprocess.Popen(["notepad.exe"])
    time.sleep(2)
    plat.impl.type_text("JARVIS keyboard test")
    plat.impl.press_keys(["ctrl", "a"])
    title = plat.impl.foreground_window_title()
    proc.terminate()
    return f"typed into {title!r} (Notepad closed without saving)"


def main(cfg: Config, audio: bool = False, everything: bool = False) -> int:
    cfg.ensure_dirs()
    print("JARVIS self-test (non-destructive)\n")
    t_folders()
    t_apps()
    t_volume()
    t_clipboard()
    t_windows()
    t_screenshot(cfg)
    t_recycle(cfg)
    t_ollama(cfg)
    t_vision(cfg)
    t_memory(cfg)
    t_tts(cfg, play=audio)
    t_stt(cfg)
    t_wake(cfg)
    t_documents(cfg)
    t_files(cfg)
    t_interface(cfg)
    t_lock(cfg)
    if audio:
        t_mic(cfg)
    if everything:
        t_media()
        if plat.IS_WINDOWS:
            t_keyboard()
    passed = sum(1 for r in results if r[0] == "PASS")
    failed = [r for r in results if r[0] == "FAIL"]
    print(f"\n{passed} passed, {len(failed)} failed, "
          f"{sum(1 for r in results if r[0] == 'SKIP')} skipped")
    report = cfg.home / "selftest.txt"
    report.write_text("\n".join(f"{s}\t{n}\t{d}" for s, n, d in results), encoding="utf-8")
    print(f"Report saved to {report}")
    return 1 if failed else 0
