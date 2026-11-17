"""Complete workflow with real components: spoken request -> wake word -> Whisper ->
real Ollama agent -> real tool action on disk -> spoken answer (Kokoro).

    CYBERIANT_TEST_MODEL=qwen3.5:4b pytest tests/test_workflow.py -v -s
"""
import os
import threading
import time

import pytest
from conftest import MODELS, ollama_up

MODEL = os.environ.get("CYBERIANT_TEST_MODEL", "qwen3.5:4b")
pytestmark = [pytest.mark.ollama, pytest.mark.voice,
              pytest.mark.skipif(not ollama_up(MODEL), reason=f"Ollama with {MODEL} not available"),
              pytest.mark.skipif(not (MODELS / "kokoro" / "voices-v1.0.bin").exists(),
                                 reason="voice models not downloaded")]


def test_voice_command_to_action_to_spoken_answer(tmp_path, monkeypatch):
    from test_voice import FakeMic, FakePlayer, _pcm, _speech

    from cyberiant.app import build
    from cyberiant.approvals import ApprovalBroker
    from cyberiant.config import Config
    from cyberiant.tools.registry import REGISTRY, load_builtin_tools
    from cyberiant.voice.loop import VoiceLoop
    from cyberiant.voice.tts import make_engine

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("CYBERIANT_HOME", str(tmp_path / ".cyberiant"))
    (tmp_path / ".cyberiant").mkdir()
    os.symlink(MODELS, tmp_path / ".cyberiant" / "models")
    (tmp_path / "Desktop").mkdir()
    load_builtin_tools()
    cfg = Config({"llm": {"model": MODEL}, "permissions": {"allowed_roots": [str(tmp_path)]},
                  "voice": {"stt_model": "base.en"}, "memory": {"auto_extract": False}},
                 home=tmp_path / ".cyberiant")
    jv = build(cfg, registry=REGISTRY, with_mcp=False, log=lambda s: None)
    broker = ApprovalBroker(jv.bus)
    jv.approver.inner = broker
    marks = {}
    jv.bus.subscribe(lambda k, d: marks.setdefault(k if k != "tool_start" else f"tool:{d['tool']}", time.time()))

    def submit(text, channel):
        marks["submitted"] = time.time()
        marks["heard"] = text
        threading.Thread(target=jv.agent.ask, args=(text,), kwargs={"channel": channel}, daemon=True).start()

    loop = VoiceLoop(jv, submit, broker, log=lambda s: None)
    engine = make_engine(cfg, log=lambda s: None)
    pcm = _pcm(1.0, _speech(engine, "Hey Cyberiant!"), 0.4,
               _speech(engine, "Create a folder called Projects on my desktop."), 2.0)
    player = FakePlayer()
    loop.mic, loop.player, loop.speaker.player = FakeMic(pcm), player, player
    threading.Thread(target=loop.run, daemon=True).start()

    deadline = time.time() + 600
    while "assistant" not in marks and time.time() < deadline:
        time.sleep(0.5)
    spoken_before = len(player.played)
    while len(player.played) == spoken_before and time.time() < deadline:
        time.sleep(0.2)
    loop.running = False

    assert "projects" in marks.get("heard", "").lower(), marks.get("heard")
    assert (tmp_path / "Desktop" / "Projects").is_dir(), "the folder was not created"
    assert "tool:create_folder" in marks
    assert len(player.played) > spoken_before, "the answer was not spoken"
    print(f"\n  heard: {marks['heard']!r}")
    print(f"  agent turn: {marks['assistant'] - marks['submitted']:.1f}s on this CPU-only machine")
