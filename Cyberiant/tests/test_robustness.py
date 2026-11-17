"""Audit regression tests: error recovery, shutdown, configuration, concurrency."""
import http.server
import socket
import threading
import time

import pytest
from conftest import MODELS

from cyberiant.config import Config, ConfigError
from cyberiant.events import EventBus
from cyberiant.llm import ChatResult, Ollama, OllamaError
from cyberiant.memory import Memory
from cyberiant.tools.registry import REGISTRY, load_builtin_tools

load_builtin_tools()


# ------------------------------------------------------------------ agent errors
class ExplodingLLM:
    def __init__(self, exc):
        self.exc = exc

    def chat(self, *a, **kw):
        raise self.exc

    def show(self, model):
        return {"capabilities": ["tools"]}

    def embed(self, *a, **kw):
        return []


def _agent(tmp_path, llm):
    from cyberiant.app import build
    cfg = Config({"memory": {"enabled": False}, "hud": {"enabled": False}}, home=tmp_path)
    jv = build(cfg, registry=REGISTRY, with_mcp=False, log=lambda s: None)
    jv.agent.llm = llm
    return jv


@pytest.mark.parametrize("exc,expect", [
    (RuntimeError("boom"), "something went wrong"),
    (OllamaError("connection refused"), "can't reach my language model"),
])
def test_turn_always_completes(tmp_path, exc, expect):
    jv = _agent(tmp_path, ExplodingLLM(exc))
    events = []
    jv.bus.subscribe(lambda k, d: events.append((k, d)))
    answer = jv.agent.ask("hello", channel="voice")
    assert expect in answer.lower()
    kinds = [k for k, _ in events]
    assert "assistant" in kinds and kinds[-1] == "state"          # UI leaves "thinking"
    assert next(d for k, d in events if k == "assistant")["channel"] == "voice"
    assert not jv.agent.busy.is_set()


def test_history_is_bounded(tmp_path):
    from cyberiant.agent import MAX_HISTORY

    class EchoLLM(ExplodingLLM):
        def chat(self, *a, **kw):
            return ChatResult(content="ok")

    jv = _agent(tmp_path, EchoLLM(None))
    for i in range(MAX_HISTORY):
        jv.agent.ask(f"message {i}")
    assert len(jv.agent.history) == MAX_HISTORY


def test_mid_stream_disconnect_becomes_ollama_error():
    class Half(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(200)
            self.send_header("Content-Type", "application/x-ndjson")
            self.send_header("Content-Length", "1000")
            self.end_headers()
            self.wfile.write(b'{"message": {"content": "Hel"}}\n')
            self.wfile.flush()
            self.connection.close()                               # drop mid-reply

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), Half)
    threading.Thread(target=srv.handle_request, daemon=True).start()
    llm = Ollama(f"http://127.0.0.1:{srv.server_address[1]}", timeout=5)
    with pytest.raises(OllamaError, match="lost during the reply"):
        llm.chat("m", [{"role": "user", "content": "hi"}])
    srv.server_close()


def test_unreachable_ollama_is_reported():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    with pytest.raises(OllamaError, match="Cannot reach Ollama"):
        Ollama(f"http://127.0.0.1:{port}", timeout=2).version()


# --------------------------------------------------------------------- config
def test_config_syntax_error_is_friendly(tmp_path, monkeypatch):
    monkeypatch.setenv("CYBERIANT_HOME", str(tmp_path))
    (tmp_path / "config.toml").write_text('[llm\nmodel = "x"\n')
    with pytest.raises(ConfigError, match="syntax error"):
        Config.load()


def test_config_wrong_types_fall_back(tmp_path, monkeypatch):
    monkeypatch.setenv("CYBERIANT_HOME", str(tmp_path))
    (tmp_path / "config.toml").write_text(
        '[llm]\nnum_ctx = "lots"\ntemperature = "0.3"\n[voice]\nbarge_in = "yes"\n'
        '[permissions]\nallowed_roots = "~"\n')
    cfg = Config.load()
    assert cfg.get("llm.num_ctx") == 8192                    # unparsable -> default
    assert cfg.get("llm.temperature") == 0.3                 # "0.3" -> 0.3
    assert cfg.get("voice.barge_in") is True
    assert cfg.get("permissions.allowed_roots") == ["~"]
    assert len(cfg.problems) == 3


# ------------------------------------------------------------- single instance
def test_only_one_instance(tmp_path):
    from cyberiant.instance import InstanceLock
    a, b = InstanceLock(tmp_path / "cyberiant.lock"), InstanceLock(tmp_path / "cyberiant.lock")
    assert a.acquire()
    assert not b.acquire()
    a.release()
    assert b.acquire()
    b.release()


# ------------------------------------------------------------------- shutdown
def test_shutdown_frees_gpu_memory(tmp_path):
    from cyberiant.app import build
    cfg = Config({"memory": {"enabled": False}}, home=tmp_path)
    jv = build(cfg, registry=REGISTRY, with_mcp=False, log=lambda s: None)
    unloaded = []
    jv.llm.unload = unloaded.append
    jv.shutdown()
    assert set(unloaded) == {cfg.get("llm.model"), cfg.get("llm.embed_model")}


# --------------------------------------------------------------------- memory
class Embedder:
    def __init__(self, dim):
        self.dim = dim

    def embed(self, model, texts, cpu=True):
        return [[float(len(t) % 7 + i) for i in range(self.dim)] for t in texts]


def test_embedding_model_change_triggers_reembed(tmp_path):
    db = tmp_path / "m.db"
    m1 = Memory(db, Embedder(4), "model-a")
    m1.add_fact("The user likes tea.", "preference")
    m1.close()
    m2 = Memory(db, Embedder(8), "model-b")
    assert m2.needs_reembed
    m2.search_facts("tea")                                  # mismatched dims: no crash, no bogus score
    assert m2.reembed() == 1 and not m2.needs_reembed
    blob = m2.conn.execute("SELECT embedding FROM facts").fetchone()[0]
    assert len(blob) == 8 * 4


# -------------------------------------------------------------------- logging
def test_log_redacts_api_keys(tmp_path):
    from cyberiant.logs import log, setup_logging
    path = setup_logging(tmp_path)
    log.info("key is nvapi-ABCDEFGHIJKLMNOPQRSTUVWX and Bearer abcdefghijklmnopqrstuvwxyz")
    for h in log.handlers:
        h.flush()
    text = path.read_text()
    assert "ABCDEFGHIJKLMNOP" not in text and "[redacted]" in text
    for h in list(log.handlers):
        log.removeHandler(h)
        h.close()


# ---------------------------------------------------------------------- voice
need_models = pytest.mark.skipif(not (MODELS / "kokoro" / "voices-v1.0.bin").exists(),
                                 reason="voice models not downloaded")


def _voice_loop(home):
    from cyberiant.approvals import ApprovalBroker
    from cyberiant.voice.loop import VoiceLoop

    class Agent:
        cancel = threading.Event()

    class JV:
        pass

    cfg = Config.load()
    cfg.set("voice.stt_model", "base.en")
    jv = JV()
    jv.cfg, jv.bus, jv.agent = cfg, EventBus(), Agent()
    loop = VoiceLoop(jv, lambda *a: None, ApprovalBroker(jv.bus), log=lambda s: None)

    class Player:
        playing = threading.Event()

        def play(self, samples, rate):
            return True

        def stop(self):
            pass

    loop.player = loop.speaker.player = Player()
    return loop, jv


@need_models
def test_interrupted_turn_does_not_silence_the_next(home):
    """Barge-in race: the old turn finishing must not mark the new turn as done."""
    loop, jv = _voice_loop(home)
    loop.begin_turn()                     # turn A
    loop.begin_turn()                     # user interrupts: turn B starts before A ends
    jv.bus.emit("assistant", text="old", channel="voice", seconds=0)
    time.sleep(0.6)
    assert loop.busy.is_set(), "turn B was wrongly marked finished"
    jv.bus.emit("assistant", text="new", channel="voice", seconds=0)
    time.sleep(0.6)
    assert not loop.busy.is_set()


@need_models
def test_only_spoken_channels_are_spoken(home):
    loop, jv = _voice_loop(home)
    fed = []
    loop.speaker.feed = fed.append
    jv.bus.emit("token", text="typed reply ", channel="text")
    jv.bus.emit("token", text="spoken reply ", channel="hud")
    assert fed == ["spoken reply "]


@need_models
def test_voice_loop_recovers_from_errors_and_dead_microphone(home):
    loop, jv = _voice_loop(home)
    restarts = []

    class Mic:
        def __init__(self):
            self.calls = 0

        def start(self):
            restarts.append("start")

        def stop(self):
            pass

        def clear(self):
            pass

        def read(self, timeout=1.0):
            self.calls += 1
            if self.calls == 3:
                raise OSError("device unplugged")
            if self.calls > 40:
                loop.running = False
            return None                    # no audio: the watchdog should restart the mic

    loop.mic = Mic()
    loop._greet = lambda: (setattr(loop, "_speech_run", []), setattr(loop, "_silent_reads", 0))
    t = threading.Thread(target=loop.run, daemon=True)
    t.start()
    t.join(30)
    assert not t.is_alive(), "loop did not keep running/exit cleanly"
    assert loop.mic.calls > 40, "loop died on the first error"
    assert restarts.count("start") >= 2, "dead microphone was never restarted"


# ------------------------------------------------------------ start-up recovery
def test_ollama_is_started_when_not_running(tmp_path, monkeypatch):
    """A stand-in `ollama` on PATH proves `ollama serve` is launched and awaited."""
    import os
    import stat
    import sys

    from cyberiant.__main__ import _start_ollama
    if sys.platform == "win32":
        pytest.skip("POSIX stand-in script")
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    fake = tmp_path / "bin" / "ollama"
    fake.parent.mkdir()
    fake.write_text(f"""#!{sys.executable}
import http.server, sys
assert sys.argv[1:] == ["serve"], sys.argv
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'{{"version": "fake"}}'
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a): pass
srv = http.server.HTTPServer(("127.0.0.1", {port}), H)
srv.timeout = 20
srv.handle_request(); srv.handle_request()
""")
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{fake.parent}{os.pathsep}{os.environ['PATH']}")
    llm = Ollama(f"http://127.0.0.1:{port}", timeout=2)
    with pytest.raises(OllamaError):
        llm.version()
    assert _start_ollama(llm, wait=15) is True
    assert llm.version() == "fake"


def test_programs_in_current_folder_are_never_run(tmp_path, monkeypatch):
    import os
    import stat
    import sys

    from cyberiant import platform as plat
    planted = tmp_path / ("ollama.bat" if sys.platform == "win32" else "ollama")
    planted.write_text("echo pwned")
    planted.chmod(planted.stat().st_mode | stat.S_IEXEC)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", f".{os.pathsep}{os.environ['PATH']}")
    found = plat.find_executable("ollama")
    assert found is None or os.path.dirname(os.path.abspath(found)) != str(tmp_path)


def test_traceback_secrets_are_redacted(tmp_path):
    from cyberiant.logs import log, setup_logging
    path = setup_logging(tmp_path)
    try:
        raise RuntimeError("upstream said sk-proj-ABCDEFGHIJKLMNOPQRSTUV is invalid")
    except RuntimeError:
        log.exception("call failed")
    for h in log.handlers:
        h.flush()
    text = path.read_text()
    assert "ABCDEFGHIJKLMNOPQRSTUV" not in text and "[redacted]" in text and "RuntimeError" in text
    for h in list(log.handlers):
        log.removeHandler(h)
        h.close()


def test_shutdown_survives_slow_ollama(tmp_path):
    from cyberiant.app import build
    cfg = Config({"memory": {"enabled": False}}, home=tmp_path)
    jv = build(cfg, registry=REGISTRY, with_mcp=False, log=lambda s: None)
    closed = []

    class Client:
        def close(self):
            closed.append(1)

    jv.mcp_clients = [Client()]
    jv.llm._json = lambda *a, **k: (_ for _ in ()).throw(TimeoutError("slow"))
    jv.shutdown()
    assert closed == [1]


@need_models
def test_no_open_mic_after_typed_interface_commands(home):
    loop, jv = _voice_loop(home)
    loop.begin_turn()
    jv.bus.emit("assistant", text="done", channel="hud", seconds=0)
    time.sleep(0.6)
    assert loop.follow_up_until == 0
    loop.begin_turn()
    jv.bus.emit("assistant", text="done", channel="voice", seconds=0)
    time.sleep(0.6)
    assert loop.follow_up_until > time.time()
