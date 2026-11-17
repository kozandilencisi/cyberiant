"""Voice pipeline tests with the real models (wake word, VAD, Whisper, Kokoro).

A virtual microphone plays synthesized speech into the real VoiceLoop, so the
whole chain from 'Hey Cyberiant' to the spoken answer runs without audio hardware.
"""
import threading
import time

import numpy as np
import pytest
from conftest import MODELS

pytestmark = pytest.mark.voice
need_models = pytest.mark.skipif(not (MODELS / "kokoro" / "voices-v1.0.bin").exists(),
                                 reason="voice models not downloaded")


class FakeMic:
    def __init__(self, pcm: np.ndarray, armed: bool = True):
        self.blocks = [pcm[i:i + 1280] for i in range(0, len(pcm) - 1279, 1280)]
        self.pos = 0
        self.armed = threading.Event()
        if armed:
            self.armed.set()

    def start(self):
        pass

    def read(self, timeout=1.0):
        if self.armed.is_set() and self.pos < len(self.blocks):
            self.pos += 1
            return self.blocks[self.pos - 1]
        time.sleep(0.05)
        return np.zeros(1280, dtype=np.int16)  # silence afterwards

    def clear(self):
        pass

    def stop(self):
        pass


class FakePlayer:
    def __init__(self):
        self.played = []
        self.playing = threading.Event()

    def play(self, samples, rate):
        self.played.append((len(samples), rate))
        return True

    def stop(self):
        pass


def _speech(engine, text, voice="bm_george"):
    from cyberiant.voice.audio import resample
    engine.voice, engine.lang = voice, ("en-gb" if voice[0] == "b" else "en-us")
    return resample(engine.synth(text), engine.rate, 16000)


def _pcm(*parts):
    audio = np.concatenate([np.zeros(int(16000 * s), np.float32) if isinstance(s, (int, float)) else s
                            for s in parts])
    return (np.clip(audio, -1, 1) * 32767).astype(np.int16)


@need_models
def test_wake_word_detects_and_rejects(home):
    from cyberiant.config import Config
    from cyberiant.voice.tts import make_engine
    from cyberiant.voice.wakeword import WakeWord
    cfg = Config.load()
    engine = make_engine(cfg, log=lambda s: None)
    ww = WakeWord(cfg.models_dir / "openwakeword")
    for voice in ("bm_george", "am_michael", "af_heart"):
        ww.reset()
        pcm = _pcm(1.0, _speech(engine, "Hey Cyberiant!", voice), 1.0)
        assert max(ww.process(pcm[i:i + 1280]) for i in range(0, len(pcm) - 1279, 1280)) > 0.8, voice
    ww.reset()
    pcm = _pcm(1.0, _speech(engine, "Good morning, how is the weather today?"), 1.0)
    assert max(ww.process(pcm[i:i + 1280]) for i in range(0, len(pcm) - 1279, 1280)) < 0.2


@need_models
def test_voice_loop_end_to_end(home):
    """'Hey Cyberiant … what time is it?' -> agent receives the text -> answer is spoken."""
    from cyberiant.approvals import ApprovalBroker
    from cyberiant.config import Config
    from cyberiant.events import EventBus
    from cyberiant.voice.loop import VoiceLoop
    from cyberiant.voice.tts import make_engine

    cfg = Config.load()
    cfg.set("voice.stt_model", "base.en")
    cfg.set("voice.chime", True)
    engine = make_engine(cfg, log=lambda s: None)
    pcm = _pcm(1.0, _speech(engine, "Hey Cyberiant!"), 0.4,
               _speech(engine, "What time is it in Tokyo?"), 2.0)

    class Agent:
        cancel = threading.Event()

    class JV:
        pass

    jv = JV()
    jv.cfg, jv.bus, jv.agent = cfg, EventBus(), Agent()
    submitted = []
    states = []
    jv.bus.subscribe(lambda k, d: states.append(d.get("state")) if k == "state" else None)
    loop = VoiceLoop(jv, lambda text, ch: submitted.append((text, ch)), ApprovalBroker(jv.bus),
                     log=lambda s: None)
    player = FakePlayer()
    loop.mic, loop.player, loop.speaker.player = FakeMic(pcm), player, player
    t = threading.Thread(target=loop.run, daemon=True)
    t.start()
    deadline = time.time() + 120
    while not submitted and time.time() < deadline:
        time.sleep(0.2)
    assert submitted, "nothing was transcribed"
    text, channel = submitted[0]
    assert channel == "voice"
    assert "time" in text.lower() and "tokyo" in text.lower(), text
    assert not text.lower().startswith("hey"), "wake phrase should be stripped"
    assert "listening" in states and "transcribing" in states
    # The agent answers: tokens stream into TTS and get played.
    before = len(player.played)
    for piece in ["It is ", "nine in the evening ", "in Tokyo, sir."]:
        jv.bus.emit("token", text=piece, channel="voice")
    jv.bus.emit("assistant", text="It is nine in the evening in Tokyo, sir.", seconds=1.0, channel="voice")
    deadline = time.time() + 60
    while len(player.played) == before and time.time() < deadline:
        time.sleep(0.2)
    loop.running = False
    assert len(player.played) > before, "answer was not spoken"
    assert player.played[0][1] == 24000  # chime / Kokoro sample rate


@need_models
def test_voice_approval_by_speech(home):
    """A pending approval is answered by saying 'yes, go ahead'."""
    from cyberiant.approvals import ApprovalBroker
    from cyberiant.config import Config
    from cyberiant.events import EventBus
    from cyberiant.permissions import ApprovalRequest
    from cyberiant.tools.registry import Risk
    from cyberiant.voice.loop import VoiceLoop
    from cyberiant.voice.tts import make_engine

    cfg = Config.load()
    cfg.set("voice.stt_model", "base.en")
    engine = make_engine(cfg, log=lambda s: None)
    pcm = _pcm(0.5, _speech(engine, "Yes, go ahead."), 2.0)

    class Agent:
        cancel = threading.Event()

    class JV:
        pass

    jv = JV()
    jv.cfg, jv.bus, jv.agent = cfg, EventBus(), Agent()
    broker = ApprovalBroker(jv.bus)
    loop = VoiceLoop(jv, lambda *a: None, broker, log=lambda s: None)
    player = FakePlayer()
    mic = FakeMic(pcm, armed=False)  # stays silent until CYBERIANT starts listening for the answer
    loop.mic, loop.player, loop.speaker.player = mic, player, player
    original_put = loop.captures.put

    def put(fut, *a, **k):
        mic.armed.set()
        original_put(fut, *a, **k)

    loop.captures.put = put
    threading.Thread(target=loop.run, daemon=True).start()
    ok = broker.request(ApprovalRequest("run_command", "Run command: git status", Risk.HIGH, {}), 90)
    loop.running = False
    assert ok is True
