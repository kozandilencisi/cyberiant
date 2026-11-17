"""Text-to-speech with sentence streaming.

Engines (best first): Kokoro-82M via kokoro-onnx (natural, British voices such as
bm_george), Piper (very fast), Windows SAPI (built in, robotic), none.
The Speaker speaks each sentence as soon as the LLM finishes it.
"""
from __future__ import annotations

import queue
import re
import shutil
import subprocess
import sys
import tempfile
import threading
from collections.abc import Callable
from pathlib import Path

import numpy as np

from .audio import Player, read_wav

KOKORO_FILES = {"model": "kokoro-v1.0.onnx", "voices": "voices-v1.0.bin"}


# --------------------------------------------------------------------------- text
_REPLACE = [
    (re.compile(r"```.*?```", re.S), " I've put the code on screen. "),
    (re.compile(r"<tool_call>.*?</tool_call>", re.S), " "),
    (re.compile(r"<[^>]+>"), " "),
    (re.compile(r"https?://\S+"), " the link "),
    (re.compile(r"`([^`]*)`"), r"\1"),
    (re.compile(r"\*\*([^*]+)\*\*"), r"\1"),
    (re.compile(r"(?<!\w)[*_]([^*_]+)[*_](?!\w)"), r"\1"),
    (re.compile(r"^\s*#+\s*", re.M), ""),
    (re.compile(r"^\s*[-*•]\s+", re.M), ""),
    (re.compile(r"\[(\d+)\]"), ""),
    (re.compile(r"°C"), " degrees Celsius"),
    (re.compile(r"°F"), " degrees Fahrenheit"),
    (re.compile(r"°"), " degrees"),
    (re.compile(r"\bkm/h\b"), "kilometres per hour"),
    (re.compile(r"\s*–\s*"), " to "),
    (re.compile(r"[ \t]+"), " "),
]


def clean_for_speech(text: str) -> str:
    for pattern, repl in _REPLACE:
        text = pattern.sub(repl, text)
    return text.strip()


_SENTENCE_END = re.compile(r"(.+?[.!?…](?=\s)|.+?\n)", re.S)


def split_sentences(buffer: str, final: bool = False) -> tuple[list[str], str]:
    """Pull complete sentences off the front of a streaming buffer."""
    out = []
    while True:
        m = _SENTENCE_END.match(buffer)
        if not m:
            break
        sentence = m.group(1).strip()
        # Don't break on abbreviations / decimals like "e.g." "3.5" "Mr."
        if re.search(r"\b(e\.g|i\.e|mr|mrs|ms|dr|vs|etc|approx|no)\.$", sentence, re.I) and not final:
            nxt = buffer[m.end():]
            if nxt.strip():
                m2 = _SENTENCE_END.match(nxt)
                if not m2:
                    break
                sentence = (sentence + " " + m2.group(1).strip()).strip()
                buffer = nxt[m2.end():]
                out.append(sentence)
                continue
            break
        out.append(sentence)
        buffer = buffer[m.end():]
    if final and buffer.strip():
        out.append(buffer.strip())
        buffer = ""
    return [s for s in out if s], buffer


# ------------------------------------------------------------------------ engines
class KokoroEngine:
    rate = 24000

    def __init__(self, models_dir: Path, voice: str = "bm_george", speed: float = 1.05,
                 model_file: str | None = None):
        from . import quiet_onnxruntime
        quiet_onnxruntime()
        from kokoro_onnx import Kokoro
        folder = models_dir / "kokoro"
        model = folder / (model_file or KOKORO_FILES["model"])
        if not model.exists():
            model = folder / "kokoro-v1.0.int8.onnx"
        self.kokoro = Kokoro(str(model), str(folder / KOKORO_FILES["voices"]))
        self.voice = voice
        self.speed = speed
        self.lang = "en-gb" if voice[:1] == "b" else "en-us"

    def synth(self, text: str) -> np.ndarray:
        samples, rate = self.kokoro.create(text, voice=self.voice, speed=self.speed, lang=self.lang)
        self.rate = rate
        return samples


class PiperEngine:
    def __init__(self, voice_path: Path):
        from piper import PiperVoice
        self.voice = PiperVoice.load(str(voice_path))
        self.rate = self.voice.config.sample_rate

    def synth(self, text: str) -> np.ndarray:
        chunks = [c.audio_float_array for c in self.voice.synthesize(text)]
        return np.concatenate(chunks) if chunks else np.zeros(0, dtype=np.float32)


class SapiEngine:
    """Windows' built-in voices through System.Speech (no extra installs)."""
    rate = 22050

    def __init__(self):
        if sys.platform != "win32":
            raise RuntimeError("SAPI is Windows-only")

    def synth(self, text: str) -> np.ndarray:
        from .. import platform as plat
        with tempfile.TemporaryDirectory() as tmp:
            wav = Path(tmp) / "say.wav"
            script = ("Add-Type -AssemblyName System.Speech; "
                      "$s=New-Object System.Speech.Synthesis.SpeechSynthesizer; "
                      "$s.SetOutputToWaveFile($env:CYBERIANT_WAV); "
                      "$t=[Console]::In.ReadToEnd(); $s.Speak($t); $s.Dispose()")
            plat.powershell(script, input_text=text, timeout=60, env={"CYBERIANT_WAV": str(wav)})
            samples, self.rate = read_wav(wav)
            return samples


class EspeakEngine:
    """Last-resort engine for Linux test machines."""
    rate = 22050

    def __init__(self):
        if not shutil.which("espeak-ng"):
            raise RuntimeError("espeak-ng not installed")

    def synth(self, text: str) -> np.ndarray:
        with tempfile.TemporaryDirectory() as tmp:
            wav = Path(tmp) / "say.wav"
            subprocess.run(["espeak-ng", "-v", "en-gb", "-w", str(wav), text], check=True,
                           capture_output=True)
            samples, self.rate = read_wav(wav)
            return samples


def make_engine(cfg, log: Callable[[str], None] = print):
    """Build the configured engine, falling back down the chain."""
    name = cfg.get("voice.tts_engine", "kokoro")
    order = {"kokoro": ["kokoro", "piper", "sapi", "espeak"], "piper": ["piper", "kokoro", "sapi", "espeak"],
             "sapi": ["sapi", "kokoro", "espeak"], "none": []}.get(name, ["kokoro", "sapi", "espeak"])
    for engine in order:
        try:
            if engine == "kokoro":
                return KokoroEngine(cfg.models_dir, cfg.get("voice.tts_voice", "bm_george"),
                                    float(cfg.get("voice.tts_speed", 1.05)))
            if engine == "piper":
                path = cfg.get("voice.piper_voice", "")
                if not path:
                    raise RuntimeError("voice.piper_voice not set")
                return PiperEngine(Path(path).expanduser())
            if engine == "sapi":
                return SapiEngine()
            if engine == "espeak":
                return EspeakEngine()
        except Exception as exc:
            log(f"[tts] {engine} unavailable: {exc}")
    return None


# ------------------------------------------------------------------------ speaker
class Speaker:
    """Streams LLM tokens to speech: synthesis and playback run in their own threads
    so the next sentence is synthesised while the current one plays."""

    def __init__(self, engine, player: Player | None = None,
                 on_state: Callable[[bool], None] | None = None):
        self.engine = engine
        self.player = player or Player()
        self.on_state = on_state
        self._buffer = ""
        self._text_q: queue.Queue[str | None] = queue.Queue()
        self._audio_q: queue.Queue[tuple[np.ndarray, int] | None] = queue.Queue()
        self._gen = 0
        self._pending = 0
        self._lock = threading.Lock()
        self._idle = threading.Event()
        self._idle.set()
        threading.Thread(target=self._synth_worker, daemon=True, name="tts-synth").start()
        threading.Thread(target=self._play_worker, daemon=True, name="tts-play").start()

    @property
    def speaking(self) -> bool:
        return not self._idle.is_set()

    def _inc(self) -> None:
        with self._lock:
            self._pending += 1
            if self._pending == 1:
                self._idle.clear()
                if self.on_state:
                    self.on_state(True)

    def _dec(self) -> None:
        with self._lock:
            self._pending = max(0, self._pending - 1)
            if self._pending == 0:
                self._idle.set()
                if self.on_state:
                    self.on_state(False)

    def feed(self, token: str) -> None:
        self._buffer += token
        sentences, self._buffer = split_sentences(self._buffer)
        for s in sentences:
            self._enqueue(s)

    def flush(self) -> None:
        sentences, self._buffer = split_sentences(self._buffer, final=True)
        for s in sentences:
            self._enqueue(s)

    def say(self, text: str) -> None:
        self.feed(text + " ")
        self.flush()

    def play_audio(self, samples: np.ndarray, rate: int) -> None:
        self._inc()
        self._audio_q.put((samples, rate, self._gen))  # type: ignore[arg-type]

    def _enqueue(self, sentence: str) -> None:
        spoken = clean_for_speech(sentence)
        if not spoken or not re.search(r"\w", spoken):
            return
        self._inc()
        self._text_q.put((spoken, self._gen))  # type: ignore[arg-type]

    def _synth_worker(self) -> None:
        while True:
            text, gen = self._text_q.get()  # type: ignore[misc]
            if gen != self._gen or self.engine is None:
                if self.engine is None and gen == self._gen:
                    print(f"CYBERIANT: {text}")
                self._dec()
                continue
            try:
                audio = self.engine.synth(text)
                self._audio_q.put((audio, self.engine.rate, gen))  # type: ignore[arg-type]
            except Exception as exc:
                print(f"[tts] synthesis failed: {exc}")
                self._dec()

    def _play_worker(self) -> None:
        while True:
            audio, rate, gen = self._audio_q.get()  # type: ignore[misc]
            try:
                if gen == self._gen and len(audio):
                    self.player.play(audio, rate)
            except Exception as exc:
                print(f"[tts] playback failed: {exc}")
            finally:
                self._dec()

    def stop(self) -> None:
        """Barge-in: drop everything queued and cut the current sentence."""
        self._gen += 1
        self._buffer = ""
        self.player.stop()

    def wait(self, timeout: float | None = None) -> bool:
        return self._idle.wait(timeout)
