"""Microphone capture (16 kHz mono int16, 80 ms blocks) and speaker playback."""
from __future__ import annotations

import queue
import threading
import time
import wave
from pathlib import Path

import numpy as np

RATE = 16000
BLOCK = 1280  # 80 ms, the frame size openWakeWord expects


def _sd():
    import sounddevice as sd  # imported lazily: needs PortAudio
    return sd


def list_devices() -> str:
    return str(_sd().query_devices())


def _device(value: str | int | None):
    if value in (None, ""):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return value  # sounddevice accepts a name substring


def resample(x: np.ndarray, src: int, dst: int) -> np.ndarray:
    if src == dst or len(x) == 0:
        return x
    n = int(round(len(x) * dst / src))
    t_src = np.linspace(0.0, 1.0, num=len(x), endpoint=False)
    t_dst = np.linspace(0.0, 1.0, num=n, endpoint=False)
    return np.interp(t_dst, t_src, x.astype(np.float32)).astype(x.dtype if x.dtype != np.int16
                                                                     else np.float32)


class MicStream:
    """Delivers int16 blocks of exactly BLOCK samples at 16 kHz through ``read()``."""

    def __init__(self, device: str | int | None = None):
        self.device = _device(device)
        self.q: "queue.Queue[np.ndarray]" = queue.Queue(maxsize=400)
        self._stream = None
        self._rate = RATE
        self._pending = np.zeros(0, dtype=np.int16)

    def start(self) -> None:
        sd = _sd()
        try:
            self._open(sd, RATE)
        except Exception:
            info = sd.query_devices(self.device, "input")
            self._open(sd, int(info["default_samplerate"]))

    def _open(self, sd, rate: int) -> None:
        self._rate = rate
        blocksize = int(BLOCK * rate / RATE)
        self._stream = sd.InputStream(samplerate=rate, channels=1, dtype="int16",
                                      blocksize=blocksize, device=self.device,
                                      callback=self._callback)
        self._stream.start()

    def _callback(self, indata, frames, time_info, status) -> None:
        data = indata[:, 0].copy()
        if self._rate != RATE:
            data = np.clip(resample(data.astype(np.float32), self._rate, RATE), -32768, 32767
                           ).astype(np.int16)
        self._pending = np.concatenate([self._pending, data])
        while len(self._pending) >= BLOCK:
            block, self._pending = self._pending[:BLOCK], self._pending[BLOCK:]
            try:
                self.q.put_nowait(block)
            except queue.Full:  # consumer stalled: drop the oldest audio
                try:
                    self.q.get_nowait()
                except queue.Empty:
                    pass
                self.q.put_nowait(block)

    def read(self, timeout: float = 1.0) -> np.ndarray | None:
        try:
            return self.q.get(timeout=timeout)
        except queue.Empty:
            return None

    def clear(self) -> None:
        while not self.q.empty():
            try:
                self.q.get_nowait()
            except queue.Empty:
                break

    def stop(self) -> None:
        if self._stream is not None:
            self._stream.stop()
            self._stream.close()
            self._stream = None


class Player:
    """Plays float32 audio; ``stop()`` interrupts immediately (barge-in)."""

    def __init__(self, device: str | int | None = None):
        self.device = _device(device)
        self._stop = threading.Event()
        self.playing = threading.Event()
        self.on_level = None   # callback(level, bands) driving the interface while speaking

    def _emit_levels(self, samples: np.ndarray, rate: int) -> None:
        cb = self.on_level
        if cb is None:
            return
        hop = int(rate * 0.05)
        frames = [audio_features(samples[i:i + hop], rate) for i in range(0, len(samples), hop)]

        def run():
            start = time.perf_counter()
            for i, (lv, bands) in enumerate(frames):
                if self._stop.is_set() or not self.playing.is_set():
                    break
                delay = start + i * 0.05 - time.perf_counter()
                if delay > 0:
                    time.sleep(delay)
                try:
                    cb(lv, bands)
                except Exception:
                    break
            try:
                cb(0.0, [0.0] * 16)
            except Exception:
                pass
        threading.Thread(target=run, daemon=True, name="tts-levels").start()

    def play(self, samples: np.ndarray, rate: int) -> bool:
        """Blocking play. Returns False if interrupted."""
        sd = _sd()
        self._stop.clear()
        self.playing.set()
        try:
            sd.play(samples.astype(np.float32), rate, device=self.device)
            self._emit_levels(samples, rate)
            total = len(samples) / rate
            waited = 0.0
            while waited < total + 0.3:
                if self._stop.wait(0.05):
                    sd.stop()
                    return False
                waited += 0.05
                stream = sd.get_stream()
                if stream is not None and not stream.active:
                    break
            sd.wait()
            return True
        finally:
            self.playing.clear()

    def stop(self) -> None:
        self._stop.set()


_BAND_EDGES: dict[tuple[int, int], np.ndarray] = {}


def audio_features(x: np.ndarray, rate: int = RATE, n_bands: int = 16) -> tuple[float, list[float]]:
    """Loudness (0..1) and a 16-band log spectrum (0..1) for the interface's voice visualiser."""
    if x.dtype == np.int16:
        x = x.astype(np.float32) / 32768.0
    if len(x) < 64:
        return 0.0, [0.0] * n_bands
    rms = float(np.sqrt(np.mean(x * x)) + 1e-9)
    level = float(np.clip((20 * np.log10(rms) + 52) / 40, 0.0, 1.0))
    spec = np.abs(np.fft.rfft(x * np.hanning(len(x))))
    freqs = np.fft.rfftfreq(len(x), 1.0 / rate)
    key = (len(x), rate)
    edges = _BAND_EDGES.get(key)
    if edges is None:
        edges = np.searchsorted(freqs, np.geomspace(90, min(7000, rate / 2 - 1), n_bands + 1))
        _BAND_EDGES[key] = edges
    bands = []
    for i in range(n_bands):
        seg = spec[edges[i]:max(edges[i] + 1, edges[i + 1])]
        mag = float(seg.mean()) if len(seg) else 0.0
        bands.append(round(float(np.clip((20 * np.log10(mag + 1e-9) + 30) / 45, 0.0, 1.0)), 3))
    return round(level, 3), bands


def chime(rate: int = 24000) -> np.ndarray:
    """A short two-tone 'listening' chime."""
    t1 = np.linspace(0, 0.09, int(rate * 0.09), endpoint=False)
    t2 = np.linspace(0, 0.12, int(rate * 0.12), endpoint=False)
    a = 0.18 * np.sin(2 * np.pi * 880 * t1) * np.hanning(len(t1))
    b = 0.18 * np.sin(2 * np.pi * 1320 * t2) * np.hanning(len(t2))
    return np.concatenate([a, b]).astype(np.float32)


def read_wav(path: Path) -> tuple[np.ndarray, int]:
    with wave.open(str(path), "rb") as w:
        rate = w.getframerate()
        raw = w.readframes(w.getnframes())
        width = w.getsampwidth()
        channels = w.getnchannels()
    dtype = {2: np.int16, 4: np.int32, 1: np.uint8}[width]
    data = np.frombuffer(raw, dtype=dtype).astype(np.float32)
    if width == 2:
        data /= 32768.0
    elif width == 4:
        data /= 2147483648.0
    else:
        data = (data - 128) / 128.0
    if channels > 1:
        data = data.reshape(-1, channels).mean(axis=1)
    return data, rate


def write_wav(path: Path, samples: np.ndarray, rate: int) -> None:
    pcm = np.clip(samples, -1.0, 1.0)
    with wave.open(str(path), "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(rate)
        w.writeframes((pcm * 32767).astype(np.int16).tobytes())
