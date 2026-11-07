"""Microphone capture (16 kHz mono int16, 80 ms blocks) and speaker playback."""
from __future__ import annotations

import queue
import threading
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

    def play(self, samples: np.ndarray, rate: int) -> bool:
        """Blocking play. Returns False if interrupted."""
        sd = _sd()
        self._stop.clear()
        self.playing.set()
        try:
            sd.play(samples.astype(np.float32), rate, device=self.device)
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
