"""Streaming Silero VAD (v6 ONNX model bundled with faster-whisper)."""
from __future__ import annotations

import os
from pathlib import Path

import numpy as np


def silero_path() -> Path:
    import faster_whisper
    return Path(os.path.dirname(faster_whisper.__file__)) / "assets" / "silero_vad_v6.onnx"


class SileroVAD:
    FRAME = 512      # 32 ms at 16 kHz
    CONTEXT = 64

    def __init__(self, path: Path | None = None):
        from . import quiet_onnxruntime
        ort = quiet_onnxruntime()
        opts = ort.SessionOptions()
        opts.inter_op_num_threads = 1
        opts.intra_op_num_threads = 1
        opts.log_severity_level = 4
        self.session = ort.InferenceSession(str(path or silero_path()), sess_options=opts,
                                            providers=["CPUExecutionProvider"])
        self.reset()

    def reset(self) -> None:
        self.h = np.zeros((1, 1, 128), dtype=np.float32)
        self.c = np.zeros((1, 1, 128), dtype=np.float32)
        self.context = np.zeros(self.CONTEXT, dtype=np.float32)
        self.pending = np.zeros(0, dtype=np.float32)

    def probabilities(self, chunk: np.ndarray) -> list[float]:
        """Feed audio (int16 or float32 at 16 kHz); returns one speech probability per 32 ms."""
        audio = chunk.astype(np.float32) / 32768.0 if chunk.dtype == np.int16 else chunk.astype(np.float32)
        self.pending = np.concatenate([self.pending, audio])
        probs = []
        while len(self.pending) >= self.FRAME:
            frame, self.pending = self.pending[:self.FRAME], self.pending[self.FRAME:]
            x = np.concatenate([self.context, frame])[None, :]
            out, self.h, self.c = self.session.run(None, {"input": x, "h": self.h, "c": self.c})
            self.context = frame[-self.CONTEXT:]
            probs.append(float(np.asarray(out).reshape(-1)[0]))
        return probs

    def is_speech(self, chunk: np.ndarray, threshold: float = 0.5) -> bool:
        probs = self.probabilities(chunk)
        return bool(probs) and max(probs) >= threshold
