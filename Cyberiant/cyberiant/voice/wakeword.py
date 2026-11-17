"""'Hey Cyberiant' wake-word detection.

A dependency-light re-implementation of openWakeWord's streaming inference
(https://github.com/dscripka/openWakeWord, Apache-2.0) using onnxruntime only:
16 kHz audio -> melspectrogram.onnx -> embedding_model.onnx (Google speech
embedding) -> hey_jarvis_v0.1.onnx classifier. Tested against the reference
implementation in tests/test_voice_models.py.
"""
from __future__ import annotations

from pathlib import Path

import numpy as np

FILES = ("melspectrogram.onnx", "embedding_model.onnx")


def _session(path: Path):
    from . import quiet_onnxruntime
    ort = quiet_onnxruntime()
    opts = ort.SessionOptions()
    opts.inter_op_num_threads = 1
    opts.intra_op_num_threads = 1
    opts.log_severity_level = 3
    return ort.InferenceSession(str(path), sess_options=opts, providers=["CPUExecutionProvider"])


class WakeWord:
    def __init__(self, model_dir: Path, model_name: str = "hey_jarvis_v0.1",
                 threshold: float = 0.5, patience: int = 1):
        model_dir = Path(model_dir)
        self.mel = _session(model_dir / "melspectrogram.onnx")
        self.emb = _session(model_dir / "embedding_model.onnx")
        path = model_dir / (model_name if model_name.endswith(".onnx") else f"{model_name}.onnx")
        self.clf = _session(path)
        self.n_frames = int(self.clf.get_inputs()[0].shape[1])  # 16 embedding frames
        self.threshold = threshold
        self.patience = patience
        self.reset()

    def reset(self) -> None:
        self.raw = np.zeros(0, dtype=np.int16)
        self.melbuf = np.ones((76, 32), dtype=np.float32)
        # Prime the feature buffer with low-level noise, as the reference does.
        rng = np.random.default_rng(0)
        noise = rng.integers(-1000, 1000, 16000 * 4).astype(np.int16)
        self.features = self._batch_embeddings(noise)
        self.scores: list[float] = []
        self._hits = 0

    def _melspec(self, audio: np.ndarray) -> np.ndarray:
        x = audio.astype(np.float32)[None, :]
        out = self.mel.run(None, {self.mel.get_inputs()[0].name: x})[0]
        return np.squeeze(out) / 10.0 + 2.0  # (frames, 32)

    def _embed(self, windows: np.ndarray) -> np.ndarray:
        out = self.emb.run(None, {self.emb.get_inputs()[0].name: windows.astype(np.float32)})[0]
        return out.reshape(out.shape[0], -1)  # (batch, 96)

    def _batch_embeddings(self, audio: np.ndarray) -> np.ndarray:
        spec = self._melspec(audio)
        windows = [spec[i:i + 76] for i in range(0, spec.shape[0], 8) if i + 76 <= spec.shape[0]]
        return self._embed(np.array(windows)[..., None])

    def process(self, chunk: np.ndarray) -> float:
        """Feed exactly 1280 int16 samples (80 ms); returns the wake-word score 0..1."""
        if chunk.dtype != np.int16:
            chunk = np.clip(chunk * 32767, -32768, 32767).astype(np.int16)
        self.raw = np.concatenate([self.raw, chunk])[-16000 * 3:]
        if len(self.raw) < 1280 + 480:
            return 0.0
        new_mel = self._melspec(self.raw[-(1280 + 160 * 3):])
        self.melbuf = np.vstack([self.melbuf, new_mel])[-970:]
        window = self.melbuf[-76:][None, :, :, None]
        self.features = np.vstack([self.features, self._embed(window)])[-120:]
        x = self.features[-self.n_frames:][None, :, :].astype(np.float32)
        score = float(self.clf.run(None, {self.clf.get_inputs()[0].name: x})[0].reshape(-1)[0])
        self.scores.append(score)
        if len(self.scores) <= 5:  # reference implementation ignores the first frames
            return 0.0
        self.scores = self.scores[-50:]
        return score

    def detect(self, chunk: np.ndarray) -> bool:
        score = self.process(chunk)
        self._hits = self._hits + 1 if score >= self.threshold else 0
        if self._hits >= self.patience:
            self._hits = 0
            return True
        return False
