"""Speech-to-text with faster-whisper (CTranslate2).

device=auto tries the GPU (int8_float16, ~0.6 GB VRAM for small.en) and falls back
to CPU int8 if CUDA/cuDNN libraries are missing. On a 6 GB card the chat model has
priority; set voice.stt_device = "cpu" if Ollama starts spilling to system RAM.
"""
from __future__ import annotations

import os
import re
import site
import sys
from pathlib import Path

import numpy as np

# Whisper's classic hallucinations on silence / noise.
_HALLUCINATIONS = {
    "you", "thank you.", "thank you", "thanks for watching!", "thanks for watching.",
    "bye.", "bye!", "so", ".", "you.", "okay.", "uh", "um", "hmm", "mm-hmm.",
    "subtitles by the amara.org community", "please subscribe.",
}


def _add_cuda_dll_dirs() -> None:
    """pip-installed nvidia-cublas-cu12 / nvidia-cudnn-cu12 ship DLLs that Windows
    does not find on its own."""
    if sys.platform != "win32":
        return
    roots = [*list(site.getsitepackages()), site.getusersitepackages()]
    for root in roots:
        for sub in ("nvidia/cublas/bin", "nvidia/cudnn/bin", "nvidia/cuda_runtime/bin"):
            p = Path(root) / sub
            if p.is_dir():
                try:
                    os.add_dll_directory(str(p))
                except OSError:
                    pass
                os.environ["PATH"] = str(p) + os.pathsep + os.environ.get("PATH", "")


def _cuda_libs_present() -> bool:
    """True if the CUDA 12 cuBLAS and cuDNN 9 DLLs that CTranslate2 needs can be found."""
    needed = {"cublas64_12.dll", "cudnn_ops64_9.dll"}
    dirs = [Path(p) for p in os.environ.get("PATH", "").split(os.pathsep) if p]
    for root in [*list(site.getsitepackages()), site.getusersitepackages()]:
        dirs += [Path(root) / "nvidia" / "cublas" / "bin", Path(root) / "nvidia" / "cudnn" / "bin"]
    found = set()
    for d in dirs:
        for name in needed - found:
            try:
                if (d / name).is_file():
                    found.add(name)
            except OSError:
                continue
        if found == needed:
            return True
    return False


class SpeechToText:
    def __init__(self, model: str = "small.en", device: str = "auto", compute_type: str = "auto",
                 models_dir: Path | None = None, language: str = "en"):
        from faster_whisper import WhisperModel
        _add_cuda_dll_dirs()
        self.language = None if language in ("", "auto") else language
        local = models_dir / "whisper" / model if models_dir else None
        source = str(local) if local and (local / "model.bin").exists() else model
        download_root = str(models_dir / "whisper") if models_dir else None
        attempts = []
        if device in ("auto", "cuda") and self._cuda_available():
            attempts.append(("cuda", "int8_float16" if compute_type == "auto" else compute_type))
        if device in ("auto", "cpu") or not attempts:
            attempts.append(("cpu", "int8" if compute_type == "auto" else compute_type))
        last_error: Exception | None = None
        for dev, ctype in attempts:
            try:
                self.model = WhisperModel(source, device=dev, compute_type=ctype,
                                          download_root=download_root,
                                          cpu_threads=min(8, os.cpu_count() or 4))
                self.device, self.compute_type = dev, ctype
                if dev == "cuda":  # surface missing cuDNN now rather than mid-sentence
                    self.transcribe(np.zeros(16000, dtype=np.float32))
                break
            except Exception as exc:  # e.g. cudnn_ops64_9.dll missing
                last_error = exc
                self.model = None
        if self.model is None:
            raise RuntimeError(f"could not load Whisper model {model}: {last_error}")

    @staticmethod
    def _cuda_available() -> bool:
        try:
            import ctranslate2
            if ctranslate2.get_cuda_device_count() <= 0:
                return False
        except Exception:
            return False
        # On Windows a missing cuBLAS/cuDNN DLL makes CTranslate2 abort the whole process
        # (not a catchable exception), so only try the GPU when the libraries are present.
        return _cuda_libs_present() if sys.platform == "win32" else True

    def transcribe(self, audio: np.ndarray, prompt: str = "Cyberiant") -> str:
        if audio.dtype == np.int16:
            audio = audio.astype(np.float32) / 32768.0
        if len(audio) < 16000 * 0.3:
            return ""
        segments, _info = self.model.transcribe(
            audio, language=self.language, beam_size=1, vad_filter=False,
            condition_on_previous_text=False, initial_prompt=prompt, without_timestamps=True)
        parts = []
        for seg in segments:
            if seg.no_speech_prob > 0.6 and seg.avg_logprob < -0.8:
                continue
            parts.append(seg.text.strip())
        text = re.sub(r"\s+", " ", " ".join(parts)).strip()
        if text.lower() in _HALLUCINATIONS:
            return ""
        return text


WAKE_PREFIX = re.compile(r"^\s*(hey|hi|okay|ok|yo)?[\s,]*(cyberiant|jervis|travis|javis)[\s,.!?]*", re.I)


def strip_wake_phrase(text: str) -> str:
    return WAKE_PREFIX.sub("", text, count=1).strip()
