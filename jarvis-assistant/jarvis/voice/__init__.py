"""Voice pipeline: microphone -> wake word -> VAD -> Whisper STT -> agent -> Kokoro TTS."""
import os

_QUIET = False


def quiet_onnxruntime():
    """Import onnxruntime with its telemetry disabled (env var + API switch)."""
    global _QUIET
    os.environ.setdefault("ORT_DISABLE_TELEMETRY", "1")
    import onnxruntime as ort
    if not _QUIET:
        try:
            ort.disable_telemetry_events()
        except Exception:
            pass
        _QUIET = True
    return ort
