"""CYBERIANT: a local, voice-driven personal assistant built on Ollama."""
import os

# onnxruntime (wake word, VAD, Kokoro voice) ships Microsoft's 1DS telemetry and can
# upload usage events. CYBERIANT is meant to stay local, so switch it off before any import.
os.environ.setdefault("ORT_DISABLE_TELEMETRY", "1")

__version__ = "2.5.0"
