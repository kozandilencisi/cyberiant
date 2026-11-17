"""First-run setup: pull Ollama models and download voice models (with consent).

Never touches Ollama/Hermes/OpenCode configuration; only adds models to Ollama
(through its API, like `ollama pull`) and files under ~/.cyberiant.
"""
from __future__ import annotations

import hashlib
import os
import shutil
import sys
import tempfile
import urllib.request
from pathlib import Path

from .config import CONFIG_TEMPLATE, Config
from .llm import Ollama, OllamaError

OWW = "https://github.com/dscripka/openWakeWord/releases/download/v0.5.1/"
KOKORO = "https://github.com/thewh1teagle/kokoro-onnx/releases/download/model-files-v1.0/"

# (subdir, filename, url, sha256, size in MB)
FILES = [
    ("openwakeword", "melspectrogram.onnx", OWW + "melspectrogram.onnx",
     "ba2b0e0f8b7b875369a2c89cb13360ff53bac436f2895cced9f479fa65eb176f", 1),
    ("openwakeword", "embedding_model.onnx", OWW + "embedding_model.onnx",
     "70d164290c1d095d1d4ee149bc5e00543250a7316b59f31d056cff7bd3075c1f", 1),
    ("openwakeword", "hey_jarvis_v0.1.onnx", OWW + "hey_jarvis_v0.1.onnx",
     "94a13cfe60075b132f6a472e7e462e8123ee70861bc3fb58434a73712ee0d2cb", 1),
    ("kokoro", "kokoro-v1.0.onnx", KOKORO + "kokoro-v1.0.onnx",
     "7d5df8ecf7d4b1878015a32686053fd0eebe2bc377234608764cc0ef3636a6c5", 311),
    ("kokoro", "voices-v1.0.bin", KOKORO + "voices-v1.0.bin",
     "bca610b8308e8d99f32e6fe4197e7ec01679264efed0cac9140fe9c29f1fbf7d", 27),
]


def _confirm(question: str, assume_yes: bool) -> bool:
    if assume_yes:
        print(f"{question} [auto-yes]")
        return True
    try:
        return input(f"{question} [Y/n] ").strip().lower() in ("", "y", "yes")
    except EOFError:
        return False


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def download(url: str, dest: Path, sha256: str | None = None) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=dest.parent, suffix=".part")
    os.close(fd)
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "CYBERIANT-setup/1.0"})
        with urllib.request.urlopen(req, timeout=60) as resp, open(tmp, "wb") as out:
            total = int(resp.headers.get("Content-Length") or 0)
            done = 0
            while True:
                block = resp.read(1 << 20)
                if not block:
                    break
                out.write(block)
                done += len(block)
                if total:
                    sys.stdout.write(f"\r  {dest.name}: {done * 100 // total}% of {total / 2**20:.0f} MB")
                    sys.stdout.flush()
        print()
        if sha256 and _sha256(Path(tmp)) != sha256:
            raise RuntimeError(f"checksum mismatch for {dest.name}; refusing to install it")
        os.replace(tmp, dest)
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)


# Pinned Hugging Face revisions of the CTranslate2 Whisper conversions (Systran).
WHISPER_REVISIONS = {
    "base.en": "3d3d5dee26484f91867d81cb899cfcf72b96be6c",
    "small.en": "d1d751a5f8271d482d14ca55d9e2deeebbae577f",
    "medium.en": "a29b04bd15381511a9af671baec01072039215e3",
}


# Other ready-made openWakeWord models (voice.wake_word = "alexa" etc.); a path to your
# own trained .onnx model also works.
WAKE_MODELS = {
    "alexa": ("alexa_v0.1.onnx", "6ff566a01d12670e8d9e3c59da32651db1575d17272a601b7f8a39283dfbae3e", 1),
    "hey_mycroft": ("hey_mycroft_v0.1.onnx", "c2a311e8fa1338de89c31b3b46dc4dffd4af2f9a8d6ddead48893c2d301b1f18", 1),
    "hey_rhasspy": ("hey_rhasspy_v0.1.onnx", "5a9b3ed3be2910e35780e097905aa9f35a9c10038df47914cf2b3ec4d670f6ea", 1),
}


def voice_models(cfg: Config, assume_yes: bool = False) -> None:
    # Voice is an optional extra and the app is browser-first. Only download the (~800 MB) voice
    # models if the voice stack is actually installed (pip install -e ".[voice]").
    try:
        import sounddevice  # noqa: F401
    except Exception:
        print("Voice extra not installed — skipping voice models (the browser app needs none).")
        return
    files = list(FILES)
    wake = str(cfg.get("voice.wake_word", "hey_jarvis")).removesuffix("_v0.1")
    if wake in WAKE_MODELS:
        name, sha, mb = WAKE_MODELS[wake]
        files.append(("openwakeword", name, OWW + name, sha, mb))
    missing = [f for f in files if not (cfg.models_dir / f[0] / f[1]).exists()]
    whisper = cfg.get("voice.stt_model", "small.en")
    need_whisper = not (cfg.models_dir / "whisper" / whisper / "model.bin").exists()
    if not missing and not need_whisper:
        print("Voice models: all present.")
        return
    size = sum(f[4] for f in missing) + (470 if need_whisper and "small" in whisper else 150 if need_whisper else 0)
    names = [f[1] for f in missing] + ([f"whisper {whisper}"] if need_whisper else [])
    if not _confirm(f"Download voice models ({', '.join(names)}; ~{size} MB) into {cfg.models_dir}?",
                    assume_yes):
        print("Skipped voice models; voice mode will be unavailable until they are downloaded.")
        return
    for sub, name, url, sha, _mb in missing:
        download(url, cfg.models_dir / sub / name, sha)
    if need_whisper:
        try:
            from faster_whisper import download_model
            print(f"  downloading Whisper {whisper} from Hugging Face …")
            download_model(whisper, output_dir=str(cfg.models_dir / "whisper" / whisper),
                           revision=WHISPER_REVISIONS.get(whisper))
        except Exception as exc:
            print(f"  Whisper download failed: {exc}")


def ollama_models(cfg: Config, assume_yes: bool = False, model: str | None = None) -> None:
    llm = Ollama(cfg.get("llm.host"))
    try:
        llm.version()
    except OllamaError as exc:
        print(f"Ollama is not reachable ({exc}). Start Ollama, then re-run setup.")
        return
    from . import models as M
    default = model or cfg.get("llm.model")
    # The embedding model + the default chat model first, then offer the other two approved
    # chat models so they can be switched to instantly in the browser.
    plan = [(cfg.get("llm.embed_model"), "embedding model for semantic memory"),
            (default, f"default chat model — {M.label_for(default)}")]
    for m in M.APPROVED_MODELS:
        if m["id"] != default:
            plan.append((m["id"], f"approved model — {m['label']}, {m['approx_size']}"))
    for name, why in plan:
        if not name or llm.has_model(name):
            print(f"Ollama: {name} already installed.")
            continue
        if _confirm(f"Pull {name} ({why})?", assume_yes):
            last = ""
            def progress(status: str, name: str = name) -> None:
                nonlocal last
                sys.stdout.write(f"\r  {name}: {status[:60]:60s}")
                sys.stdout.flush()
                last = status
            llm.pull(name, progress)
            print()
        else:
            print(f"  (skip — pull later with:  ollama pull {name})")


def write_config(cfg: Config, model: str) -> None:
    path = cfg.home / "config.toml"
    if path.exists():
        print(f"Config exists at {path} (left unchanged).")
        return
    path.write_text(CONFIG_TEMPLATE.format(model=model), encoding="utf-8")
    print(f"Wrote {path}")


def main(cfg: Config, assume_yes: bool = False) -> None:
    from .doctor import inspect, render
    cfg.ensure_dirs()
    report = inspect(cfg)
    print(render(report))
    print()
    # Only the approved default/configured model is written and pulled (never the old
    # hardware recommendation). The browser selector switches among the three approved models.
    model = cfg.get("llm.model")
    write_config(cfg, model)
    ollama_models(cfg, assume_yes, model)
    voice_models(cfg, assume_yes)
    print("\nSetup finished. Start CYBERIANT with:  python -m cyberiant")
    if shutil.which("nvidia-smi") is None and sys.platform == "win32":
        print("Note: nvidia-smi not found on PATH; GPU details were not detected.")
