"""Inspect the machine before deciding anything: hardware, Ollama, models,
Hermes/OpenCode, Python packages, audio devices and voice models. Read-only."""
from __future__ import annotations

import importlib
import json
import os
import platform as _platform
import sys
from pathlib import Path

from . import platform as plat
from .config import Config
from .llm import Ollama, OllamaError

PACKAGES = ["numpy", "psutil", "sounddevice", "onnxruntime", "faster_whisper", "ctranslate2",
            "kokoro_onnx", "docx", "pypdf"]


def recommend_model(vram_mb: int | None, ram_gb: float) -> tuple[str, str]:
    """Report the default approved chat model and how it fits this GPU. The three approved
    models (see cyberiant/models.py) are chosen in the browser; one is loaded at a time."""
    from .models import APPROVED_MODELS, DEFAULT_MODEL
    qwen = APPROVED_MODELS[2]["label"]      # the 4B — fits best on small GPUs
    if vram_mb is None or vram_mb < 3500:
        note = "no usable NVIDIA GPU: runs on CPU (slow). The 4B model is the most practical."
    elif vram_mb < 6500:
        note = (f"{vram_mb} MB VRAM: the 9B default partially offloads to CPU (slower); "
                f"'{qwen}' (2.5 GB) fits fully and is fastest — switch to it in the browser.")
    else:
        note = f"{vram_mb} MB VRAM: the approved models fit (the 9B is tight; one loads at a time)."
    return DEFAULT_MODEL, note


def _version(cmd: list[str]) -> str:
    try:
        out = plat.run_hidden(cmd, timeout=20)
        return (out.stdout or out.stderr).strip().splitlines()[0][:80] if (out.stdout or out.stderr) else "?"
    except Exception as exc:
        return f"error: {exc}"


def inspect(cfg: Config) -> dict:
    import psutil

    from .tools.integrations import find_hermes, find_opencode
    report: dict = {}
    vm = psutil.virtual_memory()
    report["system"] = {
        "os": f"{_platform.system()} {_platform.release()} (build {_platform.version()})",
        "python": sys.version.split()[0],
        "cpu": plat.impl.cpu_name(),
        "cores": psutil.cpu_count(logical=False), "threads": psutil.cpu_count(),
        "ram_gb": round(vm.total / 2**30, 1),
    }
    try:
        report["gpus"] = plat.impl.gpu_info()
    except Exception as exc:
        report["gpus"] = []
        report["gpu_error"] = str(exc)
    llm = Ollama(cfg.get("llm.host"))
    oll: dict = {"host": cfg.get("llm.host")}
    try:
        oll["version"] = llm.version()
        oll["models"] = [f"{m['name']} ({m.get('size', 0) / 2**30:.1f} GB)" for m in llm.list_models()]
        oll["loaded"] = [f"{m['name']}: {m.get('size_vram', 0) / max(1, m.get('size', 1)) * 100:.0f}% on GPU"
                         for m in llm.running()]
        oll["configured_model_installed"] = llm.has_model(cfg.get("llm.model"))
        oll["embed_model_installed"] = llm.has_model(cfg.get("llm.embed_model"))
    except OllamaError as exc:
        oll["error"] = str(exc)
    oll["env"] = {k: v for k, v in os.environ.items() if k.startswith("OLLAMA_")}
    report["ollama"] = oll
    hermes = find_hermes()
    opencode = find_opencode()
    report["hermes"] = {"path": hermes, "version": _version([hermes, "--version"]) if hermes else None,
                        "config": str(Path.home() / ".hermes" / "config.yaml")
                        if (Path.home() / ".hermes" / "config.yaml").exists() else None}
    oc_cfg = Path.home() / ".config" / "opencode" / "opencode.json"
    report["opencode"] = {"path": opencode, "version": _version([opencode, "--version"]) if opencode else None,
                          "config": str(oc_cfg) if oc_cfg.exists() else None}
    pkgs = {}
    for name in PACKAGES:
        try:
            mod = importlib.import_module(name)
            pkgs[name] = getattr(mod, "__version__", "installed")
        except Exception as exc:
            pkgs[name] = f"MISSING ({type(exc).__name__})"
    report["packages"] = pkgs
    try:
        import ctranslate2
        report["whisper_cuda_devices"] = ctranslate2.get_cuda_device_count()
    except Exception:
        report["whisper_cuda_devices"] = 0
    try:
        import sounddevice as sd
        di, do = sd.default.device
        report["audio"] = {"input": sd.query_devices(di)["name"] if di is not None and di >= 0 else None,
                           "output": sd.query_devices(do)["name"] if do is not None and do >= 0 else None}
    except Exception as exc:
        report["audio"] = {"error": str(exc)}
    md = cfg.models_dir
    report["voice_models"] = {
        "wake_word": all((md / "openwakeword" / f).exists() for f in
                         ("melspectrogram.onnx", "embedding_model.onnx", "hey_jarvis_v0.1.onnx")),
        "kokoro": (md / "kokoro" / "voices-v1.0.bin").exists(),
        "whisper": (md / "whisper" / cfg.get("voice.stt_model", "small.en") / "model.bin").exists(),
    }
    from .ui import remote
    report["remote"] = {"mode": cfg.get("hud.remote", "off"), "tailscale": remote.tailscale_exe(),
                        "users": cfg.get("hud.tailscale_users", []),
                        "public": cfg.get("public.hostname", "") if cfg.get("public.enabled") else ""}
    report["exposed"] = exposed_ports()
    vram = report["gpus"][0]["vram_total_mb"] if report["gpus"] else None
    model, why = recommend_model(vram, report["system"]["ram_gb"])
    report["recommendation"] = {"model": model, "reason": why, "configured": cfg.get("llm.model")}
    return report


RISKY_PORTS = {22: "SSH", 3389: "Remote Desktop", 5900: "VNC", 11434: "Ollama",
               7979: "CYBERIANT", 7980: "CYBERIANT", 7981: "CYBERIANT"}


def exposed_ports() -> list[dict]:
    """TCP ports listening on every network interface (not just this PC) that matter for
    remote access. CYBERIANT itself only ever listens on 127.0.0.1."""
    try:
        import psutil
        found = {}
        for c in psutil.net_connections(kind="tcp"):
            if c.status != psutil.CONN_LISTEN or not c.laddr:
                continue
            ip, port = c.laddr.ip, c.laddr.port
            if port in RISKY_PORTS and not (ip.startswith("127.") or ip == "::1"):
                found[port] = {"port": port, "what": RISKY_PORTS[port], "address": ip}
        return sorted(found.values(), key=lambda d: d["port"])
    except Exception:
        return []


def render(report: dict) -> str:
    ok, bad = "✔", "✘"
    s = report["system"]
    lines = ["CYBERIANT system check", "=" * 40,
             f"OS        {s['os']}", f"Python    {s['python']}",
             f"CPU       {s['cpu']} ({s['cores']} cores / {s['threads']} threads)",
             f"RAM       {s['ram_gb']} GB"]
    for g in report["gpus"] or []:
        lines.append(f"GPU       {g['name']}: {g['vram_total_mb']} MB VRAM "
                     f"({g['vram_used_mb']} MB used), driver {g['driver']}")
    if not report["gpus"]:
        lines.append("GPU       no NVIDIA GPU detected via nvidia-smi")
    o = report["ollama"]
    if "error" in o:
        lines.append(f"Ollama    {bad} {o['error']}")
    else:
        lines.append(f"Ollama    {ok} v{o['version']} at {o['host']}")
        lines.append(f"          models: {', '.join(o['models']) or 'none'}")
        if o["loaded"]:
            lines.append(f"          loaded: {', '.join(o['loaded'])}")
        lines.append(f"          configured model installed: {ok if o['configured_model_installed'] else bad}"
                     f"   embedding model: {ok if o['embed_model_installed'] else bad}")
    if o.get("env"):
        lines.append(f"          env: {o['env']}")
    for name in ("hermes", "opencode"):
        r = report[name]
        lines.append(f"{name.title():9s} {ok + ' ' + r['path'] + ' (' + str(r['version']) + ')' if r['path'] else '- not found'}")
    lines.append("Packages  " + ", ".join(f"{k} {v}" for k, v in report["packages"].items()))
    lines.append(f"Whisper GPU devices: {report['whisper_cuda_devices']}")
    a = report["audio"]
    lines.append(f"Audio     in: {a.get('input')}  out: {a.get('output')}" if "error" not in a
                 else f"Audio     {bad} {a['error']}")
    v = report["voice_models"]
    lines.append("Voice     " + "  ".join(f"{k} {ok if present else bad}" for k, present in v.items()))
    rm = report.get("remote", {})
    who = (f"; users: {', '.join(rm.get('users') or []) or 'anyone in your tailnet'}"
           if rm.get("mode") == "tailscale" else "")
    lines.append(f"Remote    {rm.get('mode', 'off')} (Tailscale {'found' if rm.get('tailscale') else 'not installed'}{who})")
    if rm.get("public"):
        lines.append(f"Public    https://{rm['public']} (Cloudflare Tunnel + Access)")
    for e in report.get("exposed", []):
        lines.append(f"Network   {bad} {e['what']} (port {e['port']}) listens on {e['address']}, i.e. other "
                     f"computers can try to reach it. Turn it off unless you need it.")
    r = report["recommendation"]
    lines.append(f"Model     recommended {r['model']} ({r['reason']}); configured {r['configured']}")
    return "\n".join(lines)


def main(cfg: Config, as_json: bool = False) -> dict:
    report = inspect(cfg)
    cfg.ensure_dirs()
    (cfg.home / "doctor.json").write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    print(json.dumps(report, indent=2, default=str) if as_json else render(report))
    return report
