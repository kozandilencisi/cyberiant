"""Portable, self-contained launcher for the packaged CYBERIANT build.

`Start CYBERIANT.bat` runs `python -m cyberiant serve`, which:
  1. MODEL-CHECK: makes sure the active model's GGUF is present (downloads the
     default model if a first-time user is missing it);
  2. picks an inference backend — Vulkan GPU offload (NVIDIA/AMD/Intel) with an
     automatic fall-back to pure CPU if the GPU can't be used (one engine folder);
  3. launches llama-server bound to 127.0.0.1 ONLY (never 0.0.0.0) and waits
     until it is healthy, relaunching it if it crashes;
  4. opens the interactive console; when the console exits, the server is stopped.

Nothing here hard-codes a path or a drive — everything resolves from the install
root, so it runs wherever the user unzipped it. The author's always-on machine is
unaffected (it keeps using the old supervisor + start-*.cmd scripts).
"""
from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
from pathlib import Path

from . import config, dist, llm, ollama

# ── Lifecycle: tie engine processes to THIS process ──────────────────────────
# A Windows Job Object with KILL_ON_JOB_CLOSE kills every assigned process when
# our handle closes — i.e. when CYBERIANT exits, even on a hard window-close or
# crash. Engines are also launched hidden (CREATE_NO_WINDOW) and tree-killed on a
# clean exit, so llama.cpp always starts in the background and closes with us.
_JOB = None


def _ensure_job():
    global _JOB
    if _JOB is not None or os.name != "nt":
        return _JOB
    try:
        import ctypes
        from ctypes import wintypes
        k32 = ctypes.windll.kernel32

        class _BLI(ctypes.Structure):
            _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64),
                        ("PerJobUserTimeLimit", ctypes.c_int64),
                        ("LimitFlags", wintypes.DWORD),
                        ("MinimumWorkingSetSize", ctypes.c_size_t),
                        ("MaximumWorkingSetSize", ctypes.c_size_t),
                        ("ActiveProcessLimit", wintypes.DWORD),
                        ("Affinity", ctypes.c_size_t),
                        ("PriorityClass", wintypes.DWORD),
                        ("SchedulingClass", wintypes.DWORD)]

        class _IOC(ctypes.Structure):
            _fields_ = [("a", ctypes.c_uint64), ("b", ctypes.c_uint64), ("c", ctypes.c_uint64),
                        ("d", ctypes.c_uint64), ("e", ctypes.c_uint64), ("f", ctypes.c_uint64)]

        class _ELI(ctypes.Structure):
            _fields_ = [("BasicLimitInformation", _BLI), ("IoInfo", _IOC),
                        ("ProcessMemoryLimit", ctypes.c_size_t),
                        ("JobMemoryLimit", ctypes.c_size_t),
                        ("PeakProcessMemoryUsed", ctypes.c_size_t),
                        ("PeakJobMemoryUsed", ctypes.c_size_t)]

        job = k32.CreateJobObjectW(None, None)
        if not job:
            return None
        info = _ELI()
        info.BasicLimitInformation.LimitFlags = 0x00002000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        k32.SetInformationJobObject(job, 9, ctypes.byref(info), ctypes.sizeof(info))
        _JOB = job
    except Exception:
        _JOB = None
    return _JOB


def _assign_job(pid: int) -> None:
    job = _ensure_job()
    if not job or os.name != "nt":
        return
    try:
        import ctypes
        k32 = ctypes.windll.kernel32
        h = k32.OpenProcess(0x0100 | 0x0001, False, pid)  # PROCESS_SET_QUOTA | PROCESS_TERMINATE
        if h:
            k32.AssignProcessToJobObject(job, h)
            k32.CloseHandle(h)
    except Exception:
        pass


def _kill_tree(p) -> None:
    """Kill a launched engine and its children (llama-server under cmd)."""
    if p is None:
        return
    try:
        if os.name == "nt":
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(p.pid)],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
        else:
            p.terminate()
    except Exception:
        pass


def _bind_host() -> str:
    # Honour config.security.bind_host; refuse 0.0.0.0 unless explicitly opted in.
    host = str(config.get("security.bind_host", "127.0.0.1"))
    if host in ("0.0.0.0", "::") and not str(config.get("security.allow_lan", False)).lower() in ("true", "1"):
        return "127.0.0.1"
    return host


def _server_exe() -> Path:
    # One unified engine folder holds every backend (all CPU microarch variants
    # + Vulkan); llama-server auto-selects, and GPU offload is toggled via -ngl.
    return dist.engine_dir() / "llama-server.exe"


def _have_gpu() -> bool:
    """Best-effort: is there a discrete/usable GPU worth trying Vulkan on?"""
    try:
        out = subprocess.run(
            ["wmic", "path", "win32_VideoController", "get", "name"],
            capture_output=True, text=True, timeout=10).stdout.lower()
        return any(v in out for v in ("nvidia", "amd", "radeon", "intel", "arc", "geforce", "rtx", "gtx"))
    except Exception:
        return True  # assume yes; the health-check fallback will catch failures


def _build_cmd(exe: Path, profile: dict, *, gpu: bool, host: str) -> list[str]:
    ngl = int(config.get("llm.gpu_layers", profile.get("gpu_layers", 99))) if gpu else 0
    ctx = int(config.get("llm.num_ctx", profile.get("ctx_tokens", 8192)))
    cmd = [
        str(exe),
        "-m", str(dist.models_dir() / profile["filename"]),
        "--alias", profile["alias"],
        "-c", str(ctx),
        "--host", host, "--port", "8080",
        "--parallel", "1",
        "--temp", "0.3", "--top-p", "0.9",
        "--repeat-penalty", "1.15", "--repeat-last-n", "320", "--presence-penalty", "0.3",
    ]
    if gpu:
        cmd += ["-ngl", str(ngl), "-fa", "on",
                "--cache-type-k", "q8_0", "--cache-type-v", "q8_0"]
    return cmd


def _healthy(host: str, timeout: float = 3.0) -> bool:
    import httpx
    h = "127.0.0.1" if host in ("0.0.0.0", "::") else host
    try:
        return httpx.get(f"http://{h}:8080/health", timeout=timeout).status_code == 200
    except Exception:
        try:
            return httpx.get(f"http://{h}:8080/v1/models", timeout=timeout).status_code == 200
        except Exception:
            return False


def _try_launch(exe: Path, profile: dict, *, gpu: bool, host: str, warmup: int) -> subprocess.Popen | None:
    if not exe.exists():
        return None
    logs = dist.install_root() / "logs"; logs.mkdir(parents=True, exist_ok=True)
    out = open(logs / "llama-server.log", "ab")
    try:
        flags = 0x08000000 if os.name == "nt" else 0  # CREATE_NO_WINDOW (hidden background)
        p = subprocess.Popen(_build_cmd(exe, profile, gpu=gpu, host=host),
                             stdout=out, stderr=out, cwd=str(exe.parent), creationflags=flags)
    except Exception as e:
        print(f"   ! could not start {exe.parent.name} engine: {e}")
        return None
    _assign_job(p.pid)
    label = f"engine ({'GPU/Vulkan' if gpu else 'CPU'})"
    print(f"-> starting {label}; loading model (first load can take ~30-60s)...")
    for _ in range(max(warmup, 10)):
        if p.poll() is not None:
            print(f"   ! {label} exited early (code {p.returncode}); see logs/llama-server.log")
            return None
        if _healthy(host):
            print(f"   [ok] {label} is serving on {host}:8080")
            return p
        time.sleep(1.0)
    print(f"   ! {label} did not become healthy in time; trying the next option")
    try:
        p.terminate()
    except Exception:
        pass
    return None


def _start_engine(profile: dict, host: str):
    """One unified engine folder; try GPU (Vulkan) first, fall back to CPU."""
    exe = _server_exe()
    attempts = []
    if _have_gpu():
        attempts.append((exe, True))     # Vulkan offload (NVIDIA / AMD / Intel)
    attempts.append((exe, False))        # pure CPU
    for e, use_gpu in attempts:
        p = _try_launch(e, profile, gpu=use_gpu, host=host, warmup=75)
        if p is not None:
            return p, e, use_gpu
    return None, None, False


def _start_via_script(profile: dict, host: str, warmup: int = 90) -> subprocess.Popen | None:
    """Fallback for custom / always-on installs that start the model server with
    their own scripts/start-*.cmd (no bundled engine/ folder). Runs it HIDDEN in
    the background and returns the process so serve() can supervise it and kill it
    (whole tree, via the Job Object) when CYBERIANT exits. No-op (None) when the
    launch script doesn't exist — e.g. the portable build, which uses engine/."""
    launch = str(profile.get("launch") or "")
    script = Path(launch)
    if not launch or not script.exists():
        return None
    print(f"-> starting the model engine via {script.name} (background) ...")
    logs = dist.install_root() / "logs"; logs.mkdir(parents=True, exist_ok=True)
    try:
        out = open(logs / "engine-script.log", "ab")
        flags = 0x08000000 if os.name == "nt" else 0  # CREATE_NO_WINDOW (hidden)
        p = subprocess.Popen(["cmd", "/c", str(script)], stdout=out, stderr=out,
                             cwd=str(script.parent), creationflags=flags)
    except Exception as e:  # noqa: BLE001
        print(f"   ! could not run {script.name}: {e}")
        return None
    _assign_job(p.pid)
    for _ in range(max(warmup, 10)):
        if _healthy(host):
            print(f"   [ok] model engine is serving on {host}:8080")
            return p
        if p.poll() is not None:  # launcher exited (maybe spun a detached server)
            break
        time.sleep(1.0)
    if _healthy(host):
        return p
    print(f"   ! engine via {script.name} did not become healthy in time (see logs/engine-script.log).")
    _kill_tree(p)
    return None


def serve(argv: list[str] | None = None) -> int:
    argv = argv or []
    root = dist.install_root()
    print("=" * 68)
    print("  CYBERIANT")
    print("=" * 68)

    # 1) MODEL-CHECK — ensure the active model exists (download if a first-time
    #    user is missing it).
    key = llm.model_profile()
    if not dist.model_present(key):
        print(f"-> active model '{llm.MODEL_PROFILES[key]['label']}' not found; fetching it now...")
        if not dist.ensure_model(key):
            # fall back to the default distributable model
            key = dist.default_model()
            if not dist.ensure_model(key):
                print("   ! no usable model available. Run 'Install CYBERIANT.bat' again.")
                return 1
    profile = llm.MODEL_PROFILES[key]
    host = _bind_host()

    # 2) EMBEDDINGS — make sure Ollama (the embedding backend) is online, starting
    #    it if needed. Non-fatal: the console still opens, but retrieval/embeddings
    #    stay limited until it is up.
    print("-> checking embeddings backend (Ollama)...")
    if not ollama.ensure_running(log=print):
        print("   ! embeddings are OFFLINE — retrieval will be limited until Ollama is up.")

    # 3) INFERENCE ENGINE — reuse an engine already serving on :8080, else start
    #    one (Vulkan GPU first, CPU fallback) and wait until it is healthy.
    managed: subprocess.Popen | None = None
    exe = None
    used_gpu = False
    via_script = False
    if _healthy(host):
        print(f"-> inference engine already live on {host}:8080 (reusing it)")
    else:
        managed, exe, used_gpu = _start_engine(profile, host)
        if managed is None:
            managed = _start_via_script(profile, host)   # custom / always-on installs
            via_script = managed is not None
        if managed is None:
            print("   ! could not start the model engine.")
            print("     Portable build: see logs/llama-server.log, or re-run 'Install CYBERIANT.bat'.")
            print("     Custom install: start your model server on :8080, then relaunch.")
            return 1

    stop = threading.Event()

    def _relaunch():
        if via_script:
            return _start_via_script(profile, host, warmup=60)
        np = _try_launch(exe, profile, gpu=used_gpu, host=host, warmup=60)
        if np is None:
            np = _try_launch(_server_exe(), profile, gpu=False, host=host, warmup=60)
        return np

    def supervisor():
        nonlocal managed
        while not stop.is_set():
            if managed is not None and managed.poll() is not None and not stop.is_set():
                print("\n[supervisor] engine stopped; relaunching...")
                np = _relaunch()
                if np is not None:
                    managed = np
                else:
                    time.sleep(5)
            time.sleep(2)

    # We own the engine WE started: supervise it, and close it with CYBERIANT.
    if managed is not None:
        threading.Thread(target=supervisor, daemon=True).start()

    # 4) interactive console (foreground, in-process). On exit, kill the whole
    #    engine process tree so llama.cpp always closes together with CYBERIANT.
    print("-> launching console...\n")
    try:
        from . import console as _console
        _console.run()
    except SystemExit:
        pass
    finally:
        stop.set()
        _kill_tree(managed)
    return 0
