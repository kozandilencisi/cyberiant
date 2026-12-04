"""Distribution / first-run setup for the packaged CYBERIANT installer.

This module is used ONLY by the portable one-click build (the Install/Start
launchers call `python -m cyberiant setup` / `... serve`). It is fully
path-relative — nothing here hard-codes a drive letter — so the app runs from
wherever the user unzips it. The author's always-on machine keeps using the old
supervisor/scripts and never touches this module.

Responsibilities:
  * resolve the install root + models/engine dirs relative to this file;
  * the MODEL-CHECK system: is the active model present? if not, download it;
  * a resumable, mirror-aware downloader with a live progress bar;
  * the first-run model picker (default model auto, others optional);
  * Ollama bootstrap (detect -> install -> `pull nomic-embed-text`) so the
    semantic layer works out of the box.
"""
from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

from . import llm

# ── Pinned, verified download sources ────────────────────────────────────────
PY_EMBED_URL = "https://www.python.org/ftp/python/3.12.8/python-3.12.8-embed-amd64.zip"
GETPIP_URL   = "https://bootstrap.pypa.io/get-pip.py"
OLLAMA_URL   = "https://ollama.com/download/OllamaSetup.exe"
EMBED_MODEL  = "nomic-embed-text"
# llama.cpp Windows engine builds (bundled in the zip, but pinned here for repair)
LLAMA_BUILD  = "b12774"
ENGINE_URLS  = {
    "cpu":    f"https://github.com/ggml-org/llama.cpp/releases/download/{LLAMA_BUILD}/llama-{LLAMA_BUILD}-bin-win-cpu-x64.zip",
    "vulkan": f"https://github.com/ggml-org/llama.cpp/releases/download/{LLAMA_BUILD}/llama-{LLAMA_BUILD}-bin-win-vulkan-x64.zip",
}

GGUF_MAGIC = b"GGUF"


# ── Path resolution (all relative to the install root) ───────────────────────
def install_root() -> Path:
    """<ROOT> of the unzipped install (holds app/ brain/ engine/ models/)."""
    env = os.environ.get("CYBERIANT_ROOT")
    if env:
        return Path(env).expanduser()
    return Path(__file__).resolve().parents[2]


def models_dir() -> Path:
    d = Path(os.environ.get("CYBERIANT_MODELS") or (install_root() / "models"))
    d.mkdir(parents=True, exist_ok=True)
    return d


def engine_dir() -> Path:
    return install_root() / "engine"


def model_path(key: str) -> Path:
    return models_dir() / llm.MODEL_PROFILES[key]["filename"]


def distributable_models() -> list[str]:
    return [k for k, p in llm.MODEL_PROFILES.items() if p.get("distributable")]


def default_model() -> str:
    for k in distributable_models():
        if llm.MODEL_PROFILES[k].get("default_download"):
            return k
    return llm.DEFAULT_PROFILE


# ── Helpers ──────────────────────────────────────────────────────────────────
def human(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PB"


def _valid_gguf(path: Path, min_bytes: int = 100_000_000) -> bool:
    """Cheap presence pre-filter (size + GGUF magic bytes) — NOT an integrity
    check. Cryptographic integrity is verified separately via _sha256_file when a
    model profile pins an expected `sha256`."""
    try:
        if not path.exists() or path.stat().st_size < min_bytes:
            return False
        with open(path, "rb") as f:
            return f.read(4) == GGUF_MAGIC
    except Exception:
        return False


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def model_present(key: str) -> bool:
    return _valid_gguf(model_path(key))


# ── Resumable downloader with progress + mirror fallback ─────────────────────
def download(url: str, dest: Path, *, mirror: str | None = None,
             label: str = "", approx: int = 0,
             sha256: str | None = None, sha256_mirror: str | None = None) -> bool:
    """Download `url` to `dest`, resuming a prior .part if present. Returns True
    on success. Falls back to `mirror` once if the primary fails. When a known-good
    `sha256` is pinned for the source, the full file is hash-verified and the
    download is refused (fail-closed) on mismatch."""
    import httpx

    dest.parent.mkdir(parents=True, exist_ok=True)
    part = dest.with_suffix(dest.suffix + ".part")
    have = part.stat().st_size if part.exists() else 0
    label = label or dest.name

    headers = {"User-Agent": "cyberiant-installer"}
    if have:
        headers["Range"] = f"bytes={have}-"

    try:
        with httpx.stream("GET", url, headers=headers, follow_redirects=True,
                          timeout=httpx.Timeout(60.0, read=120.0)) as r:
            if r.status_code == 416:      # already complete range -> treat as done
                have = part.stat().st_size
                r.close()
            elif r.status_code in (200, 206):
                total = have + int(r.headers.get("content-length", 0) or 0)
                if r.status_code == 200 and have:      # server ignored Range -> restart
                    have = 0
                    part.unlink(missing_ok=True)
                mode = "ab" if (r.status_code == 206 and have) else "wb"
                total = total or approx
                t0 = time.time(); last = 0.0
                with open(part, mode) as f:
                    for chunk in r.iter_bytes(1024 * 256):
                        f.write(chunk); have += len(chunk)
                        now = time.time()
                        if now - last > 0.2:
                            last = now
                            spd = have / max(now - t0, 0.001)
                            pct = (have / total * 100) if total else 0
                            eta = (total - have) / spd if (total and spd) else 0
                            sys.stderr.write(
                                f"\r   {label}: {pct:5.1f}%  {human(have)}/{human(total)}"
                                f"  {human(spd)}/s  ETA {int(eta)//60:d}m{int(eta)%60:02d}s   ")
                            sys.stderr.flush()
                sys.stderr.write("\n")
            else:
                raise RuntimeError(f"HTTP {r.status_code}")
    except Exception as e:
        sys.stderr.write(f"\n   ! download failed: {e}\n")
        if mirror:
            sys.stderr.write(f"   -> trying mirror...\n")
            return download(mirror, dest, mirror=None, label=label, approx=approx,
                            sha256=sha256_mirror)
        return False

    # Cheap presence pre-filter (header + size) — not an integrity guarantee.
    if dest.name.endswith(".gguf") and not _valid_gguf(part):
        sys.stderr.write("   ! downloaded file is not a valid GGUF (corrupt/partial); keeping .part for resume\n")
        return False
    # Cryptographic integrity: if a known-good SHA-256 is pinned for this source,
    # verify the full file and fail closed — a tampered/corrupt model must never
    # reach the engine. (No-op until a profile pins `sha256`/`sha256_mirror`.)
    if sha256:
        got = _sha256_file(part)
        if got.lower() != sha256.strip().lower():
            sys.stderr.write(f"   ! SHA-256 mismatch (expected {sha256[:16]}…, got {got[:16]}…); "
                             f"refusing this artifact — deleting download\n")
            part.unlink(missing_ok=True)
            return False
        sys.stderr.write("   [ok] SHA-256 verified\n")
    part.replace(dest)
    return True


def ensure_model(key: str, *, quiet: bool = False) -> bool:
    """MODEL-CHECK: ensure model `key` is present, downloading it if missing."""
    if model_present(key):
        if not quiet:
            print(f"   [ok] {llm.MODEL_PROFILES[key]['label']} already present "
                  f"({human(model_path(key).stat().st_size)})")
        return True
    prof = llm.MODEL_PROFILES[key]
    if not prof.get("url"):
        print(f"   [skip] {prof['label']} has no download URL (local-only model)")
        return False
    # disk-space precheck
    need = prof.get("approx_bytes", 0)
    free = shutil.disk_usage(models_dir()).free
    if need and free < need * 1.1:
        print(f"   ! not enough free space for {prof['label']}: need ~{human(need)}, "
              f"have {human(free)} on {models_dir().drive or models_dir()}")
        return False
    print(f"-> downloading {prof['label']}  (~{human(need)})")
    ok = download(prof["url"], model_path(key), mirror=prof.get("url_mirror"),
                  label=prof["label"], approx=need,
                  sha256=prof.get("sha256"), sha256_mirror=prof.get("sha256_mirror"))
    print("   [done]" if ok else "   [FAILED]", prof["label"])
    return ok


# ── Ollama bootstrap (embeddings backend) ────────────────────────────────────
def ollama_ready() -> bool:
    import httpx
    host = "http://127.0.0.1:11434"
    try:
        return httpx.get(host + "/api/tags", timeout=4.0).status_code == 200
    except Exception:
        return False


def ollama_installed() -> bool:
    return shutil.which("ollama") is not None or ollama_ready()


def ollama_pull(model: str = EMBED_MODEL) -> bool:
    exe = shutil.which("ollama") or "ollama"
    try:
        print(f"-> pulling embedding model '{model}' via Ollama (first time only)...")
        p = subprocess.run([exe, "pull", model], timeout=3600)
        return p.returncode == 0
    except Exception as e:
        print(f"   ! ollama pull failed: {e}")
        return False


def ensure_ollama(*, interactive: bool = True) -> bool:
    """Detect Ollama; if absent, download + run the official installer, then pull
    the embedding model. Best-effort: returns True once nomic-embed-text is available."""
    if ollama_installed():
        print("   [ok] Ollama detected")
    else:
        print("-> Ollama not found (needed for the semantic/embedding layer)")
        setup = install_root() / "downloads" / "OllamaSetup.exe"
        if not setup.exists():
            if not download(OLLAMA_URL, setup, label="OllamaSetup.exe"):
                print("   ! could not download Ollama installer; install it manually from https://ollama.com")
                return False
        print("-> launching Ollama installer (follow its prompts; it installs for the current user)...")
        try:
            subprocess.run([str(setup)], check=False)
        except Exception as e:
            print(f"   ! could not launch installer: {e}")
            return False
        # give the service a moment to come up
        for _ in range(20):
            if ollama_ready():
                break
            time.sleep(1.0)
    # pull embed model if missing
    import httpx
    try:
        tags = httpx.get("http://127.0.0.1:11434/api/tags", timeout=5.0).json()
        names = {m.get("name", "").split(":")[0] for m in tags.get("models", [])}
    except Exception:
        names = set()
    if EMBED_MODEL not in names:
        return ollama_pull(EMBED_MODEL)
    print(f"   [ok] embedding model '{EMBED_MODEL}' present")
    return True


# ── First-run setup orchestrator (`cyberiant setup`) ─────────────────────────
def _ask_yes(prompt: str, default: bool = False) -> bool:
    if not sys.stdin or not sys.stdin.isatty():
        return default
    d = "Y/n" if default else "y/N"
    try:
        ans = input(f"{prompt} [{d}] ").strip().lower()
    except EOFError:
        return default
    if not ans:
        return default
    return ans[0] == "y"


def first_run_setup(*, assume_yes: bool = False, extra_models: list[str] | None = None) -> int:
    print("=" * 68)
    print("  CYBERIANT — first-run setup")
    print("=" * 68)
    print(f"  install root : {install_root()}")
    print(f"  models dir   : {models_dir()}")
    print()

    # 1) default model (always)
    dkey = default_model()
    print(f"[1/4] Default model: {llm.MODEL_PROFILES[dkey]['label']}")
    ok_default = ensure_model(dkey)

    # 2) optional extra models
    print()
    print("[2/4] Optional extra models")
    want = set(extra_models or [])
    for k in distributable_models():
        if k == dkey or k in want:
            continue
        prof = llm.MODEL_PROFILES[k]
        if assume_yes:
            continue
        if _ask_yes(f"   Also download {prof['label']} (~{human(prof.get('approx_bytes',0))}, {prof['note']})?"):
            want.add(k)
    for k in want:
        if k != dkey:
            ensure_model(k)

    # 3) embeddings backend
    print()
    print("[3/4] Embedding backend (Ollama + nomic-embed-text)")
    ok_embed = ensure_ollama(interactive=not assume_yes)

    # 4) cross-encoder reranker model (optional — sharpens retrieval relevance)
    print()
    print("[4/4] Cross-encoder reranker (optional, sharper answer relevance)")
    try:
        from . import crossencoder
        print(f"   fetching reranker model '{crossencoder._model_name()}' ...")
        if crossencoder.ensure_model():
            print("   [ok] reranker ready")
        else:
            print("   (skipped — retrieval still works without it)")
    except Exception as e:
        print(f"   (skipped: {e})")

    print()
    print("=" * 68)
    print("  Setup complete." if (ok_default and ok_embed) else "  Setup finished with warnings (see above).")
    print("  Launch CYBERIANT with:  Start CYBERIANT.bat")
    print("=" * 68)
    return 0 if ok_default else 1
