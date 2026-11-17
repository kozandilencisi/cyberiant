"""Bring a fine-tuned model into Ollama safely: back up, import, test, swap or roll back.

A working model is never replaced blind. The flow is:
  1. back up the current model  (ollama cp model model:cyberiant-backup-<ts>)
  2. import the fine-tuned GGUF  (ollama create <candidate> -f Modelfile)
  3. evaluate candidate vs current (evaluate.compare)
  4. adopt the candidate only if it does not regress; otherwise keep the current one
  5. rollback() restores the backup at any time
These call the local `ollama` CLI; nothing here downloads or runs model code from the net.
"""
from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

from ... import platform as plat

_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0   # CREATE_NO_WINDOW: no console flash


def _ollama() -> str:
    exe = plat.find_executable("ollama", [Path("/opt/ollama/bin"), Path("/usr/local/bin")])
    if not exe:
        raise RuntimeError("ollama CLI not found")
    return exe


def _run(args: list[str], timeout: float = 300) -> subprocess.CompletedProcess:
    return subprocess.run([_ollama(), *args], capture_output=True, text=True, timeout=timeout,
                          creationflags=_NO_WINDOW)


def model_exists(name: str) -> bool:
    try:
        out = _run(["list"], timeout=30).stdout
    except (RuntimeError, OSError, subprocess.SubprocessError):
        return False
    base = name.split(":")[0]
    return any(line.split()[0].split(":")[0] == base and name.split(":")[0] in line
               for line in out.splitlines()[1:] if line.strip()) or name in out


def backup_model(model: str) -> str:
    """Copy the current model to a timestamped backup tag. Returns the backup name."""
    backup = f"{model.split(':')[0]}:cyberiant-backup-{time.strftime('%Y%m%d-%H%M%S')}"
    proc = _run(["cp", model, backup])
    if proc.returncode != 0:
        raise RuntimeError(f"backup failed: {(proc.stderr or proc.stdout).strip()}")
    return backup


def rollback(model: str, backup: str) -> bool:
    """Restore a backup over the live model name."""
    return _run(["cp", backup, model]).returncode == 0


def make_modelfile(gguf_path: str, base_params: str = "") -> str:
    """A minimal Modelfile importing a fine-tuned GGUF (produced by llama.cpp conversion)."""
    if any(c in gguf_path for c in "\n\r"):
        raise ValueError("GGUF path must not contain newlines")
    return (f"FROM {gguf_path}\n"
            'PARAMETER temperature 0.4\n'
            'PARAMETER num_ctx 8192\n' + (base_params or ""))


def import_gguf(candidate_name: str, gguf_path: str, modelfile_dir: Path) -> dict:
    """Create an Ollama model from a fine-tuned GGUF. The GGUF must already exist (produced
    on a GPU/cloud; see docs/TRAINING.md)."""
    gguf = Path(gguf_path)
    if not gguf.exists():
        raise RuntimeError(f"GGUF not found: {gguf}. Convert the trained adapter to GGUF first "
                           "(see docs/TRAINING.md).")
    modelfile_dir = Path(modelfile_dir)
    modelfile_dir.mkdir(parents=True, exist_ok=True)
    mf = modelfile_dir / "Modelfile"
    mf.write_text(make_modelfile(str(gguf)), encoding="utf-8")
    proc = _run(["create", candidate_name, "-f", str(mf)], timeout=1800)
    if proc.returncode != 0:
        raise RuntimeError(f"ollama create failed: {(proc.stderr or proc.stdout).strip()[:300]}")
    return {"candidate": candidate_name, "from": str(gguf)}


def adopt_if_better(cfg, llm, candidate_name: str, *, eval_path: Path | None = None,
                    progress=lambda _s: None) -> dict:
    """Compare the candidate with the current model; adopt (update config) only if it wins.
    Always leaves a backup so you can roll back."""
    from ... import models as M
    from . import evaluate
    current = cfg.get("llm.model")
    backup = backup_model(current)
    cmp = evaluate.compare(llm, current, candidate_name, eval_path=eval_path, progress=progress)
    adopted = False
    # Only three approved models may ever become the active brain. A fine-tuned candidate is
    # evaluated and reported, but NEVER auto-adopted as the runtime model (no silent fourth model).
    if cmp["recommend_adopt"] and M.is_approved(candidate_name):
        from ...ui.remote import set_option
        try:
            set_option(cfg.path or cfg.home / "config.toml", "llm", "model", candidate_name)
            adopted = True
        except Exception as exc:
            cmp["adopt_error"] = str(exc)
    if adopted:
        note = "Adopted; config.toml updated. Roll back with the backup if needed."
    elif cmp["recommend_adopt"]:
        note = (f"The fine-tuned model scored well, but it is NOT one of the three approved models, "
                f"so it was NOT adopted (no automatic model substitution). It remains in Ollama as "
                f"{candidate_name} for your manual review.")
    else:
        note = "Kept the current model (candidate did not clearly improve). Backup still created."
    return {**cmp, "adopted": adopted, "backup": backup, "previous_model": current, "note": note}
