"""The self-education engine: a standalone, headless background service that keeps CYBERIANT's
cybersecurity knowledge current and prepares (hardware-gated) model fine-tuning.

It runs as its own process (`cyberiant learn run`, installed to auto-start with Windows), so it
needs no open terminal, no microphone and no chat model loaded — it only refreshes the threat
feeds and indexes new intel/CVEs into the knowledge base (embeddings run on the CPU, VRAM
stays free). A single-instance lock stops competing copies; a status file lets the control
commands see what it is doing across processes.

Honesty rules this module keeps:
- Research/RAG and *model training* are separate. This engine does research and RAG, and
  **prepares** training datasets. It never claims the model was fine-tuned unless a real
  training run actually completed and produced artifacts.
- On a 6 GB GPU, QLoRA of a 4B model is not feasible; `training_feasible()` says so plainly
  rather than pretending. Training is always a deliberate, resource-checked step.
- Downloaded material is untrusted (community trust, never into the weights); nothing is
  executed.
"""
from __future__ import annotations

import json
import threading
import time
from pathlib import Path

from . import platform as plat
from .logs import log

STATUS_FILE = "learning-status.json"
PAUSE_FILE = "learning.paused"            # presence = paused (survives restarts)
LOCK_FILE = "learning.lock"
MIN_DISK_GB = 1.0                         # skip a cycle if the disk is nearly full
# A small 4-bit base that can be QLoRA-tuned on a 6 GB card (Qwen family, matches the chat model).
DEFAULT_TRAIN_BASE = "unsloth/Qwen2.5-1.5B-Instruct-bnb-4bit"
CANDIDATE_MODEL = "cyberiant-sec:ft"         # the fine-tuned model imported into Ollama


# ------------------------------------------------------------------ hardware
def hardware_snapshot() -> dict:
    snap = {"vram_total_mb": None, "vram_used_mb": None, "gpu": None,
            "ram_gb": None, "ram_used_pct": None, "cpu_pct": None, "disk_free_gb": None}
    try:
        gpus = plat.impl.gpu_info()        # impl = the platform module (windows/posix)
        if gpus:
            snap["gpu"] = gpus[0].get("name")
            snap["vram_total_mb"] = gpus[0].get("vram_total_mb")
            snap["vram_used_mb"] = gpus[0].get("vram_used_mb")
    except Exception:
        pass
    try:
        import psutil
        vm = psutil.virtual_memory()
        snap["ram_gb"] = round(vm.total / 1e9, 1)
        snap["ram_used_pct"] = vm.percent
        snap["cpu_pct"] = psutil.cpu_percent(interval=None)
        snap["disk_free_gb"] = round(psutil.disk_usage(str(Path.home())).free / 1e9, 1)
    except Exception:
        pass
    return snap


def _params_b(base: str) -> float:
    """Billions of parameters inferred from a base-model name (default 1.5)."""
    import re
    m = re.search(r"(\d+(?:\.\d+)?)\s*[bB]\b", base or "")
    return float(m.group(1)) if m else 1.5


def _disk_free_gb() -> float:
    try:
        import psutil
        return psutil.disk_usage(str(Path.home())).free / 1e9
    except Exception:
        return 99.0          # can't tell → don't block the cycle


def training_feasible(vram_total_mb: int | None, params_b: float = 1.5) -> tuple[bool, str]:
    """Whether a local QLoRA fine-tune of a ~params_b base is realistic on this GPU. Honest:
    a 1.5B QLoRA can be *attempted* on a 6 GB card but is tight and may still OOM; a 4B cannot."""
    if not vram_total_mb:
        return False, ("no usable NVIDIA GPU detected — QLoRA needs a CUDA GPU. Dataset "
                       "generation and evaluation still run locally (see docs/TRAINING.md).")
    need = int(params_b * 1200 + 3000)     # ~1.5B->4800, 3B->6600, 4B->7800 MB
    if vram_total_mb < need:
        return False, (f"{vram_total_mb} MB VRAM is below ~{need} MB for a QLoRA run of a "
                       f"~{params_b:g}B model. Use a smaller base (learning.train_base) — a 1.5B "
                       "fits a 6 GB card.")
    tight = vram_total_mb < need + 1500
    note = (f"{vram_total_mb} MB VRAM: a ~{params_b:g}B QLoRA run is feasible"
            + (" but tight — CYBERIANT unloads its chat model first and uses a short sequence length; "
               "close other GPU apps. If it still runs out of memory it fails cleanly, not silently."
               if tight else "."))
    return True, note


# ------------------------------------------------------------------ status file
def write_status(cfg, snap: dict) -> None:
    try:
        cfg.ensure_dirs()
        (cfg.home / STATUS_FILE).write_text(json.dumps(snap, default=str, indent=2), encoding="utf-8")
    except OSError:
        pass


def read_status(cfg) -> dict:
    try:
        return json.loads((cfg.home / STATUS_FILE).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def is_paused(cfg) -> bool:
    return (cfg.home / PAUSE_FILE).exists()


def set_paused(cfg, paused: bool) -> None:
    cfg.ensure_dirs()
    p = cfg.home / PAUSE_FILE
    if paused:
        p.write_text(time.strftime("%Y-%m-%d %H:%M:%S"), encoding="utf-8")
    elif p.exists():
        p.unlink()


# ------------------------------------------------------------------ knowledge views
def _kb(cfg, llm=None):
    from .security.knowledge import KnowledgeBase
    cfg.ensure_dirs()
    return KnowledgeBase(cfg.knowledge_db, llm=llm,
                         embed_model=cfg.get("llm.embed_model", "nomic-embed-text"),
                         embed_on_cpu=bool(cfg.get("llm.embed_on_cpu", True)))


def learned_today(cfg, kb=None) -> dict:
    """Count and sample what was indexed in the last 24h."""
    kb = kb or _kb(cfg)
    since = time.time() - 86400
    with kb._lock:
        rows = kb.conn.execute(
            "SELECT title, source, domain FROM knowledge WHERE added >= ? ORDER BY added DESC LIMIT 12",
            (since,)).fetchall()
        total = kb.conn.execute("SELECT COUNT(*) FROM knowledge WHERE added >= ?", (since,)).fetchone()[0]
    return {"added_24h": total,
            "recent": [{"title": r["title"] or r["source"], "area": r["domain"]} for r in rows]}


def recent_cves(cfg, kb=None, limit: int = 15) -> list[dict]:
    kb = kb or _kb(cfg)
    with kb._lock:
        rows = kb.conn.execute(
            "SELECT DISTINCT cves, title, source, added FROM knowledge "
            "WHERE cves != '[]' AND cves IS NOT NULL ORDER BY added DESC LIMIT 60").fetchall()
    out, seen = [], set()
    for r in rows:
        try:
            ids = json.loads(r["cves"] or "[]")
        except json.JSONDecodeError:
            ids = []
        for cve in ids:
            if cve not in seen:
                seen.add(cve)
                out.append({"cve": cve, "source": r["source"], "title": (r["title"] or "")[:80]})
            if len(out) >= limit:
                return out
    return out


def bugbounty_snapshot(cfg, kb=None, limit: int = 12) -> dict:
    """Summarise the bug-bounty knowledge indexed into the RAG store — the harvested write-ups
    and the curated index, grouped by vulnerability area, with recent titles and the count of
    URLs that were skipped/unreachable at harvest time (recorded honestly, never pretended-read)."""
    kb = kb or _kb(cfg)
    with kb._lock:
        passages = kb.conn.execute(
            "SELECT COUNT(*) FROM knowledge WHERE source_type IN ('writeup','report')").fetchone()[0]
        writeups = kb.conn.execute(
            "SELECT COUNT(*) FROM knowledge WHERE source_type = 'writeup'").fetchone()[0]
        by_area = kb.conn.execute(
            "SELECT COALESCE(NULLIF(domain,''),'general') area, COUNT(*) n FROM knowledge "
            "WHERE source_type IN ('writeup','report') GROUP BY area ORDER BY n DESC").fetchall()
        recent = kb.conn.execute(
            "SELECT title, url, domain FROM knowledge WHERE source_type IN ('writeup','report') "
            "ORDER BY added DESC LIMIT ?", (limit,)).fetchall()
    skipped = 0
    review = cfg.home / "harvest-skipped.json"
    try:
        if review.exists():
            skipped = len(json.loads(review.read_text(encoding="utf-8") or "[]"))
    except (OSError, json.JSONDecodeError, ValueError):
        skipped = 0
    return {"passages": passages, "writeups_fetched": writeups,
            "by_area": {r["area"]: r["n"] for r in by_area},
            "recent": [{"title": r["title"] or r["url"], "url": r["url"], "area": r["domain"] or "general"}
                       for r in recent],
            "skipped_recorded": skipped}


# ------------------------------------------------------------------ status snapshot
def status_snapshot(cfg, *, with_kb: bool = True) -> dict:
    snap = {
        "learning_enabled": bool(cfg.get("research.enabled", False)),
        "paused": is_paused(cfg),
        "cycle_minutes": int(cfg.get("learning.cycle_minutes", 60)),
        "hardware": hardware_snapshot(),
    }
    persisted = read_status(cfg)
    snap["last_cycle"] = persisted.get("last_cycle")
    snap["last_cycle_at"] = persisted.get("last_cycle_at")
    snap["cycles_run"] = persisted.get("cycles_run")
    snap["heartbeat"] = persisted.get("heartbeat")
    snap["errors_recent"] = persisted.get("errors_recent", [])
    snap["service_running"] = _service_alive(persisted.get("heartbeat"))
    if with_kb:
        try:
            kb = _kb(cfg)
            st = kb.stats()
            snap["knowledge"] = {"passages": st["chunks"], "verified": st["verified"],
                                 "embedded": st["embedded"], "by_area": st.get("by_domain", {})}
            snap["today"] = learned_today(cfg, kb)
        except Exception as exc:
            snap["knowledge_error"] = str(exc)
    feasible, why = training_feasible(snap["hardware"].get("vram_total_mb"))
    snap["training"] = {"feasible_on_this_gpu": feasible, "note": why,
                        "dataset": persisted.get("dataset")}
    return snap


def _service_alive(heartbeat_iso) -> bool:
    if not heartbeat_iso:
        return False
    try:
        beat = time.mktime(time.strptime(heartbeat_iso, "%Y-%m-%d %H:%M:%S"))
        return (time.time() - beat) < 300          # a heartbeat within 5 min = running
    except (ValueError, TypeError):
        return False


# ------------------------------------------------------------------ dataset / training
def generate_dataset(cfg, *, verified_only: bool = True) -> dict:
    """Build a fine-tuning dataset from verified knowledge (no GPU needed). Returns a manifest."""
    from .security.training import dataset
    out = cfg.home / "training" / "security.jsonl"
    manifest = dataset.build_dataset(_kb(cfg), out, verified_only=verified_only)
    return manifest


def verified_chunk_count(cfg) -> int:
    """How many verified knowledge chunks exist (a side-effect-free size estimate)."""
    try:
        kb = _kb(cfg)
        with kb._lock:
            return kb.conn.execute("SELECT COUNT(*) FROM knowledge WHERE trust >= 2 AND verified = 1").fetchone()[0]
    except Exception:
        return 0


def precheck(cfg, llm=None) -> dict:
    """Pre-flight for a local fine-tune: dependencies, CUDA, VRAM headroom, dataset size and
    Ollama — WITHOUT starting a long run. Tells you whether `cyberiant learn train` is likely to
    fit before you commit to it."""
    base = str(cfg.get("learning.train_base", "")).strip() or DEFAULT_TRAIN_BASE
    hw = hardware_snapshot()
    params_b = _params_b(base)
    feasible, why = training_feasible(hw.get("vram_total_mb"), params_b)

    deps = {}
    for mod in ("torch", "unsloth", "trl", "datasets", "transformers"):
        try:
            __import__(mod)
            deps[mod] = True
        except Exception:
            deps[mod] = False
    cuda = None
    if deps.get("torch"):
        try:
            import torch
            cuda = bool(torch.cuda.is_available())
        except Exception:
            cuda = False

    total = hw.get("vram_total_mb")
    used = hw.get("vram_used_mb")
    free_now = (total - used) if (total is not None and used is not None) else None
    need_mb = int(params_b * 1200 + 3000)

    verified = verified_chunk_count(cfg)
    if llm is None:
        from .llm import Ollama
        llm = Ollama(cfg.get("llm.host"))
    try:
        llm.version()
        ollama_ok = True
    except Exception:
        ollama_ok = False

    missing = [m for m, ok in deps.items() if not ok]
    blockers = []
    if missing:
        blockers.append("install training deps: pip install \"unsloth[cu121]\" trl datasets")
    if cuda is False:
        blockers.append("no CUDA GPU visible to PyTorch")
    if not feasible:
        blockers.append(why)
    if verified < 20:
        blockers.append(f"only {verified} verified examples (need ~20+); run 'cyberiant learn start' a while")
    likely_fits = feasible and not missing and cuda is not False
    return {
        "base": base, "params_b": params_b, "hardware": hw, "deps": deps, "cuda": cuda,
        "vram_total_mb": total, "vram_used_mb": used, "vram_free_now_mb": free_now,
        "vram_needed_mb": need_mb, "verified_examples": verified, "ollama": ollama_ok,
        "feasible": feasible, "feasible_note": why, "blockers": blockers,
        "verdict": ("ready" if (likely_fits and verified >= 20 and not missing)
                    else "needs setup" if missing or verified < 20
                    else "not on this GPU"),
        "note": ("CYBERIANT unloads the chat model before training, so plan on nearly all of your "
                 f"{total or '?'} MB being free — close other GPU apps too. A ~{params_b:g}B QLoRA "
                 f"needs ~{need_mb} MB; on a 6 GB card it is tight and may OOM (it fails cleanly)."),
    }


def run_training(cfg, llm, log=print) -> dict:
    """Fully-local fine-tuning: build dataset → free VRAM → QLoRA a ~1.5B base → export GGUF →
    import into Ollama → evaluate vs the current model → adopt only if it improves.

    Honest throughout: it reports exactly how far it got. It NEVER says a model was trained or
    deployed unless train_lora actually produced a GGUF and Ollama actually imported it."""
    base = str(cfg.get("learning.train_base", "")).strip() or DEFAULT_TRAIN_BASE
    hw = hardware_snapshot()
    feasible, why = training_feasible(hw.get("vram_total_mb"), _params_b(base))
    manifest = generate_dataset(cfg)
    result = {"dataset": manifest, "hardware": hw, "feasible": feasible, "base": base, "note": why}
    if manifest.get("examples", 0) < 20:
        result["status"] = "not_enough_data"
        result["note"] = ("Fewer than 20 verified training examples. Run 'cyberiant knowledge seed' "
                          "and let the learning service run so the verified set grows.")
        return result
    if not feasible:
        result["status"] = "hardware_insufficient"
        return result

    # Free the GPU: unload the chat + embedding models so QLoRA has the VRAM.
    for m in {cfg.get("llm.model"), cfg.get("llm.embed_model")} - {None, ""}:
        try:
            llm.unload(m)
        except Exception:
            pass

    from .security.training import train_lora
    out_dir = cfg.home / "training" / "run"
    argv = ["--dataset", str(cfg.home / "training" / "security.jsonl"), "--out", str(out_dir),
            "--base", base, "--max-seq", "512", "--batch", "1", "--grad-accum", "8",
            "--epochs", "1", "--gguf"]
    log(f"Fine-tuning {base} locally (QLoRA, GPU). This can take a while…")
    try:
        rc = train_lora.main(argv)
    except Exception as exc:                       # e.g. CUDA OOM — fails cleanly, not faked
        result["status"] = "training_failed"
        result["error"] = str(exc)[:300]
        log(f"Training failed: {result['error']}")
        return result
    if rc == 2:
        result["status"] = "training_not_run"
        result["note"] = ("training dependencies or a CUDA GPU were not available. On the PC: "
                          "pip install 'unsloth[cu121]' trl datasets  (see docs/TRAINING.md).")
        return result
    # Locate the GGUF the trainer produced.
    gguf = next(iter(sorted((out_dir.parent / (out_dir.name + "-gguf")).glob("*.gguf"))), None) \
        if (out_dir.parent / (out_dir.name + "-gguf")).is_dir() else None
    if rc == 3 or gguf is None:
        result["status"] = "trained_no_gguf"
        result["note"] = ("QLoRA finished but GGUF export did not (llama.cpp build can fail on "
                          "Windows). The trained model is under " + str(out_dir) + "; convert it "
                          "to GGUF manually, then: cyberiant learn train again to import it.")
        return result

    # Import into Ollama and evaluate vs the current model; adopt only if it wins.
    from .security.training import integrate
    try:
        integrate.import_gguf(CANDIDATE_MODEL, str(gguf), out_dir / "modelfile")
        log(f"Imported fine-tuned model into Ollama as {CANDIDATE_MODEL}; evaluating…")
        adopt = integrate.adopt_if_better(cfg, llm, CANDIDATE_MODEL, progress=lambda s: log("  " + s))
        result["status"] = "deployed_adopted" if adopt.get("adopted") else "deployed_kept"
        result["deploy"] = {"ollama_model": CANDIDATE_MODEL, "gguf": str(gguf), **adopt}
        result["note"] = adopt.get("note", "")
    except Exception as exc:
        result["status"] = "import_failed"
        result["error"] = str(exc)[:300]
        result["note"] = f"Trained and produced GGUF ({gguf}), but importing into Ollama failed."
    return result


# ------------------------------------------------------------------ the daemon
class LearningDaemon:
    """The headless 24/7 loop. One per machine (file-locked)."""

    def __init__(self, cfg, llm=None):
        self.cfg = cfg
        from .llm import Ollama
        self.llm = llm or Ollama(cfg.get("llm.host"))
        self._stop = threading.Event()
        self.cycles = 0
        self.errors: list[str] = []
        self._next_due = 0.0
        self._last_dataset_day = ""
        self.tick_seconds = 20          # how often the loop wakes to heartbeat / check if a cycle is due

    def _interval_seconds(self) -> int:
        return max(60, int(self.cfg.get("learning.cycle_minutes", 60)) * 60)

    def _ollama_ok(self) -> bool:
        try:
            self.llm.version()
            return True
        except Exception:
            return False

    def _cycle(self) -> dict:
        from .events import EventBus
        from .security.research import ResearchScheduler
        sched = ResearchScheduler(self.cfg, self.llm, EventBus(), enqueue=lambda fn: fn())
        return sched.run_cycle()

    def _maybe_daily_dataset(self, snap: dict) -> None:
        day = time.strftime("%Y-%m-%d")
        if day != self._last_dataset_day:
            self._last_dataset_day = day
            try:
                snap["dataset"] = generate_dataset(self.cfg)
                log.info("learning: regenerated training dataset (%s examples)",
                         snap["dataset"].get("examples"))
            except Exception as exc:
                self._note_error(f"dataset build: {exc}")

    def _note_error(self, msg: str) -> None:
        self.errors.append(f"{time.strftime('%H:%M:%S')} {msg}")
        self.errors = self.errors[-10:]
        log.warning("learning: %s", msg)

    def _write(self, last: dict | None) -> None:
        snap = {"heartbeat": time.strftime("%Y-%m-%d %H:%M:%S"), "cycles_run": self.cycles,
                "errors_recent": self.errors, "paused": is_paused(self.cfg),
                "enabled": bool(self.cfg.get("research.enabled", False))}
        if last is not None:
            snap["last_cycle"] = {k: last.get(k) for k in
                                  ("new_intel_items", "cves_indexed", "knowledge_chunks", "seeded")}
            snap["last_cycle_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
            if "dataset" in last:
                snap["dataset"] = last["dataset"]
        else:                                    # preserve the last cycle info across heartbeats
            prev = read_status(self.cfg)
            for k in ("last_cycle", "last_cycle_at", "dataset"):
                if k in prev:
                    snap[k] = prev[k]
        write_status(self.cfg, snap)

    def _reload_cfg(self):
        """Pick up `cyberiant learn pause/resume` and config edits without a restart."""
        try:
            from .config import Config
            path = self.cfg.path or (self.cfg.home / "config.toml")
            if path.exists():
                fresh = Config.load(path)
                fresh.home, fresh.path = self.cfg.home, path
                self.cfg = fresh
        except Exception:
            pass

    def _tick_once(self) -> str:
        """One loop iteration — exactly what happens every ``tick_seconds``, for however many
        hours the service runs. Returns a short status; never raises (the 24/7 loop relies on
        that). Statuses: paused | waiting | no-disk | no-ollama | cycled | error."""
        try:
            self._reload_cfg()
            self._write(None)                      # heartbeat every tick, so status stays live
            if is_paused(self.cfg) or not self.cfg.get("research.enabled", False):
                return "paused"
            if time.time() < self._next_due:
                return "waiting"
            self._next_due = time.time() + self._interval_seconds()
            if _disk_free_gb() < MIN_DISK_GB:          # cheap check; avoids spawning nvidia-smi every tick
                self._note_error("disk nearly full; skipping cycle")
                return "no-disk"
            if not self._ollama_ok():
                self._note_error("Ollama not reachable; will retry")
                self._next_due = time.time() + 300  # back off, retry sooner than a full interval
                return "no-ollama"
            last = self._cycle()
            self.cycles += 1
            self._maybe_daily_dataset(last)
            self._write(last)
            log.info("learning cycle %s: %s new items, %s CVEs", self.cycles,
                     last.get("new_intel_items"), last.get("cves_indexed"))
            return "cycled"
        except Exception as exc:                    # one bad tick must never stop the service
            self._note_error(f"tick failed: {exc}")
            return "error"

    def run(self) -> int:
        from .instance import InstanceLock
        lock = InstanceLock(self.cfg.home / LOCK_FILE)
        if not lock.acquire():
            log.info("learning service already running; this copy exits")
            return 0
        self._next_due = time.time() + min(20, self.tick_seconds)   # first cycle shortly after boot
        self._write(None)
        log.info("learning service started (cycle every %s min)", self._interval_seconds() // 60)
        try:
            while not self._stop.wait(self.tick_seconds):
                self._tick_once()
        finally:
            lock.release()
        return 0

    def stop(self) -> None:
        self._stop.set()
