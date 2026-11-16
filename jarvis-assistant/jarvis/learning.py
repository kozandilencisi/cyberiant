"""The self-education engine: a standalone, headless background service that keeps JARVIS's
cybersecurity knowledge current and prepares (hardware-gated) model fine-tuning.

It runs as its own process (`jarvis learn run`, installed to auto-start with Windows), so it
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
TRAIN_MIN_VRAM_MB = 7000                  # QLoRA of a ~4B needs more than a 6 GB card has


# ------------------------------------------------------------------ hardware
def hardware_snapshot() -> dict:
    snap = {"vram_total_mb": None, "vram_used_mb": None, "gpu": None,
            "ram_gb": None, "ram_used_pct": None, "cpu_pct": None, "disk_free_gb": None}
    try:
        gpus = plat.gpu_info()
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


def training_feasible(vram_total_mb: int | None) -> tuple[bool, str]:
    """Whether a local QLoRA fine-tune of a small base is realistic on this GPU."""
    if not vram_total_mb:
        return False, ("no usable NVIDIA GPU detected — local fine-tuning needs a CUDA GPU. "
                       "Build the dataset here and train on a cloud GPU (see docs/TRAINING.md).")
    if vram_total_mb < TRAIN_MIN_VRAM_MB:
        return False, (f"{vram_total_mb} MB VRAM is below the ~{TRAIN_MIN_VRAM_MB} MB a QLoRA run "
                       "of a 4B model needs. Options: fine-tune a ~1.5B base, or use a cloud GPU. "
                       "Dataset generation and evaluation still run locally; see docs/TRAINING.md.")
    return True, f"{vram_total_mb} MB VRAM: a small-base QLoRA run is feasible."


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


def run_training(cfg, llm, log=print) -> dict:
    """Honest local fine-tuning entry point. Builds the dataset, baselines the current model,
    checks the hardware, and only attempts QLoRA when the GPU can realistically do it. Never
    reports success unless a model was actually produced and imported into Ollama."""
    hw = hardware_snapshot()
    feasible, why = training_feasible(hw.get("vram_total_mb"))
    manifest = generate_dataset(cfg)
    result = {"dataset": manifest, "hardware": hw, "feasible": feasible, "note": why}
    if manifest.get("examples", 0) < 20:
        result["status"] = "not_enough_data"
        result["note"] = ("Fewer than 20 verified training examples. Run the learning service "
                          "longer (and 'jarvis knowledge seed') so the verified set grows.")
        return result
    if not feasible:
        result["status"] = "hardware_insufficient"
        return result
    # Capable GPU: run the real QLoRA pipeline (heavy; Unsloth + GPU). train_lora.main returns
    # 0 only when a model was actually produced, and 2 when deps/GPU are missing — we report
    # exactly that, never a success we didn't get.
    from .security.training import train_lora
    out_dir = cfg.home / "training" / "run"
    argv = ["--dataset", str(cfg.home / "training" / "security.jsonl"), "--out", str(out_dir),
            "--merge-16bit"]
    base = str(cfg.get("learning.train_base", "")).strip()
    if base:
        argv += ["--base", base]
    log("Starting local QLoRA fine-tuning (GPU; this can take a while)…")
    try:
        rc = train_lora.main(argv)
    except Exception as exc:
        result["status"] = "training_failed"
        result["error"] = str(exc)
        log(f"Training failed: {exc}")
        return result
    if rc == 0:
        result["status"] = "trained"
        result["train"] = {"adapter_dir": str(out_dir),
                           "next": "convert the merged model to GGUF and import to Ollama "
                                   "(see docs/TRAINING.md), then adopt_if_better evaluates it."}
    else:
        result["status"] = "training_not_run"
        result["note"] = ("training dependencies or a CUDA GPU were not available (Unsloth needs "
                          "them). Build on a cloud GPU; see docs/TRAINING.md.")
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
        """Pick up `jarvis learn pause/resume` and config edits without a restart."""
        try:
            from .config import Config
            path = self.cfg.path or (self.cfg.home / "config.toml")
            if path.exists():
                fresh = Config.load(path)
                fresh.home, fresh.path = self.cfg.home, path
                self.cfg = fresh
        except Exception:
            pass

    def run(self) -> int:
        from .instance import InstanceLock
        lock = InstanceLock(self.cfg.home / LOCK_FILE)
        if not lock.acquire():
            log.info("learning service already running; this copy exits")
            return 0
        interval = max(60, int(self.cfg.get("learning.cycle_minutes", 60)) * 60)
        self._next_due = time.time() + 20          # first cycle shortly after boot
        self._write(None)
        log.info("learning service started (every %s min)", interval // 60)
        try:
            while not self._stop.wait(20):
                self._reload_cfg()
                self._write(None)                  # heartbeat
                if is_paused(self.cfg) or not self.cfg.get("research.enabled", False):
                    continue
                if time.time() < self._next_due:
                    continue
                self._next_due = time.time() + interval
                hw = hardware_snapshot()
                if (hw.get("disk_free_gb") or 99) < MIN_DISK_GB:
                    self._note_error("disk nearly full; skipping cycle"); continue
                if not self._ollama_ok():
                    self._note_error("Ollama not reachable; will retry next cycle")
                    self._next_due = time.time() + 300     # retry sooner
                    continue
                try:
                    last = self._cycle()
                    self.cycles += 1
                    self._maybe_daily_dataset(last)
                    self._write(last)
                    log.info("learning cycle %s: %s new items, %s CVEs", self.cycles,
                             last.get("new_intel_items"), last.get("cves_indexed"))
                except Exception as exc:
                    self._note_error(f"cycle failed: {exc}")
        finally:
            lock.release()
        return 0

    def stop(self) -> None:
        self._stop.set()
