"""The 24/7 self-education engine: hardware/training feasibility (honest, never faked),
status snapshot, pause/resume, the single-instance daemon lock, and the training gate. All
offline — no GPU, no Ollama, no network."""
import pathlib
import tempfile

import jarvis.learning as L
from jarvis.config import Config
from jarvis.security.knowledge import Doc, KnowledgeBase


def _cfg(tmp_path):
    cfg = Config({}, home=tmp_path)
    cfg.path = tmp_path / "config.toml"
    return cfg


def test_training_feasibility_is_honest():
    assert L.training_feasible(None)[0] is False          # no GPU
    assert L.training_feasible(6144)[0] is False           # a 6 GB 1660 Ti cannot QLoRA a 4B
    assert "cloud" in L.training_feasible(6144)[1].lower()
    assert L.training_feasible(12000)[0] is True           # a bigger card can


def test_hardware_snapshot_keys():
    hw = L.hardware_snapshot()
    for k in ("vram_total_mb", "ram_gb", "disk_free_gb", "cpu_pct"):
        assert k in hw                                     # present even when probing fails


def test_status_and_pause_roundtrip(tmp_path):
    cfg = _cfg(tmp_path)
    assert L.is_paused(cfg) is False
    L.set_paused(cfg, True); assert L.is_paused(cfg) is True
    L.set_paused(cfg, False); assert L.is_paused(cfg) is False
    L.write_status(cfg, {"heartbeat": "2099-01-01 00:00:00", "cycles_run": 3})
    assert L.read_status(cfg)["cycles_run"] == 3


def test_status_snapshot_shape(tmp_path):
    cfg = _cfg(tmp_path)
    s = L.status_snapshot(cfg, with_kb=False)
    assert "learning_enabled" in s and "hardware" in s
    assert "feasible_on_this_gpu" in s["training"]


def test_learned_today_and_cves(tmp_path):
    kb = KnowledgeBase(tmp_path / "k.db", llm=None, embed_model="")
    kb.ingest([Doc(text="NVD: CVE-2021-44228 Log4Shell remote code execution in log4j library.",
                   source="NVD", source_type="cve", trust="official", cves=["CVE-2021-44228"]),
               Doc(text="A note about SSRF defence with enough text to be indexed here.",
                   source="curated/ssrf.md", source_type="curated", trust="official")])
    today = L.learned_today(tmp_path and _cfg(tmp_path), kb)
    assert today["added_24h"] >= 2
    cves = L.recent_cves(_cfg(tmp_path), kb)
    assert any(c["cve"] == "CVE-2021-44228" for c in cves)


def test_run_training_gates_on_data_then_hardware(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path)
    # too little data -> not_enough_data (regardless of hardware)
    monkeypatch.setattr(L, "generate_dataset", lambda c, **k: {"examples": 3})
    r = L.run_training(cfg, None, log=lambda *_: None)
    assert r["status"] == "not_enough_data"
    # enough data but no capable GPU -> hardware_insufficient, never "trained"
    monkeypatch.setattr(L, "generate_dataset", lambda c, **k: {"examples": 200})
    monkeypatch.setattr(L, "hardware_snapshot", lambda: {"vram_total_mb": 6144})
    r = L.run_training(cfg, None, log=lambda *_: None)
    assert r["status"] == "hardware_insufficient" and "trained" not in r.get("status", "")


def test_run_training_reports_real_result_on_capable_gpu(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path)
    monkeypatch.setattr(L, "generate_dataset", lambda c, **k: {"examples": 200})
    monkeypatch.setattr(L, "hardware_snapshot", lambda: {"vram_total_mb": 16000})
    import jarvis.security.training.train_lora as tl
    monkeypatch.setattr(tl, "main", lambda argv: 0)        # a real run that succeeded
    r = L.run_training(cfg, None, log=lambda *_: None)
    assert r["status"] == "trained" and r["train"]["adapter_dir"]
    monkeypatch.setattr(tl, "main", lambda argv: 2)        # deps/GPU missing -> not run (not faked)
    r2 = L.run_training(cfg, None, log=lambda *_: None)
    assert r2["status"] == "training_not_run"


def test_daemon_is_single_instance(tmp_path):
    cfg = _cfg(tmp_path)
    cfg.ensure_dirs()
    from jarvis.instance import InstanceLock
    held = InstanceLock(cfg.home / L.LOCK_FILE)
    assert held.acquire()                                  # pretend a daemon already runs
    try:
        rc = L.LearningDaemon(cfg).run()                   # must bail out, not double-run
        assert rc == 0
    finally:
        held.release()


def test_daemon_cycle_uses_research_scheduler(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path)
    import jarvis.security.research as R
    calls = {}
    def fake_cycle(self):
        calls["ran"] = True
        return {"new_intel_items": 5, "knowledge_chunks": 9}
    monkeypatch.setattr(R.ResearchScheduler, "run_cycle", fake_cycle)
    out = L.LearningDaemon(cfg)._cycle()
    assert calls.get("ran") and out["new_intel_items"] == 5
