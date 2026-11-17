"""The 24/7 self-education engine: hardware/training feasibility (honest, never faked),
status snapshot, pause/resume, the single-instance daemon lock, and the training gate. All
offline — no GPU, no Ollama, no network."""
import pathlib
import tempfile
import time

import cyberiant.learning as L
from cyberiant.config import Config
from cyberiant.security.knowledge import Doc, KnowledgeBase


def _cfg(tmp_path):
    cfg = Config({}, home=tmp_path)
    cfg.path = tmp_path / "config.toml"
    return cfg


def test_training_feasibility_is_honest():
    assert L.training_feasible(None)[0] is False                    # no GPU
    assert L.training_feasible(6144, params_b=4)[0] is False        # a 6 GB card cannot QLoRA a 4B
    ok, note = L.training_feasible(6144, params_b=1.5)              # but a 1.5B is attemptable
    assert ok is True and ("tight" in note.lower() or "oom" in note.lower())
    assert L.training_feasible(3000, params_b=1.5)[0] is False      # too little even for 1.5B
    assert L._params_b("unsloth/Qwen2.5-1.5B-Instruct-bnb-4bit") == 1.5
    assert L._params_b("something-4B-foo") == 4


def test_hardware_snapshot_keys():
    hw = L.hardware_snapshot()
    for k in ("vram_total_mb", "ram_gb", "disk_free_gb", "cpu_pct"):
        assert k in hw                                     # present even when probing fails


def test_hardware_snapshot_reads_gpu_via_impl(monkeypatch):
    """Regression: hardware_snapshot must call plat.impl.gpu_info (like doctor/system do), not
    a non-existent plat.gpu_info — otherwise a real GPU is silently reported as absent."""
    import cyberiant.platform as plat
    monkeypatch.setattr(plat.impl, "gpu_info",
                        lambda: [{"name": "NVIDIA GeForce GTX 1660 Ti", "vram_total_mb": 6144,
                                  "vram_used_mb": 1000}])
    hw = L.hardware_snapshot()
    assert hw["vram_total_mb"] == 6144 and hw["gpu"] and "1660" in hw["gpu"]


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


class _FakeLLM:
    def unload(self, m): pass


def test_run_training_gates_on_data_then_hardware(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path)
    # too little data -> not_enough_data (regardless of hardware)
    monkeypatch.setattr(L, "generate_dataset", lambda c, **k: {"examples": 3})
    r = L.run_training(cfg, _FakeLLM(), log=lambda *_: None)
    assert r["status"] == "not_enough_data"
    # enough data but too little VRAM even for 1.5B -> hardware_insufficient, never "trained"
    monkeypatch.setattr(L, "generate_dataset", lambda c, **k: {"examples": 200})
    monkeypatch.setattr(L, "hardware_snapshot", lambda: {"vram_total_mb": 3000})
    r = L.run_training(cfg, _FakeLLM(), log=lambda *_: None)
    assert r["status"] == "hardware_insufficient"


def test_run_training_full_pipeline_statuses(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path)
    monkeypatch.setattr(L, "generate_dataset", lambda c, **k: {"examples": 200})
    monkeypatch.setattr(L, "hardware_snapshot", lambda: {"vram_total_mb": 16000})
    import cyberiant.security.training.integrate as integ
    import cyberiant.security.training.train_lora as tl

    # deps/GPU missing -> training_not_run (never faked as success)
    monkeypatch.setattr(tl, "main", lambda argv: 2)
    assert L.run_training(cfg, _FakeLLM(), log=lambda *_: None)["status"] == "training_not_run"

    # trained but GGUF export failed -> trained_no_gguf
    monkeypatch.setattr(tl, "main", lambda argv: 3)
    assert L.run_training(cfg, _FakeLLM(), log=lambda *_: None)["status"] == "trained_no_gguf"

    # trained + GGUF present + imported + evaluated -> deployed (adopted only if it wins)
    def fake_train(argv):
        d = cfg.home / "training" / "run-gguf"; d.mkdir(parents=True, exist_ok=True)
        (d / "model.Q4_K_M.gguf").write_bytes(b"GGUF")
        return 0
    monkeypatch.setattr(tl, "main", fake_train)
    monkeypatch.setattr(integ, "import_gguf", lambda name, gguf, d: {"candidate": name})
    monkeypatch.setattr(integ, "adopt_if_better", lambda cfg, llm, name, **k: {
        "adopted": True, "reason": "candidate wins", "base": {"avg_score": 0.5, "passed": 3},
        "candidate": {"avg_score": 0.7, "passed": 4}, "note": "adopted"})
    r = L.run_training(cfg, _FakeLLM(), log=lambda *_: None)
    assert r["status"] == "deployed_adopted"
    assert r["deploy"]["ollama_model"] == L.CANDIDATE_MODEL and r["deploy"]["adopted"] is True


def test_precheck_shape_and_blockers(tmp_path):
    cfg = _cfg(tmp_path)
    pc = L.precheck(cfg, _FakeLLM() if False else None)   # real precheck (Ollama down here)
    for k in ("base", "deps", "cuda", "vram_total_mb", "vram_needed_mb",
              "verified_examples", "verdict", "blockers", "note"):
        assert k in pc
    # on a box with no training deps / no GPU / no data, it must say what to do, not "ready"
    assert pc["verdict"] != "ready"
    assert any("verified" in b or "deps" in b or "GPU" in b for b in pc["blockers"])


def test_daemon_tick_statuses(tmp_path, monkeypatch):
    cfg = Config({"research": {"enabled": True}}, home=tmp_path)
    cfg.path = tmp_path / "config.toml"
    d = L.LearningDaemon(cfg, llm=_FakeLLM())
    monkeypatch.setattr(d, "_ollama_ok", lambda: True)
    cycles = {"n": 0}
    def ok_cycle():
        cycles["n"] += 1
        return {"new_intel_items": 1, "knowledge_chunks": 2}
    monkeypatch.setattr(d, "_cycle", ok_cycle)

    d._next_due = 0                                   # due now
    assert d._tick_once() == "cycled" and cycles["n"] == 1
    d._next_due = time.time() + 9999                  # not due
    assert d._tick_once() == "waiting"
    # paused -> never cycles
    L.set_paused(cfg, True); d._next_due = 0
    assert d._tick_once() == "paused" and cycles["n"] == 1
    L.set_paused(cfg, False)
    # a crashing cycle is caught, service keeps going (status 'error', not an exception)
    monkeypatch.setattr(d, "_cycle", lambda: (_ for _ in ()).throw(RuntimeError("boom")))
    d._next_due = 0
    assert d._tick_once() == "error"
    assert d.errors and "boom" in d.errors[-1]
    # Ollama down -> backs off, does not cycle
    monkeypatch.setattr(d, "_ollama_ok", lambda: False)
    d._next_due = 0
    assert d._tick_once() == "no-ollama"


def test_daemon_runs_continuously_in_a_thread(tmp_path, monkeypatch):
    cfg = Config({"research": {"enabled": True}}, home=tmp_path)
    cfg.path = tmp_path / "config.toml"
    d = L.LearningDaemon(cfg, llm=_FakeLLM())
    d.tick_seconds = 0.02
    monkeypatch.setattr(d, "_interval_seconds", lambda: 0.05)
    monkeypatch.setattr(d, "_ollama_ok", lambda: True)
    monkeypatch.setattr(d, "_cycle", lambda: {"new_intel_items": 1, "knowledge_chunks": 1})
    import threading
    t = threading.Thread(target=d.run, daemon=True)
    t.start()
    time.sleep(0.6)
    d.stop(); t.join(timeout=5)
    assert not t.is_alive()
    assert d.cycles >= 2                               # it kept cycling on its own
    status = L.read_status(cfg)
    assert status.get("heartbeat") and status.get("cycles_run", 0) >= 2


def test_daemon_is_single_instance(tmp_path):
    cfg = _cfg(tmp_path)
    cfg.ensure_dirs()
    from cyberiant.instance import InstanceLock
    held = InstanceLock(cfg.home / L.LOCK_FILE)
    assert held.acquire()                                  # pretend a daemon already runs
    try:
        rc = L.LearningDaemon(cfg).run()                   # must bail out, not double-run
        assert rc == 0
    finally:
        held.release()


def test_daemon_cycle_uses_research_scheduler(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path)
    import cyberiant.security.research as R
    calls = {}
    def fake_cycle(self):
        calls["ran"] = True
        return {"new_intel_items": 5, "knowledge_chunks": 9}
    monkeypatch.setattr(R.ResearchScheduler, "run_cycle", fake_cycle)
    out = L.LearningDaemon(cfg)._cycle()
    assert calls.get("ran") and out["new_intel_items"] == 5
