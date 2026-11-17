"""Continuous research scheduler: status, a cycle (with the network/learn steps stubbed so it
is deterministic and offline), error handling, run_now enqueueing, and the persist_setting
helper. No Ollama, no network."""
import pathlib
import tempfile

import cyberiant.security.learn as learn_mod
import cyberiant.security.seed as seed_mod
from cyberiant.config import Config, persist_setting
from cyberiant.events import EventBus
from cyberiant.security.research import ResearchScheduler


def _cfg(tmp_path, **research):
    data = {"research": research} if research else {}
    cfg = Config(data, home=tmp_path)
    cfg.path = tmp_path / "config.toml"
    return cfg


def _sched(cfg, enqueue=None):
    # llm=None -> the scheduler's KB does no embeddings (keyword only); fine for tests
    return ResearchScheduler(cfg, None, EventBus(), enqueue or (lambda fn: fn()))


def test_status_reflects_config(tmp_path):
    rs = _sched(_cfg(tmp_path, enabled=False, interval_hours=4))
    st = rs.status()
    assert st["enabled"] is False and st["interval_hours"] == 4
    assert st["running_now"] is False and st["last_cycle"] is None


def test_run_cycle_seeds_then_learns_and_emits(tmp_path, monkeypatch):
    seen = {}
    monkeypatch.setattr(seed_mod, "seed_knowledge", lambda kb, d, **k: {"curated_added": 7})
    def fake_learn(kb, threat, intel, *, max_cves=15, progress=lambda _s: None):
        seen["max_cves"] = max_cves
        return {"new_intel_items": 3, "cves_indexed": 2, "knowledge_chunks": 42}
    monkeypatch.setattr(learn_mod, "learn_cycle", fake_learn)

    rs = _sched(_cfg(tmp_path, max_cves=9))
    notices = []
    rs.bus.subscribe(lambda k, d: notices.append(d.get("text")) if k == "notice" else None)
    res = rs.run_cycle()
    assert res["seeded"] == 7 and res["new_intel_items"] == 3 and res["cves_indexed"] == 2
    assert seen["max_cves"] == 9          # the config cap is honoured
    assert rs.last is res and "when" in res
    assert notices and "Research:" in notices[-1]


def test_run_cycle_survives_errors(tmp_path, monkeypatch):
    monkeypatch.setattr(seed_mod, "seed_knowledge", lambda kb, d, **k: {"curated_added": 0})
    def boom(*a, **k):
        raise RuntimeError("feed exploded")
    monkeypatch.setattr(learn_mod, "learn_cycle", boom)
    rs = _sched(_cfg(tmp_path))
    notices = []
    rs.bus.subscribe(lambda k, d: notices.append(d.get("text")) if k == "notice" else None)
    res = rs.run_cycle()                  # must not raise
    assert "error" in res and "feed exploded" in res["error"]
    assert notices and "error" in notices[-1].lower()


def test_run_now_enqueues(tmp_path):
    queued = []
    rs = _sched(_cfg(tmp_path), enqueue=queued.append)
    rs.run_now()
    assert len(queued) == 1 and callable(queued[0])


def test_cycle_does_not_overlap_itself(tmp_path, monkeypatch):
    monkeypatch.setattr(seed_mod, "seed_knowledge", lambda kb, d, **k: {"curated_added": 0})
    monkeypatch.setattr(learn_mod, "learn_cycle",
                        lambda *a, **k: {"new_intel_items": 0, "knowledge_chunks": 1})
    rs = _sched(_cfg(tmp_path))
    rs.running = True                      # pretend a cycle is in progress
    res = rs.run_cycle()
    assert "skipped" in res


def test_persist_setting_writes_bool_and_int(tmp_path):
    cfg = _cfg(tmp_path)
    persist_setting(cfg, "research.enabled", True)
    persist_setting(cfg, "research.interval_hours", 12)
    assert cfg.get("research.enabled") is True and cfg.get("research.interval_hours") == 12
    import tomllib
    data = tomllib.loads((tmp_path / "config.toml").read_text())
    assert data["research"]["enabled"] is True and data["research"]["interval_hours"] == 12
    # flipping back writes false, not a dangling value
    persist_setting(cfg, "research.enabled", False)
    assert tomllib.loads((tmp_path / "config.toml").read_text())["research"]["enabled"] is False
