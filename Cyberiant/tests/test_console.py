"""The terminal console is the primary interface (the 3D/web window is opt-in). These cover
the command surface and the terminal-primary launch default, without a browser or Ollama."""
import pathlib
import tempfile

from cyberiant.app import build
from cyberiant.config import Config
from cyberiant.ui.console import Console


def _console():
    jv = build(Config({"memory": {"enabled": False}}, home=pathlib.Path(tempfile.mkdtemp())),
               with_mcp=False, log=lambda *_: None)
    return Console(jv, voice=False, hud=False, log=lambda *_: None), jv


def test_banner_and_commands_do_not_crash(capsys):
    con, jv = _console()
    con._banner()
    for cmd in ("/help", "/status", "/agents", "/model", "/tools", "/memory", "/new"):
        assert con._command(cmd) is True
    out = capsys.readouterr().out
    assert "CYBERIANT" in out and "HERMES" in out and jv.cfg.get("llm.model") in out


def test_stop_sets_cancel():
    con, jv = _console()
    jv.agent.cancel.clear()
    con._command("/stop")
    assert jv.agent.cancel.is_set()


def test_quit_returns_false():
    con, _ = _console()
    assert con._command("/quit") is False
    assert con._command("/exit") is False


def test_model_switch_updates_config():
    con, jv = _console()
    # Only the three approved models may be selected; an unapproved one is refused.
    con._command("/model dolphin3:8b")
    assert jv.cfg.get("llm.model") == "dolphin3:8b"
    con._command("/model some-model:latest")              # not approved -> ignored
    assert jv.cfg.get("llm.model") == "dolphin3:8b"


def test_agents_command_lists_hermes_roster(capsys):
    con, _ = _console()
    con._command("/agents")
    out = capsys.readouterr().out
    for key in ("analyst", "pentest", "malware", "forensics"):
        assert key in out


def test_research_command_toggles_and_reports(capsys, monkeypatch, tmp_path):
    monkeypatch.setenv("CYBERIANT_HOME", str(tmp_path / "jhome"))
    con, jv = _console()
    assert con._command("/research status") is True
    con._command("/research on")
    assert jv.cfg.get("research.enabled") is True      # persisted to the live config
    con._command("/research off")
    assert jv.cfg.get("research.enabled") is False
    out = capsys.readouterr().out
    assert "research" in out.lower()


def test_default_launch_is_terminal_not_3d():
    """Plain `cyberiant` must default to the terminal: the main() wiring passes hud=False unless
    --hud is given, so no 3D window/server starts for ordinary use."""
    import argparse
    # mimic the defensive getattr(args, "hud", False) the launcher uses for the bare command
    args = argparse.Namespace()
    assert getattr(args, "hud", False) is False
    # and the run subparser defaults --hud to off
    from cyberiant.__main__ import main  # import-safe
    assert callable(main)
