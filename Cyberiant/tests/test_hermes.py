"""HERMES agent layer: role scoping, routing, delegation limits, the static malware
triage tool, and the permission power-mode presets. Offline — a scripted fake model drives
the real agent loop and the real executor, so the scoping/approval guarantees are exercised
end to end without Ollama."""
import struct

import pytest

from cyberiant.app import build
from cyberiant.config import Config
from cyberiant.hermes import roles as R
from cyberiant.hermes.orchestrator import Hermes
from cyberiant.llm import ChatResult
from cyberiant.tools.context import ToolError


# --------------------------------------------------------------- a scripted model
class FakeLLM:
    """Returns pre-scripted ChatResults and records the tool schema it was offered."""
    def __init__(self, script):
        self.script = list(script)
        self.calls = []            # the tool-name sets offered on each chat() call

    def show(self, model):
        return {"capabilities": []}

    def unload(self, model):
        pass

    def chat(self, model, messages, *, tools=None, think=None, options=None,
             keep_alive=None, fmt=None, on_token=None, should_stop=None, **kw):
        names = {t["function"]["name"] for t in (tools or [])}
        self.calls.append(names)
        if self.script:
            res = self.script.pop(0)
            return res if isinstance(res, ChatResult) else ChatResult(content=str(res))
        return ChatResult(content="done")


def _build(tmp_path, overrides=None):
    data = {"memory": {"enabled": False}}
    if overrides:
        data.update(overrides)
    jv = build(Config(data, home=tmp_path / "home"), with_mcp=False, log=lambda *_: None)
    return jv


def _call(name, args):
    return ChatResult(tool_calls=[{"function": {"name": name, "arguments": args}}])


# --------------------------------------------------------------- roles & routing
def test_all_roles_reference_real_tools(tmp_path):
    jv = _build(tmp_path)
    assert R.validate_roles(jv.registry) == []
    assert len(R.ROLES) == 11


@pytest.mark.parametrize("task,expected", [
    ("analyze this suspicious file sample.exe", "malware"),
    ("run a penetration test on the lab host", "pentest"),
    ("what's trending in ransomware news this week", "threatintel"),
    ("look up CVE-2021-44228 and its affected versions", "vulnresearch"),
    ("review this code for vulnerabilities", "analyst"),
    ("investigate the logs for signs of compromise", "forensics"),
    ("write a script to automate the nightly checks", "automation"),
    ("check the TLS certificate and DNS posture of the server", "netsec"),
    ("what should I fix first", "soc"),
    ("explain how kerberoasting works", "research"),
    ("find a hackerone write-up showing how this IDOR was found", "bugbounty"),
    ("walk me through the bug bounty methodology for this program", "bugbounty"),
])
def test_routing(task, expected):
    assert R.route(task) == expected


def test_resolve_by_key_name_and_loose():
    assert Hermes.resolve("malware").key == "malware"
    assert Hermes.resolve("Penetration Tester").key == "pentest"
    assert Hermes.resolve("forensics").key == "forensics"
    assert Hermes.resolve("nonexistent") is None


# --------------------------------------------------------------- scoping contract
def test_run_role_scopes_tools_and_restores(tmp_path):
    jv = _build(tmp_path)
    ctx = jv.executor.ctx
    seen = {}

    def fake_loop(messages, on_token=None, max_steps=None):
        seen["allowed"] = None if ctx.turn.allowed_tools is None else set(ctx.turn.allowed_tools)
        seen["security"] = ctx.security_mode
        return "conclusion"
    jv.agent._loop = fake_loop

    assert ctx.turn.allowed_tools is None and ctx.security_mode is False
    out = ctx.hermes.ask("pentest", "assess the lab")
    assert out == "conclusion"
    assert seen["allowed"] == R.ROLES["pentest"].tool_set()
    assert seen["security"] is True
    # restored afterwards
    assert ctx.turn.allowed_tools is None and ctx.security_mode is False


def test_run_role_never_widens_a_restricted_turn(tmp_path):
    jv = _build(tmp_path)
    ctx = jv.executor.ctx
    seen = {}
    jv.agent._loop = lambda m, on_token=None, max_steps=None: seen.setdefault(
        "allowed", set(ctx.turn.allowed_tools)) and ""
    # an already-restricted turn (e.g. a locked-down device): role must only intersect
    ctx.turn.allowed_tools = {"read_file", "web_search", "get_time"}
    ctx.hermes.ask("automation", "do a thing")   # automation role wants run_command etc.
    assert seen["allowed"] <= {"read_file", "web_search", "get_time"}
    assert "run_command" not in seen["allowed"]


def test_delegation_depth_is_capped(tmp_path):
    jv = _build(tmp_path)
    h = jv.executor.ctx.hermes
    h._depth = h.max_depth
    msg = h.ask("pentest", "x")
    assert "limit" in msg.lower()


def test_unknown_agent_message(tmp_path):
    jv = _build(tmp_path)
    msg = jv.executor.ctx.hermes.ask("wizard", "x")
    assert "No HERMES agent" in msg and "analyst" in msg


# ----------------------------------------------- full loop through the real executor
def test_scoped_agent_runs_its_tool_and_cannot_escape_scope(tmp_path):
    """The malware agent, driven by a scripted model through the REAL loop/executor:
    its tool list is narrowed to its role, a forbidden tool is refused by the executor even
    if the model emits it, and its scoped tool actually runs."""
    samples = tmp_path / "samples"
    samples.mkdir()
    sample = samples / "x.bin"
    sample.write_bytes(b"MZ" + b"\x00" * 60 + b"http://evil.example/c2\x00VirtualAllocEx\x00")
    jv = _build(tmp_path, {"permissions": {"allowed_roots": [str(samples)]}})
    fake = FakeLLM([
        _call("run_command", {"command": "whoami"}),               # outside scope -> refused
        _call("analyze_file_static", {"path": str(sample)}),       # in scope -> runs
        ChatResult(content="PE sample reaching out to a C2; treat as malicious."),
    ])
    jv.agent.llm = fake
    jv.executor.ctx.llm = fake

    answer = jv.executor.ctx.hermes.ask("malware", f"triage {sample}")
    assert "malicious" in answer
    # the model was only ever offered the malware role's tools
    offered = set().union(*fake.calls)
    assert "analyze_file_static" in offered
    assert "run_command" not in offered and "scan_network" not in offered
    # and scope is restored
    assert jv.executor.ctx.turn.allowed_tools is None
    assert jv.executor.ctx.security_mode is False


# --------------------------------------------------------------- static malware triage
def _pe_with(iocs: bytes) -> bytes:
    dos = b"MZ" + b"\x00" * 0x3a + struct.pack("<I", 0x40)
    coff = b"PE\x00\x00" + struct.pack("<HHI", 0x8664, 2, 1700000000)
    return dos + coff + b"\x00" * 16 + iocs


def test_analyze_file_static_detects_pe_and_iocs(tmp_path):
    samples = tmp_path / "s"
    samples.mkdir()
    f = samples / "m.exe"
    f.write_bytes(_pe_with(b"VirtualAllocEx\x00CreateRemoteThread\x00"
                           b"http://evil.example/c2\x00powershell -enc AAA\x00192.168.1.9\x00"))
    jv = _build(tmp_path, {"permissions": {"allowed_roots": [str(samples)]}})
    out = jv.executor.execute("analyze_file_static", {"path": str(f)})
    assert out.ok
    c = out.content
    assert "PE/DOS executable" in c
    assert "sha256" in c and "md5" in c
    assert "VirtualAllocEx" in c and "CreateRemoteThread" in c
    assert "http://evil.example/c2" in c and "192.168.1.9" in c
    assert "powershell" in c
    # output is wrapped as untrusted and taints the turn (strings can't inject instructions)
    assert "untrusted_content" in c
    assert jv.executor.ctx.turn.tainted is True


def test_analyze_file_static_detects_elf(tmp_path):
    samples = tmp_path / "s"
    samples.mkdir()
    f = samples / "t.bin"
    f.write_bytes(b"\x7fELF" + b"\x02\x01\x01" + b"\x00" * 40)
    jv = _build(tmp_path, {"permissions": {"allowed_roots": [str(samples)]}})
    out = jv.executor.execute("analyze_file_static", {"path": str(f)})
    assert out.ok and "ELF executable" in out.content


def test_analyze_file_static_rejects_empty_and_guards_path(tmp_path):
    samples = tmp_path / "s"
    samples.mkdir()
    (samples / "empty").write_bytes(b"")
    jv = _build(tmp_path, {"permissions": {"allowed_roots": [str(samples)]}})
    out = jv.executor.execute("analyze_file_static", {"path": str(samples / "empty")})
    assert not out.ok and "empty" in out.content.lower()
    # a path outside the authorized roots is blocked by the path guard
    outside = jv.executor.execute("analyze_file_static", {"path": str(tmp_path / "secret.txt")})
    assert not outside.ok


def test_analyze_file_static_is_read_only(tmp_path):
    """Triaging a sample must never execute or modify it."""
    samples = tmp_path / "s"
    samples.mkdir()
    f = samples / "m.exe"
    original = _pe_with(b"CreateProcess\x00")
    f.write_bytes(original)
    jv = _build(tmp_path, {"permissions": {"allowed_roots": [str(samples)]}})
    before = f.stat().st_mtime_ns
    jv.executor.execute("analyze_file_static", {"path": str(f)})
    assert f.read_bytes() == original            # unchanged
    assert f.stat().st_mtime_ns == before        # not rewritten


# --------------------------------------------------------------- tool registration
def test_hermes_tools_registered_with_expected_risk(tmp_path):
    jv = _build(tmp_path)
    reg = jv.registry
    assert reg.get("list_agents").risk.name == "SAFE"
    for n in ("ask_agent", "hermes", "delegate_to"):
        assert reg.get(n).risk.name == "LOW"
        assert reg.get(n).taints is True        # a specialist's relayed answer is fenced untrusted
    afs = reg.get("analyze_file_static")
    assert afs.risk.name == "SAFE" and afs.taints is True
    from cyberiant.tools.context import SECURITY_ENTRY
    assert {"hermes", "ask_agent", "list_agents"} <= SECURITY_ENTRY


# --------------------------------------------------------------- power modes
def test_power_modes(tmp_path):
    from cyberiant.config import POWER_MODES, _set_toml_scalar, apply_power_mode, current_power_mode
    cfg = Config({}, home=tmp_path)
    cfg.path = tmp_path / "config.toml"
    assert current_power_mode(cfg) == "careful"          # default auto_approve="low"
    apply_power_mode(cfg, "balanced")
    assert cfg.get("permissions.auto_approve") == "medium"
    assert current_power_mode(cfg) == "balanced"
    # persisted and re-readable
    reloaded = Config.load(cfg.path)
    assert reloaded.get("permissions.auto_approve") == "medium"
    with pytest.raises(Exception):
        apply_power_mode(cfg, "yolo")
    assert set(POWER_MODES) == {"safe", "careful", "balanced"}


def test_set_toml_scalar_preserves_comments_and_siblings():
    from cyberiant.config import _set_toml_scalar
    src = ('[llm]\nmodel = "m"\n\n[permissions]\n'
           'auto_approve = "low"   # keep me\nallowed_roots = ["~"]\n')
    out = _set_toml_scalar(src, "permissions", "auto_approve", "medium")
    assert 'auto_approve = "medium"' in out and "# keep me" in out
    assert 'model = "m"' in out and 'allowed_roots = ["~"]' in out
    # inserts the section when missing
    out2 = _set_toml_scalar('[llm]\nmodel = "m"\n', "permissions", "auto_approve", "safe")
    assert "[permissions]" in out2 and 'auto_approve = "safe"' in out2


def test_set_toml_scalar_escapes_and_rejects_unsafe_values():
    """The helper must not corrupt a config or inject a line if ever reused with a hostile value."""
    from cyberiant.config import ConfigError, _set_toml_scalar
    src = '[s]\nk = "x"\n'
    out = _set_toml_scalar(src, "s", "k", 'a"b\\c')      # quote + backslash are escaped, not raw
    assert 'k = "a\\"b\\\\c"' in out
    import tomllib
    assert tomllib.loads(out)["s"]["k"] == 'a"b\\c'       # round-trips to the exact value
    with pytest.raises(ConfigError):                      # control chars / newlines refused
        _set_toml_scalar(src, "s", "k", "line1\ninjected = true")


def test_balanced_mode_still_asks_for_high_risk(tmp_path):
    """Balanced auto-approves MEDIUM but HIGH-risk tools must still require approval."""
    from cyberiant.permissions import PermissionPolicy
    from cyberiant.tools.registry import REGISTRY, load_builtin_tools
    load_builtin_tools()
    pol = PermissionPolicy(auto_approve="medium")
    high = REGISTRY.get("run_command")      # HIGH risk
    medium = REGISTRY.get("write_file")     # MEDIUM risk
    assert pol.decide(high, {"command": "x"})[0] == "ask"
    assert pol.decide(medium, {"path": "a", "content": "b"})[0] == "allow"
