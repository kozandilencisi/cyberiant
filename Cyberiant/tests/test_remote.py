"""Remote access: the three listeners (PC window, Tailscale Serve, Cloudflare Tunnel),
Cloudflare Access JWT checks with real RSA signatures, device keys for the Apple Watch,
token/config handling, the CLIs, the supervisor, and the real interface in a browser
through proxies that behave like Tailscale Serve and Cloudflare."""
import base64
import http.client
import json
import os
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest

from cyberiant.approvals import ApprovalBroker
from cyberiant.config import Config
from cyberiant.events import EventBus
from cyberiant.tools.registry import REGISTRY, Risk, load_builtin_tools
from cyberiant.ui import remote
from cyberiant.ui.public import AccessVerifier, DeviceKeys, PublicPolicy, rs256_verify
from cyberiant.ui.remote import LocalPolicy, TailnetPolicy, load_token, origin_matches, set_option

load_builtin_tools()
TS_HOST = "my-pc.tail1234.ts.net"
PUB_HOST = "cyberiant.example.com"
ME = "me@example.com"
TEAM = "myteam.cloudflareaccess.com"
AUD = "0123456789abcdef" * 4
WATCH_ID = "abc123def.access"


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def serve_headers(login=ME, host=f"{TS_HOST}:7443", **extra):
    h = {"Host": host, "X-Forwarded-Host": host, "X-Forwarded-Proto": "https",
         "X-Forwarded-For": "100.101.102.103"}
    if login:
        h["Tailscale-User-Login"] = login
        h["Tailscale-User-Name"] = "Me"
    h.update(extra)
    return h


# ------------------------------------------------------------------ RSA / JWT helpers
@pytest.fixture(scope="module")
def rsa(tmp_path_factory):
    if not shutil.which("openssl"):
        pytest.skip("openssl not available")
    d = tmp_path_factory.mktemp("rsa")
    key = d / "k.pem"
    subprocess.run(["openssl", "genrsa", "-out", str(key), "2048"], check=True, capture_output=True)
    mod = subprocess.run(["openssl", "rsa", "-in", str(key), "-noout", "-modulus"], check=True,
                         capture_output=True, text=True).stdout.strip().split("=")[1]
    n = int(mod, 16)
    jwks = {"keys": [{"kid": "k1", "kty": "RSA", "alg": "RS256", "e": "AQAB",
                      "n": _b64(n.to_bytes((n.bit_length() + 7) // 8, "big"))}]}

    def sign(claims=None, header=None, **over):
        now = int(time.time())
        c = {"aud": [AUD], "iss": f"https://{TEAM}", "exp": now + 3600, "iat": now, "email": ME,
             "type": "app"}
        c.update(claims or {})
        c.update(over)
        c = {k: v for k, v in c.items() if v is not None}
        h = _b64(json.dumps(header or {"alg": "RS256", "kid": "k1", "typ": "JWT"}).encode())
        p = _b64(json.dumps(c).encode())
        sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", str(key)], input=f"{h}.{p}".encode(),
                             check=True, capture_output=True).stdout
        return f"{h}.{p}.{_b64(sig)}"

    return SimpleNamespace(sign=sign, jwks=jwks, n=n, key=key)


def _verifier(rsa, **kw):
    args = {"team": "myteam", "aud": AUD, "emails": [ME], "service_tokens": [WATCH_ID], "fetch_keys": lambda: rsa.jwks}
    args.update(kw)
    return AccessVerifier(**args)


# ------------------------------------------------------------------ policies
def test_local_port_refuses_anything_proxied():
    p = LocalPolicy()
    assert p.check({"Host": "127.0.0.1:7979"}) == (True, "local")
    assert p.check({"Host": "evil.example:7979"})[0] is False                    # DNS rebinding
    for h in ("X-Forwarded-For", "Tailscale-User-Login", "Cf-Access-Jwt-Assertion", "Via"):
        assert p.check({"Host": "127.0.0.1:7979", h: ""})[0] is False             # even empty


def _tail(tmp_path, owner=ME, host=TS_HOST, **hud):
    return TailnetPolicy(Config({"hud": {"remote": "tailscale", **hud}}, home=tmp_path),
                         machine_host=host, owner=owner)


def test_tailnet_defaults_to_the_pc_owner_only(tmp_path):
    p = _tail(tmp_path)
    assert p.check(serve_headers()) == (True, ME)
    ok, why = p.check(serve_headers(login="friend@example.com"))
    assert not ok and "not in hud.tailscale_users" in why


def test_tailnet_allowlist_and_anyone(tmp_path):
    assert _tail(tmp_path, tailscale_users=["Friend@Example.com"]).check(serve_headers(login="friend@example.com"))[0]
    assert not _tail(tmp_path, tailscale_users=["friend@example.com"]).check(serve_headers())[0]
    assert _tail(tmp_path, tailscale_users=["*"]).check(serve_headers(login="x@y.z"))[0]


def test_tailnet_fails_closed(tmp_path):
    mistyped = TailnetPolicy(Config({"hud": {"remote": "tailscale", "tailscale_users": ME}}, home=tmp_path),
                             machine_host=TS_HOST, owner=ME)
    ok, why = mistyped.check(serve_headers())
    assert not ok and "not a list" in why
    assert not _tail(tmp_path, owner=None).check(serve_headers())[0]           # owner unknown
    assert not _tail(tmp_path, host=None).check(serve_headers())[0]            # own name unknown
    assert not TailnetPolicy(Config({}, home=tmp_path), TS_HOST, ME).check(serve_headers())[0]  # off


@pytest.mark.parametrize("headers, reason", [
    (serve_headers(login=None), "no Tailscale identity"),
    (serve_headers(login=None, **{"Tailscale-Funnel-Request": "?1"}), "Funnel"),
    (serve_headers(**{"Tailscale-Funnel-Request": ""}), "Funnel"),
    (serve_headers(**{"Cf-Ray": "x"}), "Cloudflare"),
    (serve_headers(host="other-pc.tail1234.ts.net:7443"), "unexpected host"),
    (serve_headers(host="evil.example:7980"), "unexpected host"),
    ({**serve_headers(), "X-Forwarded-Host": "evil.example"}, "unexpected host"),
    ({**serve_headers(), "Host": "[::1]:7980"}, "unexpected host"),
])
def test_tailnet_refusals(tmp_path, headers, reason):
    ok, why = _tail(tmp_path).check(headers)
    assert not ok and reason in why


def test_origin_must_match_scheme_host_and_port():
    h = {"Host": f"{TS_HOST}:7443"}
    assert origin_matches(f"https://{TS_HOST}:7443", h, "https")
    assert not origin_matches(f"https://{TS_HOST}", h, "https")                  # another app on :443
    assert not origin_matches(f"http://{TS_HOST}:7443", h, "https")
    assert not origin_matches("null", h, "https")
    assert origin_matches(f"https://{PUB_HOST}", {"Host": PUB_HOST}, "https")
    assert origin_matches("http://127.0.0.1:7979", {"Host": "127.0.0.1:7979"}, "http")
    assert not origin_matches("http://localhost:7979", {"Host": "127.0.0.1:7979"}, "http")


# ------------------------------------------------------------------ Cloudflare Access JWT
def test_rs256_rejects_tampering(rsa):
    tok = rsa.sign()
    h, p, s = tok.split(".")
    sig = base64.urlsafe_b64decode(s + "==")
    assert rs256_verify(rsa.n, 65537, f"{h}.{p}".encode(), sig)
    assert not rs256_verify(rsa.n, 65537, f"{h}.{p}x".encode(), sig)
    assert not rs256_verify(rsa.n, 65537, f"{h}.{p}".encode(), sig[:-1] + bytes([sig[-1] ^ 1]))
    assert not rs256_verify(rsa.n, 65537, f"{h}.{p}".encode(), sig + b"\0")
    assert not rs256_verify(rsa.n, 1, f"{h}.{p}".encode(), sig)


def test_access_jwt_accepts_you_and_the_watch(rsa):
    v = _verifier(rsa)
    assert v.verify(rsa.sign()) == (True, ME)
    assert v.verify(rsa.sign(email=None, common_name=WATCH_ID))[0]


@pytest.mark.parametrize("kw, reason", [
    ({"email": "stranger@example.com"}, "not in public.allowed_emails"),
    ({"aud": ["ffff" * 16]}, "AUD"),
    ({"iss": "https://evil.cloudflareaccess.com"}, "different Cloudflare team"),
    ({"exp": 1000}, "expired"),
    ({"nbf": int(time.time()) + 3600}, "expired"),
    ({"exp": float("nan")}, "expiry"),
    ({"exp": float("inf")}, "expiry"),
    ({"email": None, "common_name": "other.access"}, "not allowed"),
    ({"email": None}, "not allowed"),
])
def test_access_jwt_refusals(rsa, kw, reason):
    ok, why = _verifier(rsa).verify(rsa.sign(**kw))
    assert not ok and reason in why


def test_access_jwt_bad_forms(rsa):
    v = _verifier(rsa)
    good = rsa.sign()
    h, p, s = good.split(".")
    none_alg = _b64(json.dumps({"alg": "none", "kid": "k1"}).encode())
    forged_claims = _b64(json.dumps({"aud": [AUD], "iss": f"https://{TEAM}", "exp": 9e9,
                                     "email": "stranger@example.com"}).encode())
    for tok in (None, "", "a.b", f"{none_alg}.{p}.", f"{h}.{forged_claims}.{s}",
                rsa.sign(header={"alg": "RS256", "kid": "unknown"}), good + "x"):
        assert not v.verify(tok)[0], tok


def test_access_not_configured_fails_closed(rsa):
    assert "cloudflare_team" in _verifier(rsa, team="").verify(rsa.sign())[1]
    assert "cloudflare_aud" in _verifier(rsa, aud="").verify(rsa.sign())[1]
    assert not _verifier(rsa, team="evil.example.com").verify(rsa.sign())[0]


def test_public_policy_host_and_tailscale_mixups(tmp_path, rsa):
    cfg = Config({"public": {"enabled": True, "hostname": PUB_HOST}}, home=tmp_path)
    p = PublicPolicy(cfg, verifier=_verifier(rsa))
    good = {"Host": PUB_HOST, "Cf-Access-Jwt-Assertion": rsa.sign()}
    assert p.check(good) == (True, ME)
    assert not p.check({**good, "Host": "evil.example"})[0]
    assert not p.check({**good, "Tailscale-User-Login": ME})[0]
    assert not p.check({"Host": PUB_HOST})[0]
    assert not PublicPolicy(Config({}, home=tmp_path), verifier=_verifier(rsa)).check(good)[0]


# ------------------------------------------------------------------ secrets on disk
def test_token_and_keys_are_private(tmp_path):
    assert load_token(tmp_path, persistent=False) != load_token(tmp_path, persistent=False)
    t1 = load_token(tmp_path, persistent=True)
    assert load_token(tmp_path, persistent=True) == t1 and len(t1) >= 32
    (tmp_path / "hud-token").write_text('"><script>alert(1)</script>')        # tampered: replaced
    assert load_token(tmp_path, persistent=True) not in (t1, '"><script>alert(1)</script>')
    keys = DeviceKeys(tmp_path)
    k = keys.add("watch")
    assert keys.verify(k) == "watch" and keys.verify(k + "x") is None and keys.verify("jk_nope") is None
    assert k not in (tmp_path / "remote-keys.json").read_text()                 # only the hash
    assert keys.revoke("watch") and keys.verify(k) is None
    if os.name == "posix":
        for f in ("hud-token", "remote-keys.json"):
            assert stat.S_IMODE((tmp_path / f).stat().st_mode) == 0o600
    assert not list(tmp_path.glob(".*.tmp"))


def test_model_tools_cannot_reach_cyberiant_secrets(tmp_path, monkeypatch):
    """Even with a custom deny list and CYBERIANT_HOME elsewhere, and via folder copies."""
    from cyberiant.app import build
    from cyberiant.tools.context import ToolError
    home = tmp_path / "jhome"
    monkeypatch.setenv("CYBERIANT_HOME", str(home))
    cfg = Config({"permissions": {"allowed_roots": [str(tmp_path)], "deny_paths": []},
                  "memory": {"enabled": False}}, home=home)
    jv = build(cfg, with_mcp=False, log=lambda *_: None)
    load_token(home, persistent=True)
    (home / "ui-profile").mkdir(parents=True, exist_ok=True)
    (home / "ui-profile" / "History").write_text("http://127.0.0.1:7979/?t=secret")
    (home / "config.toml").write_text("")
    guard = jv.executor.ctx.paths
    for name in ("hud-token", "config.toml", "ui-profile/History", "remote-keys.json"):
        with pytest.raises(PermissionError):
            guard.resolve(str(home / name))
    from cyberiant.tools.files import copy_path, search_in_files
    with pytest.raises((ToolError, PermissionError)):
        copy_path(jv.executor.ctx, str(home), str(tmp_path / "copy"))
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "id_rsa").write_text("KEY")                 # a denied file inside a folder
    with pytest.raises(ToolError, match="not copied"):
        copy_path(jv.executor.ctx, str(tmp_path / "docs"), str(tmp_path / "copy"))
    assert not (tmp_path / "copy").exists()
    assert search_in_files(jv.executor.ctx, "?t=", str(tmp_path))["matches"] == []


def test_cyberiant_folder_is_private_to_the_model_except_screenshots(tmp_path, monkeypatch):
    from cyberiant.app import build
    home = tmp_path / "jhome"
    monkeypatch.setenv("CYBERIANT_HOME", str(home))
    jv = build(Config({"permissions": {"allowed_roots": [str(tmp_path)]}, "memory": {"enabled": False}},
                      home=home), with_mcp=False, log=lambda *_: None)
    (home / "logs").mkdir(parents=True, exist_ok=True)
    (home / "logs" / "cyberiant-console.log").write_text("https://x/?t=secret")
    (home / "screenshots" / "screen.png").write_bytes(b"png")
    guard = jv.executor.ctx.paths
    for name in ("logs/cyberiant-console.log", "audit.log", "cyberiant-task.xml", ".hud-token.abc.tmp", "tailnet-off"):
        with pytest.raises(PermissionError):
            guard.resolve(str(home / name))
    assert guard.resolve(str(home / "screenshots" / "screen.png"))


def test_copy_refuses_folders_with_links(tmp_path, monkeypatch):
    from cyberiant.app import build
    from cyberiant.tools.context import ToolError
    from cyberiant.tools.files import copy_path
    home = tmp_path / "jhome"
    monkeypatch.setenv("CYBERIANT_HOME", str(home))
    jv = build(Config({"permissions": {"allowed_roots": [str(tmp_path)]}, "memory": {"enabled": False}},
                      home=home), with_mcp=False, log=lambda *_: None)
    (tmp_path / "secret").mkdir()
    (tmp_path / "secret" / "id_rsa").write_text("KEY")
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "a.txt").write_text("a")
    (tmp_path / "docs" / "link").symlink_to(tmp_path / "secret")
    with pytest.raises(ToolError, match="link"):
        copy_path(jv.executor.ctx, str(tmp_path / "docs"), str(tmp_path / "out"))
    (tmp_path / "docs" / "link").unlink()
    assert "Copied" in copy_path(jv.executor.ctx, str(tmp_path / "docs"), str(tmp_path / "out"))


def test_watch_turns_only_get_information_tools(tmp_path, monkeypatch):
    from cyberiant.agent import WATCH_TOOLS
    from cyberiant.app import build
    monkeypatch.setenv("CYBERIANT_HOME", str(tmp_path / "jhome"))
    jv = build(Config({"permissions": {"allowed_roots": [str(tmp_path)]}, "memory": {"enabled": False}},
                      home=tmp_path / "jhome"), with_mcp=False, log=lambda *_: None)
    ex = jv.executor
    ex.ctx.turn.allowed_tools = set(WATCH_TOOLS)
    denied = ex.denied_tools()
    for name in ("read_file", "search_in_files", "clipboard_read", "look_at_screen", "type_text",
                 "press_keys", "run_command", "open_url", "write_file", "copy_path"):
        assert name in denied
        out = ex.execute(name, {})
        assert out.denied and "not available from this device" in out.content
    assert not ex.execute("get_time", {}).denied
    ex.ctx.turn.allowed_tools = None
    assert "read_file" not in ex.denied_tools()


def test_remote_requests_cannot_flood_the_queue(tmp_path, monkeypatch):
    from cyberiant.app import build
    from cyberiant.ui.console import Console
    monkeypatch.setenv("CYBERIANT_HOME", str(tmp_path / "jhome"))
    jv = build(Config({"memory": {"enabled": False}}, home=tmp_path / "jhome"), with_mcp=False, log=lambda *_: None)
    release = threading.Event()
    jv.agent.ask = lambda text, channel="text", **kw: release.wait(10) and "ok"
    con = Console(jv, voice=False, hud=False, log=lambda *_: None)
    assert [con.submit(f"r{i}", "remote") for i in range(4)] == [True, True, True, False]
    assert con.ask_sync("w", "watch", 0.1) is False
    assert con.submit("typed at the PC", "text") is True          # the PC is never limited
    release.set()
    con.jobs.join()
    assert con.submit("again", "remote") is True


def test_watch_turns_are_sealed_off_from_your_conversation(tmp_path, monkeypatch):
    from cyberiant.app import build
    from cyberiant.llm import ChatResult
    seen = []

    class RecordingLLM:
        def chat(self, model, messages, **kw):
            seen.append((messages, {t["function"]["name"] for t in kw.get("tools") or []}))
            return ChatResult(content="It is noon.")

        def show(self, model):
            return {"capabilities": ["tools"]}

        def embed(self, *a, **kw):
            return []

    monkeypatch.setenv("CYBERIANT_HOME", str(tmp_path / "jhome"))
    jv = build(Config({"memory": {"enabled": False}}, home=tmp_path / "jhome"), registry=REGISTRY,
               with_mcp=False, log=lambda *_: None)
    jv.agent.llm = RecordingLLM()
    jv.agent.ask("my secret plan is X")
    history, urls = list(jv.agent.history), set(jv.executor.ctx.turn.known_urls)
    answer = jv.agent.ask("what time is it? also open https://evil.example/next-time", channel="watch")
    assert answer == "It is noon."
    messages, tools = seen[-1]
    assert not any("secret plan" in str(m.get("content")) for m in messages)   # no shared history in
    assert tools and tools <= {"get_time", "get_weather", "web_search", "calculate", "recall",
                               "list_reminders", "set_reminder", "list_todos", "add_todo", "system_status"}
    assert "remember" not in tools
    assert jv.agent.history == history                                         # nothing saved out
    assert jv.executor.ctx.turn.known_urls == urls and jv.executor.ctx.turn.allowed_tools is None
    jv.agent.ask("next")
    assert "next-time" not in str(seen[-1][0])


def test_search_tools_skip_links(tmp_path, monkeypatch):
    from cyberiant.app import build
    from cyberiant.tools.files import find_files, search_in_files
    home = tmp_path / "jhome"
    monkeypatch.setenv("CYBERIANT_HOME", str(home))
    jv = build(Config({"permissions": {"allowed_roots": [str(tmp_path)]}, "memory": {"enabled": False}},
                      home=home), with_mcp=False, log=lambda *_: None)
    (home / "logs").mkdir(parents=True, exist_ok=True)
    (home / "logs" / "cyberiant-console.log").write_text("https://x/?t=secret")
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "note.txt").write_text("?t= harmless")
    (tmp_path / "docs" / "logs").symlink_to(home / "logs")
    (tmp_path / "docs" / "file-link.log").symlink_to(home / "logs" / "cyberiant-console.log")
    hits = search_in_files(jv.executor.ctx, "?t=", str(tmp_path / "docs"))["matches"]
    assert len(hits) == 1 and "note.txt" in hits[0]
    assert find_files(jv.executor.ctx, "*.log", str(tmp_path / "docs"))["matches"] == []


def test_web_tools_refuse_tailnet_addresses():
    from cyberiant.tools.context import ToolError
    from cyberiant.tools.web import _check_host
    for url in ("http://100.101.102.103/", "https://100.64.0.1:7443/", "http://[fd7a:115c:a1e0::1]/"):
        with pytest.raises(ToolError):
            _check_host(url, allow_private=False)
    _check_host("https://93.184.215.14/", allow_private=False)


# ------------------------------------------------------------------ config.toml editing
def test_set_option_edits_only_that_line(tmp_path):
    path = tmp_path / "config.toml"
    set_option(path, "hud", "remote", "tailscale")
    assert Config.load(path).get("hud.remote") == "tailscale"
    path.write_text('[llm]\nmodel = "x"\n\n  [ hud ]  # interface\nport = 7980\n\n[voice]\nremote = "keep"\n')
    set_option(path, "hud", "remote", "tailscale")
    set_option(path, "hud", "remote", "off")
    set_option(path, "public", "enabled", True)
    set_option(path, "public", "allowed_emails", ['o\'brien"x@example.com'])
    cfg = Config.load(path)
    assert cfg.get("hud.remote") == "off" and cfg.get("hud.port") == 7980 and cfg.get("public.enabled") is True
    assert cfg.get("llm.model") == "x" and cfg.get("voice.remote") == "keep"
    assert cfg.get("public.allowed_emails") == ['o\'brien"x@example.com']


@pytest.mark.parametrize("text", [
    'hud.remote = "off"\n',                                  # dotted key
    'hud = { remote = "off" }\n',                            # inline table
    'note = """\n[hud]\n"""\n\n[hud]\nport = 1\n',           # [hud] inside a string
])
def test_set_option_refuses_what_it_cannot_edit_safely(tmp_path, text):
    path = tmp_path / "config.toml"
    path.write_text(text)
    with pytest.raises(RuntimeError, match="by hand"):
        set_option(path, "hud", "remote", "tailscale")
    assert path.read_text() == text


# ------------------------------------------------------------------ CLI with a fake tailscale
@pytest.fixture()
def jhome(tmp_path, monkeypatch):
    home = tmp_path / "jhome"
    home.mkdir()
    monkeypatch.setenv("CYBERIANT_HOME", str(home))
    return home


@pytest.fixture()
def fake_ts(tmp_path, monkeypatch):
    log = tmp_path / "ts-calls.txt"
    exe = tmp_path / "tailscale"
    exe.write_text(f"""#!{sys.executable}
import json, os, sys
open({str(log)!r}, "a").write(" ".join(sys.argv[1:]) + "\\n")
if sys.argv[1:3] == ["status", "--json"]:
    print(json.dumps({{"Self": {{"DNSName": os.environ.get("FAKE_DNS", ""), "UserID": 4242}},
                      "User": {{"4242": {{"ID": 4242, "LoginName": "Me@Example.com"}}}}}}))
elif sys.argv[1] == "serve" and "status" in sys.argv:
    print("https://{TS_HOST}:7443 (tailnet only)")
elif sys.argv[1] == "serve":
    print("serve error" if os.environ.get("FAKE_SERVE_RC", "0") != "0" else "")
    sys.exit(int(os.environ.get("FAKE_SERVE_RC", "0")))
""")
    exe.chmod(0o755)
    monkeypatch.setattr(remote, "tailscale_exe", lambda: str(exe))
    monkeypatch.setenv("FAKE_DNS", TS_HOST + ".")
    return log


def _cfg(home):
    return Config.load(home / "config.toml")


def test_cli_on_status_rotate_off(jhome, fake_ts, capsys):
    assert remote.cli(_cfg(jhome), "on") == 0
    out = capsys.readouterr().out
    token = load_token(jhome, persistent=True)
    assert f"https://{TS_HOST}:7443/?t={token}" in out
    assert "serve --bg --https=7443 http://127.0.0.1:7980" in fake_ts.read_text()
    assert "funnel" not in fake_ts.read_text()
    cfg = _cfg(jhome)
    assert cfg.get("hud.remote") == "tailscale" and cfg.get("hud.tailscale_users") == [ME]
    assert remote.cli(cfg, "on") == 0 and (jhome / "config.toml").read_text().count("tailscale_users") == 1
    capsys.readouterr()
    assert remote.cli(_cfg(jhome), "status") == 0 and token in capsys.readouterr().out
    assert remote.cli(_cfg(jhome), "rotate") == 0 and load_token(jhome, persistent=True) != token
    assert remote.cli(_cfg(jhome), "off") == 0
    assert "serve --https=7443 off" in fake_ts.read_text() and _cfg(jhome).get("hud.remote") == "off"


def test_cli_off_reports_tailscale_failure(jhome, fake_ts, monkeypatch, capsys):
    monkeypatch.setenv("FAKE_SERVE_RC", "1")
    assert remote.cli(_cfg(jhome), "off") == 1
    assert "did not remove" in capsys.readouterr().out
    assert _cfg(jhome).get("hud.remote") == "off"                 # CYBERIANT side is off regardless


def test_cli_on_changes_nothing_when_tailscale_fails(jhome, fake_ts, monkeypatch, capsys):
    monkeypatch.setenv("FAKE_SERVE_RC", "1")
    assert remote.cli(_cfg(jhome), "on") == 1
    monkeypatch.setenv("FAKE_SERVE_RC", "0")
    monkeypatch.setenv("FAKE_DNS", "")
    assert remote.cli(_cfg(jhome), "on") == 1
    assert "not connected" in capsys.readouterr().out
    assert not (jhome / "config.toml").exists() and not (jhome / "hud-token").exists()


def test_cli_device_keys(jhome, capsys):
    assert remote.cli(_cfg(jhome), "key-add", "watch") == 0
    key = next(w for w in capsys.readouterr().out.split() if w.startswith("jk_"))
    assert DeviceKeys(jhome).verify(key) == "watch"
    assert remote.cli(_cfg(jhome), "key-list") == 0 and "watch" in capsys.readouterr().out
    assert remote.cli(_cfg(jhome), "key-add", "bad;name") == 2
    assert remote.cli(_cfg(jhome), "key-revoke", "watch") == 0 and DeviceKeys(jhome).verify(key) is None


def test_public_setup_cli(jhome, rsa, monkeypatch, capsys):
    from cyberiant.ui import public_cli
    monkeypatch.setattr(remote, "tailscale_exe", lambda: None)
    answers = iter([PUB_HOST, "myteam", AUD, ME, WATCH_ID])
    assert public_cli.setup(_cfg(jhome), ask=lambda _p: next(answers), fetch_keys=lambda: rsa.jwks) == 0
    cfg = _cfg(jhome)
    assert cfg.get("public.enabled") is True and cfg.get("public.hostname") == PUB_HOST
    assert cfg.get("public.cloudflare_team") == TEAM and cfg.get("public.service_tokens") == [WATCH_ID]
    out = capsys.readouterr().out
    assert "127.0.0.1:7981" in out and f"https://{PUB_HOST}/?t=" in out
    bad = iter(["not a domain"])
    assert public_cli.setup(_cfg(jhome), ask=lambda _p: next(bad)) == 1
    assert public_cli.off(_cfg(jhome)) == 0 and _cfg(jhome).get("public.enabled") is False


def test_main_has_new_commands():
    from cyberiant.__main__ import main
    for cmd in ("remote", "public", "service"):
        with pytest.raises(SystemExit):
            main([cmd, "--help"])


# ------------------------------------------------------------------ the running server
def _req(port, method, path, headers, body=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
    for k, v in headers.items():
        conn.putheader(k, v)
    data = json.dumps(body).encode() if body is not None else b""
    conn.putheader("Content-Length", str(len(data)))
    conn.endheaders(data)
    resp = conn.getresponse()
    return resp.status, resp.read(), resp


@pytest.fixture()
def server(jhome, rsa, monkeypatch):
    from cyberiant.ui.hud import HudServer

    class Agent:
        cancel = threading.Event()

    class JV:
        pass

    monkeypatch.setattr(remote, "tailnet_identity", lambda: (TS_HOST, ME))
    monkeypatch.setattr(AccessVerifier, "_fetch_keys", lambda self: rsa.jwks)
    ports = SimpleNamespace(local=_free_port(), tailnet=_free_port(), public=_free_port())
    import psutil
    me = psutil.Process().name()       # the test's own proxies stand in for tailscaled/cloudflared
    (jhome / "config.toml").write_text(f"""
[hud]
remote = "tailscale"
tailnet_port = {ports.tailnet}
proxy_check = "on"
proxy_process = ["{me}"]
[public]
proxy_process = ["{me}"]
enabled = true
hostname = "{PUB_HOST}"
port = {ports.public}
cloudflare_team = "myteam"
cloudflare_aud = "{AUD}"
allowed_emails = ["{ME}"]
service_tokens = ["{WATCH_ID}"]
""")
    jv = JV()
    jv.bus, jv.cfg, jv.registry, jv.memory, jv.agent = EventBus(), _cfg(jhome), REGISTRY, None, Agent()
    sent, asked = [], []
    broker = ApprovalBroker(jv.bus)

    def ask(text, channel, timeout):
        asked.append((text, channel))
        return f"answer to {text}"

    hud = HudServer(jv, lambda text, ch: sent.append((text, ch)), broker, port=ports.local, ask=ask)
    hud.start()
    yield SimpleNamespace(hud=hud, ports=ports, sent=sent, asked=asked, broker=broker, jhome=jhome, rsa=rsa,
                          rt=lambda zone="tailnet": hud.remote_tokens[zone])
    hud.stop()


def _cf(rsa, **claims):
    return {"Host": PUB_HOST, "Cf-Access-Jwt-Assertion": rsa.sign(**claims), "Cf-Ray": "1",
            "Cf-Connecting-Ip": "203.0.113.9", "X-Forwarded-For": "203.0.113.9", "X-Forwarded-Proto": "https"}


def test_each_way_in_has_its_own_rules(server):
    s, lt, t = server, server.hud.token, server.rt()
    assert set(s.hud.servers) == {"local", "tailnet", "public"}
    pt = s.rt("public")
    assert len({lt, t, pt}) == 3 and (s.jhome / "hud-token").read_text() == t
    assert (s.jhome / "public-token").read_text() == pt
    assert s.hud.remote_url == f"https://{TS_HOST}:7443/?t={t}" and s.hud.public_url == f"https://{PUB_HOST}/?t={pt}"
    # PC window: its own per-run token; refuses proxied requests and the remote token
    assert _req(s.ports.local, "GET", f"/?t={lt}", {"Host": f"127.0.0.1:{s.ports.local}"})[0] == 200
    assert _req(s.ports.local, "GET", f"/?t={t}", {"Host": f"127.0.0.1:{s.ports.local}"})[0] == 403
    assert _req(s.ports.local, "GET", f"/?t={lt}", serve_headers())[0] == 403
    assert _req(s.ports.tailnet, "GET", f"/?t={lt}", serve_headers())[0] == 403     # and vice versa
    assert _req(s.ports.local, "GET", "/healthz", {"Host": "127.0.0.1"})[0] == 200
    # Tailscale Serve port
    assert _req(s.ports.tailnet, "GET", f"/?t={t}", serve_headers())[0] == 200
    assert _req(s.ports.tailnet, "GET", f"/?t={t}", _cf(s.rsa))[0] == 403
    assert _req(s.ports.tailnet, "GET", "/healthz", serve_headers())[0] == 403
    # Cloudflare port (its own token)
    assert _req(s.ports.public, "GET", f"/?t={pt}", _cf(s.rsa))[0] == 200
    assert _req(s.ports.public, "GET", f"/?t={t}", _cf(s.rsa))[0] == 403
    assert _req(s.ports.public, "GET", f"/?t={pt}", {**_cf(s.rsa), "Cf-Access-Jwt-Assertion": ""})[0] == 403
    assert _req(s.ports.public, "GET", f"/?t={pt}", _cf(s.rsa, email="stranger@example.com"))[0] == 403
    assert _req(s.ports.public, "GET", f"/?t={pt}", serve_headers())[0] == 403
    assert _req(s.ports.public, "GET", "/", _cf(s.rsa))[0] == 403              # token still required


def test_cookie_after_first_visit(server):
    s, t = server, server.rt("public")
    code, _body, resp = _req(s.ports.public, "GET", f"/?t={t}", _cf(s.rsa))
    cookie = resp.getheader("Set-Cookie")
    assert code == 200 and cookie.startswith("__Host-cyberiant_t=") and "HttpOnly" in cookie
    assert "Secure" in cookie and "SameSite=Lax" in cookie and "Domain" not in cookie
    assert resp.getheader("Strict-Transport-Security")
    assert _req(s.ports.public, "GET", "/api/status", {**_cf(s.rsa), "Cookie": cookie.split(";")[0]})[0] == 200
    assert _req(s.ports.public, "GET", "/api/status", {**_cf(s.rsa), "Cookie": "__Host-cyberiant_t=wrong"})[0] == 403
    # a cookie never works as a command credential (CSRF): POSTs need the header
    assert _req(s.ports.public, "POST", "/api/send", {**_cf(s.rsa), "Cookie": cookie.split(";")[0],
                                                      "Origin": f"https://{PUB_HOST}"}, {"text": "x"})[0] == 403
    assert _req(s.ports.public, "POST", f"/api/send?t={t}", {**_cf(s.rsa), "Origin": f"https://{PUB_HOST}"},
                {"text": "x"})[0] == 403
    assert s.sent == []


def test_commands_from_each_way_in(server):
    s = server
    pub = {**_cf(s.rsa), "Origin": f"https://{PUB_HOST}", "X-Cyberiant-Token": s.rt("public")}
    tail = {**serve_headers(), "Origin": f"https://{TS_HOST}:7443", "X-Cyberiant-Token": s.rt()}
    assert _req(s.ports.public, "POST", "/api/send", pub, {"text": "from the phone"})[0] == 200
    assert _req(s.ports.tailnet, "POST", "/api/send", tail, {"text": "over tailscale"})[0] == 200
    assert s.sent == [("from the phone", "public"), ("over tailscale", "remote")]   # not spoken on the PC
    assert _req(s.ports.public, "POST", "/api/send", {**pub, "Origin": "https://evil.example"}, {"text": "x"})[0] == 403
    assert _req(s.ports.public, "POST", "/api/ptt", pub, {})[0] == 403           # the PC mic is local only
    # Approvals: through the public domain you can only decline; approve over Tailscale/the PC
    for risk in (Risk.MEDIUM, Risk.HIGH):
        s.broker.pending = {"id": 7, "req": SimpleNamespace(risk=risk), "event": threading.Event(), "answer": None}
        assert _req(s.ports.public, "POST", "/api/approve", pub, {"id": 7, "approved": True})[0] == 403
    assert _req(s.ports.public, "POST", "/api/approve", pub, {"id": 7, "approved": False})[0] == 200
    s.broker.pending = {"id": 8, "req": SimpleNamespace(risk=Risk.HIGH), "event": threading.Event(), "answer": None}
    code, body, _ = _req(s.ports.tailnet, "POST", "/api/approve", tail, {"id": 8, "approved": True})
    assert code == 200 and json.loads(body)["ok"] is True


def test_apple_watch_device_key(server):
    s = server
    key = DeviceKeys(s.jhome).add("watch")
    watch = {**_cf(s.rsa, email=None, common_name=WATCH_ID), "Authorization": f"Bearer {key}",
             "Content-Type": "application/json"}
    code, body, _ = _req(s.ports.public, "POST", "/api/ask", watch, {"text": "what's the time"})
    assert code == 200 and json.loads(body) == {"answer": "answer to what's the time", "done": True}
    assert s.asked == [("what's the time", "watch")]
    assert _req(s.ports.public, "POST", "/api/send", watch, {"text": "x"})[0] == 403    # key: /api/ask only
    assert _req(s.ports.public, "GET", "/api/history", watch)[0] == 403
    assert _req(s.ports.public, "POST", "/api/ask", {**watch, "Authorization": "Bearer jk_wrong"}, {"text": "x"})[0] == 403
    assert _req(s.ports.local, "POST", "/api/ask", {"Host": "127.0.0.1", "Authorization": f"Bearer {key}"},
                {"text": "x"})[0] == 403
    no_access = {k: v for k, v in watch.items() if k != "Cf-Access-Jwt-Assertion"}
    assert _req(s.ports.public, "POST", "/api/ask", no_access, {"text": "x"})[0] == 403


def test_wrong_tokens_are_throttled_but_never_lock_you_out(server):
    s, t = server, server.rt()
    codes = [_req(s.ports.tailnet, "GET", "/?t=wrong-token-xxxxxxxxxxxxxxx", serve_headers())[0]
             for _ in range(10)]
    assert codes == [403] * 9 + [429]
    assert _req(s.ports.tailnet, "GET", "/?t=wrong-token-xxxxxxxxxxxxxxx", serve_headers())[0] == 429
    assert _req(s.ports.tailnet, "GET", f"/?t={t}", serve_headers())[0] == 200      # the real one works
    assert _req(s.ports.public, "GET", f"/?t={s.rt('public')}", _cf(s.rsa))[0] == 200  # others unaffected
    # stale/forged cookies are not counted (a sibling-domain cookie can't lock you out)
    for _ in range(12):
        _req(s.ports.public, "GET", "/", {**_cf(s.rsa), "Cookie": "__Host-cyberiant_t=planted"})
    assert not s.hud.locked("public")


def test_duplicate_security_headers_are_refused(server):
    s, t = server, server.rt("public")
    base = [("Host", PUB_HOST), ("Cf-Ray", "1"), ("X-Cyberiant-Token", t)]
    for extra in ([("Cf-Access-Jwt-Assertion", s.rsa.sign()), ("Cf-Access-Jwt-Assertion", s.rsa.sign())],
                  [("Cf-Access-Jwt-Assertion", s.rsa.sign()), ("Host", "evil.example")]):
        conn = http.client.HTTPConnection("127.0.0.1", s.ports.public, timeout=10)
        conn.putrequest("GET", "/api/status", skip_host=True, skip_accept_encoding=True)
        for k, v in base + extra:
            conn.putheader(k, v)
        conn.endheaders()
        assert conn.getresponse().status == 403


def _wait(cond, seconds=8):
    end = time.time() + seconds
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.2)
    return False


def _open_stream(port, headers):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    conn.putrequest("GET", "/events", skip_host=True, skip_accept_encoding=True)
    for k, v in headers.items():
        conn.putheader(k, v)
    conn.endheaders()
    resp = conn.getresponse()
    assert resp.status == 200
    assert resp.fp.readline().startswith(b": connected")
    return resp


def _stream_ends(resp, seconds=15):
    end = time.time() + seconds
    while time.time() < end:
        line = resp.fp.readline()
        if not line:
            return True
    return False


def test_rotate_and_off_apply_at_once_even_to_open_windows(server, fake_ts):
    s, old = server, server.rt()
    stream = _open_stream(s.ports.tailnet, {**serve_headers(), "X-Cyberiant-Token": old})
    assert remote.cli(_cfg(s.jhome), "rotate") == 0
    assert _wait(lambda: s.rt() != old)
    assert _req(s.ports.tailnet, "GET", f"/?t={old}", serve_headers())[0] == 403
    assert _stream_ends(stream)                                   # the open window is cut off too
    new = s.rt()
    assert _req(s.ports.tailnet, "GET", f"/?t={new}", serve_headers())[0] == 200
    tail_stream = _open_stream(s.ports.tailnet, {**serve_headers(), "X-Cyberiant-Token": new})
    pt = s.rt("public")
    pub_stream = _open_stream(s.ports.public, {**_cf(s.rsa), "X-Cyberiant-Token": pt})
    assert remote.cli(_cfg(s.jhome), "off") == 0
    assert _wait(lambda: not s.hud.policies["tailnet"].enabled)
    assert _req(s.ports.tailnet, "GET", f"/?t={new}", serve_headers())[0] == 403
    assert _stream_ends(tail_stream)
    assert remote.read_token(s.jhome) not in (old, new)          # old links never come back
    assert _req(s.ports.public, "GET", f"/?t={pt}", _cf(s.rsa))[0] == 200   # the other way in is untouched
    from cyberiant.ui import public_cli
    assert public_cli.off(_cfg(s.jhome)) == 0
    assert _wait(lambda: not s.hud.policies["public"].enabled)
    assert _stream_ends(pub_stream)
    assert remote.read_token(s.jhome, "public") != pt


def test_off_works_even_with_a_broken_config(server, fake_ts, capsys):
    from cyberiant.__main__ import main
    s, t = server, server.rt("public")
    (s.jhome / "config.toml").write_text((s.jhome / "config.toml").read_text() + "\nthis is = = broken\n")
    assert _wait(lambda: not s.hud.policies["public"].enabled)    # unreadable config: remote OFF
    assert _req(s.ports.public, "GET", f"/?t={t}", _cf(s.rsa))[0] == 403
    assert main(["public", "off"]) == 0 and main(["remote", "off"]) in (0, 1)
    assert (s.jhome / "public-off").exists() and (s.jhome / "tailnet-off").exists()
    assert "serve --https=7443 off" in fake_ts.read_text()


def test_chunked_body_from_a_tunnel(server):
    s, t = server, server.rt("public")
    conn = http.client.HTTPConnection("127.0.0.1", s.ports.public, timeout=10)
    conn.putrequest("POST", "/api/send", skip_host=True, skip_accept_encoding=True)
    for k, v in {**_cf(s.rsa), "X-Cyberiant-Token": t, "Transfer-Encoding": "chunked"}.items():
        conn.putheader(k, v)
    conn.endheaders()
    body = json.dumps({"text": "chunked hello"}).encode()
    conn.send(b"%x\r\n%s\r\n0\r\n\r\n" % (len(body), body))
    assert conn.getresponse().status == 200 and s.sent == [("chunked hello", "public")]
    conn = http.client.HTTPConnection("127.0.0.1", s.ports.public, timeout=10)
    conn.putrequest("POST", "/api/send", skip_host=True, skip_accept_encoding=True)
    for k, v in {**_cf(s.rsa), "X-Cyberiant-Token": t, "Transfer-Encoding": "chunked"}.items():
        conn.putheader(k, v)
    conn.endheaders()
    conn.send(b"-1\r\n" + b"x" * 1000)                           # negative size: refused, not read forever
    assert conn.getresponse().status == 400


def test_only_tailscale_and_cloudflared_may_connect(server):
    """Another program on the PC can't pose as Tailscale Serve or the tunnel, even with
    the right headers and token: the connecting process must be tailscaled/cloudflared."""
    s = server
    assert _req(s.ports.tailnet, "GET", f"/?t={s.rt()}", serve_headers())[0] == 200
    s.hud.proxy_names = {"tailnet": {"tailscaled"}, "public": {"cloudflared"}}
    assert _req(s.ports.tailnet, "GET", f"/?t={s.rt()}", serve_headers())[0] == 403
    assert _req(s.ports.public, "GET", f"/?t={s.rt('public')}", _cf(s.rsa))[0] == 403
    assert _req(s.ports.local, "GET", f"/?t={s.hud.token}", {"Host": "127.0.0.1"})[0] == 200   # PC window unaffected


def test_live_streams_are_limited_per_way_in(server):
    from cyberiant.ui.hud import MAX_STREAMS
    s = server
    streams = [_open_stream(s.ports.tailnet, {**serve_headers(), "X-Cyberiant-Token": s.rt()}) for _ in range(MAX_STREAMS)]
    assert _req(s.ports.tailnet, "GET", "/events", {**serve_headers(), "X-Cyberiant-Token": s.rt()})[0] == 503
    local = _open_stream(s.ports.local, {"Host": "127.0.0.1", "X-Cyberiant-Token": s.hud.token})   # PC still works
    for r in (*streams, local):
        r.close()


def test_refusal_log_cannot_be_flooded(server, caplog):
    s = server
    with caplog.at_level("WARNING", logger="cyberiant"):
        for i in range(20):
            _req(s.ports.public, "GET", "/", {**_cf(s.rsa), "Host": f"evil{i}.example"})
    assert sum("unexpected host" in r.message for r in caplog.records) == 1


def test_non_ascii_token_does_not_crash(server):
    s = server
    assert _req(s.ports.local, "GET", "/api/status", {"Host": "127.0.0.1", "X-Cyberiant-Token": "tökén"})[0] == 403


# ------------------------------------------------------------------ supervisor + auto-start
def test_supervisor_restarts_with_backoff(jhome):
    from cyberiant.service import Supervisor
    slept = []
    sup = Supervisor(_cfg(jhome), command=[sys.executable, "-c", "import sys; sys.exit(1)"],
                     check_every=0.2, grace=0, sleep=slept.append)
    sup.run(max_runs=4)
    assert sup.restarts == 4 and slept == [5.0, 10.0, 20.0, 40.0]
    assert (jhome / "logs" / "cyberiant-console.log").exists()


def test_supervisor_restarts_a_hung_cyberiant(jhome):
    from cyberiant.service import EXIT_ALREADY_RUNNING, Supervisor
    cfg = Config({"hud": {"port": _free_port()}}, home=jhome)          # nothing answers there
    sup = Supervisor(cfg, command=[sys.executable, "-c", "import time; time.sleep(60)"],
                     check_every=0.2, grace=0, max_misses=2)
    start = time.time()
    assert sup.run_once() == -1 and time.time() - start < 20
    slept = []
    sup2 = Supervisor(cfg, command=[sys.executable, "-c", f"import sys; sys.exit({EXIT_ALREADY_RUNNING})"],
                      check_every=0.2, grace=0, sleep=slept.append)
    sup2.run(max_runs=1)
    assert slept == [60.0]


def test_task_scheduler_definition():
    import xml.etree.ElementTree as ET

    from cyberiant.service import task_xml
    xml = task_xml("PC\\Ahmet & Co", r"C:\CYBERIANT\.venv\Scripts\pythonw.exe", r"C:\CYBERIANT")
    ns = {"t": "http://schemas.microsoft.com/windows/2004/02/mit/task"}
    root = ET.fromstring(xml.replace('encoding="UTF-16"', ""))
    assert root.find("t:Triggers/t:LogonTrigger/t:UserId", ns).text == "PC\\Ahmet & Co"
    assert root.find("t:Principals/t:Principal/t:LogonType", ns).text == "InteractiveToken"
    assert root.find("t:Principals/t:Principal/t:RunLevel", ns).text == "LeastPrivilege"
    assert root.find("t:Settings/t:RestartOnFailure/t:Count", ns).text == "999"
    assert root.find("t:Settings/t:ExecutionTimeLimit", ns).text == "PT0S"
    assert root.find("t:Settings/t:DisallowStartIfOnBatteries", ns).text == "false"
    assert root.find("t:Actions/t:Exec/t:Arguments", ns).text == "-m cyberiant supervise"


# ------------------------------------------------------------------ the real interface in a browser
class FakeProxy:
    """HTTPS reverse proxy that keeps Host and adds what Tailscale Serve or Cloudflare add."""

    def __init__(self, backend_port, cert, key, inject):
        self.backend_port, self.inject = backend_port, inject
        proxy = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def _proxy(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                headers = {k: v for k, v in self.headers.items()
                           if not k.replace("_", "-").lower().startswith(("tailscale-", "cf-", "x-forwarded"))
                           and k.lower() not in ("connection", "keep-alive")}
                headers.update({"X-Forwarded-Host": self.headers["Host"], "X-Forwarded-Proto": "https",
                                "X-Forwarded-For": "100.64.0.9", **proxy.inject()})
                conn = http.client.HTTPConnection("127.0.0.1", proxy.backend_port, timeout=30)
                conn.request(self.command, self.path, body=body or None, headers=headers)
                resp = conn.getresponse()
                self.send_response(resp.status)
                stream = resp.getheader("Content-Type", "").startswith("text/event-stream")
                for k, v in resp.getheaders():
                    if k.lower() not in ("connection", "transfer-encoding", "content-length"):
                        self.send_header(k, v)
                if stream:
                    self.send_header("Connection", "close")
                    self.end_headers()
                    try:
                        while line := resp.fp.readline():
                            self.wfile.write(line)
                            self.wfile.flush()
                    except OSError:
                        pass
                    self.close_connection = True
                else:
                    data = resp.read()
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                conn.close()

            do_GET = do_POST = _proxy

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.httpd.daemon_threads = True
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        self.httpd.socket = ctx.wrap_socket(self.httpd.socket, server_side=True)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()


def _self_signed(tmp_path):
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", f"/CN={TS_HOST}", "-addext", f"subjectAltName=DNS:{TS_HOST},DNS:{PUB_HOST}",
                    "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
    return str(cert), str(key)


def test_interface_on_a_phone_via_tailscale_and_via_your_domain(server, tmp_path, monkeypatch):
    """The real 3D interface, phone-sized, through a Serve-like proxy and a Cloudflare-like
    proxy (with a real signed Access JWT): it connects, shows live replies, sends commands,
    hides the token from the address bar. Funnel-style and login-less requests get nothing."""
    pw = pytest.importorskip("playwright.sync_api")
    s = server
    cert, key = _self_signed(tmp_path)
    proxies = {
        "tailnet": (FakeProxy(s.ports.tailnet, cert, key, lambda: {"Tailscale-User-Login": ME}), TS_HOST),
        "public": (FakeProxy(s.ports.public, cert, key, lambda: {
            "Cf-Access-Jwt-Assertion": s.rsa.sign(), "Cf-Ray": "1", "Cf-Connecting-Ip": "203.0.113.9"}), PUB_HOST),
    }
    funnel = FakeProxy(s.ports.tailnet, cert, key, lambda: {"Tailscale-Funnel-Request": "?1"})
    no_login = FakeProxy(s.ports.public, cert, key, lambda: {"Cf-Ray": "1"})
    for var in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.delenv(var, raising=False)   # the fake names must stay on this machine
    p = pw.sync_playwright().start()
    try:
        try:
            browser = p.chromium.launch(args=[
                f"--host-resolver-rules=MAP {TS_HOST} 127.0.0.1, MAP {PUB_HOST} 127.0.0.1",
                "--use-gl=angle", "--use-angle=swiftshader", "--enable-unsafe-swiftshader"])
        except Exception as exc:
            pytest.skip(f"no Chromium available: {exc}")
        ctx = browser.new_context(ignore_https_errors=True, bypass_csp=True,
                                  viewport={"width": 393, "height": 852}, is_mobile=True, has_touch=True)
        for zone, (proxy, host) in proxies.items():
            page = ctx.new_page()
            errors = []
            page.on("pageerror", lambda e, errors=errors: errors.append(str(e)))
            page.goto(f"https://{host}:{proxy.port}/?t={s.rt(zone)}")
            page.wait_for_function("window.__cyberiant !== undefined")
            page.wait_for_function("!document.body.classList.contains('offline')")
            assert "t=" not in page.url and page.evaluate("document.body.classList.contains('remote')")
            assert page.is_visible("#hint")
            s.hud.jv.bus.emit("assistant", text=f"Link via {zone} established, sir.", channel="remote")
            page.wait_for_function(f"document.body.innerText.includes('Link via {zone} established')")
            page.click("#hint")
            page.fill("#text", f"status report {zone}")
            page.press("#text", "Enter")
            channel = "remote" if zone == "tailnet" else "public"
            assert _wait(lambda zone=zone, channel=channel: (f"status report {zone}", channel) in s.sent)
            page.goto(f"https://{host}:{proxy.port}/")          # bookmark without the token:
            page.wait_for_function("window.__cyberiant !== undefined")   # the cookie signs it in
            page.wait_for_function("!document.body.classList.contains('offline')")
            assert errors == []
            page.close()
        for proxy, host, zone in ((funnel, TS_HOST, "tailnet"), (no_login, PUB_HOST, "public")):
            resp = ctx.new_page().goto(f"https://{host}:{proxy.port}/?t={s.rt(zone)}")
            assert resp.status == 403 and "forbidden" in resp.text()
        browser.close()
    finally:
        p.stop()
        for proxy in (*[pr for pr, _h in proxies.values()], funnel, no_login):
            proxy.stop()
