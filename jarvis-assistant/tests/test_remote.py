"""Remote access over Tailscale Serve: policy, token, config editing, CLI, and the real
interface used from a browser through a proxy that behaves like Tailscale Serve."""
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
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from jarvis.approvals import ApprovalBroker
from jarvis.config import Config
from jarvis.events import EventBus
from jarvis.tools.registry import REGISTRY, load_builtin_tools
from jarvis.ui import remote
from jarvis.ui.remote import RemotePolicy, load_token, set_remote_mode

load_builtin_tools()
TS_HOST = "my-pc.tail1234.ts.net"
ME = "me@example.com"


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _cfg(tmp_path, **hud):
    return Config({"hud": {"remote": "tailscale", **hud}}, home=tmp_path)


def serve_headers(login=ME, host=f"{TS_HOST}:7443", **extra):
    h = {"Host": host, "X-Forwarded-Host": host, "X-Forwarded-Proto": "https",
         "X-Forwarded-For": "100.101.102.103"}
    if login:
        h["Tailscale-User-Login"] = login
        h["Tailscale-User-Name"] = "Me"
    h.update(extra)
    return h


# ------------------------------------------------------------------ policy
def test_local_requests_unchanged(tmp_path):
    p = RemotePolicy(Config({}, home=tmp_path))
    assert p.check({"Host": "127.0.0.1:7979"}) == (True, "local")
    assert p.check({"Host": "localhost:7979"}) == (True, "local")
    assert p.check({"Host": "evil.example:7979"})[0] is False          # DNS rebinding


def test_proxied_requests_refused_when_remote_off(tmp_path):
    ok, why = RemotePolicy(Config({}, home=tmp_path)).check(serve_headers())
    assert not ok and "off" in why


def test_serve_request_from_tailnet_user_allowed(tmp_path):
    p = RemotePolicy(_cfg(tmp_path), machine_host=TS_HOST)
    assert p.check(serve_headers()) == (True, ME)


@pytest.mark.parametrize("headers, reason", [
    (serve_headers(login=None), "no Tailscale identity"),                       # tagged device / local
    (serve_headers(login=None, **{"Tailscale-Funnel-Request": "?1"}), "Funnel"),  # public internet
    (serve_headers(**{"Tailscale-Funnel-Request": "?1"}), "Funnel"),
    (serve_headers(host="other-pc.tail1234.ts.net:7443"), "unexpected host"),  # pinned to this PC
    (serve_headers(host="evil.example:7979"), "unexpected host"),               # rebinding + forged headers
    ({**serve_headers(), "X-Forwarded-Host": "evil.example"}, "unexpected host"),
    ({**serve_headers(), "Host": ""}, "unexpected host"),
])
def test_untrusted_proxied_requests_refused(tmp_path, headers, reason):
    ok, why = RemotePolicy(_cfg(tmp_path), machine_host=TS_HOST).check(headers)
    assert not ok and reason in why


def test_user_allowlist(tmp_path):
    p = RemotePolicy(_cfg(tmp_path, tailscale_users=["Me@Example.com"]), machine_host=TS_HOST)
    assert p.check(serve_headers())[0]
    ok, why = p.check(serve_headers(login="someone@else.com"))
    assert not ok and "tailscale_users" in why


def test_unpinned_host_falls_back_to_ts_net(tmp_path):
    p = RemotePolicy(_cfg(tmp_path))                     # Tailscale name unknown at start
    assert p.check(serve_headers(host="whatever.tail9.ts.net"))[0]
    assert not p.check(serve_headers(host="whatever.ts.net.evil.com"))[0]


def test_origin_rules(tmp_path):
    p = RemotePolicy(_cfg(tmp_path), machine_host=TS_HOST)
    h = serve_headers()
    assert p.origin_ok(f"https://{TS_HOST}:7443", h, ME)
    assert not p.origin_ok(f"http://{TS_HOST}:7443", h, ME)                 # must be https
    assert not p.origin_ok("https://evil.example", h, ME)
    assert not p.origin_ok("null", h, ME)
    assert not p.origin_ok("http://127.0.0.1:7979", h, ME)
    assert p.origin_ok("http://127.0.0.1:7979", {"Host": "127.0.0.1:7979"}, "local")
    assert not p.origin_ok(f"https://{TS_HOST}", {"Host": "127.0.0.1:7979"}, "local")


# ------------------------------------------------------------------ token + config file
def test_token_persists_and_is_private(tmp_path):
    assert load_token(tmp_path, persistent=False) != load_token(tmp_path, persistent=False)
    t1 = load_token(tmp_path, persistent=True)
    assert load_token(tmp_path, persistent=True) == t1 and len(t1) >= 32
    if os.name == "posix":
        assert stat.S_IMODE((tmp_path / "hud-token").stat().st_mode) == 0o600
    (tmp_path / "hud-token").write_text('"><script>alert(1)</script>')  # tampered: replaced
    t2 = load_token(tmp_path, persistent=True)
    assert t2 != t1 and remote._TOKEN_RE.match(t2)


def test_token_file_is_off_limits_to_tools(tmp_path):
    assert "~/.jarvis/hud-token" in Config({}, home=tmp_path).get("permissions.deny_paths")


def test_set_remote_mode_edits_only_that_line(tmp_path):
    path = tmp_path / "config.toml"
    set_remote_mode(path, "tailscale")                                     # no file yet
    assert Config.load(path).get("hud.remote") == "tailscale"
    path.write_text('[llm]\nmodel = "x"\n\n[hud]  # interface\nport = 7980\n\n[voice]\nremote = "keep"\n')
    set_remote_mode(path, "tailscale")
    set_remote_mode(path, "off")
    set_remote_mode(path, "tailscale")
    cfg = Config.load(path)
    assert cfg.get("hud.remote") == "tailscale" and cfg.get("hud.port") == 7980
    assert cfg.get("llm.model") == "x" and cfg.get("voice.remote") == "keep"
    assert path.read_text().count("remote =") == 2


# ------------------------------------------------------------------ CLI with a fake tailscale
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
    print("https://{TS_HOST}:7443 (tailnet only)\\n|-- / proxy http://127.0.0.1:7979")
elif sys.argv[1] == "serve":
    sys.exit(int(os.environ.get("FAKE_SERVE_RC", "0")))
""")
    exe.chmod(0o755)
    monkeypatch.setattr(remote, "tailscale_exe", lambda: str(exe))
    monkeypatch.setenv("FAKE_DNS", TS_HOST + ".")
    return log


@pytest.fixture()
def jhome(tmp_path, monkeypatch):
    home = tmp_path / "jhome"
    monkeypatch.setenv("JARVIS_HOME", str(home))
    return home


def _home_cfg(tmp_path):
    home = tmp_path / "jhome"
    home.mkdir(exist_ok=True)
    cfg = Config({}, home=home)
    cfg.path = home / "config.toml"
    return cfg


def test_cli_on_status_rotate_off(tmp_path, jhome, fake_ts, capsys):
    cfg = _home_cfg(tmp_path)
    assert remote.cli(cfg, "on") == 0
    out = capsys.readouterr().out
    token = load_token(cfg.home, persistent=True)
    assert f"https://{TS_HOST}:7443/?t={token}" in out
    assert "serve --bg --https=7443 http://127.0.0.1:7979" in fake_ts.read_text()
    assert "funnel" not in fake_ts.read_text()
    assert Config.load(cfg.path).get("hud.remote") == "tailscale"
    assert Config.load(cfg.path).get("hud.tailscale_users") == [ME]       # only you, by default
    assert remote.cli(Config.load(cfg.path), "on") == 0                   # running it again is fine
    assert cfg.path.read_text().count("tailscale_users") == 1
    capsys.readouterr()

    cfg = Config.load(cfg.path)
    assert remote.cli(cfg, "status") == 0
    assert token in capsys.readouterr().out

    assert remote.cli(cfg, "rotate") == 0
    assert load_token(cfg.home, persistent=True) != token

    assert remote.cli(cfg, "off") == 0
    assert "serve --https=7443 off" in fake_ts.read_text()
    assert Config.load(cfg.path).get("hud.remote") == "off"


def test_cli_on_changes_nothing_when_tailscale_fails(tmp_path, jhome, fake_ts, monkeypatch, capsys):
    cfg = _home_cfg(tmp_path)
    monkeypatch.setenv("FAKE_SERVE_RC", "1")
    assert remote.cli(cfg, "on") == 1
    monkeypatch.setenv("FAKE_SERVE_RC", "0")
    monkeypatch.setenv("FAKE_DNS", "")                 # installed but not signed in
    assert remote.cli(cfg, "on") == 1
    assert "not connected" in capsys.readouterr().out
    assert not cfg.path.exists() and not (cfg.home / "hud-token").exists()


def test_cli_without_tailscale(tmp_path, jhome, monkeypatch, capsys):
    monkeypatch.setattr(remote, "tailscale_exe", lambda: None)
    assert remote.cli(_home_cfg(tmp_path), "on") == 1
    assert "not installed" in capsys.readouterr().out


def test_main_has_remote_command():
    from jarvis.__main__ import main
    with pytest.raises(SystemExit):
        main(["remote", "--help"])


# ------------------------------------------------------------------ server + Serve-like proxy
class FakeServe:
    """HTTPS reverse proxy that behaves like Tailscale Serve: keeps Host, sets
    X-Forwarded-*, deletes any client-sent Tailscale-* headers and adds the caller's identity
    (or the Funnel marker)."""

    def __init__(self, backend_port, cert, key, login=ME, funnel=False):
        self.backend_port, self.login, self.funnel = backend_port, login, funnel
        proxy = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def _proxy(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                headers = {k: v for k, v in self.headers.items()
                           if not k.replace("_", "-").lower().startswith("tailscale-")
                           and k.lower() not in ("connection", "keep-alive", "x-forwarded-for",
                                                 "x-forwarded-host", "x-forwarded-proto")}
                headers.update({"X-Forwarded-Host": self.headers["Host"], "X-Forwarded-Proto": "https",
                                "X-Forwarded-For": "100.64.0.9"})
                if proxy.funnel:
                    headers["Tailscale-Funnel-Request"] = "?1"
                elif proxy.login:
                    headers["Tailscale-User-Login"] = proxy.login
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


@pytest.fixture()
def remote_hud(tmp_path, monkeypatch):
    from jarvis.ui.hud import HudServer

    class Agent:
        cancel = threading.Event()

    class JV:
        pass

    monkeypatch.setattr(remote, "machine_dns_name", lambda: TS_HOST)
    jv = JV()
    jv.bus, jv.cfg, jv.registry, jv.memory, jv.agent = EventBus(), _cfg(tmp_path), REGISTRY, None, Agent()
    sent = []
    hud = HudServer(jv, lambda text, ch: sent.append((text, ch)), ApprovalBroker(jv.bus), port=_free_port())
    hud.start()
    yield hud, sent
    hud.stop()


def _req(hud, method, path, headers, body=None):
    conn = http.client.HTTPConnection("127.0.0.1", hud.port, timeout=10)
    conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
    for k, v in headers.items():
        conn.putheader(k, v)
    data = json.dumps(body).encode() if body is not None else b""
    conn.putheader("Content-Length", str(len(data)))
    conn.endheaders(data)
    resp = conn.getresponse()
    return resp.status, resp.read()


def test_server_accepts_serve_and_refuses_everything_else(remote_hud):
    hud, sent = remote_hud
    t = hud.token
    assert hud.remote.machine_host == TS_HOST
    assert hud.remote_url == f"https://{TS_HOST}:7443/?t={t}"
    assert (hud.jv.cfg.home / "hud-token").read_text() == t
    assert _req(hud, "GET", f"/?t={t}", serve_headers())[0] == 200
    assert _req(hud, "GET", "/?t=wrong", serve_headers())[0] == 403
    assert _req(hud, "GET", f"/?t={t}", serve_headers(login=None, **{"Tailscale-Funnel-Request": "?1"}))[0] == 403
    assert _req(hud, "GET", f"/?t={t}", serve_headers(login=None))[0] == 403
    origin = {"Origin": f"https://{TS_HOST}:7443", "X-Jarvis-Token": t, "Content-Type": "application/json"}
    assert _req(hud, "POST", "/api/send", {**serve_headers(), **origin}, {"text": "hello"})[0] == 200
    assert sent == [("hello", "hud")]
    bad = {**origin, "Origin": "https://evil.example"}
    assert _req(hud, "POST", "/api/send", {**serve_headers(), **bad}, {"text": "x"})[0] == 403
    assert _req(hud, "POST", "/api/send", {**serve_headers(login="x@y.z"), **origin}, {"text": "x"})[0] == 200
    assert sent[-1] == ("x", "hud")                       # any tailnet user when no allowlist
    assert _req(hud, "GET", f"/?t={t}", {"Host": f"127.0.0.1:{hud.port}"})[0] == 200   # PC unchanged


def _self_signed(tmp_path):
    if not shutil.which("openssl"):
        pytest.skip("openssl not available")
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", f"/CN={TS_HOST}", "-addext", f"subjectAltName=DNS:{TS_HOST}",
                    "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
    return str(cert), str(key)


def test_interface_works_from_a_phone_through_serve(remote_hud, tmp_path, monkeypatch):
    """The real 3D interface, opened at https://<pc>.ts.net like on a phone, through a
    Serve-like proxy: it connects, shows live events and sends commands."""
    pw = pytest.importorskip("playwright.sync_api")
    hud, sent = remote_hud
    cert, key = _self_signed(tmp_path)
    proxy = FakeServe(hud.port, cert, key)
    for var in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.delenv(var, raising=False)   # the fake *.ts.net name must stay on this machine
    funnel = FakeServe(hud.port, cert, key, funnel=True)
    p = pw.sync_playwright().start()
    try:
        try:
            browser = p.chromium.launch(args=[
                f"--host-resolver-rules=MAP {TS_HOST} 127.0.0.1",
                "--use-gl=angle", "--use-angle=swiftshader", "--enable-unsafe-swiftshader"])
        except Exception as exc:
            pytest.skip(f"no Chromium available: {exc}")
        ctx = browser.new_context(ignore_https_errors=True, bypass_csp=True,
                                  viewport={"width": 390, "height": 844}, is_mobile=True, has_touch=True)
        page = ctx.new_page()
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.goto(f"https://{TS_HOST}:{proxy.port}/?t={hud.token}")
        page.wait_for_function("window.__jarvis !== undefined")
        page.wait_for_function("!document.body.classList.contains('offline')")
        hud.jv.bus.emit("assistant", text="Remote link established, sir.", channel="hud")
        page.wait_for_function("document.body.innerText.includes('Remote link established')")
        page.fill("#text", "status report")
        page.press("#text", "Enter")
        for _ in range(50):
            if sent:
                break
            page.wait_for_timeout(100)
        assert sent == [("status report", "hud")]
        assert errors == []
        # The same page through Funnel (public internet) gets nothing.
        resp = ctx.new_page().goto(f"https://{TS_HOST}:{funnel.port}/?t={hud.token}")
        assert resp.status == 403 and "forbidden" in resp.text()
        browser.close()
    finally:
        p.stop()
        proxy.stop()
        funnel.stop()


def test_existing_user_list_is_kept(tmp_path, jhome, fake_ts):
    cfg = _home_cfg(tmp_path)
    cfg.path.write_text('[hud]\ntailscale_users = [\n  "friend@example.com",\n]\n')
    assert remote.cli(Config.load(cfg.path), "on") == 0
    assert Config.load(cfg.path).get("hud.tailscale_users") == ["friend@example.com"]
    cfg.path.write_text('[hud]\ntailscale_users = []\n')               # explicitly anyone
    assert remote.cli(Config.load(cfg.path), "on") == 0
    assert Config.load(cfg.path).get("hud.tailscale_users") == []


def test_set_hud_option_quotes_values(tmp_path):
    path = tmp_path / "config.toml"
    remote.set_hud_option(path, "tailscale_users", ['o\'brien"x@example.com'])
    assert Config.load(path).get("hud.tailscale_users") == ['o\'brien"x@example.com']
