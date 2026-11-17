"""Module 1 — code/dependency/secret assessment: findings model, store, scope gate,
scanners, external parsers, correlation. Network-dependent tests (OSV/EPSS/KEV) run only
with CYBERIANT_NET_TESTS=1."""
import os
from pathlib import Path

import pytest

from cyberiant.security.findings import Finding, FindingStore, Severity
from cyberiant.security.scanners import deps, external, secrets
from cyberiant.security.scope import Scope, ScopeError

NET = pytest.mark.skipif(not os.environ.get("CYBERIANT_NET_TESTS"), reason="set CYBERIANT_NET_TESTS=1")


# ---------------------------------------------------------------- findings model
def test_severity_parse_and_cvss():
    assert Severity.parse("critical") == Severity.CRITICAL
    assert Severity.parse("moderate") == Severity.MEDIUM
    assert Severity.from_cvss(9.8) == Severity.CRITICAL
    assert Severity.from_cvss(7.0) == Severity.HIGH
    assert Severity.from_cvss(0) == Severity.INFO
    assert Severity.parse("nonsense") == Severity.INFO


def test_risk_score_prioritises_kev_and_epss():
    low = Finding(title="x", scanner="s", severity=Severity.MEDIUM)
    kev = Finding(title="y", scanner="s", severity=Severity.MEDIUM, kev=True)
    epss = Finding(title="z", scanner="s", severity=Severity.MEDIUM, epss=0.9)
    assert kev.risk_score() > low.risk_score()
    assert epss.risk_score() > low.risk_score()
    assert Finding(title="c", scanner="s", severity=Severity.CRITICAL).risk_score() >= 90


def test_fingerprint_is_stable_and_specific():
    a = Finding(title="SQLi", scanner="semgrep", target="/p", category="sast", location="a.py:1")
    b = Finding(title="SQLi", scanner="semgrep", target="/p", category="sast", location="a.py:1")
    c = Finding(title="SQLi", scanner="semgrep", target="/p", category="sast", location="a.py:2")
    assert a.fingerprint() == b.fingerprint() != c.fingerprint()


def test_store_dedup_and_status_preserved(tmp_path):
    store = FindingStore(tmp_path / "s.db")
    f = Finding(title="Secret", scanner="secrets", severity="high", target="/p",
                category="secret", location="c.py:3")
    assert store.upsert([f]) == 1
    store.upsert([Finding(title="Secret", scanner="secrets", severity="high", target="/p",
                          category="secret", location="c.py:3")])
    assert len(store.list()) == 1                                 # deduped
    store.set_status(f.fingerprint(), "false_positive")
    store.upsert([f])                                             # rescan must not reopen it
    assert store.get(f.fingerprint()).status == "false_positive"
    assert store.stats()["total"] == 0                           # FP excluded from the board
    with pytest.raises(ValueError):
        store.set_status(f.fingerprint(), "bogus")


# ---------------------------------------------------------------- scope gate
def test_scope_path_authorization(tmp_path):
    scope = Scope(tmp_path / "scope.json")
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "sub").mkdir()
    scope.authorize_path(str(proj), "self", "my code")
    assert scope.check_path(str(proj / "sub" / "f.py")) == (proj / "sub" / "f.py")
    with pytest.raises(ScopeError):
        scope.check_path(str(tmp_path / "other"))
    # reload from disk keeps scope
    assert Scope(tmp_path / "scope.json").check_path(str(proj / "x"))


def test_scope_refuses_dangerous_targets(tmp_path):
    scope = Scope(tmp_path / "scope.json")
    import pathlib
    with pytest.raises(ScopeError):
        scope.authorize_path(str(pathlib.Path.home()), "self")       # whole home
    for bad in ("*", "example", "localhost", "8.8.8.8", "irs.gov"):
        with pytest.raises(ScopeError):
            scope.authorize_host(bad, "me")
    scope.authorize_host("app.example.com", "AcmeVDP", "hackerone/acme")
    assert scope.check_host("api.app.example.com") == "api.app.example.com"
    with pytest.raises(ScopeError):
        scope.check_host("example.org")


def test_scope_host_needs_authorizer(tmp_path):
    scope = Scope(tmp_path / "scope.json")
    with pytest.raises(ScopeError):
        scope.authorize_host("x.example.com", "")


# ---------------------------------------------------------------- secret scanner
def test_secret_scanner_catches_and_redacts(tmp_path):
    f = tmp_path / "config.py"
    f.write_text(
        'AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"\n'
        'GITHUB_TOKEN = "ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD"\n'
        'db = "postgres://admin:S3cretPass@db.internal:5432/app"\n'
        'placeholder = "your-api-key-here"\n'
        'empty = "xxxxxxxxxxxx"\n')
    found = secrets.scan_file(f, str(tmp_path))
    titles = " ".join(x.title for x in found)
    assert "AWS access key id" in titles and "GitHub token" in titles and "Connection string" in titles
    assert not any("your-api-key-here" in x.evidence for x in found)    # placeholder skipped
    assert not any("xxxxxxxxxxxx" in x.evidence for x in found)
    for x in found:                                                     # secret never stored in full
        assert "AKIAIOSFODNN7EXAMPLE" not in x.evidence
        assert "ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD" not in x.evidence


def test_secret_scanner_skips_binary_and_large(tmp_path):
    (tmp_path / "bin").write_bytes(b"\x00\x01AKIAIOSFODNN7EXAMPLE\x00")
    assert secrets.scan_file(tmp_path / "bin", str(tmp_path)) == []


# ---------------------------------------------------------------- dependency parser
def test_dep_parsers_extract_pinned_versions(tmp_path):
    (tmp_path / "requirements.txt").write_text("django==3.2.0\nrequests>=2.0  # unpinned\nflask==0.12\n")
    pins = deps.parse_pinned(tmp_path / "requirements.txt")
    assert ("PyPI", "django", "3.2.0") in pins and ("PyPI", "flask", "0.12") in pins
    assert not any(n == "requests" for _, n, _ in pins)              # unpinned ignored

    (tmp_path / "package-lock.json").write_text(
        '{"packages":{"node_modules/lodash":{"version":"4.17.1"}},'
        '"dependencies":{"minimist":{"version":"1.2.0"}}}')
    npm = deps.parse_pinned(tmp_path / "package-lock.json")
    assert ("npm", "lodash", "4.17.1") in npm and ("npm", "minimist", "1.2.0") in npm


def test_find_manifests(tmp_path):
    (tmp_path / "requirements.txt").write_text("x==1.0")
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "go.sum").write_text("")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "package-lock.json").write_text("{}")   # skipped dir
    names = {m.name for m in deps.find_manifests(tmp_path)}
    assert names == {"requirements.txt", "go.sum"}


# ---------------------------------------------------------------- external parsers
def test_external_parsers():
    assert external.parse_semgrep({"results": [{"check_id": "a.b.sqli", "path": "x.py",
        "start": {"line": 3}, "extra": {"severity": "ERROR", "message": "m",
        "metadata": {"cwe": ["CWE-89: SQLi"]}}}]}, "/p")[0].cwe == ["CWE-89"]
    assert external.parse_bandit({"results": [{"test_name": "t", "filename": "x.py",
        "line_number": 1, "issue_severity": "HIGH", "issue_cwe": {"id": 78}}]}, "/p")[0].severity == Severity.HIGH
    assert external.parse_gitleaks([{"RuleID": "aws", "File": "f", "StartLine": 1}], "/p")[0].category == "secret"
    tri = external.parse_trivy({"Results": [{"Target": "t", "Vulnerabilities": [{"VulnerabilityID": "CVE-2019-1",
        "PkgName": "lodash", "InstalledVersion": "1.0", "Severity": "HIGH", "FixedVersion": "2.0",
        "CVSS": {"nvd": {"V3Score": 9.1}}}]}]}, "/p")[0]
    assert tri.cve == ["CVE-2019-1"] and tri.cvss == 9.1
    assert external.parse_pip_audit({"dependencies": [{"name": "d", "version": "1",
        "vulns": [{"id": "PYSEC-1", "aliases": ["CVE-2020-1"], "fix_versions": ["2"]}]}]}, "/p")[0].cve == ["CVE-2020-1"]
    assert external.parse_osv_scanner({"results": [{"packages": [{"package": {"name": "p", "version": "1"},
        "vulnerabilities": [{"id": "GHSA-1", "aliases": ["CVE-2021-1"],
        "database_specific": {"severity": "HIGH"}}]}]}]}, "/p")[0].severity == Severity.HIGH


def test_external_availability_is_boolean_map():
    a = external.available()
    assert set(a) == set(external.TOOLS) and all(isinstance(v, bool) for v in a.values())


# ---------------------------------------------------------------- correlation
def test_correlation_merges_cross_scanner_duplicates():
    from cyberiant.security.assess import correlate
    a = Finding(title="lodash CVE", scanner="osv", severity=Severity.HIGH, category="dependency",
                location="package-lock.json: lodash@4.17.1", cve=["CVE-2019-10744"])
    b = Finding(title="lodash prototype pollution", scanner="trivy", severity=Severity.HIGH,
                category="dependency", location="package-lock.json: lodash", cve=["CVE-2019-10744"],
                cvss=9.1)
    c = Finding(title="other", scanner="osv", severity=Severity.LOW, category="dependency",
                location="x: left-pad@1.0", cve=["CVE-2222-2"])
    merged = correlate([a, b, c])
    assert len(merged) == 2                                        # a and b merged, c separate
    dep = next(f for f in merged if "CVE-2019-10744" in f.cve)
    assert "also_found_by" in dep.raw


# ---------------------------------------------------------------- live intel (opt-in)
@NET
def test_osv_finds_real_django_cves(tmp_path):
    from cyberiant.security.intel import Intel
    it = Intel(tmp_path / "cache")
    vulns = it.osv_query("PyPI", "django", "3.2.0")
    assert len(vulns) > 10
    cves = {a for v in vulns for a in v.get("aliases", []) if a.startswith("CVE-")}
    assert cves


@NET
def test_kev_and_epss_live(tmp_path):
    from cyberiant.security.intel import Intel
    it = Intel(tmp_path / "cache")
    assert "CVE-2021-44228" in it.kev_set()
    assert it.epss(["CVE-2021-44228"]).get("CVE-2021-44228", 0) > 0.5


@NET
def test_enrich_marks_kev(tmp_path):
    from cyberiant.security.intel import Intel
    it = Intel(tmp_path / "cache")
    f = Finding(title="log4shell", scanner="osv", severity=Severity.CRITICAL, cve=["CVE-2021-44228"])
    it.enrich([f])
    assert f.kev and f.epss and f.epss > 0.5


# ---------------------------------------------------------------- reports
def _sample_findings():
    return [
        Finding(title="Log4Shell", scanner="trivy", severity=Severity.CRITICAL, target="/p",
                category="dependency", location="pom.xml: log4j@2.14", cve=["CVE-2021-44228"],
                epss=0.99, kev=True, recommendation="Upgrade to 2.17.1."),
        Finding(title="Hardcoded key", scanner="secrets", severity=Severity.HIGH, target="/p",
                category="secret", location="c.py:1", evidence="AKIA…(20)", recommendation="Rotate."),
        Finding(title="FP", scanner="secrets", severity=Severity.LOW, target="/p",
                category="secret", location="x:1", status="false_positive"),
    ]


def test_report_formats(tmp_path):
    from cyberiant.security import reports
    fs = _sample_findings()
    html = reports.to_html(fs, meta={"Scope": "/p"})
    assert "Log4Shell" in html and "CISA KEV" in html and "CVE-2021-44228" in html
    assert "FP" not in html.split("Findings")[1]                 # false positive excluded from table
    csvt = reports.to_csv(fs)
    assert "Log4Shell" in csvt and "false alarm" not in csvt and csvt.count("\n") == 3  # header + 2
    js = reports.to_json(fs)
    import json as _j
    assert _j.loads(js)["summary"]["kev"] == 1
    try:                                     # PDF export needs the optional fpdf2 dependency
        import fpdf
    except ImportError:
        fpdf = None
    if fpdf is not None:
        pdf = reports.write_report(fs, tmp_path, "pdf")
        assert pdf.read_bytes()[:4] == b"%PDF"
    summ = reports.summarize(fs)
    assert summ["counts"] == {"Info": 0, "Low": 0, "Medium": 0, "High": 1, "Critical": 1}
    assert summ["kev"] == 1 and summ["total"] == 2 and summ["risk"] > 80


def test_report_write_bad_format(tmp_path):
    from cyberiant.security import reports
    with pytest.raises(ValueError):
        reports.write_report(_sample_findings(), tmp_path, "docx")


# ---------------------------------------------------------------- tool-level scope gate
def _ctx(tmp_path, monkeypatch):
    monkeypatch.setenv("CYBERIANT_HOME", str(tmp_path / "jhome"))
    from cyberiant.app import build
    from cyberiant.config import Config
    jv = build(Config({"memory": {"enabled": False}, "permissions": {"allowed_roots": [str(tmp_path)]}},
                      home=tmp_path / "jhome"), with_mcp=False, log=lambda *_: None)
    import cyberiant.tools.security as S
    S._STATE.clear()
    return jv.executor.ctx, S


def test_scan_tool_refuses_out_of_scope(tmp_path, monkeypatch):
    ctx, S = _ctx(tmp_path, monkeypatch)
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "c.py").write_text('key="AKIAIOSFODNN7EXAMPLE"')
    from cyberiant.tools.context import ToolError
    with pytest.raises(ToolError, match="not in your authorized scope"):
        S.scan_code(ctx, str(proj))
    # authorize, then it works
    S.authorize_scan_target(ctx, str(proj), "self", "test")
    res = S.scan_code(ctx, str(proj), triage=False)
    assert res["total"] >= 1 and "secrets" in " ".join(res["tools_run"])
    # findings are listable and explainable
    lst = S.list_findings(ctx)
    assert lst["findings"]
    fid = lst["findings"][0]["id"]
    assert S.explain_finding(ctx, fid)["title"]
    assert "Updated" in S.set_finding_status(ctx, fid, "confirmed")
    # report
    rep = S.security_report(ctx, "html")
    assert rep["findings"] >= 1 and Path(rep["report"]).exists()


def test_authorize_rejects_broad_host(tmp_path, monkeypatch):
    ctx, S = _ctx(tmp_path, monkeypatch)
    from cyberiant.tools.context import ToolError
    with pytest.raises(ToolError):
        S.authorize_scan_target(ctx, "example", "self")           # not a real host/path
    assert "Authorized" in S.authorize_scan_target(ctx, "app.target.com", "AcmeVDP", "h1/acme")
    assert any("app.target.com" in e for e in S.security_scope(ctx)["authorized_scope"])


# ============================ Module 3: web / network ============================
def test_http_header_analysis():
    from cyberiant.security.scanners.web import analyze_http
    weak = analyze_http({"server": "Apache/2.4.1"}, ["sess=1; Path=/"], "x.com")
    t = " ".join(f.title for f in weak)
    assert "HSTS" in t and "clickjacking" in t.lower() and "Server version" in t and "Secure" in t
    strong = analyze_http(
        {"strict-transport-security": "max-age=1", "content-security-policy": "default-src 'self'",
         "x-content-type-options": "nosniff", "x-frame-options": "DENY", "referrer-policy": "no-referrer",
         "server": "nginx"}, ["sess=1; Secure; HttpOnly; SameSite=Lax"], "x.com")
    assert strong == []
    # x-content-type-options present but wrong value is still flagged
    assert any("X-Content-Type" in f.title for f in analyze_http({"x-content-type-options": "wrong"}, [], "x"))


def test_check_tls_against_local_selfsigned(tmp_path):
    import shutil
    import socket
    import ssl
    import subprocess
    import threading
    if not shutil.which("openssl"):
        pytest.skip("openssl not available")
    cert, key = tmp_path / "c.pem", tmp_path / "k.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                    "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.load_cert_chain(cert, key)

    def serve():
        for _ in range(3):
            try:
                c, _a = srv.accept()
                try:
                    sctx.wrap_socket(c, server_side=True).close()
                except (ssl.SSLError, OSError):
                    pass
            except OSError:
                return
    threading.Thread(target=serve, daemon=True).start()
    from cyberiant.security.scanners.web import check_tls
    findings = check_tls("localhost", port)
    srv.close()
    # a self-signed cert on an unknown CA must be reported as untrusted
    assert any("not trusted" in f.title.lower() or "hostname mismatch" in f.title.lower()
               for f in findings), [f.title for f in findings]


def test_nmap_parser_flags_risky_services():
    from cyberiant.security.scanners.netscan import parse_nmap_xml
    xml = ('<nmaprun><host><address addr="10.0.0.5" addrtype="ipv4"/><ports>'
           '<port protocol="tcp" portid="23"><state state="open"/><service name="telnet"/></port>'
           '<port protocol="tcp" portid="6379"><state state="open"/><service name="redis"/></port>'
           '<port protocol="tcp" portid="443"><state state="open"/><service name="https" product="nginx"/></port>'
           '</ports></host></nmaprun>')
    fs = parse_nmap_xml(xml, "10.0.0.5")
    risky = {f.title.split(":")[1].split(" on")[0].strip(): f.severity for f in fs if f.category == "exposure"}
    assert "telnet" in risky and risky["telnet"] == Severity.HIGH
    assert "redis" in risky and risky["redis"] == Severity.HIGH
    assert any(f.category == "attack-surface" and "3 open" in f.title for f in fs)


def test_nuclei_and_zap_parsers():
    from cyberiant.security.scanners.netscan import parse_nuclei, parse_zap
    nf = parse_nuclei('{"template-id":"CVE-2021-44228","info":{"name":"Log4Shell","severity":"critical",'
                      '"classification":{"cve-id":["CVE-2021-44228"],"cwe-id":["502"]}},"matched-at":"h/api"}', "h")
    assert nf[0].severity == Severity.CRITICAL and nf[0].cve == ["CVE-2021-44228"] and nf[0].cwe == ["CWE-502"]
    zf = parse_zap({"site": [{"@name": "https://h", "alerts": [{"name": "SQLi", "riskcode": "3",
                   "cweid": "89", "desc": "<p>x</p>", "solution": "<p>fix</p>"}]}]}, "h")
    assert zf[0].severity == Severity.HIGH and zf[0].cwe == ["CWE-89"] and "<p>" not in zf[0].description


def test_dns_security_parsers(monkeypatch):
    from cyberiant.security.scanners import netdiscovery as nd
    # fake DoH answers: domain has MX, no SPF, DMARC p=none, no CAA
    answers = {("example.com", "MX"): ["10 mail.example.com"], ("example.com", "TXT"): [],
               ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=none; rua=mailto:x"],
               ("example.com", "CAA"): []}
    monkeypatch.setattr(nd, "_answers", lambda n, t: answers.get((n, t), []))
    monkeypatch.setattr(nd, "_dns", lambda n, t: {"AD": False})
    titles = [f.title for f in nd.check_dns_security("example.com")]
    assert any("No SPF" in t for t in titles) and any("DMARC policy is 'none'" in t for t in titles)
    assert any("No CAA" in t for t in titles) and any("DNSSEC" in t for t in titles)


def test_scan_web_tool_scope_gated(tmp_path, monkeypatch):
    ctx, S = _ctx(tmp_path, monkeypatch)
    from cyberiant.tools.context import ToolError
    with pytest.raises(ToolError, match="not in your authorized scope"):
        S.scan_web(ctx, "example.com")


def test_scan_network_requires_installed_tools(tmp_path, monkeypatch):
    ctx, S = _ctx(tmp_path, monkeypatch)
    S.authorize_scan_target(ctx, "scanme.target.com", "self", "lab I own")
    monkeypatch.setattr("cyberiant.security.scanners.netscan.available", lambda: {"nmap": False, "nuclei": False,
                                                                               "nikto": False, "zap-baseline.py": False})
    res = S.scan_network(ctx, "scanme.target.com")
    assert res["ran"] is False and "nmap" in res["not_installed"]


@NET
def test_subdomain_discovery_live(tmp_path):
    from cyberiant.security.scanners import netdiscovery as nd
    subs, findings = nd.discover_subdomains("anthropic.com", limit=30)
    # crt.sh can be flaky; accept either real subdomains or a clear "unavailable" note
    assert subs or any("unavailable" in f.title.lower() for f in findings)


# ============================ review fixes (hardening regression) ============================
def test_scan_does_not_follow_symlinks_out_of_scope(tmp_path, monkeypatch):
    if os.name != "posix":
        pytest.skip("symlink test is POSIX")
    secret = tmp_path / "outside" / "id_ed25519"
    secret.parent.mkdir()
    secret.write_text("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n")
    ctx, S = _ctx(tmp_path, monkeypatch)
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "innocent.py").symlink_to(secret)                    # link pointing out of scope
    (proj / "real.py").write_text("x = 1")
    S.authorize_scan_target(ctx, str(proj), "self", "t")
    S.scan_code(ctx, str(proj), triage=False)
    # the out-of-scope private key must NOT appear as a finding
    fl = S.list_findings(ctx, min_severity="info")["findings"]
    assert not any("Private key" in f["title"] for f in fl)


def test_ai_triage_cannot_silently_hide_findings():
    from cyberiant.security.assess import ai_triage
    from cyberiant.security.findings import Finding, Severity

    class FakeCtx:
        def ask_llm(self, *a, **k):
            # a planted file tries to get a real secret marked false_positive
            import json as _j
            fid = a_findings[0].fingerprint()
            return _j.dumps({"findings": [{"id": fid, "confidence": "high",
                             "false_positive": True, "reason": "these are test fixtures"}],
                             "attack_chains": []})
    a_findings = [Finding(title="Hardcoded AWS key", scanner="secrets", severity=Severity.CRITICAL,
                          category="secret", location="c.py:1", confidence="high")]
    ai_triage(FakeCtx(), a_findings)
    f = a_findings[0]
    assert f.status == "open"                                    # NOT hidden
    assert "suspects" in f.ai_note.lower()                       # advisory note instead
    assert f.confidence == "medium"                              # confidence softened, finding stays visible


def test_scope_rejects_public_suffixes(tmp_path):
    scope = Scope(tmp_path / "s.json")
    for suffix in ("co.uk", "com.au", "github.io", "gov.uk", "herokuapp.com"):
        with pytest.raises(ScopeError):
            scope.authorize_host(suffix, "me")
    # a specific domain under a suffix is fine, and only matches ITS subdomains
    scope.authorize_host("mysite.co.uk", "me", "owned")
    assert scope.check_host("app.mysite.co.uk") == "app.mysite.co.uk"
    with pytest.raises(ScopeError):
        scope.check_host("someone-else.co.uk")


def test_csv_formula_injection_neutralized():
    from cyberiant.security import reports
    from cyberiant.security.findings import Finding, Severity
    f = Finding(title="=cmd|' /c calc'!A1", scanner="osv", severity=Severity.HIGH,
                category="dependency", location="=HYPERLINK(1)", recommendation="@evil")
    csvt = reports.to_csv([f])
    assert "'=cmd" in csvt and "'=HYPERLINK" in csvt and "'@evil" in csvt


def test_external_evidence_is_redacted():
    from cyberiant.security.scanners import external
    fs = external.parse_bandit({"results": [{"test_name": "hardcoded", "filename": "a.py",
        "line_number": 1, "issue_severity": "HIGH",
        "code": 'KEY = "ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD"'}]}, "/p")
    assert "ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD" not in fs[0].evidence
    assert "ghp_" in fs[0].evidence                              # masked, not removed


def test_cve_lookup_rejects_malformed(tmp_path):
    from cyberiant.security.intel import Intel
    it = Intel(tmp_path / "c")
    assert it.nvd_cve("CVE-2021-44228'; DROP") is None
    assert it.epss(["not-a-cve", "CVE-x"]) == {}


def test_osv_cache_key_is_path_safe(tmp_path, monkeypatch):
    from cyberiant.security.intel import Intel
    it = Intel(tmp_path / "cache")
    monkeypatch.setattr(it, "_get_json", lambda *a, **k: {"vulns": []})
    it.osv_query("npm", "../../../../etc/evil", "1.0")
    # nothing written outside the cache dir
    assert not (tmp_path / "evil.json").exists()
    assert list((tmp_path / "cache").glob("osv_*.json"))


def test_http_check_does_not_follow_cross_host_redirect(tmp_path):
    """A scanned host that 302s elsewhere (e.g. to cloud metadata) must not be followed."""
    import http.server
    import socket
    import threading
    redirects = []

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            redirects.append(self.path)
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    from cyberiant.security.scanners import web
    # point the check at our local server; it must analyze the 302 response, not chase the Location
    # call the low-level opener path directly against our URL
    req = web.urllib.request.Request(f"http://127.0.0.1:{port}/", headers={"User-Agent": "t"})
    opener = web.urllib.request.build_opener(web._SameHostRedirect("127.0.0.1"))
    # Refusing the redirect surfaces as HTTPError(302) (which the real check analyzes) — the
    # point is the scanner never issues a request to the metadata IP in the Location header.
    with pytest.raises(web.urllib.error.HTTPError) as ei:
        opener.open(req, timeout=5)
    srv.shutdown()
    assert ei.value.code == 302
    assert redirects == ["/"]                          # only the one request, never chased to metadata


def test_resolves_private_blocks_internal_hosts():
    from cyberiant.security.scanners.web import _resolves_private
    assert _resolves_private("127.0.0.1") and _resolves_private("localhost")
    assert not _resolves_private("93.184.216.34")      # a public IP


def test_nmap_port_spec_validated():
    from cyberiant.security.scanners import netscan
    assert netscan._PORTS_RE.match("80,443") and netscan._PORTS_RE.match("1-1024")
    assert netscan._PORTS_RE.match("T:80,U:53")
    for bad in ("80; rm -rf", "$(x)", "80 443", "abc", ""):
        assert not netscan._PORTS_RE.match(bad)
    with pytest.raises(ValueError):
        netscan.run_nmap("x.com", "x.com", ports="80; evil")   # rejected before any exec


# ---------------------------------------------------------------- progressive disclosure
def test_security_tools_hidden_until_needed(tmp_path, monkeypatch):
    """The large security toolset is hidden from the model until you do security work, so it
    doesn't dilute tool-calling on a small local model."""
    monkeypatch.setenv("CYBERIANT_HOME", str(tmp_path / "jhome"))
    from cyberiant.app import build
    from cyberiant.config import Config
    from cyberiant.tools.context import SECURITY_ENTRY, looks_security
    jv = build(Config({"memory": {"enabled": False}}, home=tmp_path / "jhome"),
               with_mcp=False, log=lambda *_: None)
    ex, reg = jv.executor, jv.registry
    sec = {n for n, t in reg.tools.items() if t.group == "security"}
    assert len(sec) > 20                                   # it is a big toolset
    def vis():
        return {t.name for t in reg.enabled(ex.denied_tools())}
    # default (auto), no security intent: only the entry tools are exposed
    ex.ctx.security_mode = False
    assert vis() & sec == SECURITY_ENTRY
    # once security mode latches (intent or a security tool ran), the full set appears
    ex.ctx.security_mode = True
    assert sec <= vis()
    # off hides everything; always shows everything
    ex.ctx.security_mode = False
    jv.cfg.set("security.tools", "off")
    assert not (vis() & sec)
    jv.cfg.set("security.tools", "always")
    assert sec <= vis()
    # intent detection
    assert looks_security("scan my app for vulnerabilities") and looks_security("look up CVE-2021-44228")
    assert not looks_security("play some music and set a timer")


def test_security_intent_latches_mode(tmp_path, monkeypatch):
    monkeypatch.setenv("CYBERIANT_HOME", str(tmp_path / "jhome"))
    from cyberiant.app import build
    from cyberiant.config import Config
    jv = build(Config({"memory": {"enabled": False}}, home=tmp_path / "jhome"),
               with_mcp=False, log=lambda *_: None)
    jv.agent.llm = type("L", (), {"chat": lambda *a, **k: type("R", (), {"content": "ok"})(),
                                  "show": lambda *a, **k: {"capabilities": ["tools"]},
                                  "embed": lambda *a, **k: []})()
    assert jv.executor.ctx.security_mode is False
    jv.agent.ask("can you scan my project for vulnerabilities?")
    assert jv.executor.ctx.security_mode is True           # latched by the request
