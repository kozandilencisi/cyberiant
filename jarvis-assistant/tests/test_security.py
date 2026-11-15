"""Module 1 — code/dependency/secret assessment: findings model, store, scope gate,
scanners, external parsers, correlation. Network-dependent tests (OSV/EPSS/KEV) run only
with JARVIS_NET_TESTS=1."""
import os
from pathlib import Path

import pytest

from jarvis.security.findings import Finding, FindingStore, Severity
from jarvis.security.scanners import deps, external, secrets
from jarvis.security.scope import Scope, ScopeError

NET = pytest.mark.skipif(not os.environ.get("JARVIS_NET_TESTS"), reason="set JARVIS_NET_TESTS=1")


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
    from jarvis.security.assess import correlate
    a = Finding(title="lodash CVE", scanner="osv", severity=Severity.HIGH, category="dependency",
                location="package-lock.json: lodash@4.17.1", cve=["CVE-2019-10744"])
    b = Finding(title="lodash prototype pollution", scanner="trivy", severity=Severity.HIGH,
                category="dependency", location="package-lock.json: lodash", cve=["CVE-2019-10744"],
                cvss=9.1)
    c = Finding(title="other", scanner="osv", severity=Severity.LOW, category="dependency",
                location="x: left-pad@1.0", cve=["CVE-2222-2"])
    merged = correlate([a, b, c])
    assert len(merged) == 2                                        # a and b merged, c separate
    dep = [f for f in merged if "CVE-2019-10744" in f.cve][0]
    assert "also_found_by" in dep.raw


# ---------------------------------------------------------------- live intel (opt-in)
@NET
def test_osv_finds_real_django_cves(tmp_path):
    from jarvis.security.intel import Intel
    it = Intel(tmp_path / "cache")
    vulns = it.osv_query("PyPI", "django", "3.2.0")
    assert len(vulns) > 10
    cves = {a for v in vulns for a in v.get("aliases", []) if a.startswith("CVE-")}
    assert cves


@NET
def test_kev_and_epss_live(tmp_path):
    from jarvis.security.intel import Intel
    it = Intel(tmp_path / "cache")
    assert "CVE-2021-44228" in it.kev_set()
    assert it.epss(["CVE-2021-44228"]).get("CVE-2021-44228", 0) > 0.5


@NET
def test_enrich_marks_kev(tmp_path):
    from jarvis.security.intel import Intel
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
    from jarvis.security import reports
    fs = _sample_findings()
    html = reports.to_html(fs, meta={"Scope": "/p"})
    assert "Log4Shell" in html and "CISA KEV" in html and "CVE-2021-44228" in html
    assert "FP" not in html.split("Findings")[1]                 # false positive excluded from table
    csvt = reports.to_csv(fs)
    assert "Log4Shell" in csvt and "false alarm" not in csvt and csvt.count("\n") == 3  # header + 2
    js = reports.to_json(fs)
    import json as _j
    assert _j.loads(js)["summary"]["kev"] == 1
    pdf = reports.write_report(fs, tmp_path, "pdf")
    assert pdf.read_bytes()[:4] == b"%PDF"
    summ = reports.summarize(fs)
    assert summ["counts"] == {"Info": 0, "Low": 0, "Medium": 0, "High": 1, "Critical": 1}
    assert summ["kev"] == 1 and summ["total"] == 2 and summ["risk"] > 80


def test_report_write_bad_format(tmp_path):
    from jarvis.security import reports
    with pytest.raises(ValueError):
        reports.write_report(_sample_findings(), tmp_path, "docx")


# ---------------------------------------------------------------- tool-level scope gate
def _ctx(tmp_path, monkeypatch):
    monkeypatch.setenv("JARVIS_HOME", str(tmp_path / "jhome"))
    from jarvis.config import Config
    from jarvis.app import build
    jv = build(Config({"memory": {"enabled": False}, "permissions": {"allowed_roots": [str(tmp_path)]}},
                      home=tmp_path / "jhome"), with_mcp=False, log=lambda *_: None)
    import jarvis.tools.security as S
    S._STATE.clear()
    return jv.executor.ctx, S


def test_scan_tool_refuses_out_of_scope(tmp_path, monkeypatch):
    ctx, S = _ctx(tmp_path, monkeypatch)
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "c.py").write_text('key="AKIAIOSFODNN7EXAMPLE"')
    from jarvis.tools.context import ToolError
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
    from jarvis.tools.context import ToolError
    with pytest.raises(ToolError):
        S.authorize_scan_target(ctx, "example", "self")           # not a real host/path
    assert "Authorized" in S.authorize_scan_target(ctx, "app.target.com", "AcmeVDP", "h1/acme")
    assert any("app.target.com" in e for e in S.security_scope(ctx)["authorized_scope"])
