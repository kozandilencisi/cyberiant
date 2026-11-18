"""The educational learning library: registry sanity + bulk pull/harvest.

All offline — the resource fetch and every external URL fetch are injected/monkeypatched, so
nothing here touches the network. These lock in the honesty contract: text only, community
trust (never training), link-lists harvested but reference guides not, and blocked/unreachable
pages recorded rather than faked.
"""
import re

from cyberiant.security import resources as R
from cyberiant.security.knowledge import KnowledgeBase
from cyberiant.tools import web

_GH = re.compile(r"\Ahttps://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\Z")


def _kb(tmp_path, name="k.db"):
    # llm=None -> no embeddings (keyword only); ingest still stores text. No network.
    return KnowledgeBase(tmp_path / name, llm=None)


def _fetch_two(url, progress):
    """Two markdown docs; the README references external educational URLs plus hosts that must
    be skipped (social/badge)."""
    readme = ("XSS and SSRF prevention basics.\n"
              "https://portswigger.net/web-security/sql-injection\n"
              "https://owasp.org/www-community/attacks/csrf\n"
              "https://twitter.com/someone  https://img.shields.io/badge/x\n")
    return [("README.md", readme), ("docs/a.md", "authentication and session hardening " * 10)]


# --------------------------------------------------------------------- registry
def test_registry_is_sane():
    res = R.RESOURCES
    assert len(res) >= 15                                   # a real library, not a stub
    assert len(R.library_names(links_only=True)) >= 5       # several URL-rich link lists
    urls = set()
    for key, meta in res.items():
        assert _GH.match(meta["url"]), (key, meta["url"])   # github https only (no internal hosts)
        assert meta.get("title") and meta.get("note")
        name, url = R.resolve(key)
        assert name == key and url == meta["url"]
        urls.add(meta["url"])
    assert len(urls) == len(res)                            # no duplicate repositories


# --------------------------------------------------------------------- pull_library
def test_pull_library_indexes_all(tmp_path):
    kb = _kb(tmp_path)
    res = R.pull_library(kb, names=["owasp-wstg", "awesome-security", "payloads"], _fetch=_fetch_two)
    assert res["resources_indexed"] == 3 and res["resources_failed"] == 0
    assert res["added"] > 0 and res["knowledge_chunks"] > 0


def test_pull_library_is_resilient_to_one_bad_resource(tmp_path):
    def flaky(url, progress):
        if "wstg" in url:
            raise RuntimeError("simulated network error")
        return _fetch_two(url, progress)

    kb = _kb(tmp_path)
    res = R.pull_library(kb, names=["owasp-wstg", "payloads"], _fetch=flaky)
    status = {p["resource"]: p["status"] for p in res["per_resource"]}
    assert status == {"owasp-wstg": "failed", "payloads": "indexed"}
    assert res["resources_indexed"] == 1 and res["resources_failed"] == 1
    assert res["failed"][0]["resource"] == "owasp-wstg" and "error" in res["failed"][0]


# --------------------------------------------------------------------- harvest_library
def test_harvest_library_fetches_urls_only_from_link_lists(tmp_path, monkeypatch):
    fetched = []

    def fake_http_get(ctx, url, **kw):
        fetched.append(url)
        if "portswigger" in url:
            return (url, "text/html", "<html><body><h1>SQLi</h1>" + "defensive content " * 60 + "</body></html>")
        if "owasp.org" in url:
            return (url, "text/html", "<html><body>" + "csrf prevention " * 60 + "</body></html>")
        raise RuntimeError("unreachable")

    monkeypatch.setattr(web, "http_get", fake_http_get)
    monkeypatch.setattr(R.time, "sleep", lambda _s: None)   # don't actually wait between fetches

    kb = _kb(tmp_path)
    # owasp-wstg is a reference guide (text only); awesome-security is a link list (harvest URLs)
    res = R.harvest_library(object(), kb, names=["owasp-wstg", "awesome-security"],
                            max_urls_per=10, _fetch=_fetch_two)
    assert res["resources_indexed"] == 2 and res["index_added"] > 0
    assert res["urls_fetched"] >= 1 and res["url_passages_added"] >= 1
    per = {p["resource"]: p for p in res["per_resource"]}
    assert "urls_available" in per["awesome-security"]     # harvested its external URLs
    assert "urls_available" not in per["owasp-wstg"]       # indexed as text only
    # social / badge hosts are never fetched
    assert not any("twitter.com" in u or "shields.io" in u for u in fetched)


def test_harvest_library_records_blocked_without_fetching(tmp_path, monkeypatch):
    def fetch_with_medium(url, progress):
        return [("README.md", "see https://medium.com/@a/post-123 and "
                 "https://portswigger.net/web-security/ssrf for more\n")]

    def fake_http_get(ctx, url, **kw):
        assert "medium.com" not in url                      # a blocked host is never even fetched
        return (url, "text/html", "<html>" + "ssrf defensive content " * 60 + "</html>")

    monkeypatch.setattr(web, "http_get", fake_http_get)
    monkeypatch.setattr(R.time, "sleep", lambda _s: None)

    kb = _kb(tmp_path)
    res = R.harvest_library(object(), kb, names=["awesome-security"], _fetch=fetch_with_medium)
    # medium.com recorded as skipped (paywalled/blocked), tagged with the resource — not faked
    blocked = [s for s in res["skipped"] if "medium.com" in s["url"]]
    assert blocked and "block" in blocked[0]["reason"].lower()
    assert all(s.get("resource") == "awesome-security" for s in res["skipped"])
