"""Threat-intelligence collector: RSS/Atom parsing, SSRF guard, store, correlation, tools.
The live-feed test runs only with JARVIS_NET_TESTS=1."""
import os

import pytest

from jarvis.security.findings import Finding
from jarvis.security.threatintel import (DEFAULT_FEEDS, Feed, ThreatIntel, parse_feed,
                                         valid_feed_url)

NET = pytest.mark.skipif(not os.environ.get("JARVIS_NET_TESTS"), reason="set JARVIS_NET_TESTS=1")

RSS = b"""<?xml version="1.0"?><rss version="2.0"><channel><title>Feed</title>
<item><title>Critical RCE exploited: CVE-2026-1234 and CVE-2026-5678</title>
<link>https://ex.com/a</link><pubDate>Thu, 12 Nov 2026 18:47:06 GMT</pubDate>
<description>&lt;p&gt;Attackers are exploiting CVE-2026-1234 in the wild.&lt;/p&gt;</description>
<category>ransomware</category></item>
<item><title>Big data leak claim</title><link>https://ex.com/b</link>
<guid>guid-b</guid><pubDate>Wed, 11 Nov 2026 10:00:00 GMT</pubDate>
<description>36 million records</description><category>Leaks</category></item>
</channel></rss>"""

ATOM = b"""<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom"><title>A</title>
<entry><title>Patch Tuesday fixes CVE-2026-9999</title>
<link href="https://ex.com/c"/><updated>2026-11-10T09:00:00Z</updated>
<summary>Microsoft patched CVE-2026-9999.</summary></entry></feed>"""


def test_parse_rss_and_atom_and_cves():
    items = parse_feed(RSS, Feed("Feed", "https://ex.com/rss", "news"))
    assert len(items) == 2
    assert items[0]["cves"] == ["CVE-2026-1234", "CVE-2026-5678"]
    assert items[0]["link"] == "https://ex.com/a" and "ransomware" in items[0]["categories"]
    assert "<p>" not in items[0]["summary"]                      # html stripped
    assert items[1]["cves"] == []
    atom = parse_feed(ATOM, Feed("A", "https://ex.com/atom", "advisories"))
    assert atom[0]["cves"] == ["CVE-2026-9999"] and atom[0]["link"] == "https://ex.com/c"


def test_parse_handles_garbage():
    assert parse_feed(b"not xml", Feed("x", "https://x/y")) == []
    assert parse_feed(b"<rss><channel></channel></rss>", Feed("x", "https://x/y")) == []


def test_feed_url_ssrf_guard():
    assert valid_feed_url("https://darkwebinformer.com/rss/")
    assert valid_feed_url("http://example.com/feed")
    for bad in ("http://127.0.0.1/x", "https://169.254.169.254/x", "https://10.0.0.1/x",
                "file:///etc/passwd", "ftp://x.com/x", "https://localhost/x", "https://x/x",
                "javascript:alert(1)"):
        assert not valid_feed_url(bad), bad


def test_store_dedup_filters_correlate(tmp_path):
    ti = ThreatIntel(tmp_path / "s.db", tmp_path / "feeds.json")
    feed = Feed("Feed", "https://ex.com/rss", "news")
    items = parse_feed(RSS, feed)
    # insert via the same path refresh uses
    ti._lock  # noqa
    import json
    with ti._lock:
        for it in items:
            ti.conn.execute("INSERT OR IGNORE INTO intel_items (uid,feed,category,title,link,"
                            "published,summary,categories,cves,fetched) VALUES (?,?,?,?,?,?,?,?,?,?)",
                            (it["uid"], it["feed"], it["category"], it["title"], it["link"],
                             it["published"], it["summary"], json.dumps(it["categories"]),
                             json.dumps(it["cves"]), 0))
        ti.conn.commit()
    assert len(ti.latest(limit=10)) == 2
    assert len(ti.latest(cve="CVE-2026-1234")) == 1
    assert len(ti.latest(query="leak")) == 1
    hits = ti.correlate_findings([Finding(title="x", scanner="osv", cve=["CVE-2026-1234"])])
    assert len(hits) == 1 and hits[0]["feed"] == "Feed"
    assert ti.stats()["items_with_cves"] == 1


def test_add_remove_custom_feed(tmp_path):
    ti = ThreatIntel(tmp_path / "s.db", tmp_path / "feeds.json")
    before = len(ti.feeds())
    ti.add_feed("MyFeed", "https://news.example.com/rss", "research")
    assert len(ti.feeds()) == before + 1
    assert any(f.name == "MyFeed" for f in ti.feeds())
    with pytest.raises(ValueError):
        ti.add_feed("Bad", "http://127.0.0.1/rss")               # SSRF-guarded
    assert ti.remove_feed("MyFeed")
    assert len(ti.feeds()) == before
    assert not ti.remove_feed("The Dark Web Informer")           # built-ins not removable


def test_default_feeds_include_requested_source():
    urls = [f.url for f in DEFAULT_FEEDS]
    assert "https://darkwebinformer.com/rss/" in urls           # the X account's RSS feed


def test_latest_to_findings_only_cve_items():
    from jarvis.security.threatintel import latest_to_findings
    items = [{"title": "RCE", "cves": ["CVE-2026-1"], "summary": "s", "link": "l", "feed": "F",
              "published_iso": "2026-11-12"},
             {"title": "leak", "cves": [], "summary": "s", "link": "l", "feed": "F", "published_iso": ""}]
    fs = latest_to_findings(items)
    assert len(fs) == 1 and fs[0].cve == ["CVE-2026-1"] and fs[0].scanner == "threat-intel"


# ---------------------------------------------------------------- tools
def _ctx(tmp_path, monkeypatch):
    monkeypatch.setenv("JARVIS_HOME", str(tmp_path / "jhome"))
    from jarvis.app import build
    from jarvis.config import Config
    jv = build(Config({"memory": {"enabled": False}}, home=tmp_path / "jhome"),
               with_mcp=False, log=lambda *_: None)
    import jarvis.tools.security as S
    S._STATE.clear()
    return jv.executor.ctx, S


def test_threat_tools(tmp_path, monkeypatch):
    ctx, S = _ctx(tmp_path, monkeypatch)
    # seed the store via the collector's connection (no network)
    ti = S._threat(ctx)
    import json
    with ti._lock:
        for it in parse_feed(RSS, Feed("Feed", "https://ex.com/rss", "ransomware")):
            ti.conn.execute("INSERT OR IGNORE INTO intel_items (uid,feed,category,title,link,"
                            "published,summary,categories,cves,fetched) VALUES (?,?,?,?,?,?,?,?,?,?)",
                            (it["uid"], it["feed"], it["category"], it["title"], it["link"],
                             it["published"], it["summary"], json.dumps(it["categories"]),
                             json.dumps(it["cves"]), 0))
        ti.conn.commit()
    assert S.threat_intel_latest(ctx)["items"]
    assert S.threat_intel_for_cve(ctx, "CVE-2026-1234")["mentions"] == 1
    assert any(f["name"] == "The Dark Web Informer" for f in S.threat_feeds(ctx)["feeds"])
    assert "Now following" in S.add_threat_feed(ctx, "Extra", "https://extra.example.com/rss")
    from jarvis.tools.context import ToolError
    with pytest.raises(ToolError):
        S.add_threat_feed(ctx, "Bad", "http://169.254.169.254/x")


def test_threat_reading_tools_taint():
    from jarvis.tools.registry import REGISTRY, load_builtin_tools
    load_builtin_tools()
    for name in ("threat_intel_latest", "threat_intel_for_cve", "findings_in_the_news"):
        assert REGISTRY.get(name).taints, f"{name} must taint (feed content is untrusted)"


@NET
def test_live_feed_refresh(tmp_path):
    ti = ThreatIntel(tmp_path / "s.db", tmp_path / "feeds.json")
    res = ti.refresh([Feed("The Dark Web Informer", "https://darkwebinformer.com/rss/", "breaches")])
    assert res["new_items"] > 0 and res["per_feed"]["The Dark Web Informer"] > 0
    assert ti.latest(limit=5)
