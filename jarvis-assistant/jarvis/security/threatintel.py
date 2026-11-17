"""Threat-intelligence collector.

Follows security news/leak feeds (RSS/Atom) so JARVIS's security brain can reference what
is being actively exploited and leaked — a living reference it reads, not model retraining.
It pulls from sources like The Dark Web Informer, BleepingComputer, Krebs and SANS ISC,
extracts any CVE ids mentioned, stores items in ~/.jarvis/security.db, and cross-references
them with your own findings ("one of your findings is trending in the news").

Why RSS and not X/Twitter: X requires authentication and its terms forbid scraping, so a
"follow this account" collector isn't buildable or allowed. Nearly every such source also
publishes an RSS feed (darkwebinformer.com/rss/ is the Dark Web Informer account's feed),
which is the supported, reliable way to follow it.

Feed content is untrusted external text: the agent tools that return it taint the turn, and
the fetcher is SSRF-guarded (no private/loopback targets, http(s) only).
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import json
import re
import socket
import sqlite3
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

from ..logs import log
from .findings import Finding, Severity

_UA = "Mozilla/5.0 (compatible; JARVIS-threat-intel/1.0)"
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,19}", re.I)
_TAG_RE = re.compile(r"<[^>]+>")
_MAX_BYTES = 5_000_000
_HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


@dataclass
class Feed:
    name: str
    url: str
    category: str = "news"      # news | breaches | advisories | ransomware | research

    def to_dict(self) -> dict:
        return {"name": self.name, "url": self.url, "category": self.category}


# Reputable, public, RSS-available security sources. darkwebinformer is the feed behind the
# X account the user asked to follow.
DEFAULT_FEEDS = [
    Feed("The Dark Web Informer", "https://darkwebinformer.com/rss/", "breaches"),
    Feed("BleepingComputer", "https://www.bleepingcomputer.com/feed/", "news"),
    Feed("Krebs on Security", "https://krebsonsecurity.com/feed/", "news"),
    Feed("SANS Internet Storm Center", "https://isc.sans.edu/rssfeed_full.xml", "advisories"),
    Feed("The Hacker News", "https://feeds.feedburner.com/TheHackersNews", "news"),
]

_SCHEMA = """
CREATE TABLE IF NOT EXISTS intel_items(
    uid TEXT PRIMARY KEY, feed TEXT, category TEXT, title TEXT, link TEXT,
    published REAL, summary TEXT, categories TEXT, cves TEXT, fetched REAL
);
CREATE INDEX IF NOT EXISTS idx_intel_pub ON intel_items(published DESC);
"""


def _clean(text: str) -> str:
    return _TAG_RE.sub("", text or "").replace("&amp;", "&").replace("&#38;", "&").strip()


def _parse_date(value: str) -> float:
    value = (value or "").strip()
    for fmt in ("%a, %d %b %Y %H:%M:%S %z", "%a, %d %b %Y %H:%M:%S %Z",
                "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d %H:%M:%S"):
        try:
            d = dt.datetime.strptime(value.replace("GMT", "+0000"), fmt)
            if d.tzinfo is None:
                d = d.replace(tzinfo=dt.timezone.utc)
            return d.timestamp()
        except ValueError:
            continue
    return 0.0


def _resolves_private(host: str) -> bool:
    """True only if the host resolves to an internal address. Raw IPs and localhost are
    already blocked by valid_feed_url; this catches a public name pointing at an internal
    IP. A local resolution failure (e.g. behind an HTTPS proxy that resolves names itself)
    is not treated as private — the request then goes through the proxy as normal."""
    try:
        for info in socket.getaddrinfo(host, None):
            ip = ipaddress.ip_address(info[4][0].split("%")[0])
            if (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
                    or ip.is_unspecified or ip.is_multicast):
                return True
    except (socket.gaierror, ValueError, OSError):
        return False
    return False


def valid_feed_url(url: str) -> bool:
    p = urllib.parse.urlparse(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        return False
    host = p.hostname.lower()
    try:
        ipaddress.ip_address(host)
        return False        # no raw IPs for feeds
    except ValueError:
        pass
    return bool(_HOST_RE.match(host))


def _tag(el, name) -> str:
    """Find a child tag ignoring XML namespace (RSS vs Atom)."""
    for child in el:
        if child.tag.rsplit("}", 1)[-1] == name:
            return child
    return None


def parse_feed(xml_bytes: bytes, feed: Feed) -> list[dict]:
    """Parse RSS or Atom into normalized item dicts. Resilient to malformed feeds."""
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        return []
    items: list[dict] = []
    # RSS: rss/channel/item ; Atom: feed/entry
    channel = root.find("channel") if root.tag.rsplit("}", 1)[-1] == "rss" else root
    entries = channel.findall("item") if channel is not None and channel.findall("item") else []
    atom = not entries
    if atom:
        entries = [e for e in root if e.tag.rsplit("}", 1)[-1] == "entry"]
    for e in entries:
        def txt(tag):
            el = _tag(e, tag)
            return (el.text or "") if el is not None else ""
        title = _clean(txt("title"))
        if atom:
            link_el = _tag(e, "link")
            link = (link_el.get("href") if link_el is not None else "") or ""
            published = _parse_date(txt("updated") or txt("published"))
            summary = _clean(txt("summary") or txt("content"))
        else:
            link = _clean(txt("link")) or _clean(txt("guid"))
            published = _parse_date(txt("pubDate") or txt("date"))
            summary = _clean(txt("description"))
        cats = [_clean(c.text) for c in e if c.tag.rsplit("}", 1)[-1] == "category" and c.text]
        if not title and not link:
            continue
        guid = _clean(txt("guid")) or link or title
        blob = f"{title} {summary}"
        cves = sorted({c.upper() for c in _CVE_RE.findall(blob)})
        items.append({"uid": feed.name + "|" + guid, "feed": feed.name, "category": feed.category,
                      "title": title[:300], "link": link[:500], "published": published,
                      "summary": summary[:1200], "categories": cats[:8], "cves": cves})
    return items


class ThreatIntel:
    def __init__(self, db_path: Path | str, feeds_path: Path | str | None = None,
                 timeout: float = 25):
        self.db_path = str(db_path)
        self.feeds_path = Path(feeds_path) if feeds_path else None
        self.timeout = timeout
        self._lock = threading.Lock()
        self.conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")      # background service + CLI share this DB
        self.conn.execute("PRAGMA busy_timeout=30000")
        self.conn.executescript(_SCHEMA)
        self.conn.commit()

    # -------------------------------------------------- feeds config
    def feeds(self) -> list[Feed]:
        custom = []
        if self.feeds_path and self.feeds_path.exists():
            try:
                data = json.loads(self.feeds_path.read_text(encoding="utf-8"))
                custom = [Feed(f["name"], f["url"], f.get("category", "news"))
                          for f in data.get("feeds", []) if f.get("url")]
            except (OSError, ValueError, KeyError, TypeError):
                custom = []
        seen, out = set(), []
        for f in DEFAULT_FEEDS + custom:
            if f.url not in seen:
                seen.add(f.url)
                out.append(f)
        return out

    def add_feed(self, name: str, url: str, category: str = "news") -> Feed:
        if not valid_feed_url(url):
            raise ValueError("feed URL must be a public http(s) URL with a hostname (no IPs)")
        custom = self._load_custom()
        custom = [f for f in custom if f["url"] != url]
        custom.append({"name": name[:80] or url, "url": url, "category": category})
        self._save_custom(custom)
        return Feed(name, url, category)

    def remove_feed(self, name_or_url: str) -> bool:
        custom = self._load_custom()
        kept = [f for f in custom if f["name"] != name_or_url and f["url"] != name_or_url]
        if len(kept) == len(custom):
            return False
        self._save_custom(kept)
        return True

    def _load_custom(self) -> list[dict]:
        if self.feeds_path and self.feeds_path.exists():
            try:
                return json.loads(self.feeds_path.read_text(encoding="utf-8")).get("feeds", [])
            except (OSError, ValueError):
                return []
        return []

    def _save_custom(self, feeds: list[dict]) -> None:
        if not self.feeds_path:
            raise RuntimeError("no feeds path configured")
        self.feeds_path.parent.mkdir(parents=True, exist_ok=True)
        self.feeds_path.write_text(json.dumps({"feeds": feeds}, indent=1), encoding="utf-8")

    # -------------------------------------------------- fetch
    def _fetch(self, feed: Feed) -> list[dict]:
        if not valid_feed_url(feed.url) or _resolves_private(urllib.parse.urlparse(feed.url).hostname):
            log.warning("threat-intel: refusing feed %s (invalid or internal host)", feed.url)
            return []
        req = urllib.request.Request(feed.url, headers={"User-Agent": _UA, "Accept": "application/rss+xml, */*"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return parse_feed(resp.read(_MAX_BYTES), feed)
        except (urllib.error.URLError, OSError, ValueError, TimeoutError) as exc:
            log.warning("threat-intel: %s failed: %s", feed.name, exc)
            return []

    def refresh(self, feeds: list[Feed] | None = None) -> dict:
        feeds = feeds or self.feeds()
        now = time.time()
        new, total, per_feed = 0, 0, {}
        for feed in feeds:
            items = self._fetch(feed)
            per_feed[feed.name] = len(items)
            total += len(items)
            with self._lock:
                for it in items:
                    cur = self.conn.execute(
                        "INSERT OR IGNORE INTO intel_items (uid, feed, category, title, link, "
                        "published, summary, categories, cves, fetched) VALUES (?,?,?,?,?,?,?,?,?,?)",
                        (it["uid"], it["feed"], it["category"], it["title"], it["link"],
                         it["published"], it["summary"], json.dumps(it["categories"]),
                         json.dumps(it["cves"]), now))
                    new += cur.rowcount
                self.conn.commit()
        return {"feeds": len(feeds), "items_seen": total, "new_items": new, "per_feed": per_feed}

    # -------------------------------------------------- query
    def latest(self, limit: int = 20, category: str = "", query: str = "",
               cve: str = "", since_days: int = 0) -> list[dict]:
        q = "SELECT * FROM intel_items WHERE 1=1"
        args: list = []
        if category:
            q += " AND category = ?"
            args.append(category)
        if cve:
            q += " AND cves LIKE ?"
            args.append(f"%{cve.upper()}%")
        if query:
            q += " AND (title LIKE ? OR summary LIKE ?)"
            args += [f"%{query}%", f"%{query}%"]
        if since_days:
            q += " AND published >= ?"
            args.append(time.time() - since_days * 86400)
        q += " ORDER BY published DESC, fetched DESC LIMIT ?"
        args.append(min(limit, 100))
        with self._lock:
            rows = self.conn.execute(q, args).fetchall()
        return [self._row(r) for r in rows]

    def _row(self, r: sqlite3.Row) -> dict:
        d = dict(r)
        d["categories"] = json.loads(d.get("categories") or "[]")
        d["cves"] = json.loads(d.get("cves") or "[]")
        d["published_iso"] = (dt.datetime.fromtimestamp(d["published"], dt.timezone.utc).isoformat()
                              if d.get("published") else "")
        return d

    def correlate_findings(self, findings: list[Finding]) -> list[dict]:
        """Which of your findings' CVEs are showing up in the news right now."""
        cves = {c.upper() for f in findings for c in f.cve}
        if not cves:
            return []
        hits = []
        with self._lock:
            for cve in cves:
                rows = self.conn.execute(
                    "SELECT feed, title, link, published FROM intel_items WHERE cves LIKE ? "
                    "ORDER BY published DESC LIMIT 3", (f"%{cve}%",)).fetchall()
                for r in rows:
                    hits.append({"cve": cve, "feed": r["feed"], "title": r["title"], "link": r["link"]})
        return hits

    def stats(self) -> dict:
        with self._lock:
            total = self.conn.execute("SELECT COUNT(*) FROM intel_items").fetchone()[0]
            with_cve = self.conn.execute(
                "SELECT COUNT(*) FROM intel_items WHERE cves != '[]'").fetchone()[0]
            feeds = self.conn.execute(
                "SELECT feed, COUNT(*) n FROM intel_items GROUP BY feed").fetchall()
        return {"total_items": total, "items_with_cves": with_cve,
                "by_feed": {r["feed"]: r["n"] for r in feeds}}

    def close(self) -> None:
        with self._lock:
            self.conn.close()


def latest_to_findings(items: list[dict]) -> list[Finding]:
    """Represent intel items that reference a CVE as informational findings, so they can
    appear alongside scan findings and in reports (marked low confidence, news-sourced)."""
    out = []
    for it in items:
        if not it.get("cves"):
            continue
        out.append(Finding(
            title=f"In the news: {it['title']}"[:160], scanner="threat-intel",
            severity=Severity.INFO, target="threat-intel", category="intel",
            location=it.get("link", ""), cve=it["cves"][:5], confidence="low",
            description=it.get("summary", "")[:800],
            recommendation="If a CVE here affects your systems, prioritize it — it is being discussed publicly.",
            references=[it["link"]] if it.get("link") else [], evidence=f"{it['feed']} · {it.get('published_iso','')}"))
    return out
