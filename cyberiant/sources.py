"""Source expansion (Priority 7) — authoritative security research sources.

Pulls from a registry of PUBLIC RSS/Atom feeds plus the arXiv API (cs.CR), using
feedparser (already a dependency). Entries are ingested into the existing brain
(knowledge + sqlite-vec) with provenance (the entry URL) and a credibility-based
confidence — no new database, no Qdrant.

Rules honoured: public feeds / official APIs only; no authentication, paywall, or
access-restriction bypass; bounded per-source limits; nothing executed. Primary
technical sources (official advisories, vendor research, academic papers) are
preferred over secondary summaries, reflected in the credibility score.
"""
from __future__ import annotations

import feedparser
import httpx

from . import db, embeddings, vectorstore
from .db import content_hash, new_uuid, now_iso

_UA = "cyberiant-sources/0.1 (+local research tool)"

# name, kind, url, category, credibility, source_class
# Verified-reachable public feeds (health-checked 2026-11-24). Official CISA KEV is
# already ingested via `cyberiant research kev`. CISA-advisories / MSRC / PacketStorm
# RSS endpoints were unreachable at time of writing — add here once a working feed
# URL is confirmed (keep this list all-green so `sources fetch-all` never errors).
SOURCES: list[dict] = [
    dict(name="portswigger-research", kind="rss", url="https://portswigger.net/research/rss",
         category="web", credibility="high", source_class="research"),
    dict(name="project-zero", kind="rss", url="https://googleprojectzero.blogspot.com/feeds/posts/default",
         category="vuln", credibility="high", source_class="research"),
    dict(name="trail-of-bits", kind="rss", url="https://blog.trailofbits.com/feed/",
         category="vuln", credibility="high", source_class="research"),
    dict(name="rapid7", kind="rss", url="https://www.rapid7.com/blog/rss/",
         category="vuln", credibility="medium-high", source_class="research"),
    dict(name="snyk", kind="rss", url="https://snyk.io/blog/feed/",
         category="securecoding", credibility="medium-high", source_class="research"),
    dict(name="exploit-db", kind="rss", url="https://www.exploit-db.com/rss.xml",
         category="exploit", credibility="medium-high", source_class="exploit"),
    dict(name="arxiv-seccrypto", kind="arxiv", url="", category="research",
         credibility="high", source_class="academic"),
]

ARXIV_API = "https://export.arxiv.org/api/query"
_CRED_CONF = {"high": 0.7, "medium-high": 0.6, "medium": 0.5, "low": 0.4}


def list_sources() -> list[dict]:
    return SOURCES


def _get(name: str) -> dict | None:
    return next((s for s in SOURCES if s["name"] == name), None)


def _parse_feed(url: str) -> list:
    """Fetch with a UA (some sites block feedparser's default), then parse."""
    try:
        r = httpx.get(url, headers={"User-Agent": _UA}, timeout=30.0, follow_redirects=True)
        if r.status_code != 200:
            return []
        return feedparser.parse(r.content).entries
    except Exception:
        try:
            return feedparser.parse(url).entries  # fallback to feedparser's own fetch
        except Exception:
            return []


def _norm_entries(entries, src: dict, limit: int) -> list[dict]:
    out = []
    for e in entries[:limit]:
        title = getattr(e, "title", "") or ""
        link = getattr(e, "link", "") or ""
        summary = getattr(e, "summary", "") or getattr(e, "description", "") or ""
        # strip basic HTML
        import re
        summary = re.sub(r"<[^>]+>", " ", summary)
        summary = re.sub(r"\s+", " ", summary).strip()
        published = getattr(e, "published", "") or getattr(e, "updated", "") or ""
        out.append({"title": title.strip(), "link": link.strip(), "summary": summary[:1200],
                    "published": published, "source": src["name"], "category": src["category"],
                    "credibility": src["credibility"], "source_class": src["source_class"]})
    return out


def fetch_feed(name: str, limit: int = 15) -> list[dict]:
    src = _get(name)
    if not src:
        return []
    if src["kind"] == "arxiv":
        return fetch_arxiv("computer security OR SQL injection OR vulnerability", limit)
    return _norm_entries(_parse_feed(src["url"]), src, limit)


def fetch_arxiv(query: str, limit: int = 12) -> list[dict]:
    """arXiv API (Atom) restricted to cs.CR (cryptography & security)."""
    import urllib.parse
    sq = f"({query}) AND cat:cs.CR"
    url = (f"{ARXIV_API}?search_query={urllib.parse.quote(sq)}"
           f"&start=0&max_results={limit}&sortBy=submittedDate&sortOrder=descending")
    entries = _parse_feed(url)
    src = _get("arxiv-seccrypto") or {"name": "arxiv", "category": "research",
                                      "credibility": "high", "source_class": "academic"}
    return _norm_entries(entries, src, limit)


# ── Ingestion into permanent memory ──────────────────────────────────────────
def ingest_entries(entries: list[dict]) -> dict:
    if not entries:
        return {"added": 0, "skipped": 0}
    conn = vectorstore.vconnect()
    added = skipped = 0
    try:
        for e in entries:
            body = (f"[{e['source']}] {e['title']}\n{e['summary']}\n"
                    f"Published: {e['published']}\nSource: {e['link']}")
            h = content_hash(body)
            if conn.execute("SELECT 1 FROM knowledge WHERE hash=?", (h,)).fetchone():
                skipped += 1
                continue
            try:
                vec = embeddings.embed_one(body)
            except Exception:
                return {"added": added, "skipped": skipped, "error": "embeddings unavailable (Ollama down)"}
            vectorstore.ensure_table(conn, len(vec))
            conf = _CRED_CONF.get(e["credibility"], 0.5)
            cur = conn.execute(
                "INSERT INTO knowledge(uuid,title,content,category,source_ref,confidence,"
                "verification_status,hash,tokens,created,updated) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (new_uuid(), f"{e['source']}: {e['title'][:70]}", body, e["category"],
                 e["link"] or f"source:{e['source']}", conf, "source-supported", h,
                 len(body) // 4, now_iso(), now_iso()))
            vectorstore.add(conn, cur.lastrowid, vec)
            conn.execute("INSERT OR REPLACE INTO chunk_vectors(knowledge_id,dim,model,created) VALUES(?,?,?,?)",
                         (cur.lastrowid, len(vec), "nomic-embed-text", now_iso()))
            added += 1
        conn.commit()
    finally:
        conn.close()
    return {"added": added, "skipped": skipped}


def fetch_and_ingest(name: str, limit: int = 15) -> dict:
    entries = fetch_feed(name, limit)
    res = ingest_entries(entries)
    return {"source": name, "fetched": len(entries), **res}


def fetch_all(limit: int = 12, only: list[str] | None = None) -> dict:
    db.init_db()
    names = only or [s["name"] for s in SOURCES]
    per = {}
    total_added = total_fetched = 0
    for n in names:
        r = fetch_and_ingest(n, limit)
        per[n] = {"fetched": r["fetched"], "added": r.get("added", 0),
                  "skipped": r.get("skipped", 0), "error": r.get("error")}
        total_added += r.get("added", 0)
        total_fetched += r["fetched"]
        if r.get("error"):
            break  # e.g. embeddings down — stop early, report
    return {"sources": len(names), "fetched": total_fetched, "added": total_added, "per_source": per}
