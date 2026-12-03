"""DeepSearch — multi-stage cybersecurity research engine (Priority 3).

Runs standalone (independent of any chat UI): `cyberiant deepsearch "<topic>"`.
It reasons with the LOCAL model (Inkling via llm.py, optional) and gathers from
multiple INDEPENDENT sources programmatically, then cross-references, saves to
permanent memory, links relationships, and emits a structured report.

Stages (directive §3): understand objective → identify categories → gather from
GitHub + vulnerability DB (NVD) + the brain's own memory (memory-first) → score
source credibility → compare / cross-reference → extract → relate (graph) → save
to permanent memory → report. Recursion into discovered sub-concepts is bounded
by max_depth + a global budget (no infinite loops).

Live sources here are the ones with reliable APIs (GitHub, NVD) plus the local
brain; blog/paper/X sources are part of the separate source-expansion priority
(P7) and X needs credentials (P6). Nothing is executed; everything is read-only.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path

import httpx

from . import config, db, github, research
from .db import now_iso
from .paths import HOME

_STOP = {"the", "a", "an", "of", "for", "to", "in", "on", "and", "or", "how", "what",
         "is", "are", "with", "modern", "latest", "research", "techniques", "technique",
         "attack", "attacks", "vulnerability", "vulnerabilities", "security"}
_CAT = {"sql": "sqli", "sqli": "sqli", "injection": "sqli", "xss": "xss", "php": "php",
        "mysql": "mysql", "mariadb": "mysql", "command": "cmdinj", "ssrf": "ssrf",
        "ssti": "ssti", "xxe": "xxe", "deserial": "deser", "traversal": "file",
        "inclusion": "file", "upload": "file", "privilege": "linux", "linux": "linux",
        "windows": "windows", "network": "network", "kali": "kali", "exploit": "exploit"}


def _keywords(objective: str) -> list[str]:
    toks = re.findall(r"[A-Za-z0-9.+_-]{2,}", objective.lower())
    kw = [t for t in toks if t not in _STOP]
    return kw or toks


def understand(objective: str) -> dict:
    kw = _keywords(objective)
    cats = []
    low = objective.lower()
    for key, cat in _CAT.items():
        if key in low and cat not in cats:
            cats.append(cat)
    return {"objective": objective, "keywords": kw, "categories": cats or ["general"]}


# ── Source gatherers (each returns a list of normalized findings) ────────────
def gather_memory(query: str, k: int) -> list[dict]:
    from . import retrieval
    out = []
    try:
        for h in retrieval.search(query, k=k):
            out.append({"source_class": "memory", "title": h["title"], "url": h.get("source") or "",
                        "snippet": (h["content"] or "")[:300], "credibility": "known",
                        "category": h.get("category", "")})
    except Exception:
        pass
    return out


def gather_github(query: str, k: int) -> list[dict]:
    out = []
    try:
        items = github.search_repositories(f"{query} in:name,description", per_page=k, pages=1)
        for it in items:
            n = github.normalize(it)
            cred = "medium-high" if n["stars"] >= 500 else ("medium" if n["stars"] >= 50 else "low")
            out.append({"source_class": "github", "title": n["full_name"], "url": n["url"],
                        "snippet": (n["description"] or "")[:300], "credibility": cred,
                        "stars": n["stars"]})
    except Exception:
        pass
    return out


def gather_cve(query: str, k: int) -> list[dict]:
    """NVD keyword search (official source → high credibility). Stores CVEs in the brain."""
    out = []
    try:
        headers = {"User-Agent": "cyberiant-deepsearch/0.1"}
        r = httpx.get(research.NVD_API, params={"keywordSearch": query, "resultsPerPage": k},
                      headers=headers, timeout=40.0)
        if r.status_code == 200:
            for rec in research.parse_all(r.json())[:k]:
                try:
                    research.store_cve(rec)  # persist (dedup inside)
                except Exception:
                    pass
                out.append({"source_class": "vuln_db", "title": rec["cve_id"],
                            "url": (rec.get("refs") or "").split(";")[0] or
                                   f"https://nvd.nist.gov/vuln/detail/{rec['cve_id']}",
                            "snippet": (rec.get("description") or "")[:300],
                            "credibility": "high", "cve": rec["cve_id"]})
    except Exception:
        pass
    return out


# ── Cross-reference + relationships ──────────────────────────────────────────
def _cross_reference(findings: list[dict], keywords: list[str]) -> list[dict]:
    """Concepts (keywords) appearing across >1 source class are 'cross-referenced'."""
    concepts = []
    for kw in set(keywords):
        hits = [f for f in findings if kw in (f["title"] + " " + f["snippet"]).lower()]
        classes = {f["source_class"] for f in hits}
        if len(classes) >= 2:
            concepts.append({"concept": kw, "source_classes": sorted(classes), "count": len(hits)})
    return sorted(concepts, key=lambda c: -c["count"])


def _link_graph(objective: str, findings: list[dict]) -> None:
    try:
        from . import graph as G
        g = G._load()
        topic = f"research:{objective[:60]}"
        g.add_node(topic, kind="research-topic")
        for f in findings:
            if f["source_class"] == "vuln_db" and f.get("cve"):
                g.add_node(f["cve"], kind="cve")
                g.add_edge(topic, f["cve"], rel="found-cve")
            elif f["source_class"] == "github":
                node = f"repo:{f['title']}"
                g.add_node(node, kind="repo")
                g.add_edge(topic, node, rel="found-repo")
        G._save(g)
    except Exception:
        pass


# ── Persist findings to permanent memory ─────────────────────────────────────
def _save(objective: str, report_md: str, cross: list[dict], citations: list[str]) -> int | None:
    """Persist the report into permanent semantic memory with provenance + verification."""
    from . import embeddings, vectorstore
    from .db import content_hash, new_uuid
    verification = "cross-referenced" if cross else "source-supported"
    conn = vectorstore.vconnect()
    try:
        h = content_hash(report_md)
        if conn.execute("SELECT 1 FROM knowledge WHERE hash=?", (h,)).fetchone():
            return None
        vec = embeddings.embed_one(report_md)
        vectorstore.ensure_table(conn, len(vec))
        cur = conn.execute(
            "INSERT INTO knowledge(uuid,title,content,category,source_ref,confidence,"
            "verification_status,hash,tokens,created,updated) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (new_uuid(), f"DeepSearch: {objective[:70]}", report_md, "research",
             " | ".join(citations[:12]) or f"deepsearch:{objective[:40]}",
             0.65 if cross else 0.55, verification, h, len(report_md) // 4, now_iso(), now_iso()))
        kid = cur.lastrowid
        vectorstore.add(conn, kid, vec)
        conn.execute("INSERT OR REPLACE INTO chunk_vectors(knowledge_id,dim,model,created) VALUES(?,?,?,?)",
                     (kid, len(vec), "nomic-embed-text", now_iso()))
        conn.commit()
        return kid
    finally:
        conn.close()


def _report_md(u: dict, findings: list[dict], cross: list[dict]) -> str:
    by = {}
    for f in findings:
        by.setdefault(f["source_class"], []).append(f)
    lines = [f"# DeepSearch report: {u['objective']}",
             f"_generated {datetime.now(timezone.utc):%Y-%m-%d %H:%M UTC}_  ",
             f"Categories: {', '.join(u['categories'])}  ·  Keywords: {', '.join(u['keywords'][:10])}", ""]
    if cross:
        lines.append("## Cross-referenced concepts (appear in multiple source classes)")
        for c in cross[:10]:
            lines.append(f"- **{c['concept']}** — {', '.join(c['source_classes'])} ({c['count']} hits)")
        lines.append("")
    labels = {"memory": "Existing brain memory", "github": "GitHub repositories",
              "vuln_db": "Vulnerability database (NVD)", "academic": "Academic papers (arXiv cs.CR)"}
    for cls in ("memory", "vuln_db", "github", "academic"):
        items = by.get(cls, [])
        if not items:
            continue
        lines.append(f"## {labels.get(cls, cls)}  ({len(items)})")
        for f in items[:10]:
            cred = f.get("credibility", "")
            lines.append(f"- [{cred}] **{f['title']}** — {f['snippet'][:160]}".rstrip())
            if f.get("url"):
                lines.append(f"  <{f['url']}>")
        lines.append("")
    return "\n".join(lines)


# ── Orchestration (with bounded recursion) ───────────────────────────────────
def research_topic(objective: str, *, depth: int | None = None, budget: int | None = None,
                   synthesize: bool | None = None, _visited: set | None = None,
                   _ops: list | None = None) -> dict:
    depth = config.get("deepsearch.max_depth", 1) if depth is None else depth
    budget = config.get("deepsearch.budget", 12) if budget is None else budget
    synthesize = config.get("deepsearch.synthesize", False) if synthesize is None else synthesize
    _visited = _visited if _visited is not None else set()
    _ops = _ops if _ops is not None else [0]
    db.init_db()

    u = understand(objective)
    query = " ".join(u["keywords"][:6]) or objective
    findings: list[dict] = []
    if _ops[0] < budget:
        findings += gather_memory(objective, int(config.get("deepsearch.max_memory", 6))); _ops[0] += 1
    if _ops[0] < budget:
        findings += gather_cve(query, int(config.get("deepsearch.max_cves", 8))); _ops[0] += 1
    if _ops[0] < budget:
        findings += gather_github(query, int(config.get("deepsearch.max_repos", 8))); _ops[0] += 1
    if _ops[0] < budget and config.get("deepsearch.include_arxiv", True):
        try:
            from . import sources as S
            for e in S.fetch_arxiv(query, 5):
                findings.append({"source_class": "academic", "title": e["title"], "url": e["link"],
                                 "snippet": e["summary"][:300], "credibility": "high"})
        except Exception:
            pass
        _ops[0] += 1

    cross = _cross_reference(findings, u["keywords"])
    citations = [f["url"] for f in findings if f.get("url")]
    _link_graph(objective, findings)
    report_md = _report_md(u, findings, cross)

    llm_summary = None
    if synthesize and findings:
        try:
            from . import llm
            ctx = "\n".join(f"- ({f['source_class']}/{f.get('credibility','')}) {f['title']}: {f['snippet']}"
                            for f in findings[:10])
            from . import prompts as _prompts
            framed, _nonce = _prompts.frame_text(ctx)   # web snippets are untrusted
            msgs = [{"role": "system", "content": "You are a security research analyst. Summarise ONLY from the "
                     "provided sources; never invent CVEs or facts; note disagreements; cite source classes. "
                     + _prompts.injection_guard(_nonce)},
                    {"role": "user", "content": f"Topic: {objective}\nSources:\n{framed}\n\n"
                     "Write a concise technical synthesis (5-8 sentences)."}]
            out = llm.chat(msgs, max_tokens=600)
            llm_summary = (out.get("content") or "").strip()
            if llm_summary:
                report_md += f"\n## Synthesis (local model)\n{llm_summary}\n"
        except Exception:
            pass

    kid = _save(objective, report_md, cross, citations)

    # bounded recursion into the strongest discovered sub-concept
    sub_reports = []
    if depth > 0 and _ops[0] < budget:
        for c in cross[:1]:  # one sub-concept per level keeps it bounded
            sub = c["concept"]
            if sub in _visited or sub in set(u["keywords"][:2]):
                continue
            _visited.add(sub)
            sub_reports.append(research_topic(f"{sub} ({objective})", depth=depth - 1,
                                              budget=budget, synthesize=False,
                                              _visited=_visited, _ops=_ops))

    # persist a report file
    slug = re.sub(r"[^a-z0-9]+", "-", objective.lower())[:50].strip("-")
    rdir = HOME / "research"
    rdir.mkdir(parents=True, exist_ok=True)
    path = rdir / f"{slug}-{datetime.now(timezone.utc):%Y%m%d-%H%M%S}.md"
    try:
        path.write_text(report_md, encoding="utf-8")
    except Exception:
        path = None

    return {
        "objective": objective, "categories": u["categories"],
        "counts": {"total": len(findings),
                   "memory": sum(1 for f in findings if f["source_class"] == "memory"),
                   "vuln_db": sum(1 for f in findings if f["source_class"] == "vuln_db"),
                   "github": sum(1 for f in findings if f["source_class"] == "github"),
                   "academic": sum(1 for f in findings if f["source_class"] == "academic")},
        "cross_referenced": cross, "citations": citations[:12],
        "saved_knowledge_id": kid, "report_path": str(path) if path else None,
        "report_md": report_md, "llm_summary": llm_summary,
        "sub_topics": [s["objective"] for s in sub_reports], "ops_used": _ops[0],
    }
