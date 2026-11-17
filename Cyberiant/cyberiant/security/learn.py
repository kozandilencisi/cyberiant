"""Continuous learning: turn trusted sources and past experience into knowledge.

This is the engine that keeps the knowledge base (knowledge.py) current. It ingests, as
TEXT only (never executing anything), from:
* the threat-intelligence feeds (threatintel.py),
* CVE detail from NVD (intel.py),
* local security documentation (the repo's own references, your notes),
* your own past investigations and corrections (experience).

Quality control is in the knowledge base: dedup by hash + near-dup cosine, trust levels,
and corroboration (a fact from two trusted sources is marked verified). Learning runs on
demand or on a schedule you set — nothing here runs unattended on its own, and nothing
retrains the model (that is the separate, human-gated training pipeline).
"""
from __future__ import annotations

import time
from collections.abc import Callable
from pathlib import Path

from .knowledge import Doc, KnowledgeBase

Progress = Callable[[str], None]
# Map a source/topic to a specialization area for the dashboard.
_DOMAINS = {"web": ["xss", "sql", "injection", "ssrf", "csrf", "owasp", "http", "api"],
            "ad": ["active directory", "kerberos", "ntlm", "ldap", "domain controller"],
            "network": ["nmap", "port", "smb", "rdp", "firewall", "dns", "tls"],
            "cloud": ["aws", "azure", "gcp", "s3", "iam", "kubernetes", "container"],
            "malware": ["malware", "ransomware", "rootkit", "trojan", "payload", "c2"],
            "crypto": ["encryption", "cipher", "tls", "hash", "certificate"]}


def _domain_of(text: str) -> str:
    t = text.lower()
    best, score = "", 0
    for dom, kws in _DOMAINS.items():
        n = sum(1 for kw in kws if kw in t)
        if n > score:
            best, score = dom, n
    return best


def ingest_threat_intel(kb: KnowledgeBase, items: list[dict], trust: str = "community") -> dict:
    """Turn threat-intel feed items into knowledge (news is community-trust)."""
    docs = []
    for it in items:
        text = f"{it.get('title', '')}. {it.get('summary', '')}".strip()
        if len(text) < 40:
            continue
        docs.append(Doc(text=text, source=it.get("feed", "threat-intel"), source_type="intel",
                        trust=trust, title=it.get("title", "")[:200], url=it.get("link", ""),
                        cves=it.get("cves") or [], domain=_domain_of(text)))
    return kb.ingest(docs)


def ingest_cve(kb: KnowledgeBase, intel, cve: str) -> dict:
    """Fetch NVD detail for a CVE and index it (official trust)."""
    data = intel.nvd_cve(cve)
    if not data or not data.get("description"):
        return {"added": 0, "skipped": 0}
    text = (f"{cve}: {data['description']} "
            f"CVSS {data.get('cvss')}. Weaknesses: {', '.join(data.get('cwe', []))}.")
    return kb.ingest([Doc(text=text, source="NVD", source_type="cve", trust="official",
                          title=cve, url=f"https://nvd.nist.gov/vuln/detail/{cve}",
                          cves=[cve], domain=_domain_of(text))])


def ingest_file(kb: KnowledgeBase, path: Path, source: str = "", trust: str = "trusted",
                guard=None) -> dict:
    """Index a local text/markdown document (your notes, a reference). Text only.

    Never follows a symlink, and (when a PathGuard is given) re-checks the REAL resolved
    path, so a file like ``notes.md`` symlinked to ``~/.ssh/id_rsa`` cannot be read in."""
    path = Path(path)
    try:
        if path.is_symlink() or path.suffix.lower() not in (".md", ".txt", ".rst", ".adoc"):
            return {"added": 0, "skipped": 0}
        real = path.resolve()
        if real.is_symlink() or path.stat().st_size > 1_000_000:
            return {"added": 0, "skipped": 0}
        if guard is not None:
            guard.check(real)                 # must be inside allowed roots and not a secret name
        text = real.read_text(encoding="utf-8", errors="replace")
    except (OSError, PermissionError):
        return {"added": 0, "skipped": 0}
    title = path.stem.replace("-", " ").replace("_", " ").title()
    return kb.ingest([Doc(text=text, source=source or path.name, source_type="doc", trust=trust,
                          title=title, domain=_domain_of(text))])


def ingest_dir(kb: KnowledgeBase, root: Path, trust: str = "trusted", guard=None,
               max_files: int = 2000, progress: Progress = lambda _s: None) -> dict:
    """Index every .md/.txt doc under a folder (e.g. the repo's security references).
    Skips symlinks, re-validates each file against the PathGuard, and is bounded."""
    root = Path(root)
    added = skipped = files = 0
    for p in sorted(root.rglob("*")):
        if p.is_symlink():                    # don't follow links (dirs or files)
            continue
        if p.is_file() and p.suffix.lower() in (".md", ".txt", ".rst"):
            r = ingest_file(kb, p, source=f"{root.name}/{p.name}", trust=trust, guard=guard)
            added += r["added"]
            skipped += r["skipped"]
            files += 1
            if files % 10 == 0:
                progress(f"  …{files} docs")
            if files >= max_files:
                break
    return {"added": added, "skipped": skipped, "files": files}


def record_experience(kb: KnowledgeBase, lesson: str, topic: str = "", verified: bool = True) -> dict:
    """Store something learned from an investigation or a user correction. Experience is
    trusted (it is your own verified knowledge) and tagged so it can be reviewed."""
    text = lesson.strip()
    if len(text) < 10:
        return {"added": 0, "skipped": 0}
    res = kb.ingest([Doc(text=text, source="experience", source_type="experience",
                         trust="experience", title=(topic or "Lesson learned")[:120],
                         domain=_domain_of(text))])
    return res


def ingest_findings(kb: KnowledgeBase, findings: list) -> dict:
    """Index confirmed findings as experience, so patterns you've seen inform future triage."""
    docs = []
    for f in findings:
        if f.status not in ("confirmed", "fixed"):
            continue
        text = (f"{f.title} ({f.category}) at {f.location}. {f.description[:300]} "
                f"Fix: {f.recommendation[:200]}")
        docs.append(Doc(text=text, source="past-finding", source_type="experience",
                        trust="experience", title=f.title[:120], cves=f.cve,
                        domain=_domain_of(text)))
    return kb.ingest(docs) if docs else {"added": 0, "skipped": 0}


def learn_cycle(kb: KnowledgeBase, threat_intel, intel, *, max_cves: int = 15,
                progress: Progress = lambda _s: None) -> dict:
    """One learning pass: refresh feeds, index new intel and the CVEs it mentions, with
    official NVD detail for those CVEs. Returns a summary for the dashboard/log."""
    started = time.time()
    progress("Refreshing threat-intelligence feeds…")
    feed_res = threat_intel.refresh()
    progress("Indexing new intelligence…")
    items = threat_intel.latest(limit=100)
    ti_res = ingest_threat_intel(kb, items)
    # Index official detail for CVEs mentioned in recent intel (capped for the CPU/hardware).
    cves = []
    for it in items:
        for c in it.get("cves", []):
            if c not in cves:
                cves.append(c)
    cve_added = 0
    for cve in cves[:max_cves]:
        progress(f"Indexing {cve}…")
        cve_added += ingest_cve(kb, intel, cve).get("added", 0)
    kb.reembed_missing()
    summary = {"feeds_refreshed": feed_res.get("feeds", 0), "new_intel_items": feed_res.get("new_items", 0),
               "intel_chunks_added": ti_res["added"], "cves_indexed": cve_added,
               "knowledge_chunks": kb.stats()["chunks"], "verified": kb.stats()["verified"],
               "seconds": round(time.time() - started, 1)}
    kb._log("learn_cycle", str(summary))
    return summary
