"""CYBERSECURITY_ARCHIVE — a large, local, continuously-expanding library of
cybersecurity repositories, integrated into the existing CYBERIANT brain.

Integration (no duplicate databases):
- Repo CATALOGUE lives in a new `repos` table inside the same cyberiant.db.
- Repo DOCUMENTATION/CODE is ingested through the existing `ingest` pipeline, so
  it lands in `knowledge` + `vec_knowledge` + FTS5 and is retrievable by the
  existing `search`/`ask`/RRF retrieval. Provenance is the GitHub blob URL.
- Repo relationships are added to the existing NetworkX `graph`.

Safety: external repos are untrusted. We clone shallowly and READ files only —
never execute, build, or install anything. Suspicious repos are graded 'E' and
flagged for manual review, never auto-cloned.
"""
from __future__ import annotations

import os
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from . import config, db, github, ingest
from .db import now_iso

# ── Archive layout ───────────────────────────────────────────────────────────
CATEGORIES = [
    "00_CORE_KNOWLEDGE", "01_RED_TEAM", "02_PENETRATION_TESTING", "03_EXPLOIT_RESEARCH",
    "04_CVE_DATABASE", "05_PHP_SECURITY", "06_MYSQL_SECURITY", "07_WEB_APPLICATION_SECURITY",
    "08_NETWORK_SECURITY", "09_LINUX_SECURITY", "10_WINDOWS_SECURITY", "11_ACTIVE_DIRECTORY",
    "12_WIRELESS_SECURITY", "13_API_SECURITY", "14_CLOUD_SECURITY", "15_CONTAINER_SECURITY",
    "16_MALWARE_ANALYSIS", "17_REVERSE_ENGINEERING", "18_DIGITAL_FORENSICS", "19_BUG_BOUNTY",
    "20_KALI_LINUX", "21_SECURITY_TOOLS", "22_THREAT_INTELLIGENCE", "23_BLUE_TEAM",
    "24_INCIDENT_RESPONSE", "25_CRYPTOGRAPHY", "26_SECURE_CODING", "27_RESEARCH_PAPERS",
    "28_SECURITY_LABORATORIES", "29_DETECTION_RULES", "30_TECHNICAL_DOCUMENTATION",
    "31_GITHUB_REPOSITORIES", "32_LEARNING_MATERIAL", "99_ARCHIVE_METADATA",
]

# query, short knowledge-category tag, archive section
DISCOVERY: list[tuple[str, str, str]] = [
    ("topic:red-team stars:>80", "redteam", "01_RED_TEAM"),
    ("topic:penetration-testing stars:>150", "pentest", "02_PENETRATION_TESTING"),
    ("topic:exploit stars:>120", "exploit", "03_EXPLOIT_RESEARCH"),
    ("topic:exploit-development stars:>40", "exploit", "03_EXPLOIT_RESEARCH"),
    ("php security vulnerability in:name,description stars:>40", "php", "05_PHP_SECURITY"),
    ("mysql OR mariadb security in:name,description stars:>40", "mysql", "06_MYSQL_SECURITY"),
    ("topic:web-security stars:>150", "web", "07_WEB_APPLICATION_SECURITY"),
    ("sql injection in:name,description stars:>60", "web", "07_WEB_APPLICATION_SECURITY"),
    ("topic:network-security stars:>100", "network", "08_NETWORK_SECURITY"),
    ("linux privilege escalation in:name,description stars:>60", "linux", "09_LINUX_SECURITY"),
    ("windows privilege escalation in:name,description stars:>60", "windows", "10_WINDOWS_SECURITY"),
    ("active directory security in:name,description stars:>60", "adsec", "11_ACTIVE_DIRECTORY"),
    ("topic:wifi-security stars:>40", "wireless", "12_WIRELESS_SECURITY"),
    ("topic:api-security stars:>60", "api", "13_API_SECURITY"),
    ("topic:cloud-security stars:>100", "cloud", "14_CLOUD_SECURITY"),
    ("topic:container-security stars:>60", "container", "15_CONTAINER_SECURITY"),
    ("kubernetes security in:name,description stars:>80", "container", "15_CONTAINER_SECURITY"),
    ("topic:malware-analysis stars:>80", "malware", "16_MALWARE_ANALYSIS"),
    ("topic:reverse-engineering stars:>150", "reversing", "17_REVERSE_ENGINEERING"),
    ("topic:digital-forensics stars:>60", "forensics", "18_DIGITAL_FORENSICS"),
    ("topic:bug-bounty stars:>150", "bugbounty", "19_BUG_BOUNTY"),
    ("kali linux tools in:name,description stars:>60", "kali", "20_KALI_LINUX"),
    ("topic:security-tools stars:>200", "tools", "21_SECURITY_TOOLS"),
    ("topic:threat-intelligence stars:>80", "threatintel", "22_THREAT_INTELLIGENCE"),
    ("topic:blue-team stars:>60", "blueteam", "23_BLUE_TEAM"),
    ("topic:incident-response stars:>80", "ir", "24_INCIDENT_RESPONSE"),
    ("topic:cryptography stars:>200", "crypto", "25_CRYPTOGRAPHY"),
    ("secure coding in:name,description stars:>80", "securecoding", "26_SECURE_CODING"),
    ("topic:detection-rules stars:>40", "detection", "29_DETECTION_RULES"),
    ("awesome security in:name stars:>300", "awesome", "00_CORE_KNOWLEDGE"),
    ("topic:ctf stars:>150", "ctf", "28_SECURITY_LABORATORIES"),
    ("topic:osint stars:>150", "threatintel", "22_THREAT_INTELLIGENCE"),
]

# High-value named collections to guarantee in the catalogue (owner/name -> section)
PRIORITY: list[tuple[str, str, str]] = [
    ("danielmiessler/SecLists", "tools", "21_SECURITY_TOOLS"),
    ("swisskyrepo/PayloadsAllTheThings", "web", "07_WEB_APPLICATION_SECURITY"),
    ("projectdiscovery/nuclei", "tools", "21_SECURITY_TOOLS"),
    ("projectdiscovery/nuclei-templates", "detection", "29_DETECTION_RULES"),
    ("rapid7/metasploit-framework", "exploit", "03_EXPLOIT_RESEARCH"),
    ("fortra/impacket", "network", "08_NETWORK_SECURITY"),
    ("SpecterOps/BloodHound", "adsec", "11_ACTIVE_DIRECTORY"),
    ("nmap/nmap", "network", "08_NETWORK_SECURITY"),
    ("zaproxy/zaproxy", "web", "07_WEB_APPLICATION_SECURITY"),
    ("sqlmapproject/sqlmap", "web", "07_WEB_APPLICATION_SECURITY"),
    ("ffuf/ffuf", "web", "07_WEB_APPLICATION_SECURITY"),
    ("NationalSecurityAgency/ghidra", "reversing", "17_REVERSE_ENGINEERING"),
    ("Gallopsled/pwntools", "exploit", "03_EXPLOIT_RESEARCH"),
    ("Hack-with-Github/Awesome-Hacking", "awesome", "00_CORE_KNOWLEDGE"),
    ("enaqx/awesome-pentest", "awesome", "00_CORE_KNOWLEDGE"),
    ("sbilly/awesome-security", "awesome", "00_CORE_KNOWLEDGE"),
    ("qazbnm456/awesome-web-security", "web", "07_WEB_APPLICATION_SECURITY"),
    ("rshipp/awesome-malware-analysis", "malware", "16_MALWARE_ANALYSIS"),
    ("meirwah/awesome-incident-response", "ir", "24_INCIDENT_RESPONSE"),
    ("hslatman/awesome-threat-intelligence", "threatintel", "22_THREAT_INTELLIGENCE"),
    ("yeyintminthuhtut/Awesome-Red-Teaming", "redteam", "01_RED_TEAM"),
    ("fabacab/awesome-cybersecurity-blueteam", "blueteam", "23_BLUE_TEAM"),
    ("mitre/cti", "threatintel", "22_THREAT_INTELLIGENCE"),
    ("redcanaryco/atomic-red-team", "detection", "29_DETECTION_RULES"),
    ("LOLBAS-Project/LOLBAS", "windows", "10_WINDOWS_SECURITY"),
    ("GTFOBins/GTFOBins.github.io", "linux", "09_LINUX_SECURITY"),
    ("OWASP/CheatSheetSeries", "securecoding", "26_SECURE_CODING"),
    ("carlospolop/PEASS-ng", "linux", "09_LINUX_SECURITY"),
]

# Names/descriptions matching these get graded 'E' and flagged for manual review.
SUSPICIOUS = ["ransomware builder", "ransomware-builder", "stealer", "token grabber",
              "tokengrabber", "rat builder", "botnet", "crypto miner", "cryptominer",
              "keylogger builder", "silent miner", "credential stealer", "discord stealer",
              # C2 / offensive tooling — catalog for awareness but never auto-clone/execute
              "cobaltstrike", "cobalt strike", "beacon source", "c2 framework",
              "shellcode loader", "malware builder", "undetectable payload", "fud "]

CODE_INGEST_EXT = {".md", ".markdown", ".rst", ".txt", ".adoc",
                   ".py", ".php", ".sql", ".sh", ".ps1", ".yaml", ".yml",
                   ".json", ".conf", ".ini", ".toml"}
SKIP_DIRS = {".git", "node_modules", "vendor", "dist", "build", "out", "target",
             "__pycache__", ".venv", "venv", "env", ".idea", ".vscode",
             "site-packages", "third_party", "bin", "obj"}
MAX_FILES_PER_REPO = 250
MAX_TEXT_PER_REPO = 14_000_000  # richer capture for payload/attack-dense repos


# ── Paths & structure ────────────────────────────────────────────────────────
def root() -> Path:
    from .paths import HOME
    return Path(str(config.get("archive.root") or (HOME / "archive"))).expanduser()


def create_structure() -> Path:
    r = root()
    for c in CATEGORIES:
        (r / c).mkdir(parents=True, exist_ok=True)
    (r / "99_ARCHIVE_METADATA").mkdir(parents=True, exist_ok=True)
    (r / "31_GITHUB_REPOSITORIES").mkdir(parents=True, exist_ok=True)
    return r


# ── Schema ───────────────────────────────────────────────────────────────────
ARCHIVE_SCHEMA = """
CREATE TABLE IF NOT EXISTS repos (
  id INTEGER PRIMARY KEY,
  full_name TEXT UNIQUE,
  url TEXT, clone_url TEXT, description TEXT, homepage TEXT,
  language TEXT, license TEXT, topics TEXT,
  stars INTEGER DEFAULT 0, forks INTEGER DEFAULT 0, open_issues INTEGER DEFAULT 0,
  size_kb INTEGER DEFAULT 0, default_branch TEXT,
  pushed_at TEXT, created_at TEXT, repo_updated_at TEXT, archived_flag INTEGER DEFAULT 0,
  category TEXT, section TEXT,
  quality_grade TEXT, quality_score REAL, quality_reasons TEXT, flags TEXT,
  status TEXT DEFAULT 'cataloged',     -- cataloged|approved|cloned|indexed|rejected|flagged
  local_path TEXT, etag TEXT,
  discovered_via TEXT, provenance TEXT,
  indexed_chunks INTEGER DEFAULT 0,
  first_seen TEXT, last_checked TEXT, last_indexed TEXT
);
CREATE INDEX IF NOT EXISTS idx_repos_section ON repos(section);
CREATE INDEX IF NOT EXISTS idx_repos_grade   ON repos(quality_grade);
CREATE INDEX IF NOT EXISTS idx_repos_status  ON repos(status);
"""


def ensure_schema(conn) -> None:
    conn.executescript(ARCHIVE_SCHEMA)
    conn.commit()


# ── Quality assessment (A–E) ─────────────────────────────────────────────────
def _days_since(iso: str) -> float | None:
    if not iso:
        return None
    try:
        dt = datetime.fromisoformat(iso.replace("Z", "+00:00"))
        return (datetime.now(timezone.utc) - dt).total_seconds() / 86400.0
    except Exception:
        return None


def assess(repo: dict) -> tuple[str, float, list[str], list[str]]:
    """Return (grade, score, reasons, flags)."""
    reasons: list[str] = []
    flags: list[str] = []
    name = (repo.get("full_name") or "").lower()
    desc = (repo.get("description") or "").lower()
    for kw in SUSPICIOUS:
        if kw in name or kw in desc:
            flags.append(f"suspicious:{kw}")

    stars = int(repo.get("stars", 0) or 0)
    score = 0.0
    if stars >= 2000:
        score += 3.0; reasons.append("very popular")
    elif stars >= 500:
        score += 2.2; reasons.append("popular")
    elif stars >= 100:
        score += 1.5
    elif stars >= 20:
        score += 0.8
    else:
        reasons.append("low stars")

    days = _days_since(repo.get("pushed_at", ""))
    if days is not None:
        if days <= 180:
            score += 2.0; reasons.append("actively maintained")
        elif days <= 365:
            score += 1.2; reasons.append("maintained")
        elif days <= 730:
            score += 0.5
        else:
            reasons.append("stale")

    if repo.get("license"):
        score += 0.6
    else:
        reasons.append("no license")
    if repo.get("description"):
        score += 0.3
    if repo.get("archived_flag"):
        score -= 0.8; reasons.append("archived upstream")

    if flags:
        grade = "E"
    elif score >= 4.0:
        grade = "A"
    elif score >= 2.6:
        grade = "B"
    elif score >= 1.3:
        grade = "C"
    else:
        grade = "D"
    # very stale demotion
    if days is not None and days > 365 * 3 and grade in ("A", "B"):
        grade = "D"; reasons.append("outdated (>3y)")
    return grade, round(score, 2), reasons, flags


# ── Cataloguing ──────────────────────────────────────────────────────────────
def _upsert(conn, repo: dict, *, category: str, section: str, discovered_via: str) -> str:
    grade, score, reasons, flags = assess(repo)
    status = "flagged" if flags else "cataloged"
    now = now_iso()
    existing = conn.execute("SELECT id, status FROM repos WHERE full_name=?",
                            (repo["full_name"],)).fetchone()
    fields = dict(
        full_name=repo["full_name"], url=repo["url"], clone_url=repo.get("clone_url", ""),
        description=repo.get("description", ""), homepage=repo.get("homepage", ""),
        language=repo.get("language", ""), license=repo.get("license", ""),
        topics=repo.get("topics", ""), stars=repo.get("stars", 0), forks=repo.get("forks", 0),
        open_issues=repo.get("open_issues", 0), size_kb=repo.get("size_kb", 0),
        default_branch=repo.get("default_branch", "main"), pushed_at=repo.get("pushed_at", ""),
        created_at=repo.get("created_at", ""), repo_updated_at=repo.get("repo_updated_at", ""),
        archived_flag=repo.get("archived_flag", 0), category=category, section=section,
        quality_grade=grade, quality_score=score, quality_reasons="; ".join(reasons),
        flags="; ".join(flags), discovered_via=discovered_via, provenance=repo["url"],
        last_checked=now,
    )
    if existing:
        # keep clone/index status if already further along
        keep_status = existing["status"] if existing["status"] in ("approved", "cloned", "indexed", "rejected") else status
        sets = ",".join(f"{k}=:{k}" for k in fields)
        conn.execute(f"UPDATE repos SET {sets}, status=:status WHERE full_name=:full_name",
                     {**fields, "status": keep_status})
        return "updated"
    conn.execute(
        f"INSERT INTO repos({','.join(fields)},status,first_seen) "
        f"VALUES({','.join(':' + k for k in fields)},:status,:first_seen)",
        {**fields, "status": status, "first_seen": now},
    )
    return "new"


def discover(max_queries: int | None = None, per_query: int | None = None,
             queries: list[tuple[str, str, str]] | None = None) -> dict:
    """Run GitHub discovery searches and catalogue results. Search-API only."""
    create_structure()
    per_query = per_query or int(config.get("archive.discovery_per_query", 50))
    qlist = queries or DISCOVERY
    if max_queries:
        qlist = qlist[:max_queries]
    conn = db.connect()
    ensure_schema(conn)
    new = updated = seen = 0
    ran = 0
    try:
        for query, cat, section in qlist:
            items = github.search_repositories(query, per_page=per_query, pages=1)
            ran += 1
            for it in items:
                norm = github.normalize(it)
                if not norm.get("full_name"):
                    continue
                seen += 1
                res = _upsert(conn, norm, category=cat, section=section, discovered_via=query)
                if res == "new":
                    new += 1
                else:
                    updated += 1
            conn.commit()
    finally:
        conn.close()
    return {"queries_run": ran, "results_seen": seen, "new": new, "updated": updated}


def seed_priority() -> dict:
    """Guarantee the named priority collections are catalogued (uses core API)."""
    conn = db.connect()
    ensure_schema(conn)
    added = skipped = failed = 0
    try:
        for full, cat, section in PRIORITY:
            if conn.execute("SELECT 1 FROM repos WHERE full_name=?", (full,)).fetchone():
                skipped += 1
                continue
            status, data, etag = github.get_repo(full)
            if status == 200 and data:
                norm = github.normalize(data)
                norm["topics"] = ",".join(data.get("topics", []) or [])
                _upsert(conn, norm, category=cat, section=section, discovered_via="priority-seed")
                conn.commit()
                added += 1
            else:
                failed += 1
    finally:
        conn.close()
    return {"added": added, "already_present": skipped, "failed": failed}


# ── Catalogue queries ────────────────────────────────────────────────────────
def catalog_stats() -> dict:
    conn = db.connect()
    ensure_schema(conn)
    try:
        total = conn.execute("SELECT COUNT(*) FROM repos").fetchone()[0]
        by_grade = {r[0]: r[1] for r in conn.execute(
            "SELECT quality_grade, COUNT(*) FROM repos GROUP BY quality_grade")}
        by_status = {r[0]: r[1] for r in conn.execute(
            "SELECT status, COUNT(*) FROM repos GROUP BY status")}
        by_section = {r[0]: r[1] for r in conn.execute(
            "SELECT section, COUNT(*) FROM repos GROUP BY section ORDER BY COUNT(*) DESC")}
        indexed_chunks = conn.execute("SELECT COALESCE(SUM(indexed_chunks),0) FROM repos").fetchone()[0]
        return {"total": total, "by_grade": by_grade, "by_status": by_status,
                "by_section": by_section, "indexed_chunks": indexed_chunks}
    finally:
        conn.close()


def search_catalog(query: str, limit: int = 25) -> list[dict]:
    conn = db.connect()
    ensure_schema(conn)
    like = f"%{query.lower()}%"
    try:
        rows = conn.execute(
            "SELECT full_name,description,stars,language,license,quality_grade,section,status,url "
            "FROM repos WHERE lower(full_name) LIKE ? OR lower(description) LIKE ? "
            "OR lower(topics) LIKE ? OR lower(category) LIKE ? "
            "ORDER BY (quality_grade='A') DESC, stars DESC LIMIT ?",
            (like, like, like, like, limit),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def list_by_category(section_or_tag: str, limit: int = 50) -> list[dict]:
    conn = db.connect()
    ensure_schema(conn)
    like = f"%{section_or_tag.lower()}%"
    try:
        rows = conn.execute(
            "SELECT full_name,description,stars,quality_grade,status,url FROM repos "
            "WHERE lower(section) LIKE ? OR lower(category) LIKE ? ORDER BY stars DESC LIMIT ?",
            (like, like, limit),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def get_record(full_name: str) -> dict | None:
    conn = db.connect()
    ensure_schema(conn)
    try:
        row = conn.execute("SELECT * FROM repos WHERE lower(full_name)=lower(?)",
                           (full_name,)).fetchone()
        if not row:
            row = conn.execute("SELECT * FROM repos WHERE lower(full_name) LIKE ? LIMIT 1",
                               (f"%{full_name.lower()}%",)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def duplicates() -> list[dict]:
    """Repos that look like forks/duplicates of one another (same short name)."""
    conn = db.connect()
    ensure_schema(conn)
    try:
        rows = conn.execute("SELECT full_name, stars FROM repos").fetchall()
    finally:
        conn.close()
    buckets: dict[str, list[tuple[str, int]]] = {}
    for r in rows:
        short = r["full_name"].split("/")[-1].lower()
        buckets.setdefault(short, []).append((r["full_name"], r["stars"]))
    return [{"name": k, "repos": sorted(v, key=lambda x: -x[1])}
            for k, v in buckets.items() if len(v) > 1]


# ── Clone + ingest (untrusted: read-only, never executed) ────────────────────
def _git(args: list[str], cwd: str | None = None, timeout: int = 600) -> tuple[int, str]:
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0")
    try:
        p = subprocess.run(["git"] + args, cwd=cwd, env=env, timeout=timeout,
                           capture_output=True, text=True)
        return p.returncode, (p.stdout + p.stderr)
    except Exception as e:  # noqa: BLE001
        return 1, str(e)


def clone_repo(full_name: str) -> dict:
    """Shallow, hook-disabled clone of an approved repo. Never runs repo code."""
    rec = get_record(full_name)
    if not rec:
        return {"error": f"{full_name} not in catalogue"}
    if rec["quality_grade"] == "E" or rec["flags"]:
        return {"error": f"{full_name} is flagged ({rec['flags']}); manual review required", "flagged": True}
    max_mb = int(config.get("archive.max_clone_mb", 500))
    if rec["size_kb"] and rec["size_kb"] / 1024 > max_mb:
        return {"error": f"{full_name} is {round(rec['size_kb']/1024)} MB > max_clone_mb ({max_mb}); skipped", "too_big": True}
    dest = root() / "31_GITHUB_REPOSITORIES" / rec["full_name"].replace("/", "~")
    depth = int(config.get("archive.clone_depth", 1))
    if dest.exists():
        code, out = _git(["-C", str(dest), "pull", "--ff-only", "--depth", str(depth)], timeout=600)
    else:
        dest.parent.mkdir(parents=True, exist_ok=True)
        url = rec["clone_url"] or (rec["url"] + ".git")
        code, out = _git(["-c", "core.hooksPath=", "clone", "--depth", str(depth),
                          "--single-branch", url, str(dest)], timeout=900)
    if code != 0:
        return {"error": f"git failed: {out[-300:]}"}
    conn = db.connect()
    ensure_schema(conn)
    try:
        conn.execute("UPDATE repos SET status='cloned', local_path=? WHERE full_name=?",
                     (str(dest), rec["full_name"]))
        conn.commit()
    finally:
        conn.close()
    return {"cloned": rec["full_name"], "path": str(dest)}


def _grade_conf(grade: str) -> float:
    return {"A": 0.75, "B": 0.6, "C": 0.5, "D": 0.4, "E": 0.2}.get(grade, 0.5)


def ingest_repo(full_name: str) -> dict:
    """Extract documentation/source from a cloned repo into the brain (read-only)."""
    rec = get_record(full_name)
    if not rec:
        return {"error": f"{full_name} not in catalogue"}
    path = rec.get("local_path")
    if not path or not Path(path).exists():
        res = clone_repo(full_name)
        if "error" in res:
            return res
        rec = get_record(full_name)
        path = rec["local_path"]
    base = Path(path)
    conf = _grade_conf(rec["quality_grade"])
    max_file = int(config.get("archive.max_file_mb", 2)) * 1_000_000
    branch = rec.get("default_branch") or "main"
    added = skipped = files = 0
    text_budget = MAX_TEXT_PER_REPO
    # prioritise docs first (README/markdown), then code
    def priority(p: Path) -> int:
        n = p.name.lower()
        if n.startswith("readme"):
            return 0
        if p.suffix.lower() in {".md", ".markdown", ".rst", ".txt", ".adoc"}:
            return 1
        return 2
    candidates: list[Path] = []
    for p in base.rglob("*"):
        if not p.is_file():
            continue
        if any(part in SKIP_DIRS for part in p.parts):
            continue
        if p.suffix.lower() not in CODE_INGEST_EXT:
            continue
        try:
            if p.stat().st_size > max_file:
                continue
        except OSError:
            continue
        candidates.append(p)
    candidates.sort(key=priority)
    for p in candidates[:MAX_FILES_PER_REPO]:
        if text_budget <= 0:
            break
        rel = p.relative_to(base).as_posix()
        src = f"{rec['url']}/blob/{branch}/{rel}"
        try:
            r = ingest.ingest_file(p, category=rec["category"], source=src,
                                   confidence=conf, verification="archived")
            added += r.get("added", 0)
            skipped += r.get("skipped", 0)
            files += 1
            text_budget -= p.stat().st_size
        except Exception:  # noqa: BLE001
            continue
    conn = db.connect()
    ensure_schema(conn)
    try:
        conn.execute("UPDATE repos SET status='indexed', last_indexed=?, "
                     "indexed_chunks=indexed_chunks+? WHERE full_name=?",
                     (now_iso(), added, rec["full_name"]))
        conn.commit()
    finally:
        conn.close()
    _graph_link(rec)
    return {"repo": rec["full_name"], "files_ingested": files, "chunks_added": added,
            "chunks_skipped": skipped}


def _graph_link(rec: dict) -> None:
    """Add repo relationships to the existing knowledge graph (best-effort)."""
    try:
        from . import graph as _graph
        g = _graph._load()
        node = rec["full_name"]
        g.add_node(node, kind="repo")
        g.add_node(rec["section"], kind="section")
        g.add_edge(node, rec["section"], rel="category")
        if rec.get("language"):
            g.add_node(rec["language"], kind="language")
            g.add_edge(node, rec["language"], rel="language")
        for t in (rec.get("topics") or "").split(","):
            t = t.strip()
            if t:
                g.add_node(t, kind="topic")
                g.add_edge(node, t, rel="topic")
        _graph._save(g)
    except Exception:  # noqa: BLE001
        pass


def approve_and_index(grades: list[str] | None = None, limit: int = 10,
                      section: str | None = None) -> dict:
    """Clone + index the top-ranked approved repos (auto-approve by grade)."""
    grades = grades or list(config.get("archive.auto_approve_grades", ["A", "B"]))
    conn = db.connect()
    ensure_schema(conn)
    gmarks = ",".join("?" * len(grades))
    params: list = list(grades)
    sql = (f"SELECT full_name FROM repos WHERE quality_grade IN ({gmarks}) "
           f"AND status IN ('cataloged','approved','cloned') AND (flags IS NULL OR flags='')")
    if section:
        sql += " AND (lower(section) LIKE ? OR lower(category) LIKE ?)"
        params += [f"%{section.lower()}%", f"%{section.lower()}%"]
    sql += " ORDER BY stars DESC LIMIT ?"
    params.append(limit)
    try:
        names = [r[0] for r in conn.execute(sql, params).fetchall()]
    finally:
        conn.close()
    results = []
    for n in names:
        results.append(ingest_repo(n))
    return {"processed": len(results), "results": results}


# ── Maintenance ──────────────────────────────────────────────────────────────
def verify() -> dict:
    """Integrity checks on the catalogue + archive directory."""
    conn = db.connect()
    ensure_schema(conn)
    try:
        total = conn.execute("SELECT COUNT(*) FROM repos").fetchone()[0]
        flagged = conn.execute("SELECT COUNT(*) FROM repos WHERE quality_grade='E' OR flags!=''").fetchone()[0]
        cloned = conn.execute("SELECT full_name, local_path FROM repos WHERE status IN ('cloned','indexed')").fetchall()
    finally:
        conn.close()
    missing = [r["full_name"] for r in cloned if r["local_path"] and not Path(r["local_path"]).exists()]
    r = root()
    structure_ok = r.exists() and all((r / c).exists() for c in CATEGORIES)
    return {"catalogued": total, "flagged_for_review": flagged,
            "cloned_or_indexed": len(cloned), "missing_local_dirs": missing,
            "structure_ok": structure_ok, "archive_root": str(r)}


def storage() -> dict:
    r = root()
    total = 0
    if r.exists():
        for p in r.rglob("*"):
            try:
                if p.is_file():
                    total += p.stat().st_size
            except OSError:
                pass
    du = None
    try:
        probe = (r.drive + "\\") if r.drive else str(r if r.exists() else Path.home())
        du = shutil.disk_usage(probe)
    except Exception:  # noqa: BLE001
        pass
    return {"archive_bytes": total, "archive_mb": round(total / 1e6, 1),
            "disk_free_gb": round(du.free / 1e9, 1) if du else None,
            "root": str(r)}
