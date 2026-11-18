"""External learning resources: pull curated security reference repositories into the
knowledge base for self-study.

Some of the best defensive learning material is public: curated collections of real,
disclosed vulnerability reports (e.g. HackerOne disclosures grouped by bug class). This
module lets CYBERIANT pull such a repository and index its **markdown/text only** into the RAG
knowledge base.

Safety model (this is untrusted third-party content):
- **Text only, never executed.** Only ``.md``/``.txt`` files are read; any code in the repo
  (``*.py`` etc.) is ignored and never run. Cloning is a plain, fixed-argument ``git clone``
  (which does not run the repo's hooks or code); the archive fallback reads members in memory
  and never writes them to disk.
- **Community trust.** Everything pulled is stored at ``community`` trust and marked
  not-verified, so it enriches *retrieval* but can never enter the fine-tuning set.
- **Bounded.** Shallow clone, capped file count and per-file size, with a timeout.
- Only ``https://github.com/<owner>/<repo>`` URLs (or a registered name) are accepted, so this
  can't be pointed at an internal host.
"""
from __future__ import annotations

import io
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
import urllib.parse
import urllib.request
from collections.abc import Callable
from pathlib import Path

from .knowledge import Doc, KnowledgeBase
from .learn import _domain_of

Progress = Callable[[str], None]

_TEXT_SUFFIXES = (".md", ".txt")
_MAX_FILE_BYTES = 1_000_000
_MAX_FILES = 300
_MAX_ARCHIVE_BYTES = 80_000_000
_MAX_UNPACKED_BYTES = 300_000_000    # cumulative decompressed bytes we will walk through
_MAX_MEMBERS = 50_000                # tar members we will iterate (bomb guard)
_UNPACK_TIME_BUDGET = 120            # seconds to spend reading an archive
_CLONE_TIMEOUT = 180

# Curated external learning resources ("education packages"), pulled on demand only. All are
# free, reputable, text-rich (markdown/txt) and primarily defensive/educational. Everything
# pulled is stored at community trust (untrusted): it enriches RETRIEVAL only and is never used
# for model training. Fields:
#   title/url/note  — display + the only accepted source (https://github.com/<owner>/<repo>)
#   domain          — specialization bucket for the dashboard (web, mobile, defense, general…)
#   prefer          — path substrings to index first for huge repos (bounds the one-time embed)
#   links           — True if the repo is a curated link list / write-up index worth URL-harvesting
#                     (its value is pages-of-pages of external educational URLs to fetch)
RESOURCES: dict[str, dict] = {
    # ---- real-world disclosed reports & write-up indexes (defensive learning) --------------
    "hackerone-reports": {
        "title": "HackerOne disclosed reports (reddelexc/hackerone-reports)",
        "url": "https://github.com/reddelexc/hackerone-reports",
        "note": "Top publicly-disclosed HackerOne bug-bounty reports grouped by vulnerability "
                "type (XSS, SSRF, IDOR, …) — real-world, defensive learning material for "
                "authorized testing. Maps onto the bug-bounty-methodology skill.",
        # Index the by-vulnerability-type breakdowns, the all-time tops, and the README — the
        # highest-value learning material — rather than every per-program list (keeps the
        # one-time embedding bounded). Pass all_files=True to index everything.
        "prefer": ["tops_by_bug_type", "tops_100", "readme"],
        "domain": "web", "links": True,
    },
    "bug-bounty-writeups": {
        "title": "Bug bounty write-ups index (alexbieber/Bug_Bounty_writeups)",
        "url": "https://github.com/alexbieber/Bug_Bounty_writeups",
        "note": "A curated INDEX of disclosed bug-bounty write-ups by vulnerability class "
                "(XSS, CSRF, LFI, SSRF, SQLi, IDOR, RCE, auth bypass, …). The index links to "
                "external articles; harvesting also fetches the reachable ones. Defensive "
                "learning for authorized testing.",
        "domain": "web", "links": True,
    },
    # ---- OWASP authoritative guides & standards (defensive) --------------------------------
    "owasp-cheatsheets": {
        "title": "OWASP Cheat Sheet Series",
        "url": "https://github.com/OWASP/CheatSheetSeries",
        "note": "OWASP's authoritative defensive cheat sheets (secure coding, auth, crypto, "
                "headers, input handling). Excellent hardening guidance.",
        "prefer": ["cheatsheets"], "domain": "web",
    },
    "owasp-wstg": {
        "title": "OWASP Web Security Testing Guide (WSTG)",
        "url": "https://github.com/OWASP/wstg",
        "note": "The authoritative methodology for testing web-app security — per-area test "
                "cases for auth, session, input, access control and more. Defensive/testing.",
        "prefer": ["document"], "domain": "web",
    },
    "owasp-asvs": {
        "title": "OWASP Application Security Verification Standard (ASVS)",
        "url": "https://github.com/OWASP/ASVS",
        "note": "A catalogue of application-security requirements/controls to verify against — "
                "the backbone of secure-design and security-requirement work.",
        "prefer": ["en", "5.0", "4.0"], "domain": "web",
    },
    "owasp-api-top10": {
        "title": "OWASP API Security Top 10",
        "url": "https://github.com/OWASP/API-Security",
        "note": "The top API-specific risks (BOLA/IDOR, broken auth, excessive data exposure, "
                "mass assignment…) with defensive guidance. Core for the login/API surface.",
        "prefer": ["en", "editions"], "domain": "web",
    },
    "owasp-top10": {
        "title": "OWASP Top 10 (2021) project docs",
        "url": "https://github.com/OWASP/Top10",
        "note": "The canonical OWASP Top 10 web-risk docs — definitions, examples and "
                "prevention for each category.",
        "prefer": ["docs", "2021"], "domain": "web",
    },
    "owasp-mastg": {
        "title": "OWASP Mobile Application Security Testing Guide (MASTG)",
        "url": "https://github.com/OWASP/owasp-mastg",
        "note": "OWASP's mobile-app security testing methodology and the MASVS requirements — "
                "Android/iOS storage, crypto, auth, network and platform tests.",
        "prefer": ["document", "tests", "techniques"], "domain": "mobile",
    },
    # ---- broad reference knowledge bases ---------------------------------------------------
    "payloads": {
        "title": "PayloadsAllTheThings (swisskyrepo)",
        "url": "https://github.com/swisskyrepo/PayloadsAllTheThings",
        "note": "A large, widely-used reference of payloads and methodology for every web "
                "vulnerability class, with defensive notes. Big repo — raise "
                "security.max_resource_files or use --all to index more of it.",
        "domain": "web",
    },
    "hacktricks": {
        "title": "HackTricks (carlospolop)",
        "url": "https://github.com/carlospolop/hacktricks",
        "note": "A very large, widely-used wiki of pentest/defensive techniques across web, "
                "network, cloud, Linux/Windows hardening and more. Huge — only the high-value "
                "subset is indexed by default (use --all / --max to index more).",
        "prefer": ["readme", "pentesting-web", "network-services", "linux-hardening",
                   "windows-hardening", "generic-methodologies"], "domain": "web",
    },
    "h4cker": {
        "title": "The Art of Hacking — h4cker (The-Art-of-Hacking / Omar Santos)",
        "url": "https://github.com/The-Art-of-Hacking/h4cker",
        "note": "A large educational collection: references, methodologies, cheat sheets and "
                "study material spanning offensive and defensive security and AI security.",
        "prefer": ["readme", "methodology", "cheat", "reference"], "domain": "general",
    },
    "pentest-book": {
        "title": "Pentest Book (six2dez)",
        "url": "https://github.com/six2dez/pentest-book",
        "note": "A practical, well-organised pentest methodology handbook (recon, web, network, "
                "AD, cloud) in markdown. Educational, for authorized testing.",
        "domain": "web",
    },
    "book-of-secret-knowledge": {
        "title": "The Book of Secret Knowledge (trimstray)",
        "url": "https://github.com/trimstray/the-book-of-secret-knowledge",
        "note": "A big curated list of tools, cheat sheets and one-liners for security, "
                "networking and sysadmin work — and pages of external educational links.",
        "domain": "general", "links": True,
    },
    "ctf-field-guide": {
        "title": "CTF Field Guide (Trail of Bits)",
        "url": "https://github.com/trailofbits/ctf",
        "note": "Trail of Bits' educational field guide: vulnerability discovery, exploitation, "
                "forensics and auditing fundamentals. Teaching material.",
        "prefer": ["src", "docs"], "domain": "general",
    },
    # ---- curated link collections (pages-of-pages of external educational URLs) ------------
    "awesome-security": {
        "title": "awesome-security (sbilly)",
        "url": "https://github.com/sbilly/awesome-security",
        "note": "A curated index of security tools, courses and reading across every area — a "
                "large source of external educational URLs to harvest.",
        "domain": "general", "links": True,
    },
    "awesome-hacking": {
        "title": "Awesome Hacking (Hack-with-Github)",
        "url": "https://github.com/Hack-with-Github/Awesome-Hacking",
        "note": "A curated meta-list of hacking/security resources, labs and write-ups — many "
                "external educational links for authorized study.",
        "domain": "general", "links": True,
    },
    "awesome-pentest": {
        "title": "awesome-pentest (enaqx)",
        "url": "https://github.com/enaqx/awesome-pentest",
        "note": "A curated list of penetration-testing resources, courses and references — a "
                "broad source of external educational URLs.",
        "domain": "general", "links": True,
    },
    "awesome-blueteam": {
        "title": "Awesome Cybersecurity Blue Team (fabacab)",
        "url": "https://github.com/fabacab/awesome-cybersecurity-blueteam",
        "note": "A DEFENSIVE curated list: detection, hardening, monitoring, DFIR and blue-team "
                "tooling and reading. Pairs with the SOC/defensive agents.",
        "domain": "defense", "links": True,
    },
    "awesome-incident-response": {
        "title": "Awesome Incident Response (meirwah)",
        "url": "https://github.com/meirwah/awesome-incident-response",
        "note": "A DEFENSIVE curated list of DFIR tools, playbooks and learning resources for "
                "incident handling and forensics.",
        "domain": "defense", "links": True,
    },
}

_GH_URL = re.compile(r"\Ahttps://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?\Z")


def list_resources() -> dict:
    return {k: dict(v) for k, v in RESOURCES.items()}


def resolve(name_or_url: str) -> tuple[str, str]:
    """Return (name, url) for a registered resource name or a github https URL. Rejects
    anything that is not github.com https, so this cannot reach internal hosts."""
    key = (name_or_url or "").strip()
    if key in RESOURCES:
        return key, RESOURCES[key]["url"]
    m = _GH_URL.match(key)
    if not m:
        raise ValueError("give a registered resource name (see list_learning_resources) or a "
                         "https://github.com/<owner>/<repo> URL")
    owner, repo = m.group(1), m.group(2)
    return f"{owner}/{repo}", f"https://github.com/{owner}/{repo}"


def _read_text_tree(root: Path, limit: int = _MAX_FILES) -> list[tuple[str, str]]:
    """Collect (relpath, text) for every .md/.txt file under root. Symlink-safe, bounded."""
    pairs: list[tuple[str, str]] = []
    root = Path(root)
    for p in sorted(root.rglob("*")):
        if len(pairs) >= limit:
            break
        if p.is_symlink() or not p.is_file():
            continue
        if ".git" in p.parts or p.suffix.lower() not in _TEXT_SUFFIXES:
            continue
        try:
            if p.stat().st_size > _MAX_FILE_BYTES:
                continue
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        pairs.append((str(p.relative_to(root)).replace("\\", "/"), text))
    return pairs


def _git_clone_pairs(url: str, progress: Progress, limit: int = _MAX_FILES) -> list[tuple[str, str]] | None:
    """Shallow-clone to a temp dir and read its text files. Returns None if git is absent or
    the clone fails (the caller falls back to the archive)."""
    git = shutil.which("git")
    if not git:
        return None
    tmp = Path(tempfile.mkdtemp(prefix="cyberiant-res-"))
    dest = tmp / "repo"
    try:
        progress("Cloning (shallow, text only) …")
        env = dict(os.environ)
        env.update(GIT_TERMINAL_PROMPT="0", GIT_ASKPASS="", GCM_INTERACTIVE="never")
        proc = subprocess.run(
            [git, "clone", "--depth", "1", "--single-branch", "-c", "core.hooksPath=",
             "--", url, str(dest)],   # -- so a URL can never be read as a git option
            capture_output=True, text=True, timeout=_CLONE_TIMEOUT, env=env,
            creationflags=(0x08000000 if os.name == "nt" else 0))   # CREATE_NO_WINDOW
        if proc.returncode != 0:
            return None
        return _read_text_tree(dest, limit)
    except (subprocess.TimeoutExpired, OSError):
        return None
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _archive_pairs(url: str, progress: Progress, limit: int = _MAX_FILES) -> list[tuple[str, str]] | None:
    """Fallback when git is unavailable: download the GitHub tarball and read its .md/.txt
    members IN MEMORY (never extracted to disk, so there is no path-traversal exposure)."""
    m = _GH_URL.match(url)
    if not m:
        return None
    owner, repo = m.group(1), m.group(2)
    for branch in ("master", "main"):
        tgz = f"https://codeload.github.com/{owner}/{repo}/tar.gz/refs/heads/{branch}"
        try:
            progress(f"Downloading {branch} archive …")
            req = urllib.request.Request(tgz, headers={"User-Agent": "Cyberiant"})
            with urllib.request.urlopen(req, timeout=120) as resp:
                data = resp.read(_MAX_ARCHIVE_BYTES + 1)
            if not data or len(data) > _MAX_ARCHIVE_BYTES:
                continue
            pairs = _read_targz_members(data, limit)
            if pairs:
                return pairs
        except Exception:
            continue
    return None


def _read_targz_members(data: bytes, limit: int = _MAX_FILES) -> list[tuple[str, str]]:
    """Read .md/.txt members of a gzip tarball IN MEMORY. Strips the top-level
    ``<repo>-<branch>/`` component and refuses absolute paths, ``..`` traversal and .git/."""
    pairs: list[tuple[str, str]] = []
    seen_members = 0
    unpacked = 0
    deadline = time.monotonic() + _UNPACK_TIME_BUDGET
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
        for member in tf:
            # Bounds against a decompression bomb: stop after too many members, too many
            # cumulative decompressed bytes, or too much wall-clock time.
            seen_members += 1
            unpacked += max(member.size, 0)
            if (len(pairs) >= limit or seen_members > _MAX_MEMBERS
                    or unpacked > _MAX_UNPACKED_BYTES or time.monotonic() > deadline):
                break
            if not member.isreg() or member.size > _MAX_FILE_BYTES:
                continue
            name = member.name
            if ".git/" in name or not name.lower().endswith(_TEXT_SUFFIXES):
                continue
            rel = name.split("/", 1)[1] if "/" in name else name    # strip "<repo>-<branch>/"
            if not rel or rel.startswith("/") or ".." in Path(rel).parts:
                continue
            f = tf.extractfile(member)
            if f is None:
                continue
            pairs.append((rel, f.read().decode("utf-8", "replace")))
    return pairs


def pull_resource(kb: KnowledgeBase, name_or_url: str, *, all_files: bool = False,
                  max_files: int | None = None, progress: Progress = lambda _s: None,
                  _fetch=None) -> dict:
    """Fetch a learning resource and index its text into the knowledge base (community trust,
    never verified, text only). Idempotent. ``_fetch`` is injectable for tests.

    By default a registered resource's ``prefer`` path filter is applied (the highest-value
    subset, keeping the one-time embedding bounded); ``all_files=True`` indexes everything.
    ``max_files`` raises/lowers the per-pull file cap (default ``_MAX_FILES``) for big repos."""
    name, url = resolve(name_or_url)
    prefer = RESOURCES.get(name, {}).get("prefer") if not all_files else None
    cap = max(1, int(max_files)) if max_files else _MAX_FILES
    progress(f"Fetching {name} …")
    fetch = _fetch or (lambda u, p: _git_clone_pairs(u, p, cap) or _archive_pairs(u, p, cap))
    pairs = fetch(url, progress)
    if not pairs:
        raise RuntimeError(
            f"could not fetch {name}: needs 'git' installed or network access to github.com. "
            "Nothing was indexed.")
    if prefer:
        filtered = [(rel, text) for rel, text in pairs
                    if any(pref in rel.lower() for pref in prefer)]
        pairs = filtered or pairs          # fall back to everything if the filter matched nothing
    docs: list[Doc] = []
    for rel, text in pairs[:cap]:
        if len(text.strip()) < 40:
            continue
        title = Path(rel).stem.replace("-", " ").replace("_", " ").strip().title()
        docs.append(Doc(text=text, source=f"{name}/{rel}", source_type="report",
                        trust="community", title=title, domain=_domain_of(text), verified=False))
    progress(f"Indexing {len(docs)} documents from {name} …")
    res = kb.ingest(docs)
    try:
        kb.reembed_missing()
    except Exception:
        pass
    st = kb.stats()
    kb._log("pull_resource", f"{name} files={len(docs)} added={res['added']} skipped={res['skipped']}")
    return {"resource": name, "url": url, "files_indexed": len(docs), "added": res["added"],
            "skipped": res["skipped"], "trust": "community", "knowledge_chunks": st["chunks"],
            "note": "Indexed as untrusted community-trust learning material: it improves "
                    "retrieval only and is never used for model training. Verify before acting."}


# ---------------------------------------------------------------- URL harvesting
# External URLs we never try to fetch: the repo/host itself, badges, donations, social,
# and hosts known to block automated access or paywall content.
_SKIP_HOSTS = ("github.com", "githubusercontent.com", "img.shields.io", "shields.io",
               "buymeacoffee.com", "twitter.com", "x.com", "t.co", "youtube.com", "youtu.be",
               "linkedin.com", "facebook.com", "paypal.com")
_BLOCKED_FETCH = ("medium.com",)   # paywalled / blocks automated access: record, never pretend
_URL_RE = re.compile(r"https?://[^\s)\]\"'<>]+")


def extract_urls(pairs: list[tuple[str, str]]) -> list[str]:
    """De-duplicated external http(s) article URLs referenced in a resource's markdown."""
    seen: set[str] = set()
    out: list[str] = []
    for _rel, text in pairs:
        for u in _URL_RE.findall(text):
            u = u.rstrip(".,);]'\">")
            host = (urllib.parse.urlparse(u).hostname or "").lower()
            if not host or u in seen or any(h == host or host.endswith("." + h) for h in _SKIP_HOSTS):
                continue
            seen.add(u)
            out.append(u)
    return out


def harvest_urls(ctx, kb, urls: list[str], *, max_urls: int = 30,
                 progress: Progress = lambda _s: None) -> dict:
    """Fetch the reachable external write-up URLs (SSRF-guarded, text only) and index them as
    community-trust knowledge with source attribution. Pages that are paywalled, blocked,
    unreachable or empty are RECORDED, never pretended-read. Bounded and polite."""
    from ..tools import web
    from .learn import _domain_of
    fetched = added = 0
    skipped: list[dict] = []
    for u in urls[:max(1, int(max_urls))]:
        host = (urllib.parse.urlparse(u).hostname or "").lower()
        if any(b in host for b in _BLOCKED_FETCH):
            skipped.append({"url": u, "reason": "host blocks automated access / paywalled"})
            continue
        try:
            final, ctype, body = web.http_get(ctx, u)
            if "html" in ctype or body.lstrip().startswith("<"):
                title, text = web.html_to_text(body)
            elif "text" in ctype or "json" in ctype:
                title, text = "", body
            else:
                skipped.append({"url": u, "reason": f"unsupported type {ctype[:40]}"})
                continue
            text = (text or "").strip()
            if len(text) < 200:
                skipped.append({"url": u, "reason": "too little readable text"})
                continue
            doc = Doc(text=(f"{title}\n\n" if title else "") + text[:8000],
                      source=final or u, source_type="writeup", trust="community",
                      title=(title or host)[:200], url=final or u,
                      domain=_domain_of(text), verified=False)
            r = kb.ingest([doc])
            added += r["added"]
            fetched += 1
            progress(f"  fetched {host} (+{r['added']} passages)")
            time.sleep(0.4)                     # be polite
        except Exception as exc:
            skipped.append({"url": u, "reason": str(exc)[:100]})
    try:
        kb.reembed_missing()
    except Exception:
        pass
    return {"attempted": min(len(urls), max_urls), "available_urls": len(urls),
            "fetched": fetched, "added": added, "skipped": skipped, "skipped_count": len(skipped)}


def harvest_resource(ctx, kb, name_or_url: str, *, max_urls: int = 30, max_files: int = 300,
                     progress: Progress = lambda _s: None) -> dict:
    """Pull a resource's index into the knowledge base AND fetch the reachable external URLs it
    references. Returns a combined, honest summary (including the recorded skipped URLs)."""
    name, url = resolve(name_or_url)
    cap = max(1, int(max_files))
    progress(f"Fetching {name} index …")
    pairs = _git_clone_pairs(url, progress, cap) or _archive_pairs(url, progress, cap)
    if not pairs:
        raise RuntimeError(f"could not fetch {name}: needs 'git' or network access to github.com.")
    # 1) index the curated index itself (titles + links by category)
    index_docs = [Doc(text=text, source=f"{name}/{rel}", source_type="report", trust="community",
                      title=Path(rel).stem.replace('-', ' ').replace('_', ' ').title(),
                      domain=_domain_of(text), verified=False)
                  for rel, text in pairs if len(text.strip()) >= 40]
    idx = kb.ingest(index_docs)
    # 2) harvest the external write-ups it links to (reachable ones only)
    urls = extract_urls(pairs)
    progress(f"{len(urls)} external URLs found; fetching up to {max_urls} reachable ones …")
    harvest = harvest_urls(ctx, kb, urls, max_urls=max_urls, progress=progress)
    return {"resource": name, "url": url, "index_added": idx["added"], **harvest,
            "knowledge_chunks": kb.stats()["chunks"]}


# ---------------------------------------------------------------- the whole library
def library_names(links_only: bool = False) -> list[str]:
    """Registered resource keys. ``links_only`` returns just the curated link-lists / write-up
    indexes — the URL-rich ones whose value is pages-of-pages of external educational URLs."""
    if links_only:
        return [k for k, v in RESOURCES.items() if v.get("links")]
    return list(RESOURCES.keys())


def pull_library(kb: KnowledgeBase, *, names: list[str] | None = None, all_files: bool = False,
                 max_files: int | None = None, progress: Progress = lambda _s: None,
                 _fetch=None) -> dict:
    """Index EVERY curated educational resource (or a named subset) into the knowledge base —
    text only, community trust, retrieval only (never model training). Idempotent, and
    **resilient**: if one resource can't be fetched (no network, repo moved) that is recorded
    and the rest still run. This is the 'learn from the whole library' bulk path."""
    keys = list(names) if names else list(RESOURCES.keys())
    per: list[dict] = []
    total_files = total_added = total_skipped = 0
    for i, key in enumerate(keys, 1):
        progress(f"[{i}/{len(keys)}] {key} …")
        try:
            r = pull_resource(kb, key, all_files=all_files, max_files=max_files,
                              progress=progress, _fetch=_fetch)
            per.append({"resource": key, "status": "indexed", "files": r["files_indexed"],
                        "added": r["added"], "skipped": r["skipped"]})
            total_files += r["files_indexed"]
            total_added += r["added"]
            total_skipped += r["skipped"]
        except Exception as exc:                 # one bad resource must not abort the library
            per.append({"resource": key, "status": "failed", "error": str(exc)[:160]})
    st = kb.stats()
    indexed = sum(1 for p in per if p["status"] == "indexed")
    failed = [p for p in per if p["status"] == "failed"]
    kb._log("pull_library", f"resources={indexed}/{len(keys)} files={total_files} added={total_added}")
    return {"resources_total": len(keys), "resources_indexed": indexed,
            "resources_failed": len(failed), "files_indexed": total_files, "added": total_added,
            "skipped": total_skipped, "per_resource": per, "failed": failed,
            "knowledge_chunks": st["chunks"], "verified": st["verified"]}


def harvest_library(ctx, kb: KnowledgeBase, *, names: list[str] | None = None,
                    max_urls_per: int = 15, max_files: int = 120,
                    progress: Progress = lambda _s: None, _fetch=None) -> dict:
    """Walk the whole curated library: index each resource's text AND fetch the many external
    educational pages that the link-list / write-up-index resources reference (SSRF-guarded,
    text only, bounded, polite). This is the 'pages of pages of URLs' path.

    Honesty: every fetch is real. Pages that are paywalled, block automated access, are
    unreachable or carry too little text are RECORDED in the returned ``skipped`` list (tagged
    with the resource that referenced them) — never counted as read. Resilient per-resource."""
    keys = list(names) if names else list(RESOURCES.keys())
    cap = max(1, int(max_files))
    fetch = _fetch or (lambda u, p: _git_clone_pairs(u, p, cap) or _archive_pairs(u, p, cap))
    per: list[dict] = []
    all_skipped: list[dict] = []
    idx_added = urls_seen = fetched = url_added = 0
    for i, key in enumerate(keys, 1):
        meta = RESOURCES.get(key, {})
        progress(f"[{i}/{len(keys)}] {key}: fetching index …")
        try:
            _name, url = resolve(key)
            pairs = fetch(url, progress)
        except Exception as exc:
            per.append({"resource": key, "status": "failed", "error": str(exc)[:160]})
            continue
        if not pairs:
            per.append({"resource": key, "status": "failed",
                        "error": "could not fetch (needs git or github.com access)"})
            continue
        # index the resource's own text (prefer-filtered, bounded)
        prefer = meta.get("prefer")
        text_pairs = pairs
        if prefer:
            filtered = [(rel, t) for rel, t in pairs if any(p in rel.lower() for p in prefer)]
            text_pairs = filtered or pairs
        docs = [Doc(text=t, source=f"{key}/{rel}", source_type="report", trust="community",
                    title=Path(rel).stem.replace("-", " ").replace("_", " ").title(),
                    domain=meta.get("domain") or _domain_of(t), verified=False)
                for rel, t in text_pairs[:cap] if len(t.strip()) >= 40]
        ir = kb.ingest(docs)
        idx_added += ir["added"]
        entry = {"resource": key, "status": "indexed", "files": len(docs),
                 "index_added": ir["added"]}
        # harvest the external educational URLs the link-rich resources reference
        if meta.get("links"):
            urls = extract_urls(pairs)
            urls_seen += len(urls)
            progress(f"    {len(urls)} external URLs found; fetching up to {max_urls_per} …")
            h = harvest_urls(ctx, kb, urls, max_urls=max_urls_per, progress=progress)
            fetched += h["fetched"]
            url_added += h["added"]
            for s in h["skipped"]:
                s["resource"] = key
            all_skipped.extend(h["skipped"])
            entry.update({"urls_available": len(urls), "urls_fetched": h["fetched"],
                          "url_passages_added": h["added"], "urls_skipped": h["skipped_count"]})
        per.append(entry)
    try:
        kb.reembed_missing()
    except Exception:
        pass
    st = kb.stats()
    indexed = sum(1 for p in per if p["status"] == "indexed")
    kb._log("harvest_library",
            f"resources={indexed}/{len(keys)} idx+={idx_added} urls_fetched={fetched} url+={url_added}")
    return {"resources_total": len(keys), "resources_indexed": indexed,
            "resources_failed": len(keys) - indexed, "index_added": idx_added,
            "external_urls_seen": urls_seen, "urls_fetched": fetched,
            "url_passages_added": url_added, "skipped": all_skipped,
            "skipped_count": len(all_skipped), "per_resource": per,
            "knowledge_chunks": st["chunks"], "verified": st["verified"]}
