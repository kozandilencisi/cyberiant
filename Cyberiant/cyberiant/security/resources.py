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

# Curated external learning resources, pulled on demand only. All community-trust (untrusted).
RESOURCES: dict[str, dict] = {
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
    },
    "payloads": {
        "title": "PayloadsAllTheThings (swisskyrepo)",
        "url": "https://github.com/swisskyrepo/PayloadsAllTheThings",
        "note": "A large, widely-used reference of payloads and methodology for every web "
                "vulnerability class, with defensive notes. Big repo — raise "
                "security.max_resource_files or use --all to index more of it.",
    },
    "owasp-cheatsheets": {
        "title": "OWASP Cheat Sheet Series",
        "url": "https://github.com/OWASP/CheatSheetSeries",
        "note": "OWASP's authoritative defensive cheat sheets (secure coding, auth, crypto, "
                "headers, input handling). Excellent hardening guidance.",
        "prefer": ["cheatsheets"],
    },
    "bug-bounty-writeups": {
        "title": "Bug bounty write-ups index (alexbieber/Bug_Bounty_writeups)",
        "url": "https://github.com/alexbieber/Bug_Bounty_writeups",
        "note": "A curated INDEX of disclosed bug-bounty write-ups by vulnerability class "
                "(XSS, CSRF, LFI, SSRF, SQLi, IDOR, RCE, auth bypass, …). The index links to "
                "external articles; `cyberiant knowledge harvest bug-bounty-writeups` also fetches "
                "the reachable ones. Defensive learning for authorized testing.",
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
