"""Seed the knowledge base with CYBERIANT's own bundled, curated security references.

The RAG knowledge base (knowledge.py) is only as useful as what has been ingested. This seeds
it from material that ships with CYBERIANT and is therefore trusted and version-controlled — not
scraped from the internet:

* the **curated knowledge pack** in ``cyberiant/security/data/knowledge/`` — concise, factual,
  defensive reference notes grounded in public standards (OWASP Top 10 2021, CWE, MITRE
  ATT&CK, NIST). Because it is reviewed and shipped with the app, it is ingested as
  ``official`` trust and marked **verified**, so it is eligible for the (human-gated)
  fine-tuning dataset.
* the repo's **security skill references** (burp-suite, bug-bounty methodology, the
  threat-modelling skills) when present — ingested as ``trusted``.

Everything is read as TEXT only; nothing is executed. Ingest is idempotent (the knowledge
base deduplicates by content hash), so re-seeding after an update only adds what is new.
"""
from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from .knowledge import Doc, KnowledgeBase
from .learn import _domain_of

Progress = Callable[[str], None]

DATA_DIR = Path(__file__).resolve().parent / "data" / "knowledge"
_TEXT_SUFFIXES = (".md", ".txt", ".rst")
_MAX_BYTES = 1_000_000

# The security-focused skills shipped in the repo's .claude/skills/ (per the project's
# CLAUDE.md). Each is ingested if found; non-security skills are deliberately excluded.
SECURITY_SKILLS = (
    "burp-suite", "bug-bounty-methodology", "stride-analysis-patterns",
    "attack-tree-construction", "threat-mitigation-mapping",
    "security-requirement-extraction", "sast-configuration",
)


def _docs_from_tree(root: Path, *, source_prefix: str, trust: str, source_type: str,
                    verified: bool | None, max_files: int = 500) -> list[Doc]:
    """Build Docs from every text file under ``root`` (symlink-safe, size-bounded)."""
    docs: list[Doc] = []
    if not root.is_dir():
        return docs
    for p in sorted(root.rglob("*")):
        if len(docs) >= max_files:
            break
        if p.is_symlink() or not p.is_file():          # never follow links
            continue
        if p.suffix.lower() not in _TEXT_SUFFIXES:
            continue
        try:
            if p.stat().st_size > _MAX_BYTES:
                continue
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if len(text.strip()) < 40:
            continue
        title = p.stem.replace("-", " ").replace("_", " ").strip().title()
        docs.append(Doc(text=text, source=f"{source_prefix}/{p.name}", source_type=source_type,
                        trust=trust, title=title, domain=_domain_of(text), verified=verified))
    return docs


def _find_skill_dir(install_dir: Path, skill: str) -> Path | None:
    """Locate a .claude/skills/<skill> dir. It lives at the repo root, which may be the
    install dir or its parent depending on how CYBERIANT was deployed."""
    for base in (install_dir, install_dir.parent, Path.cwd()):
        cand = base / ".claude" / "skills" / skill
        if cand.is_dir():
            return cand
    return None


def seed_knowledge(kb: KnowledgeBase, install_dir: Path, *, include_repo_refs: bool = True,
                   progress: Progress = lambda _s: None) -> dict:
    """Ingest the bundled curated pack (and the repo's security skill references if present)
    into the knowledge base. Returns a summary. Idempotent."""
    install_dir = Path(install_dir)
    curated_added = refs_added = skipped = files = 0

    progress("Seeding curated security knowledge pack…")
    curated = _docs_from_tree(DATA_DIR, source_prefix="curated", trust="official",
                              source_type="curated", verified=True)
    res = kb.ingest(curated)
    curated_added += res["added"]
    skipped += res["skipped"]
    files += len(curated)

    if include_repo_refs:
        for skill in SECURITY_SKILLS:
            d = _find_skill_dir(install_dir, skill)
            if d is None:
                continue
            progress(f"Indexing {skill} references…")
            docs = _docs_from_tree(d, source_prefix=skill, trust="trusted",
                                   source_type="doc", verified=None)
            r = kb.ingest(docs)
            refs_added += r["added"]
            skipped += r["skipped"]
            files += len(docs)

    try:
        kb.reembed_missing()
    except Exception:
        pass
    st = kb.stats()
    summary = {"curated_added": curated_added, "references_added": refs_added,
               "skipped": skipped, "files_read": files,
               "knowledge_chunks": st["chunks"], "verified": st["verified"],
               "note": ("Curated knowledge is searchable immediately (ask_security / "
                        "knowledge_search). Embeddings fill in when Ollama is reachable; "
                        "keyword search works meanwhile.")}
    kb._log("seed", str({k: summary[k] for k in ("curated_added", "references_added", "skipped")}))
    return summary
