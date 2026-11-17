"""Seeding the knowledge base with the bundled curated security pack (and repo references),
and the curated-only `verified` override. Offline: no Ollama, no embeddings — keyword search
and text storage are exercised directly."""
import pathlib

from cyberiant.security import seed
from cyberiant.security.knowledge import Doc, KnowledgeBase
from cyberiant.security.training import dataset

INSTALL = pathlib.Path(__file__).resolve().parents[1]   # Cyberiant


def _kb(tmp_path):
    return KnowledgeBase(tmp_path / "k.db", llm=None, embed_model="")   # offline


def test_curated_pack_ships_and_is_nonempty():
    files = list((INSTALL / "cyberiant" / "security" / "data" / "knowledge").glob("*.md"))
    assert len(files) >= 10
    assert any("owasp" in f.name for f in files)


def test_seed_ingests_curated_as_verified(tmp_path):
    kb = _kb(tmp_path)
    res = seed.seed_knowledge(kb, INSTALL, include_repo_refs=False, progress=lambda _s: None)
    assert res["curated_added"] > 0
    assert res["verified"] == res["curated_added"]        # every curated chunk is verified
    st = kb.stats()
    assert st["chunks"] == res["curated_added"] and st["verified"] == st["chunks"]


def test_seed_is_idempotent(tmp_path):
    kb = _kb(tmp_path)
    seed.seed_knowledge(kb, INSTALL, include_repo_refs=False, progress=lambda _s: None)
    again = seed.seed_knowledge(kb, INSTALL, include_repo_refs=False, progress=lambda _s: None)
    assert again["curated_added"] == 0 and again["skipped"] > 0


def test_curated_knowledge_is_retrievable(tmp_path):
    kb = _kb(tmp_path)
    seed.seed_knowledge(kb, INSTALL, include_repo_refs=False, progress=lambda _s: None)
    for query in ("prevent SSRF", "Argon2 password hashing", "STRIDE threat model",
                  "parameterised queries SQL injection"):
        assert kb.search(query, k=3, min_trust=1), f"no hit for {query!r}"


def test_verified_override_is_curated_only(tmp_path):
    """Doc.verified=True marks a chunk verified; an ordinary trusted doc (no CVE) stays
    unverified — so only the curated pack (and CVE-corroborated items) reach the weights."""
    kb = _kb(tmp_path)
    kb.ingest([Doc(text="A curated reference fact about secure design that is long enough.",
                   source="curated/x.md", source_type="curated", trust="official", verified=True)])
    kb.ingest([Doc(text="An ordinary trusted note about something with no corroboration here.",
                   source="notes/y.md", source_type="doc", trust="trusted")])
    rows = kb.conn.execute("SELECT source, verified FROM knowledge ORDER BY source").fetchall()
    by = {r["source"]: r["verified"] for r in rows}
    assert by["curated/x.md"] == 1
    assert by["notes/y.md"] == 0


def test_verified_curated_feeds_training_dataset(tmp_path):
    kb = _kb(tmp_path)
    seed.seed_knowledge(kb, INSTALL, include_repo_refs=False, progress=lambda _s: None)
    out = tmp_path / "train.jsonl"
    man = dataset.build_dataset(kb, out, verified_only=True)
    assert man["examples"] > 0          # the curated pack is verified, so training has material
    assert out.exists()


def test_docs_from_tree_skips_symlinks_and_oversize(tmp_path):
    d = tmp_path / "refs"
    d.mkdir()
    (d / "good.md").write_text("# Good\nThis is a real reference document with enough text in it.")
    (d / "big.md").write_text("x" * (seed._MAX_BYTES + 10))
    (d / "note.bin").write_text("not a text doc we index")
    try:
        (d / "evil.md").symlink_to(tmp_path / "secret.md")   # escaping symlink
        (tmp_path / "secret.md").write_text("secret stuff that must never be ingested here")
        symlink_ok = True
    except OSError:
        symlink_ok = False
    docs = seed._docs_from_tree(d, source_prefix="refs", trust="trusted",
                                source_type="doc", verified=None)
    names = {doc.source for doc in docs}
    assert "refs/good.md" in names
    assert "refs/big.md" not in names and "refs/note.bin" not in names
    if symlink_ok:
        assert "refs/evil.md" not in names
        assert not any("secret" in doc.text for doc in docs)


def test_user_docs_cannot_self_promote_to_verified(tmp_path):
    """Review I2: two sibling user-ingested docs citing the same CVE must NOT corroborate each
    other into `verified` (only authoritative cve/advisory types can), so attacker-authored
    files can never reach the fine-tuning set. Official cve+advisory still corroborate."""
    kb = _kb(tmp_path)
    kb.ingest([Doc(text="Our internal note mentions CVE-2021-44228 with lots of extra detail here.",
                   source="folder/a.md", source_type="doc", trust="trusted"),
               Doc(text="Another internal note also about CVE-2021-44228 and its exploitation path.",
                   source="folder/b.md", source_type="doc", trust="trusted")])
    assert kb.stats()["verified"] == 0          # user docs never self-verify
    # the legitimate official path still works (two authoritative sources corroborate)
    kb.ingest([Doc(text="NVD: CVE-2021-44228 Log4Shell remote code execution in log4j.",
                   source="NVD", source_type="cve", trust="official", cves=["CVE-2021-44228"]),
               Doc(text="Advisory: CVE-2021-44228 affects log4j; patch immediately.",
                   source="vendor", source_type="advisory", trust="official", cves=["CVE-2021-44228"])])
    assert kb.stats()["verified"] >= 1


def test_repo_references_are_trusted_not_verified(tmp_path):
    """Repo skill references boost retrieval but are only `trusted` — they must NOT be marked
    verified, so they can't silently enter the fine-tuning set."""
    kb = _kb(tmp_path)
    res = seed.seed_knowledge(kb, INSTALL, include_repo_refs=True, progress=lambda _s: None)
    if res["references_added"] == 0:
        return            # repo .claude skills not present in this layout; nothing to assert
    # verified count must equal the curated count, not include the references
    assert res["verified"] == res["curated_added"]
    ref_verified = kb.conn.execute(
        "SELECT COUNT(*) FROM knowledge WHERE source_type='doc' AND verified=1").fetchone()[0]
    assert ref_verified == 0
