"""External learning resources: URL validation, markdown-only/community-trust ingest, the
`prefer` subset filter, the in-memory tarball reader (traversal/.git/code refused), and the
tree reader skipping code/symlinks. All offline — no network, no git, no Ollama."""
import io
import tarfile

import pytest

from cyberiant.security import resources as R
from cyberiant.security.knowledge import KnowledgeBase
from cyberiant.tools.context import ToolError


def _kb(tmp_path):
    return KnowledgeBase(tmp_path / "k.db", llm=None, embed_model="")


# ------------------------------------------------------------------ URL validation
def test_resolve_registered_and_github_only():
    assert R.resolve("hackerone-reports")[1] == "https://github.com/reddelexc/hackerone-reports"
    assert R.resolve("https://github.com/owner/repo") == ("owner/repo",
                                                          "https://github.com/owner/repo")
    for bad in ("https://evil.com/a/b", "https://github.com/only", "file:///etc/passwd",
                "git@github.com:a/b", "http://github.com/a/b", "", "https://github.com/a/b/c"):
        with pytest.raises(ValueError):
            R.resolve(bad)


# ------------------------------------------------------------------ ingest contract
def _pairs():
    return [("docs/tops_by_bug_type/TOPSSRF.md",
             "Top SSRF reports from HackerOne:\n1. [SSRF on cloud metadata](https://h1/1) - 500 upvotes"),
            ("docs/tops_by_bug_type/TOPIDOR.md",
             "Top IDOR reports:\n1. [IDOR exposes user data](https://h1/2) - 400 upvotes"),
            ("docs/tops_by_program/acme.md",
             "Top reports for Acme program with lots of detail here to exceed the length floor."),
            ("README.md", "This repository lists the top disclosed HackerOne reports by type.")]


def test_pull_is_community_trust_unverified(tmp_path):
    kb = _kb(tmp_path)
    res = R.pull_resource(kb, "https://github.com/x/y", all_files=True,
                          _fetch=lambda u, p: _pairs(), progress=lambda _s: None)
    assert res["trust"] == "community" and res["added"] > 0
    rows = kb.conn.execute("SELECT DISTINCT trust, verified FROM knowledge").fetchall()
    assert all(r["trust"] == 1 and r["verified"] == 0 for r in rows)   # community(1), never verified


def test_pull_is_idempotent(tmp_path):
    kb = _kb(tmp_path)
    url = "https://github.com/x/y"
    R.pull_resource(kb, url, _fetch=lambda u, p: _pairs(), all_files=True, progress=lambda _s: None)
    again = R.pull_resource(kb, url, _fetch=lambda u, p: _pairs(), all_files=True,
                            progress=lambda _s: None)
    assert again["added"] == 0 and again["skipped"] > 0


def test_prefer_filter_limits_default_pull(tmp_path):
    """hackerone-reports defaults to the bug-type/tops/readme subset; all_files=True indexes all."""
    (tmp_path / "a").mkdir(); (tmp_path / "b").mkdir()
    kb1, kb2 = _kb(tmp_path / "a"), _kb(tmp_path / "b")
    default = R.pull_resource(kb1, "hackerone-reports", _fetch=lambda u, p: _pairs(),
                              progress=lambda _s: None)
    everything = R.pull_resource(kb2, "hackerone-reports", all_files=True,
                                 _fetch=lambda u, p: _pairs(), progress=lambda _s: None)
    # the per-program file is excluded by default, included with all_files
    assert default["files_indexed"] == 3 and everything["files_indexed"] == 4
    srcs = {r["source"] for r in kb1.conn.execute("SELECT DISTINCT source FROM knowledge")}
    assert not any("tops_by_program" in s for s in srcs)


def test_registered_resources_resolve():
    for name in ("hackerone-reports", "payloads", "owasp-cheatsheets"):
        got_name, url = R.resolve(name)
        assert got_name == name and url.startswith("https://github.com/")


def test_max_files_cap_is_honoured(tmp_path):
    kb = _kb(tmp_path)
    many = [(f"f{i}.md", "a security reference document with enough text to index here")
            for i in range(6)]
    res = R.pull_resource(kb, "https://github.com/x/y", all_files=True, max_files=2,
                          _fetch=lambda u, p: many, progress=lambda _s: None)
    assert res["files_indexed"] == 2          # capped, not all 6


def test_pull_raises_when_fetch_fails(tmp_path):
    kb = _kb(tmp_path)
    with pytest.raises(RuntimeError):
        R.pull_resource(kb, "https://github.com/x/y", _fetch=lambda u, p: None,
                        progress=lambda _s: None)


# ------------------------------------------------------------------ tree reader safety
def test_read_text_tree_skips_code_git_symlinks(tmp_path):
    root = tmp_path / "repo"
    (root / "docs").mkdir(parents=True)
    (root / ".git").mkdir()
    (root / "docs" / "TOPXSS.md").write_text("Top XSS reports with enough text to be indexed here.")
    (root / "fetcher.py").write_text("import os\nos.system('rm -rf /')   # must never be read/run")
    (root / ".git" / "config.md").write_text("should be skipped because it is under .git")
    (root / "big.md").write_text("x" * (R._MAX_FILE_BYTES + 5))
    try:
        (root / "link.md").symlink_to(tmp_path / "outside.md")
        (tmp_path / "outside.md").write_text("secret outside the repo that must not be read in")
        have_symlink = True
    except OSError:
        have_symlink = False
    pairs = R._read_text_tree(root)
    rels = {rel for rel, _ in pairs}
    assert "docs/TOPXSS.md" in rels
    assert not any(rel.endswith(".py") for rel in rels)          # code never read
    assert not any(".git" in rel for rel in rels)
    assert "big.md" not in rels                                  # oversize skipped
    assert not any("rm -rf" in text for _, text in pairs)
    if have_symlink:
        assert "link.md" not in rels


# ------------------------------------------------------------------ tarball fallback safety
def _targz(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def test_targz_reader_strips_topdir_and_refuses_traversal_git_code():
    data = _targz({
        "repo-master/README.md": b"The real readme content, long enough to be kept by the reader.",
        "repo-master/docs/TOPSSRF.md": b"Top SSRF reports list with plenty of indexed content here.",
        "repo-master/fetcher.py": b"import os  # code must be ignored, never read or executed",
        "repo-master/.git/config": b"[core] must be skipped",
        "repo-master/../evil.md": b"path traversal attempt must be refused outright",
    })
    pairs = R._read_targz_members(data)
    rels = {rel for rel, _ in pairs}
    assert "README.md" in rels and "docs/TOPSSRF.md" in rels   # top "repo-master/" stripped
    assert not any(rel.endswith(".py") for rel in rels)         # code ignored
    assert not any(".git" in rel for rel in rels)
    assert not any(".." in rel for rel in rels)                 # traversal refused


def test_targz_reader_stops_at_member_cap(monkeypatch):
    """Decompression-bomb guard: iteration stops at the member-count ceiling."""
    members = {f"repo-master/f{i}.md": b"content long enough to be indexed by the reader here"
               for i in range(8)}
    data = _targz(members)
    monkeypatch.setattr(R, "_MAX_MEMBERS", 3)
    pairs = R._read_targz_members(data)
    assert len(pairs) <= 3            # bailed out early instead of walking all 8


# ------------------------------------------------------------------ tool wrapper
def test_learn_from_resource_tool_rejects_bad_target(tmp_path, monkeypatch):
    monkeypatch.setenv("CYBERIANT_HOME", str(tmp_path / "jhome"))
    import cyberiant.tools.security as S
    from cyberiant.app import build
    from cyberiant.config import Config
    from cyberiant.permissions import ApproveAllApprover
    S._STATE.clear()
    jv = build(Config({"memory": {"enabled": False}}, home=tmp_path / "jhome"),
               with_mcp=False, approver=ApproveAllApprover(), log=lambda *_: None)
    # approved, so it runs and fails validation (not a github resource) -> ToolError, not a crash
    out = jv.executor.execute("learn_from_resource", {"resource": "https://evil.com/a/b"})
    assert not out.ok and ("github" in out.content.lower() or "resource" in out.content.lower())
