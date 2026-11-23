"""Knowledge ingestion: load documents, chunk, embed, and store.

Supported: PDF, TXT/MD, HTML, source code, SQL, JSON, CSV, DOCX.
Ingested text is treated strictly as untrusted data — it is stored and embedded,
never executed, and at answer time it is framed as reference data, not
instructions (see cli.ask).
"""
from __future__ import annotations

import csv
import json
from pathlib import Path

from . import embeddings, vectorstore
from .db import content_hash, new_uuid, now_iso

TEXT_EXT = {".txt", ".md", ".markdown", ".log", ".rst"}
CODE_EXT = {".py", ".php", ".sql", ".js", ".ts", ".sh", ".ps1", ".c", ".cpp",
            ".h", ".java", ".rb", ".go", ".yaml", ".yml", ".ini", ".conf", ".toml"}
HTML_EXT = {".html", ".htm", ".xhtml"}
DOC_EXT = {".pdf", ".json", ".csv", ".docx"}
SUPPORTED = TEXT_EXT | CODE_EXT | HTML_EXT | DOC_EXT


def load_text(path: Path) -> str:
    ext = path.suffix.lower()
    if ext == ".pdf":
        from pypdf import PdfReader
        return "\n\n".join((p.extract_text() or "") for p in PdfReader(str(path)).pages)
    if ext in HTML_EXT:
        from bs4 import BeautifulSoup
        soup = BeautifulSoup(path.read_text(encoding="utf-8", errors="replace"), "lxml")
        for tag in soup(["script", "style", "noscript"]):
            tag.decompose()
        return soup.get_text("\n")
    if ext == ".json":
        try:
            return json.dumps(json.loads(path.read_text(encoding="utf-8", errors="replace")),
                              indent=2, ensure_ascii=False)
        except Exception:
            return path.read_text(encoding="utf-8", errors="replace")
    if ext == ".csv":
        with open(path, newline="", encoding="utf-8", errors="replace") as f:
            return "\n".join(" | ".join(row) for row in csv.reader(f))
    if ext == ".docx":
        import docx
        return "\n".join(p.text for p in docx.Document(str(path)).paragraphs)
    return path.read_text(encoding="utf-8", errors="replace")


def chunk(text: str, size: int = 2800, overlap: int = 300) -> list[str]:
    text = text.strip()
    if not text:
        return []
    paras = [p.strip() for p in text.split("\n\n") if p.strip()]
    chunks: list[str] = []
    cur = ""
    for p in paras:
        if len(cur) + len(p) + 2 <= size:
            cur = f"{cur}\n\n{p}" if cur else p
        else:
            if cur:
                chunks.append(cur)
                cur = ""
            if len(p) > size:
                step = max(size - overlap, 1)
                for i in range(0, len(p), step):
                    chunks.append(p[i:i + size])
            else:
                cur = p
    if cur:
        chunks.append(cur)
    return chunks


def _category_for(path: Path, override: str | None) -> str:
    if override:
        return override
    name = str(path).lower()
    table = {"php": "php", "mysql": "mysql", "mariadb": "mysql", "kali": "kali",
             "nmap": "kali", "burp": "kali", "metasploit": "kali", "network": "network",
             "linux": "linux", "owasp": "vuln", "cve": "vuln", "exploit": "vuln"}
    for key, cat in table.items():
        if key in name:
            return cat
    return "general"


def ingest_file(path: Path, *, category: str | None = None, source: str | None = None,
                confidence: float = 0.5, verification: str = "unverified") -> dict:
    text = load_text(path)
    chunks = chunk(text)
    cat = _category_for(path, category)
    src = source or str(path)
    conn = vectorstore.vconnect()
    added = skipped = 0
    dim: int | None = None
    try:
        for idx, ch in enumerate(chunks):
            h = content_hash(ch)
            if conn.execute("SELECT 1 FROM knowledge WHERE hash=?", (h,)).fetchone():
                skipped += 1
                continue
            vec = embeddings.embed_one(ch)
            if dim is None:
                dim = len(vec)
                vectorstore.ensure_table(conn, dim)
            title = f"{path.name} [chunk {idx + 1}/{len(chunks)}]"
            cur = conn.execute(
                "INSERT INTO knowledge(uuid,title,content,category,source_ref,confidence,"
                "verification_status,hash,tokens,created,updated) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (new_uuid(), title, ch, cat, src, confidence, verification, h, len(ch) // 4,
                 now_iso(), now_iso()),
            )
            kid = cur.lastrowid
            vectorstore.add(conn, kid, vec)
            conn.execute(
                "INSERT OR REPLACE INTO chunk_vectors(knowledge_id,dim,model,created) VALUES(?,?,?,?)",
                (kid, len(vec), "nomic-embed-text", now_iso()),
            )
            added += 1
        conn.commit()
    finally:
        conn.close()
    return {"file": str(path), "chunks": len(chunks), "added": added, "skipped": skipped, "category": cat}


def ingest_path(target: Path, **kw) -> list[dict]:
    results: list[dict] = []
    if target.is_dir():
        for p in sorted(target.rglob("*")):
            if p.is_file() and p.suffix.lower() in SUPPORTED:
                try:
                    results.append(ingest_file(p, **kw))
                except Exception as e:  # noqa: BLE001
                    results.append({"file": str(p), "error": str(e)})
    else:
        results.append(ingest_file(target, **kw))
    return results
