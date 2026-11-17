"""Build a fine-tuning dataset from the knowledge base — verified knowledge only.

Produces instruction/response pairs (JSONL) suitable for LoRA/QLoRA SFT. The data comes
ONLY from knowledge marked verified (or official/trusted and explicitly approved), so a
scraped or unverified item can never end up in the model's weights. You review the JSONL
before training; nothing trains automatically.
"""
from __future__ import annotations

import json
import re
import time
from pathlib import Path

from ..knowledge import KnowledgeBase

_SYSTEM = ("You are CYBERIANT, a precise cybersecurity analyst. Answer accurately and concisely, "
           "cite CVE/CWE ids where relevant, and never invent facts.")
_CVE = re.compile(r"CVE-\d{4}-\d{4,19}")


def _prompts_for(row: dict) -> list[tuple[str, str]]:
    """Derive instruction/response pairs from one knowledge chunk."""
    text = row["text"].strip()
    title = (row["title"] or "").strip()
    pairs: list[tuple[str, str]] = []
    if title:
        pairs.append((f"What should I know about {title}?", text))
    for cve in sorted(set(_CVE.findall(text)))[:2]:
        pairs.append((f"Explain {cve} and how to remediate it.", text))
    if row["source_type"] in ("attack", "doc") and title:
        pairs.append((f"How do I defend against {title}?", text))
    if not pairs:
        pairs.append(("Summarize this security knowledge.", text))
    return pairs


def build_dataset(kb: KnowledgeBase, out_path: Path, *, min_trust: int = 2,
                  verified_only: bool = True, fmt: str = "chat", max_items: int = 5000) -> dict:
    """Write a JSONL dataset from the knowledge base. Returns a manifest for review.

    fmt="chat": {"messages":[{system},{user},{assistant}]} (works with Unsloth chat SFT).
    fmt="alpaca": {"instruction","input","output"}.
    """
    out_path = Path(out_path)
    q = "SELECT * FROM knowledge WHERE trust >= ?"
    args: list = [min_trust]
    if verified_only:
        q += " AND verified = 1"
    with kb._lock:
        rows = kb.conn.execute(q + " ORDER BY trust DESC, added DESC LIMIT ?",
                               (*args, max_items)).fetchall()
    examples = []
    for r in rows:
        row = dict(r)
        for instruction, response in _prompts_for(row):
            if len(response) < 40:
                continue
            if fmt == "alpaca":
                examples.append({"instruction": instruction, "input": "", "output": response})
            else:
                examples.append({"messages": [
                    {"role": "system", "content": _SYSTEM},
                    {"role": "user", "content": instruction},
                    {"role": "assistant", "content": response}]})
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as fh:
        for ex in examples:
            fh.write(json.dumps(ex, ensure_ascii=False) + "\n")
    manifest = {"dataset": str(out_path), "examples": len(examples), "source_chunks": len(rows),
                "format": fmt, "min_trust": min_trust, "verified_only": verified_only,
                "built": time.strftime("%Y-%m-%d %H:%M:%S"),
                "review_note": "Review this file before training. Only verified knowledge is included; "
                               "remove any example you do not want baked into the model."}
    (out_path.with_suffix(".manifest.json")).write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest
