"""Optional fine-tuning support — dataset prep + an honest feasibility assessment.

Adding documents to memory is NOT the same as updating model weights; this module
is the (separate) weights path. On a 6 GB GTX 1660 Ti, real QLoRA is marginal, so
this prepares a verified dataset and reports feasibility but never trains by
default and never modifies the base model in place.
"""
from __future__ import annotations

import json

from . import db
from .paths import TRAINING_DIR


def export_dataset(min_confidence: float = 0.7) -> dict:
    TRAINING_DIR.mkdir(parents=True, exist_ok=True)
    out = TRAINING_DIR / "security.jsonl"
    conn = db.connect()
    try:
        rows = conn.execute(
            "SELECT title,content,category FROM knowledge "
            "WHERE verification_status='verified' AND confidence >= ?",
            (min_confidence,),
        ).fetchall()
    finally:
        conn.close()
    n = 0
    with open(out, "w", encoding="utf-8") as f:
        for r in rows:
            ex = {"messages": [
                {"role": "system", "content": "You are CYBERIANT, a cybersecurity analyst."},
                {"role": "user", "content": f"Explain: {r['title']}"},
                {"role": "assistant", "content": r["content"]},
            ]}
            f.write(json.dumps(ex, ensure_ascii=False) + "\n")
            n += 1
    manifest = {
        "dataset": str(out), "examples": n, "min_confidence": min_confidence,
        "verified_only": True,
        "review_note": "Review before training; remove anything you don't want baked into the model.",
    }
    (TRAINING_DIR / "security.manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return {"examples": n, "path": str(out)}


def assess() -> dict:
    return {
        "gpu": "GTX 1660 Ti, 6 GB VRAM (Turing: no bf16, no FlashAttention-2).",
        "verdict": "QLoRA of a 3-4B model is MARGINAL on 6 GB; 7-9B needs CPU offload and is impractical.",
        "recommended": ("Prepare the dataset now (train export). For real training, QLoRA a 1.5-3B base "
                        "(e.g. Qwen2.5-3B) in 4-bit (bitsandbytes), batch 1 + grad-accum, seq<=1024 — slow but "
                        "possible. Or train on a rented GPU, then convert to GGUF and import into Ollama."),
        "never": "Full fine-tuning is not feasible here; the base model is never overwritten.",
        "stack_if_pursued": ["transformers", "peft", "bitsandbytes", "accelerate", "datasets", "trl"],
    }
