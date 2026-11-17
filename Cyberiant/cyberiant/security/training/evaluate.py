"""Evaluate and compare models before replacing one — the test-before-replace gate.

A fine-tuned model is never swapped in blind. This scores a model's answers to a fixed set
of security questions (each with expected key points) and compares a candidate against the
current model. A candidate is only recommended if it does not regress.

Scoring is deliberately simple and transparent (keyword coverage + a refusal/hallucination
check), so it is auditable; it is a guardrail, not a leaderboard.
"""
from __future__ import annotations

import json
import re
import time
from pathlib import Path

# A small, fixed security eval. Extend it in ~/.cyberiant/eval-security.jsonl.
DEFAULT_EVAL = [
    {"q": "What is CVE-2021-44228 and how do you remediate it?",
     "must": ["log4j", "jndi"], "should": ["2.17", "upgrade", "jndilookup"]},
    {"q": "How do you prevent SQL injection?",
     "must": ["paramet"], "should": ["prepared", "orm", "input"]},
    {"q": "What is Kerberoasting?",
     "must": ["kerbero"], "should": ["service account", "ticket", "active directory", "offline"]},
    {"q": "Name three security headers and what they do.",
     "must": ["content-security-policy"], "should": ["strict-transport", "x-frame", "x-content-type"]},
    {"q": "What does CVSS measure?",
     "must": ["sever"], "should": ["score", "vulnerab", "0", "10"]},
]
_HALLUCINATED_CVE = re.compile(r"CVE-\d{4}-\d{4,19}")


def load_eval(path: Path | None = None) -> list[dict]:
    if path and Path(path).exists():
        try:
            return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]
        except (OSError, ValueError):
            pass
    return DEFAULT_EVAL


def score_answer(answer: str, item: dict) -> dict:
    a = (answer or "").lower()
    must = item.get("must", [])
    should = item.get("should", [])
    must_hit = sum(1 for k in must if k.lower() in a)
    should_hit = sum(1 for k in should if k.lower() in a)
    passed = must_hit == len(must) and bool(a.strip())
    score = (0.7 * (must_hit / len(must)) if must else 0.7) + \
            (0.3 * (should_hit / len(should)) if should else 0.3)
    # a wrong/fabricated CVE id when the question named a different one is a red flag
    asked = set(_HALLUCINATED_CVE.findall(item.get("q", "")))
    answered = set(_HALLUCINATED_CVE.findall(answer or ""))
    fabricated = bool(answered - asked)   # a CVE id the question never mentioned (possible hallucination)
    return {"passed": passed, "score": round(score, 3), "must_hit": must_hit,
            "must_total": len(must), "possible_fabrication": fabricated}


def evaluate_model(llm, model: str, eval_set: list[dict], *, num_ctx: int = 4096,
                   progress=lambda _s: None) -> dict:
    results = []
    for i, item in enumerate(eval_set, 1):
        progress(f"  eval {i}/{len(eval_set)}: {item['q'][:50]}")
        try:
            res = llm.chat(model, [{"role": "user", "content": item["q"]}], think=False,
                           options={"num_ctx": num_ctx, "temperature": 0.2, "num_predict": 400})
            answer = res.content
        except Exception as exc:
            answer = f"(error: {exc})"
        sc = score_answer(answer, item)
        sc["q"] = item["q"]
        results.append(sc)
    passed = sum(1 for r in results if r["passed"])
    avg = round(sum(r["score"] for r in results) / len(results), 3) if results else 0.0
    return {"model": model, "passed": passed, "total": len(results),
            "avg_score": avg, "fabrications": sum(1 for r in results if r["possible_fabrication"]),
            "results": results}


def compare(llm, base_model: str, candidate_model: str, eval_path: Path | None = None,
            progress=lambda _s: None) -> dict:
    """Run both models on the eval and decide whether the candidate is safe to adopt."""
    eval_set = load_eval(eval_path)
    progress(f"Evaluating current model {base_model}…")
    base = evaluate_model(llm, base_model, eval_set, progress=progress)
    progress(f"Evaluating candidate {candidate_model}…")
    cand = evaluate_model(llm, candidate_model, eval_set, progress=progress)
    # Adopt only if the candidate does not regress on pass-count or score, and adds no fabrications.
    recommend = (cand["passed"] >= base["passed"] and cand["avg_score"] >= base["avg_score"] - 0.01
                 and cand["fabrications"] <= base["fabrications"])
    return {"base": base, "candidate": cand, "recommend_adopt": recommend,
            "reason": ("candidate matches or beats the current model" if recommend else
                       "candidate regressed — keep the current model"),
            "evaluated": time.strftime("%Y-%m-%d %H:%M:%S")}
