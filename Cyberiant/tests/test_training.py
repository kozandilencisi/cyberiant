"""Human-gated training pipeline: dataset build (verified-only), eval scoring, and the
Ollama integrate helpers. The GPU training step (train_lora.py) is not exercised — it runs
only on a CUDA GPU — but it must import cleanly without the training extras."""
import json

import pytest

from cyberiant.security.knowledge import Doc, KnowledgeBase
from cyberiant.security.training import dataset, evaluate, integrate


def _kb(tmp_path):
    kb = KnowledgeBase(tmp_path / "k.db", llm=None)
    kb.ingest([Doc(text="CVE-2021-44228 Log4Shell: RCE in Log4j2 via JNDI; fix by upgrading to 2.17.1.",
                   source="NVD", source_type="cve", trust="official", title="Log4Shell", cves=["CVE-2021-44228"])])
    kb.ingest([Doc(text="CISA advises patching CVE-2021-44228 immediately.", source="CISA",
                   source_type="advisory", trust="official", cves=["CVE-2021-44228"])])  # -> verified
    kb.ingest([Doc(text="an unverified random blog rumor nobody corroborated about a flaw",
                   source="blog", trust="unverified", title="rumor")])
    return kb


def test_dataset_is_verified_only(tmp_path):
    kb = _kb(tmp_path)
    out = tmp_path / "ds.jsonl"
    manifest = dataset.build_dataset(kb, out, verified_only=True)
    lines = out.read_text().splitlines()
    assert manifest["examples"] >= 1 and len(lines) == manifest["examples"]
    blob = out.read_text().lower()
    assert "rumor" not in blob and "unverified" not in blob          # unverified never trains
    assert "log4shell" in blob or "log4j" in blob
    ex = json.loads(lines[0])
    assert ex["messages"][0]["role"] == "system" and ex["messages"][-1]["role"] == "assistant"
    assert (tmp_path / "ds.manifest.json").exists()


def test_dataset_alpaca_format(tmp_path):
    out = tmp_path / "ds.jsonl"
    dataset.build_dataset(_kb(tmp_path), out, fmt="alpaca")
    ex = json.loads(out.read_text().splitlines()[0])
    assert set(ex) == {"instruction", "input", "output"}


def test_eval_scoring():
    item = {"q": "What is CVE-2021-44228?", "must": ["log4j", "jndi"], "should": ["2.17", "upgrade"]}
    good = evaluate.score_answer("Log4Shell is a JNDI RCE in Log4j; upgrade to 2.17.1.", item)
    assert good["passed"] and good["score"] > 0.9 and good["must_hit"] == 2
    bad = evaluate.score_answer("I am not sure.", item)
    assert not bad["passed"] and bad["score"] < 0.5
    empty = evaluate.score_answer("", item)
    assert not empty["passed"]


def test_eval_flags_fabricated_cve():
    item = {"q": "How do I prevent SQL injection?", "must": ["paramet"], "should": []}
    ans = "Use parameterized queries. This relates to CVE-2099-99999."
    assert evaluate.score_answer(ans, item)["possible_fabrication"]


def test_compare_decides_with_fake_llm():
    from types import SimpleNamespace
    qs = {i["q"]: i for i in evaluate.DEFAULT_EVAL}

    class FakeLLM:
        """'cand' answers each question with all its key terms; 'base' answers poorly."""
        def chat(self, model, messages, **kw):
            item = qs[messages[0]["content"]]
            text = " ".join(item.get("must", []) + item.get("should", [])) if model == "cand" else "no idea"
            return SimpleNamespace(content=text)

    res = evaluate.compare(FakeLLM(), "base", "cand")
    assert res["recommend_adopt"] is True
    assert res["candidate"]["passed"] > res["base"]["passed"]
    # the reverse: a regressing candidate is rejected
    class FlipLLM(FakeLLM):
        def chat(self, model, messages, **kw):
            return super().chat("cand" if model == "base" else "base", messages, **kw)

    assert evaluate.compare(FlipLLM(), "base", "cand")["recommend_adopt"] is False


def test_integrate_modelfile_and_guards(tmp_path):
    mf = integrate.make_modelfile("/path/model.gguf")
    assert mf.startswith("FROM /path/model.gguf") and "num_ctx" in mf
    with pytest.raises(RuntimeError):
        integrate.import_gguf("cand", str(tmp_path / "missing.gguf"), tmp_path)   # no fabrication


def test_train_lora_imports_without_gpu_deps():
    # The GPU script must import (heavy deps are inside main()); running main without them exits 2.
    from cyberiant.security.training import train_lora
    assert callable(train_lora.main)


def test_training_tools_registered():
    from cyberiant.tools.registry import REGISTRY, load_builtin_tools
    load_builtin_tools()
    assert REGISTRY.get("prepare_training_data").risk.name == "MEDIUM"
    assert REGISTRY.get("evaluate_security_knowledge") is not None
