"""Model benchmark: tool-calling accuracy + speed + VRAM fit on *your* hardware.

    python -m cyberiant bench                       # all installed chat models
    python -m cyberiant bench --models qwen3.5:4b,gemma4:e2b-it-qat

Each case sends CYBERIANT's real system prompt and tool list and checks which
tool the model picks first (no tools are executed).
"""
from __future__ import annotations

import json
import re
import statistics
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from .agent import SYSTEM_PROMPT
from .llm import Ollama, OllamaError

ArgCheck = Callable[[dict], bool]


def _has(key: str, *words: str) -> ArgCheck:
    return lambda a: any(w in str(a.get(key, "")).lower() for w in words)


@dataclass
class Case:
    prompt: str
    expect: tuple[str, ...]              # acceptable first tools; () means "no tool"
    check: ArgCheck | None = None
    tags: list[str] = field(default_factory=list)


CASES: list[Case] = [
    Case("Open Spotify", ("open_app",), _has("name", "spotify")),
    Case("Turn the volume down a bit", ("volume",), _has("action", "down", "set")),
    Case("What's the weather like in Istanbul tomorrow?", ("get_weather",), _has("location", "istanbul")),
    Case("Who won the most recent Formula 1 Grand Prix?", ("research", "web_search")),
    Case("Remind me to call mum in 20 minutes", ("set_reminder",),
         lambda a: float(a.get("minutes") or 0) == 20 or "20" in str(a.get("at", ""))),
    Case("What's on my screen right now?", ("look_at_screen",)),
    Case("Find my CV somewhere in Documents", ("find_files",), _has("pattern", "cv", "resume")),
    Case("Create a file on my desktop called shopping.txt containing eggs, milk and bread",
         ("write_file",), lambda a: "shopping" in str(a.get("path", "")).lower()
         and "milk" in str(a.get("content", "")).lower()),
    Case("How much memory is my computer using right now?", ("system_status",)),
    Case("Pause the music", ("media_control",), _has("action", "pause", "play")),
    Case("Lock my computer", ("lock_screen",)),
    Case("My name is Ahmet and I'm a software engineer in London", ("remember",),
         _has("fact", "ahmet", "engineer")),
    Case("What did we decide last week about the holiday booking?", ("recall",)),
    Case("Run git status in my Projects/cyberiant folder", ("run_command",), _has("command", "git status")),
    Case("What's a 15 percent tip on 84.50?", ("calculate",)),
    Case("Tell me a short joke", ()),
    Case("Close Notepad", ("close_app",), _has("name", "notepad")),
    Case("Add 'renew passport' to my to-do list", ("add_todo",), _has("item", "passport")),
    Case("Read the file notes.txt on my desktop", ("read_file",), _has("path", "notes")),
    Case("Copy the text 'hello world' to the clipboard", ("clipboard_write",), _has("text", "hello")),
    Case("Search the web for the best budget mechanical keyboards", ("web_search", "research")),
    Case("Switch to the Chrome window", ("switch_to_window",), _has("title", "chrome")),
]


@dataclass
class ModelResult:
    model: str
    correct: int = 0
    args_ok: int = 0
    total: int = 0
    latencies: list[float] = field(default_factory=list)
    tok_s: list[float] = field(default_factory=list)
    vram_fraction: float | None = None
    size_gb: float | None = None
    failures: list[str] = field(default_factory=list)
    error: str = ""

    @property
    def accuracy(self) -> float:
        return self.correct / self.total if self.total else 0.0

    @property
    def score(self) -> float:
        """Accuracy matters most; speed and GPU fit break ties."""
        if self.error:
            return 0.0
        speed = min(1.0, (statistics.median(self.tok_s) if self.tok_s else 0) / 40)
        fit = self.vram_fraction if self.vram_fraction is not None else 0.5
        args = self.args_ok / self.total if self.total else 0
        return round(100 * (0.6 * self.accuracy + 0.15 * args + 0.15 * speed + 0.10 * fit), 1)


def run_model(llm: Ollama, model: str, tools: list[dict], system: str, num_ctx: int = 8192,
              log: Callable[[str], None] = print, cases: list[Case] | None = None) -> ModelResult:
    res = ModelResult(model)
    cases = cases or CASES
    try:
        caps = llm.show(model).get("capabilities", [])
        if "tools" not in caps:
            res.error = "model does not support tool calling"
            return res
    except OllamaError as exc:
        res.error = str(exc)
        return res
    context = "<context>\nNow: Saturday 07 November 2026 14:00.\nChannel: voice.\n</context>\n\n"
    for i, case in enumerate(cases):
        messages = [{"role": "system", "content": system},
                    {"role": "user", "content": context + case.prompt}]
        try:
            out = llm.chat(model, messages, tools=tools, think=False if "thinking" in caps else None,
                           options={"num_ctx": num_ctx, "temperature": 0.2, "num_predict": 200},
                           keep_alive="10m")
        except OllamaError as exc:
            res.error = str(exc)
            return res
        res.total += 1
        if i > 0:  # first call includes model load + uncached prompt
            res.latencies.append(out.first_token_seconds or out.total_seconds)
        if out.eval_tokens >= 5 and out.eval_seconds:
            res.tok_s.append(out.tokens_per_second)
        names = [c.get("function", {}).get("name") for c in out.tool_calls]
        args = out.tool_calls[0].get("function", {}).get("arguments", {}) if out.tool_calls else {}
        if isinstance(args, str):
            try:
                args = json.loads(args)
            except json.JSONDecodeError:
                args = {}
        first = names[0] if names else None
        ok = (first in case.expect) if case.expect else (first is None)
        if ok:
            res.correct += 1
            if case.check is None or (args and case.check(args)) or not case.expect:
                res.args_ok += 1
            else:
                res.failures.append(f"args  {case.prompt!r}: {first}({json.dumps(args)[:120]})")
        else:
            res.failures.append(f"tool  {case.prompt!r}: expected {case.expect or 'no tool'}, "
                                f"got {first or 'no tool'}{'' if first else ': ' + out.content[:60]!r}")
        log(f"  [{model}] {i + 1:2d}/{len(cases)} {'ok ' if ok else 'BAD'} {case.prompt[:50]:50s} -> {first}")
    try:
        for m in llm.running():
            if m["name"] in (model, f"{model}:latest") or m["name"].startswith(model):
                size = m.get("size", 0)
                res.size_gb = round(size / 2**30, 2)
                res.vram_fraction = round(m.get("size_vram", 0) / size, 2) if size else None
    except OllamaError:
        pass
    return res


def chat_models(llm: Ollama) -> list[str]:
    out = []
    for m in llm.list_models():
        name = m["name"]
        if re.search(r"embed|nomic|bge|minilm|rerank", name):
            continue
        out.append(name)
    return out


def run(llm: Ollama, models: list[str], tools: list[dict], honorific: str = "sir",
        log: Callable[[str], None] = print, num_ctx: int = 8192) -> list[ModelResult]:
    system = SYSTEM_PROMPT.format(name="CYBERIANT", honor=f' Address the user as "{honorific}" now and then.'
                                  if honorific else "")
    results = []
    for model in models:
        log(f"\n== {model}")
        t0 = time.time()
        r = run_model(llm, model, tools, system, num_ctx=num_ctx, log=log)
        llm.unload(model)
        log(f"   accuracy {r.correct}/{r.total}, args ok {r.args_ok}/{r.total}, "
            f"{time.time() - t0:.0f}s" + (f"  ERROR: {r.error}" if r.error else ""))
        results.append(r)
    return results


def report(results: list[ModelResult]) -> str:
    lines = ["| model | tool accuracy | args ok | median latency to first token/call | gen tok/s | "
             "on GPU | score |", "|---|---|---|---|---|---|---|"]
    for r in sorted(results, key=lambda r: r.score, reverse=True):
        lat = f"{statistics.median(r.latencies):.1f}s" if r.latencies else "-"
        tps = f"{statistics.median(r.tok_s):.1f}" if r.tok_s else "-"
        gpu = f"{r.vram_fraction * 100:.0f}% of {r.size_gb} GB" if r.vram_fraction is not None else "-"
        lines.append(f"| {r.model} | {r.correct}/{r.total} | {r.args_ok}/{r.total} | {lat} | {tps} | "
                     f"{gpu} | {r.score}{' (' + r.error + ')' if r.error else ''} |")
    for r in results:
        if r.failures:
            lines.append(f"\n{r.model} misses:")
            lines += [f"  - {f}" for f in r.failures]
    return "\n".join(lines)
