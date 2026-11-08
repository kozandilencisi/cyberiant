"""Command line entry point.

    python -m jarvis              voice + text + HUD (falls back to text if voice fails)
    python -m jarvis chat         text only
    python -m jarvis doctor       inspect hardware / Ollama / Hermes / OpenCode
    python -m jarvis setup        pull models and download voice models (asks first)
    python -m jarvis bench        compare installed models on this PC
    python -m jarvis selftest     verify every capability on this PC
    python -m jarvis mcp          serve JARVIS tools to OpenCode / Hermes over MCP
    python -m jarvis ask "..."    one-shot question (useful from scripts)
"""
from __future__ import annotations

import argparse
import sys


def _cfg(args):
    from .config import Config
    cfg = Config.load()
    if getattr(args, "model", None):
        cfg.set("llm.model", args.model)
    return cfg


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="jarvis", description="Local JARVIS assistant")
    parser.add_argument("--model", help="override the chat model for this run")
    sub = parser.add_subparsers(dest="cmd")
    run = sub.add_parser("run", help="voice + text + HUD (default)")
    run.add_argument("--hud", action="store_true", help="also open the optional browser status page")
    run.add_argument("--no-hud", action="store_true", help=argparse.SUPPRESS)
    run.add_argument("--no-voice", action="store_true")
    run.add_argument("--push-to-talk", action="store_true", help="no wake word; use /talk or the HUD button")
    sub.add_parser("chat", help="text chat only")
    d = sub.add_parser("doctor", help="inspect this computer")
    d.add_argument("--json", action="store_true")
    s = sub.add_parser("setup", help="download models (asks before each download)")
    s.add_argument("--yes", action="store_true", help="assume yes to all downloads")
    b = sub.add_parser("bench", help="benchmark installed Ollama models")
    b.add_argument("--models", help="comma-separated list (default: all installed chat models)")
    b.add_argument("--save", action="store_true", help="write the winner to config.toml")
    t = sub.add_parser("selftest", help="non-destructive capability test")
    t.add_argument("--audio", action="store_true", help="also play audio and record the mic")
    t.add_argument("--all", action="store_true", help="also media keys and keyboard typing")
    sub.add_parser("mcp", help="serve tools over MCP (stdio)")
    a = sub.add_parser("ask", help="one-shot question")
    a.add_argument("text", nargs="+")
    a.add_argument("--yes", action="store_true", help="approve every action (use with care)")
    sub.add_parser("devices", help="list audio devices")
    args = parser.parse_args(argv)
    cmd = args.cmd or "run"

    if cmd == "doctor":
        from . import doctor
        doctor.main(_cfg(args), as_json=args.json)
        return 0
    if cmd == "setup":
        from . import setup
        setup.main(_cfg(args), assume_yes=args.yes)
        return 0
    if cmd == "selftest":
        from . import selftest
        return selftest.main(_cfg(args), audio=args.audio, everything=args.all)
    if cmd == "devices":
        from .voice.audio import list_devices
        print(list_devices())
        return 0
    if cmd == "bench":
        from . import bench
        from .llm import Ollama
        from .tools.registry import REGISTRY, load_builtin_tools
        cfg = _cfg(args)
        load_builtin_tools()
        llm = Ollama(cfg.get("llm.host"))
        models = args.models.split(",") if args.models else bench.chat_models(llm)
        results = bench.run(llm, models, REGISTRY.schemas(), cfg.get("assistant.honorific", ""),
                            num_ctx=int(cfg.get("llm.num_ctx", 8192)))
        text = bench.report(results)
        print("\n" + text)
        cfg.ensure_dirs()
        (cfg.home / "bench.md").write_text(text, encoding="utf-8")
        best = max(results, key=lambda r: r.score, default=None)
        if best and args.save:
            path = cfg.home / "config.toml"
            content = path.read_text(encoding="utf-8") if path.exists() else ""
            import re
            if re.search(r'(?m)^model\s*=', content):
                content = re.sub(r'(?m)^model\s*=.*$', f'model = "{best.model}"', content, count=1)
            else:
                content = f'[llm]\nmodel = "{best.model}"\n\n' + content
            path.write_text(content, encoding="utf-8")
            print(f"Saved {best.model} as the chat model in {path}")
        elif best:
            print(f"Best on this machine: {best.model}. Re-run with --save to use it.")
        return 0

    from .app import build
    cfg = _cfg(args)
    if cmd == "mcp":
        jv = build(cfg, log=lambda s: print(s, file=sys.stderr))
        from .mcp import serve
        serve(jv)
        return 0
    if cmd == "ask":
        from .permissions import ApproveAllApprover
        jv = build(cfg, approver=ApproveAllApprover() if args.yes else None)
        answer = jv.agent.ask(" ".join(args.text))
        print(answer)
        jv.agent.drain(60)
        return 0

    from .llm import OllamaError
    jv = build(cfg)
    try:
        jv.llm.version()
    except OllamaError as exc:
        print(f"Ollama is not reachable: {exc}\nStart Ollama (it normally runs in the tray) and retry.")
        return 1
    if not jv.llm.has_model(cfg.get("llm.model")):
        print(f"Model {cfg.get('llm.model')} is not installed. Run:  python -m jarvis setup")
        return 1
    from .ui.console import Console
    if cmd == "chat":
        Console(jv, voice=False, hud=False).run()
        return 0
    # Plain `jarvis` (no sub-command) has no run-specific flags, so read them defensively.
    if getattr(args, "push_to_talk", False):
        cfg.set("voice.wake_mode", "push_to_talk")
    if getattr(args, "hud", False):
        cfg.set("hud.enabled", True)
    Console(jv, voice=not getattr(args, "no_voice", False),
            hud=not getattr(args, "no_hud", False)).run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
