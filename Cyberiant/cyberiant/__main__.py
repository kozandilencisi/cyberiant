"""Command line entry point.

    python -m cyberiant              voice + text + HUD (falls back to text if voice fails)
    python -m cyberiant chat         text only
    python -m cyberiant doctor       inspect hardware / Ollama / Hermes / OpenCode
    python -m cyberiant setup        pull models and download voice models (asks first)
    python -m cyberiant bench        compare installed models on this PC
    python -m cyberiant selftest     verify every capability on this PC
    python -m cyberiant mcp          serve CYBERIANT tools to OpenCode / Hermes over MCP
    python -m cyberiant ask "..."    one-shot question (useful from scripts)
"""
from __future__ import annotations

import argparse
import sys


def _cfg(args, lenient: bool = False):
    from .config import Config, ConfigError, cyberiant_home
    try:
        cfg = Config.load()
    except ConfigError as exc:
        print(f"Configuration problem: {exc}")
        if not lenient:
            raise SystemExit(2)
        # Switching remote access off must work even with a broken config.toml.
        cfg = Config({}, home=cyberiant_home())
        cfg.path = cyberiant_home() / "config.toml"
    for problem in cfg.problems:
        print(f"[config] {problem}")
    if getattr(args, "model", None):
        from .models import is_approved
        if is_approved(args.model):
            cfg.set("llm.model", args.model)
        else:
            print(f"[model] {args.model} is not an approved model; keeping {cfg.get('llm.model')}")
    return cfg


def _free_port(preferred: int, tries: int = 20) -> int:
    """Return a bindable local port: the preferred one if free, else the next free one."""
    import socket
    for p in range(max(1, preferred), max(1, preferred) + tries):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", p))
                return p
            except OSError:
                continue
    return preferred


def _start_ollama(llm, wait: float = 25) -> bool:
    """If Ollama is installed but not running, start `ollama serve` (your own install,
    unchanged settings) and wait for it."""
    import os
    import subprocess
    import time
    from pathlib import Path
    from urllib.parse import urlparse

    from . import platform as plat
    if (urlparse(llm.host).hostname or "") not in ("127.0.0.1", "localhost", "::1"):
        return False  # a remote Ollama is not ours to start
    local = os.environ.get("LOCALAPPDATA")
    extra = [Path(local) / "Programs" / "Ollama"] if os.name == "nt" and local else []
    exe = plat.find_executable("ollama", extra)
    if not exe:
        return False
    print("Ollama is not running; starting it …")
    flags = (0x00000008 | 0x08000000) if os.name == "nt" else 0   # DETACHED_PROCESS | CREATE_NO_WINDOW
    try:
        subprocess.Popen([exe, "serve"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         stdin=subprocess.DEVNULL, creationflags=flags, start_new_session=os.name != "nt")
    except OSError:
        return False
    deadline = time.time() + wait
    while time.time() < deadline:
        try:
            llm.version()
            print("Ollama started.")
            return True
        except Exception:
            time.sleep(0.5)
    return False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cyberiant", description="Local CYBERIANT assistant")
    parser.add_argument("--model", help="override the chat model for this run")
    sub = parser.add_subparsers(dest="cmd")
    run = sub.add_parser("run", help="voice + terminal (the 3D/web window is opt-in)")
    run.add_argument("--no-hud", action="store_true", help=argparse.SUPPRESS)  # default; kept for compatibility
    run.add_argument("--hud", action="store_true", help="also open the 3D/web interface window (off by default)")
    run.add_argument("--no-voice", action="store_true")
    run.add_argument("--push-to-talk", action="store_true", help="no wake word; use /talk or the HUD button")
    run.add_argument("--headless", action="store_true", help=argparse.SUPPRESS)
    run.add_argument("--parent-pid", type=int, help=argparse.SUPPRESS)
    sub.add_parser("chat", help="text chat only")
    he = sub.add_parser("health", help="one-shot health check: Ollama, model, learning, agents, GPU")
    he.add_argument("--json", action="store_true")
    sv2 = sub.add_parser("serve", help="run the browser interface as a server (START_CYBERIANT.bat uses this)")
    sv2.add_argument("--port", type=int, help="local port (default 7979; auto-picks a free one if taken)")
    sv2.add_argument("--no-open", action="store_true", help="do not auto-open the browser")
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
    r = sub.add_parser("remote", help="use the interface from your phone via Tailscale (private)")
    r.add_argument("action", choices=["on", "off", "status", "rotate", "key-add", "key-list", "key-revoke"])
    r.add_argument("name", nargs="?", help="device name for key-add / key-revoke")
    pb = sub.add_parser("public", help="reach CYBERIANT at your own domain (Cloudflare Tunnel + Access)")
    pb.add_argument("action", choices=["setup", "status", "off"])
    sv = sub.add_parser("service", help="start CYBERIANT automatically at sign-in and keep it running")
    sv.add_argument("action", choices=["install", "uninstall", "start", "stop", "status"])
    sub.add_parser("supervise", help=argparse.SUPPRESS)
    pw = sub.add_parser("power", help="how much runs without asking (safe | careful | balanced)")
    pw.add_argument("mode", nargs="?", choices=["show", "safe", "careful", "balanced"],
                    default="show", help="default: show the current mode")
    kn = sub.add_parser("knowledge", help="the cybersecurity knowledge base (RAG)")
    kn.add_argument("action", nargs="?",
                    choices=["seed", "stats", "resources", "pull", "harvest", "library"],
                    default="stats",
                    help="seed = bundled curated refs; stats = size; resources = list the learning "
                         "library; pull <name> = index one resource; library = index the WHOLE "
                         "educational library; harvest <name|all> = index it AND fetch the external "
                         "educational URLs it links to (harvest all = the whole library)")
    kn.add_argument("name", nargs="?", help="resource name/URL for 'pull'/'harvest' "
                    "(use 'all' with harvest to walk the whole library)")
    kn.add_argument("--all", action="store_true", help="with pull/library: index every doc, not "
                    "just each resource's high-value subset")
    kn.add_argument("--max", type=int, default=30, dest="max_urls",
                    help="external URLs to fetch — per resource with 'harvest all' (default 30)")
    kn.add_argument("--max-files", type=int, default=0, dest="max_files",
                    help="with library/pull: per-resource file cap (0 = sensible default)")
    rs = sub.add_parser("research", help="continuous security research (refresh feeds + CVEs)")
    rs.add_argument("action", nargs="?", choices=["status", "on", "off", "now"], default="status",
                    help="on/off = enable/disable the background loop; now = run one cycle")
    ln = sub.add_parser("learn", help="the 24/7 self-education service (status, control, training)")
    ln.add_argument("action", nargs="?", default="status", choices=[
        "status", "today", "news", "cves", "bugbounty", "training", "agents", "pause", "resume",
        "run", "install", "uninstall", "start", "stop", "ensure", "train"])
    ln.add_argument("--dry-run", action="store_true",
                    help="with 'train': check deps/VRAM/dataset and report, without running")
    hm = sub.add_parser("hermes", help="the HERMES cybersecurity specialist-agent team")
    hm.add_argument("action", nargs="?", choices=["list", "ask"], default="list")
    hm.add_argument("agent", nargs="?", help="agent key for `ask` (see `cyberiant hermes list`)")
    hm.add_argument("task", nargs="*", help="the task text for `ask`")
    hm.add_argument("--yes", action="store_true", help="approve every action (use with care)")
    args = parser.parse_args(argv)
    cmd = args.cmd or "run"      # the browser app is `serve` (START_CYBERIANT.bat); `run` is the dev terminal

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
    if cmd == "remote":
        from .ui import remote
        cfg = _cfg(args, lenient=args.action == "off")
        cfg.ensure_dirs()
        return remote.cli(cfg, args.action, args.name)
    if cmd == "public":
        from .ui import public_cli
        cfg = _cfg(args, lenient=args.action == "off")
        cfg.ensure_dirs()
        return public_cli.cli(cfg, args.action)
    if cmd == "service":
        from . import service
        cfg = _cfg(args)
        cfg.ensure_dirs()
        if args.action == "install":
            return service.install(cfg)
        if args.action == "uninstall":
            return service.uninstall(cfg)
        return service.control(cfg, args.action)
    if cmd == "supervise":
        from . import service
        return service.supervise(_cfg(args))
    if cmd == "devices":
        from .voice.audio import list_devices
        print(list_devices())
        return 0
    if cmd == "power":
        from .config import POWER_MODES, apply_power_mode, current_power_mode
        cfg = _cfg(args)
        if args.mode == "show":
            cur = current_power_mode(cfg)
            print(f"Power mode: {cur} (permissions.auto_approve = "
                  f"\"{cfg.get('permissions.auto_approve')}\")")
            for name, preset in POWER_MODES.items():
                mark = " <- active" if name == cur else ""
                print(f"  {name:9} auto-approve up to {preset['auto_approve']:7}{mark}")
            print("HIGH-risk actions always ask, in every mode.")
            return 0
        cfg.ensure_dirs()
        print(apply_power_mode(cfg, args.mode))
        return 0
    if cmd == "health":
        import json as _json

        from . import __version__, learning
        from .config import current_power_mode
        from .llm import Ollama, OllamaError
        cfg = _cfg(args)
        cfg.ensure_dirs()
        llm = Ollama(cfg.get("llm.host"))
        try:
            ver, ollama_up = llm.version(), True
        except OllamaError:
            ver, ollama_up = None, False
        model = cfg.get("llm.model")
        model_ok = bool(ollama_up and llm.has_model(model))
        snap = learning.status_snapshot(cfg)
        from .hermes.orchestrator import Hermes
        from .tools.registry import load_builtin_tools
        load_builtin_tools()
        agents = len(Hermes.roster())
        hw, k = snap["hardware"], snap.get("knowledge", {})
        report = {
            "version": __version__, "ollama_up": ollama_up, "ollama_version": ver,
            "model": model, "model_installed": model_ok,
            "learning_service_running": snap["service_running"],
            "continuous_research_enabled": snap["learning_enabled"], "paused": snap["paused"],
            "hermes_agents": agents, "knowledge_passages": k.get("passages", 0),
            "gpu": hw.get("gpu"), "vram_total_mb": hw.get("vram_total_mb"),
            "ram_gb": hw.get("ram_gb"), "disk_free_gb": hw.get("disk_free_gb"),
            "power_mode": current_power_mode(cfg),
            "training_feasible": snap["training"]["feasible_on_this_gpu"],
        }
        if getattr(args, "json", False):
            print(_json.dumps(report, indent=2))
            return 0
        m = lambda ok: "OK" if ok else "--"
        print(f"CYBERIANT {report['version']} — system health\n")
        print(f"  [{m(ollama_up)}] Ollama           : {('up ' + str(ver)) if ollama_up else 'not reachable (start Ollama)'}")
        print(f"  [{m(model_ok)}] Chat model       : {model} {'installed' if model_ok else '(run: cyberiant setup)'}")
        print(f"  [{m(snap['service_running'])}] Learning service : {'running' if snap['service_running'] else 'stopped (cyberiant learn ensure)'}")
        print(f"  [{m(agents >= 11)}] HERMES agents    : {agents} specialists")
        print(f"  [{m(k.get('passages', 0) > 0)}] Knowledge base   : {k.get('passages', 0)} passages")
        print(f"  [OK] Hardware         : {hw.get('gpu') or 'no GPU'}, {hw.get('vram_total_mb') or '?'}MB VRAM, "
              f"{hw.get('ram_gb') or '?'}GB RAM, {hw.get('disk_free_gb') or '?'}GB free")
        print(f"  [OK] Power mode       : {report['power_mode']}")
        print(f"  [{m(report['training_feasible'])}] Local fine-tune  : {'feasible on this GPU' if report['training_feasible'] else 'not on this GPU (dry-run: cyberiant learn train --dry-run)'}")
        ready = ollama_up and model_ok and agents >= 11
        print(f"\n  Overall: {'READY' if ready else 'NEEDS ATTENTION — address the items marked --'}")
        return 0
    if cmd == "learn":
        from . import learning
        cfg = _cfg(args)
        cfg.ensure_dirs()
        a = args.action
        if a == "run":
            from .logs import setup_logging
            setup_logging(cfg.home)
            print("Self-education service running (Ctrl+C to stop). Logs in", cfg.home / "logs")
            try:
                return learning.LearningDaemon(cfg).run()
            except KeyboardInterrupt:
                return 0
        if a in ("install", "uninstall", "start", "stop", "ensure"):
            from . import service
            if a == "install":
                return service.install_learning(cfg)
            if a == "uninstall":
                return service.uninstall_learning(cfg)
            if a == "ensure":
                return service.ensure_learning(cfg)
            return service.control_learning(cfg, a)
        if a == "pause":
            learning.set_paused(cfg, True); print("Learning paused (cyberiant learn resume to continue)."); return 0
        if a == "resume":
            from .config import persist_setting
            learning.set_paused(cfg, False); persist_setting(cfg, "research.enabled", True)
            print("Learning resumed."); return 0
        if a == "train" and getattr(args, "dry_run", False):
            from .llm import Ollama
            pc = learning.precheck(cfg, Ollama(cfg.get("llm.host")))
            print(f"Fine-tune pre-flight — verdict: {pc['verdict'].upper()}")
            print(f"  base          : {pc['base']} (~{pc['params_b']:g}B)")
            deps = pc["deps"]
            print("  training deps : " + ", ".join(f"{m} {'ok' if ok else 'MISSING'}" for m, ok in deps.items()))
            print(f"  CUDA GPU      : {'yes' if pc['cuda'] else ('no' if pc['cuda'] is False else 'unknown (torch not installed)')}")
            print(f"  VRAM          : total {pc['vram_total_mb'] or '?'}MB, free now {pc['vram_free_now_mb'] if pc['vram_free_now_mb'] is not None else '?'}MB, "
                  f"needs ~{pc['vram_needed_mb']}MB")
            print(f"  verified data : {pc['verified_examples']} examples   Ollama: {'up' if pc['ollama'] else 'down'}")
            print(f"  {pc['note']}")
            if pc["blockers"]:
                print("  to do first:")
                for b in pc["blockers"]:
                    print(f"    - {b}")
            else:
                print("  looks ready — run:  cyberiant learn train")
            return 0
        if a == "train":
            from .llm import Ollama
            print("Local fine-tune: dataset -> hardware check -> QLoRA -> GGUF -> import -> evaluate.")
            res = learning.run_training(cfg, Ollama(cfg.get("llm.host")), log=print)
            ds = res.get("dataset", {})
            print(f"\nstatus : {res.get('status', '?')}")
            print(f"base   : {res.get('base', '')}")
            print(f"dataset: {ds.get('examples', 0)} verified examples -> {ds.get('dataset', '')}")
            print(f"note   : {res.get('note', '')}")
            dep = res.get("deploy")
            if dep:
                print(f"deployed into Ollama as: {dep.get('ollama_model')}")
                print(f"  adopted as default    : {dep.get('adopted')}  ({dep.get('reason', '')})")
                b, c = dep.get("base", {}), dep.get("candidate", {})
                if b or c:
                    print(f"  eval score (now->new) : {b.get('avg_score')} -> {c.get('avg_score')}"
                          f"   passed: {b.get('passed')} -> {c.get('passed')}")
            if res.get("error"):
                print(f"error  : {res['error']}")
            return 0
        # ---- read-only views ----
        if a == "status":
            s = learning.status_snapshot(cfg)
            hw = s["hardware"]
            print("CYBERIANT self-education service")
            print(f"  service running : {'yes' if s['service_running'] else 'no'}"
                  f"   enabled: {s['learning_enabled']}   paused: {s['paused']}")
            print(f"  cycle           : every {s['cycle_minutes']} min"
                  f"   cycles run: {s.get('cycles_run') or 0}   last: {s.get('last_cycle_at') or 'never'}")
            k = s.get("knowledge", {})
            print(f"  knowledge base  : {k.get('passages', 0)} passages, {k.get('verified', 0)} verified")
            print(f"  learned today   : {s.get('today', {}).get('added_24h', 0)} new passages")
            print(f"  hardware        : {hw.get('gpu') or 'no GPU'} "
                  f"{hw.get('vram_total_mb') or '?'}MB VRAM, {hw.get('ram_gb') or '?'}GB RAM, "
                  f"{hw.get('disk_free_gb') or '?'}GB free")
            print(f"  training        : {'feasible' if s['training']['feasible_on_this_gpu'] else 'not on this GPU'}"
                  f" — {s['training']['note']}")
            if s.get("errors_recent"):
                print("  recent issues   : " + "; ".join(s["errors_recent"][-3:]))
        elif a == "today":
            t = learning.learned_today(cfg)
            print(f"Indexed in the last 24h: {t['added_24h']} passages")
            for r in t["recent"]:
                print(f"  - {r['title']}  [{r['area'] or 'general'}]")
        elif a == "cves":
            cves = learning.recent_cves(cfg)
            print("Recent CVEs in the knowledge base:" if cves else "No CVEs indexed yet (run: cyberiant learn start).")
            for c in cves:
                print(f"  {c['cve']}  ({c['source']})  {c['title']}")
        elif a == "bugbounty":
            bb = learning.bugbounty_snapshot(cfg)
            print(f"Bug-bounty knowledge in the RAG store: {bb['passages']} passages "
                  f"({bb['writeups_fetched']} fetched write-ups); "
                  f"{bb['skipped_recorded']} URLs recorded as skipped/unreachable.")
            if bb["by_area"]:
                print("  by area: " + ", ".join(f"{k} {v}" for k, v in bb["by_area"].items()))
            for r in bb["recent"][:10]:
                print(f"  - {(r['title'] or '')[:72]}  [{r['area']}]")
            if bb["passages"] == 0:
                print("  none yet — harvest the library:  cyberiant knowledge harvest bug-bounty-writeups --max 25")
            else:
                print('  ask the specialist:  cyberiant hermes ask bugbounty "how was this IDOR found and proven?"')
        elif a == "news":
            from .security.threatintel import ThreatIntel
            ti = ThreatIntel(cfg.security_db, cfg.threat_feeds_path)
            items = ti.latest(limit=12)
            print("Latest security news (from your threat feeds):" if items
                  else "No feed items yet (run: cyberiant learn start, or cyberiant research now).")
            for it in items:
                print(f"  - {it.get('title', '')}  ({it.get('feed', '')})")
        elif a == "training":
            s = learning.status_snapshot(cfg, with_kb=False)
            ds = (s.get("training") or {}).get("dataset") or {}
            print(f"Training: {'feasible on this GPU' if s['training']['feasible_on_this_gpu'] else 'not feasible on this GPU'}")
            print(f"  {s['training']['note']}")
            print(f"  last dataset: {ds.get('examples', 0)} verified examples"
                  + (f" ({ds.get('built')})" if ds.get("built") else ""))
            print("  run a fine-tune (hardware-gated):  cyberiant learn train")
        elif a == "agents":
            from .hermes.orchestrator import Hermes
            from .tools.registry import load_builtin_tools
            load_builtin_tools()
            s = learning.status_snapshot(cfg, with_kb=False)
            print(f"Research service: {'running' if s['service_running'] else 'stopped'}; "
                  f"HERMES specialist agents:")
            for r in Hermes.roster():
                print(f"  {r.key:13s} {r.name}")
        return 0
    if cmd == "research" and args.action in ("status", "on", "off"):
        from .config import persist_setting
        cfg = _cfg(args)
        cfg.ensure_dirs()
        if args.action in ("on", "off"):
            persist_setting(cfg, "research.enabled", args.action == "on")
            print(f"Continuous research {args.action}." + (
                f" Runs every {cfg.get('research.interval_hours', 6)}h while CYBERIANT is running; "
                "it refreshes the threat feeds and indexes new CVEs into the knowledge base."
                if args.action == "on" else ""))
        else:
            on = cfg.get("research.enabled", False)
            print(f"Continuous research: {'on' if on else 'off'} "
                  f"(every {cfg.get('research.interval_hours', 6)}h)."
                  + ("" if on else "  Turn on with: cyberiant research on"))
        return 0
    if cmd == "knowledge" and args.action == "harvest":
        if not args.name:
            print('Usage: cyberiant knowledge harvest <name|github-url|all> [--max N]')
            return 2
        import json as _json

        from .app import build
        cfg = _cfg(args)
        cfg.ensure_dirs()
        jv = build(cfg, log=lambda s: print(s, file=sys.stderr))
        import cyberiant.tools.security as S
        kb = S._kb(jv.executor.ctx)
        capped = max(1, min(int(args.max_urls), 100))   # cap external fetches per resource/run
        bulk = args.name.strip().lower() in ("all", "library", "everything", "*")
        try:
            if bulk:
                from .security.resources import harvest_library
                per_res = capped if args.max_urls != 30 else 15   # gentler default in bulk mode
                res = harvest_library(jv.executor.ctx, kb, max_urls_per=per_res,
                                      progress=lambda s: print(s))
            else:
                from .security.resources import harvest_resource
                res = harvest_resource(jv.executor.ctx, kb, args.name, max_urls=capped,
                                       progress=lambda s: print(s))
        except (ValueError, RuntimeError) as exc:
            print(f"Could not harvest: {exc}")
            return 1
        review = cfg.home / "harvest-skipped.json"
        try:
            review.write_text(_json.dumps(res.get("skipped", []), indent=2), encoding="utf-8")
        except OSError:
            review = None
        if bulk:
            print(f"\nLibrary harvest: indexed {res['resources_indexed']}/{res['resources_total']} "
                  f"resources ({res['resources_failed']} unavailable), +{res['index_added']} text "
                  f"passages. Fetched {res['urls_fetched']} of {res['external_urls_seen']} external "
                  f"educational URLs (+{res['url_passages_added']} passages, {res['skipped_count']} "
                  f"skipped/unreachable). Knowledge base now {res['knowledge_chunks']} passages.")
            fails = [p for p in res["per_resource"] if p["status"] == "failed"]
            if fails:
                print("Unavailable (recorded, not faked):")
                for f in fails:
                    print(f"  - {f['resource']}: {f['error']}")
        else:
            print(f"\nIndexed the write-up index + fetched {res['fetched']} of {res['attempted']} "
                  f"reachable URLs ({res['available_urls']} external URLs total, "
                  f"{res['skipped_count']} skipped/unreachable). Added {res['added']} passages; "
                  f"knowledge base now {res['knowledge_chunks']}.")
        if review:
            print(f"Skipped/unreachable URLs recorded for review: {review}")
        print("Everything fetched is untrusted community-trust material (retrieval only, "
              "never model training).")
        jv.agent.drain(10)
        return 0
    if cmd == "knowledge":
        from .app import INSTALL_DIR
        from .llm import Ollama
        from .security.knowledge import KnowledgeBase
        cfg = _cfg(args)
        cfg.ensure_dirs()
        kb = KnowledgeBase(cfg.knowledge_db, llm=Ollama(cfg.get("llm.host")),
                           embed_model=cfg.get("llm.embed_model", "nomic-embed-text"),
                           embed_on_cpu=bool(cfg.get("llm.embed_on_cpu", True)))
        if args.action == "seed":
            from .security.seed import seed_knowledge
            res = seed_knowledge(kb, INSTALL_DIR, progress=lambda s: print(s))
            print(f"\nSeeded: {res['curated_added']} curated + {res['references_added']} reference "
                  f"passages ({res['skipped']} already present). "
                  f"Knowledge base now holds {res['knowledge_chunks']} passages "
                  f"({res['verified']} verified).")
            print("Embeddings fill in when Ollama is reachable; keyword search works now. "
                  "Ask things with: cyberiant ask \"ask security how do I prevent SSRF?\"")
        elif args.action == "resources":
            from .security.resources import list_resources
            res = list_resources()
            links = sum(1 for m in res.values() if m.get("links"))
            print(f"Educational learning library — {len(res)} resources ({links} are link-lists "
                  "rich in external URLs).\n"
                  "  one resource:   cyberiant knowledge pull <name>\n"
                  "  whole library:  cyberiant knowledge library\n"
                  "  + linked pages: cyberiant knowledge harvest all\n")
            for name, meta in res.items():
                tag = "  [url-rich]" if meta.get("links") else ""
                dom = f"  ({meta['domain']})" if meta.get("domain") else ""
                print(f"  {name}{dom}{tag}\n      {meta['title']}\n      {meta['url']}\n"
                      f"      {meta['note']}")
            print("\nPulled content is untrusted (community trust): it improves retrieval only, "
                  "never model training. Blocked/paywalled pages are recorded, never faked.")
        elif args.action == "pull":
            from .security.resources import pull_resource
            if not args.name:
                print('Usage: cyberiant knowledge pull <name|github-url>   (see: cyberiant knowledge resources)')
                return 2
            try:
                res = pull_resource(kb, args.name, all_files=args.all,
                                    max_files=int(cfg.get("security.max_resource_files", 300)),
                                    progress=lambda s: print(s))
            except (ValueError, RuntimeError) as exc:
                print(f"Could not pull: {exc}")
                return 1
            print(f"\nIndexed {res['files_indexed']} docs from {res['resource']} "
                  f"({res['added']} new passages, {res['skipped']} already present) as "
                  f"untrusted community-trust learning material. Knowledge base now holds "
                  f"{res['knowledge_chunks']} passages.\nRetrieval only — never used for training.")
        elif args.action == "library":
            from .security.resources import pull_library
            mf = int(args.max_files) or 80     # gentle per-resource default to bound embedding
            print("Indexing the whole educational library (text only, community trust). This "
                  "fetches many repositories from github.com — give it a few minutes.\n")
            res = pull_library(kb, all_files=args.all, max_files=mf, progress=lambda s: print(s))
            print(f"\nIndexed {res['resources_indexed']}/{res['resources_total']} educational "
                  f"resources ({res['resources_failed']} unavailable): {res['files_indexed']} docs, "
                  f"{res['added']} new passages ({res['skipped']} already present). Knowledge base "
                  f"now {res['knowledge_chunks']} passages ({res['verified']} verified).")
            if res["failed"]:
                print("Unavailable (recorded, not faked — needs git + github.com access):")
                for f in res["failed"]:
                    print(f"  - {f['resource']}: {f['error']}")
            import json as _json
            report = cfg.home / "library-pull.json"
            try:
                report.write_text(_json.dumps(res["per_resource"], indent=2), encoding="utf-8")
                print(f"Per-resource report: {report}")
            except OSError:
                pass
            print("All retrieval-only, community trust — never used for model training. For the "
                  "linked external pages too, run:  cyberiant knowledge harvest all")
        else:
            st = kb.stats()
            print(f"Knowledge base: {st['chunks']} passages, {st['verified']} verified, "
                  f"{st['embedded']} embedded.\nBy area: {st.get('by_domain', {})}\n"
                  f"By type: {st.get('by_type', {})}")
            if st["chunks"] == 0:
                print("Empty — run: cyberiant knowledge seed")
        return 0
    if cmd == "hermes" and args.action == "list":
        from .hermes.orchestrator import Hermes
        from .tools.registry import load_builtin_tools
        load_builtin_tools()
        print("HERMES cybersecurity specialist agents:\n")
        for role in Hermes.roster():
            print(f"  {role.key:13} {role.name}\n                {role.summary}")
        print("\nUse:  cyberiant hermes ask <agent> \"<task>\"   or just talk to CYBERIANT "
              "(\"ask the pentest agent to …\").")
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
    if cmd == "serve":
        from . import service
        from .config import persist_setting
        from .instance import InstanceLock
        from .llm import OllamaError
        from .logs import setup_logging
        cfg.ensure_dirs()
        setup_logging(cfg.home)
        lock = InstanceLock(cfg.home / "cyberiant.lock")
        if not lock.acquire():
            print("CYBERIANT is already running. Close the other window first, or: cyberiant.cmd service stop")
            from .service import EXIT_ALREADY_RUNNING
            return EXIT_ALREADY_RUNNING
        # Auto-activate continuous learning (non-negotiable) + the in-process research loop.
        try:
            service.ensure_learning(cfg)
        except Exception as exc:
            print(f"(continuous learning setup skipped: {str(exc)[:120]})")
        persist_setting(cfg, "research.enabled", True)
        # Browser-primary: force the web server on and pick a free, configurable port.
        pref = int(args.port) if getattr(args, "port", None) else int(cfg.get("hud.port", 7979))
        port = _free_port(pref)
        cfg.set("hud.enabled", True)
        cfg.set("hud.port", port)
        jv = build(cfg)
        try:
            jv.llm.version()
        except OllamaError:
            _start_ollama(jv.llm)        # best-effort; the startup banner shows the real status
        try:
            missing = not jv.llm.has_model(cfg.get("llm.model"))
        except Exception:
            missing = True
        if missing:
            print(f"Note: model {cfg.get('llm.model')} is not available yet — run: cyberiant setup (chat needs it).")
        from .ui.console import Console
        Console(jv, voice=False, hud=True, server=True,
                open_browser=not getattr(args, "no_open", False)).run()
        return 0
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
    if cmd == "research":   # action == "now"
        jv = build(cfg, log=lambda s: print(s, file=sys.stderr))
        print("Running one research cycle (refresh feeds + index new CVEs)…")
        res = jv.research.run_cycle()
        if res.get("error"):
            print(f"Cycle error: {res['error']}")
        else:
            print(f"Done: {res.get('new_intel_items', 0)} new items, "
                  f"{res.get('cves_indexed', 0)} CVEs indexed"
                  + (f", seeded {res['seeded']} curated passages" if res.get("seeded") else "")
                  + f". Knowledge base now {res.get('knowledge_chunks', 0)} passages.")
        jv.agent.drain(30)
        return 0
    if cmd == "hermes":   # action == "ask"
        if not args.agent or not args.task:
            print('Usage: cyberiant hermes ask <agent> "<task>"   (see: cyberiant hermes list)')
            return 2
        from .permissions import ApproveAllApprover
        jv = build(cfg, approver=ApproveAllApprover() if args.yes else None)
        answer = jv.executor.ctx.hermes.ask(args.agent, " ".join(args.task))
        print(answer)
        jv.agent.drain(60)
        return 0

    from .instance import InstanceLock
    from .llm import OllamaError
    from .logs import log, setup_logging
    cfg.ensure_dirs()
    log_path = setup_logging(cfg.home)
    lock = InstanceLock(cfg.home / "cyberiant.lock")
    if not lock.acquire():
        print("CYBERIANT is already running (only one copy can use the microphone). "
              "Close the other window first, or stop the background copy: cyberiant.cmd service stop")
        from .service import EXIT_ALREADY_RUNNING
        return EXIT_ALREADY_RUNNING
    log.info("starting CYBERIANT (%s), model %s", cmd, cfg.get("llm.model"))
    jv = build(cfg)
    try:
        jv.llm.version()
    except OllamaError as exc:
        if not _start_ollama(jv.llm):
            print(f"Ollama is not reachable: {exc}\nStart Ollama (it normally runs in the tray) and retry.")
            log.error("ollama unreachable: %s", exc)
            return 1
    print(f"Log file: {log_path}")
    if not jv.llm.has_model(cfg.get("llm.model")):
        print(f"Model {cfg.get('llm.model')} is not installed. Run:  python -m cyberiant setup")
        return 1
    from .ui.console import Console
    if cmd == "chat":
        Console(jv, voice=False, hud=False).run()
        return 0
    # Plain `cyberiant` (no sub-command) has no run-specific flags, so read them defensively.
    # The terminal is the primary interface; the 3D/web window is opt-in via `run --hud`.
    if getattr(args, "push_to_talk", False):
        cfg.set("voice.wake_mode", "push_to_talk")
    if getattr(args, "hud", False):
        cfg.set("hud.enabled", True)
    Console(jv, voice=not getattr(args, "no_voice", False),
            hud=getattr(args, "hud", False),
            headless=getattr(args, "headless", False), parent_pid=getattr(args, "parent_pid", None)).run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
