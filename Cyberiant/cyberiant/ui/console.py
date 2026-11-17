"""Terminal front-end. Runs the agent worker and optionally the voice loop and HUD."""
from __future__ import annotations

import os
import queue
import sys
import threading
import time
import webbrowser

from ..approvals import ApprovalBroker, parse_yes_no
from ..logs import log

CYAN, AMBER, DIM, GREEN, RED, RESET = "\033[96m", "\033[93m", "\033[2m", "\033[92m", "\033[91m", "\033[0m"

HELP = """Commands:
  /stop                    interrupt the running task     /new       start a fresh conversation
  /model [name]            show or switch the chat model  /agents    list the HERMES agents
  /research [on|off|now]   continuous threat research     /status    model, memory, agents
  /memory [q]              list or search memories        /forget N  delete memory #N
  /tools                   list available tools           /talk      speak now (push-to-talk)
  /ui                      open the optional 3D/web window /help      this help    /quit  exit
Anything else is sent to CYBERIANT (e.g. "ask the pentest agent to assess 10.0.0.5").
Approve actions by typing y or n when asked. Ctrl+C stops the current task; again to quit."""


class Console:
    def __init__(self, jv, *, voice: bool = True, hud: bool = True, log=print,
                 headless: bool = False, parent_pid: int | None = None, server: bool = False,
                 open_browser: bool = False):
        self.headless = headless
        self.server_mode = server        # browser-primary: run the web server, no input loop
        self.open_browser = open_browser
        self.parent_pid = parent_pid
        if sys.platform == "win32":
            os.system("")  # enable ANSI colours in the classic console
        for stream in (sys.stdout, sys.stderr):
            try:  # never crash on a symbol the terminal/redirect encoding can't show
                stream.reconfigure(errors="replace")
            except (AttributeError, ValueError):
                pass
        self.jv = jv
        self.log = log
        self.broker = ApprovalBroker(jv.bus)
        jv.approver.inner = self.broker
        self.broker.hooks.append(self._terminal_approval)
        self.jobs: queue.Queue[tuple[str, str, dict | None]] = queue.Queue()
        self._streaming = False
        self._lock = threading.Lock()
        self._remote_pending = 0
        self.voice = None
        self.hud = None
        self.window = None
        self.want_voice = voice
        self.want_hud = hud
        jv.bus.subscribe(self._print_event)
        threading.Thread(target=self._worker, name="cyberiant-agent", daemon=True).start()

    # ------------------------------------------------------------------ agent
    REMOTE_QUEUE = 3          # queued requests from phones/the Watch, beyond the running one

    def _remote_slot(self, channel: str) -> bool:
        if channel not in ("remote", "public", "watch"):
            return True
        with self._lock:
            if self._remote_pending >= self.REMOTE_QUEUE:
                return False
            self._remote_pending += 1
            return True

    def submit(self, text: str, channel: str = "text") -> bool:
        if not self._remote_slot(channel):
            return False
        # Commands typed in the 3D interface are answered out loud, like voice ones.
        if channel == "hud" and self.voice is not None:
            self.voice.begin_turn()
        self.jobs.put((text, channel, None))
        return True

    def ask_sync(self, text: str, channel: str, timeout: float) -> str | bool | None:
        """Ask and wait for the answer (Apple Watch shortcut): the answer, None if it takes
        longer than `timeout`, or False if too many requests are already waiting."""
        if not self._remote_slot(channel):
            return False
        holder: dict = {"done": threading.Event(), "answer": None}
        self.jobs.put((text, channel, holder))
        return holder["answer"] if holder["done"].wait(timeout) else None

    def _worker(self) -> None:
        while True:
            text, channel, holder = self.jobs.get()
            answer = None
            # Approvals during a turn requested through the public domain can't be given by
            # voice (a web page it opened could play "confirm" through the speakers).
            self.broker.origin = channel
            try:
                answer = self.jv.agent.ask(
                    text, channel=channel if channel in ("voice", "hud", "remote", "public", "watch") else "text")
            except Exception as exc:  # Agent.ask already handles errors; this is a last resort
                log.exception("agent worker")
                self._out(f"{RED}[error] {exc}{RESET}")
                answer = "Sorry, something went wrong on the PC."
            finally:
                self.broker.origin = None
                if channel in ("remote", "public", "watch"):
                    with self._lock:
                        self._remote_pending -= 1
                if holder is not None:
                    holder["answer"] = answer
                    holder["done"].set()
                self.jobs.task_done()

    # ----------------------------------------------------------------- output
    def _out(self, line: str) -> None:
        with self._lock:
            if self._streaming:
                sys.stdout.write("\n")
                self._streaming = False
            print(line, flush=True)

    def _print_event(self, kind: str, d: dict) -> None:
        if kind == "user" and d.get("channel") != "text":
            self._out(f"{AMBER}You ({d.get('channel')}):{RESET} {d['text']}")
        elif kind == "token":
            with self._lock:
                if not self._streaming:
                    sys.stdout.write(f"{CYAN}Assistant:{RESET} ")
                    self._streaming = True
                sys.stdout.write(d["text"])
                sys.stdout.flush()
        elif kind == "assistant":
            with self._lock:
                if not self._streaming and d.get("text"):
                    sys.stdout.write(f"{CYAN}Assistant:{RESET} {d['text']}")
                sys.stdout.write(f"  {DIM}({d.get('seconds', 0):.1f}s){RESET}\n> ")
                sys.stdout.flush()
                self._streaming = False
        elif kind == "tool_start":
            self._out(f"{DIM}  ⚙ {d.get('summary') or d.get('tool')}{RESET}")
        elif kind == "tool_end" and not d.get("ok"):
            self._out(f"{RED}  ✗ {d['tool']}: {d.get('preview', '')[:200]}{RESET}")
        elif kind == "tool_denied":
            self._out(f"{RED}  ⛔ {d['tool']} not run: {d.get('reason', '')}{RESET}")
        elif kind == "plan":
            steps = "\n".join(f"     {i + 1}. {s}" for i, s in enumerate(d["steps"]))
            self._out(f"{DIM}  📋 plan:\n{steps}{RESET}")
        elif kind == "memory":
            self._out(f"{DIM}  🧠 remembered: {d['text']}{RESET}")
        elif kind == "reminder":
            self._out(f"{AMBER}⏰ Reminder: {d['text']}{RESET}")
        elif kind == "notice":
            self._out(f"{DIM}  {d['text']}{RESET}")
        elif kind == "approval_resolved":
            self._out(f"{GREEN if d['approved'] else RED}  approval "
                      f"{'granted' if d['approved'] else 'denied'} ({d.get('reason')}){RESET}")

    def _terminal_approval(self, item: dict) -> None:
        req = item["req"]
        self._out(f"{AMBER}⚠ Approval needed [{req.risk.name}]: {req.summary}\n"
                  f"  type y to approve, n to deny{RESET}")

    # -------------------------------------------------------------- commands
    def _command(self, line: str) -> bool:
        cmd, _, arg = line.partition(" ")
        jv = self.jv
        if cmd in ("/quit", "/exit"):
            return False
        if cmd == "/help":
            print(HELP)
        elif cmd == "/stop":
            jv.agent.cancel.set()
            print(f"{AMBER}Interrupting the current task…{RESET}")
        elif cmd == "/model":
            from .. import models as M
            name = arg.strip()
            if not name:
                print(f"  current model: {jv.cfg.get('llm.model')}")
                print("  approved models (switch with /model <id>):")
                for m in M.APPROVED_MODELS:
                    mark = " <- active" if m["id"] == jv.cfg.get("llm.model") else ""
                    print(f"    {m['id']}   ({m['label']}, {m['approx_size']}){mark}")
            elif not M.is_approved(name):
                print(f"{RED}  {name} is not an approved model. Choose one of:{RESET}")
                for m in M.APPROVED_MODELS:
                    print(f"    {m['id']}")
            else:
                M.set_active_model(jv.cfg, name)
                print(f"{GREEN}  chat model is now {M.label_for(name)}{RESET} (applies to your next message)")
        elif cmd == "/research":
            r = getattr(jv, "research", None)
            action = arg.strip().lower()
            if r is None:
                print("  continuous research is not available in this build.")
            elif action in ("on", "off"):
                from ..config import persist_setting
                persist_setting(jv.cfg, "research.enabled", action == "on")
                if action == "on":
                    hrs = jv.cfg.get("research.interval_hours", 6)
                    print(f"{GREEN}  continuous research on{RESET} — first cycle shortly, then every {hrs}h")
                else:
                    print(f"{AMBER}  continuous research off{RESET}")
            elif action == "now":
                r.run_now()
                print("  queued a research cycle (runs when the agent is free).")
            else:
                st = r.status()
                nxt = st["next_cycle_in_seconds"]
                when = ("running now" if st["running_now"]
                        else f"next in ~{nxt}s" if nxt is not None else "idle")
                print(f"  research: {'on' if st['enabled'] else 'off'}   "
                      f"every {st['interval_hours']}h   {when}")
                lc = st["last_cycle"]
                if lc:
                    print(f"  last ({lc.get('when')}): {lc.get('new_intel_items', 0)} items, "
                          f"{lc.get('cves_indexed', 0)} CVEs, KB {lc.get('knowledge_chunks', 0)} passages")
        elif cmd == "/agents":
            hermes = getattr(jv.executor.ctx, "hermes", None)
            if hermes is None:
                print("  HERMES is not available in this build.")
            else:
                print(f"{CYAN}HERMES security agents{RESET} (say \"ask the <name> agent to …\"):")
                for role in hermes.roster():
                    print(f"  {role.key:13s} {DIM}{role.summary}{RESET}")
        elif cmd == "/new":
            jv.agent.new_conversation()
            print("Started a new conversation.")
        elif cmd == "/tools":
            for t in sorted(jv.registry.enabled(), key=lambda t: t.name):
                print(f"  {t.name:20s} [{t.risk.name.lower():6s}] {t.description[:80]}")
        elif cmd == "/memory":
            if not jv.memory:
                print("Memory is disabled.")
            elif arg:
                for f in jv.memory.search_facts(arg, k=10, min_similarity=0.3):
                    print(f"  #{f.id} [{f.category}] {f.text}  ({f.score})")
            else:
                for f in jv.memory.list_facts(limit=50):
                    print(f"  #{f.id} [{f.category}] {f.text}")
        elif cmd == "/forget" and arg.strip().isdigit() and jv.memory:
            print("Forgotten." if jv.memory.forget(int(arg)) else "No such memory.")
        elif cmd == "/status":
            busy = "working" if jv.agent.busy.is_set() else "idle"
            print(f"  model: {jv.cfg.get('llm.model')}   state: {busy}   tools: {len(jv.registry.enabled())}")
            hermes = getattr(jv.executor.ctx, "hermes", None)
            if hermes is not None:
                print(f"  HERMES agents: {len(hermes.roster())}  (/agents to list)")
            if jv.memory:
                print(f"  memory: {jv.memory.stats()}")
            print(f"  voice: {'on' if self.voice else 'off'}   window: {self.hud.url if self.hud else 'terminal only'}")
            if self.hud and self.hud.remote_url:
                print(f"  remote (Tailscale, private): {self.hud.remote_url}")
            if self.hud and self.hud.public_url:
                print(f"  public (your domain, Cloudflare login): {self.hud.public_url}")
        elif cmd == "/ui":
            if self.hud is None:          # start the browser server on demand
                try:
                    from .hud import HudServer
                    self.hud = HudServer(jv, self.submit, self.broker, jv.cfg.get("hud.host", "127.0.0.1"),
                                         int(jv.cfg.get("hud.port", 7979)),
                                         on_ptt=lambda: self.voice.ptt.set() if self.voice else None,
                                         ask=self.ask_sync)
                    self.hud.start()
                except OSError as exc:
                    print(f"{RED}  could not start the interface: {exc}{RESET}")
                    return True
            print(f"  open in your browser: {self.hud.url}")
        elif cmd == "/talk":
            if self.voice:
                self.voice.ptt.set()
            else:
                print("Voice is not running.")
        else:
            print(HELP)
        return True

    def _banner(self) -> None:
        jv = self.jv
        try:
            from ..config import current_power_mode
            power = current_power_mode(jv.cfg)
        except Exception:
            power = jv.cfg.get("permissions.auto_approve", "low")
        hermes = getattr(jv.executor.ctx, "hermes", None)
        agents = len(hermes.roster()) if hermes is not None else 0
        print(f"{CYAN}┌─ {jv.cfg.get('assistant.name', 'Cyber Assistant')} ─ local ──────────────────────{RESET}")
        print(f"{CYAN}│{RESET} model {GREEN}{jv.cfg.get('llm.model')}{RESET}"
              f"   voice {'on' if self.voice else 'off'}"
              f"   power {power}"
              f"   tools {len(jv.registry.enabled())}")
        line2 = f"{CYAN}│{RESET} memory {'on' if jv.memory else 'off'}   HERMES agents {agents}"
        if self.hud:
            line2 += f"   window {self.hud.url}"
        print(line2)
        print(f"{CYAN}│{RESET} {DIM}Type a message, or /help for commands. "
              f"Ctrl+C stops a task; again to quit.{RESET}")
        print(f"{CYAN}└──────────────────────────────────────────────────────────────────{RESET}")

    # ------------------------------------------------------------------- run
    def run(self) -> None:
        jv = self.jv
        if jv.scheduler:
            jv.scheduler.start()
        if getattr(jv, "research", None):
            jv.research.start()          # no-op cycles until `research on`; toggles live
        # The terminal is primary. Start the web/3D server only when the local window was
        # asked for (`run --hud`) or when remote access (Tailscale/your domain) is configured,
        # so phones still work without forcing the 3D window on the PC.
        remote_on = (str(jv.cfg.get("hud.remote", "off")) != "off") or bool(jv.cfg.get("public.enabled", False))
        if (self.want_hud or remote_on) and jv.cfg.get("hud.enabled", True):
            from .hud import HudServer
            try:
                self.hud = HudServer(jv, self.submit, self.broker, jv.cfg.get("hud.host", "127.0.0.1"),
                                     int(jv.cfg.get("hud.port", 7979)),
                                     on_ptt=lambda: self.voice.ptt.set() if self.voice else None,
                                     ask=self.ask_sync)
                self.hud.start()
                if self.headless:     # output goes to a log file: never write links with tokens
                    self.log("[ui] interface server running"
                             + ("; remote links: cyberiant.cmd remote status / public status"
                                if self.hud.remote_url or self.hud.public_url else ""))
                else:
                    if self.want_hud:
                        self.log(f"[ui] 3D/web interface: {self.hud.url}")
                    if self.hud.remote_url:
                        self.log(f"[ui] from your phone (Tailscale, private): {self.hud.remote_url}")
                    if self.hud.public_url:
                        self.log(f"[ui] from anywhere (your domain, Cloudflare login): {self.hud.public_url}")
                if self.want_hud and not self.headless and not self.server_mode:  # open the browser on request
                    webbrowser.open(self.hud.url)
            except OSError as exc:
                self.log(f"[hud] could not start on port {jv.cfg.get('hud.port')}: {exc}")
        if self.want_voice:
            try:
                from ..voice.loop import VoiceLoop
                self.voice = VoiceLoop(jv, self.submit, self.broker, log=self.log)
                threading.Thread(target=self._run_voice, name="cyberiant-voice", daemon=True).start()
            except Exception as exc:
                self.log(f"{RED}[voice] disabled: {exc}{RESET}\n"
                         f"  Run `python -m cyberiant doctor` for details. Text chat still works.")
                self.voice = None
        if self.server_mode:
            self._serve_banner()
        else:
            self._banner()
        try:
            if self.server_mode:
                self._serve_wait()
            elif self.headless:
                self._wait_headless()
            while not self.headless and not self.server_mode:
                try:
                    line = input("> ").strip()
                except EOFError:
                    if self.voice:  # running without a terminal: keep the voice loop alive
                        while True:
                            time.sleep(3600)
                    self.jobs.join()  # piped input: finish what was asked before exiting
                    break
                except KeyboardInterrupt:
                    # Ctrl+C interrupts a running task; a second one (nothing running) quits.
                    if jv.agent.busy.is_set():
                        jv.agent.cancel.set()
                        print(f"\n{AMBER}Interrupted the current task.{RESET}")
                        continue
                    print("\nGoodbye.")
                    break
                if not line:
                    # Push-to-talk: a bare Enter starts listening.
                    if self.voice and self.voice.wake is None and self.broker.pending is None:
                        self.voice.ptt.set()
                    continue
                if self.broker.pending is not None:
                    verdict = parse_yes_no(line)
                    if verdict is not None:
                        self.broker.answer(verdict)
                        continue
                if line.startswith("/"):
                    if not self._command(line):
                        break
                    continue
                self.submit(line, "text")
        except KeyboardInterrupt:
            pass
        finally:
            print("\nGoodbye.")
            if self.voice:
                self.voice.stop()
            if self.window is not None:
                try:
                    self.window.terminate()
                except Exception:
                    pass
            if self.hud is not None:
                self.hud.stop()
            if getattr(jv, "research", None):
                jv.research.stop()
            jv.shutdown()

    def _wait_headless(self) -> None:
        """Run without a terminal (started by `cyberiant supervise`). Ends when the supervisor
        goes away or on SIGTERM/Ctrl+C."""
        import signal
        stop = threading.Event()
        try:
            signal.signal(signal.SIGTERM, lambda *_a: stop.set())
        except (ValueError, OSError):
            pass
        import psutil
        while not stop.wait(3):
            if self.parent_pid and not psutil.pid_exists(self.parent_pid):
                log.info("supervisor is gone; stopping")
                break

    # --------------------------------------------------------------- server mode
    def _serve_banner(self) -> None:
        """Print the startup checklist + the browser URL to the live CMD console."""
        jv = self.jv

        def ok(flag: bool) -> str:
            return f"{GREEN}[OK]{RESET}" if flag else f"{AMBER}[--]{RESET}"

        try:
            jv.llm.version()
            ollama = True
        except Exception:
            ollama = False
        from .. import models as M
        installed: set[str] = set()
        if ollama:
            try:
                for mm in jv.llm.list_models():
                    n = mm.get("name") if isinstance(mm, dict) else None
                    if n:
                        installed.add(n)
                        if n.endswith(":latest"):
                            installed.add(n[: -len(":latest")])
            except Exception:
                pass
        model = jv.cfg.get("llm.model")
        model_ok = model in installed
        hermes = getattr(jv.executor.ctx, "hermes", None)
        agents = len(hermes.roster()) if hermes is not None else 0
        learning = bool(jv.cfg.get("research.enabled", False))
        name = jv.cfg.get("assistant.name", "Cyber Assistant")
        print(f"\n{CYAN}{str(name).upper()} — SERVER STARTING…{RESET}")
        print(f"  {ok(True)} Python environment")
        print(f"  {ok(ollama)} Ollama connection" + ("" if ollama else f"   {AMBER}(start Ollama){RESET}"))
        print(f"  {ok(model_ok)} AI model: {GREEN}{M.label_for(model)}{RESET}"
              + ("" if model_ok else f"   {AMBER}(ollama pull {model}){RESET}"))
        print(f"  {ok(agents > 0)} HERMES integration ({agents} agents)")
        print(f"  {ok(bool(jv.memory))} Memory database")
        print(f"  {ok(agents > 0)} Cybersecurity agents")
        print(f"  {ok(learning)} Learning engine")
        print(f"  {ok(self.hud is not None)} Browser server")
        print("  Approved models (pick in the browser — one loads at a time):")
        for mm in M.APPROVED_MODELS:
            av = mm["id"] in installed
            tail = "" if av else f"   {AMBER}ollama pull {mm['id']}{RESET}"
            print(f"      {ok(av)} {mm['label']}  ({mm['approx_size']}){tail}")
        if not model_ok and ollama:
            print(f"  {AMBER}Default model not installed yet — pull it, or pick an installed one "
                  f"in the browser. It will never switch to an unapproved model.{RESET}")
        print()
        if self.hud is not None:
            print(f"{GREEN}  ONLINE{RESET}")
            print(f"  LOCAL ACCESS (open in your browser):\n     {CYAN}{self.hud.url}{RESET}")
            if self.hud.remote_url:
                print(f"  REMOTE ACCESS (Tailscale, your devices):\n     {CYAN}{self.hud.remote_url}{RESET}")
            if self.hud.public_url:
                print(f"  PUBLIC (your domain, Cloudflare login):\n     {CYAN}{self.hud.public_url}{RESET}")
        else:
            print(f"{RED}  Browser server did not start — the port may be in use. "
                  f"Try: cyberiant serve --port 7990{RESET}")
        print(f"\n{DIM}  Live logs stream below. Press Ctrl+C to stop the server.{RESET}\n")
        if self.open_browser and self.hud is not None:
            try:
                webbrowser.open(self.hud.url)
            except Exception:
                pass

    def _serve_wait(self) -> None:
        """Block until Ctrl+C / SIGTERM (graceful shutdown handled by run()'s finally)."""
        import signal
        stop = threading.Event()
        for name in ("SIGINT", "SIGTERM", "SIGBREAK"):
            sig = getattr(signal, name, None)
            if sig is not None:
                try:
                    signal.signal(sig, lambda *_a: stop.set())
                except (ValueError, OSError):
                    pass
        try:
            while not stop.wait(1):
                if self.parent_pid:
                    import psutil
                    if not psutil.pid_exists(self.parent_pid):
                        break
        except KeyboardInterrupt:
            pass

    def _run_voice(self) -> None:
        try:
            self.voice.run()
        except Exception as exc:
            log.exception("voice stopped")
            self.log(f"{RED}[voice] stopped: {exc}{RESET}")
