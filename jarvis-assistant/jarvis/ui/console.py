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
  /talk          speak now (push-to-talk)        /new      start a fresh conversation
  /memory [q]    list or search memories          /forget N delete memory #N
  /tools         list available tools             /status   model, memory, voice status
  /ui            reopen the 3D interface window   /quit     exit
Anything else is sent to JARVIS. Approve actions by typing y or n when asked."""


class Console:
    def __init__(self, jv, *, voice: bool = True, hud: bool = True, log=print,
                 headless: bool = False, parent_pid: int | None = None):
        self.headless = headless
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
        self.jobs: "queue.Queue[tuple[str, str, dict | None]]" = queue.Queue()
        self._streaming = False
        self._lock = threading.Lock()
        self._remote_pending = 0
        self.voice = None
        self.hud = None
        self.window = None
        self.want_voice = voice
        self.want_hud = hud
        jv.bus.subscribe(self._print_event)
        threading.Thread(target=self._worker, name="jarvis-agent", daemon=True).start()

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
                    sys.stdout.write(f"{CYAN}JARVIS:{RESET} ")
                    self._streaming = True
                sys.stdout.write(d["text"])
                sys.stdout.flush()
        elif kind == "assistant":
            with self._lock:
                if not self._streaming and d.get("text"):
                    sys.stdout.write(f"{CYAN}JARVIS:{RESET} {d['text']}")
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
            print(f"  model: {jv.cfg.get('llm.model')}  tools: {len(jv.registry.enabled())}")
            if jv.memory:
                print(f"  memory: {jv.memory.stats()}")
            print(f"  voice: {'on' if self.voice else 'off'}  HUD: {self.hud.url if self.hud else 'off'}")
            if self.hud and self.hud.remote_url:
                print(f"  remote (Tailscale, private): {self.hud.remote_url}")
            if self.hud and self.hud.public_url:
                print(f"  public (your domain, Cloudflare login): {self.hud.public_url}")
        elif cmd == "/ui":
            if self.hud is None:
                print("The interface is off (started with --no-hud).")
            else:
                from .window import open_window
                self.window = open_window(self.hud.url, jv.cfg.home / "ui-profile", log=self.log)
        elif cmd == "/talk":
            if self.voice:
                self.voice.ptt.set()
            else:
                print("Voice is not running.")
        else:
            print(HELP)
        return True

    # ------------------------------------------------------------------- run
    def run(self) -> None:
        jv = self.jv
        if jv.scheduler:
            jv.scheduler.start()
        if self.want_hud and jv.cfg.get("hud.enabled", True):
            from .hud import HudServer
            try:
                self.hud = HudServer(jv, self.submit, self.broker, jv.cfg.get("hud.host", "127.0.0.1"),
                                     int(jv.cfg.get("hud.port", 7979)),
                                     on_ptt=lambda: self.voice.ptt.set() if self.voice else None,
                                     ask=self.ask_sync)
                self.hud.start()
                if self.headless:     # output goes to a log file: never write links with tokens
                    self.log("[ui] 3D interface running"
                             + ("; remote links: jarvis.cmd remote status / public status"
                                if self.hud.remote_url or self.hud.public_url else ""))
                else:
                    self.log(f"[ui] 3D interface: {self.hud.url}")
                    if self.hud.remote_url:
                        self.log(f"[ui] from your phone (Tailscale, private): {self.hud.remote_url}")
                    if self.hud.public_url:
                        self.log(f"[ui] from anywhere (your domain, Cloudflare login): {self.hud.public_url}")
                mode = jv.cfg.get("hud.window", "app")
                if mode == "app":
                    from .window import open_window
                    self.window = open_window(self.hud.url, jv.cfg.home / "ui-profile", log=self.log)
                elif mode == "browser":
                    webbrowser.open(self.hud.url)
            except OSError as exc:
                self.log(f"[hud] could not start on port {jv.cfg.get('hud.port')}: {exc}")
        if self.want_voice:
            try:
                from ..voice.loop import VoiceLoop
                self.voice = VoiceLoop(jv, self.submit, self.broker, log=self.log)
                threading.Thread(target=self._run_voice, name="jarvis-voice", daemon=True).start()
            except Exception as exc:
                self.log(f"{RED}[voice] disabled: {exc}{RESET}\n"
                         f"  Run `python -m jarvis doctor` for details. Text chat still works.")
                self.voice = None
        print(f"{CYAN}JARVIS ready.{RESET} Model {jv.cfg.get('llm.model')}. Type /help for commands.")
        try:
            if self.headless:
                self._wait_headless()
            while not self.headless:
                try:
                    line = input("> ").strip()
                except EOFError:
                    if self.voice:  # running without a terminal: keep the voice loop alive
                        while True:
                            time.sleep(3600)
                    self.jobs.join()  # piped input: finish what was asked before exiting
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
            jv.shutdown()

    def _wait_headless(self) -> None:
        """Run without a terminal (started by `jarvis supervise`). Ends when the supervisor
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

    def _run_voice(self) -> None:
        try:
            self.voice.run()
        except Exception as exc:
            log.exception("voice stopped")
            self.log(f"{RED}[voice] stopped: {exc}{RESET}")
