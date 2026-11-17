"""Keep JARVIS running: start at Windows sign-in, restart after crashes or hangs.

* `jarvis service install` registers a Task Scheduler task ("JARVIS") that starts at
  your sign-in, without a console window, and that Task Scheduler restarts if it fails.
  It runs as you (needed for the microphone, speakers and your files), not as SYSTEM.
  Tailscale's own Windows service reconnects by itself when you sign in.
* The task runs `jarvis supervise`, which starts JARVIS headless, checks that it answers
  (http://127.0.0.1:<port>/healthz) every 30 s, and restarts it after a crash or hang,
  with back-off. Everything goes to ~/.jarvis/logs/.
"""
from __future__ import annotations

import getpass
import os
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from xml.sax.saxutils import escape

from . import platform as plat
from .logs import log

TASK = "JARVIS"
EXIT_ALREADY_RUNNING = 3

FROZEN = bool(getattr(sys, "frozen", False))      # True when packaged as JARVIS.exe (PyInstaller)
if FROZEN and hasattr(sys, "_MEIPASS"):
    INSTALL_DIR = Path(sys._MEIPASS)              # bundled read-only code + data
    APP_DIR = Path(sys.executable).resolve().parent   # folder that holds JARVIS.exe
else:
    INSTALL_DIR = Path(__file__).resolve().parent.parent
    APP_DIR = INSTALL_DIR


def _python(windowless: bool = True) -> str:
    exe = Path(sys.executable)
    if windowless and sys.platform == "win32":
        w = exe.with_name("pythonw.exe")
        if w.exists():
            return str(w)
    return str(exe)


def _jarvis_cmd(*args: str, windowless: bool = True) -> list[str]:
    """Full command to run a `jarvis` sub-command, packaged or from source.

    Frozen: the packaged executable runs sub-commands directly (`JARVIS.exe learn run`).
    Source: the Python interpreter runs the module (`python -m jarvis learn run`)."""
    if FROZEN:
        return [sys.executable, *args]
    return [_python(windowless), "-m", "jarvis", *args]


def _task_exec(*args: str) -> tuple[str, str]:
    """(Command, Arguments) for a Task Scheduler <Exec>, packaged or from source."""
    if FROZEN:
        return sys.executable, " ".join(args)
    return _python(), "-m jarvis " + " ".join(args)


def task_xml(user: str, python: str, workdir: str, delay_seconds: int = 30,
             args: str = "-m jarvis supervise",
             description: str = "Starts the JARVIS assistant at sign-in and keeps it running.") -> str:
    """Task Scheduler definition: at your sign-in, as you, restarted if it stops."""
    return f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>{escape(description)}</Description></RegistrationInfo>
  <Triggers>
    <LogonTrigger><Enabled>true</Enabled><UserId>{escape(user)}</UserId><Delay>PT{int(delay_seconds)}S</Delay></LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author"><UserId>{escape(user)}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>6</Priority>
    <RestartOnFailure><Interval>PT1M</Interval><Count>999</Count></RestartOnFailure>
  </Settings>
  <Actions Context="Author">
    <Exec><Command>{escape(python)}</Command><Arguments>{escape(args)}</Arguments><WorkingDirectory>{escape(workdir)}</WorkingDirectory></Exec>
  </Actions>
</Task>
"""


LEARN_TASK = "JARVIS-Learning"


def install_learning(cfg) -> int:
    """Register the 24/7 self-education service to auto-start with Windows (separate from the
    interactive assistant, so it runs headless without the microphone)."""
    if sys.platform != "win32":
        print("Automatic start uses Windows Task Scheduler; run this on the Windows PC. On this "
              "machine you can still run it in the foreground with:  jarvis learn run")
        return 1
    exe, exe_args = _task_exec("learn", "run")
    xml = task_xml(_windows_user(), exe, str(APP_DIR), args=exe_args,
                   description="JARVIS 24/7 cybersecurity self-education service.")
    path = cfg.home / "jarvis-learning-task.xml"
    path.write_text(xml, encoding="utf-16")
    proc = _schtasks("/Create", "/TN", LEARN_TASK, "/XML", str(path), "/F")
    if proc.returncode != 0:
        print((proc.stderr or proc.stdout).strip() or "Task Scheduler refused the task.")
        return 1
    from .config import persist_setting
    persist_setting(cfg, "research.enabled", True)
    print("The self-education service will start at sign-in and restart itself if it stops.")
    print("It refreshes threat feeds + CVEs into the knowledge base in the background.")
    print("Start it now:  jarvis.cmd learn start      Check it:  jarvis.cmd learn status")
    print("Logs: " + str(cfg.home / "logs"))
    return 0


def uninstall_learning(cfg) -> int:
    proc = _schtasks("/Delete", "/TN", LEARN_TASK, "/F")
    print("Self-education auto-start removed." if proc.returncode == 0
          else (proc.stderr or proc.stdout).strip())
    return 0 if proc.returncode == 0 else 1


def control_learning(cfg, action: str) -> int:
    if sys.platform != "win32":
        print("Run this on the Windows PC (or run the loop in the foreground: jarvis learn run).")
        return 1
    tn = LEARN_TASK
    proc = _schtasks("/Run" if action == "start" else "/End", "/TN", tn) if action in ("start", "stop") \
        else _schtasks("/Query", "/TN", tn, "/FO", "LIST")
    print((proc.stdout or proc.stderr).strip())
    return proc.returncode


def ensure_learning(cfg) -> int:
    """Idempotently make sure the 24/7 self-education service is installed AND running.

    Safe to call on every launch: it registers the Task Scheduler job the first time, then
    starts it (the task's IgnoreNew policy means a second start never spawns a duplicate). It
    never fails the caller — a problem is reported and the assistant still opens. It does NOT
    override a user's explicit `learn pause`: the daemon honours that flag internally and idles.
    """
    if sys.platform != "win32":
        print("24/7 learning uses Windows Task Scheduler — set it up on the Windows PC. "
              "To run the loop in the foreground here:  jarvis learn run")
        return 0
    installed = _schtasks("/Query", "/TN", LEARN_TASK).returncode == 0
    if not installed:
        if install_learning(cfg) != 0:   # also persists research.enabled = True
            print("Continuous learning could not be registered; opening the assistant anyway.")
            return 0
    run = _schtasks("/Run", "/TN", LEARN_TASK)
    if run.returncode == 0:
        print("Continuous learning: ACTIVE — 24/7 self-education is running in the background.")
    else:
        detail = (run.stderr or run.stdout).strip()[:140]
        print("Continuous learning: installed (it starts at sign-in). " + detail)
    return 0


def _windows_user() -> str:
    user = os.environ.get("USERNAME") or getpass.getuser()
    domain = os.environ.get("USERDOMAIN")
    return f"{domain}\\{user}" if domain else user


def _schtasks(*args: str) -> subprocess.CompletedProcess:
    exe = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "schtasks.exe"
    return plat.run_hidden([str(exe), *args], timeout=60)


def install(cfg) -> int:
    if sys.platform != "win32":
        print("Automatic start is set up with Windows Task Scheduler; run this on the Windows PC.")
        return 1
    exe, exe_args = _task_exec("supervise")
    xml = task_xml(_windows_user(), exe, str(APP_DIR), args=exe_args)
    path = cfg.home / "jarvis-task.xml"
    path.write_text(xml, encoding="utf-16")
    proc = _schtasks("/Create", "/TN", TASK, "/XML", str(path), "/F")
    if proc.returncode != 0:
        print((proc.stderr or proc.stdout).strip() or "Task Scheduler refused the task.")
        return 1
    print("JARVIS will now start automatically when you sign in to Windows, and restarts by")
    print("itself after a crash or hang. Logs: " + str(cfg.home / "logs"))
    print("Start it now without signing out:  jarvis.cmd service start")
    print("\nTip: so it stays reachable, stop the PC from sleeping while plugged in:")
    print("    powercfg /change standby-timeout-ac 0")
    return 0


def uninstall(cfg) -> int:
    proc = _schtasks("/Delete", "/TN", TASK, "/F")
    print("Automatic start removed." if proc.returncode == 0 else (proc.stderr or proc.stdout).strip())
    return 0 if proc.returncode == 0 else 1


def control(cfg, action: str) -> int:
    if sys.platform != "win32":
        print("Run this on the Windows PC.")
        return 1
    if action == "start":
        proc = _schtasks("/Run", "/TN", TASK)
    elif action == "stop":
        proc = _schtasks("/End", "/TN", TASK)
    else:
        proc = _schtasks("/Query", "/TN", TASK, "/FO", "LIST")
        ok = healthy(int(cfg.get("hud.port", 7979)))
        print((proc.stdout or proc.stderr).strip() or "Not installed (jarvis.cmd service install).")
        print(f"JARVIS answering on this PC: {'yes' if ok else 'no'}")
        return 0
    print((proc.stdout or proc.stderr).strip())
    return proc.returncode


# ----------------------------------------------------------------- supervisor
def healthy(port: int, timeout: float = 5) -> bool:
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(f"http://127.0.0.1:{port}/healthz", timeout=timeout) as resp:
            return resp.status == 200
    except Exception:
        return False


class Supervisor:
    def __init__(self, cfg, *, command: list[str] | None = None, check_every: float = 30,
                 grace: float = 120, max_misses: int = 3, sleep=time.sleep):
        self.cfg = cfg
        self.port = int(cfg.get("hud.port", 7979))
        self.command = command or _jarvis_cmd("run", "--headless",
                                               "--parent-pid", str(os.getpid()))
        self.check_every, self.grace, self.max_misses = check_every, grace, max_misses
        self.sleep = sleep
        self.stopping = False
        self.restarts = 0

    def _spawn(self) -> subprocess.Popen:
        logs = self.cfg.home / "logs"
        logs.mkdir(parents=True, exist_ok=True)
        out = logs / "jarvis-console.log"
        if out.exists() and out.stat().st_size > 5_000_000:
            out.replace(logs / "jarvis-console.old.log")
        fh = open(out, "a", encoding="utf-8", errors="replace")
        kwargs: dict = {}
        if sys.platform == "win32":
            kwargs["creationflags"] = 0x08000000          # CREATE_NO_WINDOW
        env = dict(os.environ, PYTHONUNBUFFERED="1", PYTHONIOENCODING="utf-8")
        proc = subprocess.Popen(self.command, stdin=subprocess.DEVNULL, stdout=fh, stderr=subprocess.STDOUT,
                                cwd=str(APP_DIR), env=env, **kwargs)
        fh.close()
        return proc

    def run_once(self) -> int:
        """Run JARVIS until it exits or stops answering; returns its exit code (-1 = hung)."""
        proc = self._spawn()
        started, misses = time.monotonic(), 0
        log.info("supervisor: started JARVIS (pid %s)", proc.pid)
        while True:
            try:
                return proc.wait(timeout=self.check_every)
            except subprocess.TimeoutExpired:
                pass
            if self.stopping:
                proc.terminate()
                return proc.wait(timeout=30)
            if time.monotonic() - started < self.grace:
                continue
            misses = 0 if healthy(self.port) else misses + 1
            if misses >= self.max_misses:
                log.error("supervisor: JARVIS stopped answering; restarting it")
                proc.kill()
                proc.wait(timeout=30)
                return -1

    def run(self, max_runs: int | None = None) -> None:
        delay, runs = 5.0, 0
        while not self.stopping and (max_runs is None or runs < max_runs):
            started = time.monotonic()
            code = self.run_once()
            runs += 1
            if self.stopping:
                break
            if time.monotonic() - started > 600:
                delay = 5.0                      # it ran fine for a while: restart quickly
            if code == EXIT_ALREADY_RUNNING:
                log.warning("supervisor: another JARVIS is running (a terminal?); waiting")
                delay = 60.0
            else:
                log.error("supervisor: JARVIS exited (code %s); restarting in %.0f s", code, delay)
            self.restarts += 1
            self.sleep(delay)
            delay = min(delay * 2, 120.0)


def supervise(cfg) -> int:
    from .logs import setup_logging
    cfg.ensure_dirs()
    setup_logging(cfg.home)
    sup = Supervisor(cfg)
    try:
        sup.run()
    except KeyboardInterrupt:
        sup.stopping = True
    return 0
