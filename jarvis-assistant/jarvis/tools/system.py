"""Computer control: apps, windows, volume, media, screen, clipboard, keyboard, power."""
from __future__ import annotations

import ast
import base64
import difflib
import math
import operator
import os
import platform as _platform
import re
import shutil
import subprocess
import time
from datetime import datetime
from pathlib import Path

from .. import platform as plat
from .context import ToolContext, ToolError
from .registry import Risk, tool
from .web import unknown_host_risk

# ---------------------------------------------------------------------------
# Time & maths
# ---------------------------------------------------------------------------


@tool("Get the current local date, time and timezone.", group="info")
def get_time(ctx: ToolContext) -> str:
    now = datetime.now().astimezone()
    return now.strftime("%A %d %B %Y, %H:%M:%S %Z (UTC%z)")


_OPS = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
        ast.Div: operator.truediv, ast.FloorDiv: operator.floordiv, ast.Mod: operator.mod,
        ast.Pow: operator.pow, ast.USub: operator.neg, ast.UAdd: operator.pos}
_FUNCS = {name: getattr(math, name) for name in
          ("sqrt", "sin", "cos", "tan", "asin", "acos", "atan", "log", "log10", "log2", "exp",
           "floor", "ceil", "factorial", "radians", "degrees", "hypot")}
_FUNCS.update(abs=abs, round=round, min=min, max=max)
_CONSTS = {"pi": math.pi, "e": math.e, "tau": math.tau}


def safe_eval(expr: str) -> float:
    expr = expr.replace("^", "**").replace("×", "*").replace("÷", "/")
    expr = re.sub(r"(\d+(?:\.\d+)?)\s*%\s*of\s*", r"\1/100*", expr)

    def ev(node):
        if isinstance(node, ast.Expression):
            return ev(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
            return node.value
        if isinstance(node, ast.BinOp) and type(node.op) in _OPS:
            left, right = ev(node.left), ev(node.right)
            if isinstance(node.op, ast.Pow) and abs(right) > 1000:
                raise ValueError("exponent too large")
            return _OPS[type(node.op)](left, right)
        if isinstance(node, ast.UnaryOp) and type(node.op) in _OPS:
            return _OPS[type(node.op)](ev(node.operand))
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) \
                and node.func.id in _FUNCS and not node.keywords:
            return _FUNCS[node.func.id](*[ev(a) for a in node.args])
        if isinstance(node, ast.Name) and node.id in _CONSTS:
            return _CONSTS[node.id]
        raise ValueError("unsupported expression")

    return ev(ast.parse(expr, mode="eval"))


@tool("Evaluate a maths expression exactly (e.g. '17.5% of 2300', 'sqrt(2)*10', '(4+5)^2').",
      params={"expression": "the arithmetic expression"}, group="info")
def calculate(ctx: ToolContext, expression: str) -> str:
    try:
        value = safe_eval(expression)
    except ZeroDivisionError:
        raise ToolError("division by zero")
    except (ValueError, SyntaxError, TypeError, OverflowError) as exc:
        raise ToolError(f"cannot evaluate '{expression}': {exc}")
    if isinstance(value, float) and value.is_integer() and abs(value) < 1e15:
        value = int(value)
    return f"{expression} = {round(value, 10) if isinstance(value, float) else value}"


# ---------------------------------------------------------------------------
# System status
# ---------------------------------------------------------------------------


@tool("Report computer health: CPU, memory, disk, battery, GPU/VRAM, uptime and the busiest "
      "processes.", group="system")
def system_status(ctx: ToolContext) -> dict:
    import psutil
    vm = psutil.virtual_memory()
    root = os.environ.get("SystemDrive", "C:") + "\\" if plat.IS_WINDOWS else "/"
    disk = psutil.disk_usage(root)
    procs = []
    for p in psutil.process_iter(["name", "memory_info"]):
        try:
            procs.append((p.info["memory_info"].rss, p.info["name"]))
        except Exception:
            continue
    procs.sort(reverse=True)
    info = {
        "os": f"{_platform.system()} {_platform.release()} ({_platform.version()})",
        "cpu": plat.impl.cpu_name(),
        "cpu_cores": f"{psutil.cpu_count(logical=False)} cores / {psutil.cpu_count()} threads",
        "cpu_percent": psutil.cpu_percent(interval=0.5),
        "ram": f"{vm.used / 2**30:.1f} of {vm.total / 2**30:.1f} GB used ({vm.percent}%)",
        "disk": f"{root} {disk.free / 2**30:.0f} GB free of {disk.total / 2**30:.0f} GB",
        "uptime_hours": round((time.time() - psutil.boot_time()) / 3600, 1),
        "top_memory_processes": [f"{n} ({r / 2**20:.0f} MB)" for r, n in procs[:5]],
    }
    battery = psutil.sensors_battery() if hasattr(psutil, "sensors_battery") else None
    if battery:
        info["battery"] = f"{battery.percent:.0f}% {'charging' if battery.power_plugged else 'on battery'}"
    try:
        gpus = plat.impl.gpu_info()
        if gpus:
            info["gpu"] = [f"{g['name']}: {g['vram_used_mb']}/{g['vram_total_mb']} MB VRAM, "
                           f"{g['util_percent']}% load, {g['temp_c']}°C" for g in gpus]
    except Exception:
        pass
    try:
        running = ctx.llm.running()
        info["ollama_loaded"] = [f"{m['name']} ({m.get('size_vram', 0) / 2**30:.1f} GB on GPU of "
                                 f"{m.get('size', 0) / 2**30:.1f} GB)" for m in running]
    except Exception:
        pass
    return info


# ---------------------------------------------------------------------------
# Applications
# ---------------------------------------------------------------------------
_ALIASES = {
    "browser": ["google chrome", "microsoft edge", "firefox", "brave", "opera"],
    "web browser": ["google chrome", "microsoft edge", "firefox", "brave"],
    "chrome": ["google chrome"], "edge": ["microsoft edge"],
    "explorer": ["file explorer"], "files": ["file explorer"], "my files": ["file explorer"],
    "terminal": ["terminal", "windows terminal", "windows powershell", "command prompt"],
    "cmd": ["command prompt"], "powershell": ["windows powershell", "powershell"],
    "calculator": ["calculator"], "calc": ["calculator"], "notes": ["notepad", "sticky notes"],
    "word": ["word"], "excel": ["excel"], "vs code": ["visual studio code"],
    "vscode": ["visual studio code"], "code": ["visual studio code"],
    "task manager": ["task manager"], "spotify": ["spotify"],
}
_WINDOWS_FALLBACK = {
    "file explorer": "explorer.exe", "notepad": "notepad.exe", "calculator": "calc.exe",
    "task manager": "taskmgr.exe", "command prompt": "cmd.exe", "paint": "mspaint.exe",
    "settings": "ms-settings:", "control panel": "control.exe", "snipping tool": "snippingtool.exe",
    "windows powershell": "powershell.exe",
}


def _match_app(query: str, apps: list[dict]) -> dict | None:
    q = query.strip().lower()
    names = {a["name"].lower(): a for a in apps}
    candidates = [q] + _ALIASES.get(q, [])
    for c in candidates:
        if c in names:
            return names[c]
    for c in candidates:  # prefix / substring
        starts = [n for n in names if n.startswith(c)]
        if starts:
            return names[min(starts, key=len)]
        contains = [n for n in names if c in n]
        if contains:
            return names[min(contains, key=len)]
    close = difflib.get_close_matches(q, list(names), n=1, cutoff=0.75)
    return names[close[0]] if close else None


@tool("Open/launch an application, e.g. 'Spotify', 'calculator', 'browser', 'VS Code'.",
      risk=Risk.LOW, taint_ok=True, params={"name": "application name as the user said it"}, group="apps",
      describe=lambda a: f"Open the application '{a.get('name')}'")
def open_app(ctx: ToolContext, name: str) -> str:
    if re.match(r"^(https?://|www\.)", name.strip(), re.I):
        return open_url(ctx, name)
    apps = plat.impl.list_apps()
    app = _match_app(name, apps)
    if app:
        plat.impl.launch_app(app)
        return f"Opened {app['name']}."
    key = name.strip().lower()
    target = None
    if plat.IS_WINDOWS:
        target = _WINDOWS_FALLBACK.get(key) or next(
            (_WINDOWS_FALLBACK[a] for a in _ALIASES.get(key, []) if a in _WINDOWS_FALLBACK), None)
    if not target and not plat.IS_WINDOWS and shutil.which(key):
        target = shutil.which(key)  # Linux test machines only; never PATHEXT lookups on Windows
    if target:
        if plat.IS_WINDOWS:
            plat.impl.start_file(target)
        else:
            subprocess.Popen([target], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return f"Opened {name}."
    similar = difflib.get_close_matches(key, [a["name"].lower() for a in apps], n=3, cutoff=0.4)
    hint = f" Similar installed apps: {', '.join(similar)}." if similar else ""
    raise ToolError(f"No installed application matches '{name}'.{hint}")


@tool("List installed applications whose name contains the filter text.",
      params={"filter": "text to look for, empty for all"}, group="apps", taints=True)
def list_apps(ctx: ToolContext, filter: str = "") -> list[str]:
    names = sorted({a["name"] for a in plat.impl.list_apps(refresh=True)})
    f = filter.lower().strip()
    hits = [n for n in names if f in n.lower()] if f else names
    return hits[:60]


def _proc_matches(name: str):
    import psutil
    key = name.lower().removesuffix(".exe").strip()
    out = []
    for p in psutil.process_iter(["pid", "name"]):
        pname = (p.info["name"] or "").lower().removesuffix(".exe")
        if pname == key or (len(key) >= 4 and key in pname):
            out.append(p)
    return out


@tool("Close a running application (asks it to close normally so you can save work; "
      "force=true kills it).", risk=Risk.MEDIUM,
      params={"name": "process or app name, e.g. 'notepad', 'chrome'",
              "force": "kill immediately without letting it save"},
      risk_fn=lambda a: Risk.HIGH if a.get("force") else Risk.MEDIUM, group="apps",
      describe=lambda a: f"{'Force-kill' if a.get('force') else 'Close'} '{a.get('name')}'")
def close_app(ctx: ToolContext, name: str, force: bool = False) -> str:
    procs = _proc_matches(name)
    if not procs:
        raise ToolError(f"No running process matches '{name}'.")
    exe_names = sorted({p.info["name"] for p in procs})
    protected = {"explorer.exe", "csrss.exe", "winlogon.exe", "lsass.exe", "svchost.exe",
                 "services.exe", "dwm.exe", "ollama.exe", "ollama", "python.exe", "python"}
    if any(n.lower() in protected for n in exe_names):
        raise ToolError(f"Refusing to close system/critical process {exe_names}.")
    if plat.IS_WINDOWS:
        for exe in exe_names:
            args = ["taskkill", "/IM", exe] + (["/F", "/T"] if force else [])
            plat.run_hidden(args, timeout=20)
    else:
        for p in procs:
            (p.kill if force else p.terminate)()
    return f"Sent {'kill' if force else 'close'} to {', '.join(exe_names)}."


@tool("List visible windows (title and process).", group="apps", taints=True)
def list_windows(ctx: ToolContext) -> list[str]:
    return [f"{w['title']} [{w['process']}]" for w in plat.impl.list_windows()][:40]


@tool("Bring a window to the front by (part of) its title or process name.",
      risk=Risk.LOW, taint_ok=True, params={"title": "part of the window title or process name"}, group="apps")
def switch_to_window(ctx: ToolContext, title: str) -> str:
    key = title.lower()
    wins = plat.impl.list_windows()
    for w in wins:
        if key in w["title"].lower() or key in w["process"].lower():
            plat.impl.focus_window(w["hwnd"])
            return f"Switched to '{w['title']}'."
    raise ToolError(f"No open window matches '{title}'.")


@tool("Open a web address in the default browser.", risk=Risk.LOW,
      params={"url": "http(s) URL"}, group="web", describe=lambda a: f"Open {a.get('url')} in the browser",
      ctx_risk_fn=unknown_host_risk)
def open_url(ctx: ToolContext, url: str) -> str:
    url = url.strip()
    if url.lower().startswith("www."):
        url = "https://" + url
    if not re.match(r"^https?://", url, re.I):
        raise ToolError("only http(s) links can be opened")
    plat.impl.start_file(url)
    return f"Opened {url} in the browser."


# ---------------------------------------------------------------------------
# Audio & media
# ---------------------------------------------------------------------------


@tool("Set, raise, lower or mute the system volume.", risk=Risk.LOW, taint_ok=True,
      params={"action": "set | up | down | mute | unmute | get",
              "level": "0-100 for 'set'; step size for up/down (default 10)"}, group="media")
def volume(ctx: ToolContext, action: str = "get", level: int = 10) -> str:
    action = action.lower().strip()
    if action == "get":
        return f"Volume is {plat.impl.get_volume()}%."
    if action in ("mute", "unmute"):
        plat.impl.set_mute(action == "mute")
        return "Muted." if action == "mute" else "Unmuted."
    if action == "set":
        return f"Volume set to {plat.impl.set_volume(max(0, min(100, int(level))))}%."
    if action in ("up", "down"):
        try:
            current = plat.impl.get_volume()
        except OSError:
            current = 50
        target = current + (abs(level) if action == "up" else -abs(level))
        return f"Volume set to {plat.impl.set_volume(max(0, min(100, target)))}%."
    raise ToolError("action must be set, up, down, mute, unmute or get")


@tool("Control media playback (Spotify, YouTube, etc.) with the system media keys.",
      risk=Risk.LOW, taint_ok=True, params={"action": "play_pause (use for play, pause or resume) | next | previous | stop"},
      group="media")
def media_control(ctx: ToolContext, action: str) -> str:
    key = {"play": "media_play_pause", "pause": "media_play_pause",
           "play_pause": "media_play_pause", "resume": "media_play_pause",
           "next": "media_next", "skip": "media_next", "previous": "media_prev",
           "prev": "media_prev", "back": "media_prev", "stop": "media_stop"}.get(action.lower())
    if not key:
        raise ToolError("action must be play_pause, next, previous or stop")
    plat.impl.media_key(key)
    return f"Sent media {action}."


# ---------------------------------------------------------------------------
# Screen, clipboard, keyboard
# ---------------------------------------------------------------------------

def _screenshot(ctx: ToolContext, max_width: int) -> Path:
    folder = ctx.cfg.home / "screenshots"
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"screen-{time.strftime('%Y%m%d-%H%M%S')}.png"
    return plat.impl.screenshot(path, max_width=max_width)


@tool("Take a screenshot and save it as a PNG file; returns the path.", risk=Risk.LOW,
      group="screen")
def take_screenshot(ctx: ToolContext) -> str:
    return f"Saved screenshot to {_screenshot(ctx, 0)}"


@tool("Look at the screen and answer a question about what is visible (uses the local vision "
      "model). Use for 'what's on my screen', 'read this error', 'summarise this page'.",
      risk=Risk.LOW, taints=True, params={"question": "what to find out about the screen"},
      group="screen")
def look_at_screen(ctx: ToolContext, question: str = "Describe what is on the screen.") -> str:
    caps = ctx.llm.show(ctx.model).get("capabilities", [])
    if "vision" not in caps:
        raise ToolError(f"model {ctx.model} cannot see images; use a vision model such as qwen3.5:4b")
    path = _screenshot(ctx, 1280)
    image = base64.b64encode(path.read_bytes()).decode()
    answer = ctx.ask_llm(f"This is a screenshot of the user's screen. {question} "
                         "Be concise and specific; quote exact text when relevant.",
                         images=[image], max_tokens=500)
    return answer or "I could not make out the screen."


@tool("Read the text currently on the clipboard.", risk=Risk.LOW, taints=True, group="screen")
def clipboard_read(ctx: ToolContext) -> str:
    text = plat.impl.clipboard_get()
    return text if text else "(clipboard is empty)"


@tool("Put text on the clipboard.", risk=Risk.LOW, params={"text": "text to copy"},
      group="screen")
def clipboard_write(ctx: ToolContext, text: str) -> str:
    plat.impl.clipboard_set(text)
    return f"Copied {len(text)} characters to the clipboard."


@tool("Type text into the currently focused window as if on the keyboard.", risk=Risk.MEDIUM,
      params={"text": "text to type"}, group="screen",
      describe=lambda a: f"Type into the active window: {a.get('text', '')[:2000]!r}")
def type_text(ctx: ToolContext, text: str) -> str:
    plat.impl.type_text(text)
    return f"Typed {len(text)} characters."


@tool("Press a key or shortcut in the focused window, e.g. ['ctrl','s'], ['alt','tab'], ['enter'].",
      risk=Risk.MEDIUM, params={"keys": "keys pressed together, modifiers first"}, group="screen",
      describe=lambda a: f"Press {'+'.join(a.get('keys', []))} in the active window")
def press_keys(ctx: ToolContext, keys: list[str]) -> str:
    if not keys:
        raise ToolError("no keys given")
    combo = {k.lower() for k in keys}
    if {"ctrl", "alt", "delete"} <= combo or {"ctrl", "alt", "del"} <= combo:
        raise ToolError("Ctrl+Alt+Del cannot be sent by software")
    plat.impl.press_keys(keys)
    return f"Pressed {'+'.join(keys)}."


# ---------------------------------------------------------------------------
# Session & power
# ---------------------------------------------------------------------------


@tool("Lock the computer screen.", risk=Risk.LOW, taint_ok=True, group="system")
def lock_screen(ctx: ToolContext) -> str:
    plat.impl.lock()
    return "Screen locked."


def _power_risk(args: dict) -> Risk:
    return {"cancel": Risk.LOW, "sleep": Risk.MEDIUM}.get(args.get("action", ""), Risk.HIGH)


@tool("Shut down, restart, sleep the PC, or cancel a pending shutdown.", risk=Risk.MEDIUM,
      risk_fn=_power_risk, params={"action": "shutdown | restart | sleep | cancel",
                                   "delay_seconds": "delay before shutdown/restart"},
      group="system", describe=lambda a: f"Power action: {a.get('action')} "
                                         f"(in {a.get('delay_seconds', 30)}s)")
def power_action(ctx: ToolContext, action: str, delay_seconds: int = 30) -> str:
    action = action.lower().strip()
    if action not in ("shutdown", "restart", "sleep", "cancel"):
        raise ToolError("action must be shutdown, restart, sleep or cancel")
    return plat.impl.power(action, delay_seconds)
