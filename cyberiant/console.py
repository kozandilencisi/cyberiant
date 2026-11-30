"""CYBERIANT interactive console — a themed CMD front-end.

Banner + a REPL where you switch MODES (ask / agent / deepsearch / search) and
hand off to other agents (HERMES). Type plain text to run it in the current mode;
type /commands to switch mode, run tools, or quit. Everything shells out to the
same `cyberiant`/`hermes` CLIs, so behaviour is identical to running them directly.
"""
from __future__ import annotations

import subprocess
import sys

from rich import box
from rich.console import Console, Group
from rich.panel import Panel
from rich.rule import Rule
from rich.table import Table
from rich.text import Text

from . import __version__, config, llm, ollama


def _init_terminal() -> None:
    """Force UTF-8 output so the box-drawing / neon UI renders correctly and never
    crashes on a Windows console whose codepage is cp1252 / cp1254."""
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    if sys.platform == "win32":
        try:
            import ctypes
            ctypes.windll.kernel32.SetConsoleOutputCP(65001)
            ctypes.windll.kernel32.SetConsoleTitleW("CYBERIANT")  # silent, reliable
        except Exception:
            pass
    else:
        try:
            sys.stdout.write("\033]0;CYBERIANT\007")  # OSC title for other terminals
            sys.stdout.flush()
        except Exception:
            pass


_init_terminal()
console = Console()

BANNER = """\
 ██████╗██╗   ██╗██████╗ ███████╗██████╗ ██╗ █████╗ ███╗   ██╗████████╗
██╔════╝╚██╗ ██╔╝██╔══██╗██╔════╝██╔══██╗██║██╔══██╗████╗  ██║╚══██╔══╝
██║      ╚████╔╝ ██████╔╝█████╗  ██████╔╝██║███████║██╔██╗ ██║   ██║
██║       ╚██╔╝  ██╔══██╗██╔══╝  ██╔══██╗██║██╔══██║██║╚██╗██║   ██║
╚██████╗   ██║   ██████╔╝███████╗██║  ██║██║██║  ██║██║ ╚████║   ██║
 ╚═════╝   ╚═╝   ╚═════╝ ╚══════╝╚═╝  ╚═╝╚═╝╚═╝  ╚═╝╚═╝  ╚═══╝   ╚═╝
"""

# Neon gradient colour stops (cyan -> azure -> violet -> magenta).
NEON_STOPS = [(0, 245, 255), (0, 150, 255), (140, 90, 255), (255, 70, 210)]


def _grad(lines, stops=NEON_STOPS) -> Text:
    """Paint a block of text with a smooth horizontal neon gradient."""
    width = max((len(ln) for ln in lines), default=1)
    n = len(stops)
    out = Text()
    for ln in lines:
        for i, ch in enumerate(ln):
            if ch == " ":
                out.append(" ")
                continue
            f = (i / max(width - 1, 1)) * (n - 1)
            a = int(f); b = min(a + 1, n - 1); t = f - a
            r = int(stops[a][0] + (stops[b][0] - stops[a][0]) * t)
            g = int(stops[a][1] + (stops[b][1] - stops[a][1]) * t)
            bl = int(stops[a][2] + (stops[b][2] - stops[a][2]) * t)
            out.append(ch, style=f"bold #{r:02x}{g:02x}{bl:02x}")
        out.append("\n")
    return out

MODES = {
    "ask":        ("Answer a security question from the brain (RAG + citations).", "ask"),
    "agent":      ("Operator: plan + run commands with your approval.", "agent"),
    "deepsearch": ("Multi-source research into a topic; saved to memory.", "deepsearch"),
    "search":     ("Fast retrieval over the brain.", "search"),
}

HELP = """[bold]Modes / agents[/] (type text to run it in the current mode):
  [cyan]/ask[/]         security Q&A from the brain (model + cited brain)
  [cyan]/agent[/]       operator - proposes commands, runs on your approval
  [cyan]/deepsearch[/]  multi-source research
  [cyan]/search[/]      fast retrieval
  [cyan]/hermes[/]      hand off to the HERMES general agent

[bold]Control center[/] (manage everything; no argument = menu):
  [cyan]/settings[/]    the hub -- model, effort, mode & health in one panel
  [cyan]/model[/]       switch chat model (Inkling 26B / Qwen 7B / mini 3B)
  [cyan]/effort[/]      answer depth vs speed: low | medium | high
  [cyan]/mode[/]        switch mode / agent (ask | agent | deepsearch | search)

[bold]Tools[/]:
  [cyan]/dashboard[/]   live metrics        [cyan]/status[/]   brain + model status
  [cyan]/payloads[/]    list payload techniques
  [cyan]/scenario[/]    list red-team lab scenarios
  [cyan]/run <cmd>[/]   run any raw `cyberiant` subcommand
  [cyan]/help[/]  this help      [cyan]/quit[/] or [cyan]/exit[/]  leave
"""


def _cyb(*args: str) -> None:
    """Run a cyberiant subcommand in a child process (shares this terminal)."""
    subprocess.run([sys.executable, "-m", "cyberiant", *args])


def _pick_table(title: str):
    """A consistently-styled selection table."""
    t = Table(box=box.SIMPLE_HEAD, border_style="bright_cyan", title=f"[bold bright_magenta]{title}[/]",
              title_justify="left", padding=(0, 2), expand=False, header_style="bold cyan")
    t.add_column("#", style="bold yellow", justify="right")
    return t


def _effort_picker() -> None:
    """Interactive selector shown by '/effort' with no argument: pick low/medium/high."""
    cur = llm.effort()
    order = ["low", "medium", "high"]
    hint = {"low": "faster, shorter", "medium": "balanced", "high": "deeper, slower"}
    t = _pick_table(":: ANSWER EFFORT ::")
    t.add_column("level", style="bold")
    t.add_column("max tokens", style="dim", justify="right")
    t.add_column("profile", style="dim")
    t.add_column("", justify="left")
    for i, lvl in enumerate(order, 1):
        mark = Text("CURRENT", style="bold bright_green") if lvl == cur else Text("")
        t.add_row(str(i), lvl, str(llm.EFFORT_TOKENS[lvl]), hint[lvl], mark)
    console.print()
    console.print(t)
    try:
        sel = console.input("[bold green]select[/] [dim]1-3 / low|medium|high (Enter cancels) >[/] ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        console.print("[dim]cancelled.[/]"); return
    if not sel:
        console.print(f"[dim]cancelled - effort stays [bold]{cur}[/].[/]"); return
    picked = {"1": "low", "2": "medium", "3": "high"}.get(sel, sel)
    if picked not in llm.EFFORT_TOKENS:
        console.print(f"[yellow]'{sel}' is not valid - effort stays {cur}.[/]"); return
    if picked == cur:
        console.print(f"[dim]already [bold]{cur}[/].[/]"); return
    _cyb("effort", picked)


def _models_picker() -> None:
    """Interactive selector shown by '/model' with no argument: pick the chat model."""
    profiles = llm.MODEL_PROFILES
    active = llm.model_profile()
    keys = list(profiles)
    t = _pick_table(":: SELECT MODEL ::")
    t.add_column("key", style="cyan")
    t.add_column("model", style="bold")
    t.add_column("size", style="dim")
    t.add_column("speed", style="dim")
    t.add_column("", justify="left")
    for i, k in enumerate(keys, 1):
        p = profiles[k]
        mark = Text("ACTIVE", style="bold bright_green") if k == active else Text("")
        t.add_row(str(i), k, p["label"], p["size"], p["speed"], mark)
    console.print()
    console.print(t)
    console.print("  [dim]one model is GPU-resident at a time; switching reloads (~15-40s)[/]")
    try:
        sel = console.input(f"[bold green]select[/] [dim]1-{len(keys)} / key (Enter cancels) >[/] ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        console.print("[dim]cancelled.[/]"); return
    if not sel:
        console.print("[dim]cancelled - model unchanged.[/]"); return
    picked = keys[int(sel) - 1] if (sel.isdigit() and 1 <= int(sel) <= len(keys)) else sel
    if picked not in profiles:
        console.print(f"[yellow]'{sel}' is not valid - model unchanged.[/]"); return
    if picked == active:
        console.print(f"[dim]already on [bold]{profiles[picked]['label']}[/].[/]"); return
    _cyb("models", "use", picked)


def _mode_picker():
    """Pick the active query mode / agent. Returns the chosen mode key, or None."""
    keys = list(MODES)
    t = _pick_table(":: MODE / AGENT ::")
    t.add_column("mode", style="bold")
    t.add_column("does", style="dim")
    for i, k in enumerate(keys, 1):
        t.add_row(str(i), k, MODES[k][0])
    console.print()
    console.print(t)
    try:
        sel = console.input(f"[bold green]select[/] [dim]1-{len(keys)} / name (Enter cancels) >[/] ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        return None
    if not sel:
        return None
    if sel.isdigit() and 1 <= int(sel) <= len(keys):
        return keys[int(sel) - 1]
    if sel in MODES:
        return sel
    console.print("[yellow]invalid - mode unchanged.[/]")
    return None


def _settings_panel(mode: str):
    """Control center: show model / effort / mode / health, then change any one.
    Returns a new mode if the user switched mode here, else None."""
    chat_ok, _label = llm.health()
    emb_ok = ollama.health()
    prof = llm.profile_info()

    def badge(ok):
        b = Text("  ")
        b.append("ONLINE" if ok else "OFFLINE", style="bold green" if ok else "bold red")
        return b

    g = Table.grid(padding=(0, 2))
    g.add_column(justify="right", style="bold cyan")
    g.add_column()
    mv = Text(prof["label"], style="bold cyan"); mv.append_text(badge(chat_ok))
    mv.append(f"   {prof['size']} | {prof['speed']} | {prof['ctx']} ctx", style="dim")
    g.add_row("MODEL", mv)
    g.add_row("EFFORT", Text.assemble((llm.effort(), "bold"), (f"   ~{llm.effort_max_tokens()} max tokens", "dim")))
    g.add_row("MODE", Text.assemble((mode, "bold"), (f"   {MODES[mode][0]}", "dim")))
    ev = Text("ollama / nomic-embed-text", style="bold"); ev.append_text(badge(emb_ok))
    g.add_row("EMBEDS", ev)
    # egress policy + reranker, so the operator can see both are active
    from . import config as _cfg
    _inet = str(_cfg.get("security.allow_internet", True)).strip().lower() in ("1", "true", "yes", "on")
    iv = Text("read-only", style="bold green") if _inet else Text("air-gapped", style="bold yellow")
    iv.append("   reads allowed · documents never uploaded" if _inet else "   no network egress", style="dim")
    g.add_row("INTERNET", iv)
    try:
        from . import crossencoder as _cerr
        if str(_cfg.get("retrieval.cross_encoder", True)).strip().lower() not in ("1", "true", "yes", "on"):
            rv = Text("off", style="bold"); rv.append("   disabled in config", style="dim")
        elif _cerr.available():
            rv = Text("on", style="bold green"); rv.append(f"   {_cerr._model_name()}", style="dim")
        else:
            rv = Text("enabled", style="bold yellow"); rv.append("   model not fetched (run setup)", style="dim")
        g.add_row("RERANK", rv)
    except Exception:
        pass
    console.print()
    console.print(Panel(g, box=box.DOUBLE, border_style="bright_cyan",
                        title="[bold bright_cyan]:: CONTROL CENTER ::[/]", title_align="left",
                        padding=(1, 2), expand=False))
    try:
        sel = console.input("[bold green]manage[/] [dim][1] model   [2] effort   [3] mode   (Enter closes) >[/] ").strip()
    except (EOFError, KeyboardInterrupt):
        return None
    if sel == "1":
        _models_picker(); return None
    if sel == "2":
        _effort_picker(); return None
    if sel == "3":
        return _mode_picker()
    return None


def _banner() -> None:
    chat_ok, _label = llm.health()
    emb_ok = ollama.health()
    prof = llm.profile_info()
    try:
        from . import paths
        import sqlite3
        kn = sqlite3.connect(str(paths.DB_PATH)).execute("select count(*) from knowledge").fetchone()[0]
        kn_str = f"{kn:,}"
    except Exception:
        kn_str = "?"
    active = llm.model_profile()
    logo = _grad(BANNER.strip("\n").splitlines())

    def _badge(ok):
        b = Text("  ")
        b.append("ONLINE" if ok else "OFFLINE", style="bold green" if ok else "bold red")
        return b

    hud = Table.grid(padding=(0, 2))
    hud.add_column(justify="right", style="bold cyan")
    hud.add_column()
    mv = Text(prof["label"], style="bold cyan"); mv.append_text(_badge(chat_ok))
    mv.append(f"   {prof['speed']}  |  {prof['ctx']} ctx", style="dim")
    hud.add_row("MODEL", mv)
    ev = Text("ollama / nomic-embed-text", style="bold"); ev.append_text(_badge(emb_ok))
    hud.add_row("EMBEDS", ev)
    cv = Text(f"{kn_str} knowledge nodes", style="bold"); cv.append(f"   effort {llm.effort()}", style="dim")
    hud.add_row("CORTEX", cv)
    mods = Text()
    for k in llm.MODEL_PROFILES:
        sel = (k == active)
        mods.append("[*] " if sel else "[ ] ", style="bold green" if sel else "dim")
        mods.append(k + "   ", style="bold cyan" if sel else "dim")
    mods.append(" switch: /model", style="dim")
    hud.add_row("MODELS", mods)

    tagline = Text("  :: NEURAL THREAT-INTELLIGENCE CORE ::   offline // local   v" + __version__, style="magenta")
    body = Group(logo, tagline, Rule(style="dim cyan"), hud)
    console.print(Panel(body, box=box.DOUBLE, border_style="bright_cyan", padding=(1, 3), expand=False))
    console.print("  [cyan]/help[/] [dim]systems    [/][cyan]/settings[/] [dim]control center    [/][cyan]/exit[/] [dim]to leave[/]\n")


def run() -> None:
    _banner()
    mode = "ask"
    while True:
        try:
            raw = console.input(f"\n[bold bright_cyan]CYBERIANT[/][dim]//[/][bold magenta]{mode}[/] [bold bright_cyan]>>[/] ").strip()
        except (EOFError, KeyboardInterrupt):
            console.print("\n[dim]bye.[/]"); return
        if not raw:
            continue
        if raw.startswith("/"):
            parts = raw[1:].split(maxsplit=1)
            cmd = parts[0].lower()
            arg = parts[1] if len(parts) > 1 else ""
            if cmd in ("quit", "exit", "q"):
                console.print("[dim]bye.[/]"); return
            if cmd in ("help", "h", "?"):
                console.print(HELP); continue
            if cmd in MODES:
                mode = cmd; console.print(f"[dim]mode -> {mode}: {MODES[mode][0]}[/]"); continue
            if cmd == "mode":
                if arg:
                    if arg in MODES: mode = arg; console.print(f"[dim]mode -> {mode}: {MODES[mode][0]}[/]")
                    else: console.print(f"[yellow]modes:[/] {', '.join(MODES)}")
                else:
                    picked = _mode_picker()
                    if picked: mode = picked; console.print(f"[dim]mode -> {mode}: {MODES[mode][0]}[/]")
                continue
            if cmd == "hermes":
                console.print("[cyan]handing off to HERMES[/] (type 'exit' in Hermes to return)...")
                try:
                    subprocess.run(["hermes"] + (["-z", arg] if arg else []))
                except FileNotFoundError:
                    console.print("[red]hermes not found on PATH.[/]")
                console.print("[cyan]...back in CYBERIANT.[/]"); continue
            if cmd in ("dashboard", "status"):
                _cyb(cmd); continue
            if cmd == "effort":
                if arg: _cyb("effort", *arg.split())
                else: _effort_picker()
                continue
            if cmd in ("models", "model"):
                if not arg:
                    _models_picker()
                else:
                    a = arg.split()
                    _cyb("models", *(a if a[0] == "use" else ["use", a[0]]))
                continue
            if cmd in ("settings", "config", "center"):
                picked = _settings_panel(mode)
                if picked: mode = picked; console.print(f"[dim]mode -> {mode}: {MODES[mode][0]}[/]")
                continue
            if cmd == "payloads":
                _cyb("payloads", "list"); continue
            if cmd == "scenario":
                _cyb("scenario", "list"); continue
            if cmd == "run":
                if arg: _cyb(*arg.split())
                else: console.print("[yellow]usage: /run <cyberiant subcommand>[/]")
                continue
            console.print(f"[yellow]unknown command:[/] /{cmd}  (try /help)"); continue
        # plain text -> run in current mode
        _cyb(MODES[mode][1], raw)


def main_exe() -> None:
    """Entry point for the CYBERIANT.exe launcher: no args -> full app (ensures the
    model engine + Ollama are up, then the console); args -> CLI."""
    if len(sys.argv) > 1:
        from .cli import app
        app()
    else:
        # Route the bare launcher through serve so the engine + embeddings backend
        # are started/verified (not just the console, which would show OFFLINE).
        from .serve import serve
        raise SystemExit(serve([]))
