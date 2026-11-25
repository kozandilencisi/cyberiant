"""CYBERIANT interactive console — a themed CMD front-end.

Banner + a REPL where you switch MODES (ask / agent / deepsearch / search) and
hand off to other agents (HERMES). Type plain text to run it in the current mode;
type /commands to switch mode, run tools, or quit. Everything shells out to the
same `cyberiant`/`hermes` CLIs, so behaviour is identical to running them directly.
"""
from __future__ import annotations

import subprocess
import sys

from rich.console import Console
from rich.panel import Panel
from rich.text import Text

from . import __version__, config, llm, ollama

console = Console()

BANNER = r"""
  ____ ___   ___  ___  ____ ___   ___    _  _ ___
 / ___| __\ / _ \| __\|  _ \_ _| / _ \  | \| |_   _|
| |   | _| | (_) | _| | |_) | | | (_) | | .  | | |
| |___| |__ \__, | |__ |  _ <| | _\__, | | |\  | | |
 \____|____|  /_/|____||_| \_\___|  /_/  |_| \_| |_|
"""

MODES = {
    "ask":        ("Answer a security question from the brain (RAG + citations).", "ask"),
    "agent":      ("Operator: plan + run commands with your approval.", "agent"),
    "deepsearch": ("Multi-source research into a topic; saved to memory.", "deepsearch"),
    "search":     ("Fast retrieval over the brain.", "search"),
}

HELP = """[bold]Modes[/] (type text to run in the current mode):
  [cyan]/ask[/]         security Q&A from the brain
  [cyan]/agent[/]       operator - proposes commands, runs on your approval
  [cyan]/deepsearch[/]  multi-source research
  [cyan]/search[/]      fast retrieval

[bold]Agents[/]:
  [cyan]/hermes[/]      hand off to the HERMES general agent

[bold]Settings[/] (tune the brain from one place):
  [cyan]/settings[/]    model + effort + health in one panel
  [cyan]/models[/]      pick the chat model (Inkling 26B, or Qwen-Coder 7B = faster)
  [cyan]/effort[/]      answer depth vs speed: low | medium | high

[bold]Tools[/]:
  [cyan]/dashboard[/]   live metrics        [cyan]/status[/]   brain + model status
  [cyan]/payloads[/]    list payload techniques
  [cyan]/scenario[/]    list red-team lab scenarios
  [cyan]/run <cmd>[/]   run any raw `cyberiant` subcommand
  [cyan]/help[/]  this help      [cyan]/quit[/]  exit
"""


def _cyb(*args: str) -> None:
    """Run a cyberiant subcommand in a child process (shares this terminal)."""
    subprocess.run([sys.executable, "-m", "cyberiant", *args])


def _effort_picker() -> None:
    """Interactive selector shown by '/effort' with no argument: pick low/medium/high."""
    cur = llm.effort()
    order = ["low", "medium", "high"]
    hint = {"low": "faster, shorter answers",
            "medium": "balanced",
            "high": "deeper, slower answers"}
    console.print("\n[bold]Answer effort[/] - depth vs speed (same model, no reload):")
    for i, lvl in enumerate(order, 1):
        tok = llm.EFFORT_TOKENS[lvl]
        star = "  [green]<- current[/]" if lvl == cur else ""
        console.print(f"  [cyan]{i}[/]) [bold]{lvl:<6}[/] [dim]~{tok} max tokens | {hint[lvl]}[/]{star}")
    try:
        sel = console.input("[bold green]choose[/] [dim]1-3 or low/medium/high (Enter to cancel):[/] ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        console.print("[dim]cancelled.[/]"); return
    if not sel:
        console.print(f"[dim]cancelled - effort stays [bold]{cur}[/].[/]"); return
    picked = {"1": "low", "2": "medium", "3": "high"}.get(sel, sel)
    if picked not in llm.EFFORT_TOKENS:
        console.print(f"[yellow]'{sel}' is not a valid choice - effort stays {cur}.[/]"); return
    if picked == cur:
        console.print(f"[dim]already [bold]{cur}[/] - unchanged.[/]"); return
    _cyb("effort", picked)


def _models_picker() -> None:
    """Interactive selector shown by '/models' with no argument: pick the chat model."""
    profiles = llm.MODEL_PROFILES
    active = llm.model_profile()
    keys = list(profiles)
    console.print("\n[bold]Chat model[/] - one GPU-resident at a time; switching reloads (~15-40s):")
    for i, k in enumerate(keys, 1):
        p = profiles[k]
        star = "  [green]<- active[/]" if k == active else ""
        console.print(f"  [cyan]{i}[/]) [bold]{p['label']}[/]  [dim]{p['size']} | {p['speed']} | {p['ctx']} ctx[/]{star}")
        console.print(f"     [dim]{p['note']}[/]")
    try:
        sel = console.input(f"[bold green]choose[/] [dim]1-{len(keys)} or a key (Enter to cancel):[/] ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        console.print("[dim]cancelled.[/]"); return
    if not sel:
        console.print("[dim]cancelled - model unchanged.[/]"); return
    picked = keys[int(sel) - 1] if (sel.isdigit() and 1 <= int(sel) <= len(keys)) else sel
    if picked not in profiles:
        console.print(f"[yellow]'{sel}' is not a valid choice - model unchanged.[/]"); return
    if picked == active:
        console.print(f"[dim]already on [bold]{profiles[picked]['label']}[/] - unchanged.[/]"); return
    _cyb("models", "use", picked)


def _settings_panel() -> None:
    """Consolidated settings: show model + effort + health, then optionally change one."""
    chat_ok, label = llm.health()
    emb_ok = ollama.health()
    prof = llm.profile_info()
    body = Text.assemble(
        ("Model    ", "dim"), (f"{prof['label']}\n", "bold cyan"),
        ("         ", "dim"), (f"{prof['size']} | {prof['speed']} | {prof['ctx']} ctx\n", "dim"),
        ("Effort   ", "dim"), (f"{llm.effort()} ", "bold"), (f"(~{llm.effort_max_tokens()} max tokens)\n", "dim"),
        ("Chat     ", "dim"), ("[up] " if chat_ok else "[down] ", "green" if chat_ok else "red"), (f"{label}\n", "dim"),
        ("Embeds   ", "dim"), ("[up]" if emb_ok else "[down]", "green" if emb_ok else "red"), (" ollama nomic-embed-text", "dim"),
    )
    console.print(Panel(body, title="[bold]Settings[/]", border_style="cyan", expand=False))
    try:
        sel = console.input("[bold green]change[/] [dim][1] model  [2] effort  (Enter to close):[/] ").strip()
    except (EOFError, KeyboardInterrupt):
        console.print(""); return
    if sel == "1":
        _models_picker()
    elif sel == "2":
        _effort_picker()


def _banner() -> None:
    chat_ok, label = llm.health()
    emb_ok = ollama.health()
    prof = llm.profile_info()
    art = Text(BANNER, style="bold cyan")
    sub = Text.assemble(
        ("  Local Red-Team Intelligence Brain", "bold white"),
        (f"   v{__version__}\n", "dim"),
        ("  model: ", "dim"), (f"{prof['label']} ", "bold green" if chat_ok else "bold red"),
        ("[up]" if chat_ok else "[down]", "green" if chat_ok else "red"),
        (f"  {prof['speed']}", "dim"),
        ("    effort: ", "dim"), (f"{llm.effort()}", "bold"),
        ("    embeddings: ", "dim"), ("ollama ", "bold"),
        ("[up]" if emb_ok else "[down]", "green" if emb_ok else "red"),
    )
    console.print(art)
    console.print(sub)
    console.print(Panel("Type [cyan]/help[/] for commands, [cyan]/settings[/] to tune the model & effort.  "
                        "Starts in [bold]ask[/] mode.  Everything stays on your machine.",
                        border_style="cyan", expand=False))


def run() -> None:
    _banner()
    mode = "ask"
    while True:
        try:
            raw = console.input(f"\n[bold green]cyberiant[/][dim]([/][bold yellow]{mode}[/][dim])[/][bold green]>[/] ").strip()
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
                if arg in MODES: mode = arg; console.print(f"[dim]mode -> {mode}[/]")
                else: console.print(f"[yellow]modes:[/] {', '.join(MODES)}")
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
                    _models_picker() if cmd == "models" else _cyb("model")
                else:
                    a = arg.split()
                    _cyb("models", *(a if a[0] == "use" else ["use", a[0]]))
                continue
            if cmd in ("settings", "config"):
                _settings_panel(); continue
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
    """Entry point for the CYBERIANT.exe launcher: no args -> console; args -> CLI."""
    if len(sys.argv) > 1:
        from .cli import app
        app()
    else:
        run()
