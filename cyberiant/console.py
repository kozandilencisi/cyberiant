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
  [cyan]/agent[/]       operator — proposes commands, runs on your approval
  [cyan]/deepsearch[/]  multi-source research
  [cyan]/search[/]      fast retrieval

[bold]Agents[/]:
  [cyan]/hermes[/]      hand off to the HERMES general agent (also on Inkling)

[bold]Tools[/]:
  [cyan]/dashboard[/]   live metrics        [cyan]/status[/]   brain + model status
  [cyan]/payloads[/]    list payload techniques
  [cyan]/scenario[/]    list red-team lab scenarios
  [cyan]/run <cmd>[/]   run any raw `cyberiant` subcommand
  [cyan]/effort <lvl>[/] answer depth vs speed: low | medium | high
  [cyan]/model[/]       show the chat model   [cyan]/help[/]   this help   [cyan]/quit[/]   exit
"""


def _cyb(*args: str) -> None:
    """Run a cyberiant subcommand in a child process (shares this terminal)."""
    subprocess.run([sys.executable, "-m", "cyberiant", *args])


def _banner() -> None:
    chat_ok, label = llm.health()
    emb_ok = ollama.health()
    art = Text(BANNER, style="bold cyan")
    sub = Text.assemble(
        ("  Local Red-Team Intelligence Brain", "bold white"),
        (f"   v{__version__}\n", "dim"),
        ("  model: ", "dim"), (f"{llm.model()} ", "bold green" if chat_ok else "bold red"),
        ("[up]" if chat_ok else "[down]", "green" if chat_ok else "red"),
        ("   embeddings: ", "dim"), ("ollama ", "bold"),
        ("[up]" if emb_ok else "[down]", "green" if emb_ok else "red"),
    )
    console.print(art)
    console.print(sub)
    console.print(Panel("Type [cyan]/help[/] for commands.  Current mode starts at [bold]ask[/].  "
                        "Everything stays on your machine.", border_style="cyan", expand=False))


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
                console.print("[cyan]handing off to HERMES[/] (type 'exit' in Hermes to return)…")
                try:
                    subprocess.run(["hermes"] + (["-z", arg] if arg else []))
                except FileNotFoundError:
                    console.print("[red]hermes not found on PATH.[/]")
                console.print("[cyan]…back in CYBERIANT.[/]"); continue
            if cmd in ("dashboard", "status", "model"):
                _cyb(cmd); continue
            if cmd == "effort":
                _cyb("effort", *(arg.split() if arg else [])); continue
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
