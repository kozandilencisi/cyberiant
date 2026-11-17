"""Wires the components together. Every front-end (CLI, voice, HUD, MCP) uses this."""
from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from pathlib import Path

from . import platform as plat
from .agent import Agent
from .config import Config
from .events import EventBus
from .llm import Ollama
from .memory import Memory
from .permissions import Approver, AuditLog, DenyAllApprover, PathGuard, PermissionPolicy
from .scheduler import Scheduler
from .tools.context import ToolContext, ToolExecutor
from .tools.registry import REGISTRY, Registry, load_builtin_tools, load_plugins

def _install_dir() -> Path:
    """Where JARVIS's read-only code + bundled data live. Packaged with PyInstaller the bundle
    is unpacked under sys._MEIPASS; in a source checkout it is the repo root. Never model-writable."""
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS)
    return Path(__file__).resolve().parent.parent


INSTALL_DIR = _install_dir()                           # code + bundled data: never writable by the model
REPO_PLUGINS = INSTALL_DIR / "plugins"


class SwitchableApprover:
    """Lets the active front-end (terminal, voice, HUD) plug in its approval UI."""

    def __init__(self, inner: Approver | None = None):
        self.inner: Approver = inner or DenyAllApprover()

    def request(self, req, timeout):
        return self.inner.request(req, timeout)


@dataclass
class Jarvis:
    cfg: Config
    bus: EventBus
    llm: Ollama
    memory: Memory | None
    registry: Registry
    policy: PermissionPolicy
    executor: ToolExecutor
    agent: Agent
    scheduler: Scheduler | None
    approver: SwitchableApprover
    research: object = None
    mcp_clients: list = field(default_factory=list)

    def shutdown(self) -> None:
        if self.scheduler:
            self.scheduler.stop()
        if self.cfg.get("llm.unload_on_exit", True):
            # Ollama would otherwise keep ~3.7 GB of VRAM busy for keep_alive (30 min).
            for model in {self.cfg.get("llm.model"), self.cfg.get("llm.embed_model")} - {None, ""}:
                self.llm.unload(model)
        for c in self.mcp_clients:
            c.close()


def build(cfg: Config | None = None, *, approver: Approver | None = None,
          registry: Registry | None = None, with_mcp: bool = True,
          log=print) -> Jarvis:
    cfg = cfg or Config.load()
    cfg.ensure_dirs()
    bus = EventBus()
    llm = Ollama(cfg.get("llm.host"), timeout=float(cfg.get("llm.request_timeout", 300)))
    memory = None
    if cfg.get("memory.enabled", True):
        memory = Memory(cfg.db_path, llm, cfg.get("llm.embed_model", ""),
                        embed_on_cpu=bool(cfg.get("llm.embed_on_cpu", True)))
    reg = registry or REGISTRY
    if registry is None:
        load_builtin_tools()
        load_plugins([REPO_PLUGINS, cfg.plugins_dir], log=log)
    audit = AuditLog(cfg.audit_path)
    switch = SwitchableApprover(approver)
    policy = PermissionPolicy(cfg.get("permissions.auto_approve", "low"),
                              cfg.get("permissions.tools", {}), switch,
                              float(cfg.get("permissions.approval_timeout", 60)), audit)
    guard = PathGuard(cfg.get("permissions.allowed_roots", ["~"]),
                      cfg.get("permissions.deny_paths", []),
                      cfg.get("permissions.deny_patterns", []),
                      readonly_roots=[cfg.home, INSTALL_DIR, Path(sys.prefix), Path(sys.base_prefix),
                                      *[Path(os.path.expandvars(os.path.expanduser(p)))
                                        for p in cfg.get("permissions.readonly_paths", [])]],
                      known_folder=plat.known_folder,
                      # JARVIS's own folder (token, keys, config, logs, window profile) is off
                      # limits to the model, wherever JARVIS_HOME is and whatever deny_paths
                      # says; only its screenshots are readable.
                      private=(cfg.home, [cfg.home / "screenshots"]))
    scheduler = Scheduler(memory, bus, notify=plat.impl.notify) if memory else None
    ctx = ToolContext(cfg=cfg, llm=llm, paths=guard, bus=bus, memory=memory, scheduler=scheduler)
    executor = ToolExecutor(reg, policy, ctx, audit,
                            max_chars=int(cfg.get("assistant.tool_result_chars", 4000)))
    mcp_clients = []
    if with_mcp and cfg.get("mcp_servers"):
        from .mcp import attach_mcp_servers
        mcp_clients = attach_mcp_servers(cfg, reg, log=log)
    agent = Agent(cfg, llm, reg, executor, memory, bus)
    ctx.say = lambda text: bus.emit("notice", text=text)
    ctx.run_steps = lambda goal, steps: agent._run_plan(goal, steps, "")
    # HERMES: the specialist cyber-agent team (scoped roles over this same agent/executor).
    from .hermes.orchestrator import Hermes
    from .hermes.roles import validate_roles
    missing = validate_roles(reg)
    if missing:
        log(f"[hermes] roles reference unknown tools (ignored): {', '.join(sorted(missing))}")
    ctx.hermes = Hermes(agent, max_depth=int(cfg.get("hermes.max_depth", 2)),
                        say=ctx.say)
    # Continuous security research (opt-in): background loop that refreshes feeds + CVEs.
    from .security.research import ResearchScheduler
    research = ResearchScheduler(cfg, llm, bus, agent._jobs.put)
    return Jarvis(cfg, bus, llm, memory, reg, policy, executor, agent, scheduler, switch,
                  research, mcp_clients)
