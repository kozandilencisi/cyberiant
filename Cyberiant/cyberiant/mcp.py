"""Model Context Protocol, both directions (stdio transport, JSON-RPC 2.0).

* ``python -m cyberiant mcp`` serves CYBERIANT's tools to OpenCode, Hermes Agent or any
  MCP client. Only tools that are auto-approved under your policy can run (there
  is nobody to ask), and shell/delegation tools are never exposed.
* ``[[mcp_servers]]`` in config.toml attaches external MCP servers; their tools
  become CYBERIANT tools, gated by the same permission system (default: ask).
"""
from __future__ import annotations

import itertools
import json
import os
import re
import subprocess
import sys
import threading
from collections.abc import Callable
from typing import Any

from . import __version__
from .tools.registry import Registry, Risk, Tool

PROTOCOL = "2025-06-18"
# Only read-only tools are served: an MCP client has nobody to answer approvals.
# Add more with  mcp_expose = ["tool_name", ...]  in config.toml (still policy-gated).
EXPOSE = {"get_time", "calculate", "system_status", "recall", "web_search", "fetch_url", "research",
          "get_weather", "list_directory", "read_file", "find_files", "search_in_files", "file_info",
          "list_reminders", "list_todos", "list_apps", "list_windows", "list_local_models"}
NEVER_EXPOSE = {"run_command", "opencode_task", "hermes_task", "power_action", "delete_path",
                "type_text", "press_keys"}


# ------------------------------------------------------------------- server
def serve(jv, stdin=None, stdout=None) -> None:
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    allowed = (EXPOSE | set(jv.cfg.get("mcp_expose", []) or [])) - NEVER_EXPOSE \
        if hasattr(jv, "cfg") else EXPOSE
    expose = [t for t in jv.registry.enabled(jv.executor.denied_tools()) if t.name in allowed]
    by_name = {t.name: t for t in expose}

    def reply(msg_id, result=None, error=None):
        msg: dict[str, Any] = {"jsonrpc": "2.0", "id": msg_id}
        if error:
            msg["error"] = error
        else:
            msg["result"] = result
        stdout.write(json.dumps(msg) + "\n")
        stdout.flush()

    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            reply(None, error={"code": -32700, "message": "parse error"})
            continue
        method, msg_id, params = msg.get("method"), msg.get("id"), msg.get("params") or {}
        if msg_id is None:  # notification
            continue
        if method == "initialize":
            reply(msg_id, {"protocolVersion": params.get("protocolVersion", PROTOCOL),
                           "capabilities": {"tools": {"listChanged": False}},
                           "serverInfo": {"name": "cyberiant", "version": __version__},
                           "instructions": "Local CYBERIANT assistant tools: memory, system, files, web."})
        elif method == "ping":
            reply(msg_id, {})
        elif method == "tools/list":
            reply(msg_id, {"tools": [{
                "name": t.name, "description": f"{t.description} [risk: {t.risk.name.lower()}]",
                "inputSchema": {"type": "object", "properties": t.parameters, "required": t.required},
            } for t in expose]})
        elif method == "tools/call":
            name = params.get("name", "")
            if name not in by_name:
                reply(msg_id, error={"code": -32602, "message": f"unknown tool {name}"})
                continue
            jv.executor.ctx.turn.tainted = True  # requests come from another agent: untrusted
            out = jv.executor.execute(name, params.get("arguments") or {})
            reply(msg_id, {"content": [{"type": "text", "text": out.content}], "isError": not out.ok})
        else:
            reply(msg_id, error={"code": -32601, "message": f"method not found: {method}"})


# ------------------------------------------------------------------- client
class McpClient:
    def __init__(self, name: str, command: list[str], env: dict | None = None, timeout: float = 120):
        self.name = name
        self.timeout = timeout
        flags = 0x08000000 if sys.platform == "win32" else 0
        self.proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL, text=True, encoding="utf-8",
                                     env={**os.environ, **(env or {})}, creationflags=flags, bufsize=1)
        self._ids = itertools.count(1)
        self._waiting: dict[int, tuple[threading.Event, list]] = {}
        self._lock = threading.Lock()
        threading.Thread(target=self._reader, daemon=True, name=f"mcp-{name}").start()
        self.request("initialize", {"protocolVersion": PROTOCOL, "capabilities": {},
                                    "clientInfo": {"name": "cyberiant", "version": __version__}})
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def _send(self, msg: dict) -> None:
        with self._lock:
            assert self.proc.stdin is not None
            self.proc.stdin.write(json.dumps(msg) + "\n")
            self.proc.stdin.flush()

    def _reader(self) -> None:
        assert self.proc.stdout is not None
        for line in self.proc.stdout:
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            waiter = self._waiting.pop(msg.get("id"), None) if "id" in msg else None
            if waiter:
                waiter[1].append(msg)
                waiter[0].set()
        for event, box in list(self._waiting.values()):  # process died
            box.append({"error": {"message": f"MCP server {self.name} exited"}})
            event.set()

    def request(self, method: str, params: dict | None = None) -> dict:
        msg_id = next(self._ids)
        event, box = threading.Event(), []
        self._waiting[msg_id] = (event, box)
        self._send({"jsonrpc": "2.0", "id": msg_id, "method": method, "params": params or {}})
        if not event.wait(self.timeout):
            self._waiting.pop(msg_id, None)
            raise TimeoutError(f"MCP server {self.name} did not answer {method}")
        resp = box[0]
        if "error" in resp:
            raise RuntimeError(resp["error"].get("message", str(resp["error"])))
        return resp.get("result", {})

    def list_tools(self) -> list[dict]:
        return self.request("tools/list").get("tools", [])

    def call(self, tool: str, arguments: dict) -> str:
        result = self.request("tools/call", {"name": tool, "arguments": arguments})
        parts = []
        for item in result.get("content", []):
            if item.get("type") == "text":
                parts.append(item.get("text", ""))
            else:
                parts.append(f"[{item.get('type')} content]")
        text = "\n".join(parts) or json.dumps(result.get("structuredContent", {}))
        if result.get("isError"):
            from .tools.context import ToolError
            raise ToolError(text)
        return text

    def close(self) -> None:
        try:
            self.proc.terminate()
        except Exception:
            pass


def _tool_name(server: str, tool: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_]", "_", f"{server}_{tool}")[:64]


def _bind(client: McpClient, tool_name: str):
    """Closure without keyword defaults, so server-declared parameters can't collide."""
    def call(ctx, **kwargs):
        return client.call(tool_name, kwargs)
    return call


def attach_mcp_servers(cfg, registry: Registry, log: Callable[[str], None] = print) -> list[McpClient]:
    clients = []
    for spec in cfg.get("mcp_servers") or []:
        name = spec.get("name", "mcp")
        try:
            client = McpClient(name, list(spec["command"]), spec.get("env"))
            risk = Risk.parse(spec.get("risk", "medium"))
            overrides = {k: Risk.parse(v) for k, v in (spec.get("tool_risk") or {}).items()}
            count = 0
            for t in client.list_tools():
                schema = t.get("inputSchema") or {}
                registry.add(Tool(
                    name=_tool_name(name, t["name"]),
                    description=(t.get("description") or t["name"])[:400] + f" (via {name} MCP server)",
                    func=_bind(client, t["name"]), risk=overrides.get(t["name"], risk),
                    parameters=schema.get("properties", {}), required=schema.get("required", []),
                    taints=True, source=f"mcp:{name}", group="mcp"))
                count += 1
            clients.append(client)
            log(f"[mcp] {name}: {count} tools attached")
        except Exception as exc:
            log(f"[mcp] could not start server '{name}': {exc}")
    return clients
