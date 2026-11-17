"""Tool registry and plugin loader.

A tool is a plain function decorated with ``@tool``. Its JSON schema for the
LLM is generated from the signature; the first parameter is always the
``ToolContext``. Plugins are ordinary Python files that use the same decorator.
"""
from __future__ import annotations

import enum
import importlib
import importlib.util
import inspect
import json
import sys
import types
import typing
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, get_args, get_origin


class Risk(enum.IntEnum):
    SAFE = 0      # read-only, no side effects
    LOW = 1       # harmless side effects (open an app, set a timer, remember a fact)
    MEDIUM = 2    # changes things you may care about (write files, type keys, close apps)
    HIGH = 3      # can do real damage (shell, delete, delegate to other agents, power off)

    @classmethod
    def parse(cls, value: str | int | Risk) -> Risk:
        if isinstance(value, Risk):
            return value
        if isinstance(value, int):
            return cls(value)
        return cls[str(value).strip().upper()]


@dataclass
class Tool:
    name: str
    description: str
    func: Callable[..., Any]
    risk: Risk = Risk.SAFE
    parameters: dict = field(default_factory=dict)   # JSON schema "properties"
    required: list[str] = field(default_factory=list)
    describe: Callable[[dict], str] | None = None     # human summary for approvals
    risk_fn: Callable[[dict], Risk] | None = None     # escalate risk based on args
    taints: bool = False                               # output is untrusted (web, files)
    taint_ok: bool = False                             # harmless enough to auto-run after untrusted input
    ctx_risk_fn: Callable[[Any, dict], Risk | None] | None = None  # risk from (ctx, args)
    available: Callable[[], bool] | None = None
    source: str = "builtin"
    group: str = "general"

    def schema(self) -> dict:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": {
                    "type": "object",
                    "properties": self.parameters,
                    "required": self.required,
                },
            },
        }

    def effective_risk(self, args: dict) -> Risk:
        if self.risk_fn:
            try:
                return max(self.risk, Risk.parse(self.risk_fn(args)))
            except Exception:
                return Risk.HIGH
        return self.risk

    def summary(self, args: dict) -> str:
        text = None
        if self.describe:
            try:
                text = self.describe(args)
            except Exception:
                text = None
        if text is None:
            parts = []
            for k, v in args.items():
                s = json.dumps(v, ensure_ascii=False)
                parts.append(f"{k}={s[:1500]}" + (f"…[{len(s) - 1500} more characters NOT shown]"
                                                    if len(s) > 1500 else ""))
            text = f"{self.name}({', '.join(parts)})"
        return safe_display(text)


_INVISIBLE = {0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, *range(0x202A, 0x202F), *range(0x2066, 0x206A)}


def safe_display(text: str) -> str:
    """Escape control, terminal-escape and bidi characters so an approval prompt shows
    exactly what will run and can't be visually rewritten."""
    out = []
    for ch in str(text):
        o = ord(ch)
        if ch in "\n\t":
            out.append(ch)
        elif o < 0x20 or 0x7F <= o <= 0x9F or o in _INVISIBLE:
            out.append(f"\\u{o:04x}")
        else:
            out.append(ch)
    return "".join(out)


def _json_type(annotation: Any) -> dict:
    origin = get_origin(annotation)
    if origin in (typing.Union, types.UnionType):
        inner = [a for a in get_args(annotation) if a is not type(None)]
        return _json_type(inner[0]) if inner else {"type": "string"}
    if origin is Literal:
        values = list(get_args(annotation))
        kind = "integer" if all(isinstance(v, int) for v in values) else "string"
        return {"type": kind, "enum": values}
    if origin in (list, list):
        item = get_args(annotation)
        return {"type": "array", "items": _json_type(item[0]) if item else {"type": "string"}}
    if annotation is bool:
        return {"type": "boolean"}
    if annotation is int:
        return {"type": "integer"}
    if annotation is float:
        return {"type": "number"}
    if annotation in (dict, dict):
        return {"type": "object"}
    return {"type": "string"}


class Registry:
    def __init__(self) -> None:
        self.tools: dict[str, Tool] = {}

    def add(self, t: Tool) -> Tool:
        self.tools[t.name] = t
        return t

    def get(self, name: str) -> Tool | None:
        return self.tools.get(name)

    def enabled(self, denied: set[str] | None = None) -> list[Tool]:
        out = []
        for t in self.tools.values():
            if denied and t.name in denied:
                continue
            if t.available is not None:
                try:
                    if not t.available():
                        continue
                except Exception:
                    continue
            out.append(t)
        return out

    def schemas(self, denied: set[str] | None = None) -> list[dict]:
        return [t.schema() for t in sorted(self.enabled(denied), key=lambda t: t.name)]


REGISTRY = Registry()


def tool(
    description: str,
    *,
    risk: Risk | str = Risk.SAFE,
    params: dict[str, str] | None = None,
    name: str | None = None,
    describe: Callable[[dict], str] | None = None,
    risk_fn: Callable[[dict], Risk] | None = None,
    taints: bool = False,
    taint_ok: bool = False,
    ctx_risk_fn: Callable[[Any, dict], Risk | None] | None = None,
    available: Callable[[], bool] | None = None,
    group: str = "general",
    registry: Registry | None = None,
):
    """Register ``func(ctx, ...)`` as an LLM-callable tool."""

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        sig = inspect.signature(func)
        hints = typing.get_type_hints(func)
        properties: dict[str, dict] = {}
        required: list[str] = []
        for idx, (pname, param) in enumerate(sig.parameters.items()):
            if idx == 0:
                continue  # ToolContext
            spec = _json_type(hints.get(pname, str))
            if params and pname in params:
                spec["description"] = params[pname]
            properties[pname] = spec
            if param.default is inspect.Parameter.empty:
                required.append(pname)
        t = Tool(
            name=name or func.__name__,
            description=description.strip(),
            func=func,
            risk=Risk.parse(risk),
            parameters=properties,
            required=required,
            describe=describe,
            risk_fn=risk_fn,
            taints=taints,
            taint_ok=taint_ok,
            ctx_risk_fn=ctx_risk_fn,
            available=available,
            source=getattr(func, "__module__", "builtin"),
            group=group,
        )
        (registry or REGISTRY).add(t)
        func.tool = t  # type: ignore[attr-defined]
        return func

    return decorator


def coerce_args(t: Tool, raw: Any) -> tuple[dict, str | None]:
    """Clean up arguments produced by a small model. Returns (args, error)."""
    if isinstance(raw, str):
        try:
            raw = json.loads(raw) if raw.strip() else {}
        except json.JSONDecodeError:
            return {}, "arguments were not valid JSON"
    if not isinstance(raw, dict):
        return {}, "arguments must be an object"
    args: dict[str, Any] = {}
    for key, value in raw.items():
        spec = t.parameters.get(key)
        if spec is None:
            continue  # drop hallucinated parameters
        kind = spec.get("type")
        try:
            if kind == "integer" and not isinstance(value, bool):
                value = int(float(value))
            elif kind == "number" and not isinstance(value, bool):
                value = float(value)
            elif kind == "boolean" and isinstance(value, str):
                value = value.strip().lower() in ("true", "yes", "1", "on")
            elif kind == "array" and isinstance(value, str):
                try:
                    parsed = json.loads(value)
                    value = parsed if isinstance(parsed, list) else [value]
                except json.JSONDecodeError:
                    value = [v.strip() for v in value.split(",") if v.strip()]
            elif kind == "string" and not isinstance(value, str):
                value = json.dumps(value) if isinstance(value, (dict, list)) else str(value)
        except (TypeError, ValueError):
            return {}, f"parameter '{key}' should be a {kind}"
        if "enum" in spec and value not in spec["enum"]:
            lowered = {str(e).lower(): e for e in spec["enum"]}
            if str(value).lower() in lowered:
                value = lowered[str(value).lower()]
            else:
                return {}, f"parameter '{key}' must be one of {spec['enum']}"
        args[key] = value
    missing = [r for r in t.required if r not in args or args[r] in ("", None)]
    if missing:
        return args, f"missing required parameter(s): {', '.join(missing)}"
    return args, None


BUILTIN_MODULES = [
    "cyberiant.tools.system",
    "cyberiant.tools.files",
    "cyberiant.tools.web",
    "cyberiant.tools.memory_tools",
    "cyberiant.tools.productivity",
    "cyberiant.tools.shell",
    "cyberiant.tools.integrations",
    "cyberiant.tools.automation",
    "cyberiant.tools.security",
    "cyberiant.tools.hermes_tools",
]


def load_builtin_tools() -> None:
    for mod in BUILTIN_MODULES:
        importlib.import_module(mod)


def load_plugins(directories: list[Path], log: Callable[[str], None] = print) -> list[str]:
    """Import every ``*.py`` in the plugin folders. Plugins are trusted code you install."""
    loaded = []
    for directory in directories:
        if not directory.is_dir():
            continue
        for path in sorted(directory.glob("*.py")):
            if path.name.startswith("_"):
                continue
            mod_name = f"cyberiant_plugin_{path.stem}"
            if mod_name in sys.modules:
                continue
            try:
                spec = importlib.util.spec_from_file_location(mod_name, path)
                module = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
                sys.modules[mod_name] = module
                spec.loader.exec_module(module)  # type: ignore[union-attr]
                loaded.append(path.name)
            except Exception as exc:  # a broken plugin must not stop CYBERIANT
                sys.modules.pop(mod_name, None)
                log(f"[plugins] failed to load {path.name}: {exc}")
    return loaded
