"""Configuration: built-in defaults merged with ~/.jarvis/config.toml.

JARVIS keeps everything it owns under one folder (JARVIS_HOME, default
``~/.jarvis``). It never edits Ollama, Hermes or OpenCode configuration.
"""
from __future__ import annotations

import copy
import os
import sys
from pathlib import Path
from typing import Any

from .models import DEFAULT_MODEL as _DEFAULT_MODEL   # the approved default chat model

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover - guarded by pyproject's requires-python
    raise RuntimeError("JARVIS needs Python 3.11 or newer")


DEFAULTS: dict[str, Any] = {
    "llm": {
        "host": "http://127.0.0.1:11434",
        # The default chat model. Only the three approved models in jarvis/models.py may be
        # used; the browser selector switches between them. See docs/MODEL_SELECTION.md.
        "model": _DEFAULT_MODEL,
        "embed_model": "nomic-embed-text",   # embeddings only (infra), not a selectable chat model
        "num_ctx": 8192,
        "temperature": 0.5,
        "think": False,           # reasoning traces are too slow for voice
        "planner_think": False,
        "keep_alive": "30m",
        "unload_on_exit": True,   # free the GPU when JARVIS quits
        "embed_on_cpu": True,     # keep VRAM for the chat model
        "request_timeout": 300,
    },
    "assistant": {
        "name": "Ahmet's Cyber Assistant",
        "honorific": "sir",       # how the assistant addresses you; "" for none
        "max_tool_steps": 8,
        "tool_result_chars": 4000,
        "resume_hours": 12,       # continue the previous conversation if this recent
        "history_turns": 10,
        "planner": "auto",        # auto | always | never
    },
    "memory": {
        "enabled": True,
        "auto_extract": True,
        "recall_k": 5,
        "min_similarity": 0.55,
    },
    "voice": {
        "wake_mode": "openwakeword",   # openwakeword | push_to_talk
        "wake_word": "hey_jarvis",     # hey_jarvis | alexa | hey_mycroft | hey_rhasspy | path to .onnx
        "wake_threshold": 0.5,
        "stt_model": "small.en",
        "stt_device": "auto",          # auto | cpu | cuda
        "stt_compute_type": "auto",
        "language": "en",
        "tts_engine": "kokoro",        # kokoro | piper | sapi | none
        "tts_voice": "bm_george",
        "tts_speed": 1.05,
        "piper_voice": "",
        "input_device": "",
        "output_device": "",
        "silence_ms": 800,
        "max_record_seconds": 20,
        "listen_timeout_seconds": 5,
        "follow_up_seconds": 5,
        "barge_in": True,
        "chime": True,
    },
    "permissions": {
        # Risk levels: safe < low < medium < high. Tools at or below this level
        # run without asking; everything above asks for approval.
        "auto_approve": "low",
        "allowed_roots": ["~"],
        "deny_paths": [
            "~/.ssh", "~/.gnupg", "~/.aws", "~/.azure", "~/.kube",
            "~/AppData/Roaming/Microsoft/Credentials",
            "~/AppData/Roaming/Microsoft/Protect",
            "~/AppData/Local/Microsoft/Credentials",
            "~/AppData/Local/Google/Chrome/User Data",
            "~/AppData/Local/Microsoft/Edge/User Data",
            "~/AppData/Roaming/Mozilla/Firefox/Profiles",
            "~/.jarvis/config.toml", "~/.docker", "~/.claude", "~/.local/share/opencode",
            "~/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine",
        ],
        # Readable but never writable by the assistant (persistence / self-modification).
        "readonly_paths": ["~/AppData", "~/.config/opencode", "~/.hermes",
                           "~/Documents/WindowsPowerShell", "~/Documents/PowerShell"],
        "deny_patterns": ["*.pem", "*.key", "*.pfx", "*.p12", "id_rsa*", "id_ed25519*",
                          "*.kdbx", ".env", "*.env", "*credentials*", "*netrc", ".npmrc", ".pypirc",
                          "auth.json", "*.ppk", "*wallet*.dat", "cookies*.sqlite", "login data"],
        "shell_enabled": True,
        "approval_timeout": 60,
        "tools": {},              # per-tool override: allow | ask | deny
    },
    "web": {
        "search_engine": "duckduckgo",   # duckduckgo | searxng | wikipedia
        "searxng_url": "",
        "allow_private_network": False,
        "timeout": 15,
        "max_bytes": 2_000_000,
    },
    "integrations": {
        "opencode_path": "",
        "hermes_path": "",
        "opencode_auto_approve": False,
        "task_timeout": 900,
    },
    "hud": {
        "ui": "lite",             # the lightweight browser chat page
        "enabled": True,          # the web interface server (started by `jarvis serve`)
        "window": "browser",      # `jarvis run --hud` opens your browser at the local URL
        "remote": "off",          # off | tailscale  (private to your tailnet via Tailscale Serve)
        "tailscale_users": [],    # e.g. ["you@gmail.com"]; empty = the PC owner's login; ["*"] = anyone
        "remote_port": 7443,      # HTTPS port on your tailnet (Funnel cannot use it)
        "tailnet_port": 7980,     # local port Tailscale Serve forwards to (127.0.0.1 only)
        "remote_hosts": [],       # extra host names besides this PC's Tailscale name (rarely needed)
        "proxy_check": "auto",    # check the program connecting is Tailscale/cloudflared (auto = on Windows)
        "proxy_process": ["tailscaled"],
        "host": "127.0.0.1",
        "port": 7979,
        "open_browser": True,
    },
    "public": {                   # your own domain via Cloudflare Tunnel + Access (`jarvis public setup`)
        "enabled": False,
        "hostname": "",           # e.g. "example.com"
        "port": 7981,             # local port the tunnel forwards to (127.0.0.1 only)
        "cloudflare_team": "",    # <team>.cloudflareaccess.com
        "cloudflare_aud": "",     # Access application's Audience (AUD) tag
        "allowed_emails": [],
        "service_tokens": [],     # Access service token Client IDs (Apple Watch shortcut)
        "proxy_process": ["cloudflared"],
    },
    "security": {
        # The security/learning toolset is large; exposing it all to a small local model
        # hurts its tool-calling. "auto" shows it only when you do security work (detected
        # from your request, latched for the session); "always" always; "off" never.
        "tools": "auto",
        # Max files indexed per learning-resource pull. Raise it (e.g. 5000) to ingest more of
        # a large curated repo into the knowledge base; higher = more disk + longer one-time
        # embedding. Quality-curated sources help a small local model far more than raw volume.
        "max_resource_files": 300,
    },
    "hermes": {
        # HERMES specialist-agent team. max_depth caps how far agents may delegate to each
        # other (top-level -> agent -> one sub-delegation), so routing can't loop.
        "max_depth": 2,
    },
    "research": {
        # Continuous security research: periodically refresh the threat-intel feeds and index
        # new intel + CVEs into the knowledge base, in the background, while JARVIS runs.
        # Off by default (it makes outbound requests); turn on with `jarvis research on`.
        "enabled": False,
        "interval_hours": 6,        # how often a cycle runs (in-app loop, while chatting)
        "max_cves": 15,             # CVEs to fetch NVD detail for per cycle (hardware-aware)
        "first_delay_seconds": 120,  # wait after startup before the first cycle
    },
    "learning": {
        # The standalone 24/7 self-education service (`jarvis learn run`, auto-started with
        # `jarvis learn install`). It runs headless, refreshing feeds + CVEs on this cadence
        # and regenerating the (verified-only) training dataset daily. Training itself stays a
        # deliberate, hardware-checked step (`jarvis learn train`) — never automatic.
        "cycle_minutes": 60,        # how often the background service runs a research cycle
        "train_base": "",           # optional base model for fine-tuning (default: a small one)
    },
    "mcp_servers": [],
}

# Named permission presets ("power modes"). Each only changes how much runs without asking;
# the HIGH-risk approval gate, the shell blocklist, the path sandbox and the audit log are
# always in force — a preset never disables a safety rail. `jarvis power <name>` applies one.
POWER_MODES: dict[str, dict] = {
    # Cautious: only read-only/SAFE actions run without asking.
    "safe": {"auto_approve": "safe"},
    # Default out of the box: harmless side effects (open app, timer, remember) auto-run.
    "careful": {"auto_approve": "low"},
    # Balanced (recommended): also auto-run MEDIUM actions (write files, type, close apps);
    # HIGH-risk ones (shell, delete, pentest, power-off, installs) still ask every time.
    "balanced": {"auto_approve": "medium"},
}


def jarvis_home() -> Path:
    env = os.environ.get("JARVIS_HOME")
    return Path(env).expanduser() if env else Path.home() / ".jarvis"


def _merge(base: dict, override: dict) -> dict:
    out = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _merge(out[key], value)
        else:
            out[key] = value
    return out


class ConfigError(Exception):
    """config.toml can't be read; the message says where and why."""


def _validate(data: dict, defaults: dict, prefix: str = "") -> list[str]:
    """Replace values whose type doesn't match the default (keeps JARVIS running)."""
    problems = []
    for key, value in list(data.items()):
        if key not in defaults:
            continue
        default = defaults[key]
        name = f"{prefix}{key}"
        if isinstance(default, dict):
            if isinstance(value, dict):
                problems += _validate(value, default, name + ".")
            else:
                problems.append(f"[{name}] should be a section; using defaults")
                data[key] = copy.deepcopy(default)
        elif isinstance(default, bool):
            if not isinstance(value, bool):
                problems.append(f"{name} should be true/false; using {str(default).lower()}")
                data[key] = default
        elif isinstance(default, (int, float)) and not isinstance(default, bool):
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                try:
                    data[key] = type(default)(value)
                except (TypeError, ValueError):
                    problems.append(f"{name} should be a number; using {default}")
                    data[key] = default
        elif isinstance(default, str) and not isinstance(value, str):
            problems.append(f"{name} should be text; using {default!r}")
            data[key] = default
        elif isinstance(default, list) and not isinstance(value, list):
            problems.append(f"{name} should be a list; using the default")
            data[key] = copy.deepcopy(default)
    return problems


class Config:
    """Dict-backed config with dotted lookups: cfg.get("llm.model")."""

    def __init__(self, data: dict | None = None, home: Path | None = None):
        self.home = home or jarvis_home()
        data = copy.deepcopy(data or {})
        self.problems = _validate(data, DEFAULTS)
        self.data = _merge(DEFAULTS, data)

    @classmethod
    def load(cls, path: Path | None = None) -> "Config":
        home = jarvis_home()
        path = path or home / "config.toml"
        data: dict = {}
        if path.exists():
            try:
                with open(path, "rb") as fh:
                    data = tomllib.load(fh)
            except tomllib.TOMLDecodeError as exc:
                raise ConfigError(f"{path} has a syntax error: {exc}. Fix or delete the file "
                                  "(defaults are used when it is missing).") from None
            except OSError as exc:
                raise ConfigError(f"cannot read {path}: {exc}") from None
        cfg = cls(data, home)
        cfg.path = path
        return cfg

    path: Path | None = None

    def get(self, dotted: str, default: Any = None) -> Any:
        node: Any = self.data
        for part in dotted.split("."):
            if not isinstance(node, dict) or part not in node:
                return default
            node = node[part]
        return node

    def set(self, dotted: str, value: Any) -> None:
        parts = dotted.split(".")
        node = self.data
        for part in parts[:-1]:
            node = node.setdefault(part, {})
        node[parts[-1]] = value

    # Folders JARVIS owns -------------------------------------------------
    @property
    def models_dir(self) -> Path:
        return self.home / "models"

    @property
    def plugins_dir(self) -> Path:
        return self.home / "plugins"

    @property
    def db_path(self) -> Path:
        return self.home / "memory.db"

    @property
    def audit_path(self) -> Path:
        return self.home / "audit.log"

    @property
    def security_db(self) -> Path:
        return self.home / "security.db"

    @property
    def scope_path(self) -> Path:
        return self.home / "security-scope.json"

    @property
    def threat_feeds_path(self) -> Path:
        return self.home / "threat-feeds.json"

    @property
    def knowledge_db(self) -> Path:
        return self.home / "knowledge.db"

    def ensure_dirs(self) -> None:
        for d in (self.home, self.models_dir, self.plugins_dir, self.home / "screenshots"):
            d.mkdir(parents=True, exist_ok=True)


def _toml_literal(key: str, value) -> str:
    """Format ``key = <value>`` as a TOML line for a bool, int, float or (escaped) string."""
    if isinstance(value, bool):
        return f"{key} = {'true' if value else 'false'}"
    if isinstance(value, (int, float)):
        return f"{key} = {value}"
    value = str(value)
    if any(ord(c) < 0x20 or ord(c) == 0x7f for c in value):
        raise ConfigError(f"refusing to write a control character into config value for {key!r}")
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')   # valid TOML basic-string escaping
    return f'{key} = "{escaped}"'


def _set_toml_line(content: str, section: str, key: str, literal: str) -> str:
    """Set ``literal`` (a ``key = value`` line) under ``[section]`` in TOML text, preserving
    comments and the rest of the file. Inserts the section/key if absent. Top-level table only."""
    import re
    lines = content.splitlines()
    # locate the [section] header and the extent of its body (until the next top-level header)
    start = None
    for i, ln in enumerate(lines):
        if re.match(rf'^\s*\[{re.escape(section)}\]\s*(#.*)?$', ln):
            start = i
            break
    if start is None:
        sep = "" if content.endswith("\n") or not content else "\n"
        tail = "" if not content or content.endswith("\n") else "\n"
        return content + f"{tail}{sep}[{section}]\n{literal}\n"
    end = len(lines)
    for j in range(start + 1, len(lines)):
        if re.match(r'^\s*\[', lines[j]):
            end = j
            break
    for j in range(start + 1, end):
        if re.match(rf'^\s*{re.escape(key)}\s*=', lines[j]):
            indent = lines[j][:len(lines[j]) - len(lines[j].lstrip())]
            comment = ""
            m = re.search(r'(\s#.*)$', lines[j])
            # keep a trailing comment only if it is not inside the quoted value
            if m and lines[j].count('"') % 2 == 0:
                comment = m.group(1)
            lines[j] = f"{indent}{literal}{comment}"
            return "\n".join(lines) + ("\n" if content.endswith("\n") else "")
    lines.insert(start + 1, literal)
    return "\n".join(lines) + ("\n" if content.endswith("\n") else "")


def _set_toml_scalar(content: str, section: str, key: str, value: str) -> str:
    """Set ``key = "value"`` (a quoted string) under ``[section]``. Preserves comments."""
    return _set_toml_line(content, section, key, _toml_literal(key, str(value)))


def persist_setting(cfg: "Config", dotted: str, value) -> None:
    """Set a ``section.key`` value in the live config AND write it to the user's config.toml
    (bool/int/float/str), preserving the rest of the file. Only top-level ``section.key``."""
    section, _, key = dotted.partition(".")
    if not section or not key or "." in key:
        raise ConfigError(f"persist_setting expects 'section.key', got {dotted!r}")
    cfg.set(dotted, value)
    path = cfg.path or (cfg.home / "config.toml")
    content = path.read_text(encoding="utf-8") if path.exists() else ""
    content = _set_toml_line(content, section, key, _toml_literal(key, value))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def apply_power_mode(cfg: "Config", name: str) -> str:
    """Write a named permission preset to the user's config.toml. Returns a status message.
    Never touches the safety rails — only ``permissions.auto_approve``."""
    name = (name or "").strip().lower()
    if name not in POWER_MODES:
        raise ConfigError(f"unknown power mode {name!r}; choose one of: {', '.join(POWER_MODES)}")
    level = POWER_MODES[name]["auto_approve"]
    path = cfg.path or (cfg.home / "config.toml")
    content = path.read_text(encoding="utf-8") if path.exists() else ""
    content = _set_toml_scalar(content, "permissions", "auto_approve", level)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    cfg.set("permissions.auto_approve", level)
    return (f"Power mode set to '{name}' (permissions.auto_approve = \"{level}\"). "
            "HIGH-risk actions still ask every time; the shell blocklist, path sandbox and "
            "audit log are unchanged. Restart JARVIS for it to take effect.")


def current_power_mode(cfg: "Config") -> str:
    """Name the active preset from the live auto_approve level, or 'custom'."""
    level = str(cfg.get("permissions.auto_approve", "low")).lower()
    for pname, preset in POWER_MODES.items():
        if preset["auto_approve"] == level:
            return pname
    return "custom"


CONFIG_TEMPLATE = """\
# JARVIS configuration. Only set what you want to change; everything else uses
# the defaults in jarvis/config.py. JARVIS never edits Ollama/Hermes/OpenCode config.

[llm]
model = "{model}"            # run `python -m jarvis bench` to compare installed models
embed_model = "nomic-embed-text"
num_ctx = 8192

[assistant]
honorific = "sir"            # "" to be addressed without one

[voice]
stt_model = "small.en"       # base.en is faster, medium.en more accurate
stt_device = "auto"          # auto | cpu | cuda
tts_engine = "kokoro"        # kokoro | piper | sapi | none
tts_voice = "bm_george"      # British male. Others: bm_lewis, bm_daniel, am_michael, af_heart

[permissions]
auto_approve = "low"         # safe | low | medium  (high-risk actions always ask)
                             # or run: jarvis power balanced   (safe | careful | balanced)
allowed_roots = ["~"]        # folders JARVIS may read/write

# [permissions.tools]
# run_command = "ask"        # allow | ask | deny, per tool

# Use the interface from your phone, private to your tailnet: run `jarvis.cmd remote on`.
# It adds a [hud] section below; to allow only your own Tailscale login, add to it:
#   tailscale_users = ["you@example.com"]

# External MCP servers become extra tools (risk defaults to "medium" = ask):
# [[mcp_servers]]
# name = "windows"
# command = ["uvx", "windows-mcp"]
# risk = "medium"
"""
