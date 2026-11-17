"""HERMES tools: talk to the specialist agent team, and static-only file triage.

The agent team itself lives in :mod:`cyberiant.hermes`; these are the tools the model (or a
teammate) uses to reach it. Routing a task to an agent is low-risk — every tool the agent
then calls is gated by the normal permission policy, so a scoped sub-agent can never do more
than its tools allow, and HIGH-risk steps still ask first.

``analyze_file_static`` is the Malware Analyst's eyes: it reads a suspicious file and reports
hashes, type, strings and indicators. It NEVER executes, unpacks-by-running or launches the
sample — static inspection only.
"""
from __future__ import annotations

import hashlib
import math
import re
import struct
from pathlib import Path

from .context import ToolContext, ToolError
from .registry import Risk, tool


def _hermes(ctx: ToolContext):
    h = getattr(ctx, "hermes", None)
    if h is None:
        raise ToolError("the HERMES agent team is not available in this build")
    return h


@tool("List the HERMES cybersecurity specialist agents you can delegate to, and what each does.",
      group="security")
def list_agents(ctx: ToolContext) -> str:
    h = _hermes(ctx)
    lines = ["HERMES specialist agents (delegate with ask_agent, or let `hermes` auto-route):"]
    for role in h.roster():
        lines.append(f"- {role.key}: {role.name} — {role.summary}")
    return "\n".join(lines)


@tool("Delegate a task to a specific HERMES specialist agent (see list_agents for names). "
      "Use for focused security work: the agent uses its own scoped tools and reports back.",
      risk=Risk.LOW, taints=True, group="security",
      params={"agent": "agent key or name, e.g. 'pentest', 'malware', 'threatintel'",
              "task": "what the specialist should do"},
      describe=lambda a: f"Ask the HERMES {a.get('agent','?')} agent to: {a.get('task','')[:200]}")
def ask_agent(ctx: ToolContext, agent: str, task: str) -> str:
    return _hermes(ctx).ask(agent, task)


@tool("Hand a security request to HERMES, which routes it to the right specialist agent "
      "automatically. Use when the user asks HERMES to handle something and you are unsure "
      "which specialist fits.", risk=Risk.LOW, taints=True, group="security",
      params={"task": "the security task or question to handle"},
      describe=lambda a: f"Let HERMES route and handle: {a.get('task','')[:200]}")
def hermes(ctx: ToolContext, task: str) -> str:
    return _hermes(ctx).dispatch(task)


@tool("Delegate a sub-task to another HERMES specialist agent when it is outside your "
      "expertise. Only use this from within a specialist role.", risk=Risk.LOW, taints=True,
      group="security",
      params={"agent": "agent key or name to delegate to", "task": "the sub-task"},
      describe=lambda a: f"Delegate to HERMES {a.get('agent','?')}: {a.get('task','')[:200]}")
def delegate_to(ctx: ToolContext, agent: str, task: str) -> str:
    return _hermes(ctx).ask(agent, task)


# --------------------------------------------------------------- static malware triage
_MAX_SAMPLE = 64 * 1024 * 1024          # 64 MB: enough for triage, bounded for memory
_MIN_STR = 5                            # shortest string to keep
_SUSPICIOUS_API = (
    "VirtualAlloc", "VirtualAllocEx", "VirtualProtect", "WriteProcessMemory", "ReadProcessMemory",
    "CreateRemoteThread", "CreateProcess", "ShellExecute", "WinExec", "LoadLibrary",
    "GetProcAddress", "SetWindowsHookEx", "OpenProcess", "NtUnmapViewOfSection",
    "CryptEncrypt", "CryptDecrypt", "InternetOpen", "URLDownloadToFile", "WSASocket",
    "RegSetValue", "RegCreateKey", "GetAsyncKeyState", "IsDebuggerPresent",
    "CreateToolhelp32Snapshot", "AdjustTokenPrivileges", "CreateMutex",
)
_SUSPICIOUS_STR = (
    "powershell", "-enc", "-encodedcommand", "cmd.exe", "rundll32", "regsvr32", "mshta",
    "wscript", "cscript", "schtasks", "bitsadmin", "certutil", "vssadmin", "bcdedit",
    "\\currentversion\\run", "frombase64string", "downloadstring", "invoke-expression",
    "iex(", "bypass", "hidden", "-nop", "-w hidden", "/c ", "base64", "wannacry", "ransom",
    ".onion", "bitcoin", "cmd /c", "net user", "net localgroup",
)
_URL_RE = re.compile(rb"(?:https?|ftp)://[\w./%?=&#:+~-]{4,200}")
_IPV4_RE = re.compile(rb"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_WIN_PATH_RE = re.compile(rb"[A-Za-z]:\\\\?[\w\\ .$-]{3,120}")


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return round(-sum((c / n) * math.log2(c / n) for c in counts if c), 2)


def _ascii_strings(data: bytes, minlen: int):
    cur, out = bytearray(), []
    for b in data:
        if 32 <= b < 127:
            cur.append(b)
        else:
            if len(cur) >= minlen:
                out.append(cur.decode("ascii", "ignore"))
            cur = bytearray()
    if len(cur) >= minlen:
        out.append(cur.decode("ascii", "ignore"))
    return out


def _utf16_strings(data: bytes, minlen: int):
    out, cur = [], bytearray()
    for i in range(0, len(data) - 1, 2):
        lo, hi = data[i], data[i + 1]
        if hi == 0 and 32 <= lo < 127:
            cur.append(lo)
        else:
            if len(cur) >= minlen:
                out.append(cur.decode("ascii", "ignore"))
            cur = bytearray()
    if len(cur) >= minlen:
        out.append(cur.decode("ascii", "ignore"))
    return out


def _filetype(data: bytes) -> str:
    sigs = [
        (b"MZ", "PE/DOS executable (Windows .exe/.dll)"),
        (b"\x7fELF", "ELF executable (Linux/Unix)"),
        (b"\xca\xfe\xba\xbe", "Mach-O fat binary (macOS)"),
        (b"\xcf\xfa\xed\xfe", "Mach-O binary (macOS)"),
        (b"PK\x03\x04", "ZIP / Office Open XML / JAR / APK"),
        (b"Rar!", "RAR archive"),
        (b"\x1f\x8b", "gzip archive"),
        (b"%PDF", "PDF document"),
        (b"\xd0\xcf\x11\xe0", "OLE2 / legacy Office document"),
        (b"#!", "script with shebang"),
    ]
    for sig, label in sigs:
        if data.startswith(sig):
            return label
    return "unknown / data"


def _pe_details(data: bytes) -> list[str]:
    """Best-effort PE metadata. Uses pefile if present, else a minimal header parse."""
    out: list[str] = []
    try:
        import pefile  # type: ignore
    except Exception:
        pefile = None
    if pefile is not None:
        try:
            pe = pefile.PE(data=data, fast_load=True)
            pe.parse_data_directories(directories=[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
            machine = pe.FILE_HEADER.Machine
            out.append(f"PE machine=0x{machine:04x}, "
                       f"timestamp={pe.FILE_HEADER.TimeDateStamp}, "
                       f"sections={pe.FILE_HEADER.NumberOfSections}")
            for s in pe.sections:
                name = s.Name.rstrip(b"\x00").decode("ascii", "ignore")
                out.append(f"  section {name or '(unnamed)'}: "
                           f"vsize={s.Misc_VirtualSize}, entropy={round(s.get_entropy(), 2)}")
            imports = []
            for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
                dll = entry.dll.decode("ascii", "ignore") if entry.dll else "?"
                apis = [imp.name.decode("ascii", "ignore") for imp in entry.imports
                        if imp.name]
                imports.append(f"  imports {dll}: {', '.join(apis[:12])}"
                               + (" …" if len(apis) > 12 else ""))
            out += imports[:12]
            return out
        except Exception as exc:
            out.append(f"PE parse (pefile) failed: {str(exc)[:80]}")
    # minimal fallback: e_lfanew at 0x3C -> COFF header
    try:
        if len(data) >= 0x40:
            e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
            if data[e_lfanew:e_lfanew + 4] == b"PE\x00\x00":
                machine, nsec, timestamp = struct.unpack_from("<HHI", data, e_lfanew + 4)
                out.append(f"PE machine=0x{machine:04x}, timestamp={timestamp}, sections={nsec} "
                           f"(install 'pefile' for imports/sections)")
    except Exception:
        pass
    return out


@tool("Statically analyse a suspicious file (malware triage): hashes, file type, strings and "
      "indicators of compromise. Read-only — it NEVER runs, unpacks or launches the file.",
      taints=True, group="security",
      params={"path": "path to the suspicious file"},
      describe=lambda a: f"Static-only triage of {a.get('path','?')} (no execution)")
def analyze_file_static(ctx: ToolContext, path: str) -> str:
    p: Path = ctx.paths.resolve(path)
    if not p.is_file():
        raise ToolError(f"{p} is not a file")
    size = p.stat().st_size
    if size == 0:
        raise ToolError("file is empty")
    if size > _MAX_SAMPLE:
        raise ToolError(f"file is {size} bytes; refusing to load more than {_MAX_SAMPLE} for triage")
    data = p.read_bytes()

    md5 = hashlib.md5(data).hexdigest()
    sha1 = hashlib.sha1(data).hexdigest()
    sha256 = hashlib.sha256(data).hexdigest()
    ftype = _filetype(data)
    ent = _entropy(data[: 1024 * 1024])   # entropy of first 1 MB (packing hint)

    strings = _ascii_strings(data, _MIN_STR) + _utf16_strings(data, _MIN_STR)
    seen, uniq = set(), []
    for s in strings:
        if s not in seen:
            seen.add(s)
            uniq.append(s)

    low = [s.lower() for s in uniq]
    hit_apis = sorted({a for a in _SUSPICIOUS_API if any(a.lower() in s for s in low)})
    hit_strs = sorted({k for k in _SUSPICIOUS_STR if any(k in s for s in low)})
    urls = sorted({m.decode("ascii", "ignore") for m in _URL_RE.findall(data)})[:30]
    ips = sorted({m.decode("ascii", "ignore") for m in _IPV4_RE.findall(data)})[:30]
    winpaths = sorted({m.decode("ascii", "ignore") for m in _WIN_PATH_RE.findall(data)})[:20]

    report = [
        f"STATIC analysis of {p.name} (no execution performed).",
        f"size={size} bytes  type={ftype}  entropy≈{ent} (≥7.2 suggests packed/encrypted)",
        f"md5    {md5}",
        f"sha1   {sha1}",
        f"sha256 {sha256}",
    ]
    if ftype.startswith("PE"):
        report += _pe_details(data)
    report.append(f"strings: {len(uniq)} unique (showing indicators only)")
    if hit_apis:
        report.append("suspicious APIs: " + ", ".join(hit_apis))
    if hit_strs:
        report.append("suspicious strings: " + ", ".join(hit_strs))
    if urls:
        report.append("URLs: " + ", ".join(urls))
    if ips:
        report.append("IPv4: " + ", ".join(ips))
    if winpaths:
        report.append("paths: " + ", ".join(winpaths))
    if not (hit_apis or hit_strs or urls or ips):
        report.append("no obvious IOC strings found (a packed sample may hide them; "
                      "dynamic analysis in an isolated sandbox would be the next step).")
    report.append(f"Look up any file hash on VirusTotal to check reputation. sha256={sha256}")
    return "\n".join(report)
