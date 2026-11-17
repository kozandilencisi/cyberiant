"""Linux/macOS fallbacks so CYBERIANT and its test-suite run off Windows.

Desktop control here is best-effort (xdg-open, wmctrl, xdotool, pactl when present).
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path


def _run(args: list[str], timeout: float = 15, input_text: str | None = None) -> str:
    proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout, input=input_text)
    if proc.returncode != 0:
        raise OSError(proc.stderr.strip() or f"{args[0]} failed")
    return proc.stdout


def known_folder(name: str) -> Path | None:
    if shutil.which("xdg-user-dir"):
        try:
            out = _run(["xdg-user-dir", name.upper()]).strip()
            if out:
                return Path(out)
        except (OSError, subprocess.SubprocessError):
            pass
    return Path.home() / name


def list_apps(refresh: bool = False) -> list[dict]:
    apps: dict[str, dict] = {}
    for d in (Path("/usr/share/applications"), Path.home() / ".local/share/applications"):
        for f in d.glob("*.desktop") if d.is_dir() else []:
            name = None
            for line in f.read_text(errors="ignore").splitlines():
                if line.startswith("Name="):
                    name = line[5:].strip()
                    break
            if name:
                apps[name] = {"name": name, "id": f.stem}
    return list(apps.values())


def launch_app(app: dict) -> None:
    opener = shutil.which("gtk-launch") or shutil.which("xdg-open")
    if not opener:
        raise OSError("no application launcher available")
    subprocess.Popen([opener, app["id"]], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def start_file(target: str) -> None:
    opener = "open" if sys.platform == "darwin" else shutil.which("xdg-open")
    if not opener:
        raise OSError("xdg-open is not installed")
    subprocess.Popen([opener, target], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def press_keys(keys: list[str]) -> None:
    if not shutil.which("xdotool"):
        raise OSError("keyboard control needs xdotool on Linux")
    _run(["xdotool", "key", "+".join(keys)])


def type_text(text: str) -> None:
    if not shutil.which("xdotool"):
        raise OSError("keyboard control needs xdotool on Linux")
    _run(["xdotool", "type", "--", text])


def media_key(action: str) -> None:
    mapping = {"media_play_pause": "play-pause", "media_next": "next",
               "media_prev": "previous", "media_stop": "stop"}
    if action in mapping and shutil.which("playerctl"):
        _run(["playerctl", mapping[action]])
        return
    raise OSError("media keys need playerctl on Linux")


def get_volume() -> int:
    if shutil.which("pactl"):
        out = _run(["pactl", "get-sink-volume", "@DEFAULT_SINK@"])
        for token in out.split():
            if token.endswith("%"):
                return int(token[:-1])
    raise OSError("volume control needs pactl on Linux")


def set_volume(percent: int) -> int:
    if not shutil.which("pactl"):
        raise OSError("volume control needs pactl on Linux")
    _run(["pactl", "set-sink-volume", "@DEFAULT_SINK@", f"{percent}%"])
    return percent


def set_mute(mute: bool) -> None:
    if not shutil.which("pactl"):
        raise OSError("volume control needs pactl on Linux")
    _run(["pactl", "set-sink-mute", "@DEFAULT_SINK@", "1" if mute else "0"])


def list_windows() -> list[dict]:
    if not shutil.which("wmctrl"):
        return []
    out = []
    for line in _run(["wmctrl", "-lp"]).splitlines():
        parts = line.split(None, 4)
        if len(parts) == 5:
            out.append({"hwnd": int(parts[0], 16), "title": parts[4], "process": "?",
                        "pid": int(parts[2])})
    return out


def focus_window(hwnd: int) -> bool:
    if shutil.which("wmctrl"):
        _run(["wmctrl", "-ia", hex(hwnd)])
        return True
    return False


def foreground_window_title() -> str:
    if shutil.which("xdotool"):
        try:
            return _run(["xdotool", "getactivewindow", "getwindowname"]).strip()
        except OSError:
            pass
    return ""


def lock() -> None:
    for cmd in (["loginctl", "lock-session"], ["xdg-screensaver", "lock"]):
        if shutil.which(cmd[0]):
            _run(cmd)
            return
    raise OSError("no screen locker found")


def power(action: str, delay: int = 30) -> str:
    raise OSError("power actions are only implemented for Windows")


def clipboard_get() -> str:
    for cmd in (["wl-paste", "-n"], ["xclip", "-selection", "clipboard", "-o"], ["pbpaste"]):
        if shutil.which(cmd[0]):
            return _run(cmd)
    raise OSError("no clipboard tool (wl-clipboard/xclip) found")


def clipboard_set(text: str) -> None:
    for cmd in (["wl-copy"], ["xclip", "-selection", "clipboard"], ["pbcopy"]):
        if shutil.which(cmd[0]):
            _run(cmd, input_text=text)
            return
    raise OSError("no clipboard tool (wl-clipboard/xclip) found")


def screenshot(path: Path, max_width: int = 0) -> Path:
    for cmd in (["gnome-screenshot", "-f", str(path)], ["scrot", str(path)],
                ["import", "-window", "root", str(path)], ["screencapture", "-x", str(path)]):
        if shutil.which(cmd[0]):
            _run(cmd, timeout=30)
            return path
    raise OSError("no screenshot tool found")


def recycle(path: Path) -> None:
    if shutil.which("gio"):
        _run(["gio", "trash", str(path)])
        return
    trash = Path.home() / ".local/share/Trash/files"
    trash.mkdir(parents=True, exist_ok=True)
    target = trash / path.name
    n = 1
    while target.exists():
        target = trash / f"{path.stem}.{n}{path.suffix}"
        n += 1
    shutil.move(str(path), str(target))


def notify(title: str, message: str) -> None:
    if shutil.which("notify-send"):
        subprocess.Popen(["notify-send", title, message])


def gpu_info() -> list[dict]:
    if not shutil.which("nvidia-smi"):
        return []
    out = _run(["nvidia-smi", "--query-gpu=name,memory.total,memory.used,driver_version,"
                "utilization.gpu,temperature.gpu", "--format=csv,noheader,nounits"])
    gpus = []
    for line in out.strip().splitlines():
        p = [x.strip() for x in line.split(",")]
        if len(p) >= 6:
            gpus.append({"name": p[0], "vram_total_mb": int(float(p[1])),
                         "vram_used_mb": int(float(p[2])), "driver": p[3],
                         "util_percent": p[4], "temp_c": p[5]})
    return gpus


def cpu_name() -> str:
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    import platform
    return platform.processor() or "unknown"
