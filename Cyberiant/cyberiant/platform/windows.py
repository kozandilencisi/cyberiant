"""Windows automation through ctypes and built-in PowerShell (no pywin32 needed).

Verified on Windows only through ``python -m cyberiant selftest`` (see docs/TESTING.md).
"""
from __future__ import annotations

import ctypes
import json
import os
import time
import uuid
from ctypes import wintypes
from pathlib import Path

user32 = ctypes.WinDLL("user32", use_last_error=True)
shell32 = ctypes.WinDLL("shell32", use_last_error=True)
ole32 = ctypes.WinDLL("ole32", use_last_error=True)

# --------------------------------------------------------------------------
# Known folders (handles OneDrive-redirected Desktop/Documents)
# --------------------------------------------------------------------------


class GUID(ctypes.Structure):
    _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD),
                ("Data3", wintypes.WORD), ("Data4", ctypes.c_ubyte * 8)]

    @classmethod
    def from_string(cls, text: str) -> GUID:
        u = uuid.UUID(text)
        g = cls()
        g.Data1, g.Data2, g.Data3 = u.fields[0], u.fields[1], u.fields[2]
        rest = u.bytes[8:]
        for i in range(8):
            g.Data4[i] = rest[i]
        return g


_FOLDER_IDS = {
    "Desktop": "B4BFCC3A-DB2C-424C-B029-7FE99A87C641",
    "Documents": "FDD39AD0-238F-46AF-ADB4-6C85480369C7",
    "Downloads": "374DE290-123F-4565-9164-39C4925E467B",
    "Music": "4BD8D571-6D19-48D3-BE97-422220080E43",
    "Pictures": "33E28130-4E1E-4676-835A-98395C3BC3BB",
    "Videos": "18989B1D-99B5-455B-841C-AB7C74E4DDFC",
}


def known_folder(name: str) -> Path | None:
    folder_id = _FOLDER_IDS.get(name)
    if not folder_id:
        return None
    ptr = ctypes.c_wchar_p()
    guid = GUID.from_string(folder_id)
    hr = shell32.SHGetKnownFolderPath(ctypes.byref(guid), 0, None, ctypes.byref(ptr))
    if hr != 0:
        return None
    try:
        return Path(ptr.value)
    finally:
        ole32.CoTaskMemFree(ptr)


# --------------------------------------------------------------------------
# Applications
# --------------------------------------------------------------------------
_APP_CACHE: dict = {"ts": 0.0, "apps": []}


def list_apps(refresh: bool = False) -> list[dict]:
    """Start-menu apps (Win32 and Store) as [{name, id}] via Get-StartApps."""
    from . import powershell
    if not refresh and _APP_CACHE["apps"] and time.time() - _APP_CACHE["ts"] < 600:
        return _APP_CACHE["apps"]
    proc = powershell("Get-StartApps | Select-Object Name, AppID | ConvertTo-Json -Compress",
                      timeout=30)
    apps = []
    if proc.returncode == 0 and proc.stdout.strip():
        data = json.loads(proc.stdout)
        if isinstance(data, dict):
            data = [data]
        apps = [{"name": a["Name"], "id": a["AppID"]} for a in data if a.get("Name")]
    _APP_CACHE.update(ts=time.time(), apps=apps)
    return apps


def launch_app(app: dict) -> None:
    from . import run_hidden
    run_hidden(["explorer.exe", f"shell:AppsFolder\\{app['id']}"], timeout=15)


def start_file(target: str) -> None:
    os.startfile(target)  # type: ignore[attr-defined]


# --------------------------------------------------------------------------
# Keyboard input
# --------------------------------------------------------------------------
KEYEVENTF_EXTENDEDKEY = 0x0001
KEYEVENTF_KEYUP = 0x0002
KEYEVENTF_UNICODE = 0x0004
INPUT_KEYBOARD = 1
ULONG_PTR = ctypes.c_size_t


class KEYBDINPUT(ctypes.Structure):
    _fields_ = [("wVk", wintypes.WORD), ("wScan", wintypes.WORD), ("dwFlags", wintypes.DWORD),
                ("time", wintypes.DWORD), ("dwExtraInfo", ULONG_PTR)]


class MOUSEINPUT(ctypes.Structure):
    _fields_ = [("dx", wintypes.LONG), ("dy", wintypes.LONG), ("mouseData", wintypes.DWORD),
                ("dwFlags", wintypes.DWORD), ("time", wintypes.DWORD), ("dwExtraInfo", ULONG_PTR)]


class HARDWAREINPUT(ctypes.Structure):
    _fields_ = [("uMsg", wintypes.DWORD), ("wParamL", wintypes.WORD), ("wParamH", wintypes.WORD)]


class _INPUTUNION(ctypes.Union):
    _fields_ = [("mi", MOUSEINPUT), ("ki", KEYBDINPUT), ("hi", HARDWAREINPUT)]


class INPUT(ctypes.Structure):
    _anonymous_ = ("u",)
    _fields_ = [("type", wintypes.DWORD), ("u", _INPUTUNION)]


user32.SendInput.argtypes = (wintypes.UINT, ctypes.POINTER(INPUT), ctypes.c_int)
user32.SendInput.restype = wintypes.UINT
user32.VkKeyScanW.argtypes = (wintypes.WCHAR,)
user32.VkKeyScanW.restype = ctypes.c_short
shell32.SHGetKnownFolderPath.argtypes = (ctypes.POINTER(GUID), wintypes.DWORD, wintypes.HANDLE,
                                         ctypes.POINTER(ctypes.c_wchar_p))
# Window handles are pointer-sized: declare them so 64-bit values are never truncated.
_HWND = wintypes.HWND
user32.GetForegroundWindow.restype = _HWND
user32.GetForegroundWindow.argtypes = ()
for _fn in ("IsWindowVisible", "IsIconic", "SetForegroundWindow", "GetWindowTextLengthW"):
    getattr(user32, _fn).argtypes = (_HWND,)
user32.GetWindowTextW.argtypes = (_HWND, wintypes.LPWSTR, ctypes.c_int)
user32.GetWindowThreadProcessId.argtypes = (_HWND, ctypes.POINTER(wintypes.DWORD))
user32.ShowWindow.argtypes = (_HWND, ctypes.c_int)
user32.keybd_event.argtypes = (wintypes.BYTE, wintypes.BYTE, wintypes.DWORD, ULONG_PTR)

VK = {
    "backspace": 0x08, "tab": 0x09, "enter": 0x0D, "return": 0x0D, "shift": 0x10,
    "ctrl": 0x11, "control": 0x11, "alt": 0x12, "pause": 0x13, "capslock": 0x14,
    "esc": 0x1B, "escape": 0x1B, "space": 0x20, "pageup": 0x21, "pagedown": 0x22,
    "end": 0x23, "home": 0x24, "left": 0x25, "up": 0x26, "right": 0x27, "down": 0x28,
    "printscreen": 0x2C, "insert": 0x2D, "delete": 0x2E, "del": 0x2E,
    "win": 0x5B, "windows": 0x5B, "lwin": 0x5B,
    "volume_mute": 0xAD, "volume_down": 0xAE, "volume_up": 0xAF,
    "media_next": 0xB0, "media_prev": 0xB1, "media_stop": 0xB2, "media_play_pause": 0xB3,
}
VK.update({f"f{i}": 0x6F + i for i in range(1, 25)})
_EXTENDED = {0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x2D, 0x2E, 0x5B,
             0xAD, 0xAE, 0xAF, 0xB0, 0xB1, 0xB2, 0xB3}


def _key_input(vk: int = 0, scan: int = 0, flags: int = 0) -> INPUT:
    inp = INPUT(type=INPUT_KEYBOARD)
    inp.ki = KEYBDINPUT(wVk=vk, wScan=scan, dwFlags=flags, time=0, dwExtraInfo=0)
    return inp


def _send(inputs: list[INPUT]) -> None:
    arr = (INPUT * len(inputs))(*inputs)
    sent = user32.SendInput(len(inputs), arr, ctypes.sizeof(INPUT))
    if sent != len(inputs):
        raise OSError(f"SendInput blocked ({ctypes.get_last_error()}); is an elevated window focused?")


def vk_for(key: str) -> int:
    k = key.strip().lower()
    if k in VK:
        return VK[k]
    if len(k) == 1:
        res = user32.VkKeyScanW(k)
        if res != -1:
            return res & 0xFF
    raise ValueError(f"unknown key '{key}'")


def tap_vk(vk: int, times: int = 1) -> None:
    flag = KEYEVENTF_EXTENDEDKEY if vk in _EXTENDED else 0
    for _ in range(times):
        _send([_key_input(vk, 0, flag), _key_input(vk, 0, flag | KEYEVENTF_KEYUP)])


def press_keys(keys: list[str]) -> None:
    codes = [vk_for(k) for k in keys]
    downs = [_key_input(c, 0, KEYEVENTF_EXTENDEDKEY if c in _EXTENDED else 0) for c in codes]
    ups = [_key_input(c, 0, (KEYEVENTF_EXTENDEDKEY if c in _EXTENDED else 0) | KEYEVENTF_KEYUP)
           for c in reversed(codes)]
    _send(downs + ups)


def type_text(text: str) -> None:
    inputs: list[INPUT] = []
    data = text.encode("utf-16-le")
    for i in range(0, len(data), 2):
        unit = int.from_bytes(data[i:i + 2], "little")
        inputs.append(_key_input(0, unit, KEYEVENTF_UNICODE))
        inputs.append(_key_input(0, unit, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP))
    for i in range(0, len(inputs), 200):
        _send(inputs[i:i + 200])
        time.sleep(0.01)


def media_key(action: str) -> None:
    tap_vk(VK[action])


# --------------------------------------------------------------------------
# Volume through the Core Audio COM API (IAudioEndpointVolume) via raw vtables
# --------------------------------------------------------------------------
CLSCTX_ALL = 23
_CLSID_MMDeviceEnumerator = "BCDE0395-E52F-467C-8E3D-C4579291692E"
_IID_IMMDeviceEnumerator = "A95664D2-9614-4F35-A746-DE8DB63617E6"
_IID_IAudioEndpointVolume = "5CDF2C82-841E-4546-9722-0CF74078229A"


def _vcall(obj: ctypes.c_void_p, index: int, restype, *argtypes):
    vtbl = ctypes.cast(obj, ctypes.POINTER(ctypes.POINTER(ctypes.c_void_p))).contents
    proto = ctypes.WINFUNCTYPE(restype, ctypes.c_void_p, *argtypes)
    return lambda *args: proto(vtbl[index])(obj, *args)


class _EndpointVolume:
    def __enter__(self):
        # S_OK (0) / S_FALSE (1) must be balanced by CoUninitialize; RPC_E_CHANGED_MODE
        # means another library already initialised COM on this thread: leave it alone.
        self._co_init = ole32.CoInitialize(None) in (0, 1)
        self.enum = ctypes.c_void_p()
        self.dev = ctypes.c_void_p()
        self.vol = ctypes.c_void_p()
        clsid = GUID.from_string(_CLSID_MMDeviceEnumerator)
        iid = GUID.from_string(_IID_IMMDeviceEnumerator)
        hr = ole32.CoCreateInstance(ctypes.byref(clsid), None, CLSCTX_ALL, ctypes.byref(iid),
                                    ctypes.byref(self.enum))
        if hr != 0:
            raise OSError(f"CoCreateInstance failed: {hr:#x}")
        # IMMDeviceEnumerator::GetDefaultAudioEndpoint(eRender=0, eMultimedia=1)
        hr = _vcall(self.enum, 4, ctypes.c_long, ctypes.c_int, ctypes.c_int,
                    ctypes.POINTER(ctypes.c_void_p))(0, 1, ctypes.byref(self.dev))
        if hr != 0:
            raise OSError(f"GetDefaultAudioEndpoint failed: {hr:#x}")
        iid_vol = GUID.from_string(_IID_IAudioEndpointVolume)
        # IMMDevice::Activate
        hr = _vcall(self.dev, 3, ctypes.c_long, ctypes.POINTER(GUID), ctypes.c_uint,
                    ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p))(
            ctypes.byref(iid_vol), CLSCTX_ALL, None, ctypes.byref(self.vol))
        if hr != 0:
            raise OSError(f"IMMDevice::Activate failed: {hr:#x}")
        return self

    def get(self) -> float:
        level = ctypes.c_float()
        _vcall(self.vol, 9, ctypes.c_long, ctypes.POINTER(ctypes.c_float))(ctypes.byref(level))
        return level.value

    def set(self, value: float) -> None:
        hr = _vcall(self.vol, 7, ctypes.c_long, ctypes.c_float, ctypes.c_void_p)(
            ctypes.c_float(max(0.0, min(1.0, value))), None)
        if hr != 0:
            raise OSError(f"SetMasterVolumeLevelScalar failed: {hr:#x}")

    def set_mute(self, mute: bool) -> None:
        _vcall(self.vol, 14, ctypes.c_long, wintypes.BOOL, ctypes.c_void_p)(bool(mute), None)

    def is_muted(self) -> bool:
        m = wintypes.BOOL()
        _vcall(self.vol, 15, ctypes.c_long, ctypes.POINTER(wintypes.BOOL))(ctypes.byref(m))
        return bool(m.value)

    def __exit__(self, *exc):
        for obj in (self.vol, self.dev, self.enum):
            if obj and obj.value:
                _vcall(obj, 2, ctypes.c_ulong)()  # Release
        if self._co_init:
            ole32.CoUninitialize()


def get_volume() -> int:
    with _EndpointVolume() as ep:
        return round(ep.get() * 100)


def set_volume(percent: int) -> int:
    try:
        with _EndpointVolume() as ep:
            ep.set(percent / 100)
            if percent > 0 and ep.is_muted():
                ep.set_mute(False)
            return round(ep.get() * 100)
    except OSError:
        # Fallback: each volume key press moves 2%.
        tap_vk(VK["volume_down"], 50)
        tap_vk(VK["volume_up"], max(0, min(100, percent)) // 2)
        return percent


def set_mute(mute: bool) -> None:
    try:
        with _EndpointVolume() as ep:
            ep.set_mute(mute)
    except OSError:
        tap_vk(VK["volume_mute"])


# --------------------------------------------------------------------------
# Windows
# --------------------------------------------------------------------------
EnumWindowsProc = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)


def list_windows() -> list[dict]:
    import psutil
    out: list[dict] = []

    def callback(hwnd, _):
        if not user32.IsWindowVisible(hwnd):
            return True
        length = user32.GetWindowTextLengthW(hwnd)
        if length == 0:
            return True
        buf = ctypes.create_unicode_buffer(length + 1)
        user32.GetWindowTextW(hwnd, buf, length + 1)
        pid = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        try:
            proc = psutil.Process(pid.value).name()
        except Exception:
            proc = "?"
        out.append({"hwnd": int(hwnd), "title": buf.value, "process": proc, "pid": pid.value})
        return True

    user32.EnumWindows(EnumWindowsProc(callback), 0)
    return out


def focus_window(hwnd: int) -> bool:
    SW_RESTORE = 9
    if user32.IsIconic(hwnd):
        user32.ShowWindow(hwnd, SW_RESTORE)
    # Tapping Alt lets a background process take the foreground.
    user32.keybd_event(VK["alt"], 0, 0, 0)
    user32.keybd_event(VK["alt"], 0, KEYEVENTF_KEYUP, 0)
    return bool(user32.SetForegroundWindow(hwnd))


def foreground_window_title() -> str:
    hwnd = user32.GetForegroundWindow()
    length = user32.GetWindowTextLengthW(hwnd)
    buf = ctypes.create_unicode_buffer(length + 1)
    user32.GetWindowTextW(hwnd, buf, length + 1)
    return buf.value


# --------------------------------------------------------------------------
# Session / power / clipboard / screenshot
# --------------------------------------------------------------------------

def lock() -> None:
    if not user32.LockWorkStation():
        raise OSError("LockWorkStation failed")


def power(action: str, delay: int = 30) -> str:
    from . import run_hidden
    if action == "sleep":
        # SetSuspendState(hibernate=False, force=False, wakeup=False)
        ctypes.WinDLL("powrprof").SetSuspendState(False, False, False)
        return "sleeping"
    if action == "cancel":
        run_hidden(["shutdown", "/a"])
        return "cancelled pending shutdown"
    flag = {"shutdown": "/s", "restart": "/r"}[action]
    run_hidden(["shutdown", flag, "/t", str(max(0, int(delay)))])
    return f"{action} in {delay}s (say 'cancel shutdown' to abort)"


def clipboard_get() -> str:
    from . import powershell
    proc = powershell("[Console]::OutputEncoding=[Text.Encoding]::UTF8; Get-Clipboard -Raw")
    return proc.stdout.rstrip("\r\n")


def clipboard_set(text: str) -> None:
    from . import powershell
    script = ("[Console]::InputEncoding=[Text.Encoding]::UTF8; "
              "$t=[Console]::In.ReadToEnd(); Set-Clipboard -Value $t")
    proc = powershell(script, input_text=text)
    if proc.returncode != 0:
        raise OSError(proc.stderr.strip() or "Set-Clipboard failed")


_SCREENSHOT_PS = r"""
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
Add-Type -Namespace J -Name Dpi -MemberDefinition '[DllImport("user32.dll")] public static extern bool SetProcessDPIAware();'
[void][J.Dpi]::SetProcessDPIAware()
$b = [System.Windows.Forms.SystemInformation]::VirtualScreen
$bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.CopyFromScreen($b.Left, $b.Top, 0, 0, $bmp.Size)
$max = [int]$env:CYBERIANT_SHOT_MAX
if ($max -gt 0 -and $bmp.Width -gt $max) {
  $h = [int]($bmp.Height * $max / $bmp.Width)
  $small = New-Object System.Drawing.Bitmap $bmp, $max, $h
  $bmp.Dispose(); $bmp = $small
}
$bmp.Save($env:CYBERIANT_SHOT_PATH, [System.Drawing.Imaging.ImageFormat]::Png)
"""


def screenshot(path: Path, max_width: int = 0) -> Path:
    from . import powershell
    proc = powershell(_SCREENSHOT_PS, timeout=30,
                      env={"CYBERIANT_SHOT_PATH": str(path), "CYBERIANT_SHOT_MAX": str(int(max_width))})
    if proc.returncode != 0 or not path.exists():
        raise OSError(proc.stderr.strip() or "screenshot failed")
    return path


# --------------------------------------------------------------------------
# Recycle bin
# --------------------------------------------------------------------------
class SHFILEOPSTRUCTW(ctypes.Structure):
    _fields_ = [("hwnd", wintypes.HWND), ("wFunc", wintypes.UINT),
                ("pFrom", wintypes.LPCWSTR), ("pTo", wintypes.LPCWSTR),
                ("fFlags", ctypes.c_ushort), ("fAnyOperationsAborted", wintypes.BOOL),
                ("hNameMappings", ctypes.c_void_p), ("lpszProgressTitle", wintypes.LPCWSTR)]


def recycle(path: Path) -> None:
    FO_DELETE, FOF_SILENT, FOF_NOCONFIRMATION, FOF_ALLOWUNDO, FOF_NOERRORUI = 3, 4, 16, 64, 1024
    op = SHFILEOPSTRUCTW()
    op.wFunc = FO_DELETE
    op.pFrom = str(path) + "\0"  # ctypes adds the second terminator
    op.fFlags = FOF_SILENT | FOF_NOCONFIRMATION | FOF_ALLOWUNDO | FOF_NOERRORUI
    rc = shell32.SHFileOperationW(ctypes.byref(op))
    if rc != 0 or op.fAnyOperationsAborted:
        raise OSError(f"could not move {path} to the Recycle Bin (code {rc})")


def notify(title: str, message: str) -> None:
    """Balloon notification. Title/message travel via environment variables, never as
    script text, so reminder content cannot inject PowerShell."""
    import shutil
    import subprocess
    script = (
        "Add-Type -AssemblyName System.Windows.Forms; "
        "$n=New-Object System.Windows.Forms.NotifyIcon; "
        "$n.Icon=[System.Drawing.SystemIcons]::Information; $n.Visible=$true; "
        "$n.ShowBalloonTip(8000, $env:CYBERIANT_NOTIFY_TITLE, $env:CYBERIANT_NOTIFY_TEXT, 'Info'); "
        "Start-Sleep -Seconds 9; $n.Dispose()"
    )
    exe = shutil.which("powershell") or "powershell"
    env = {**os.environ, "CYBERIANT_NOTIFY_TITLE": str(title)[:63], "CYBERIANT_NOTIFY_TEXT": str(message)[:255]}
    subprocess.Popen([exe, "-NoProfile", "-WindowStyle", "Hidden", "-Command", script],
                     creationflags=0x08000000, env=env)


def gpu_info() -> list[dict]:
    import shutil

    from . import run_hidden
    exe = shutil.which("nvidia-smi")
    if not exe:
        default = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "nvidia-smi.exe"
        exe = str(default) if default.exists() else None
    if not exe:
        return []
    proc = run_hidden([exe, "--query-gpu=name,memory.total,memory.used,driver_version,"
                       "utilization.gpu,temperature.gpu", "--format=csv,noheader,nounits"])
    gpus = []
    for line in proc.stdout.strip().splitlines():
        parts = [p.strip() for p in line.split(",")]
        if len(parts) >= 6:
            gpus.append({"name": parts[0], "vram_total_mb": int(float(parts[1])),
                         "vram_used_mb": int(float(parts[2])), "driver": parts[3],
                         "util_percent": parts[4], "temp_c": parts[5]})
    return gpus


def cpu_name() -> str:
    import winreg
    try:
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                             r"HARDWARE\DESCRIPTION\System\CentralProcessor\0")
        return winreg.QueryValueEx(key, "ProcessorNameString")[0].strip()
    except OSError:
        import platform
        return platform.processor()
