"""Управление мышью, клавиатурой (включая Unicode/кириллицу) и буфером обмена Windows."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import sys
import time
from pathlib import Path
from typing import Dict, List, Tuple

from .capture import MonitorInfo

# Константы SendInput
INPUT_MOUSE = 0
INPUT_KEYBOARD = 1

MOUSEEVENTF_MOVE = 0x0001
MOUSEEVENTF_LEFTDOWN = 0x0002
MOUSEEVENTF_LEFTUP = 0x0004
MOUSEEVENTF_RIGHTDOWN = 0x0008
MOUSEEVENTF_RIGHTUP = 0x0010
MOUSEEVENTF_MIDDLEDOWN = 0x0020
MOUSEEVENTF_MIDDLEUP = 0x0040
MOUSEEVENTF_WHEEL = 0x0800
MOUSEEVENTF_VIRTUALDESK = 0x4000
MOUSEEVENTF_ABSOLUTE = 0x8000

KEYEVENTF_EXTENDEDKEY = 0x0001
KEYEVENTF_KEYUP = 0x0002
KEYEVENTF_UNICODE = 0x0004

SM_XVIRTUALSCREEN = 76
SM_YVIRTUALSCREEN = 77
SM_CXVIRTUALSCREEN = 78
SM_CYVIRTUALSCREEN = 79

CF_UNICODETEXT = 13
CF_HDROP = 15
GMEM_MOVEABLE = 0x0002
GMEM_ZEROINIT = 0x0040
GHND = GMEM_MOVEABLE | GMEM_ZEROINIT


class _POINT(ctypes.Structure):
    _fields_ = [("x", wintypes.LONG), ("y", wintypes.LONG)]


class _DROPFILES(ctypes.Structure):
    _fields_ = [
        ("pFiles", wintypes.DWORD),
        ("pt", _POINT),
        ("fNC", wintypes.BOOL),
        ("fWide", wintypes.BOOL),
    ]

# Виртуальные клавиши, требующие флага KEYEVENTF_EXTENDEDKEY
_EXTENDED_VKS = {
    0x21, 0x22, 0x23, 0x24,  # PgUp, PgDn, End, Home
    0x25, 0x26, 0x27, 0x28,  # Left, Up, Right, Down
    0x2D, 0x2E,              # Insert, Delete
    0x5B, 0x5C, 0x5D,        # LWin, RWin, Apps
    0xA3, 0xA5,              # RControl, RAlt
    0x6F,                    # Divide (Numpad /)
    0x90,                    # NumLock
}

# Базовые VK-коды для комбинаций
VK_SHIFT = 0x10
VK_CONTROL = 0x11
VK_MENU = 0x12
VK_TAB = 0x09
VK_ESCAPE = 0x1B
VK_LWIN = 0x5B
VK_C = 0x43
VK_D = 0x44
VK_V = 0x56

# 64-битно-безопасные структуры Windows INPUT (sizeof(INPUT) == 40 на x64)
ULONG_PTR = ctypes.c_size_t


class MOUSEINPUT(ctypes.Structure):
    _fields_ = [
        ("dx", wintypes.LONG),
        ("dy", wintypes.LONG),
        ("mouseData", wintypes.DWORD),
        ("dwFlags", wintypes.DWORD),
        ("time", wintypes.DWORD),
        ("dwExtraInfo", ULONG_PTR),
    ]


class KEYBDINPUT(ctypes.Structure):
    _fields_ = [
        ("wVk", wintypes.WORD),
        ("wScan", wintypes.WORD),
        ("dwFlags", wintypes.DWORD),
        ("time", wintypes.DWORD),
        ("dwExtraInfo", ULONG_PTR),
    ]


class HARDWAREINPUT(ctypes.Structure):
    _fields_ = [
        ("uMsg", wintypes.DWORD),
        ("wParamL", wintypes.WORD),
        ("wParamH", wintypes.WORD),
    ]


class _INPUT_UNION(ctypes.Union):
    _fields_ = [
        ("mi", MOUSEINPUT),
        ("ki", KEYBDINPUT),
        ("hi", HARDWAREINPUT),
    ]


class INPUT(ctypes.Structure):
    _anonymous_ = ("u",)
    _fields_ = [
        ("type", wintypes.DWORD),
        ("u", _INPUT_UNION),
    ]


_BUTTON_FLAGS: Dict[str, tuple[int, int]] = {
    "left": (MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP),
    "right": (MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP),
    "middle": (MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP),
}


class InputController:
    """Выполняет удалённые события мыши и клавиатуры через Win32 SendInput."""

    def __init__(self) -> None:
        self._user32 = ctypes.windll.user32 if sys.platform == "win32" else None
        if self._user32:
            self._user32.SendInput.argtypes = [wintypes.UINT, ctypes.POINTER(INPUT), ctypes.c_int]
            self._user32.SendInput.restype = wintypes.UINT

    def _send_inputs(self, inputs: List[INPUT]) -> None:
        if not self._user32 or not inputs:
            return
        arr = (INPUT * len(inputs))(*inputs)
        self._user32.SendInput(len(inputs), arr, ctypes.sizeof(INPUT))

    def _norm_to_abs(self, nx: float, ny: float, monitor: MonitorInfo) -> tuple[int, int]:
        nx = max(0.0, min(1.0, float(nx)))
        ny = max(0.0, min(1.0, float(ny)))
        px = monitor.left + nx * max(1, monitor.width - 1)
        py = monitor.top + ny * max(1, monitor.height - 1)

        vx = self._user32.GetSystemMetrics(SM_XVIRTUALSCREEN)
        vy = self._user32.GetSystemMetrics(SM_YVIRTUALSCREEN)
        vw = max(1, self._user32.GetSystemMetrics(SM_CXVIRTUALSCREEN))
        vh = max(1, self._user32.GetSystemMetrics(SM_CYVIRTUALSCREEN))

        ax = int(round((px - vx) * 65535 / max(1, vw - 1)))
        ay = int(round((py - vy) * 65535 / max(1, vh - 1)))
        ax = max(0, min(65535, ax))
        ay = max(0, min(65535, ay))
        return ax, ay

    def handle_mouse(self, event: dict, monitor: MonitorInfo) -> None:
        if not self._user32:
            return
        action = event.get("action", "")
        nx = event.get("x", 0.0)
        ny = event.get("y", 0.0)
        ax, ay = self._norm_to_abs(nx, ny, monitor)
        base_move = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK

        if action == "move":
            inp = INPUT(type=INPUT_MOUSE)
            inp.mi = MOUSEINPUT(ax, ay, 0, base_move, 0, 0)
            self._send_inputs([inp])
        elif action in ("down", "up"):
            btn = event.get("button", "left")
            pair = _BUTTON_FLAGS.get(btn)
            if not pair:
                return
            flag = pair[0] if action == "down" else pair[1]
            inp_move = INPUT(type=INPUT_MOUSE)
            inp_move.mi = MOUSEINPUT(ax, ay, 0, base_move, 0, 0)
            inp_btn = INPUT(type=INPUT_MOUSE)
            inp_btn.mi = MOUSEINPUT(ax, ay, 0, base_move | flag, 0, 0)
            self._send_inputs([inp_move, inp_btn])
        elif action == "wheel":
            delta = int(event.get("delta", 0))
            wheel_units = max(-10, min(10, delta)) * 120
            if wheel_units == 0:
                return
            inp_move = INPUT(type=INPUT_MOUSE)
            inp_move.mi = MOUSEINPUT(ax, ay, 0, base_move, 0, 0)
            inp_wheel = INPUT(type=INPUT_MOUSE)
            inp_wheel.mi = MOUSEINPUT(ax, ay, wheel_units & 0xFFFFFFFF, MOUSEEVENTF_WHEEL, 0, 0)
            self._send_inputs([inp_move, inp_wheel])

    def _make_vk_input(self, vk: int, up: bool = False) -> INPUT:
        flags = KEYEVENTF_KEYUP if up else 0
        if vk in _EXTENDED_VKS:
            flags |= KEYEVENTF_EXTENDEDKEY
        scan = self._user32.MapVirtualKeyW(vk, 0) if self._user32 else 0
        inp = INPUT(type=INPUT_KEYBOARD)
        inp.ki = KEYBDINPUT(wVk=vk, wScan=scan, dwFlags=flags, time=0, dwExtraInfo=0)
        return inp

    def _send_unicode_text(self, text: str) -> None:
        inputs: List[INPUT] = []
        for ch in text:
            code = ord(ch)
            if code > 0xFFFF:
                # UTF-16 surrogate pair
                encoded = ch.encode("utf-16-le")
                units = [int.from_bytes(encoded[i : i + 2], "little") for i in range(0, len(encoded), 2)]
            else:
                units = [code]
            for u in units:
                down = INPUT(type=INPUT_KEYBOARD)
                down.ki = KEYBDINPUT(wVk=0, wScan=u, dwFlags=KEYEVENTF_UNICODE, time=0, dwExtraInfo=0)
                up = INPUT(type=INPUT_KEYBOARD)
                up.ki = KEYBDINPUT(
                    wVk=0, wScan=u, dwFlags=KEYEVENTF_UNICODE | KEYEVENTF_KEYUP, time=0, dwExtraInfo=0
                )
                inputs.extend((down, up))
        self._send_inputs(inputs)

    def _send_combo(self, name: str) -> None:
        combos: Dict[str, List[int]] = {
            "win": [VK_LWIN],
            "alt_tab": [VK_MENU, VK_TAB],
            "task_mgr": [VK_CONTROL, VK_SHIFT, VK_ESCAPE],
            "show_desktop": [VK_LWIN, VK_D],
            "copy": [VK_CONTROL, VK_C],
            "paste": [VK_CONTROL, VK_V],
        }
        vks = combos.get(name)
        if not vks:
            return
        inputs = [self._make_vk_input(vk, up=False) for vk in vks]
        inputs.extend(self._make_vk_input(vk, up=True) for vk in reversed(vks))
        self._send_inputs(inputs)

    def handle_key(self, event: dict) -> None:
        if not self._user32:
            return
        action = event.get("action", "")
        if action == "unicode":
            text = str(event.get("text") or "")
            if text:
                self._send_unicode_text(text)
        elif action in ("down", "up"):
            vk = int(event.get("vk") or 0)
            if 1 <= vk <= 254:
                self._send_inputs([self._make_vk_input(vk, up=(action == "up"))])
        elif action == "combo":
            self._send_combo(str(event.get("name") or ""))


# ---------------------------------------------------------------------------
# Буфер обмена Windows (CF_UNICODETEXT)
# ---------------------------------------------------------------------------

def get_clipboard_text() -> str:
    """Читает текст из буфера обмена Windows."""
    if sys.platform != "win32":
        return ""
    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32
    kernel32.GlobalLock.argtypes = [wintypes.HGLOBAL]
    kernel32.GlobalLock.restype = ctypes.c_void_p
    kernel32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
    user32.GetClipboardData.argtypes = [wintypes.UINT]
    user32.GetClipboardData.restype = wintypes.HANDLE

    opened = False
    for _ in range(5):
        if user32.OpenClipboard(None):
            opened = True
            break
        time.sleep(0.02)
    if not opened:
        return ""
    try:
        if not user32.IsClipboardFormatAvailable(CF_UNICODETEXT):
            return ""
        handle = user32.GetClipboardData(CF_UNICODETEXT)
        if not handle:
            return ""
        ptr = kernel32.GlobalLock(handle)
        if not ptr:
            return ""
        try:
            return ctypes.wstring_at(ptr)
        finally:
            kernel32.GlobalUnlock(handle)
    except Exception:
        return ""
    finally:
        user32.CloseClipboard()


def set_clipboard_text(text: str) -> bool:
    """Записывает текст в буфер обмена Windows."""
    if sys.platform != "win32":
        return False
    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32
    kernel32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
    kernel32.GlobalAlloc.restype = wintypes.HGLOBAL
    kernel32.GlobalLock.argtypes = [wintypes.HGLOBAL]
    kernel32.GlobalLock.restype = ctypes.c_void_p
    kernel32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
    kernel32.GlobalFree.argtypes = [wintypes.HGLOBAL]
    user32.SetClipboardData.argtypes = [wintypes.UINT, wintypes.HANDLE]
    user32.SetClipboardData.restype = wintypes.HANDLE

    opened = False
    for _ in range(5):
        if user32.OpenClipboard(None):
            opened = True
            break
        time.sleep(0.02)
    if not opened:
        return False
    try:
        user32.EmptyClipboard()
        data = (text or "").encode("utf-16-le") + b"\x00\x00"
        hmem = kernel32.GlobalAlloc(GMEM_MOVEABLE, len(data))
        if not hmem:
            return False
        ptr = kernel32.GlobalLock(hmem)
        if not ptr:
            kernel32.GlobalFree(hmem)
            return False
        try:
            ctypes.memmove(ptr, data, len(data))
        finally:
            kernel32.GlobalUnlock(hmem)
        if not user32.SetClipboardData(CF_UNICODETEXT, hmem):
            kernel32.GlobalFree(hmem)
            return False
        return True
    except Exception:
        return False
    finally:
        user32.CloseClipboard()


# ---------------------------------------------------------------------------
# Буфер обмена Windows: файлы (CF_HDROP)
# ---------------------------------------------------------------------------

def get_clipboard_files() -> List[str]:
    """Читает список путей к файлам/папкам из буфера обмена Windows (CF_HDROP)."""
    if sys.platform != "win32":
        return []
    user32 = ctypes.windll.user32
    shell32 = ctypes.windll.shell32
    user32.GetClipboardData.argtypes = [wintypes.UINT]
    user32.GetClipboardData.restype = wintypes.HANDLE
    shell32.DragQueryFileW.argtypes = [wintypes.HANDLE, wintypes.UINT, wintypes.LPWSTR, wintypes.UINT]
    shell32.DragQueryFileW.restype = wintypes.UINT

    opened = False
    for _ in range(5):
        if user32.OpenClipboard(None):
            opened = True
            break
        time.sleep(0.02)
    if not opened:
        return []
    try:
        if not user32.IsClipboardFormatAvailable(CF_HDROP):
            return []
        hdrop = user32.GetClipboardData(CF_HDROP)
        if not hdrop:
            return []
        count = int(shell32.DragQueryFileW(hdrop, 0xFFFFFFFF, None, 0))
        paths: List[str] = []
        for idx in range(count):
            needed = int(shell32.DragQueryFileW(hdrop, idx, None, 0))
            if needed <= 0:
                continue
            buf = ctypes.create_unicode_buffer(needed + 2)
            copied = int(shell32.DragQueryFileW(hdrop, idx, buf, needed + 2))
            if copied > 0:
                candidate = buf.value
                try:
                    if Path(candidate).exists():
                        paths.append(candidate)
                except OSError:
                    pass
        return paths
    except Exception:
        return []
    finally:
        user32.CloseClipboard()


def set_clipboard_files(paths: List[str]) -> bool:
    """Помещает список локальных файлов/папок в буфер обмена Windows (CF_HDROP)."""
    if sys.platform != "win32":
        return False
    norm: List[str] = []
    for p in paths or []:
        s = str(p or "").strip()
        if not s:
            continue
        try:
            resolved = str(Path(s).resolve())
            if Path(resolved).exists():
                norm.append(resolved)
        except OSError:
            continue
    if not norm:
        return False

    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32
    kernel32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
    kernel32.GlobalAlloc.restype = wintypes.HGLOBAL
    kernel32.GlobalLock.argtypes = [wintypes.HGLOBAL]
    kernel32.GlobalLock.restype = ctypes.c_void_p
    kernel32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
    kernel32.GlobalFree.argtypes = [wintypes.HGLOBAL]
    user32.SetClipboardData.argtypes = [wintypes.UINT, wintypes.HANDLE]
    user32.SetClipboardData.restype = wintypes.HANDLE

    header = _DROPFILES(ctypes.sizeof(_DROPFILES), _POINT(0, 0), 0, 1)
    file_bytes = ("\0".join(norm)).encode("utf-16-le") + b"\x00\x00\x00\x00"
    blob = bytes(header) + file_bytes

    opened = False
    for _ in range(5):
        if user32.OpenClipboard(None):
            opened = True
            break
        time.sleep(0.02)
    if not opened:
        return False
    try:
        user32.EmptyClipboard()
        hmem = kernel32.GlobalAlloc(GHND, len(blob))
        if not hmem:
            return False
        ptr = kernel32.GlobalLock(hmem)
        if not ptr:
            kernel32.GlobalFree(hmem)
            return False
        try:
            ctypes.memmove(ptr, blob, len(blob))
        finally:
            kernel32.GlobalUnlock(hmem)
        if not user32.SetClipboardData(CF_HDROP, hmem):
            kernel32.GlobalFree(hmem)
            return False
        return True
    except Exception:
        return False
    finally:
        user32.CloseClipboard()


def get_clipboard_payload() -> Tuple[str, object]:
    """Возвращает ('files', [paths]) | ('text', str) | ('empty', '')."""
    files = get_clipboard_files()
    if files:
        return "files", files
    text = get_clipboard_text()
    if text:
        return "text", text
    return "empty", ""
