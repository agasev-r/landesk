"""Захват экрана Windows (GDI BitBlt + курсор + мультимонитор) и tile-diff кодирование."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import io
import struct
import sys
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from PIL import Image

from .network import MsgType

# Константы Win32 GDI / User32
SRCCOPY = 0x00CC0020
CAPTUREBLT = 0x40000000
DIB_RGB_COLORS = 0
BI_RGB = 0
CURSOR_SHOWING = 0x00000001
DI_NORMAL = 0x0003
MONITORINFOF_PRIMARY = 0x00000001

SM_XVIRTUALSCREEN = 76
SM_YVIRTUALSCREEN = 77
SM_CXVIRTUALSCREEN = 78
SM_CYVIRTUALSCREEN = 79


def enable_dpi_awareness() -> None:
    """Включает Per-Monitor DPI Awareness для чёткого захвата и точного ввода."""
    if sys.platform != "win32":
        return
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)  # PROCESS_PER_MONITOR_DPI_AWARE
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


@dataclass
class MonitorInfo:
    index: int
    name: str
    left: int
    top: int
    width: int
    height: int
    is_primary: bool = False

    def to_dict(self) -> dict:
        return {
            "index": self.index,
            "name": self.name,
            "left": self.left,
            "top": self.top,
            "width": self.width,
            "height": self.height,
            "is_primary": self.is_primary,
        }


# ---------------------------------------------------------------------------
# Win32 структуры
# ---------------------------------------------------------------------------

class _BITMAPINFOHEADER(ctypes.Structure):
    _fields_ = [
        ("biSize", wintypes.DWORD),
        ("biWidth", wintypes.LONG),
        ("biHeight", wintypes.LONG),
        ("biPlanes", wintypes.WORD),
        ("biBitCount", wintypes.WORD),
        ("biCompression", wintypes.DWORD),
        ("biSizeImage", wintypes.DWORD),
        ("biXPelsPerMeter", wintypes.LONG),
        ("biYPelsPerMeter", wintypes.LONG),
        ("biClrUsed", wintypes.DWORD),
        ("biClrImportant", wintypes.DWORD),
    ]


class _BITMAPINFO(ctypes.Structure):
    _fields_ = [
        ("bmiHeader", _BITMAPINFOHEADER),
        ("bmiColors", wintypes.DWORD * 3),
    ]


class _POINT(ctypes.Structure):
    _fields_ = [("x", wintypes.LONG), ("y", wintypes.LONG)]


class _CURSORINFO(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("flags", wintypes.DWORD),
        ("hCursor", wintypes.HANDLE),
        ("ptScreenPos", _POINT),
    ]


class _ICONINFO(ctypes.Structure):
    _fields_ = [
        ("fIcon", wintypes.BOOL),
        ("xHotspot", wintypes.DWORD),
        ("yHotspot", wintypes.DWORD),
        ("hbmMask", wintypes.HBITMAP),
        ("hbmColor", wintypes.HBITMAP),
    ]


class _MONITORINFOEXW(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("rcMonitor", wintypes.RECT),
        ("rcWork", wintypes.RECT),
        ("dwFlags", wintypes.DWORD),
        ("szDevice", wintypes.WCHAR * 32),
    ]


_MONITORENUMPROC = ctypes.WINFUNCTYPE(
    wintypes.BOOL,
    wintypes.HMONITOR,
    wintypes.HDC,
    ctypes.POINTER(wintypes.RECT),
    wintypes.LPARAM,
)


def list_monitors() -> List[MonitorInfo]:
    """Возвращает список мониторов системы (плюс виртуальный экран при >1 мониторе)."""
    if sys.platform != "win32":
        return [MonitorInfo(0, "Монитор 1", 0, 0, 1280, 720, True)]

    user32 = ctypes.windll.user32
    found: List[MonitorInfo] = []

    def _callback(hmon, _hdc, _lprect, _lparam):
        info = _MONITORINFOEXW()
        info.cbSize = ctypes.sizeof(_MONITORINFOEXW)
        if user32.GetMonitorInfoW(hmon, ctypes.byref(info)):
            r = info.rcMonitor
            w = r.right - r.left
            h = r.bottom - r.top
            if w > 0 and h > 0:
                is_primary = bool(info.dwFlags & MONITORINFOF_PRIMARY)
                idx = len(found)
                label = f"Монитор {idx + 1} ({w}x{h})" + (" ★" if is_primary else "")
                found.append(MonitorInfo(idx, label, r.left, r.top, w, h, is_primary))
        return True

    cb = _MONITORENUMPROC(_callback)
    user32.EnumDisplayMonitors(None, None, cb, 0)

    if not found:
        w = max(1, user32.GetSystemMetrics(0))
        h = max(1, user32.GetSystemMetrics(1))
        found.append(MonitorInfo(0, f"Монитор 1 ({w}x{h})", 0, 0, w, h, True))
        return found

    if len(found) > 1:
        vx = user32.GetSystemMetrics(SM_XVIRTUALSCREEN)
        vy = user32.GetSystemMetrics(SM_YVIRTUALSCREEN)
        vw = user32.GetSystemMetrics(SM_CXVIRTUALSCREEN)
        vh = user32.GetSystemMetrics(SM_CYVIRTUALSCREEN)
        if vw > 0 and vh > 0:
            found.append(
                MonitorInfo(len(found), f"Все мониторы ({vw}x{vh})", vx, vy, vw, vh, False)
            )
    return found


class ScreenCapturer:
    """Быстрый GDI-захват экрана с переиспользованием DIBSection и отрисовкой курсора."""

    def __init__(self) -> None:
        self._user32 = ctypes.windll.user32
        self._gdi32 = ctypes.windll.gdi32
        self._screen_dc: Optional[int] = None
        self._mem_dc: Optional[int] = None
        self._bitmap: Optional[int] = None
        self._old_bitmap: Optional[int] = None
        self._bits_ptr = ctypes.c_void_p()
        self._alloc_w = 0
        self._alloc_h = 0

        # Задаём типы аргументов/возврата для 64-битной безопасности
        self._gdi32.CreateDIBSection.restype = wintypes.HBITMAP
        self._gdi32.CreateDIBSection.argtypes = [
            wintypes.HDC,
            ctypes.POINTER(_BITMAPINFO),
            wintypes.UINT,
            ctypes.POINTER(ctypes.c_void_p),
            wintypes.HANDLE,
            wintypes.DWORD,
        ]
        self._gdi32.CreateCompatibleDC.restype = wintypes.HDC
        self._gdi32.CreateCompatibleDC.argtypes = [wintypes.HDC]
        self._gdi32.SelectObject.restype = wintypes.HGDIOBJ
        self._gdi32.SelectObject.argtypes = [wintypes.HDC, wintypes.HGDIOBJ]
        self._gdi32.DeleteObject.argtypes = [wintypes.HGDIOBJ]
        self._gdi32.DeleteDC.argtypes = [wintypes.HDC]
        self._gdi32.BitBlt.restype = wintypes.BOOL
        self._gdi32.BitBlt.argtypes = [
            wintypes.HDC,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            wintypes.HDC,
            ctypes.c_int,
            ctypes.c_int,
            wintypes.DWORD,
        ]
        self._user32.GetDC.restype = wintypes.HDC
        self._user32.GetDC.argtypes = [wintypes.HWND]
        self._user32.ReleaseDC.argtypes = [wintypes.HWND, wintypes.HDC]
        self._user32.GetCursorInfo.restype = wintypes.BOOL
        self._user32.GetCursorInfo.argtypes = [ctypes.POINTER(_CURSORINFO)]
        self._user32.GetIconInfo.restype = wintypes.BOOL
        self._user32.GetIconInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(_ICONINFO)]
        self._user32.DrawIconEx.restype = wintypes.BOOL
        self._user32.DrawIconEx.argtypes = [
            wintypes.HDC,
            ctypes.c_int,
            ctypes.c_int,
            wintypes.HANDLE,
            ctypes.c_int,
            ctypes.c_int,
            wintypes.UINT,
            wintypes.HBRUSH,
            wintypes.UINT,
        ]

    def _ensure_resources(self, w: int, h: int) -> None:
        if not self._screen_dc:
            self._screen_dc = self._user32.GetDC(None)
        if not self._mem_dc:
            self._mem_dc = self._gdi32.CreateCompatibleDC(self._screen_dc)

        if self._bitmap and self._alloc_w == w and self._alloc_h == h:
            return

        if self._bitmap:
            if self._old_bitmap:
                self._gdi32.SelectObject(self._mem_dc, self._old_bitmap)
                self._old_bitmap = None
            self._gdi32.DeleteObject(self._bitmap)
            self._bitmap = None

        bmi = _BITMAPINFO()
        bmi.bmiHeader.biSize = ctypes.sizeof(_BITMAPINFOHEADER)
        bmi.bmiHeader.biWidth = w
        bmi.bmiHeader.biHeight = -h  # top-down DIB
        bmi.bmiHeader.biPlanes = 1
        bmi.bmiHeader.biBitCount = 32
        bmi.bmiHeader.biCompression = BI_RGB

        bits = ctypes.c_void_p()
        bmp = self._gdi32.CreateDIBSection(
            self._screen_dc,
            ctypes.byref(bmi),
            DIB_RGB_COLORS,
            ctypes.byref(bits),
            None,
            0,
        )
        if not bmp:
            raise RuntimeError("CreateDIBSection не удалось создать буфер захвата экрана.")

        self._bitmap = bmp
        self._bits_ptr = bits
        self._old_bitmap = self._gdi32.SelectObject(self._mem_dc, self._bitmap)
        self._alloc_w = w
        self._alloc_h = h

    def _draw_cursor(self, monitor: MonitorInfo) -> None:
        ci = _CURSORINFO()
        ci.cbSize = ctypes.sizeof(_CURSORINFO)
        if not self._user32.GetCursorInfo(ctypes.byref(ci)):
            return
        if not (ci.flags & CURSOR_SHOWING) or not ci.hCursor:
            return

        ii = _ICONINFO()
        if not self._user32.GetIconInfo(ci.hCursor, ctypes.byref(ii)):
            return
        try:
            x = ci.ptScreenPos.x - int(ii.xHotspot) - monitor.left
            y = ci.ptScreenPos.y - int(ii.yHotspot) - monitor.top
            if -64 <= x <= monitor.width + 64 and -64 <= y <= monitor.height + 64:
                self._user32.DrawIconEx(self._mem_dc, x, y, ci.hCursor, 0, 0, 0, None, DI_NORMAL)
        finally:
            if ii.hbmMask:
                self._gdi32.DeleteObject(ii.hbmMask)
            if ii.hbmColor:
                self._gdi32.DeleteObject(ii.hbmColor)

    def capture(self, monitor: MonitorInfo, scale: float = 1.0, draw_cursor: bool = True) -> Image.Image:
        w, h = monitor.width, monitor.height
        self._ensure_resources(w, h)

        ok = self._gdi32.BitBlt(
            self._mem_dc,
            0,
            0,
            w,
            h,
            self._screen_dc,
            monitor.left,
            monitor.top,
            SRCCOPY | CAPTUREBLT,
        )
        if not ok:
            # Фоллбэк без CAPTUREBLT
            self._gdi32.BitBlt(
                self._mem_dc, 0, 0, w, h, self._screen_dc, monitor.left, monitor.top, SRCCOPY
            )

        if draw_cursor:
            try:
                self._draw_cursor(monitor)
            except Exception:
                pass

        buf_size = w * h * 4
        raw = ctypes.string_at(self._bits_ptr, buf_size)
        img = Image.frombuffer("RGB", (w, h), raw, "raw", "BGRX", 0, 1).copy()

        if 0.1 < scale < 0.999:
            nw = max(16, int(w * scale))
            nh = max(16, int(h * scale))
            img = img.resize((nw, nh), Image.Resampling.BILINEAR)
        return img

    def close(self) -> None:
        if self._mem_dc and self._old_bitmap:
            try:
                self._gdi32.SelectObject(self._mem_dc, self._old_bitmap)
            except Exception:
                pass
            self._old_bitmap = None
        if self._bitmap:
            try:
                self._gdi32.DeleteObject(self._bitmap)
            except Exception:
                pass
            self._bitmap = None
        if self._mem_dc:
            try:
                self._gdi32.DeleteDC(self._mem_dc)
            except Exception:
                pass
            self._mem_dc = None
        if self._screen_dc:
            try:
                self._user32.ReleaseDC(None, self._screen_dc)
            except Exception:
                pass
            self._screen_dc = None

    def __del__(self) -> None:
        self.close()


# ---------------------------------------------------------------------------
# Бинарная упаковка кадров и Tile-Diff кодирование
# ---------------------------------------------------------------------------

def _encode_jpeg(img: Image.Image, quality: int) -> bytes:
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=max(10, min(95, int(quality))), optimize=False)
    return buf.getvalue()


def pack_frame_full(monitor_idx: int, width: int, height: int, jpeg_bytes: bytes) -> bytes:
    return struct.pack("!BHH", monitor_idx & 0xFF, width, height) + jpeg_bytes


def unpack_frame_full(payload: bytes) -> Tuple[int, int, int, bytes]:
    if len(payload) < 5:
        raise ValueError("Слишком короткий пакет FRAME_FULL.")
    monitor_idx, width, height = struct.unpack("!BHH", payload[:5])
    return monitor_idx, width, height, payload[5:]


def pack_frame_tiles(monitor_idx: int, width: int, height: int, tiles: List[Tuple[int, int, bytes]]) -> bytes:
    parts = [struct.pack("!BHHH", monitor_idx & 0xFF, width, height, len(tiles))]
    for tx, ty, jbytes in tiles:
        parts.append(struct.pack("!HHI", tx, ty, len(jbytes)))
        parts.append(jbytes)
    return b"".join(parts)


def unpack_frame_tiles(payload: bytes) -> Tuple[int, int, int, List[Tuple[int, int, bytes]]]:
    if len(payload) < 7:
        raise ValueError("Слишком короткий пакет FRAME_TILES.")
    monitor_idx, width, height, count = struct.unpack("!BHHH", payload[:7])
    pos = 7
    tiles: List[Tuple[int, int, bytes]] = []
    for _ in range(count):
        if pos + 8 > len(payload):
            raise ValueError("Повреждённый заголовок тайла.")
        tx, ty, length = struct.unpack("!HHI", payload[pos : pos + 8])
        pos += 8
        if pos + length > len(payload):
            raise ValueError("Повреждённые данные тайла.")
        tiles.append((tx, ty, payload[pos : pos + length]))
        pos += length
    return monitor_idx, width, height, tiles


class TileDiffer:
    """Сравнивает кадры по тайлам 128x128 и кодирует только изменённые области."""

    def __init__(self, tile_size: int = 128):
        self.tile_size = tile_size
        self._prev_size: Optional[Tuple[int, int]] = None
        self._prev_monitor: Optional[int] = None
        self._prev_tiles: Dict[Tuple[int, int], bytes] = {}

    def reset(self) -> None:
        self._prev_size = None
        self._prev_monitor = None
        self._prev_tiles.clear()

    def encode_diff(
        self, img: Image.Image, monitor_idx: int, quality: int = 65
    ) -> Optional[Tuple[MsgType, bytes]]:
        if img.mode != "RGB":
            img = img.convert("RGB")
        w, h = img.size
        ts = self.tile_size

        new_tiles: Dict[Tuple[int, int], bytes] = {}
        changed_coords: List[Tuple[int, int]] = []
        force_full = (self._prev_size != (w, h)) or (self._prev_monitor != monitor_idx)

        for y in range(0, h, ts):
            y2 = min(y + ts, h)
            for x in range(0, w, ts):
                x2 = min(x + ts, w)
                crop_bytes = img.crop((x, y, x2, y2)).tobytes()
                key = (x, y)
                new_tiles[key] = crop_bytes
                if force_full or self._prev_tiles.get(key) != crop_bytes:
                    changed_coords.append(key)

        self._prev_size = (w, h)
        self._prev_monitor = monitor_idx
        self._prev_tiles = new_tiles

        if not changed_coords:
            return None

        total_tiles = len(new_tiles)
        if force_full or len(changed_coords) > total_tiles * 0.55:
            jpeg_bytes = _encode_jpeg(img, quality)
            return MsgType.FRAME_FULL, pack_frame_full(monitor_idx, w, h, jpeg_bytes)

        encoded_tiles: List[Tuple[int, int, bytes]] = []
        for x, y in changed_coords:
            x2 = min(x + ts, w)
            y2 = min(y + ts, h)
            tile_img = img.crop((x, y, x2, y2))
            encoded_tiles.append((x, y, _encode_jpeg(tile_img, quality)))
        return MsgType.FRAME_TILES, pack_frame_tiles(monitor_idx, w, h, encoded_tiles)
