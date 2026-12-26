"""Детерминированная привязка 9-значного ID устройства к железу ПК (HDD/NVMe + SMBIOS).

Работает без прав администратора, без дочерних процессов (без мигания консоли) и за <2 мс:
  1. Серийный номер физического диска с ОС (исключая съёмные USB/SD/MMC/виртуальные диски)
  2. Fallback: SMBIOS Type 1 System UUID (для облачных/виртуальных машин)
  3. Fallback: SMBIOS Type 2 BaseBoard Serial Number
"""

from __future__ import annotations

import ctypes
import hashlib
import os
import struct
import sys
from pathlib import Path
from typing import Optional, Tuple

_EXCLUDED_BUS_TYPES = frozenset({7, 12, 13, 14, 15})  # USB, SD, MMC, Virtual, FileBackedVirtual
_INVALID_SERIALS = frozenset({
    "to be filled by o.e.m.",
    "to be filled by oem",
    "default string",
    "none",
    "n/a",
    "na",
    "not specified",
    "not available",
    "system serial number",
    "chassis serial number",
    "base board serial number",
    "empty",
    "unknown",
    "123456789",
    "0123456789",
})

_CACHED_FINGERPRINT: Optional[str] = None


def _normalize_serial(value: str) -> str:
    cleaned = "".join(ch for ch in (value or "") if 32 <= ord(ch) <= 126)
    return " ".join(cleaned.split()).strip()


def is_valid_hw_serial(value: str) -> bool:
    """Проверяет, что аппаратный серийный номер не пустой и не является заглушкой BIOS."""
    norm = _normalize_serial(value)
    if len(norm) < 4:
        return False
    low = norm.lower()
    if low in _INVALID_SERIALS:
        return False
    alnum = "".join(ch for ch in low if ch.isalnum())
    if len(alnum) < 4:
        return False
    if len(set(alnum)) == 1:  # e.g. 00000000, ffffffff
        return False
    return True


def _get_system_drive_number() -> Optional[int]:
    if sys.platform != "win32":
        return None
    from ctypes import wintypes

    sys_drive = (os.environ.get("SystemDrive") or "C:").strip().rstrip("\\/")
    if not sys_drive:
        sys_drive = "C:"
    dev_path = f"\\\\.\\{sys_drive}"

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    kernel32.CreateFileW.restype = wintypes.HANDLE
    kernel32.DeviceIoControl.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
    ]
    kernel32.DeviceIoControl.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]

    FILE_SHARE_READ = 1
    FILE_SHARE_WRITE = 2
    OPEN_EXISTING = 3
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    IOCTL_STORAGE_GET_DEVICE_NUMBER = 0x002D1080

    handle = kernel32.CreateFileW(dev_path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, None, OPEN_EXISTING, 0, None)
    if handle == INVALID_HANDLE_VALUE:
        return None
    try:
        out_buf = ctypes.create_string_buffer(32)
        returned = wintypes.DWORD(0)
        ok = kernel32.DeviceIoControl(
            handle,
            IOCTL_STORAGE_GET_DEVICE_NUMBER,
            None,
            0,
            out_buf,
            len(out_buf),
            ctypes.byref(returned),
            None,
        )
        if ok and returned.value >= 12:
            _dev_type, dev_num, _part_num = struct.unpack_from("<III", out_buf.raw, 0)
            return int(dev_num)
        return None
    except Exception:
        return None
    finally:
        kernel32.CloseHandle(handle)


def _query_physical_drive_serial(drive_index: int) -> Tuple[Optional[int], bool, str]:
    """Возвращает (bus_type, removable, serial) для \\\\.\\PhysicalDrive{drive_index}."""
    if sys.platform != "win32":
        return None, False, ""
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    kernel32.CreateFileW.restype = wintypes.HANDLE
    kernel32.DeviceIoControl.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
    ]
    kernel32.DeviceIoControl.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]

    FILE_SHARE_READ = 1
    FILE_SHARE_WRITE = 2
    OPEN_EXISTING = 3
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    IOCTL_STORAGE_QUERY_PROPERTY = 0x002D1400

    handle = kernel32.CreateFileW(
        f"\\\\.\\PhysicalDrive{drive_index}",
        0,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        None,
        OPEN_EXISTING,
        0,
        None,
    )
    if handle == INVALID_HANDLE_VALUE:
        return None, False, ""
    try:
        query = struct.pack("<II4s", 0, 0, b"\x00\x00\x00\x00")
        out_buf = ctypes.create_string_buffer(4096)
        returned = wintypes.DWORD(0)
        ok = kernel32.DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            query,
            len(query),
            out_buf,
            len(out_buf),
            ctypes.byref(returned),
            None,
        )
        if not ok or returned.value < 29:
            return None, False, ""
        raw = out_buf.raw[: returned.value]
        # STORAGE_DEVICE_DESCRIPTOR:
        # 0: Version(I), 4: Size(I), 8: DeviceType(B), 9: DeviceTypeModifier(B),
        # 10: RemovableMedia(B), 11: CommandQueueing(B),
        # 12: VendorIdOffset(I), 16: ProductIdOffset(I), 20: ProductRevisionOffset(I),
        # 24: SerialNumberOffset(I), 28: BusType(B/I)
        removable = bool(raw[10])
        ser_off = struct.unpack_from("<I", raw, 24)[0]
        bus_type = int(raw[28])
        serial = ""
        if 0 < ser_off < len(raw):
            end = raw.find(b"\x00", ser_off)
            if end == -1:
                end = len(raw)
            serial = _normalize_serial(raw[ser_off:end].decode("ascii", errors="ignore"))
        return bus_type, removable, serial
    except Exception:
        return None, False, ""
    finally:
        kernel32.CloseHandle(handle)


def get_primary_disk_serial() -> str:
    """Возвращает 'DISK:<SERIAL>' для системного фиксированного HDD/NVMe/SATA диска."""
    if sys.platform != "win32":
        return ""
    candidates = []
    sys_num = _get_system_drive_number()
    if sys_num is not None and 0 <= sys_num < 32:
        candidates.append(sys_num)
    for idx in range(8):
        if idx not in candidates:
            candidates.append(idx)

    for idx in candidates:
        bus_type, removable, serial = _query_physical_drive_serial(idx)
        if removable:
            continue
        if bus_type is not None and bus_type in _EXCLUDED_BUS_TYPES:
            continue
        if is_valid_hw_serial(serial):
            return f"DISK:{serial.upper()}"
    return ""


def get_smbios_identifiers() -> Tuple[str, str]:
    """Возвращает (system_uuid_hex, baseboard_serial) из SMBIOS без прав администратора."""
    if sys.platform != "win32":
        return "", ""
    from ctypes import wintypes

    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.GetSystemFirmwareTable.argtypes = [
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
        ]
        kernel32.GetSystemFirmwareTable.restype = wintypes.UINT

        rsmb = int.from_bytes(b"RSMB", "big")
        sz = kernel32.GetSystemFirmwareTable(rsmb, 0, None, 0)
        if sz <= 8 or sz > 4 * 1024 * 1024:
            return "", ""
        buf = ctypes.create_string_buffer(sz)
        got = kernel32.GetSystemFirmwareTable(rsmb, 0, buf, sz)
        if got <= 8:
            return "", ""
        raw = buf.raw[:got]

        sys_uuid = ""
        board_serial = ""
        pos = 8
        while pos + 4 <= len(raw):
            stype, slen, _shandle = struct.unpack_from("<BBH", raw, pos)
            if slen < 4 or pos + slen > len(raw):
                break
            str_start = pos + slen
            strings = []
            cur = str_start
            while cur < len(raw):
                if raw[cur] == 0:
                    cur += 1
                    if cur == str_start + 1 and cur < len(raw) and raw[cur] == 0:
                        cur += 1
                    break
                end = raw.find(b"\x00", cur)
                if end == -1:
                    cur = len(raw)
                    break
                strings.append(_normalize_serial(raw[cur:end].decode("ascii", errors="ignore")))
                cur = end + 1
                if cur < len(raw) and raw[cur] == 0:
                    cur += 1
                    break

            if stype == 1 and slen >= 24 and not sys_uuid:
                uuid_bytes = raw[pos + 8 : pos + 24]
                if uuid_bytes not in (b"\x00" * 16, b"\xff" * 16):
                    sys_uuid = uuid_bytes.hex().upper()
            elif stype == 2 and slen >= 8 and not board_serial:
                ser_idx = raw[pos + 7]
                if 1 <= ser_idx <= len(strings) and is_valid_hw_serial(strings[ser_idx - 1]):
                    board_serial = strings[ser_idx - 1].upper()

            if stype == 127:
                break
            pos = cur
        return sys_uuid, board_serial
    except Exception:
        return "", ""


def get_hardware_fingerprint() -> str:
    """Возвращает стабильный отпечаток железа ПК (с кэшированием в процессе)."""
    global _CACHED_FINGERPRINT
    if _CACHED_FINGERPRINT is not None:
        return _CACHED_FINGERPRINT

    fp = ""
    if sys.platform == "win32":
        disk = get_primary_disk_serial()
        if disk:
            fp = disk
        else:
            sys_uuid, board_serial = get_smbios_identifiers()
            if sys_uuid:
                fp = f"UUID:{sys_uuid}"
            elif board_serial:
                fp = f"BOARD:{board_serial}"
    else:
        for path, prefix in (
            (Path("/sys/class/dmi/id/product_uuid"), "UUID"),
            (Path("/etc/machine-id"), "MID"),
        ):
            try:
                if path.is_file():
                    val = _normalize_serial(path.read_text(encoding="utf-8", errors="ignore"))
                    if is_valid_hw_serial(val):
                        fp = f"{prefix}:{val.upper()}"
                        break
            except OSError:
                continue

    _CACHED_FINGERPRINT = fp
    return fp


def derive_hardware_device_id(fingerprint: Optional[str] = None, *, namespace: str = "LanDesk") -> str:
    """Вычисляет детерминированный 9-значный ID устройства (100000000..999999999) из отпечатка железа."""
    fp = (fingerprint if fingerprint is not None else get_hardware_fingerprint()).strip()
    if not fp:
        return ""
    ns = (namespace or "LanDesk").strip() or "LanDesk"
    digest = hashlib.sha256(f"{ns}-HWID-v1:{fp}".encode("utf-8")).digest()
    num = 100_000_000 + (int.from_bytes(digest[:8], "big") % 900_000_000)
    return f"{num:09d}"
