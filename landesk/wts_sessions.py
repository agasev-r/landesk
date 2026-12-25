"""Работа с сессиями Windows (WTS), правами администратора, службами и запуском worker-процесса в нужной сессии."""

from __future__ import annotations

import ctypes
import subprocess
import sys
from ctypes import wintypes
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional

# WTS_CONNECTSTATE_CLASS
WTS_ACTIVE = 0
WTS_CONNECTED = 1
WTS_CONNECT_QUERY = 2
WTS_SHADOW = 3
WTS_DISCONNECTED = 4
WTS_IDLE = 5
WTS_LISTEN = 6
WTS_RESET = 7
WTS_DOWN = 8
WTS_INIT = 9

WTS_USER_NAME = 5
WTS_WIN_STATION_NAME = 6
WTS_DOMAIN_NAME = 7

SERVICE_NAME = "LanDeskService"


@dataclass
class WindowsSessionInfo:
    session_id: int
    username: str = ""
    domain: str = ""
    station_name: str = ""
    state: int = WTS_ACTIVE
    is_console: bool = False

    def display_name(self) -> str:
        if self.username:
            return f"{self.domain}\\{self.username}" if self.domain else self.username
        if self.is_console:
            return "Console / Logon Screen"
        return self.station_name or f"Session {self.session_id}"

    def state_label(self) -> str:
        if self.state == WTS_ACTIVE:
            return "active"
        if self.state == WTS_CONNECTED:
            return "connected"
        if self.state == WTS_DISCONNECTED:
            return "disconnected"
        return "other"

    def to_dict(self) -> dict:
        return {
            "session_id": int(self.session_id),
            "username": self.username,
            "domain": self.domain,
            "station_name": self.station_name,
            "state": int(self.state),
            "state_label": self.state_label(),
            "is_console": bool(self.is_console),
            "display_name": self.display_name(),
        }


class _WTS_SESSION_INFOW(ctypes.Structure):
    _fields_ = [
        ("SessionId", wintypes.DWORD),
        ("pWinStationName", wintypes.LPWSTR),
        ("State", ctypes.c_int),
    ]


class _STARTUPINFOW(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("lpReserved", wintypes.LPWSTR),
        ("lpDesktop", wintypes.LPWSTR),
        ("lpTitle", wintypes.LPWSTR),
        ("dwX", wintypes.DWORD),
        ("dwY", wintypes.DWORD),
        ("dwXSize", wintypes.DWORD),
        ("dwYSize", wintypes.DWORD),
        ("dwXCountChars", wintypes.DWORD),
        ("dwYCountChars", wintypes.DWORD),
        ("dwFillAttribute", wintypes.DWORD),
        ("dwFlags", wintypes.DWORD),
        ("wShowWindow", wintypes.WORD),
        ("cbReserved2", wintypes.WORD),
        ("lpReserved2", ctypes.c_void_p),
        ("hStdInput", wintypes.HANDLE),
        ("hStdOutput", wintypes.HANDLE),
        ("hStdError", wintypes.HANDLE),
    ]


class _PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("hProcess", wintypes.HANDLE),
        ("hThread", wintypes.HANDLE),
        ("dwProcessId", wintypes.DWORD),
        ("dwThreadId", wintypes.DWORD),
    ]


def get_current_session_id() -> int:
    """Возвращает ID текущей Windows-сессии (0 — службы SYSTEM, 1+ — пользователи)."""
    if sys.platform != "win32":
        return 1
    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.GetCurrentProcessId.restype = wintypes.DWORD
        k32.ProcessIdToSessionId.argtypes = [wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        k32.ProcessIdToSessionId.restype = wintypes.BOOL
        sid = wintypes.DWORD(0)
        if k32.ProcessIdToSessionId(k32.GetCurrentProcessId(), ctypes.byref(sid)):
            return int(sid.value)
    except Exception:
        pass
    return 1


def is_user_admin() -> bool:
    """Проверяет, запущен ли текущий процесс с правами администратора Windows."""
    if sys.platform != "win32":
        return False
    try:
        shell32 = ctypes.WinDLL("shell32", use_last_error=True)
        shell32.IsUserAnAdmin.restype = wintypes.BOOL
        return bool(shell32.IsUserAnAdmin())
    except Exception:
        return False


def enumerate_windows_sessions() -> List[WindowsSessionInfo]:
    """Перечисляет интерактивные пользовательские сессии (Console + RDP), исключая Session 0 и Listen."""
    if sys.platform != "win32":
        return []
    try:
        wts = ctypes.WinDLL("wtsapi32", use_last_error=True)
        wts.WTSEnumerateSessionsW.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.POINTER(ctypes.POINTER(_WTS_SESSION_INFOW)),
            ctypes.POINTER(wintypes.DWORD),
        ]
        wts.WTSEnumerateSessionsW.restype = wintypes.BOOL
        wts.WTSQuerySessionInformationW.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            ctypes.c_int,
            ctypes.POINTER(wintypes.LPWSTR),
            ctypes.POINTER(wintypes.DWORD),
        ]
        wts.WTSQuerySessionInformationW.restype = wintypes.BOOL
        wts.WTSFreeMemory.argtypes = [ctypes.c_void_p]

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.WTSGetActiveConsoleSessionId.restype = wintypes.DWORD
        console_sid = int(k32.WTSGetActiveConsoleSessionId())
    except Exception:
        return []

    pinfo = ctypes.POINTER(_WTS_SESSION_INFOW)()
    count = wintypes.DWORD(0)
    if not wts.WTSEnumerateSessionsW(0, 0, 1, ctypes.byref(pinfo), ctypes.byref(count)):
        return []

    out: List[WindowsSessionInfo] = []
    try:
        for i in range(count.value):
            item = pinfo[i]
            sid = int(item.SessionId)
            state = int(item.State)
            station = str(item.pWinStationName or "").strip()
            if sid == 0:
                continue
            if state in (WTS_IDLE, WTS_LISTEN, WTS_RESET, WTS_DOWN, WTS_INIT):
                continue

            def _qstr(info_class: int) -> str:
                buf = wintypes.LPWSTR()
                nb = wintypes.DWORD(0)
                if wts.WTSQuerySessionInformationW(0, sid, info_class, ctypes.byref(buf), ctypes.byref(nb)):
                    try:
                        return str(buf.value or "").strip()
                    finally:
                        wts.WTSFreeMemory(buf)
                return ""

            username = _qstr(WTS_USER_NAME)
            domain = _qstr(WTS_DOMAIN_NAME)
            if not station:
                station = _qstr(WTS_WIN_STATION_NAME)

            is_console = (sid == console_sid) or (station.lower() == "console")
            if not username and not is_console:
                continue

            out.append(
                WindowsSessionInfo(
                    session_id=sid,
                    username=username,
                    domain=domain,
                    station_name=station or ("Console" if is_console else f"RDP-{sid}"),
                    state=state,
                    is_console=is_console,
                )
            )
    finally:
        if pinfo:
            wts.WTSFreeMemory(pinfo)

    out.sort(key=lambda s: (0 if s.is_console else 1, 0 if s.state == WTS_ACTIVE else 1, s.session_id))
    return out


def _query_service_state(service_name: str = SERVICE_NAME) -> Optional[str]:
    if sys.platform != "win32":
        return None
    try:
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        res = subprocess.run(
            ["sc.exe", "query", service_name],
            capture_output=True,
            text=True,
            timeout=5,
            creationflags=creationflags,
        )
        if res.returncode != 0:
            return None
        for line in (res.stdout or "").splitlines():
            if "STATE" in line.upper():
                up = line.upper()
                if "RUNNING" in up:
                    return "RUNNING"
                if "STOPPED" in up:
                    return "STOPPED"
                if "START_PENDING" in up:
                    return "START_PENDING"
                return line.strip()
        return "INSTALLED"
    except Exception:
        return None


def is_service_installed(service_name: str = SERVICE_NAME) -> bool:
    return _query_service_state(service_name) is not None


def is_service_running(service_name: str = SERVICE_NAME) -> bool:
    return _query_service_state(service_name) == "RUNNING"


def spawn_session_worker(session_id: int, exe_path: Path, args: List[str]) -> Optional[int]:
    """Запускает дочерний процесс worker в указанной Windows-сессии (вызывается из LocalSystem Session 0)."""
    if sys.platform != "win32":
        return None

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    adv = ctypes.WinDLL("advapi32", use_last_error=True)

    k32.GetCurrentProcess.restype = wintypes.HANDLE
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL

    adv.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    adv.OpenProcessToken.restype = wintypes.BOOL
    adv.DuplicateTokenEx.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    adv.DuplicateTokenEx.restype = wintypes.BOOL
    adv.SetTokenInformation.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
    ]
    adv.SetTokenInformation.restype = wintypes.BOOL
    adv.CreateProcessAsUserW.argtypes = [
        wintypes.HANDLE,
        wintypes.LPCWSTR,
        wintypes.LPWSTR,
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.BOOL,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.LPCWSTR,
        ctypes.POINTER(_STARTUPINFOW),
        ctypes.POINTER(_PROCESS_INFORMATION),
    ]
    adv.CreateProcessAsUserW.restype = wintypes.BOOL

    TOKEN_ALL_ACCESS = 0x000F01FF
    MAXIMUM_ALLOWED = 0x02000000
    SECURITY_IMPERSONATION = 2
    TOKEN_PRIMARY = 1
    TOKEN_SESSION_ID = 12
    CREATE_NO_WINDOW = 0x08000000
    CREATE_UNICODE_ENVIRONMENT = 0x00000400

    proc_token = wintypes.HANDLE()
    if not adv.OpenProcessToken(k32.GetCurrentProcess(), TOKEN_ALL_ACCESS, ctypes.byref(proc_token)):
        return None
    dup_token = wintypes.HANDLE()
    try:
        if not adv.DuplicateTokenEx(
            proc_token,
            MAXIMUM_ALLOWED,
            None,
            SECURITY_IMPERSONATION,
            TOKEN_PRIMARY,
            ctypes.byref(dup_token),
        ):
            return None
        sid_val = wintypes.DWORD(int(session_id))
        if not adv.SetTokenInformation(dup_token, TOKEN_SESSION_ID, ctypes.byref(sid_val), ctypes.sizeof(sid_val)):
            return None

        cmd = subprocess.list2cmdline([str(exe_path), *args])
        cmd_buf = ctypes.create_unicode_buffer(cmd)

        si = _STARTUPINFOW()
        si.cb = ctypes.sizeof(si)
        si.lpDesktop = "winsta0\\default"
        pi = _PROCESS_INFORMATION()

        ok = adv.CreateProcessAsUserW(
            dup_token,
            str(exe_path),
            cmd_buf,
            None,
            None,
            False,
            CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
            None,
            str(Path(exe_path).resolve().parent),
            ctypes.byref(si),
            ctypes.byref(pi),
        )
        if not ok:
            return None
        try:
            pid = int(pi.dwProcessId)
            return pid
        finally:
            if pi.hThread:
                k32.CloseHandle(pi.hThread)
            if pi.hProcess:
                k32.CloseHandle(pi.hProcess)
    finally:
        if dup_token:
            k32.CloseHandle(dup_token)
        if proc_token:
            k32.CloseHandle(proc_token)
