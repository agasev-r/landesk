"""Защита от повторного запуска LanDesk (Win32 Mutex + Wake Event)."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import sys
import threading
from typing import Callable, Optional

ERROR_ALREADY_EXISTS = 183
EVENT_MODIFY_STATE = 0x0002
WAIT_OBJECT_0 = 0x00000000

DEFAULT_MUTEX_NAME = "Local\\LanDesk_SingleInstance_Mutex_v1"
DEFAULT_WAKE_EVENT_NAME = "Local\\LanDesk_WakeWindow_Event_v1"


class SingleInstanceGuard:
    """Гарантирует, что запущена только одна копия LanDesk, и поднимает существующее окно."""

    def __init__(
        self,
        mutex_name: str = DEFAULT_MUTEX_NAME,
        wake_event_name: str = DEFAULT_WAKE_EVENT_NAME,
    ) -> None:
        self.mutex_name = mutex_name
        self.wake_event_name = wake_event_name
        self._mutex_handle: Optional[int] = None
        self._event_handle: Optional[int] = None
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._k32 = None
        if sys.platform == "win32":
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
            k32.CreateMutexW.restype = wintypes.HANDLE
            k32.CreateEventW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
            k32.CreateEventW.restype = wintypes.HANDLE
            k32.OpenEventW.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR]
            k32.OpenEventW.restype = wintypes.HANDLE
            k32.SetEvent.argtypes = [wintypes.HANDLE]
            k32.SetEvent.restype = wintypes.BOOL
            k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
            k32.WaitForSingleObject.restype = wintypes.DWORD
            k32.ReleaseMutex.argtypes = [wintypes.HANDLE]
            k32.ReleaseMutex.restype = wintypes.BOOL
            k32.CloseHandle.argtypes = [wintypes.HANDLE]
            k32.CloseHandle.restype = wintypes.BOOL
            self._k32 = k32

    def acquire(self) -> bool:
        """Возвращает True, если это первый экземпляр; иначе будит запущенный и возвращает False."""
        if self._k32 is None:
            return True
        ctypes.set_last_error(0)
        handle = self._k32.CreateMutexW(None, False, self.mutex_name)
        err = ctypes.get_last_error()
        if not handle:
            return True
        if err == ERROR_ALREADY_EXISTS:
            self._k32.CloseHandle(handle)
            self.signal_existing()
            return False
        self._mutex_handle = int(handle)
        ev = self._k32.CreateEventW(None, False, False, self.wake_event_name)
        if ev:
            self._event_handle = int(ev)
        self._stop_event.clear()
        return True

    def signal_existing(self) -> bool:
        """Отправляет сигнал существующему экземпляру, чтобы он показал своё окно."""
        if self._k32 is None:
            return False
        ev = self._k32.OpenEventW(EVENT_MODIFY_STATE, False, self.wake_event_name)
        if not ev:
            return False
        try:
            return bool(self._k32.SetEvent(ev))
        finally:
            self._k32.CloseHandle(ev)

    def start_wake_listener(self, callback: Callable[[], None]) -> None:
        """Слушает сигнал от повторного запуска и вызывает callback."""
        if self._k32 is None or not self._event_handle:
            return
        if self._thread is not None and self._thread.is_alive():
            return

        def _loop() -> None:
            k32 = self._k32
            ev = self._event_handle
            while not self._stop_event.is_set() and ev:
                res = k32.WaitForSingleObject(ev, 400)
                if self._stop_event.is_set():
                    break
                if res == WAIT_OBJECT_0:
                    try:
                        callback()
                    except Exception:
                        pass

        self._thread = threading.Thread(target=_loop, name="LanDesk-SingleInstance", daemon=True)
        self._thread.start()

    def release(self) -> None:
        """Останавливает слушатель и освобождает Win32 mutex/event."""
        self._stop_event.set()
        if self._k32 is not None and self._event_handle:
            try:
                self._k32.SetEvent(self._event_handle)
            except Exception:
                pass
        if self._thread is not None and self._thread is not threading.current_thread():
            self._thread.join(timeout=1.5)
        self._thread = None
        if self._k32 is not None:
            if self._event_handle:
                try:
                    self._k32.CloseHandle(self._event_handle)
                except Exception:
                    pass
                self._event_handle = None
            if self._mutex_handle:
                try:
                    self._k32.ReleaseMutex(self._mutex_handle)
                except Exception:
                    pass
                try:
                    self._k32.CloseHandle(self._mutex_handle)
                except Exception:
                    pass
                self._mutex_handle = None
