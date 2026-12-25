"""Обёртка над подписанным драйвером Wintun (Windows Layer-3 TUN) и системными маршрутами."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import ipaddress
import socket
import struct
import subprocess
import sys
from pathlib import Path
from typing import List, Optional, Tuple

from .assets_util import get_asset_path

IP_UNICAST_IF = 31  # IPv4 Windows socket option to pin outbound packets to a physical NIC
WINTUN_RING_CAPACITY = 0x400000  # 4 MiB ring buffer
_CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0


class WintunError(RuntimeError):
    """Ошибка работы с адаптером Wintun или таблицей маршрутов."""


def find_wintun_dll() -> Optional[Path]:
    """Ищет подписанную библиотеку wintun.dll в assets/ или рядом с exe."""
    candidates = [get_asset_path("wintun.dll")]
    if getattr(sys, "frozen", False):
        exe_dir = Path(sys.executable).resolve().parent
        candidates.append(exe_dir / "wintun.dll")
        candidates.append(exe_dir / "assets" / "wintun.dll")
    for p in candidates:
        if p.is_file():
            return p
    return None


def get_physical_interface_index(dst_ip: str = "91.238.105.181") -> Optional[int]:
    """Возвращает IfIndex физического сетевого интерфейса до адреса релей-сервера."""
    if sys.platform != "win32":
        return None
    try:
        ip_int = struct.unpack("<I", socket.inet_aton(dst_ip))[0]
        if_idx = wintypes.DWORD(0)
        rc = ctypes.windll.iphlpapi.GetBestInterface(wintypes.DWORD(ip_int), ctypes.byref(if_idx))
        if rc == 0 and if_idx.value > 0:
            return int(if_idx.value)
    except Exception:
        pass
    return None


def bind_socket_to_interface(sock: socket.socket, if_index: Optional[int]) -> bool:
    """Привязывает сокет к физическому интерфейсу (IP_UNICAST_IF) для защиты от петель."""
    if sys.platform != "win32" or not if_index or if_index <= 0:
        return False
    try:
        # Windows IP_UNICAST_IF expects network-byte-order interface index
        sock.setsockopt(socket.IPPROTO_IP, IP_UNICAST_IF, socket.htonl(int(if_index)))
        return True
    except OSError:
        return False


def _run_net_cmd(args: List[str], timeout: float = 8.0) -> Tuple[int, str]:
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            creationflags=_CREATE_NO_WINDOW,
        )
        out = (proc.stdout or "") + (proc.stderr or "")
        return proc.returncode, out.strip()
    except Exception as exc:
        return -1, str(exc)


def configure_adapter_ip(
    adapter_name: str,
    virtual_ip: str,
    prefix: int = 10,
    dns_ip: Optional[str] = "100.64.0.1",
) -> Tuple[bool, str]:
    """Назначает постоянный IP 100.64.x.y/10 и локальный FQDN DNS на адаптер Wintun."""
    if sys.platform != "win32":
        return False, "Wintun is supported on Windows only"
    netmask = str(ipaddress.IPv4Network(f"0.0.0.0/{prefix}", strict=False).netmask)
    rc, out = _run_net_cmd(
        ["netsh", "interface", "ip", "set", "address", f"name={adapter_name}", "source=static", f"addr={virtual_ip}", f"mask={netmask}", "store=active"]
    )
    if rc != 0:
        return False, out or f"netsh set address failed ({rc})"
    if dns_ip:
        _run_net_cmd(
            ["netsh", "interface", "ip", "set", "dns", f"name={adapter_name}", "source=static", f"addr={dns_ip}", "register=none", "validate=no"]
        )
    return True, ""


def apply_route(prefix_cidr: str, next_hop_ip: str, metric: int = 20) -> bool:
    """Добавляет маршрут IPv4 через шлюз LanRelay."""
    if sys.platform != "win32":
        return False
    try:
        net = ipaddress.IPv4Network(prefix_cidr, strict=False)
    except ValueError:
        return False
    rc, _ = _run_net_cmd(
        [
            "route",
            "add",
            str(net.network_address),
            "mask",
            str(net.netmask),
            next_hop_ip,
            "metric",
            str(max(1, int(metric))),
        ]
    )
    return rc == 0


def remove_route(prefix_cidr: str, next_hop_ip: Optional[str] = None) -> bool:
    """Удаляет маршрут IPv4."""
    if sys.platform != "win32":
        return False
    try:
        net = ipaddress.IPv4Network(prefix_cidr, strict=False)
    except ValueError:
        return False
    cmd = ["route", "delete", str(net.network_address), "mask", str(net.netmask)]
    if next_hop_ip:
        cmd.append(next_hop_ip)
    rc, _ = _run_net_cmd(cmd)
    return rc == 0


class WintunAdapter:
    """Высокоуровневая обёртка над адаптером и сессией Wintun."""

    def __init__(self, name: str = "LanDesk LanRelay", tunnel_type: str = "LanRelay") -> None:
        self.name = name
        self.tunnel_type = tunnel_type
        self._dll = None
        self._adapter = None
        self._session = None
        self._read_event = None
        self._active = False

    @property
    def is_active(self) -> bool:
        return self._active and self._session is not None

    def open(self) -> None:
        if sys.platform != "win32":
            raise WintunError("Wintun driver is available on Windows only")
        dll_path = find_wintun_dll()
        if dll_path is None:
            raise WintunError("wintun.dll not found")

        dll = ctypes.WinDLL(str(dll_path))
        dll.WintunCreateAdapter.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_void_p]
        dll.WintunCreateAdapter.restype = ctypes.c_void_p

        dll.WintunCloseAdapter.argtypes = [ctypes.c_void_p]
        dll.WintunCloseAdapter.restype = None

        dll.WintunStartSession.argtypes = [ctypes.c_void_p, wintypes.DWORD]
        dll.WintunStartSession.restype = ctypes.c_void_p

        dll.WintunEndSession.argtypes = [ctypes.c_void_p]
        dll.WintunEndSession.restype = None

        dll.WintunGetReadWaitEvent.argtypes = [ctypes.c_void_p]
        dll.WintunGetReadWaitEvent.restype = wintypes.HANDLE

        dll.WintunReceivePacket.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD)]
        dll.WintunReceivePacket.restype = ctypes.POINTER(ctypes.c_ubyte)

        dll.WintunReleaseReceivePacket.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ubyte)]
        dll.WintunReleaseReceivePacket.restype = None

        dll.WintunAllocateSendPacket.argtypes = [ctypes.c_void_p, wintypes.DWORD]
        dll.WintunAllocateSendPacket.restype = ctypes.POINTER(ctypes.c_ubyte)

        dll.WintunSendPacket.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ubyte)]
        dll.WintunSendPacket.restype = None

        adapter = dll.WintunCreateAdapter(self.name, self.tunnel_type, None)
        if not adapter:
            raise WintunError("Failed to create Wintun adapter (Administrator rights required)")
        session = dll.WintunStartSession(adapter, wintypes.DWORD(WINTUN_RING_CAPACITY))
        if not session:
            dll.WintunCloseAdapter(adapter)
            raise WintunError("Failed to start Wintun session")

        self._dll = dll
        self._adapter = adapter
        self._session = session
        self._read_event = dll.WintunGetReadWaitEvent(session)
        self._active = True

    def read_packet(self, timeout_ms: int = 200) -> Optional[bytes]:
        if not self.is_active:
            return None
        pkt_size = wintypes.DWORD(0)
        ptr = self._dll.WintunReceivePacket(self._session, ctypes.byref(pkt_size))
        if ptr:
            try:
                return ctypes.string_at(ptr, pkt_size.value)
            finally:
                self._dll.WintunReleaseReceivePacket(self._session, ptr)
        if self._read_event and timeout_ms > 0:
            ctypes.windll.kernel32.WaitForSingleObject(self._read_event, wintypes.DWORD(timeout_ms))
            pkt_size = wintypes.DWORD(0)
            ptr = self._dll.WintunReceivePacket(self._session, ctypes.byref(pkt_size))
            if ptr:
                try:
                    return ctypes.string_at(ptr, pkt_size.value)
                finally:
                    self._dll.WintunReleaseReceivePacket(self._session, ptr)
        return None

    def write_packet(self, data: bytes) -> bool:
        if not self.is_active or not data:
            return False
        ptr = self._dll.WintunAllocateSendPacket(self._session, wintypes.DWORD(len(data)))
        if not ptr:
            return False
        ctypes.memmove(ptr, data, len(data))
        self._dll.WintunSendPacket(self._session, ptr)
        return True

    def close(self) -> None:
        self._active = False
        if self._dll and self._session:
            try:
                self._dll.WintunEndSession(self._session)
            except Exception:
                pass
            self._session = None
        if self._dll and self._adapter:
            try:
                self._dll.WintunCloseAdapter(self._adapter)
            except Exception:
                pass
            self._adapter = None
        self._read_event = None
