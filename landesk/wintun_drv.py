"""Обёртка над подписанным драйвером Wintun (Windows Layer-3 TUN) и системными маршрутами."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import ipaddress
import socket
import struct
import subprocess
import sys
import threading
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


def get_adapter_interface_index(adapter_name: str) -> Optional[int]:
    """Возвращает IfIndex виртуального адаптера Wintun (нативно через iphlpapi без зависимости от локали)."""
    if sys.platform != "win32" or not adapter_name:
        return None
    try:
        iphlpapi = ctypes.windll.iphlpapi
        iphlpapi.ConvertInterfaceAliasToLuid.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_uint64)]
        iphlpapi.ConvertInterfaceAliasToLuid.restype = wintypes.DWORD
        iphlpapi.ConvertInterfaceLuidToIndex.argtypes = [ctypes.POINTER(ctypes.c_uint64), ctypes.POINTER(wintypes.ULONG)]
        iphlpapi.ConvertInterfaceLuidToIndex.restype = wintypes.DWORD

        luid = ctypes.c_uint64(0)
        if iphlpapi.ConvertInterfaceAliasToLuid(adapter_name.strip(), ctypes.byref(luid)) == 0:
            if_idx = wintypes.ULONG(0)
            if iphlpapi.ConvertInterfaceLuidToIndex(ctypes.byref(luid), ctypes.byref(if_idx)) == 0 and if_idx.value > 0:
                return int(if_idx.value)
    except Exception:
        pass
    rc, out = _run_net_cmd(["netsh", "interface", "ipv4", "show", "interfaces"])
    if rc != 0 or not out:
        return None
    want = adapter_name.strip().lower()
    for line in out.splitlines():
        parts = line.strip().split()
        if len(parts) >= 5 and parts[0].isdigit():
            name = line.strip().split(None, 4)[4].strip().lower()
            if name == want:
                return int(parts[0])
    return None


def get_physical_default_gateway(
    dst_ip: str = "91.238.105.181",
    exclude_if_index: Optional[int] = None,
) -> Tuple[Optional[str], Optional[int]]:
    """Возвращает (next_hop_ip, if_index) физического шлюза до релей-сервера (поддерживает PPPoE/0.0.0.0)."""
    if sys.platform != "win32":
        return None, None
    try:
        class MIB_IPFORWARDROW(ctypes.Structure):
            _fields_ = [
                ("dwForwardDest", wintypes.DWORD),
                ("dwForwardMask", wintypes.DWORD),
                ("dwForwardPolicy", wintypes.DWORD),
                ("dwForwardNextHop", wintypes.DWORD),
                ("dwForwardIfIndex", wintypes.DWORD),
                ("dwForwardType", wintypes.DWORD),
                ("dwForwardProto", wintypes.DWORD),
                ("dwForwardAge", wintypes.DWORD),
                ("dwForwardNextHopAS", wintypes.DWORD),
                ("dwForwardMetric1", wintypes.DWORD),
                ("dwForwardMetric2", wintypes.DWORD),
                ("dwForwardMetric3", wintypes.DWORD),
                ("dwForwardMetric4", wintypes.DWORD),
                ("dwForwardMetric5", wintypes.DWORD),
            ]

        dst_u32 = struct.unpack("<I", socket.inet_aton(dst_ip))[0]
        row = MIB_IPFORWARDROW()
        rc = ctypes.windll.iphlpapi.GetBestRoute(wintypes.DWORD(dst_u32), wintypes.DWORD(0), ctypes.byref(row))
        if rc != 0:
            return None, None
        gw_ip = socket.inet_ntoa(struct.pack("<I", int(row.dwForwardNextHop)))
        if_idx = int(row.dwForwardIfIndex)
        if if_idx <= 0:
            return None, None
        if exclude_if_index and int(exclude_if_index) > 0 and if_idx == int(exclude_if_index):
            return None, None
        if gw_ip != "0.0.0.0" and ipaddress.IPv4Address(gw_ip) in ipaddress.IPv4Network("100.64.0.0/10"):
            return None, None
        return gw_ip, if_idx
    except Exception:
        return None, None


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
            encoding="oem" if sys.platform == "win32" else "utf-8",
            errors="replace",
            timeout=timeout,
            creationflags=_CREATE_NO_WINDOW,
        )
        out = (proc.stdout or "") + (proc.stderr or "")
        return proc.returncode, out.strip()
    except Exception as exc:
        return -1, str(exc)


def set_adapter_metric(if_index: Optional[int], metric: Optional[int]) -> bool:
    """Устанавливает метрику интерфейса Wintun (низкая метрика даёт приоритет DNS и маршрутам VPN)."""
    if sys.platform != "win32" or not if_index or int(if_index) <= 0:
        return False
    val = str(int(metric)) if metric is not None else "automatic"
    rc, _ = _run_net_cmd(["netsh", "interface", "ipv4", "set", "interface", str(int(if_index)), f"metric={val}"])
    return rc == 0


def set_adapter_dns(
    adapter_name: str,
    dns_ip: Optional[str],
    secondary_dns: Optional[str] = None,
) -> bool:
    """Назначает (или сбрасывает) статический DNS на адаптере Wintun и сбрасывает кэш DNS."""
    if sys.platform != "win32" or not adapter_name:
        return False
    if not dns_ip:
        rc, _ = _run_net_cmd(["netsh", "interface", "ip", "set", "dns", f"name={adapter_name}", "source=dhcp"])
        _run_net_cmd(["ipconfig", "/flushdns"])
        return rc == 0
    rc, _ = _run_net_cmd(
        ["netsh", "interface", "ip", "set", "dns", f"name={adapter_name}", "source=static", f"addr={dns_ip}", "register=none", "validate=no"]
    )
    if secondary_dns:
        _run_net_cmd(
            ["netsh", "interface", "ip", "add", "dns", f"name={adapter_name}", f"addr={secondary_dns}", "index=2", "validate=no"]
        )
    _run_net_cmd(["ipconfig", "/flushdns"])
    return rc == 0


def configure_adapter_ip(
    adapter_name: str,
    virtual_ip: str,
    prefix: int = 10,
    dns_ip: Optional[str] = None,
    mtu: int = 1380,
) -> Tuple[bool, str]:
    """Назначает постоянный IP 100.64.x.y/10, MTU 1380 и (опционально) DNS на адаптер Wintun."""
    if sys.platform != "win32":
        return False, "Wintun is supported on Windows only"
    netmask = str(ipaddress.IPv4Network(f"0.0.0.0/{prefix}", strict=False).netmask)
    rc, out = _run_net_cmd(
        ["netsh", "interface", "ip", "set", "address", f"name={adapter_name}", "source=static", f"addr={virtual_ip}", f"mask={netmask}", "store=active"]
    )
    if rc != 0:
        return False, out or f"netsh set address failed ({rc})"
    if mtu and int(mtu) >= 576:
        _run_net_cmd(
            ["netsh", "interface", "ipv4", "set", "subinterface", adapter_name, f"mtu={int(mtu)}", "store=active"]
        )
    if dns_ip:
        set_adapter_dns(adapter_name, dns_ip)
    # Разрешаем входящие ICMP/TCP/UDP из виртуальной сети 100.64.0.0/10 даже в Public-профиле Wintun
    _run_net_cmd(["netsh", "advfirewall", "firewall", "delete", "rule", "name=LanRelay Gateway Transit"])
    _run_net_cmd(
        [
            "netsh",
            "advfirewall",
            "firewall",
            "add",
            "rule",
            "name=LanRelay Gateway Transit",
            "dir=in",
            "action=allow",
            "remoteip=100.64.0.0/10",
            "profile=any",
            "protocol=any",
        ]
    )
    return True, ""


def configure_gateway_nat(
    adapter_name: str,
    phys_if_index: Optional[int] = None,
    cidr: str = "100.64.0.0/10",
) -> Tuple[bool, str]:
    """Включает IPv4 Forwarding, WinNAT и правило брандмауэра для Exit Node на Windows."""
    if sys.platform != "win32":
        return False, "Gateway NAT is supported on Windows only"
    safe_adapter = str(adapter_name).replace("'", "''")
    safe_cidr = str(cidr).replace("'", "''")
    phys_val = int(phys_if_index) if phys_if_index and int(phys_if_index) > 0 else 0
    ps_script = f"""
$ErrorActionPreference = 'Continue'
$adapter = '{safe_adapter}'
$cidr = '{safe_cidr}'
$physIf = {phys_val}
$notes = @()

Set-NetIPInterface -InterfaceAlias $adapter -AddressFamily IPv4 -Forwarding Enabled -ErrorAction SilentlyContinue
if ($physIf -gt 0) {{
    Set-NetIPInterface -InterfaceIndex $physIf -AddressFamily IPv4 -Forwarding Enabled -ErrorAction SilentlyContinue
}} else {{
    Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | ForEach-Object {{
        Set-NetIPInterface -InterfaceIndex $_.InterfaceIndex -AddressFamily IPv4 -Forwarding Enabled -ErrorAction SilentlyContinue
    }}
}}
$notes += 'IPForward=ON'

$nats = @(Get-NetNat -ErrorAction SilentlyContinue)
$hasOurs = $false
foreach ($n in $nats) {{
    if ($n.InternalIPInterfaceAddressPrefix -eq $cidr) {{
        $hasOurs = $true
        $notes += ('NAT=' + $n.Name)
        break
    }}
}}
if (-not $hasOurs) {{
    if ($nats.Count -eq 0) {{
        try {{
            New-NetNat -Name 'LanRelayNAT' -InternalIPInterfaceAddressPrefix $cidr -ErrorAction Stop | Out-Null
            $notes += 'NAT=LanRelayNAT(created)'
        }} catch {{
            Write-Output ('FAIL: ' + $_.Exception.Message)
            exit 2
        }}
    }} else {{
        $existing = ($nats | ForEach-Object {{ $_.Name + ':' + $_.InternalIPInterfaceAddressPrefix }}) -join ','
        Write-Output ('FAIL: Existing NetNat conflict (' + $existing + ')')
        exit 3
    }}
}}

$fwCheck = netsh advfirewall firewall show rule name="LanRelay Gateway Transit" 2>&1
if ($LASTEXITCODE -ne 0) {{
    netsh advfirewall firewall add rule name="LanRelay Gateway Transit" dir=in action=allow remoteip=$cidr profile=any | Out-Null
    $notes += 'FW=created'
}} else {{
    $notes += 'FW=ok'
}}
Write-Output ('OK: ' + ($notes -join ', '))
"""
    rc, out = _run_net_cmd(
        ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", ps_script],
        timeout=20.0,
    )
    if rc == 0 and "OK:" in out:
        return True, out.strip()
    return False, out or f"configure_gateway_nat failed ({rc})"


def apply_route(prefix_cidr: str, next_hop_ip: str, metric: int = 20, if_index: Optional[int] = None) -> bool:
    """Добавляет (или обновляет) маршрут IPv4 через шлюз/интерфейс LanRelay."""
    if sys.platform != "win32":
        return False
    try:
        net = ipaddress.IPv4Network(prefix_cidr, strict=False)
    except ValueError:
        return False
    # Для on-link L3 TUN (nexthop=0.0.0.0) netsh надёжнее route.exe на адаптерах Wintun
    if if_index and int(if_index) > 0 and next_hop_ip == "0.0.0.0":
        norm_cidr = str(net)
        m_val = str(max(1, int(metric)))
        rc_n, _ = _run_net_cmd(
            ["netsh", "interface", "ipv4", "add", "route", norm_cidr, f"interface={int(if_index)}", "nexthop=0.0.0.0", f"metric={m_val}", "store=active"]
        )
        if rc_n == 0:
            return True
        rc_s, _ = _run_net_cmd(
            ["netsh", "interface", "ipv4", "set", "route", norm_cidr, f"interface={int(if_index)}", "nexthop=0.0.0.0", f"metric={m_val}", "store=active"]
        )
        if rc_s == 0:
            return True
    args = [
        str(net.network_address),
        "mask",
        str(net.netmask),
        next_hop_ip,
        "metric",
        str(max(1, int(metric))),
    ]
    if if_index and int(if_index) > 0:
        args.extend(["IF", str(int(if_index))])
    rc, _ = _run_net_cmd(["route", "add", *args])
    if rc == 0:
        return True
    rc2, _ = _run_net_cmd(["route", "change", *args])
    return rc2 == 0


def remove_route(prefix_cidr: str, next_hop_ip: Optional[str] = None, if_index: Optional[int] = None) -> bool:
    """Удаляет маршрут IPv4."""
    if sys.platform != "win32":
        return False
    try:
        net = ipaddress.IPv4Network(prefix_cidr, strict=False)
    except ValueError:
        return False
    ok_netsh = False
    if if_index and int(if_index) > 0 and next_hop_ip == "0.0.0.0":
        rc_n, _ = _run_net_cmd(
            ["netsh", "interface", "ipv4", "delete", "route", str(net), f"interface={int(if_index)}", "store=active"]
        )
        ok_netsh = rc_n == 0
    cmd = ["route", "delete", str(net.network_address), "mask", str(net.netmask)]
    if next_hop_ip:
        cmd.append(next_hop_ip)
    if if_index and int(if_index) > 0:
        cmd.extend(["IF", str(int(if_index))])
    rc, _ = _run_net_cmd(cmd)
    return ok_netsh or (rc == 0)


class WintunAdapter:
    """Высокоуровневая обёртка над адаптером и сессией Wintun."""

    def __init__(self, name: str = "LanDesk LanRelay", tunnel_type: str = "LanRelay") -> None:
        self.name = name
        self.tunnel_type = tunnel_type
        self._lock = threading.RLock()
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
        with self._lock:
            if not self.is_active:
                return None
            dll = self._dll
            session = self._session
            read_event = self._read_event
            pkt_size = wintypes.DWORD(0)
            ptr = dll.WintunReceivePacket(session, ctypes.byref(pkt_size))
            if ptr:
                try:
                    return ctypes.string_at(ptr, pkt_size.value)
                finally:
                    dll.WintunReleaseReceivePacket(session, ptr)
        if read_event and timeout_ms > 0:
            ctypes.windll.kernel32.WaitForSingleObject(read_event, wintypes.DWORD(timeout_ms))
            with self._lock:
                if not self.is_active:
                    return None
                pkt_size = wintypes.DWORD(0)
                ptr = self._dll.WintunReceivePacket(self._session, ctypes.byref(pkt_size))
                if ptr:
                    try:
                        return ctypes.string_at(ptr, pkt_size.value)
                    finally:
                        self._dll.WintunReleaseReceivePacket(self._session, ptr)
        return None

    def write_packet(self, data: bytes) -> bool:
        if not data:
            return False
        with self._lock:
            if not self.is_active:
                return False
            ptr = self._dll.WintunAllocateSendPacket(self._session, wintypes.DWORD(len(data)))
            if not ptr:
                return False
            ctypes.memmove(ptr, data, len(data))
            self._dll.WintunSendPacket(self._session, ptr)
            return True

    def close(self) -> None:
        with self._lock:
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
