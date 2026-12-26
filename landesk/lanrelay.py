"""Клиент и агент LanRelay (100.64.0.0/10, Zero-Trust Join-коды, X25519+AES-256-GCM, VRF)."""

from __future__ import annotations

import base64
import http.client
import ipaddress
import json
import os
import platform
import socket
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .config import SecretBox, get_lanrelay_data_dir
from .fqdn_dns import (
    DEFAULT_BYPASS_DOMAINS,
    FqdnDnsProxy,
    VrfRouterTable,
    build_dns_query,
    parse_dns_a_answers,
)
from .lanrelay_fw import LanRelayFirewall
from .lanrelay_nat import UserspaceGatewayNat
from .network import get_primary_local_ip
from .relay import _create_ssl_context
from .wintun_drv import (
    WintunAdapter,
    WintunError,
    apply_route,
    bind_socket_to_interface,
    configure_adapter_ip,
    configure_gateway_nat,
    get_adapter_interface_index,
    get_physical_default_gateway,
    get_physical_interface_index,
    remove_route,
    set_adapter_dns,
    set_adapter_metric,
)


def _is_lanrelay_ip(ip_str: str) -> bool:
    """Точная проверка принадлежности IPv4-адреса пулу RFC 6598 (100.64.0.0/10)."""
    parts = (ip_str or "").strip().split(".")
    if len(parts) != 4:
        return False
    try:
        b0, b1, b2, b3 = (int(p) for p in parts)
    except ValueError:
        return False
    return b0 == 100 and 64 <= b1 <= 127 and 0 <= b2 <= 255 and 0 <= b3 <= 255

UDP_MAGIC = b"LDR1"
UDP_TYPE_REGISTER = 0x01
UDP_TYPE_REG_RESP = 0x02
UDP_TYPE_RELAY = 0x03
UDP_TYPE_PUNCH_REQ = 0x04
UDP_TYPE_PUNCH_RES = 0x05


class LanRelayError(RuntimeError):
    """Ошибка API или туннеля LanRelay."""


class PeerCrypto:
    """E2E-шифрование пакетов между пирами: X25519 + HKDF-SHA256 + AES-256-GCM."""

    def __init__(self, private_key_raw: Optional[bytes] = None) -> None:
        if private_key_raw and len(private_key_raw) == 32:
            self._priv = X25519PrivateKey.from_private_bytes(private_key_raw)
        else:
            self._priv = X25519PrivateKey.generate()
        self._pub = self._priv.public_key()
        self._lock = threading.Lock()
        self._key_cache: Dict[str, AESGCM] = {}

    @classmethod
    def load_or_create(cls, box: SecretBox, key_file: Optional[Path] = None) -> "PeerCrypto":
        path = Path(key_file) if key_file is not None else (get_lanrelay_data_dir() / "lanrelay_key.enc")
        if path.exists():
            try:
                raw = box.decrypt_bytes(path.read_bytes())
                if len(raw) == 32:
                    return cls(raw)
            except Exception:
                pass
        inst = cls()
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(box.encrypt_bytes(inst.private_key_bytes()))
        except Exception:
            pass
        return inst

    def private_key_bytes(self) -> bytes:
        return self._priv.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )

    def public_key_b64(self) -> str:
        raw = self._pub.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return base64.b64encode(raw).decode("ascii")

    def _derive_aead(self, peer_pub_b64: str) -> AESGCM:
        with self._lock:
            cached = self._key_cache.get(peer_pub_b64)
            if cached is not None:
                return cached
        peer_raw = base64.b64decode(peer_pub_b64)
        peer_pub = X25519PublicKey.from_public_bytes(peer_raw)
        shared = self._priv.exchange(peer_pub)
        key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b"LanDesk-LanRelay-v1",
        ).derive(shared)
        aead = AESGCM(key)
        with self._lock:
            self._key_cache[peer_pub_b64] = aead
        return aead

    def encrypt_for_peer(self, peer_pub_b64: str, plaintext: bytes) -> bytes:
        aead = self._derive_aead(peer_pub_b64)
        nonce = os.urandom(12)
        return nonce + aead.encrypt(nonce, plaintext, None)

    def decrypt_from_peer(self, peer_pub_b64: str, blob: bytes) -> bytes:
        if len(blob) < 28:
            raise ValueError("Ciphertext too short")
        aead = self._derive_aead(peer_pub_b64)
        return aead.decrypt(blob[:12], blob[12:], None)


def _derive_base_origin(relay_url: str) -> Tuple[str, str, int]:
    url = (relay_url or "").strip() or "https://relay.hostnet.space/relay.php"
    if not url.lower().startswith(("http://", "https://")):
        url = "https://" + url
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    host = parsed.hostname or "relay.hostnet.space"
    port = parsed.port or (443 if scheme == "https" else 80)
    return scheme, host, port


class LanRelayApiClient:
    """HTTP-клиент управления LanRelay API (/lanrelay/...)."""

    def __init__(self, relay_url: str, token: str, timeout: float = 6.0) -> None:
        self.scheme, self.host, self.port = _derive_base_origin(relay_url)
        self.token = token or ""
        self.timeout = timeout

    def _req(self, method: str, path: str, payload: Optional[Dict] = None) -> Dict:
        headers = {"X-Relay-Token": self.token, "Connection": "close"}
        body = None
        if payload is not None:
            body = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"

        conn: Optional[http.client.HTTPConnection] = None
        try:
            if self.scheme == "https":
                conn = http.client.HTTPSConnection(
                    self.host,
                    self.port,
                    timeout=self.timeout,
                    context=_create_ssl_context(),
                )
            else:
                conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
            conn.request(method, path, body=body, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
        except Exception as exc:
            raise LanRelayError(str(exc)) from exc
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

        try:
            data = json.loads(raw.decode("utf-8", errors="replace"))
        except Exception as exc:
            raise LanRelayError(f"Invalid server response ({resp.status})") from exc
        if resp.status >= 400 or not data.get("ok"):
            raise LanRelayError(str(data.get("error") or f"HTTP {resp.status}"))
        return data

    def register_device_key(
        self,
        device_id: str,
        pub_key_b64: str,
        hostname: str = "",
        local_ip: str = "",
        is_gateway: bool = False,
    ) -> Dict:
        dev = "".join(ch for ch in device_id if ch.isdigit())
        return self._req(
            "POST",
            f"/lanrelay/device/{dev}/key",
            {
                "pub_key": pub_key_b64,
                "hostname": hostname or platform.node(),
                "local_ip": local_ip or get_primary_local_ip(),
                "is_gateway": bool(is_gateway),
            },
        )

    def get_device_config(self, device_id: str) -> Dict:
        dev = "".join(ch for ch in device_id if ch.isdigit())
        return self._req("GET", f"/lanrelay/device/{dev}/config")

    def join_group(self, device_id: str, join_code: str, role: str = "member") -> Dict:
        dev = "".join(ch for ch in device_id if ch.isdigit())
        return self._req(
            "POST",
            "/lanrelay/join",
            {"device_id": dev, "join_code": join_code.strip().upper(), "role": role},
        )

    def leave_group(self, device_id: str, group_id: str) -> Dict:
        dev = "".join(ch for ch in device_id if ch.isdigit())
        return self._req("POST", "/lanrelay/leave", {"device_id": dev, "group_id": group_id})


@dataclass
class LanRelaySnapshot:
    virtual_ip: str = ""
    tunnel_state: str = "stopped"  # "stopped" | "starting" | "active" | "error"
    last_error: str = ""
    groups: List[Dict] = field(default_factory=list)
    peers: List[Dict] = field(default_factory=list)
    vrf_routes: List[Dict] = field(default_factory=list)
    bypass_domains: List[str] = field(default_factory=lambda: list(DEFAULT_BYPASS_DOMAINS))
    udp_endpoint: str = ""
    nat_status: str = ""
    fw_stats: Dict = field(default_factory=dict)
    tx_bytes: int = 0
    rx_bytes: int = 0
    active_exit_hop: str = ""
    applied_routes: List[str] = field(default_factory=list)


class LanRelayAgent:
    """Фоновый агент виртуальной сети LanRelay (конфиг, STUN, Wintun, FQDN DNS)."""

    def __init__(
        self,
        device_id: str,
        relay_url: str,
        token: str,
        secret_box: SecretBox,
        udp_host: str = "relay.hostnet.space",
        udp_port: int = 5981,
        is_gateway: bool = True,
        firewall: Optional[LanRelayFirewall] = None,
        exit_mode: str = "auto",
        local_routes: Optional[List[Dict]] = None,
        key_file: Optional[Path] = None,
        on_update: Optional[Callable[[LanRelaySnapshot], None]] = None,
        is_service_owner: bool = False,
        delegate_to_service: bool = False,
    ) -> None:
        self.device_id = "".join(ch for ch in device_id if ch.isdigit())
        self.api = LanRelayApiClient(relay_url, token)
        self.crypto = PeerCrypto.load_or_create(secret_box, key_file=key_file)
        self.udp_host = udp_host or "relay.hostnet.space"
        self.udp_port = int(udp_port or 5981)
        self.is_gateway = bool(is_gateway)
        self.firewall: LanRelayFirewall = firewall if firewall is not None else LanRelayFirewall()
        self.on_update = on_update
        self._is_service_owner = bool(is_service_owner)
        self._delegate_to_service = bool(delegate_to_service)
        self._exit_mode: str = str(exit_mode or "auto").strip() or "auto"
        self._local_routes: List[Dict] = [dict(r) for r in (local_routes or []) if isinstance(r, dict)]
        self._cloud_vrf_routes: List[Dict] = []

        self.router = VrfRouterTable(self_device_id=self.device_id)
        self.router.set_exit_mode(self._exit_mode)
        self._lock = threading.RLock()
        self._snap = LanRelaySnapshot()
        self._stop = threading.Event()
        self._poll_thread: Optional[threading.Thread] = None
        self._udp_sock: Optional[socket.socket] = None
        self._udp_addr: Optional[Tuple[str, int]] = None
        self._adapter: Optional[WintunAdapter] = None
        self._dns_proxy: Optional[FqdnDnsProxy] = None
        self._gateway_nat: Optional[UserspaceGatewayNat] = None
        self._phys_if: Optional[int] = None
        self._phys_gw: Optional[str] = None
        self._tun_if: Optional[int] = None
        self._applied_routes: List[Tuple[str, str]] = []
        self._applied_domain_routes: List[Tuple[str, str]] = []
        self._exit_routes_applied: List[Tuple[str, str, Optional[int]]] = []
        self._dns_resolve_inflight = threading.Lock()
        self._peer_pub_by_ip: Dict[str, str] = {}
        self._tunnel_stop = threading.Event()
        self._tun_threads: List[threading.Thread] = []
        self._tx_bytes: int = 0
        self._rx_bytes: int = 0

    def _compute_active_exit_hop(self, my_vip: str) -> str:
        try:
            dec = self.router.resolve_ip_route("1.1.1.1")
            nh = str(dec.get("next_hop") or "").strip()
            if dec.get("action") == "tunnel" and dec.get("kind") == "exit" and nh and nh != my_vip:
                return nh
        except Exception:
            pass
        return ""

    def snapshot(self) -> LanRelaySnapshot:
        with self._lock:
            my_vip = self._snap.virtual_ip
            active_hop = self._snap.active_exit_hop
            tx_b = self._tx_bytes
            rx_b = self._rx_bytes
            snap = LanRelaySnapshot(
                virtual_ip=my_vip,
                tunnel_state=self._snap.tunnel_state,
                last_error=self._snap.last_error,
                groups=list(self._snap.groups),
                peers=list(self._snap.peers),
                vrf_routes=list(self._snap.vrf_routes),
                bypass_domains=list(self._snap.bypass_domains),
                udp_endpoint=self._snap.udp_endpoint,
                nat_status=self._snap.nat_status,
                fw_stats=self.firewall.stats(),
                tx_bytes=tx_b,
                rx_bytes=rx_b,
                active_exit_hop=active_hop,
                applied_routes=list(self._snap.applied_routes),
            )
        if not self._delegated_to_service():
            snap.active_exit_hop = self._compute_active_exit_hop(snap.virtual_ip)
        return snap

    def _emit(self) -> None:
        if self.on_update:
            try:
                self.on_update(self.snapshot())
            except Exception:
                pass

    def start(self) -> None:
        if self._poll_thread and self._poll_thread.is_alive():
            return
        self._stop.clear()
        self._poll_thread = threading.Thread(target=self._poll_loop, daemon=True, name="LanRelayAgent")
        self._poll_thread.start()

    def stop(self) -> None:
        self._stop.set()
        self.stop_tunnel()
        if self._udp_sock:
            try:
                self._udp_sock.close()
            except OSError:
                pass
            self._udp_sock = None
        if self._poll_thread and self._poll_thread.is_alive():
            self._poll_thread.join(timeout=2.0)
        self._poll_thread = None

    def _send_packet_to_peer(self, peer_vip: str, ipv4_pkt: bytes) -> None:
        """Шифрует готовый IPv4-пакет и отправляет его пиру через UDP-плоскость."""
        with self._lock:
            my_vip = self._snap.virtual_ip
            peer_pub = self._peer_pub_by_ip.get(peer_vip)
            sock = self._udp_sock
            addr = self._udp_addr
        if not my_vip or not peer_pub or not sock or not addr:
            return
        try:
            enc = self.crypto.encrypt_for_peer(peer_pub, ipv4_pkt)
            hdr = UDP_MAGIC + bytes([UDP_TYPE_RELAY]) + socket.inet_aton(my_vip) + socket.inet_aton(peer_vip)
            sock.sendto(hdr + enc, addr)
            with self._lock:
                self._tx_bytes += len(ipv4_pkt)
        except Exception:
            pass

    def _ensure_gateway_nat(self) -> str:
        if self.is_gateway:
            if self._gateway_nat is None:
                nat = UserspaceGatewayNat(
                    send_to_peer=self._send_packet_to_peer,
                    phys_if_index=self._phys_if,
                    tun_if_index=self._tun_if,
                )
                nat.start()
                self._gateway_nat = nat
            return "Userspace NAT (TCP/UDP/ICMP)"
        if self._gateway_nat is not None:
            try:
                self._gateway_nat.stop()
            except Exception:
                pass
            self._gateway_nat = None
        return ""

    def _delegated_to_service(self) -> bool:
        """True, если трафиком, UDP-портом и X25519-ключом владеет фоновая служба LanRelayService."""
        if self._is_service_owner or not self._delegate_to_service:
            return False
        try:
            from .lanrelay_service import is_lanrelay_service_active

            return bool(is_lanrelay_service_active())
        except Exception:
            return False

    def set_gateway(self, enabled: bool) -> None:
        self.is_gateway = bool(enabled)
        if self._delegated_to_service():
            try:
                from .lanrelay_service import write_lanrelay_runtime_prefs

                write_lanrelay_runtime_prefs(is_gateway=self.is_gateway)
            except Exception:
                pass
            return
        if self._adapter is not None and self._adapter.is_active:
            nat_msg = self._ensure_gateway_nat()
            with self._lock:
                self._snap.nat_status = nat_msg
            self._emit()
        threading.Thread(target=self.refresh_now, daemon=True).start()

    def _merged_routes(self, cloud_routes: List[Dict]) -> List[Dict]:
        merged = [dict(r) for r in (cloud_routes or [])]
        for lr in self._local_routes:
            item = dict(lr)
            item["local"] = True
            merged.append(item)
        return merged

    def set_routing_prefs(
        self,
        *,
        exit_mode: Optional[str] = None,
        local_routes: Optional[List[Dict]] = None,
    ) -> None:
        with self._lock:
            if exit_mode is not None:
                self._exit_mode = str(exit_mode or "auto").strip() or "auto"
                self.router.set_exit_mode(self._exit_mode)
            if local_routes is not None:
                self._local_routes = [dict(r) for r in local_routes if isinstance(r, dict)]
            merged = self._merged_routes(self._cloud_vrf_routes)
            peers = list(self._snap.peers)
            bypass = list(self._snap.bypass_domains)
            self._snap.vrf_routes = merged
            is_active = self._snap.tunnel_state == "active"
        self.router.update(merged, bypass_domains=bypass, peers=peers)
        if self._delegated_to_service():
            try:
                from .lanrelay_service import write_lanrelay_runtime_prefs

                write_lanrelay_runtime_prefs(exit_mode=self._exit_mode, local_routes=self._local_routes)
            except Exception:
                pass
            self._emit()
            return
        if is_active:
            try:
                self._reconcile_subnet_routes()
            except Exception:
                pass
        self._emit()

    def refresh_now(self) -> LanRelaySnapshot:
        if self._delegated_to_service():
            try:
                from .lanrelay_service import read_lanrelay_service_status

                svc = read_lanrelay_service_status() or {}
                if svc.get("running"):
                    groups = svc.get("groups") or []
                    peers = svc.get("peers") or []
                    vrf_routes = svc.get("vrf_routes") or []
                    cloud_only = [r for r in vrf_routes if not r.get("local")]
                    bypass = svc.get("bypass_domains") or list(DEFAULT_BYPASS_DOMAINS)
                    vip = str(svc.get("virtual_ip") or "")
                    merged = self._merged_routes(cloud_only)
                    self.router.update(merged, bypass_domains=bypass, peers=peers)
                    with self._lock:
                        if vip:
                            self._snap.virtual_ip = vip
                        self._cloud_vrf_routes = cloud_only
                        self._snap.groups = groups
                        self._snap.peers = peers
                        self._snap.vrf_routes = merged
                        self._snap.bypass_domains = bypass
                        self._snap.tunnel_state = str(svc.get("tunnel_state") or "active")
                        self._snap.nat_status = str(svc.get("nat_status") or "")
                        self._snap.last_error = str(svc.get("last_error") or "")
                        try:
                            self._tx_bytes = int(svc.get("tx_bytes") or 0)
                            self._rx_bytes = int(svc.get("rx_bytes") or 0)
                        except (TypeError, ValueError):
                            pass
                        svc_hop = svc.get("active_exit_hop")
                        self._snap.active_exit_hop = (
                            str(svc_hop) if svc_hop is not None else self._compute_active_exit_hop(self._snap.virtual_ip)
                        )
                        if isinstance(svc.get("applied_routes"), list):
                            self._snap.applied_routes = [str(x) for x in svc.get("applied_routes") or []]
                    self._emit()
                    return self.snapshot()
            except Exception:
                pass
            # Read-only fallback: NEVER overwrite the service's X25519 pub_key or is_gateway on relay
            try:
                cfg = self.api.get_device_config(self.device_id).get("config") or {}
                groups = cfg.get("groups") or []
                peers = cfg.get("peers") or []
                vrf_routes = cfg.get("vrf_routes") or []
                bypass = cfg.get("bypass_domains") or list(DEFAULT_BYPASS_DOMAINS)
                vip = str(cfg.get("virtual_ip") or "")
                merged = self._merged_routes(vrf_routes)
                self.router.update(merged, bypass_domains=bypass, peers=peers)
                with self._lock:
                    if vip:
                        self._snap.virtual_ip = vip
                    self._cloud_vrf_routes = list(vrf_routes)
                    self._snap.groups = groups
                    self._snap.peers = peers
                    self._snap.vrf_routes = merged
                    self._snap.bypass_domains = bypass
                self._emit()
            except Exception as exc:
                with self._lock:
                    self._snap.last_error = str(exc)
                self._emit()
            return self.snapshot()

        try:
            reg = self.api.register_device_key(
                self.device_id,
                self.crypto.public_key_b64(),
                hostname=platform.node(),
                local_ip=get_primary_local_ip(),
                is_gateway=self.is_gateway,
            )
            vip = str((reg.get("device") or {}).get("virtual_ip") or "")
            cfg = self.api.get_device_config(self.device_id).get("config") or {}
            groups = cfg.get("groups") or []
            peers = cfg.get("peers") or []
            vrf_routes = cfg.get("vrf_routes") or []
            bypass = cfg.get("bypass_domains") or list(DEFAULT_BYPASS_DOMAINS)
            if cfg.get("virtual_ip"):
                vip = str(cfg["virtual_ip"])

            merged = self._merged_routes(vrf_routes)
            self.router.update(merged, bypass_domains=bypass, peers=peers)
            pub_map: Dict[str, str] = {}
            for p in peers:
                p_ip = str(p.get("virtual_ip") or "").strip()
                p_pub = str(p.get("pub_key") or "").strip()
                if p_ip and p_pub:
                    pub_map[p_ip] = p_pub

            with self._lock:
                self._snap.virtual_ip = vip
                self._cloud_vrf_routes = list(vrf_routes)
                self._snap.groups = groups
                self._snap.peers = peers
                self._snap.vrf_routes = merged
                self._snap.bypass_domains = bypass
                self._peer_pub_by_ip = pub_map
                if self._snap.tunnel_state == "error":
                    self._snap.last_error = ""
                is_active = self._snap.tunnel_state == "active"
            if is_active:
                try:
                    self._reconcile_subnet_routes()
                except Exception:
                    pass
            self._emit()
        except Exception as exc:
            with self._lock:
                self._snap.last_error = str(exc)
            self._emit()
        return self.snapshot()

    def join_group(self, join_code: str) -> Dict:
        res = self.api.join_group(self.device_id, join_code)
        self.refresh_now()
        return res

    def leave_group(self, group_id: str) -> Dict:
        res = self.api.leave_group(self.device_id, group_id)
        self.refresh_now()
        return res

    def _ensure_udp_stun(self) -> None:
        if len(self.device_id) != 9 or self._delegated_to_service():
            return
        try:
            resolved_ip = socket.gethostbyname(self.udp_host)
            self._phys_if = get_physical_interface_index(resolved_ip)
            addr = (resolved_ip, self.udp_port)
            self._udp_addr = addr
            if self._udp_sock is None:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                bind_socket_to_interface(s, self._phys_if)
                try:
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2 * 1024 * 1024)
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 2 * 1024 * 1024)
                except OSError:
                    pass
                s.settimeout(1.0)
                s.bind(("0.0.0.0", 0))
                self._udp_sock = s
            pkt = UDP_MAGIC + bytes([UDP_TYPE_REGISTER]) + self.device_id.encode("ascii")
            self._udp_sock.sendto(pkt, addr)
            if self._snap.tunnel_state != "active":
                try:
                    resp, _ = self._udp_sock.recvfrom(2048)
                    if resp.startswith(UDP_MAGIC) and len(resp) > 5 and resp[4] == UDP_TYPE_REG_RESP:
                        obj = json.loads(resp[5:].decode("utf-8", errors="replace"))
                        if obj.get("ok"):
                            with self._lock:
                                if obj.get("virtual_ip"):
                                    self._snap.virtual_ip = str(obj["virtual_ip"])
                                self._snap.udp_endpoint = str(obj.get("endpoint") or "")
                            self._emit()
                except socket.timeout:
                    pass
        except Exception:
            pass

    def _poll_loop(self) -> None:
        last_stun = 0.0
        while not self._stop.is_set():
            now = time.monotonic()
            if now - last_stun >= 25.0:
                self._ensure_udp_stun()
                last_stun = now
            self.refresh_now()
            if self._snap.tunnel_state == "active":
                self._reconcile_subnet_routes()
            self._stop.wait(10.0)

    def _clear_exit_routes(self) -> None:
        if not self._exit_routes_applied:
            return
        # Сначала удаляем 0.0.0.0/1 и 128.0.0.0/1, затем /32 bypass-маршруты
        for cidr, gw, if_idx in reversed(list(self._exit_routes_applied)):
            try:
                remove_route(cidr, gw, if_index=if_idx)
            except Exception:
                pass
        self._exit_routes_applied.clear()
        if self._tun_if:
            try:
                set_adapter_metric(self._tun_if, None)
            except Exception:
                pass
        if self._dns_proxy is None and self._adapter is not None:
            try:
                set_adapter_dns(self._adapter.name, None)
            except Exception:
                pass

    def _resolve_static_domains_async(self) -> None:
        targets = self.router.static_domain_targets()
        if not targets:
            return
        if not self._dns_resolve_inflight.acquire(blocking=False):
            return

        def _worker() -> None:
            try:
                any_changed = False
                for domain, nh in targets:
                    if self._tunnel_stop.is_set():
                        return
                    ips: List[str] = []
                    for upstream in (("1.1.1.1", 53), ("8.8.8.8", 53)):
                        up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                        try:
                            bind_socket_to_interface(up, self._phys_if)
                            up.settimeout(2.0)
                            tx_id = int.from_bytes(os.urandom(2), "big")
                            up.sendto(build_dns_query(tx_id, domain, qtype=1), upstream)
                            resp, _ = up.recvfrom(4096)
                            _qn, ips = parse_dns_a_answers(resp)
                            if ips:
                                break
                        except OSError:
                            continue
                        finally:
                            try:
                                up.close()
                            except OSError:
                                pass
                    if ips and self.router.register_domain_ips(ips, nh):
                        any_changed = True
                if any_changed and not self._tunnel_stop.is_set() and self._snap.tunnel_state == "active":
                    self._reconcile_subnet_routes()
                    self._emit()
            finally:
                self._dns_resolve_inflight.release()

        threading.Thread(target=_worker, daemon=True, name="LanRelayStaticDns").start()

    def _reconcile_subnet_routes(self) -> None:
        with self._lock:
            routes = list(self._snap.vrf_routes)
            my_vip = self._snap.virtual_ip
            udp_addr = self._udp_addr
            adapter = self._adapter

        if adapter is not None and getattr(adapter, "is_active", False) and not self._tun_if:
            try:
                self._tun_if = get_adapter_interface_index(adapter.name)
            except Exception:
                pass
        if (self._phys_gw is None or not self._phys_if) and udp_addr and udp_addr[0]:
            try:
                gw_ip, gw_if = get_physical_default_gateway(str(udp_addr[0]), exclude_if_index=self._tun_if)
                if gw_ip is not None and gw_if:
                    self._phys_gw = gw_ip
                    self._phys_if = gw_if
            except Exception:
                pass

        applied_summary: List[str] = []

        # 1. Subnet routes (VRF + local) — normalize CIDR, add desired, prune removed
        desired_subnets: List[Tuple[str, str]] = []
        for rt in routes:
            kind = str(rt.get("kind") or "").lower()
            target = str(rt.get("target") or "").strip()
            if kind != "subnet" or not target:
                continue
            try:
                norm_cidr = str(ipaddress.IPv4Network(target, strict=False))
            except ValueError:
                continue
            dec = self.router.resolve_ip_route(norm_cidr.split("/")[0])
            nh = str(dec.get("next_hop") or "")
            if not nh or nh == my_vip:
                continue
            gw = "0.0.0.0" if self._tun_if else nh
            pair = (norm_cidr, gw)
            if pair not in desired_subnets:
                desired_subnets.append(pair)
            if pair not in self._applied_routes:
                if apply_route(norm_cidr, gw, metric=5, if_index=self._tun_if):
                    self._applied_routes.append(pair)
            if pair in self._applied_routes:
                applied_summary.append(f"SUBNET {norm_cidr} → {nh}")
        for old_cidr, old_gw in list(self._applied_routes):
            if "/" in old_cidr and not old_cidr.endswith("/32") and (old_cidr, old_gw) not in desired_subnets:
                remove_route(old_cidr, old_gw, if_index=self._tun_if)
                self._applied_routes.remove((old_cidr, old_gw))

        # 2. Domain routes (FQDN / wildcard) — dynamic FqdnDnsProxy + static DNS + /32 sync
        has_domains = self.router.has_domain_routes()
        if has_domains and adapter is not None and getattr(adapter, "is_active", False) and my_vip:
            if self._dns_proxy is None:
                cand = FqdnDnsProxy(
                    router=self.router,
                    listen_host=my_vip,
                    listen_port=53,
                    physical_if_index=self._phys_if,
                    on_route_discovered=self._on_dns_route,
                )
                try:
                    cand.start()
                    self._dns_proxy = cand
                    set_adapter_dns(adapter.name, my_vip)
                except OSError:
                    self._dns_proxy = None
            self._resolve_static_domains_async()
        elif not has_domains and self._dns_proxy is not None:
            try:
                self._dns_proxy.stop()
            except Exception:
                pass
            self._dns_proxy = None
            for old_cidr, old_gw in list(self._applied_domain_routes):
                remove_route(old_cidr, old_gw, if_index=self._tun_if)
            self._applied_domain_routes.clear()
            if adapter is not None:
                if self._exit_routes_applied:
                    set_adapter_dns(adapter.name, "1.1.1.1", secondary_dns="8.8.8.8")
                else:
                    set_adapter_dns(adapter.name, None)

        desired_dom_pairs: List[Tuple[str, str]] = []
        for dom_ip, nh in self.router.domain_host_routes():
            if not nh or nh == my_vip:
                continue
            cidr = f"{dom_ip}/32"
            gw = "0.0.0.0" if self._tun_if else nh
            pair = (cidr, gw)
            desired_dom_pairs.append(pair)
            if pair not in self._applied_domain_routes:
                if apply_route(cidr, gw, metric=5, if_index=self._tun_if):
                    self._applied_domain_routes.append(pair)
            if pair in self._applied_domain_routes:
                applied_summary.append(f"DOMAIN {cidr} → {nh}")
        for old_cidr, old_gw in list(self._applied_domain_routes):
            if (old_cidr, old_gw) not in desired_dom_pairs:
                remove_route(old_cidr, old_gw, if_index=self._tun_if)
                self._applied_domain_routes.remove((old_cidr, old_gw))

        # 3. Exit Node (0.0.0.0/1 + 128.0.0.0/1) with mandatory anti-loop /32 bypass routes (PPPoE-safe)
        exit_dec = self.router.resolve_ip_route("1.1.1.1")
        want_exit = (
            exit_dec.get("action") == "tunnel"
            and exit_dec.get("kind") == "exit"
            and bool(exit_dec.get("next_hop"))
            and str(exit_dec.get("next_hop")) != my_vip
            and bool(self._tun_if)
        )
        if want_exit:
            if not self._exit_routes_applied and self._phys_gw is not None and self._phys_if:
                relay_ip = str(udp_addr[0]) if udp_addr and udp_addr[0] else ""
                bypass_ips: List[str] = []
                if relay_ip and not _is_lanrelay_ip(relay_ip):
                    bypass_ips.append(relay_ip)
                for host in (self.udp_host, "desk.hostnet.space", "lan.hostnet.space"):
                    if not host:
                        continue
                    try:
                        resolved = socket.gethostbyname(host)
                        if resolved and not _is_lanrelay_ip(resolved) and resolved not in bypass_ips:
                            bypass_ips.append(resolved)
                    except OSError:
                        pass

                relay_bypass_ok = False
                for bip in bypass_ips:
                    cidr = f"{bip}/32"
                    if apply_route(cidr, self._phys_gw, metric=5, if_index=self._phys_if):
                        self._exit_routes_applied.append((cidr, self._phys_gw, self._phys_if))
                        if not relay_ip or bip == relay_ip:
                            relay_bypass_ok = True

                if relay_bypass_ok:
                    for split_cidr in ("0.0.0.0/1", "128.0.0.0/1"):
                        if apply_route(split_cidr, "0.0.0.0", metric=15, if_index=self._tun_if):
                            self._exit_routes_applied.append((split_cidr, "0.0.0.0", self._tun_if))
                    if self._dns_proxy is None and adapter is not None:
                        set_adapter_dns(adapter.name, "1.1.1.1", secondary_dns="8.8.8.8")
            if self._exit_routes_applied:
                applied_summary.insert(0, f"EXIT 0.0.0.0/0 → {exit_dec.get('next_hop')}")
        elif self._exit_routes_applied:
            self._clear_exit_routes()

        # Keep Wintun metric low whenever any tunnel route (exit, subnet, or domain) is active
        if self._tun_if:
            any_active = bool(self._exit_routes_applied or self._applied_routes or self._applied_domain_routes or has_domains)
            if any_active:
                set_adapter_metric(self._tun_if, 5)
            else:
                set_adapter_metric(self._tun_if, None)

        with self._lock:
            self._snap.applied_routes = applied_summary

    def _on_dns_route(self, ip_str: str, next_hop: str, _domain: str) -> None:
        self.router.register_domain_ips([ip_str], next_hop)
        cidr = f"{ip_str}/32"
        gw = "0.0.0.0" if self._tun_if else next_hop
        if (cidr, gw) in self._applied_domain_routes:
            return
        if apply_route(cidr, gw, metric=5, if_index=self._tun_if):
            self._applied_domain_routes.append((cidr, gw))
            with self._lock:
                entry = f"DOMAIN {cidr} → {next_hop}"
                if entry not in self._snap.applied_routes:
                    self._snap.applied_routes.append(entry)

    def start_tunnel(self) -> Tuple[bool, str]:
        snap = self.refresh_now()
        if not snap.virtual_ip:
            msg = snap.last_error or "No virtual IP assigned yet"
            with self._lock:
                self._snap.tunnel_state = "error"
                self._snap.last_error = msg
            self._emit()
            return False, msg

        with self._lock:
            if self._snap.tunnel_state == "active":
                return True, ""
            self._snap.tunnel_state = "starting"
            self._snap.last_error = ""
        self._emit()

        try:
            self._ensure_udp_stun()
            if self._udp_addr and self._udp_addr[0]:
                gw_ip, gw_if = get_physical_default_gateway(self._udp_addr[0])
                if gw_ip is not None and gw_if:
                    self._phys_gw = gw_ip
                    self._phys_if = gw_if
            adapter = WintunAdapter()
            adapter.open()
            ok, err = configure_adapter_ip(adapter.name, snap.virtual_ip, prefix=10, dns_ip=None, mtu=1380)
            if not ok:
                adapter.close()
                raise WintunError(err)
            self._tun_if = get_adapter_interface_index(adapter.name)

            dns_proxy = None
            has_domain_routes = any(str(rt.get("kind") or "").lower() == "domain" for rt in snap.vrf_routes)
            if has_domain_routes:
                cand = FqdnDnsProxy(
                    router=self.router,
                    listen_host=snap.virtual_ip,
                    listen_port=53,
                    physical_if_index=self._phys_if,
                    on_route_discovered=self._on_dns_route,
                )
                try:
                    cand.start()
                    dns_proxy = cand
                    set_adapter_dns(adapter.name, snap.virtual_ip)
                except OSError:
                    dns_proxy = None

            nat_msg = self._ensure_gateway_nat()

            self._tunnel_stop.clear()
            self._adapter = adapter
            self._dns_proxy = dns_proxy
            t1 = threading.Thread(target=self._tun_to_udp_loop, daemon=True, name="LanRelayTx")
            t2 = threading.Thread(target=self._udp_to_tun_loop, daemon=True, name="LanRelayRx")
            self._tun_threads = [t1, t2]
            t1.start()
            t2.start()

            with self._lock:
                self._snap.tunnel_state = "active"
                self._snap.last_error = ""
                self._snap.nat_status = nat_msg
            self._reconcile_subnet_routes()
            self._emit()
            return True, ""
        except Exception as exc:
            msg = str(exc)
            with self._lock:
                self._snap.tunnel_state = "error"
                self._snap.last_error = msg
            self._emit()
            return False, msg

    def stop_tunnel(self) -> None:
        self._tunnel_stop.set()
        if self._gateway_nat is not None:
            try:
                self._gateway_nat.stop()
            except Exception:
                pass
            self._gateway_nat = None
        if self._dns_proxy:
            self._dns_proxy.stop()
            self._dns_proxy = None
        self._clear_exit_routes()
        for cidr, nh in list(self._applied_domain_routes):
            remove_route(cidr, nh, if_index=self._tun_if)
        self._applied_domain_routes.clear()
        for cidr, nh in list(self._applied_routes):
            remove_route(cidr, nh, if_index=self._tun_if)
        self._applied_routes.clear()
        with self._lock:
            self._snap.applied_routes = []
        self._tun_if = None
        threads = list(self._tun_threads)
        self._tun_threads.clear()
        for th in threads:
            if th is not threading.current_thread():
                th.join(timeout=1.5)
        if self._adapter:
            self._adapter.close()
            self._adapter = None
        with self._lock:
            if self._snap.tunnel_state != "stopped":
                self._snap.tunnel_state = "stopped"
        self._emit()

    def _tun_to_udp_loop(self) -> None:
        while not self._tunnel_stop.is_set() and self._adapter and self._adapter.is_active:
            pkt = self._adapter.read_packet(timeout_ms=200)
            if not pkt or len(pkt) < 20 or (pkt[0] >> 4) != 4:
                continue
            with self._lock:
                my_vip = self._snap.virtual_ip
            if not my_vip:
                continue
            src_ip = socket.inet_ntoa(pkt[12:16])
            dst_ip = socket.inet_ntoa(pkt[16:20])
            is_transit_reply = self.is_gateway and (src_ip != my_vip) and _is_lanrelay_ip(dst_ip)
            if not is_transit_reply and not self.firewall.check_packet(pkt, "out"):
                continue

            # Resolve next-hop for subnet/exit traffic outside 100.64.0.0/10
            next_hop = dst_ip
            if not _is_lanrelay_ip(dst_ip):
                dec = self.router.resolve_ip_route(dst_ip)
                if dec.get("action") != "tunnel" or not dec.get("next_hop"):
                    continue
                next_hop = str(dec["next_hop"])

            with self._lock:
                peer_pub = self._peer_pub_by_ip.get(next_hop)
            if not peer_pub or not self._udp_sock or not self._udp_addr:
                continue
            try:
                enc = self.crypto.encrypt_for_peer(peer_pub, pkt)
                # Always put our own virtual IP in the outer LDR1 header so transit replies
                # (e.g. src=1.1.1.1 -> dst=100.71.x.y) pass relay ACL and decrypt on the peer.
                hdr = UDP_MAGIC + bytes([UDP_TYPE_RELAY]) + socket.inet_aton(my_vip) + socket.inet_aton(next_hop)
                self._udp_sock.sendto(hdr + enc, self._udp_addr)
                with self._lock:
                    self._tx_bytes += len(pkt)
            except Exception:
                pass

    def _udp_to_tun_loop(self) -> None:
        while not self._tunnel_stop.is_set() and self._udp_sock:
            try:
                data, _ = self._udp_sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            if len(data) < 14 or not data.startswith(UDP_MAGIC):
                continue
            ptype = data[4]
            if ptype == UDP_TYPE_REG_RESP:
                try:
                    obj = json.loads(data[5:].decode("utf-8", errors="replace"))
                    if obj.get("ok"):
                        with self._lock:
                            self._snap.udp_endpoint = str(obj.get("endpoint") or "")
                except Exception:
                    pass
                continue
            if ptype != UDP_TYPE_RELAY or not self._adapter or not self._adapter.is_active:
                continue
            src_ip = socket.inet_ntoa(data[5:9])
            with self._lock:
                peer_pub = self._peer_pub_by_ip.get(src_ip)
                my_vip = self._snap.virtual_ip
            if not peer_pub:
                continue
            try:
                plain = self.crypto.decrypt_from_peer(peer_pub, data[13:])
                if len(plain) < 20 or (plain[0] >> 4) != 4:
                    continue
                with self._lock:
                    self._rx_bytes += len(plain)
                inner_dst = socket.inet_ntoa(plain[16:20])
                is_transit_req = self.is_gateway and bool(my_vip) and (inner_dst != my_vip)
                if is_transit_req:
                    if self._gateway_nat is not None:
                        self._gateway_nat.handle_packet(src_ip, plain)
                    continue
                if not self.firewall.check_packet(plain, "in"):
                    continue
                self._adapter.write_packet(plain)
            except Exception:
                pass
