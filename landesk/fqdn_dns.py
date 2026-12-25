"""Локальный FQDN DNS-прокси и таблица VRF-маршрутизации LanRelay (с защитой от петель)."""

from __future__ import annotations

import ipaddress
import socket
import struct
import threading
from typing import Callable, Dict, List, Optional, Tuple

from .wintun_drv import bind_socket_to_interface

DEFAULT_BYPASS_DOMAINS = ("*.hostnet.space",)


def _group_distance(rt: Dict) -> int:
    try:
        d = int(rt.get("group_distance") or 10)
    except (TypeError, ValueError):
        return 10
    if d <= 0:
        return 10
    return min(255, d)


def _normalize_domain(name: str) -> str:
    return (name or "").strip().lower().rstrip(".")


def match_domain_pattern(domain: str, pattern: str) -> bool:
    """Проверяет совпадение FQDN с точным именем или wildcard (*.example.com)."""
    d = _normalize_domain(domain)
    p = _normalize_domain(pattern)
    if not d or not p:
        return False
    if p.startswith("*."):
        suffix = p[2:]
        return d == suffix or d.endswith("." + suffix)
    return d == p


def _read_dns_name(packet: bytes, offset: int) -> Tuple[str, int]:
    """Читает доменное имя RFC 1035 с поддержкой сжатия (compression pointers)."""
    labels: List[str] = []
    jumped = False
    orig_next = offset
    seen = set()
    length = len(packet)

    while offset < length:
        if offset in seen:
            break
        seen.add(offset)
        ln = packet[offset]
        if ln == 0:
            if not jumped:
                orig_next = offset + 1
            break
        if (ln & 0xC0) == 0xC0:
            if offset + 1 >= length:
                break
            ptr = ((ln & 0x3F) << 8) | packet[offset + 1]
            if not jumped:
                orig_next = offset + 2
            jumped = True
            offset = ptr
            continue
        offset += 1
        if offset + ln > length:
            break
        labels.append(packet[offset : offset + ln].decode("ascii", errors="ignore"))
        offset += ln
    return _normalize_domain(".".join(labels)), orig_next


def parse_dns_query(packet: bytes) -> Optional[Tuple[int, str, int]]:
    """Разбирает DNS-запрос: возвращает (tx_id, qname, qtype)."""
    if len(packet) < 12:
        return None
    tx_id, _flags, qdcount = struct.unpack("!HHH", packet[:6])
    if qdcount < 1:
        return None
    qname, off = _read_dns_name(packet, 12)
    if not qname or off + 4 > len(packet):
        return None
    qtype, _qclass = struct.unpack("!HH", packet[off : off + 4])
    return tx_id, qname, qtype


def parse_dns_a_answers(packet: bytes) -> Tuple[str, List[str]]:
    """Извлекает имя запроса и все IPv4-ответы типа A (qtype=1) из DNS-ответа."""
    if len(packet) < 12:
        return "", []
    _tx_id, _flags, qdcount, ancount = struct.unpack("!HHHH", packet[:8])
    off = 12
    qname = ""
    for i in range(qdcount):
        name, off = _read_dns_name(packet, off)
        if i == 0:
            qname = name
        off += 4
        if off > len(packet):
            return qname, []

    ips: List[str] = []
    for _ in range(ancount):
        if off >= len(packet):
            break
        _rname, off = _read_dns_name(packet, off)
        if off + 10 > len(packet):
            break
        rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", packet[off : off + 10])
        off += 10
        if off + rdlen > len(packet):
            break
        if rtype == 1 and rdlen == 4:
            ips.append(socket.inet_ntoa(packet[off : off + 4]))
        off += rdlen
    return qname, ips


def build_dns_query(tx_id: int, domain: str, qtype: int = 1) -> bytes:
    """Формирует простой DNS-запрос (удобно для тестов и проверок)."""
    hdr = struct.pack("!HHHHHH", tx_id & 0xFFFF, 0x0100, 1, 0, 0, 0)
    parts = [p.encode("ascii") for p in _normalize_domain(domain).split(".") if p]
    q = b"".join(bytes([len(p)]) + p for p in parts) + b"\x00"
    return hdr + q + struct.pack("!HH", qtype, 1)


def build_dns_a_response(query: bytes, ips: List[str], ttl: int = 60) -> bytes:
    """Формирует DNS-ответ с A-записями для заданного запроса (для тестов/кэша)."""
    parsed = parse_dns_query(query)
    if parsed is None:
        return b""
    tx_id, _qname, _qtype = parsed
    # Find end of question section
    _name, qend = _read_dns_name(query, 12)
    qend += 4
    question = query[12:qend]
    hdr = struct.pack("!HHHHHH", tx_id, 0x8180, 1, len(ips), 0, 0)
    answers = bytearray()
    for ip_str in ips:
        try:
            raw_ip = socket.inet_aton(ip_str)
        except OSError:
            continue
        answers += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, ttl, 4) + raw_ip
    return hdr + question + bytes(answers)


class VrfRouterTable:
    """Потокобезопасный вычислитель VRF-политик (bypass -> FQDN -> subnet -> exit failover)."""

    def __init__(self, self_device_id: str = "") -> None:
        self._lock = threading.RLock()
        self._self_device_id = "".join(ch for ch in (self_device_id or "") if ch.isdigit())
        self._bypass_domains: List[str] = list(DEFAULT_BYPASS_DOMAINS)
        self._domain_routes: List[Dict] = []
        self._domain_rules_sig: set = set()
        self._domain_ip_next_hop: Dict[str, str] = {}
        self._subnet_routes: List[Tuple[ipaddress.IPv4Network, Dict]] = []
        self._exit_routes: List[Dict] = []
        self._exit_mode: str = "auto"  # "auto" | "off" | "<peer_ip>"
        self._online_by_ip: Dict[str, bool] = {}

    def set_exit_mode(self, mode: str) -> None:
        m = str(mode or "auto").strip()
        if not m:
            m = "auto"
        with self._lock:
            self._exit_mode = m

    def get_exit_mode(self) -> str:
        with self._lock:
            return self._exit_mode

    def _pick_route_from_list(self, candidates: List[Dict]) -> Tuple[str, bool]:
        if not candidates:
            return "", False
        for rt in candidates:
            pip = str(rt.get("primary_ip") or "").strip()
            bip = str(rt.get("backup_ip") or "").strip()
            if pip and self._online_by_ip.get(pip, True):
                return pip, False
            if bip and self._online_by_ip.get(bip, False):
                return bip, True
        return self._pick_next_hop(candidates[0])

    def _resolve_active_exit_locked(self) -> Tuple[str, bool]:
        if self._exit_mode == "off":
            return "", False
        if self._exit_mode == "auto":
            return self._pick_route_from_list(self._exit_routes)
        return self._exit_mode, False

    def update(
        self,
        vrf_routes: List[Dict],
        bypass_domains: Optional[List[str]] = None,
        peers: Optional[List[Dict]] = None,
    ) -> None:
        online_map: Dict[str, bool] = {}
        for p in peers or []:
            vip = str(p.get("virtual_ip") or "").strip()
            if vip:
                online_map[vip] = bool(p.get("online"))

        bypass = list(DEFAULT_BYPASS_DOMAINS)
        for bd in bypass_domains or []:
            norm = _normalize_domain(str(bd))
            if norm and norm not in bypass:
                bypass.append(norm)

        dom_routes: List[Dict] = []
        dom_sig = set()
        sub_routes: List[Tuple[ipaddress.IPv4Network, Dict]] = []
        exit_rts: List[Dict] = []

        for rt in vrf_routes or []:
            kind = str(rt.get("kind") or "").strip().lower()
            target = str(rt.get("target") or "").strip()
            primary_id = str(rt.get("primary_device_id") or "").strip()
            gd = _group_distance(rt)
            if kind == "domain" and target:
                norm_t = _normalize_domain(target)
                if norm_t:
                    item = dict(rt)
                    item["target"] = norm_t
                    item["group_distance"] = gd
                    dom_routes.append(item)
                    dom_sig.add((norm_t, str(item.get("primary_ip") or "").strip(), str(item.get("backup_ip") or "").strip(), gd))
            elif kind == "subnet" and target:
                try:
                    net = ipaddress.IPv4Network(target, strict=False)
                    item = dict(rt)
                    item["group_distance"] = gd
                    sub_routes.append((net, item))
                except ValueError:
                    continue
            elif kind == "exit":
                # Self-loop guard: gateway never routes 0.0.0.0/0 back into itself
                if self._self_device_id and primary_id == self._self_device_id:
                    continue
                item = dict(rt)
                item["group_distance"] = gd
                exit_rts.append(item)

        # Exact domains before wildcards, then lowest group_distance first
        dom_routes.sort(key=lambda r: (1 if str(r.get("target") or "").startswith("*.") else 0, _group_distance(r), str(r.get("target") or "")))
        # Longest prefix match first for subnets, then lowest group_distance
        sub_routes.sort(key=lambda item: (-item[0].prefixlen, _group_distance(item[1])))
        # Exit nodes ordered by lowest group_distance
        exit_rts.sort(key=_group_distance)

        with self._lock:
            self._bypass_domains = bypass
            self._domain_routes = dom_routes
            if dom_sig != self._domain_rules_sig:
                self._domain_ip_next_hop.clear()
                self._domain_rules_sig = dom_sig
            self._subnet_routes = sub_routes
            self._exit_routes = exit_rts
            self._online_by_ip = online_map

    def has_domain_routes(self) -> bool:
        with self._lock:
            return bool(self._domain_routes)

    def static_domain_targets(self) -> List[Tuple[str, str]]:
        """Возвращает (domain, next_hop) для не-wildcard доменных правил вне списка bypass."""
        with self._lock:
            by_target: Dict[str, List[Dict]] = {}
            for rt in self._domain_routes:
                target = str(rt.get("target") or "").strip()
                if not target or target.startswith("*."):
                    continue
                if any(match_domain_pattern(target, pat) for pat in self._bypass_domains):
                    continue
                by_target.setdefault(target, []).append(rt)
            out: List[Tuple[str, str]] = []
            for target, candidates in by_target.items():
                nh, _ = self._pick_route_from_list(candidates)
                if nh:
                    out.append((target, nh))
            return out

    def register_domain_ips(self, ips: List[str], next_hop: str) -> bool:
        """Регистрирует динамические IPv4 -> next_hop для доменных правил (пропускает 100.64.0.0/10)."""
        nh = (next_hop or "").strip()
        if not nh:
            return False
        try:
            ipaddress.IPv4Address(nh)
        except ValueError:
            return False
        cgnat = ipaddress.IPv4Network("100.64.0.0/10")
        changed = False
        with self._lock:
            for raw in ips or []:
                ip_s = str(raw or "").strip()
                try:
                    addr = ipaddress.IPv4Address(ip_s)
                except ValueError:
                    continue
                if addr in cgnat:
                    continue
                if self._domain_ip_next_hop.get(ip_s) != nh:
                    self._domain_ip_next_hop[ip_s] = nh
                    changed = True
        return changed

    def domain_host_routes(self) -> List[Tuple[str, str]]:
        """Возвращает отсортированный список (ip, next_hop) для активных /32 доменных маршрутов."""
        with self._lock:
            return sorted(self._domain_ip_next_hop.items(), key=lambda item: item[0])

    def _pick_next_hop(self, rt: Dict) -> Tuple[str, bool]:
        primary_ip = str(rt.get("primary_ip") or "").strip()
        backup_ip = str(rt.get("backup_ip") or "").strip()
        if primary_ip and self._online_by_ip.get(primary_ip, True):
            return primary_ip, False
        if backup_ip and self._online_by_ip.get(backup_ip, False):
            return backup_ip, True
        if primary_ip:
            return primary_ip, False
        if backup_ip:
            return backup_ip, True
        return "", False

    def should_bypass_domain(self, domain: str) -> bool:
        with self._lock:
            for pat in self._bypass_domains:
                if match_domain_pattern(domain, pat):
                    return True
        return False

    def resolve_domain_route(self, domain: str) -> Dict:
        """Возвращает решение для домена: bypass | tunnel | direct."""
        d = _normalize_domain(domain)
        if not d:
            return {"action": "direct", "domain": d}
        with self._lock:
            # 1. Bypass domains ALWAYS evaluated first to prevent relay loops
            for pat in self._bypass_domains:
                if match_domain_pattern(d, pat):
                    return {"action": "bypass", "domain": d, "pattern": pat}
            # 2. Exact domain rules take precedence over wildcard; ties broken by lowest group_distance & online health
            exact_hits = [r for r in self._domain_routes if not str(r.get("target") or "").startswith("*.") and match_domain_pattern(d, str(r.get("target") or ""))]
            wild_hits = [r for r in self._domain_routes if str(r.get("target") or "").startswith("*.") and match_domain_pattern(d, str(r.get("target") or ""))]
            hits = exact_hits if exact_hits else wild_hits
            if hits:
                nh, failover = self._pick_route_from_list(hits)
                if nh:
                    chosen = hits[0]
                    return {
                        "action": "tunnel",
                        "kind": "domain",
                        "domain": d,
                        "target": chosen.get("target"),
                        "next_hop": nh,
                        "failover": failover,
                    }
            # 3. Fallback to Exit Node if configured / forced locally
            nh, failover = self._resolve_active_exit_locked()
            if nh:
                return {
                    "action": "tunnel",
                    "kind": "exit",
                    "domain": d,
                    "target": "0.0.0.0/0",
                    "next_hop": nh,
                    "failover": failover,
                }
        return {"action": "direct", "domain": d}

    def resolve_ip_route(self, ip_str: str) -> Dict:
        """Возвращает решение по IPv4 (longest-prefix subnet match, затем exit node)."""
        try:
            addr = ipaddress.IPv4Address(ip_str)
        except ValueError:
            return {"action": "direct", "ip": ip_str}
        with self._lock:
            dom_nh = self._domain_ip_next_hop.get(ip_str)
            if dom_nh:
                return {
                    "action": "tunnel",
                    "kind": "domain",
                    "ip": ip_str,
                    "target": f"{ip_str}/32",
                    "next_hop": dom_nh,
                    "failover": False,
                }
            sub_hits: List[Tuple[ipaddress.IPv4Network, Dict]] = []
            best_prefix = -1
            for net, rt in self._subnet_routes:
                if addr in net:
                    if best_prefix < 0:
                        best_prefix = net.prefixlen
                    if net.prefixlen == best_prefix:
                        sub_hits.append((net, rt))
                    else:
                        break
            if sub_hits:
                nh, failover = self._pick_route_from_list([item[1] for item in sub_hits])
                if nh:
                    return {
                        "action": "tunnel",
                        "kind": "subnet",
                        "ip": ip_str,
                        "target": str(sub_hits[0][0]),
                        "next_hop": nh,
                        "failover": failover,
                    }
            nh, failover = self._resolve_active_exit_locked()
            if nh:
                return {
                    "action": "tunnel",
                    "kind": "exit",
                    "ip": ip_str,
                    "target": "0.0.0.0/0",
                    "next_hop": nh,
                    "failover": failover,
                }
        return {"action": "direct", "ip": ip_str}

    def get_bypass_domains(self) -> List[str]:
        with self._lock:
            return list(self._bypass_domains)


class FqdnDnsProxy:
    """UDP DNS-прокси (обычно 100.64.0.1:53) с динамическими /32 маршрутами по FQDN."""

    def __init__(
        self,
        router: VrfRouterTable,
        listen_host: str = "100.64.0.1",
        listen_port: int = 53,
        upstream: Tuple[str, int] = ("1.1.1.1", 53),
        physical_if_index: Optional[int] = None,
        on_route_discovered: Optional[Callable[[str, str, str], None]] = None,
    ) -> None:
        self.router = router
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.upstream = upstream
        self.physical_if_index = physical_if_index
        self.on_route_discovered = on_route_discovered
        self._sock: Optional[socket.socket] = None
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.bound_port: int = 0

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind((self.listen_host, self.listen_port))
        sock.settimeout(0.5)
        self._sock = sock
        self.bound_port = sock.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True, name="LanRelayDns")
        self._thread.start()

    def _serve(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                data, client_addr = self._sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            resp = self.handle_query(data)
            if resp:
                try:
                    self._sock.sendto(resp, client_addr)
                except OSError:
                    pass

    def handle_query(self, data: bytes) -> bytes:
        parsed = parse_dns_query(data)
        if parsed is None:
            return b""
        _tx_id, qname, _qtype = parsed
        decision = self.router.resolve_domain_route(qname)

        up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            bind_socket_to_interface(up, self.physical_if_index)
            up.settimeout(2.5)
            up.sendto(data, self.upstream)
            resp, _ = up.recvfrom(4096)
        except OSError:
            return b""
        finally:
            up.close()

        if decision.get("action") == "tunnel" and decision.get("kind") == "domain" and decision.get("next_hop"):
            _rname, ips = parse_dns_a_answers(resp)
            nh = str(decision["next_hop"])
            if ips:
                self.router.register_domain_ips(ips, nh)
            if self.on_route_discovered:
                for ip_str in ips:
                    try:
                        self.on_route_discovered(ip_str, nh, qname)
                    except Exception:
                        pass
        return resp

    def stop(self) -> None:
        self._stop.set()
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.5)
        self._thread = None
