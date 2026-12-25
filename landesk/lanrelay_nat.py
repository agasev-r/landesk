"""Універсальний Userspace Exit-Node NAT (UDP, TCP, ICMP) для LanRelay.

Працює на будь-якій Windows 10/11 (Home, Pro, Server) без Hyper-V, WinNAT та ICS:
приймає розшифровані IPv4-пакети від пірів (наприклад Android LanRelay.apk),
відкриває реальні OS-сокети через фізичний інтерфейс і повертає валідні
IPv4-відповіді назад у тунель.
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import ipaddress
import os
import secrets
import selectors
import socket
import struct
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

from .wintun_drv import bind_socket_to_interface

TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10

_MAX_UDP_FLOWS = 512
_MAX_TCP_FLOWS = 512
_MAX_CONCURRENT_PINGS = 8
_UDP_IDLE_SEC = 60.0
_TCP_IDLE_SEC = 300.0
_TCP_CLOSING_SEC = 15.0
_TCP_MSS = 1340
_TCP_CHUNK = 1300
_TCP_MAX_UNACKED_SEGS = 32
_TCP_MAX_UNACKED_BYTES = 40 * 1024
_TCP_MAX_OOO_SEGS = 32
_TCP_RTO_BASE_SEC = 0.35
_TCP_MAX_RETRIES = 6


def _checksum16(data: bytes) -> int:
    """RFC 1071 Internet checksum (16-bit one's complement)."""
    if len(data) & 1:
        data = data + b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _seq_lt(a: int, b: int) -> bool:
    return ((a - b) & 0xFFFFFFFF) >= 0x80000000


def _seq_le(a: int, b: int) -> bool:
    return a == b or _seq_lt(a, b)


def _seq_gt(a: int, b: int) -> bool:
    return _seq_lt(b, a)


def _is_target_allowed(dst_ip: str, allow_loopback: bool = False) -> bool:
    """Забороняє пірам звертатися до loopback/multicast/link-local адрес шлюзу."""
    try:
        addr = ipaddress.IPv4Address(dst_ip)
    except ValueError:
        return False
    first = int(addr.packed[0])
    if first == 0 or first >= 224:
        return False
    if addr.is_link_local:
        return False
    if addr.is_loopback and not allow_loopback:
        return False
    return True


def _build_ipv4_header(src_ip: str, dst_ip: str, proto: int, payload_len: int, ip_id: int = 0) -> bytes:
    total_len = 20 + payload_len
    hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        ip_id & 0xFFFF,
        0x4000,  # Don't Fragment
        64,
        proto,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    csum = _checksum16(hdr)
    return hdr[:10] + struct.pack("!H", csum) + hdr[12:]


def build_ipv4_udp_packet(
    src_ip: str,
    src_port: int,
    dst_ip: str,
    dst_port: int,
    payload: bytes,
    ip_id: int = 0,
) -> bytes:
    """Формує валідний IPv4/UDP пакет із коректними контрольними сумами."""
    udp_len = 8 + len(payload)
    src_b = socket.inet_aton(src_ip)
    dst_b = socket.inet_aton(dst_ip)
    udp_hdr0 = struct.pack("!HHHH", src_port & 0xFFFF, dst_port & 0xFFFF, udp_len, 0)
    pseudo = src_b + dst_b + struct.pack("!BBH", 0, 17, udp_len)
    csum = _checksum16(pseudo + udp_hdr0 + payload)
    if csum == 0:
        csum = 0xFFFF
    udp_hdr = struct.pack("!HHHH", src_port & 0xFFFF, dst_port & 0xFFFF, udp_len, csum)
    ip_hdr = _build_ipv4_header(src_ip, dst_ip, 17, udp_len, ip_id=ip_id)
    return ip_hdr + udp_hdr + payload


def build_ipv4_tcp_packet(
    src_ip: str,
    src_port: int,
    dst_ip: str,
    dst_port: int,
    seq: int,
    ack: int,
    flags: int,
    window: int = 65535,
    payload: bytes = b"",
    mss: Optional[int] = None,
    ip_id: int = 0,
) -> bytes:
    """Формує валідний IPv4/TCP пакет із коректними контрольними сумами (без window-scale)."""
    options = b""
    if mss is not None and (flags & TCP_SYN):
        options = struct.pack("!BBH", 2, 4, int(mss) & 0xFFFF)
    data_offset = (20 + len(options)) // 4
    tcp_hdr0 = struct.pack(
        "!HHIIBBHHH",
        src_port & 0xFFFF,
        dst_port & 0xFFFF,
        seq & 0xFFFFFFFF,
        ack & 0xFFFFFFFF,
        (data_offset << 4) & 0xF0,
        flags & 0xFF,
        max(0, min(65535, int(window))),
        0,
        0,
    ) + options
    tcp_len = len(tcp_hdr0) + len(payload)
    src_b = socket.inet_aton(src_ip)
    dst_b = socket.inet_aton(dst_ip)
    pseudo = src_b + dst_b + struct.pack("!BBH", 0, 6, tcp_len)
    csum = _checksum16(pseudo + tcp_hdr0 + payload)
    tcp_hdr = tcp_hdr0[:16] + struct.pack("!H", csum) + tcp_hdr0[18:]
    ip_hdr = _build_ipv4_header(src_ip, dst_ip, 6, tcp_len, ip_id=ip_id)
    return ip_hdr + tcp_hdr + payload


def build_ipv4_icmp_reply(
    src_ip: str,
    dst_ip: str,
    icmp_id: int,
    icmp_seq: int,
    payload: bytes,
    ip_id: int = 0,
) -> bytes:
    """Формує валідний IPv4/ICMP Echo Reply (type=0, code=0)."""
    icmp0 = struct.pack("!BBHHH", 0, 0, 0, icmp_id & 0xFFFF, icmp_seq & 0xFFFF) + payload
    csum = _checksum16(icmp0)
    icmp = icmp0[:2] + struct.pack("!H", csum) + icmp0[4:]
    ip_hdr = _build_ipv4_header(src_ip, dst_ip, 1, len(icmp), ip_id=ip_id)
    return ip_hdr + icmp


@dataclass
class _UdpFlow:
    key: Tuple[str, int, str, int]
    peer_vip: str
    peer_port: int
    dst_ip: str
    dst_port: int
    sock: socket.socket
    last_active: float = field(default_factory=time.monotonic)


@dataclass
class _UnackedSeg:
    seq_start: int
    seq_end: int  # exclusive (accounts for SYN/FIN + payload)
    pkt_bytes: bytes
    payload_len: int
    sent_at: float
    retries: int = 0


class _TcpFlow:
    def __init__(
        self,
        nat: "UserspaceGatewayNat",
        key: Tuple[str, int, str, int],
        peer_vip: str,
        peer_port: int,
        dst_ip: str,
        dst_port: int,
        peer_isn: int,
        peer_window: int,
    ) -> None:
        self.nat = nat
        self.key = key
        self.peer_vip = peer_vip
        self.peer_port = peer_port
        self.dst_ip = dst_ip
        self.dst_port = dst_port

        self.lock = threading.RLock()
        self.ack_cond = threading.Condition(self.lock)
        self.our_isn = secrets.randbelow(0x7FFFFFFF) + 1
        self.our_seq = self.our_isn
        self.peer_rcv_nxt = (peer_isn + 1) & 0xFFFFFFFF
        self.peer_window = max(_TCP_CHUNK, peer_window or 65535)

        self.state = "connecting"  # connecting | established | closing | closed
        self.peer_fin_seen = False
        self.our_fin_sent = False
        self.sock: Optional[socket.socket] = None
        self.unacked: List[_UnackedSeg] = []
        self.ooo_buf: Dict[int, bytes] = {}
        self.last_active = time.monotonic()

    def _send_tcp(self, seq: int, ack: int, flags: int, payload: bytes = b"", mss: Optional[int] = None) -> bytes:
        pkt = build_ipv4_tcp_packet(
            self.dst_ip,
            self.dst_port,
            self.peer_vip,
            self.peer_port,
            seq=seq,
            ack=ack,
            flags=flags,
            window=65535,
            payload=payload,
            mss=mss,
            ip_id=self.nat._next_ip_id(),
        )
        self.nat._emit_to_peer(self.peer_vip, pkt)
        return pkt

    def start_connect(self) -> None:
        t = threading.Thread(target=self._connect_and_read, daemon=True, name="NatTcp")
        t.start()

    def _connect_and_read(self) -> None:
        sock: Optional[socket.socket] = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(8.0)
            if self.nat._phys_if and not ipaddress.IPv4Address(self.dst_ip).is_loopback:
                bind_socket_to_interface(sock, self.nat._phys_if)
            sock.connect((self.dst_ip, self.dst_port))
            try:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
            sock.settimeout(1.0)
        except Exception:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
            with self.lock:
                if self.state != "closed":
                    self._send_tcp(0, self.peer_rcv_nxt, TCP_RST | TCP_ACK)
                    self.state = "closed"
                    self.ack_cond.notify_all()
            self.nat._remove_tcp_flow(self.key)
            return

        with self.lock:
            if self.state == "closed":
                try:
                    sock.close()
                except OSError:
                    pass
                return
            self.sock = sock
            self.state = "established"
            self.last_active = time.monotonic()
            syn_ack = self._send_tcp(self.our_isn, self.peer_rcv_nxt, TCP_SYN | TCP_ACK, mss=_TCP_MSS)
            self.our_seq = (self.our_isn + 1) & 0xFFFFFFFF
            self.unacked.append(
                _UnackedSeg(
                    seq_start=self.our_isn,
                    seq_end=self.our_seq,
                    pkt_bytes=syn_ack,
                    payload_len=0,
                    sent_at=time.monotonic(),
                )
            )

        # Wait briefly for handshake completion, then pump remote TCP -> peer
        while True:
            with self.lock:
                if self.state == "closed" or self.sock is None:
                    break
                cur_sock = self.sock
            try:
                data = cur_sock.recv(_TCP_CHUNK)
            except socket.timeout:
                continue
            except OSError:
                data = b""

            if not data:
                with self.lock:
                    if self.state != "closed" and not self.our_fin_sent:
                        self.our_fin_sent = True
                        fin_seq = self.our_seq
                        self.our_seq = (self.our_seq + 1) & 0xFFFFFFFF
                        fin_pkt = self._send_tcp(fin_seq, self.peer_rcv_nxt, TCP_FIN | TCP_ACK)
                        self.unacked.append(
                            _UnackedSeg(
                                seq_start=fin_seq,
                                seq_end=self.our_seq,
                                pkt_bytes=fin_pkt,
                                payload_len=0,
                                sent_at=time.monotonic(),
                            )
                        )
                        self.state = "closing"
                        self.last_active = time.monotonic()
                break

            # Respect in-flight unacked cap (simple flow control)
            with self.lock:
                deadline = time.monotonic() + 10.0
                while (
                    self.state != "closed"
                    and (
                        len(self.unacked) >= _TCP_MAX_UNACKED_SEGS
                        or sum(s.payload_len for s in self.unacked) >= _TCP_MAX_UNACKED_BYTES
                    )
                ):
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        break
                    self.ack_cond.wait(timeout=min(0.25, rem))
                if self.state == "closed":
                    break
                seg_seq = self.our_seq
                self.our_seq = (self.our_seq + len(data)) & 0xFFFFFFFF
                pkt_bytes = self._send_tcp(seg_seq, self.peer_rcv_nxt, TCP_PSH | TCP_ACK, payload=data)
                self.unacked.append(
                    _UnackedSeg(
                        seq_start=seg_seq,
                        seq_end=self.our_seq,
                        pkt_bytes=pkt_bytes,
                        payload_len=len(data),
                        sent_at=time.monotonic(),
                    )
                )
                self.last_active = time.monotonic()

    def handle_packet(self, seq: int, ack: int, flags: int, window: int, payload: bytes) -> None:
        if flags & TCP_RST:
            self.close(send_rst=False)
            self.nat._remove_tcp_flow(self.key)
            return

        with self.lock:
            self.last_active = time.monotonic()
            if self.state == "closed":
                return

            if flags & TCP_SYN:
                if self.state == "established":
                    self._send_tcp(self.our_isn, self.peer_rcv_nxt, TCP_SYN | TCP_ACK, mss=_TCP_MSS)
                return

            if window > 0:
                self.peer_window = max(_TCP_CHUNK, window)

            if flags & TCP_ACK:
                self.unacked = [s for s in self.unacked if _seq_gt(s.seq_end, ack)]
                self.ack_cond.notify_all()
                if self.our_fin_sent and self.peer_fin_seen and not self.unacked:
                    self.close(send_rst=False)
                    self.nat._remove_tcp_flow(self.key)
                    return

            need_ack = False
            to_write = bytearray()

            if payload:
                need_ack = True
                if seq == self.peer_rcv_nxt:
                    to_write.extend(payload)
                    self.peer_rcv_nxt = (self.peer_rcv_nxt + len(payload)) & 0xFFFFFFFF
                elif _seq_lt(seq, self.peer_rcv_nxt):
                    end_seq = (seq + len(payload)) & 0xFFFFFFFF
                    if _seq_gt(end_seq, self.peer_rcv_nxt):
                        overlap = (self.peer_rcv_nxt - seq) & 0xFFFFFFFF
                        fresh = payload[overlap:]
                        to_write.extend(fresh)
                        self.peer_rcv_nxt = (self.peer_rcv_nxt + len(fresh)) & 0xFFFFFFFF
                else:
                    gap = (seq - self.peer_rcv_nxt) & 0xFFFFFFFF
                    if gap < 65536 and len(self.ooo_buf) < _TCP_MAX_OOO_SEGS:
                        self.ooo_buf[seq] = payload

                # Drain contiguous buffered out-of-order segments
                while self.peer_rcv_nxt in self.ooo_buf:
                    chunk = self.ooo_buf.pop(self.peer_rcv_nxt)
                    to_write.extend(chunk)
                    self.peer_rcv_nxt = (self.peer_rcv_nxt + len(chunk)) & 0xFFFFFFFF

            fin_to_apply = False
            if (flags & TCP_FIN) and not self.peer_fin_seen:
                fin_seq = (seq + len(payload)) & 0xFFFFFFFF
                if fin_seq == self.peer_rcv_nxt:
                    self.peer_fin_seen = True
                    self.peer_rcv_nxt = (self.peer_rcv_nxt + 1) & 0xFFFFFFFF
                    fin_to_apply = True
                    need_ack = True

            if to_write and self.sock is not None:
                try:
                    self.sock.sendall(bytes(to_write))
                except OSError:
                    self.close(send_rst=True)
                    self.nat._remove_tcp_flow(self.key)
                    return

            if fin_to_apply and self.sock is not None:
                try:
                    self.sock.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                if self.state == "established":
                    self.state = "closing"

            if need_ack:
                self._send_tcp(self.our_seq, self.peer_rcv_nxt, TCP_ACK)

            if self.our_fin_sent and self.peer_fin_seen and not self.unacked:
                self.close(send_rst=False)
                self.nat._remove_tcp_flow(self.key)

    def check_retransmit(self, now: float) -> bool:
        """Повертає False, якщо потік потрібно видалити (вичерпано спроби або idle)."""
        with self.lock:
            if self.state == "closed":
                return False
            idle_limit = _TCP_CLOSING_SEC if self.state == "closing" else _TCP_IDLE_SEC
            if now - self.last_active > idle_limit:
                self.close(send_rst=False)
                return False
            for seg in list(self.unacked):
                rto = _TCP_RTO_BASE_SEC * (1.5 ** seg.retries)
                if now - seg.sent_at >= rto:
                    if seg.retries >= _TCP_MAX_RETRIES:
                        self.close(send_rst=True)
                        return False
                    seg.retries += 1
                    seg.sent_at = now
                    self.nat._emit_to_peer(self.peer_vip, seg.pkt_bytes)
            return True

    def close(self, send_rst: bool = False) -> None:
        with self.lock:
            if self.state == "closed":
                return
            self.state = "closed"
            if send_rst:
                try:
                    self._send_tcp(self.our_seq, self.peer_rcv_nxt, TCP_RST | TCP_ACK)
                except Exception:
                    pass
            s = self.sock
            self.sock = None
            self.unacked.clear()
            self.ooo_buf.clear()
            self.ack_cond.notify_all()
        if s is not None:
            try:
                s.close()
            except OSError:
                pass


class UserspaceGatewayNat:
    """Універсальний userspace NAT-шлюз (UDP + TCP + ICMP Echo) для Exit Node."""

    def __init__(
        self,
        send_to_peer: Callable[[str, bytes], None],
        phys_if_index: Optional[int] = None,
        allow_loopback_for_test: bool = False,
    ) -> None:
        self._send_to_peer = send_to_peer
        self._phys_if = phys_if_index
        self._allow_loopback = bool(allow_loopback_for_test)

        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._selector = selectors.DefaultSelector()
        self._udp_flows: Dict[Tuple[str, int, str, int], _UdpFlow] = {}
        self._tcp_flows: Dict[Tuple[str, int, str, int], _TcpFlow] = {}
        self._ping_sem = threading.Semaphore(_MAX_CONCURRENT_PINGS)
        self._ip_id = secrets.randbelow(65535)
        self._packets_in = 0
        self._packets_out = 0
        self._threads: List[threading.Thread] = []

    def _next_ip_id(self) -> int:
        with self._lock:
            self._ip_id = (self._ip_id + 1) & 0xFFFF
            return self._ip_id

    def _emit_to_peer(self, peer_vip: str, ipv4_pkt: bytes) -> None:
        with self._lock:
            self._packets_out += 1
        try:
            self._send_to_peer(peer_vip, ipv4_pkt)
        except Exception:
            pass

    def start(self) -> None:
        if self._threads:
            return
        self._stop.clear()
        t_udp = threading.Thread(target=self._udp_rx_loop, daemon=True, name="NatUdpRx")
        t_maint = threading.Thread(target=self._maintenance_loop, daemon=True, name="NatMaint")
        self._threads = [t_udp, t_maint]
        t_udp.start()
        t_maint.start()

    def stop(self) -> None:
        self._stop.set()
        for th in list(self._threads):
            th.join(timeout=1.5)
        self._threads.clear()

        with self._lock:
            udp_list = list(self._udp_flows.values())
            self._udp_flows.clear()
            tcp_list = list(self._tcp_flows.values())
            self._tcp_flows.clear()

        for uf in udp_list:
            try:
                self._selector.unregister(uf.sock)
            except Exception:
                pass
            try:
                uf.sock.close()
            except OSError:
                pass
        for tf in tcp_list:
            tf.close(send_rst=False)
        try:
            self._selector.close()
        except Exception:
            pass

    def stats(self) -> Dict[str, int]:
        with self._lock:
            return {
                "udp_flows": len(self._udp_flows),
                "tcp_flows": len(self._tcp_flows),
                "packets_in": self._packets_in,
                "packets_out": self._packets_out,
            }

    def handle_packet(self, peer_vip: str, pkt: bytes) -> None:
        if not pkt or len(pkt) < 20 or (pkt[0] >> 4) != 4:
            return
        ihl = (pkt[0] & 0x0F) * 4
        if ihl < 20 or len(pkt) < ihl:
            return
        total_len = struct.unpack("!H", pkt[2:4])[0]
        if 20 <= total_len <= len(pkt):
            pkt = pkt[:total_len]
        proto = pkt[9]
        dst_ip = socket.inet_ntoa(pkt[16:20])
        if not _is_target_allowed(dst_ip, allow_loopback=self._allow_loopback):
            return

        with self._lock:
            self._packets_in += 1

        if proto == 17:
            self._handle_udp(peer_vip, dst_ip, pkt[ihl:])
        elif proto == 6:
            self._handle_tcp(peer_vip, dst_ip, pkt[ihl:])
        elif proto == 1:
            self._handle_icmp(peer_vip, dst_ip, pkt[ihl:])

    def _handle_udp(self, peer_vip: str, dst_ip: str, seg: bytes) -> None:
        if len(seg) < 8:
            return
        src_port, dst_port, udp_len = struct.unpack("!HHH", seg[:6])
        if udp_len < 8 or udp_len > len(seg):
            payload = seg[8:]
        else:
            payload = seg[8:udp_len]
        key = (peer_vip, src_port, dst_ip, dst_port)

        with self._lock:
            flow = self._udp_flows.get(key)
            if flow is None:
                if len(self._udp_flows) >= _MAX_UDP_FLOWS:
                    oldest = min(self._udp_flows.values(), key=lambda f: f.last_active)
                    self._close_udp_flow_locked(oldest.key)
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.setblocking(False)
                if self._phys_if and not ipaddress.IPv4Address(dst_ip).is_loopback:
                    bind_socket_to_interface(sock, self._phys_if)
                try:
                    sock.bind(("0.0.0.0", 0))
                except OSError:
                    sock.close()
                    return
                flow = _UdpFlow(key=key, peer_vip=peer_vip, peer_port=src_port, dst_ip=dst_ip, dst_port=dst_port, sock=sock)
                self._udp_flows[key] = flow
                try:
                    self._selector.register(sock, selectors.EVENT_READ, data=flow)
                except Exception:
                    self._udp_flows.pop(key, None)
                    sock.close()
                    return
            flow.last_active = time.monotonic()
            sock = flow.sock

        try:
            sock.sendto(payload, (dst_ip, dst_port))
        except OSError:
            with self._lock:
                self._close_udp_flow_locked(key)

    def _close_udp_flow_locked(self, key: Tuple[str, int, str, int]) -> None:
        uf = self._udp_flows.pop(key, None)
        if uf is None:
            return
        try:
            self._selector.unregister(uf.sock)
        except Exception:
            pass
        try:
            uf.sock.close()
        except OSError:
            pass

    def _udp_rx_loop(self) -> None:
        while not self._stop.is_set():
            try:
                events = self._selector.select(timeout=0.2)
            except Exception:
                time.sleep(0.1)
                continue
            for sel_key, _mask in events:
                flow: _UdpFlow = sel_key.data
                try:
                    data, _addr = flow.sock.recvfrom(65535)
                except OSError:
                    continue
                if not data:
                    continue
                with self._lock:
                    flow.last_active = time.monotonic()
                pkt = build_ipv4_udp_packet(
                    flow.dst_ip,
                    flow.dst_port,
                    flow.peer_vip,
                    flow.peer_port,
                    data,
                    ip_id=self._next_ip_id(),
                )
                self._emit_to_peer(flow.peer_vip, pkt)

    def _handle_tcp(self, peer_vip: str, dst_ip: str, seg: bytes) -> None:
        if len(seg) < 20:
            return
        src_port, dst_port, seq, ack, off_byte, flags, window = struct.unpack("!HHIIBBH", seg[:16])
        hdr_len = ((off_byte >> 4) & 0x0F) * 4
        if hdr_len < 20 or hdr_len > len(seg):
            return
        payload = seg[hdr_len:]
        key = (peer_vip, src_port, dst_ip, dst_port)

        with self._lock:
            flow = self._tcp_flows.get(key)
            if flow is None:
                if not (flags & TCP_SYN):
                    if not (flags & TCP_RST):
                        rst = build_ipv4_tcp_packet(
                            dst_ip, dst_port, peer_vip, src_port, ack, (seq + len(payload)) & 0xFFFFFFFF, TCP_RST | TCP_ACK, ip_id=self._next_ip_id()
                        )
                        self._emit_to_peer(peer_vip, rst)
                    return
                if len(self._tcp_flows) >= _MAX_TCP_FLOWS:
                    oldest_key = min(self._tcp_flows.keys(), key=lambda k: self._tcp_flows[k].last_active)
                    old = self._tcp_flows.pop(oldest_key)
                    old.close(send_rst=True)
                flow = _TcpFlow(self, key, peer_vip, src_port, dst_ip, dst_port, peer_isn=seq, peer_window=window)
                self._tcp_flows[key] = flow
                flow.start_connect()
                return

        flow.handle_packet(seq, ack, flags, window, payload)

    def _remove_tcp_flow(self, key: Tuple[str, int, str, int]) -> None:
        with self._lock:
            self._tcp_flows.pop(key, None)

    def _handle_icmp(self, peer_vip: str, dst_ip: str, seg: bytes) -> None:
        if sys.platform != "win32" or len(seg) < 8:
            return
        icmp_type, icmp_code, _csum, icmp_id, icmp_seq = struct.unpack("!BBHHH", seg[:8])
        if icmp_type != 8 or icmp_code != 0:
            return
        payload = seg[8:1200]
        if not self._ping_sem.acquire(blocking=False):
            return

        def _worker() -> None:
            try:
                if self._icmp_echo_win(dst_ip, payload, timeout_ms=2000):
                    reply = build_ipv4_icmp_reply(dst_ip, peer_vip, icmp_id, icmp_seq, payload, ip_id=self._next_ip_id())
                    self._emit_to_peer(peer_vip, reply)
            finally:
                self._ping_sem.release()

        threading.Thread(target=_worker, daemon=True, name="NatIcmp").start()

    @staticmethod
    def _icmp_echo_win(dst_ip: str, payload: bytes, timeout_ms: int = 2000) -> bool:
        try:
            iphlpapi = ctypes.windll.iphlpapi
            iphlpapi.IcmpCreateFile.restype = wintypes.HANDLE
            iphlpapi.IcmpCloseHandle.argtypes = [wintypes.HANDLE]
            iphlpapi.IcmpSendEcho.argtypes = [
                wintypes.HANDLE,
                wintypes.DWORD,
                ctypes.c_void_p,
                wintypes.WORD,
                ctypes.c_void_p,
                ctypes.c_void_p,
                wintypes.DWORD,
                wintypes.DWORD,
            ]
            iphlpapi.IcmpSendEcho.restype = wintypes.DWORD

            h = iphlpapi.IcmpCreateFile()
            if not h or h == wintypes.HANDLE(-1).value:
                return False
            try:
                dst_addr = struct.unpack("<I", socket.inet_aton(dst_ip))[0]
                send_buf = ctypes.create_string_buffer(payload, max(1, len(payload)))
                reply_sz = max(64, 32 + len(payload) + 32)
                reply_buf = ctypes.create_string_buffer(reply_sz)
                cnt = iphlpapi.IcmpSendEcho(
                    h,
                    wintypes.DWORD(dst_addr),
                    send_buf,
                    wintypes.WORD(len(payload)),
                    None,
                    reply_buf,
                    wintypes.DWORD(reply_sz),
                    wintypes.DWORD(timeout_ms),
                )
                return cnt > 0
            finally:
                iphlpapi.IcmpCloseHandle(h)
        except Exception:
            return False

    def _maintenance_loop(self) -> None:
        last_gc = 0.0
        while not self._stop.is_set():
            self._stop.wait(0.15)
            if self._stop.is_set():
                break
            now = time.monotonic()
            with self._lock:
                tcp_items = list(self._tcp_flows.items())
            dead_tcp: List[Tuple[str, int, str, int]] = []
            for k, tf in tcp_items:
                if not tf.check_retransmit(now):
                    dead_tcp.append(k)
            if dead_tcp:
                with self._lock:
                    for k in dead_tcp:
                        self._tcp_flows.pop(k, None)

            if now - last_gc >= 15.0:
                last_gc = now
                with self._lock:
                    stale_udp = [k for k, uf in self._udp_flows.items() if now - uf.last_active > _UDP_IDLE_SEC]
                    for k in stale_udp:
                        self._close_udp_flow_locked(k)
