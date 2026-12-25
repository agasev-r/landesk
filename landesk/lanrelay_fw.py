"""Легковаговий stateful фаєрвол для віртуальних мереж LanRelay (100.64.0.0/10)."""

from __future__ import annotations

import ipaddress
import secrets
import socket
import struct
import threading
import time
from collections import deque
from dataclasses import asdict, dataclass
from typing import Deque, Dict, List, Optional, Tuple

_PROTO_MAP = {
    1: "icmp",
    6: "tcp",
    17: "udp",
}
_FLOW_TTL_SEC = 120.0
_MAX_RECENT_BLOCKED = 30


@dataclass
class FirewallRule:
    id: str = ""
    enabled: bool = True
    action: str = "allow"      # "allow" | "deny"
    direction: str = "in"      # "in" | "out" | "both"
    protocol: str = "tcp"      # "any" | "tcp" | "udp" | "icmp"
    ports: str = ""            # "", "3389", "80,443", "8000-8080"
    peer: str = ""             # "", "100.64.1.5", "100.64.1.0/24"
    comment: str = ""

    def __post_init__(self) -> None:
        if not self.id:
            self.id = secrets.token_hex(4)
        self.action = "deny" if str(self.action).lower() == "deny" else "allow"
        d = str(self.direction).lower()
        self.direction = d if d in ("in", "out", "both") else "in"
        p = str(self.protocol).lower()
        self.protocol = p if p in ("any", "tcp", "udp", "icmp") else "any"
        self.ports = (self.ports or "").strip()
        self.peer = (self.peer or "").strip()
        self.comment = (self.comment or "").strip()

    def to_dict(self) -> Dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict) -> "FirewallRule":
        return cls(
            id=str(data.get("id") or ""),
            enabled=bool(data.get("enabled", True)),
            action=str(data.get("action") or "allow"),
            direction=str(data.get("direction") or "in"),
            protocol=str(data.get("protocol") or "tcp"),
            ports=str(data.get("ports") or ""),
            peer=str(data.get("peer") or ""),
            comment=str(data.get("comment") or ""),
        )


def parse_ipv4_packet(pkt: bytes) -> Optional[Tuple[str, str, str, int, int, bool]]:
    """Розбирає IPv4-пакет: (src_ip, dst_ip, proto_name, src_port, dst_port, is_syn_only)."""
    if not pkt or len(pkt) < 20 or (pkt[0] >> 4) != 4:
        return None
    ihl = (pkt[0] & 0x0F) * 4
    if ihl < 20 or len(pkt) < ihl:
        return None
    proto_num = pkt[9]
    proto = _PROTO_MAP.get(proto_num, f"ip:{proto_num}")
    src_ip = socket.inet_ntoa(pkt[12:16])
    dst_ip = socket.inet_ntoa(pkt[16:20])
    src_port = 0
    dst_port = 0
    is_syn_only = False
    if proto in ("tcp", "udp") and len(pkt) >= ihl + 4:
        src_port, dst_port = struct.unpack("!HH", pkt[ihl : ihl + 4])
        if proto == "tcp" and len(pkt) >= ihl + 14:
            flags = pkt[ihl + 13]
            is_syn_only = bool(flags & 0x02) and not bool(flags & 0x10)
    return src_ip, dst_ip, proto, src_port, dst_port, is_syn_only


def _port_matches(port: int, spec: str) -> bool:
    s = (spec or "").strip()
    if not s or s == "*":
        return True
    for part in s.split(","):
        tok = part.strip()
        if not tok:
            continue
        if "-" in tok:
            bounds = tok.split("-", 1)
            try:
                lo, hi = int(bounds[0].strip()), int(bounds[1].strip())
                if lo <= port <= hi:
                    return True
            except ValueError:
                continue
        else:
            try:
                if port == int(tok):
                    return True
            except ValueError:
                continue
    return False


def _peer_matches(ip_str: str, peer_spec: str) -> bool:
    s = (peer_spec or "").strip()
    if not s or s == "*":
        return True
    try:
        addr = ipaddress.IPv4Address(ip_str)
        if "/" in s:
            return addr in ipaddress.IPv4Network(s, strict=False)
        return addr == ipaddress.IPv4Address(s)
    except ValueError:
        return False


class LanRelayFirewall:
    """Потокобезпечний stateful-фаєрвол для віртуальних інтерфейсів LanRelay."""

    def __init__(
        self,
        *,
        enabled: bool = True,
        default_in: str = "allow",
        allow_icmp: bool = True,
        rules: Optional[List[FirewallRule]] = None,
    ) -> None:
        self._lock = threading.RLock()
        self.enabled: bool = bool(enabled)
        self.default_in: str = "deny" if str(default_in).lower() == "deny" else "allow"
        self.allow_icmp: bool = bool(allow_icmp)
        self.rules: List[FirewallRule] = list(rules or [])
        self._flows: Dict[Tuple[str, int, str, int], float] = {}
        self._last_gc: float = 0.0
        self.allowed_in: int = 0
        self.blocked_in: int = 0
        self.allowed_out: int = 0
        self.blocked_out: int = 0
        self.recent_blocked: Deque[Dict] = deque(maxlen=_MAX_RECENT_BLOCKED)

    def apply_preset(self, preset: str) -> None:
        p = (preset or "").strip().lower()
        with self._lock:
            if p == "open":
                self.default_in = "allow"
                self.allow_icmp = True
            elif p == "strict":
                self.default_in = "deny"
                self.allow_icmp = True
            elif p == "stealth":
                self.default_in = "deny"
                self.allow_icmp = False

    def add_rule(self, rule: FirewallRule) -> None:
        with self._lock:
            self.rules.append(rule)

    def remove_rule(self, rule_id: str) -> bool:
        with self._lock:
            before = len(self.rules)
            self.rules = [r for r in self.rules if r.id != rule_id]
            return len(self.rules) != before

    def stats(self) -> Dict:
        with self._lock:
            return {
                "enabled": self.enabled,
                "default_in": self.default_in,
                "allow_icmp": self.allow_icmp,
                "rules_count": len(self.rules),
                "allowed_in": self.allowed_in,
                "blocked_in": self.blocked_in,
                "allowed_out": self.allowed_out,
                "blocked_out": self.blocked_out,
                "recent_blocked": list(self.recent_blocked),
            }

    def to_dict(self) -> Dict:
        with self._lock:
            return {
                "enabled": self.enabled,
                "default_in": self.default_in,
                "allow_icmp": self.allow_icmp,
                "rules": [r.to_dict() for r in self.rules],
            }

    @classmethod
    def from_dict(cls, data: Dict) -> "LanRelayFirewall":
        raw_rules = data.get("rules") if isinstance(data, dict) else []
        parsed_rules = [FirewallRule.from_dict(r) for r in (raw_rules or []) if isinstance(r, dict)]
        return cls(
            enabled=bool(data.get("enabled", True)) if isinstance(data, dict) else True,
            default_in=str(data.get("default_in", "allow")) if isinstance(data, dict) else "allow",
            allow_icmp=bool(data.get("allow_icmp", True)) if isinstance(data, dict) else True,
            rules=parsed_rules,
        )

    def _gc_flows_locked(self, now: float) -> None:
        if now - self._last_gc < 30.0:
            return
        self._last_gc = now
        cutoff = now - _FLOW_TTL_SEC
        expired = [k for k, ts in self._flows.items() if ts < cutoff]
        for k in expired:
            self._flows.pop(k, None)

    def _record_block_locked(self, direction: str, peer: str, proto: str, port: int, reason: str) -> None:
        if direction == "in":
            self.blocked_in += 1
        else:
            self.blocked_out += 1
        self.recent_blocked.appendleft(
            {
                "ts": time.strftime("%H:%M:%S"),
                "dir": direction,
                "peer": peer,
                "proto": proto,
                "port": port,
                "reason": reason,
            }
        )

    def _match_rule_locked(self, direction: str, peer: str, proto: str, target_port: int) -> Optional[FirewallRule]:
        for rule in self.rules:
            if not rule.enabled:
                continue
            if rule.direction != "both" and rule.direction != direction:
                continue
            if rule.protocol != "any" and rule.protocol != proto:
                continue
            if rule.peer and not _peer_matches(peer, rule.peer):
                continue
            if rule.ports and proto in ("tcp", "udp") and not _port_matches(target_port, rule.ports):
                continue
            if rule.ports and proto not in ("tcp", "udp"):
                continue
            return rule
        return None

    def check_packet(self, pkt: bytes, direction: str) -> bool:
        """Проверяє IPv4-пакет. Повертає True (дозволено) або False (заблоковано)."""
        dir_norm = "out" if direction == "out" else "in"
        with self._lock:
            if not self.enabled:
                if dir_norm == "in":
                    self.allowed_in += 1
                else:
                    self.allowed_out += 1
                return True

            parsed = parse_ipv4_packet(pkt)
            if parsed is None:
                self._record_block_locked(dir_norm, "?", "non-ipv4", 0, "invalid")
                return False

            src_ip, dst_ip, proto, src_port, dst_port, is_syn_only = parsed
            now = time.monotonic()
            self._gc_flows_locked(now)

            if dir_norm == "out":
                peer = dst_ip
                target_port = dst_port
                rule = self._match_rule_locked("out", peer, proto, target_port)
                if rule is not None and rule.action == "deny":
                    self._record_block_locked("out", peer, proto, target_port, rule.comment or "rule")
                    return False
                if proto in ("tcp", "udp") and src_port > 0 and dst_port > 0:
                    self._flows[(proto, src_port, dst_ip, dst_port)] = now
                self.allowed_out += 1
                return True

            # Incoming packet
            peer = src_ip
            target_port = dst_port
            # Stateful reply check: return traffic to an outbound connection we initiated is always allowed
            if proto in ("tcp", "udp") and not is_syn_only:
                flow_key = (proto, dst_port, src_ip, src_port)
                ts = self._flows.get(flow_key)
                if ts is not None and (now - ts) <= _FLOW_TTL_SEC:
                    self._flows[flow_key] = now
                    self.allowed_in += 1
                    return True

            rule = self._match_rule_locked("in", peer, proto, target_port)
            if rule is not None:
                if rule.action == "allow":
                    self.allowed_in += 1
                    return True
                self._record_block_locked("in", peer, proto, target_port, rule.comment or "rule")
                return False

            if proto == "icmp":
                if self.allow_icmp:
                    self.allowed_in += 1
                    return True
                self._record_block_locked("in", peer, proto, 0, "icmp_blocked")
                return False

            if self.default_in == "allow":
                self.allowed_in += 1
                return True
            self._record_block_locked("in", peer, proto, target_port, "default_deny")
            return False
