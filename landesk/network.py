"""Сетевой уровень и E2E-шифрованный бинарный протокол (X25519 + AES-256-GCM)."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import secrets
import socket
import struct
import threading
from enum import IntEnum
from typing import Any, List, Optional, Tuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import DEFAULT_PORT

PROTOCOL_MAGIC = b"LDK1"
MAX_FRAME_SIZE = 32 * 1024 * 1024  # 32 МБ


class MsgType(IntEnum):
    AUTH_REQ = 0x01
    AUTH_RESP = 0x02
    FRAME_FULL = 0x03
    FRAME_TILES = 0x04
    FRAME_ACK = 0x05
    MOUSE_EVENT = 0x06
    KEY_EVENT = 0x07
    STREAM_CONFIG = 0x08
    CLIPBOARD_SET = 0x09
    CLIPBOARD_GET = 0x0A
    FILE_START = 0x0B
    FILE_CHUNK = 0x0C
    FILE_END = 0x0D
    PING = 0x0E
    PONG = 0x0F
    DISCONNECT = 0x10
    FS_REQ = 0x11
    FS_RESP = 0x12
    FILE_DL_START = 0x13
    FILE_DL_CHUNK = 0x14
    FILE_DL_END = 0x15


class ProtocolError(Exception):
    """Ошибка протокола или целостности зашифрованных данных."""


class ConnectionClosedError(ProtocolError):
    """Соединение закрыто удалённой стороной."""


def get_primary_local_ip() -> str:
    """Возвращает основной локальный IPv4-адрес машины в сети."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("8.8.8.8", 80))
        ip = sock.getsockname()[0]
        if ip and not ip.startswith("127."):
            return ip
    except OSError:
        pass
    finally:
        sock.close()

    all_ips = get_all_local_ips()
    for ip in all_ips:
        if not ip.startswith("127."):
            return ip
    return "127.0.0.1"


def get_all_local_ips() -> List[str]:
    """Возвращает список всех локальных IPv4-адресов."""
    ips: List[str] = []
    seen = set()

    def _add(addr: str) -> None:
        if not addr or addr in seen:
            return
        try:
            parsed = ipaddress.IPv4Address(addr)
        except ValueError:
            return
        if parsed.is_link_local:
            return
        seen.add(addr)
        ips.append(addr)

    # Попытка через UDP к шлюзам частных сетей
    for target in ("8.8.8.8", "192.168.1.1", "10.0.0.1", "172.16.0.1"):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect((target, 80))
            _add(s.getsockname()[0])
        except OSError:
            pass
        finally:
            s.close()

    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
            _add(info[4][0])
    except OSError:
        pass

    # Убираем loopback, если есть реальные LAN-адреса
    non_loopback = [ip for ip in ips if not ip.startswith("127.")]
    if non_loopback:
        return non_loopback
    if not ips:
        ips.append("127.0.0.1")
    return ips


_RELAY_ROOM_RE = re.compile(r"^[A-Za-z0-9._-]{2,48}$")
_NINE_DIGITS_RE = re.compile(r"^\d{9}$")


def generate_device_id() -> str:
    """Генерирует 9-значный числовой ID устройства (например '482910345')."""
    return f"{secrets.randbelow(900_000_000) + 100_000_000:09d}"


def format_device_id(device_id: str) -> str:
    """Форматирует 9-значный ID как '482 910 345'."""
    digits = re.sub(r"\D+", "", device_id or "")
    if len(digits) == 9 and digits == (device_id or "").strip():
        return f"{digits[:3]} {digits[3:6]} {digits[6:9]}"
    return (device_id or "").strip()


def parse_relay_address(text: str) -> Optional[str]:
    """Разбирает 9-значный ID ('482 910 345' / '482910345') или 'relay:<ID>'.

    Возвращает нормализованный room ID, либо None если это обычный IPv4 / хост.
    """
    s = (text or "").strip()
    if not s:
        return None
    if s.lower().startswith("relay:"):
        room = s[6:].strip()
        compact = re.sub(r"[\s-]+", "", room)
        if _NINE_DIGITS_RE.match(compact):
            return compact
        if not _RELAY_ROOM_RE.match(room):
            raise ValueError("Некорректный ID (укажите 9 цифр, например 482 910 345).")
        return room

    # Если введены ровно 9 цифр (с пробелами или дефисами) — это ID для Relay
    compact = re.sub(r"[\s-]+", "", s)
    if _NINE_DIGITS_RE.match(compact):
        return compact
    return None


def parse_host_port(text: str, default_port: int = DEFAULT_PORT) -> Tuple[str, int]:
    """Разбирает строку вида '192.168.1.10' или '192.168.1.10:5990'."""
    s = (text or "").strip()
    if not s:
        raise ValueError("IP-адрес не указан.")
    if ":" in s:
        # IPv6 не ожидается в простом формате; берём последний двоеточие
        host_part, port_part = s.rsplit(":", 1)
        host_part = host_part.strip()
        port_part = port_part.strip()
        if not host_part:
            raise ValueError("Не указан IP-адрес.")
        if not port_part.isdigit():
            raise ValueError(f"Некорректный порт: {port_part}")
        port = int(port_part)
        if not (1 <= port <= 65535):
            raise ValueError(f"Порт вне диапазона 1..65535: {port}")
        return host_part, port
    return s, default_port


def recv_exact(sock: socket.socket, n: int) -> bytes:
    """Читает ровно n байт из сокета или выбрасывает ConnectionClosedError."""
    buf = bytearray()
    while len(buf) < n:
        try:
            chunk = sock.recv(n - len(buf))
        except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError) as exc:
            raise ConnectionClosedError("Соединение разорвано.") from exc
        except OSError as exc:
            raise ConnectionClosedError(str(exc)) from exc
        if not chunk:
            raise ConnectionClosedError("Соединение закрыто удалённой стороной.")
        buf.extend(chunk)
    return bytes(buf)


def send_raw_frame(sock: socket.socket, data: bytes) -> None:
    if len(data) > MAX_FRAME_SIZE:
        raise ProtocolError(f"Размер фрейма превышает лимит: {len(data)}")
    header = struct.pack("!I", len(data))
    try:
        sock.sendall(header + data)
    except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError, OSError) as exc:
        raise ConnectionClosedError("Не удалось отправить данные: соединение закрыто.") from exc


def recv_raw_frame(sock: socket.socket) -> bytes:
    header = recv_exact(sock, 4)
    (length,) = struct.unpack("!I", header)
    if length > MAX_FRAME_SIZE:
        raise ProtocolError(f"Некорректная длина фрейма: {length}")
    return recv_exact(sock, length)


def _seq_to_nonce(seq: int) -> bytes:
    # 12-байтный nonce: 4 нулевых байта + 8-байтный монотонный счётчик big-endian
    return b"\x00\x00\x00\x00" + struct.pack("!Q", seq)


class EncryptedChannel:
    """Двусторонний шифрованный канал поверх TCP или произвольного фрейм-транспорта (X25519 + AES-256-GCM)."""

    def __init__(self, sock: Any, is_server: bool):
        self.sock = sock
        self.is_server = is_server
        self._is_custom_transport = hasattr(sock, "send_raw_frame") and hasattr(sock, "recv_raw_frame")
        self._send_lock = threading.Lock()
        self._recv_lock = threading.Lock()
        self._send_aes: AESGCM | None = None
        self._recv_aes: AESGCM | None = None
        self._send_seq = 0
        self._recv_seq = 0
        self._closed = False

        if not self._is_custom_transport:
            try:
                self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass

    def _send_raw(self, data: bytes) -> None:
        if self._is_custom_transport:
            self.sock.send_raw_frame(data)
        else:
            send_raw_frame(self.sock, data)

    def _recv_raw(self) -> bytes:
        if self._is_custom_transport:
            return self.sock.recv_raw_frame()
        return recv_raw_frame(self.sock)

    def handshake(self) -> None:
        """Выполняет обмен эфемерными ключами X25519 и выводит направленные ключи AES-256-GCM."""
        priv = x25519.X25519PrivateKey.generate()
        pub_bytes = priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

        if self.is_server:
            client_hello = self._recv_raw()
            if len(client_hello) != 4 + 32 or client_hello[:4] != PROTOCOL_MAGIC:
                raise ProtocolError("Некорректное приветствие клиента.")
            peer_pub_bytes = client_hello[4:]
            salt = os.urandom(16)
            self._send_raw(PROTOCOL_MAGIC + pub_bytes + salt)
        else:
            self._send_raw(PROTOCOL_MAGIC + pub_bytes)
            server_hello = self._recv_raw()
            if len(server_hello) != 4 + 32 + 16 or server_hello[:4] != PROTOCOL_MAGIC:
                raise ProtocolError("Некорректный ответ сервера.")
            peer_pub_bytes = server_hello[4:36]
            salt = server_hello[36:52]

        peer_pub = x25519.X25519PublicKey.from_public_bytes(peer_pub_bytes)
        shared = priv.exchange(peer_pub)

        key_material = HKDF(
            algorithm=hashes.SHA256(),
            length=64,
            salt=salt,
            info=b"LanDesk-E2E-v1",
        ).derive(shared)

        c2s_key = key_material[:32]
        s2c_key = key_material[32:64]

        if self.is_server:
            self._recv_aes = AESGCM(c2s_key)
            self._send_aes = AESGCM(s2c_key)
        else:
            self._send_aes = AESGCM(c2s_key)
            self._recv_aes = AESGCM(s2c_key)

        self._send_seq = 0
        self._recv_seq = 0

    def send(self, msg_type: MsgType, payload: bytes = b"") -> None:
        if self._send_aes is None:
            raise ProtocolError("Handshake не выполнен.")
        with self._send_lock:
            if self._closed:
                raise ConnectionClosedError("Канал закрыт.")
            seq = self._send_seq
            self._send_seq += 1
            nonce = _seq_to_nonce(seq)
            plaintext = bytes([int(msg_type)]) + payload
            ciphertext = self._send_aes.encrypt(nonce, plaintext, None)
            self._send_raw(ciphertext)

    def send_json(self, msg_type: MsgType, obj: Any) -> None:
        data = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send(msg_type, data)

    def recv(self) -> Tuple[MsgType, bytes]:
        if self._recv_aes is None:
            raise ProtocolError("Handshake не выполнен.")
        with self._recv_lock:
            if self._closed:
                raise ConnectionClosedError("Канал закрыт.")
            ciphertext = self._recv_raw()
            seq = self._recv_seq
            self._recv_seq += 1
            nonce = _seq_to_nonce(seq)
            try:
                plaintext = self._recv_aes.decrypt(nonce, ciphertext, None)
            except InvalidTag as exc:
                raise ProtocolError("Ошибка проверки подлинности зашифрованного пакета.") from exc
            if not plaintext:
                raise ProtocolError("Получен пустой пакет.")
            try:
                msg_type = MsgType(plaintext[0])
            except ValueError as exc:
                raise ProtocolError(f"Неизвестный тип сообщения: {plaintext[0]}") from exc
            return msg_type, plaintext[1:]

    def recv_json(self) -> Tuple[MsgType, Any]:
        msg_type, payload = self.recv()
        try:
            obj = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ProtocolError("Некорректный JSON-пакет.") from exc
        return msg_type, obj

    def close(self) -> None:
        self._closed = True
        if self._is_custom_transport:
            try:
                self.sock.close()
            except Exception:
                pass
            return
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass
