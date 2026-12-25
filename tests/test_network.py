"""Тесты сетевого уровня и E2E-шифрованного канала."""

from __future__ import annotations

import ipaddress
import socket
import struct
import threading

import pytest

from landesk.network import (
    ConnectionClosedError,
    EncryptedChannel,
    MsgType,
    ProtocolError,
    get_all_local_ips,
    get_primary_local_ip,
    parse_host_port,
)


def _socket_pair_tcp():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    cli = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    cli.connect(("127.0.0.1", port))
    acc, _ = srv.accept()
    srv.close()
    return cli, acc


def test_local_ips():
    primary = get_primary_local_ip()
    ipaddress.IPv4Address(primary)
    all_ips = get_all_local_ips()
    assert len(all_ips) >= 1
    for ip in all_ips:
        ipaddress.IPv4Address(ip)


def test_parse_host_port():
    assert parse_host_port("192.168.1.10") == ("192.168.1.10", 5980)
    assert parse_host_port(" 192.168.1.10:6000 ", 5980) == ("192.168.1.10", 6000)
    with pytest.raises(ValueError):
        parse_host_port("")
    with pytest.raises(ValueError):
        parse_host_port("192.168.1.10:abc")
    with pytest.raises(ValueError):
        parse_host_port("192.168.1.10:70000")


def test_encrypted_channel_roundtrip():
    c_sock, s_sock = _socket_pair_tcp()
    client = EncryptedChannel(c_sock, is_server=False)
    server = EncryptedChannel(s_sock, is_server=True)

    err = []

    def _srv_hs():
        try:
            server.handshake()
        except Exception as exc:
            err.append(exc)

    t = threading.Thread(target=_srv_hs)
    t.start()
    client.handshake()
    t.join(timeout=2.0)
    assert not err

    try:
        client.send_json(MsgType.AUTH_REQ, {"password": "1234", "name": "Тест"})
        mt, data = server.recv_json()
        assert mt == MsgType.AUTH_REQ
        assert data == {"password": "1234", "name": "Тест"}

        server.send(MsgType.CLIPBOARD_SET, "Привет, мир!".encode("utf-8"))
        mt2, payload2 = client.recv()
        assert mt2 == MsgType.CLIPBOARD_SET
        assert payload2.decode("utf-8") == "Привет, мир!"
    finally:
        client.close()
        server.close()


def test_tampered_ciphertext_rejected():
    c_sock, s_sock = _socket_pair_tcp()
    client = EncryptedChannel(c_sock, is_server=False)
    server = EncryptedChannel(s_sock, is_server=True)

    t = threading.Thread(target=server.handshake)
    t.start()
    client.handshake()
    t.join(timeout=2.0)

    try:
        # Отправляем корректный зашифрованный фрейм, но искажаем один байт через прокси
        class _CorruptSock:
            def __init__(self, inner: socket.socket) -> None:
                self._inner = inner

            def sendall(self, buf: bytes) -> None:
                b = bytearray(buf)
                b[-1] ^= 0xFF
                self._inner.sendall(bytes(b))

            def __getattr__(self, name: str):
                return getattr(self._inner, name)

        client.sock = _CorruptSock(c_sock)  # type: ignore[assignment]
        client.send(MsgType.PING, b"12345678")

        with pytest.raises(ProtocolError):
            server.recv()
    finally:
        client.close()
        server.close()


def test_clean_eof_raises_connection_closed():
    c_sock, s_sock = _socket_pair_tcp()
    client = EncryptedChannel(c_sock, is_server=False)
    server = EncryptedChannel(s_sock, is_server=True)

    t = threading.Thread(target=server.handshake)
    t.start()
    client.handshake()
    t.join(timeout=2.0)

    try:
        client.close()
        with pytest.raises(ConnectionClosedError):
            server.recv()
    finally:
        server.close()
