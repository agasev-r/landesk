"""Тесты 9-значных ID, PHP Relay (mock + реальный PHP 8.3 + SQLite) и E2E-сеанса."""

from __future__ import annotations

import json
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from PIL import Image, ImageDraw

from landesk.capture import MonitorInfo
from landesk.client import AuthError, RemoteClient
from landesk.config import AppConfig, SecretBox
from landesk.network import format_device_id, generate_device_id, parse_relay_address
from landesk.relay import RelayHostAgent, check_relay_online, ping_relay
from landesk.server import HostServer

WEB_SITE_DIR = Path(__file__).resolve().parent.parent / "web_site"


def _free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def test_nine_digit_id_helpers():
    did = generate_device_id()
    assert len(did) == 9 and did.isdigit()
    assert format_device_id("482910345") == "482 910 345"

    assert parse_relay_address("192.168.1.10") is None
    assert parse_relay_address("192.168.1.10:5980") is None
    assert parse_relay_address("482910345") == "482910345"
    assert parse_relay_address("482 910 345") == "482910345"
    assert parse_relay_address("482-910-345") == "482910345"
    assert parse_relay_address("relay:482 910 345") == "482910345"
    assert parse_relay_address("  RELAY:office_1.main  ") == "office_1.main"
    with pytest.raises(ValueError):
        parse_relay_address("relay:a")


def _http_req(url: str, token: str, method: str = "GET", body: bytes | None = None):
    req = urllib.request.Request(
        url,
        data=body,
        headers={"X-Relay-Token": token, "Content-Type": "application/octet-stream"},
        method=method,
    )
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


@pytest.mark.skipif(shutil.which("php") is None, reason="PHP CLI не установлен")
def test_real_php_relay_with_sqlite_registration_and_blocking(tmp_path: Path):
    """Запускает реальный web_site/relay.php на php -S с SQLite БД."""
    site_copy = tmp_path / "site"
    shutil.copytree(WEB_SITE_DIR, site_copy)
    storage = site_copy / "storage"
    storage.mkdir(exist_ok=True)
    token = "unit-test-token-1234567890"
    db_file = storage / "landesk.sqlite"
    queue_dir = storage / "relay_queue"

    cfg_php = (
        "<?php\n"
        "if (!defined('LANDESK_APP')) { http_response_code(403); exit; }\n"
        f"return [\n"
        f"  'site_title' => 'desk.hostnet.space',\n"
        f"  'db_driver' => 'sqlite',\n"
        f"  'sqlite_path' => {json.dumps(str(db_file))},\n"
        f"  'admin_user' => 'admin',\n"
        f"  'admin_pass_hash' => '',\n"
        f"  'relay_secret' => {json.dumps(token)},\n"
        f"  'relay_storage' => {json.dumps(str(queue_dir))},\n"
        f"  'room_ttl_sec' => 45,\n"
        f"  'session_ttl_sec' => 120,\n"
        f"];\n"
    )
    (storage / "config.php").write_text(cfg_php, encoding="utf-8")
    (storage / "installed.lock").write_text("ok", encoding="utf-8")

    # Создаём схему через реальный lib/db.php
    init_cmd = [
        "php",
        "-r",
        f"define('LANDESK_APP', true); require '{str(site_copy / 'lib' / 'db.php').replace(chr(92), '/')}'; ld_init_schema(ld_pdo(), 'sqlite'); echo 'SCHEMA_OK';",
    ]
    res = subprocess.run(init_cmd, capture_output=True, text=True, check=True)
    assert "SCHEMA_OK" in res.stdout

    port = _free_port()
    proc = subprocess.Popen(
        ["php", "-S", f"127.0.0.1:{port}", "-t", str(site_copy)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    base_url = f"http://127.0.0.1:{port}/relay.php"
    try:
        # Ждём старта php -S
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            ok, _ = ping_relay(base_url, token, timeout=1.0)
            if ok:
                break
            time.sleep(0.1)
        ok, msg = ping_relay(base_url, token)
        assert ok is True and "HostNet LanDesk Relay" in msg
        assert ping_relay(base_url, "bad-token")[0] is False

        # Регистрация устройства 9-значным ID через host_poll?wait=0
        id9 = "482910345"
        st, body = _http_req(
            f"{base_url}?action=host_poll&room={id9}&wait=0&hostname=TEST-PC&local_ip=192.168.1.77&ver=1.0.0",
            token,
        )
        assert st == 200
        assert json.loads(body)["ok"] is True

        # check_online видит его онлайн
        online_map = check_relay_online(base_url, token, [id9, "999888777"])
        assert online_map == {id9: True, "999888777": False}

        # Клиент подключается -> push -> pull -> close
        st, body = _http_req(f"{base_url}?action=client_connect&room={id9}", token, method="POST")
        assert st == 200
        sid = json.loads(body)["sid"]

        st, body = _http_req(f"{base_url}?action=host_poll&room={id9}&wait=0", token)
        assert st == 200
        sessions = json.loads(body)["sessions"]
        assert len(sessions) == 1 and sessions[0]["sid"] == sid

        st, _ = _http_req(f"{base_url}?action=push&sid={sid}&dir=c2s", token, method="POST", body=b"HELLO_E2E")
        assert st == 200
        st, data = _http_req(f"{base_url}?action=pull&sid={sid}&dir=c2s&wait=0", token)
        assert st == 200 and data == b"HELLO_E2E"
        st, _ = _http_req(f"{base_url}?action=close&sid={sid}", token, method="POST")
        assert st == 200

        # Блокировка устройства в SQLite -> relay возвращает 403 для host_poll и client_connect
        import sqlite3

        conn = sqlite3.connect(str(db_file))
        try:
            row = conn.execute("SELECT hostname, local_ip, total_connections FROM devices WHERE id_9 = ?", (id9,)).fetchone()
            assert row == ("TEST-PC", "192.168.1.77", 1)
            log_cnt = conn.execute("SELECT COUNT(*) FROM connection_logs WHERE target_id = ?", (id9,)).fetchone()[0]
            assert log_cnt == 1
            conn.execute("UPDATE devices SET is_blocked = 1 WHERE id_9 = ?", (id9,))
            conn.commit()
        finally:
            conn.close()

        st_host, _ = _http_req(f"{base_url}?action=host_poll&room={id9}&wait=0", token)
        assert st_host == 403
        st_cli, _ = _http_req(f"{base_url}?action=client_connect&room={id9}", token, method="POST")
        assert st_cli == 403

        # Проверяем удаление неактивных устройств через ld_delete_inactive_devices
        cleanup_cmd = [
            "php",
            "-r",
            (
                f"define('LANDESK_APP', true); require '{str(site_copy / 'lib' / 'db.php').replace(chr(92), '/')}'; "
                "$pdo = ld_pdo(); "
                "$pdo->exec(\"UPDATE devices SET last_seen = '2020-01-01 00:00:00'\"); "
                "echo ld_delete_inactive_devices($pdo, 30);"
            ),
        ]
        res_c = subprocess.run(cleanup_cmd, capture_output=True, text=True, check=True)
        assert res_c.stdout.strip() == "1"
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            proc.kill()


def _start_mock_php_relay(secret: str):
    """Многопоточный mock Relay для сквозного full-duplex теста HostServer <-> RemoteClient."""
    lock = threading.Lock()
    cond = threading.Condition(lock)
    rooms = {}
    sessions = {}

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format, *args):  # noqa: A002
            pass

        def _send_json(self, code: int, obj: dict):
            data = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _check_token(self) -> bool:
            if self.headers.get("X-Relay-Token", "") != secret:
                self._send_json(403, {"ok": False, "error": "bad token"})
                return False
            return True

        def _parse(self):
            parsed = urllib.parse.urlsplit(self.path)
            return {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query).items()}

        def do_GET(self):
            if not self._check_token():
                return
            qs = self._parse()
            action = qs.get("action", "")
            if action == "ping":
                self._send_json(200, {"ok": True, "service": "Mock PHP Relay", "version": "2.0"})
                return
            if action == "host_poll":
                room = qs.get("room", "")
                wait = min(0.5, float(qs.get("wait", "0.2")))
                deadline = time.monotonic() + wait
                with cond:
                    r = rooms.setdefault(room, {"pending": [], "online": True})
                    r["online"] = True
                    while not r["pending"] and time.monotonic() < deadline:
                        cond.wait(timeout=max(0.01, deadline - time.monotonic()))
                    out = list(r["pending"])
                    r["pending"].clear()
                self._send_json(200, {"ok": True, "sessions": out})
                return
            if action == "pull":
                sid = qs.get("sid", "")
                direction = qs.get("dir", "")
                wait = min(0.5, float(qs.get("wait", "0.2")))
                deadline = time.monotonic() + wait
                with cond:
                    s = sessions.get(sid)
                    if s is None:
                        self.send_response(410)
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                    buf = s.get(direction)
                    while not buf and not s["closed"] and time.monotonic() < deadline:
                        cond.wait(timeout=max(0.01, deadline - time.monotonic()))
                    if buf:
                        payload = bytes(buf)
                        buf.clear()
                        self.send_response(200)
                        self.send_header("Content-Type", "application/octet-stream")
                        self.send_header("Content-Length", str(len(payload)))
                        self.end_headers()
                        self.wfile.write(payload)
                        return
                    if s["closed"]:
                        self.send_response(410)
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                self.send_response(204)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self._send_json(400, {"ok": False})

        def do_POST(self):
            if not self._check_token():
                return
            qs = self._parse()
            action = qs.get("action", "")
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length) if length > 0 else b""
            if action == "host_offline":
                with cond:
                    rooms.pop(qs.get("room", ""), None)
                    cond.notify_all()
                self._send_json(200, {"ok": True})
                return
            if action == "client_connect":
                room = qs.get("room", "")
                with cond:
                    r = rooms.get(room)
                    if not r or not r["online"]:
                        self._send_json(404, {"ok": False, "error": "offline"})
                        return
                    sid = secrets.token_hex(16)
                    sessions[sid] = {"c2s": bytearray(), "s2c": bytearray(), "closed": False}
                    r["pending"].append({"sid": sid, "client_ip": "203.0.113.5"})
                    cond.notify_all()
                self._send_json(200, {"ok": True, "sid": sid})
                return
            if action == "push":
                sid = qs.get("sid", "")
                direction = qs.get("dir", "")
                with cond:
                    s = sessions.get(sid)
                    if s is None or s["closed"]:
                        self.send_response(410)
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                    s[direction].extend(body)
                    cond.notify_all()
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if action == "close":
                with cond:
                    s = sessions.get(qs.get("sid", ""))
                    if s is not None:
                        s["closed"] = True
                    cond.notify_all()
                self._send_json(200, {"ok": True})
                return
            self._send_json(400, {"ok": False})

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{port}/relay.php"


class _FakeCapturer:
    def __init__(self) -> None:
        self.n = 0

    def capture(self, monitor: MonitorInfo, scale: float = 1.0, draw_cursor: bool = True) -> Image.Image:
        self.n += 1
        img = Image.new("RGB", (256, 192), (240, 245, 250))
        d = ImageDraw.Draw(img)
        x = (self.n * 24) % 180
        d.rectangle([x, 30, x + 40, 80], fill=(229, 57, 53))
        return img

    def close(self) -> None:
        pass


class _FakeInput:
    def __init__(self) -> None:
        self.keys = []

    def handle_mouse(self, event: dict, monitor: MonitorInfo) -> None:
        pass

    def handle_key(self, event: dict) -> None:
        self.keys.append(event)


def test_full_e2e_session_with_9_digit_id(tmp_path: Path):
    secret = "test-secret-key-9digits"
    srv, url = _start_mock_php_relay(secret)
    box = SecretBox(tmp_path / "secret.key")
    cfg = AppConfig(port=0, password_mode="dynamic", default_fps=10)
    fake_input = _FakeInput()
    clip = {"text": "Буфер 9-digit"}
    id9 = "555123789"

    host_server = HostServer(
        cfg,
        box,
        capture_factory=_FakeCapturer,
        input_controller=fake_input,
        monitors_provider=lambda: [MonitorInfo(0, "Монитор 1", 0, 0, 256, 192, True)],
        clipboard_getter=lambda: clip["text"],
        clipboard_setter=lambda t: clip.__setitem__("text", t) or True,
        downloads_dir=tmp_path / "downloads",
    )
    agent = RelayHostAgent(on_incoming_session=host_server.handle_external_transport, poll_wait=0.2)

    try:
        agent.start(url, secret, id9, hostname="PC-HOST", local_ip="10.0.0.5")
        deadline = time.monotonic() + 3.0
        while not agent.is_online and time.monotonic() < deadline:
            time.sleep(0.05)
        assert agent.is_online is True

        pin = host_server.get_dynamic_pin()
        wrong_pin = "0000" if pin != "0000" else "9999"
        with pytest.raises(AuthError):
            RemoteClient(id9, 5980, wrong_pin, relay_url=url, relay_token=secret, relay_room=id9).connect(timeout=5.0)

        client = RemoteClient(id9, 5980, pin, relay_url=url, relay_token=secret, relay_room=id9)
        got_clip = []
        clip_ev = threading.Event()
        client.on_clipboard_received = lambda t: (got_clip.append(t), clip_ev.set())
        assert client.connect(timeout=5.0)["ok"] is True

        got_frame = False
        f_deadline = time.monotonic() + 4.0
        while time.monotonic() < f_deadline:
            _, img = client.get_latest_frame(-1)
            if img is not None:
                assert img.size == (256, 192)
                got_frame = True
                break
            time.sleep(0.04)
        assert got_frame is True

        client.send_key("unicode", text="Привіт ID")
        client.request_clipboard()
        assert clip_ev.wait(timeout=3.0)
        assert got_clip[0] == "Буфер 9-digit"
        client.disconnect()
    finally:
        agent.stop()
        host_server.stop()
        srv.shutdown()
        srv.server_close()
