"""Тести LanDesk v2.0: збереження ID, миттєве блокування, історія 30 дн., капча, реєстрація, хмарні контакти та адміни."""

from __future__ import annotations

import json
import shutil
import socket
import sqlite3
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from landesk import __version__
from landesk.cloud_contacts import CloudApiClient, CloudApiError, CloudContactManager
from landesk.config import AppConfig, SecretBox
from landesk.contacts import Contact, ContactManager
from landesk.installer import migrate_portable_data

WEB_SITE_DIR = Path(__file__).resolve().parent.parent / "web_site"


def _free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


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


def test_version_is_2_1_0():
    assert __version__ == "2.1.0"


def test_migrate_portable_data_preserves_id_and_contacts(tmp_path: Path):
    src = tmp_path / "portable_data"
    dst = tmp_path / "install_data"
    src.mkdir()
    box = SecretBox(src / "secret.key")
    cfg = AppConfig(relay_room_id="123456789")
    cfg.save(src / "config.json")
    mgr = ContactManager(src / "landesk.db", box)
    mgr.add(Contact(name="Офіс-1", host="482910345", password="9999"))
    mgr.close()

    # Перша міграція копіює все
    copied = migrate_portable_data(src, dst)
    assert copied == 3
    loaded_cfg = AppConfig.load(dst / "config.json")
    assert loaded_cfg.relay_room_id == "123456789"

    # Повторна міграція НЕ перезаписує існуючу установку
    cfg2 = AppConfig(relay_room_id="987654321")
    cfg2.save(src / "config.json")
    assert migrate_portable_data(src, dst) == 0
    assert AppConfig.load(dst / "config.json").relay_room_id == "123456789"


def _solve_math(q: str) -> str:
    expr = q.replace("=", "").replace("?", "").strip()
    parts = expr.split()
    a, op, b = int(parts[0]), parts[1], int(parts[2])
    return str(a + b if op == "+" else a - b)


@pytest.mark.skipif(shutil.which("php") is None, reason="PHP CLI не установлен")
def test_v2_blocking_history_captcha_cloud_contacts_and_admins(tmp_path: Path):
    site = tmp_path / "site"
    shutil.copytree(WEB_SITE_DIR, site)
    storage = site / "storage"
    storage.mkdir(exist_ok=True)
    token = "v2-test-token-abcdef123456"
    db_file = storage / "landesk.sqlite"
    queue_dir = storage / "relay_queue"
    db_php = str(site / "lib" / "db.php").replace("\\", "/")
    auth_php = str(site / "lib" / "auth.php").replace("\\", "/")

    # Створюємо хеш пароля для першого адміна
    hash_res = subprocess.run(
        ["php", "-r", "echo password_hash('AdminPass123', PASSWORD_DEFAULT);"],
        capture_output=True,
        text=True,
        check=True,
    )
    adm_hash = hash_res.stdout.strip()

    cfg_php = (
        "<?php\n"
        "if (!defined('LANDESK_APP')) exit;\n"
        "return [\n"
        "  'site_title' => 'desk.hostnet.space',\n"
        "  'db_driver' => 'sqlite',\n"
        f"  'sqlite_path' => {json.dumps(str(db_file))},\n"
        "  'admin_user' => 'rootadmin',\n"
        f"  'admin_pass_hash' => '{adm_hash}',\n"
        f"  'relay_secret' => {json.dumps(token)},\n"
        f"  'relay_storage' => {json.dumps(str(queue_dir))},\n"
        "  'room_ttl_sec' => 45,\n"
        "  'session_ttl_sec' => 120,\n"
        "];\n"
    )
    (storage / "config.php").write_text(cfg_php, encoding="utf-8")
    (storage / "installed.lock").write_text("ok", encoding="utf-8")

    # Ініціалізація v2 схеми та перевірка auto-seed адміна
    init_code = (
        f"define('LANDESK_APP', true); require '{db_php}'; require '{auth_php}'; "
        "$pdo = ld_pdo(); ld_init_schema($pdo, 'sqlite'); "
        "$a = ld_verify_admin_login($pdo, 'rootadmin', 'AdminPass123'); "
        "if (!$a) { exit(2); } "
        "$pdo->prepare('INSERT INTO admins (username, password_hash, role, is_active, created_at) VALUES (?,?,?,1,?)')"
        "->execute(['helper', password_hash('Helper999', PASSWORD_DEFAULT), 'admin', ld_now()]); "
        "if (!ld_verify_admin_login($pdo, 'helper', 'Helper999')) { exit(3); } "
        "echo 'ADMINS_OK';"
    )
    r_init = subprocess.run(["php", "-r", init_code], capture_output=True, text=True, check=True)
    assert "ADMINS_OK" in r_init.stdout

    port = _free_port()
    proc = subprocess.Popen(
        ["php", "-S", f"127.0.0.1:{port}", "-t", str(site)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    relay_url = f"http://127.0.0.1:{port}/relay.php"
    api_url = f"http://127.0.0.1:{port}/api.php"
    try:
        # Очікуємо запуску php -S
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            st, _ = _http_req(f"{relay_url}?action=ping", token)
            if st == 200:
                break
            time.sleep(0.1)

        # 1. Блокування пристроїв: хост, клієнт-ініціатор і жива сесія
        target_id = "111222333"
        caller_id = "444555666"
        assert _http_req(f"{relay_url}?action=host_poll&room={target_id}&wait=0&hostname=TGT", token)[0] == 200
        assert _http_req(f"{relay_url}?action=host_poll&room={caller_id}&wait=0&hostname=CLR", token)[0] == 200

        st_c, body_c = _http_req(
            f"{relay_url}?action=client_connect&room={target_id}&caller={caller_id}",
            token,
            method="POST",
        )
        assert st_c == 200
        sid = json.loads(body_c)["sid"]
        assert _http_req(f"{relay_url}?action=push&sid={sid}&dir=c2s", token, method="POST", body=b"PING")[0] == 200

        # Блокуємо цільовий пристрій через ld_set_device_blocked
        blk_code = (
            f"define('LANDESK_APP', true); require '{db_php}'; "
            f"ld_set_device_blocked(ld_pdo(), {json.dumps(str(queue_dir))}, '{target_id}', true); echo 'BLK_OK';"
        )
        assert "BLK_OK" in subprocess.run(["php", "-r", blk_code], capture_output=True, text=True, check=True).stdout

        # Активна сесія одразу повертає 410 (обірвана), check_online -> false, host_poll / client_connect -> 403
        assert _http_req(f"{relay_url}?action=push&sid={sid}&dir=c2s", token, method="POST", body=b"PING2")[0] == 410
        assert _http_req(f"{relay_url}?action=pull&sid={sid}&dir=c2s&wait=0", token)[0] == 410
        st_on, body_on = _http_req(f"{relay_url}?action=check_online&rooms={target_id},{caller_id}", token)
        assert st_on == 200
        on_map = json.loads(body_on)["online"]
        assert on_map[target_id] is False
        assert on_map[caller_id] is True
        assert _http_req(f"{relay_url}?action=host_poll&room={target_id}&wait=0", token)[0] == 403
        assert _http_req(f"{relay_url}?action=client_connect&room={target_id}&caller={caller_id}", token, method="POST")[0] == 403

        # Блокування caller_id не дозволяє йому підключатися до незаблокованих ПК
        unblk_and_blk_caller = (
            f"define('LANDESK_APP', true); require '{db_php}'; $pdo = ld_pdo(); $sd = {json.dumps(str(queue_dir))}; "
            f"ld_set_device_blocked($pdo, $sd, '{target_id}', false); "
            f"ld_set_device_blocked($pdo, $sd, '{caller_id}', true);"
        )
        subprocess.run(["php", "-r", unblk_and_blk_caller], check=True)
        assert _http_req(f"{relay_url}?action=host_poll&room={target_id}&wait=0", token)[0] == 200
        assert _http_req(f"{relay_url}?action=client_connect&room={target_id}&caller={caller_id}", token, method="POST")[0] == 403

        # 2. Історія підключень зберігається 30 днів (старіші видаляються)
        conn = sqlite3.connect(str(db_file))
        try:
            row = conn.execute("SELECT target_id, caller_id FROM connection_logs ORDER BY id DESC LIMIT 1").fetchone()
            assert row == (target_id, caller_id)
            conn.execute(
                "INSERT INTO connection_logs (target_id, caller_id, client_ip, created_at) VALUES (?, ?, ?, ?)",
                ("999888777", "111000222", "1.2.3.4", "2020-01-01 00:00:00"),
            )
            conn.commit()
        finally:
            conn.close()
        prune_code = (
            f"define('LANDESK_APP', true); require '{db_php}'; echo ld_prune_old_connection_logs(ld_pdo(), 30);"
        )
        assert subprocess.run(["php", "-r", prune_code], capture_output=True, text=True, check=True).stdout.strip() == "1"

        # 3. Капча (невірна, правильна, повторне використання відхиляється)
        api = CloudApiClient(api_url, token)
        q, cap_tok = api.get_captcha()
        ans = _solve_math(q)
        with pytest.raises(CloudApiError):
            api.register("ivan", "ivan@example.com", "Secret123", cap_tok, "99999")

        # Правильна капча
        q2, cap_tok2 = api.get_captcha()
        ans2 = _solve_math(q2)
        reg = api.register("ivan", "ivan@example.com", "Secret123", cap_tok2, ans2)
        assert reg["ok"] is True

        # Повторне використання тієї ж капчі відхиляється
        with pytest.raises(CloudApiError):
            api.register("petro", "petro@example.com", "Secret123", cap_tok2, ans2)

        # Читаємо код підтвердження з БД
        conn = sqlite3.connect(str(db_file))
        try:
            vcode = conn.execute("SELECT verify_code FROM users WHERE username = 'ivan'").fetchone()[0]
            assert len(vcode) == 6
        finally:
            conn.close()

        # До підтвердження вхід відхиляється
        with pytest.raises(CloudApiError) as exc_info:
            api.login("ivan", "Secret123")
        assert exc_info.value.payload.get("need_verify") is True

        assert api.verify("ivan", vcode)["ok"] is True
        login_data = api.login("ivan", "Secret123")
        user_tok = login_data["token"]

        # 4. Хмарна книга контактів і груп (CloudContactManager)
        cloud = CloudContactManager(api, user_tok, username="ivan", email="ivan@example.com")
        cloud._apply_book_payload(login_data)
        g = cloud.create_group("Клієнти")
        c = cloud.add(Contact(name="Склад", host="555666777", password="4321", group="Клієнти"))
        assert len(cloud.search(group="Клієнти")) == 1
        g2 = cloud.rename_group(g.id, "Важливі")
        assert cloud.get(c.id).group == "Важливі"

        # Перенос локальних контактів у хмару
        loc_dir = tmp_path / "loc"
        loc_mgr = ContactManager(loc_dir / "landesk.db", SecretBox(loc_dir / "secret.key"))
        try:
            loc_mgr.add(Contact(name="Бухгалтер", host="192.168.1.50", password="abc"))
            added = cloud.upload_local_contacts(loc_mgr)
            assert added == 1
        finally:
            loc_mgr.close()

        # Повторна синхронізація підтверджує, що пароль збережено і розшифровано
        cloud2 = CloudContactManager(api, user_tok)
        cloud2.sync()
        assert len(cloud2.list_all()) == 2
        assert cloud2.find_by_host("555666777").password == "4321"

        # 5. Публічна сторінка без кнопки адмінки + веб-довідник (онлайн статус та паролі)
        import urllib.parse

        idx_st, idx_body = _http_req(f"http://127.0.0.1:{port}/index.php", token)
        idx_html = idx_body.decode("utf-8")
        assert idx_st == 200
        assert "account.php" in idx_html
        assert "admin.php" not in idx_html

        # Додаємо онлайн-пристрій target_id (111222333) та оновлюємо heartbeat
        cloud2.add(Contact(name="Онлайн-ПК", host=target_id, password="9988", group="Важливі"))
        assert _http_req(f"{relay_url}?action=host_poll&room={target_id}&wait=0&hostname=TGT", token)[0] == 200

        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor())
        login_form = urllib.parse.urlencode(
            {"act": "login", "login": "ivan", "password": "Secret123"}
        ).encode("utf-8")
        login_req = urllib.request.Request(
            f"http://127.0.0.1:{port}/account.php",
            data=login_form,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        with opener.open(login_req, timeout=5.0) as resp:
            acc_html = resp.read().decode("utf-8")
            cache_ctrl = resp.headers.get("Cache-Control", "")
        assert "no-store" in cache_ctrl
        assert "admin.php" not in acc_html
        assert "111 222 333" in acc_html
        assert "● Онлайн" in acc_html
        assert "○ Офлайн" in acc_html
        assert ">LAN<" in acc_html
        assert 'data-pw="9988"' in acc_html
        assert 'data-pw="4321"' in acc_html
        assert 'data-pw="abc"' in acc_html
        assert "••••••••" in acc_html

        cloud2.delete_group(g2.id)
        assert cloud2.find_by_host("555666777").group == "Загальні"

        # Блокування користувача одразу відкликає токен
        blk_u_code = (
            f"define('LANDESK_APP', true); require '{db_php}'; require '{auth_php}'; "
            "$pdo = ld_pdo(); $pdo->exec('UPDATE users SET is_blocked = 1'); "
            "$uid = (int)$pdo->query(\"SELECT id FROM users WHERE username='ivan'\")->fetchColumn(); "
            "ld_revoke_user_sessions($pdo, $uid);"
        )
        subprocess.run(["php", "-r", blk_u_code], check=True)
        with pytest.raises(CloudApiError) as exc_blk:
            cloud2.sync()
        assert exc_blk.value.status == 401
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            proc.kill()


def _x25519_ladder_py(k_bytes: bytes, u_bytes: bytes) -> bytes:
    """Точна дзеркальна копія JS RFC 7748 X25519 Montgomery ladder з assets/web_viewer.js."""
    p = (1 << 255) - 19
    a24 = 121665
    k = bytearray(k_bytes)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    k_int = int.from_bytes(k, "little")
    u = bytearray(u_bytes)
    u[31] &= 127
    x1 = int.from_bytes(u, "little") % p
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in range(254, -1, -1):
        kt = (k_int >> t) & 1
        swap ^= kt
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = kt
        a = (x2 + z2) % p
        aa = (a * a) % p
        b = (x2 - z2) % p
        bb = (b * b) % p
        e = (aa - bb) % p
        c = (x3 + z3) % p
        d = (x3 - z3) % p
        da = (d * a) % p
        cb = (c * b) % p
        x3 = pow((da + cb) % p, 2, p)
        z3 = (x1 * pow((da - cb) % p, 2, p)) % p
        x2 = (aa * bb) % p
        z2 = (e * ((aa + a24 * e) % p)) % p
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    return ((x2 * pow(z2, p - 2, p)) % p).to_bytes(32, "little")


def test_x25519_montgomery_ladder_matches_cryptography():
    import os
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import x25519

    # RFC 7748 Section 6.1 official test vector
    alice_priv = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    alice_pub_expected = bytes.fromhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    bob_priv = bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
    bob_pub_expected = bytes.fromhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
    shared_expected = bytes.fromhex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")

    base = bytes([9]) + b"\x00" * 31
    assert _x25519_ladder_py(alice_priv, base) == alice_pub_expected
    assert _x25519_ladder_py(bob_priv, base) == bob_pub_expected
    assert _x25519_ladder_py(alice_priv, bob_pub_expected) == shared_expected

    # Random cross-check with cryptography library
    srv_priv = x25519.X25519PrivateKey.generate()
    srv_pub = srv_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    cli_priv = os.urandom(32)
    cli_pub = _x25519_ladder_py(cli_priv, base)
    shared_js = _x25519_ladder_py(cli_priv, srv_pub)
    shared_py = srv_priv.exchange(x25519.X25519PublicKey.from_public_bytes(cli_pub))
    assert shared_js == shared_py


@pytest.mark.skipif(shutil.which("php") is None, reason="PHP CLI не установлен")
def test_web_viewer_and_web_relay_e2e_with_real_host_server(tmp_path: Path):
    """E2E тест браузерного мосту web_relay.php + viewer.php із реальним HostServer."""
    import re
    import struct
    import threading
    import urllib.parse
    from PIL import Image, ImageDraw
    from landesk.capture import MonitorInfo
    from landesk.network import ConnectionClosedError, EncryptedChannel, MsgType
    from landesk.relay import RelayHostAgent
    from landesk.server import HostServer

    class _FakeCapturer:
        def capture(self, monitor: MonitorInfo, scale: float = 1.0, draw_cursor: bool = True) -> Image.Image:
            img = Image.new("RGB", (160, 120), (240, 245, 250))
            ImageDraw.Draw(img).rectangle([10, 10, 60, 60], fill=(229, 57, 53))
            return img

        def close(self) -> None:
            pass

    class _FakeInput:
        def __init__(self) -> None:
            self.mouse = []

        def handle_mouse(self, event: dict, monitor: MonitorInfo) -> None:
            self.mouse.append(event)

        def handle_key(self, event: dict) -> None:
            pass

    class _WebRelayTransport:
        def __init__(self, opener, base_url: str, csrf: str, sid: str) -> None:
            self.opener = opener
            self.base_url = base_url
            self.csrf = csrf
            self.sid = sid
            self._buf = bytearray()
            self._closed = False

        def send_raw_frame(self, data: bytes) -> None:
            framed = struct.pack("!I", len(data)) + data
            req = urllib.request.Request(
                f"{self.base_url}?action=push&sid={self.sid}",
                data=framed,
                headers={"Content-Type": "application/octet-stream", "X-CSRF-Token": self.csrf},
                method="POST",
            )
            try:
                with self.opener.open(req, timeout=5.0) as resp:
                    resp.read()
            except urllib.error.HTTPError as exc:
                raise ConnectionClosedError(f"HTTP {exc.code}") from exc

        def _pull(self) -> None:
            deadline = time.monotonic() + 8.0
            while not self._closed and time.monotonic() < deadline:
                req = urllib.request.Request(
                    f"{self.base_url}?action=pull&sid={self.sid}&wait=0.2",
                    method="GET",
                )
                try:
                    with self.opener.open(req, timeout=5.0) as resp:
                        chunk = resp.read()
                        if resp.status == 200 and chunk:
                            self._buf.extend(chunk)
                            return
                except urllib.error.HTTPError as exc:
                    if exc.code == 410:
                        raise ConnectionClosedError("closed") from exc
                    raise
                time.sleep(0.03)
            raise ConnectionClosedError("timeout")

        def recv_raw_frame(self) -> bytes:
            while len(self._buf) < 4:
                self._pull()
            (length,) = struct.unpack("!I", self._buf[:4])
            while len(self._buf) < 4 + length:
                self._pull()
            payload = bytes(self._buf[4 : 4 + length])
            del self._buf[: 4 + length]
            return payload

        def close(self) -> None:
            if self._closed:
                return
            self._closed = True
            try:
                req = urllib.request.Request(
                    f"{self.base_url}?action=close&sid={self.sid}&csrf={urllib.parse.quote(self.csrf)}",
                    data=b"",
                    method="POST",
                )
                self.opener.open(req, timeout=2.0).read()
            except Exception:
                pass

    site = tmp_path / "site"
    shutil.copytree(WEB_SITE_DIR, site)
    storage = site / "storage"
    storage.mkdir(exist_ok=True)
    token = "super-secret-relay-token-xyz987"
    db_file = storage / "landesk.sqlite"
    queue_dir = storage / "relay_queue"
    db_php = str(site / "lib" / "db.php").replace("\\", "/")

    cfg_php = (
        "<?php\n"
        "if (!defined('LANDESK_APP')) exit;\n"
        "return [\n"
        "  'site_title' => 'desk.hostnet.space',\n"
        "  'db_driver' => 'sqlite',\n"
        f"  'sqlite_path' => {json.dumps(str(db_file))},\n"
        "  'admin_user' => 'rootadmin',\n"
        "  'admin_pass_hash' => '',\n"
        f"  'relay_secret' => {json.dumps(token)},\n"
        f"  'relay_storage' => {json.dumps(str(queue_dir))},\n"
        "  'room_ttl_sec' => 45,\n"
        "  'session_ttl_sec' => 120,\n"
        "  'smtp_host' => '',\n"
        "];\n"
    )
    (storage / "config.php").write_text(cfg_php, encoding="utf-8")
    (storage / "installed.lock").write_text("ok", encoding="utf-8")
    subprocess.run(
        ["php", "-r", f"define('LANDESK_APP', true); require '{db_php}'; ld_init_schema(ld_pdo(), 'sqlite');"],
        check=True,
    )

    port = _free_port()
    proc = subprocess.Popen(
        ["php", "-S", f"127.0.0.1:{port}", "-t", str(site)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    base_url = f"http://127.0.0.1:{port}"
    relay_url = f"{base_url}/relay.php"
    web_relay_url = f"{base_url}/web_relay.php"
    api_url = f"{base_url}/api.php"
    acc_url = f"{base_url}/account.php"
    viewer_url = f"{base_url}/viewer.php"

    fake_input = _FakeInput()
    box = SecretBox(tmp_path / "secret.key")
    host_cfg = AppConfig(password_mode="custom", allow_input=True, default_fps=10)
    host_cfg.set_custom_password("webpin", box)
    server = HostServer(
        host_cfg,
        box,
        capture_factory=_FakeCapturer,
        input_controller=fake_input,
        monitors_provider=lambda: [MonitorInfo(0, "Монітор 1", 0, 0, 160, 120, True)],
        downloads_dir=tmp_path / "dl",
    )
    room_id = "777888999"
    agent = RelayHostAgent(
        on_incoming_session=server.handle_external_transport,
        poll_wait=0.2,
    )

    try:
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if _http_req(f"{relay_url}?action=ping", token)[0] == 200:
                break
            time.sleep(0.1)

        # Реєструємо ivan та olena
        api = CloudApiClient(api_url, token)
        for uname, uemail, upw in [("ivan", "ivan@example.com", "IvanPass1"), ("olena", "olena@example.com", "OlenaPass1")]:
            q, cap_tok = api.get_captcha()
            api.register(uname, uemail, upw, cap_tok, _solve_math(q))
            conn = sqlite3.connect(str(db_file))
            try:
                vc = conn.execute("SELECT verify_code FROM users WHERE username = ?", (uname,)).fetchone()[0]
            finally:
                conn.close()
            api.verify(uname, vc)

        # Входимо як ivan і olena у веб-сесії
        def _login_web(uname: str, pw: str):
            op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor())
            data = urllib.parse.urlencode({"act": "login", "login": uname, "password": pw}).encode("utf-8")
            with op.open(urllib.request.Request(acc_url, data=data, method="POST"), timeout=5.0) as r:
                html = r.read().decode("utf-8")
            # Перевіряємо HttpOnly + SameSite=Lax на Set-Cookie (використовуємо raw request без redirect)
            m = re.search(r'name="csrf"\s+value="([^"]+)"', html)
            assert m
            return op, m.group(1)

        # Окремо перевіряємо Set-Cookie прапорці HttpOnly та SameSite=Lax на account.php
        with urllib.request.urlopen(acc_url, timeout=5.0) as r_ck:
            sc = r_ck.headers.get("Set-Cookie", "")
            assert "HttpOnly" in sc
            assert "SameSite=Lax" in sc
            assert r_ck.headers.get("X-Frame-Options") == "DENY"
            assert r_ck.headers.get("X-Content-Type-Options") == "nosniff"
            assert r_ck.headers.get("Referrer-Policy") == "no-referrer"

        ivan_op, ivan_csrf = _login_web("ivan", "IvanPass1")
        olena_op, olena_csrf = _login_web("olena", "OlenaPass1")

        # ivan додає контакт 777888999 у групу "Сервери" та ділиться з olena
        urllib.request.Request(acc_url)
        ivan_op.open(
            urllib.request.Request(
                acc_url,
                data=urllib.parse.urlencode({"csrf": ivan_csrf, "act": "group_create", "name": "Сервери"}).encode("utf-8"),
                method="POST",
            ),
            timeout=5.0,
        ).read()
        ivan_op.open(
            urllib.request.Request(
                acc_url,
                data=urllib.parse.urlencode(
                    {"csrf": ivan_csrf, "act": "contact_save", "name": "WebHost", "host": room_id, "password": "webpin", "group_name": "Сервери"}
                ).encode("utf-8"),
                method="POST",
            ),
            timeout=5.0,
        ).read()
        conn = sqlite3.connect(str(db_file))
        try:
            gid = conn.execute("SELECT id FROM user_groups WHERE name = 'Сервери'").fetchone()[0]
            cid = conn.execute("SELECT id FROM user_contacts WHERE host = ?", (room_id,)).fetchone()[0]
        finally:
            conn.close()
        ivan_op.open(
            urllib.request.Request(
                acc_url,
                data=urllib.parse.urlencode({"csrf": ivan_csrf, "act": "share_create", "group_id": gid, "target_login": "olena"}).encode("utf-8"),
                method="POST",
            ),
            timeout=5.0,
        ).read()
        conn = sqlite3.connect(str(db_file))
        try:
            share_id = conn.execute("SELECT id FROM user_group_shares WHERE group_id = ?", (gid,)).fetchone()[0]
        finally:
            conn.close()

        # Перевіряємо кнопки у account.php та viewer.php (власний і спільний контакт)
        with ivan_op.open(f"{acc_url}?tab=contacts", timeout=5.0) as r:
            acc_html = r.read().decode("utf-8")
            assert r.headers.get("X-Frame-Options") == "DENY"
            assert r.headers.get("X-Content-Type-Options") == "nosniff"
            assert r.headers.get("Referrer-Policy") == "no-referrer"
        assert f"viewer.php?contact={cid}" in acc_html
        assert f"viewer.php?contact={cid}&amp;view_only=1" in acc_html

        for op, param in [(ivan_op, cid), (olena_op, f"shared:{share_id}:{cid}")]:
            with op.open(f"{viewer_url}?contact={urllib.parse.quote(param)}", timeout=5.0) as r:
                vw_html = r.read().decode("utf-8")
                cc = r.headers.get("Cache-Control", "")
                assert r.headers.get("X-Frame-Options") == "DENY"
                assert r.headers.get("X-Content-Type-Options") == "nosniff"
                assert r.headers.get("Referrer-Policy") == "no-referrer"
            assert "no-store" in cc
            assert "web_viewer.js" in vw_html
            assert room_id in vw_html
            assert token not in vw_html
            assert "admin.php" not in vw_html

        # Перевірка безпеки web_relay.php: 401 без сесії, 403 без CSRF
        try:
            urllib.request.urlopen(f"{web_relay_url}?action=connect", data=b"{}", timeout=5.0)
            assert False, "Expected 401"
        except urllib.error.HTTPError as exc:
            assert exc.code == 401

        try:
            ivan_op.open(
                urllib.request.Request(f"{web_relay_url}?action=connect", data=json.dumps({"room": room_id}).encode(), method="POST"),
                timeout=5.0,
            )
            assert False, "Expected 403 without CSRF"
        except urllib.error.HTTPError as exc:
            assert exc.code == 403

        # Запускаємо справжній RelayHostAgent + HostServer
        agent.start(relay_url, token, room_id, hostname="WEB-E2E-PC")
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and not agent.is_online:
            time.sleep(0.05)
        assert agent.is_online

        # Підключення ivan через web_relay.php
        conn_req = urllib.request.Request(
            f"{web_relay_url}?action=connect",
            data=json.dumps({"room": room_id}).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-CSRF-Token": ivan_csrf},
            method="POST",
        )
        with ivan_op.open(conn_req, timeout=5.0) as r:
            sid = json.loads(r.read().decode("utf-8"))["sid"]

        # Інший користувач (olena) не має доступу до чужої сесії
        for bad_req in [
            urllib.request.Request(f"{web_relay_url}?action=pull&sid={sid}&wait=0"),
            urllib.request.Request(
                f"{web_relay_url}?action=push&sid={sid}",
                data=b"evil",
                headers={"X-CSRF-Token": olena_csrf},
                method="POST",
            ),
            urllib.request.Request(
                f"{web_relay_url}?action=close&sid={sid}",
                data=b"",
                headers={"X-CSRF-Token": olena_csrf},
                method="POST",
            ),
        ]:
            try:
                olena_op.open(bad_req, timeout=5.0)
                assert False, "Expected 403 cross-user"
            except urllib.error.HTTPError as exc:
                assert exc.code == 403

        # Повноцінний E2E сеанс (handshake -> auth -> frame -> mouse -> block 410)
        transport = _WebRelayTransport(ivan_op, web_relay_url, ivan_csrf, sid)
        channel = EncryptedChannel(transport, is_server=False)
        try:
            channel.handshake()
            channel.send_json(MsgType.AUTH_REQ, {"password": "webpin", "client_name": "Web:ivan"})
            mt, resp_obj = channel.recv_json()
            assert mt == MsgType.AUTH_RESP and resp_obj["ok"] is True
            assert len(resp_obj["monitors"]) == 1

            # Отримуємо перший реальний JPEG-кадр
            frame_mt, _ = channel.recv()
            assert frame_mt == MsgType.FRAME_FULL
            channel.send(MsgType.FRAME_ACK)

            # Надсилаємо подію миші та перевіряємо, що хост її отримав
            channel.send_json(MsgType.MOUSE_EVENT, {"action": "down", "button": "left", "x": 0.5, "y": 0.5})
            dl = time.monotonic() + 3.0
            while time.monotonic() < dl and not fake_input.mouse:
                time.sleep(0.05)
            assert any(ev.get("action") == "down" for ev in fake_input.mouse)

            # Блокуємо 777888999 -> активна веб-сесія обривається з 410, нове connect -> 403
            blk_cmd = (
                f"define('LANDESK_APP', true); require '{db_php}'; "
                f"ld_set_device_blocked(ld_pdo(), {json.dumps(str(queue_dir))}, '{room_id}', true);"
            )
            subprocess.run(["php", "-r", blk_cmd], check=True)
            try:
                ivan_op.open(
                    urllib.request.Request(
                        f"{web_relay_url}?action=push&sid={sid}",
                        data=b"after-block",
                        headers={"X-CSRF-Token": ivan_csrf},
                        method="POST",
                    ),
                    timeout=5.0,
                )
                assert False, "Expected 410 after device block"
            except urllib.error.HTTPError as exc:
                assert exc.code == 410

            try:
                ivan_op.open(
                    urllib.request.Request(
                        f"{web_relay_url}?action=connect",
                        data=json.dumps({"room": room_id}).encode("utf-8"),
                        headers={"Content-Type": "application/json", "X-CSRF-Token": ivan_csrf},
                        method="POST",
                    ),
                    timeout=5.0,
                )
                assert False, "Expected 403 connect blocked device"
            except urllib.error.HTTPError as exc:
                assert exc.code == 403
        finally:
            channel.close()
    finally:
        agent.stop()
        server.stop()
        proc.terminate()
        try:
            proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            proc.kill()


@pytest.mark.skipif(shutil.which("php") is None, reason="PHP CLI не установлен")
def test_php_smtp_client_auth_login_and_delivery():
    """Перевіряє PHP ld_smtp_send() (EHLO, AUTH LOGIN, MAIL FROM, RCPT TO, UTF-8 Base64 DATA)."""
    import base64
    import threading

    captured = {"cmds": [], "data": b""}
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def _smtp_server() -> None:
        conn, _ = srv.accept()
        try:
            conn.sendall(b"220 mock.smtp ESMTP Ready\r\n")
            buf = b""
            in_data = False
            auth_step = 0
            while True:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                buf += chunk
                if in_data:
                    if b"\r\n.\r\n" in buf:
                        body, rest = buf.split(b"\r\n.\r\n", 1)
                        captured["data"] = body
                        in_data = False
                        buf = rest
                        conn.sendall(b"250 2.0.0 Ok queued\r\n")
                    continue
                while b"\r\n" in buf:
                    line, buf = buf.split(b"\r\n", 1)
                    txt = line.decode("ascii", errors="replace")
                    captured["cmds"].append(txt)
                    up = txt.upper()
                    if up.startswith("EHLO"):
                        conn.sendall(b"250-mock.smtp\r\n250 AUTH LOGIN\r\n")
                    elif up == "AUTH LOGIN":
                        auth_step = 1
                        conn.sendall(b"334 VXNlcm5hbWU6\r\n")
                    elif auth_step == 1:
                        auth_step = 2
                        conn.sendall(b"334 UGFzc3dvcmQ6\r\n")
                    elif auth_step == 2:
                        auth_step = 0
                        conn.sendall(b"235 2.7.0 Authentication successful\r\n")
                    elif up.startswith("MAIL FROM") or up.startswith("RCPT TO"):
                        conn.sendall(b"250 Ok\r\n")
                    elif up == "DATA":
                        in_data = True
                        conn.sendall(b"354 End data with .\r\n")
                        break
                    elif up == "QUIT":
                        conn.sendall(b"221 Bye\r\n")
                        return
        finally:
            conn.close()
            srv.close()

    t = threading.Thread(target=_smtp_server, daemon=True)
    t.start()

    auth_php = str(WEB_SITE_DIR / "lib" / "auth.php").replace("\\", "/")
    code = (
        f"define('LANDESK_APP', true); require '{auth_php}'; "
        f"$smtp = ['host'=>'127.0.0.1','port'=>{port},'secure'=>'none','user'=>'desk@hostnet.space','pass'=>'Pass123!','from'=>'desk@hostnet.space','from_name'=>'LanDesk']; "
        "$err = null; "
        "$ok = ld_smtp_send($smtp, 'user@example.com', 'Код підтвердження', 'Привіт! Код: 654321', $err); "
        "if (!$ok) { fwrite(STDERR, $err); exit(1); } echo 'SMTP_OK';"
    )
    res = subprocess.run(["php", "-r", code], capture_output=True, text=True, check=True)
    t.join(timeout=3.0)
    assert "SMTP_OK" in res.stdout
    assert base64.b64encode(b"desk@hostnet.space").decode() in captured["cmds"]
    assert base64.b64encode(b"Pass123!").decode() in captured["cmds"]
    raw_mail = captured["data"].decode("utf-8", errors="replace")
    assert "MAIL FROM:<desk@hostnet.space>" in captured["cmds"]
    assert "RCPT TO:<user@example.com>" in captured["cmds"]
    assert "Content-Transfer-Encoding: base64" in raw_mail
    # Перевіряємо, що закодоване тіло містить кирилицю і код
    body_b64 = raw_mail.split("\r\n\r\n", 1)[1].replace("\r\n", "")
    assert "Привіт! Код: 654321" in base64.b64decode(body_b64).decode("utf-8")


@pytest.mark.skipif(shutil.which("php") is None, reason="PHP CLI не установлен")
def test_web_cloud_book_crud_group_sharing_and_account_settings(tmp_path: Path):
    """Тест веб-довідника: CRUD пристроїв і груп, спільний доступ (дозвіл/заборона/видалення), зміна пароля та Email."""
    import re
    import urllib.parse

    site = tmp_path / "site"
    shutil.copytree(WEB_SITE_DIR, site)
    storage = site / "storage"
    storage.mkdir(exist_ok=True)
    token = "v2-web-test-token-abcdef"
    db_file = storage / "landesk.sqlite"
    queue_dir = storage / "relay_queue"
    db_php = str(site / "lib" / "db.php").replace("\\", "/")

    adm_hash = subprocess.run(
        ["php", "-r", "echo password_hash('AdminPass123', PASSWORD_DEFAULT);"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    cfg_php = (
        "<?php\n"
        "if (!defined('LANDESK_APP')) exit;\n"
        "return [\n"
        "  'site_title' => 'desk.hostnet.space',\n"
        "  'db_driver' => 'sqlite',\n"
        f"  'sqlite_path' => {json.dumps(str(db_file))},\n"
        "  'admin_user' => 'rootadmin',\n"
        f"  'admin_pass_hash' => '{adm_hash}',\n"
        f"  'relay_secret' => {json.dumps(token)},\n"
        f"  'relay_storage' => {json.dumps(str(queue_dir))},\n"
        "  'room_ttl_sec' => 45,\n"
        "  'session_ttl_sec' => 120,\n"
        "  'smtp_host' => '',\n"
        "];\n"
    )
    (storage / "config.php").write_text(cfg_php, encoding="utf-8")
    (storage / "installed.lock").write_text("ok", encoding="utf-8")

    subprocess.run(
        [
            "php",
            "-r",
            f"define('LANDESK_APP', true); require '{db_php}'; ld_init_schema(ld_pdo(), 'sqlite');",
        ],
        check=True,
    )

    port = _free_port()
    proc = subprocess.Popen(
        ["php", "-S", f"127.0.0.1:{port}", "-t", str(site)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    base_url = f"http://127.0.0.1:{port}"
    acc_url = f"{base_url}/account.php"
    api_url = f"{base_url}/api.php"
    relay_url = f"{base_url}/relay.php"

    def _extract_csrf(html: str) -> str:
        m = re.search(r'name="csrf"\s+value="([^"]+)"', html)
        assert m, "CSRF token not found in HTML"
        return m.group(1)

    def _web_get(opener, url: str) -> str:
        with opener.open(url, timeout=5.0) as resp:
            return resp.read().decode("utf-8")

    def _web_post(opener, url: str, fields: dict) -> str:
        data = urllib.parse.urlencode(fields).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        with opener.open(req, timeout=5.0) as resp:
            return resp.read().decode("utf-8")

    try:
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            st, _ = _http_req(f"{relay_url}?action=ping", token)
            if st == 200:
                break
            time.sleep(0.1)

        api = CloudApiClient(api_url, token)

        # Реєструємо і підтверджуємо двох користувачів: ivan та olena
        for uname, uemail, upw in [("ivan", "ivan@example.com", "IvanPass1"), ("olena", "olena@example.com", "OlenaPass1")]:
            q, cap_tok = api.get_captcha()
            api.register(uname, uemail, upw, cap_tok, _solve_math(q))
            conn = sqlite3.connect(str(db_file))
            try:
                vcode = conn.execute("SELECT verify_code FROM users WHERE username = ?", (uname,)).fetchone()[0]
            finally:
                conn.close()
            api.verify(uname, vcode)

        # Вхід ivan через веб-сесію
        ivan_op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor())
        html = _web_post(ivan_op, acc_url, {"act": "login", "login": "ivan", "password": "IvanPass1"})
        assert "admin.php" not in html
        csrf = _extract_csrf(html)

        # 1. Веб CRUD груп: створити, перейменувати, видалити
        html_g = _web_post(ivan_op, acc_url, {"csrf": csrf, "act": "group_create", "name": "Тимчасова"})
        assert "Тимчасова" in html_g
        conn = sqlite3.connect(str(db_file))
        try:
            tmp_gid = conn.execute("SELECT id FROM user_groups WHERE name = 'Тимчасова'").fetchone()[0]
        finally:
            conn.close()
        html_g = _web_post(ivan_op, acc_url, {"csrf": csrf, "act": "group_rename", "group_id": tmp_gid, "new_name": "Офіс"})
        assert "Офіс" in html_g

        # 2. Веб CRUD пристроїв: додати, перевірити онлайн, відредагувати, видалити
        assert _http_req(f"{relay_url}?action=host_poll&room=222333444&wait=0&hostname=OFF1", token)[0] == 200
        html_c = _web_post(
            ivan_op,
            acc_url,
            {
                "csrf": csrf,
                "act": "contact_save",
                "name": "Секретар",
                "host": "222333444",
                "port": "5980",
                "password": "Pin77",
                "group_name": "Офіс",
                "notes": "Поверх 2",
            },
        )
        assert "Секретар" in html_c
        assert "222 333 444" in html_c
        assert "● Онлайн" in html_c
        assert 'data-pw="Pin77"' in html_c

        conn = sqlite3.connect(str(db_file))
        try:
            cid_sec = conn.execute("SELECT id FROM user_contacts WHERE name = 'Секретар'").fetchone()[0]
        finally:
            conn.close()

        # Редагуємо пристрій
        html_c = _web_post(
            ivan_op,
            acc_url,
            {
                "csrf": csrf,
                "act": "contact_save",
                "contact_id": cid_sec,
                "name": "Секретар-2",
                "host": "222333444",
                "port": "5980",
                "password": "Pin88",
                "group_name": "Офіс",
                "notes": "Оновлено",
            },
        )
        assert "Секретар-2" in html_c
        assert 'data-pw="Pin88"' in html_c

        # Додамо ще один пристрій і видалимо його
        _web_post(
            ivan_op,
            acc_url,
            {"csrf": csrf, "act": "contact_save", "name": "Тимч-ПК", "host": "10.0.0.99", "password": "del", "group_name": "Офіс"},
        )
        conn = sqlite3.connect(str(db_file))
        try:
            cid_tmp = conn.execute("SELECT id FROM user_contacts WHERE name = 'Тимч-ПК'").fetchone()[0]
        finally:
            conn.close()
        html_c = _web_post(ivan_op, acc_url, {"csrf": csrf, "act": "contact_delete", "contact_id": cid_tmp})
        assert "Тимч-ПК" not in html_c

        # 3. Спільний доступ до групи "Офіс" для olena
        html_s = _web_post(ivan_op, acc_url, {"csrf": csrf, "act": "share_create", "group_id": tmp_gid, "target_login": "olena"})
        assert "olena" in html_s
        assert "● Дозволено" in html_s

        # Перевіряємо через API для olena
        olena_login = api.login("olena", "OlenaPass1")
        olena_tok = olena_login["token"]
        olena_cloud = CloudContactManager(api, olena_tok, username="olena")
        olena_cloud.sync()
        shared_hits = [c for c in olena_cloud.list_all() if c.host == "222333444"]
        assert len(shared_hits) == 1
        assert shared_hits[0].password == "Pin88"
        assert shared_hits[0].id.startswith("shared:")

        # olena не може видалити або редагувати спільний пристрій чи групу через API
        with pytest.raises(CloudApiError) as exc_del:
            api.call("contact_delete", {"id": shared_hits[0].id}, user_token=olena_tok)
        assert exc_del.value.status == 403
        with pytest.raises(CloudApiError) as exc_grp:
            api.call("group_rename", {"id": -1, "name": "Hacked"}, user_token=olena_tok)
        assert exc_grp.value.status == 403

        # olena бачить спільну групу і пароль у веб-кабінеті
        olena_op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor())
        olena_html = _web_post(olena_op, acc_url, {"act": "login", "login": "olena", "password": "OlenaPass1"})
        assert "Секретар-2" in olena_html
        assert 'data-pw="Pin88"' in olena_html
        assert "ivan: Офіс" in olena_html

        # ivan забороняє доступ -> olena більше не бачить групу ні на сайті, ні в API
        conn = sqlite3.connect(str(db_file))
        try:
            share_id = conn.execute("SELECT id FROM user_group_shares WHERE group_id = ?", (tmp_gid,)).fetchone()[0]
        finally:
            conn.close()
        html_s = _web_post(ivan_op, acc_url, {"csrf": csrf, "act": "share_toggle", "share_id": share_id, "block": "1"})
        assert "⊘ Заборонено" in html_s
        olena_cloud.sync()
        assert len(olena_cloud.list_all()) == 0
        assert "Секретар-2" not in _web_get(olena_op, acc_url)

        # ivan знову дозволяє, потім видаляє спільний доступ
        html_s = _web_post(ivan_op, acc_url, {"csrf": csrf, "act": "share_toggle", "share_id": share_id, "block": "0"})
        assert "● Дозволено" in html_s
        olena_cloud.sync()
        assert len(olena_cloud.list_all()) == 1
        _web_post(ivan_op, acc_url, {"csrf": csrf, "act": "share_delete", "share_id": share_id})
        olena_cloud.sync()
        assert len(olena_cloud.list_all()) == 0

        # Видалення групи переносить пристрій у "Загальні"
        _web_post(ivan_op, acc_url, {"csrf": csrf, "act": "group_delete", "group_id": tmp_gid})
        conn = sqlite3.connect(str(db_file))
        try:
            grp_after = conn.execute("SELECT group_name FROM user_contacts WHERE id = ?", (cid_sec,)).fetchone()[0]
            assert grp_after == "Загальні"
        finally:
            conn.close()

        # 4. Зміна пароля в акаунті
        html_set = _web_post(
            ivan_op,
            acc_url,
            {"csrf": csrf, "act": "change_password", "current_password": "IvanPass1", "new_password": "NewIvanPassword2", "new_password2": "NewIvanPassword2"},
        )
        assert "Пароль успішно змінено" in html_set
        with pytest.raises(CloudApiError):
            api.login("ivan", "IvanPass1")
        assert api.login("ivan", "NewIvanPassword2")["ok"] is True

        # 5. Зміна Email із підтвердженням (код + посилання)
        html_em = _web_post(
            ivan_op,
            acc_url,
            {"csrf": csrf, "act": "request_email_change", "new_email": "ivan.new@example.com", "current_password": "NewIvanPassword2"},
        )
        assert "ivan.new@example.com" in html_em
        conn = sqlite3.connect(str(db_file))
        try:
            ecode, etok = conn.execute(
                "SELECT email_change_code, email_change_token FROM users WHERE username = 'ivan'"
            ).fetchone()
            assert len(ecode) == 6 and len(etok) == 48
        finally:
            conn.close()

        # Невірний код відхиляється
        html_bad = _web_post(ivan_op, acc_url, {"csrf": csrf, "act": "confirm_email_change", "code": "000000"})
        assert "Невірний код" in html_bad

        # Правильний код оновлює Email
        html_ok = _web_post(ivan_op, acc_url, {"csrf": csrf, "act": "confirm_email_change", "code": ecode})
        assert "Email успішно змінено" in html_ok
        conn = sqlite3.connect(str(db_file))
        try:
            cur_email = conn.execute("SELECT email FROM users WHERE username = 'ivan'").fetchone()[0]
            assert cur_email == "ivan.new@example.com"
        finally:
            conn.close()

        # Другий сценарій: підтвердження зміни Email через посилання ?confirm_email=TOKEN
        _web_post(
            ivan_op,
            acc_url,
            {"csrf": csrf, "act": "request_email_change", "new_email": "ivan.link@example.com", "current_password": "NewIvanPassword2"},
        )
        conn = sqlite3.connect(str(db_file))
        try:
            etok2 = conn.execute("SELECT email_change_token FROM users WHERE username = 'ivan'").fetchone()[0]
        finally:
            conn.close()
        link_html = _web_get(ivan_op, f"{acc_url}?confirm_email={etok2}")
        assert "Email успішно змінено" in link_html
        conn = sqlite3.connect(str(db_file))
        try:
            cur_email2 = conn.execute("SELECT email FROM users WHERE username = 'ivan'").fetchone()[0]
            assert cur_email2 == "ivan.link@example.com"
        finally:
            conn.close()
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            proc.kill()


def test_desktop_viewer_russian_oem_vk_mapping():
    """Перевіряє, що російські OEM-клавіші (ж, э, б, ю, х, ъ, ё, ., -, =, \\) коректно мапляться у Win32 VK."""
    import sys
    from types import SimpleNamespace
    from landesk.ui.viewer_window import _event_to_vk

    oem_cases = [
        (0xBA, "Cyrillic_zhe"),
        (0xBC, "Cyrillic_be"),
        (0xBE, "Cyrillic_yu"),
        (0xBF, "period"),
        (0xC0, "Cyrillic_io"),
        (0xDB, "Cyrillic_ha"),
        (0xDD, "Cyrillic_hardsign"),
        (0xDE, "Cyrillic_e"),
        (0xE2, "backslash"),
    ]
    for vk, keysym in oem_cases:
        ev = SimpleNamespace(keysym=keysym, keycode=vk)
        if sys.platform == "win32":
            assert _event_to_vk(ev) == vk
    # Перевіряємо також пробіл і модифікатори
    assert _event_to_vk(SimpleNamespace(keysym="space", keycode=0x20)) == 0x20
    assert _event_to_vk(SimpleNamespace(keysym="Control_L", keycode=0x11)) == 0xA2
    assert _event_to_vk(SimpleNamespace(keysym="Shift_L", keycode=0x10)) == 0xA0


def test_ui_mode_config_and_headless_mainwindow_smoke(tmp_path: Path):
    """Перевіряє ui_mode (user/admin), компактні рядки контактів, shared-бейдж та tooltip трею."""
    from landesk.network import format_device_id
    from landesk.ui.main_window import MainWindow

    cfg_path = tmp_path / "cfg" / "config.json"
    cfg = AppConfig(relay_room_id="482910345")
    assert cfg.ui_mode == "user"
    cfg.ui_mode = "admin"
    cfg.save(cfg_path)
    assert AppConfig.load(cfg_path).ui_mode == "admin"

    # Некоректне значення відкочується на "user"
    raw = json.loads(cfg_path.read_text(encoding="utf-8"))
    raw["ui_mode"] = "broken"
    cfg_path.write_text(json.dumps(raw), encoding="utf-8")
    assert AppConfig.load(cfg_path).ui_mode == "user"

    # Headless smoke-тест MainWindow: user -> admin -> user + tooltip
    data_dir = tmp_path / "app_data"
    win = MainWindow(data_dir=data_dir, enable_tray=False, port_override=0)
    try:
        win.withdraw()
        win.update_idletasks()
        assert win._ui_mode == "user"
        tip = win._format_tray_tooltip()
        assert f"v{__version__}" in tip
        assert format_device_id(win.config.relay_room_id) in tip
        assert win._selected_ip in tip
        assert "PIN:" in tip
        assert len(tip) <= 127

        # Перемикання в режим адміна та рендер компактних рядків (власний + спільний)
        win.set_ui_mode("admin")
        win.update_idletasks()
        assert win._ui_mode == "admin"
        assert AppConfig.load(data_dir / "config.json").ui_mode == "admin"
        win.contacts.add(Contact(name="Офіс-ПК", host="482910345", password="1234", group="Робота"))
        win._refresh_contacts_ui()
        # Перевіряємо рендер shared-контакту через _build_contact_row напряму
        shared_row = win._build_contact_row(
            Contact(id="shared:1:abc", name="Склад", host="555666777", password="9999", group="🤝 ivan: Склад"),
            1,
        )
        assert shared_row is not None
        win.update_idletasks()

        # Повернення в режим користувача
        win.set_ui_mode("user")
        win.update_idletasks()
        assert win._ui_mode == "user"
        assert AppConfig.load(data_dir / "config.json").ui_mode == "user"
    finally:
        win.quit_app()


def test_tray_menu_creation_and_ui_queue_thread_safety(tmp_path: Path):
    """Регресійний тест: pystray.MenuItem (<=2 аргументи), _ui_queue, відсутність Міні-кнопки та TrayHoverPopup."""
    import threading
    from landesk.i18n import t
    from landesk.network import format_device_id
    from landesk.ui.main_window import MainWindow
    from landesk.ui.tray_popup import TrayHoverPopup, compute_popup_position

    # Геометрія картки: біля правого краю та всередині переповнення ^
    x1, y1 = compute_popup_position(1850, 1060, TrayHoverPopup.WIDTH, TrayHoverPopup.HEIGHT, (0, 0, 1920, 1040))
    assert 10 <= x1 <= 1920 - TrayHoverPopup.WIDTH - 12
    assert 10 <= y1 <= 1040 - TrayHoverPopup.HEIGHT - 10
    x2, y2 = compute_popup_position(1700, 900, TrayHoverPopup.WIDTH, TrayHoverPopup.HEIGHT, (0, 0, 1920, 1040))
    assert y2 < 900
    assert x2 + TrayHoverPopup.WIDTH <= 1920 - 12

    data_dir = tmp_path / "tray_app"
    win = MainWindow(data_dir=data_dir, enable_tray=True, port_override=0)
    try:
        win.withdraw()
        win.update()
        # Перевіряємо побудову меню та відсутність пункту «Міні-вікно»
        menu = win._make_tray_menu()
        assert menu is not None
        menu_texts = [item.text for item in menu.items if hasattr(item, "text")]
        assert t("tray_mini") not in menu_texts
        assert win.mini_btn is None
        win._update_tray_tooltip()

        # Перевіряємо потокобезпечну чергу _ui_queue з фонового потоку
        flag = []
        t_bg = threading.Thread(target=lambda: win._enqueue_ui(lambda: flag.append("ok")))
        t_bg.start()
        t_bg.join(timeout=2.0)
        for _ in range(10):
            win.update()
            if flag:
                break
            time.sleep(0.06)
        assert flag == ["ok"]

        # Повний цикл перемикань + перевірка округлої картки TrayHoverPopup (PIN та власний пароль, UK/EN)
        win.set_ui_mode("admin")
        win.update()
        assert win.mini_btn is None

        win._show_tray_popup(1800, 1050)
        win.update()
        assert win._tray_popup is not None and win._tray_popup.winfo_exists()
        assert win._tray_popup_visible is True
        assert win._tray_popup.id_val_lbl.cget("text") == format_device_id(win.config.relay_room_id)
        assert win._tray_popup.ip_val_lbl.cget("text") == win._selected_ip
        assert win._tray_popup.pw_key_lbl.cget("text") == t("mini_pin")

        # Режим власного пароля + зміна мови на EN
        win.config.password_mode = "custom"
        win.config.set_custom_password("Secret99", win.secret_box)
        win.switch_language("en")
        win.update()
        assert win._tray_popup.pw_key_lbl.cget("text") == t("mini_pw")
        assert win._tray_popup.pw_val_lbl.cget("text") == "Secret99"

        win.switch_language("uk")
        win.update()
        win._hide_tray_popup()
        win.update()
        assert win._tray_popup_visible is False

        win.set_ui_mode("user")
        win.update()
        assert win.mini_btn is None
    finally:
        win.quit_app()


def test_confirm_and_connecting_dialogs_smoke(tmp_path: Path):
    """Smoke-тест AnyDesk-діалогів підтвердження входу та очікування підключення."""
    from landesk.ui.confirm_dialog import ConnectingDialog, IncomingRequestDialog
    from landesk.ui.main_window import MainWindow

    win = MainWindow(data_dir=tmp_path / "dlg_app", enable_tray=False, port_override=0)
    try:
        win.withdraw()
        decisions = []
        inc = IncomingRequestDialog(
            win,
            client_name="Web:roman",
            addr="relay:10.0.9.4",
            timeout_sec=30,
            on_decision=lambda ok: decisions.append(ok),
        )
        win.update()
        inc._decide(True)
        assert decisions == [True]

        cancelled = []
        conn = ConnectingDialog(win, target="482 910 345", on_cancel=lambda: cancelled.append(True))
        win.update()
        conn.set_waiting_confirmation("OFFICE-PC", 45)
        win.update()
        conn.finish()
        assert cancelled == []
    finally:
        win.quit_app()


def test_client_only_mode_has_settings_and_no_admin(tmp_path: Path):
    """Клієнтська збірка (client_only=True) не має адмін-панелі, але має кнопку налаштувань і пункт у треї."""
    from landesk.i18n import t
    from landesk.ui.main_window import MainWindow

    data_dir = tmp_path / "client_only_app"
    data_dir.mkdir()
    cfg = AppConfig(ui_mode="admin")
    cfg.save(data_dir / "config.json")

    win = MainWindow(data_dir=data_dir, enable_tray=True, client_only=True, port_override=0)
    try:
        win.withdraw()
        win.update()
        assert win._ui_mode == "user"
        assert win.mode_btn is None
        assert win.settings_btn is not None
        assert win.footer_settings_btn is not None
        assert "Client" in win.title()

        # Спроба перемкнути в admin ігнорується
        win.set_ui_mode("admin")
        win.update()
        assert win._ui_mode == "user"
        assert win.mode_btn is None

        # Меню трею містить Налаштування, але НЕ містить Панель адміна
        menu = win._make_tray_menu()
        labels = [str(item.text) for item in menu.items if hasattr(item, "text") and item.text]
        assert t("tray_settings") in labels
        assert t("tray_mode_admin") not in labels
        assert t("tray_mode_user") not in labels
    finally:
        win.quit_app()


@pytest.mark.skipif(shutil.which("php") is None, reason="PHP CLI не установлен")
def test_web_site_external_relay_proxy_online_block_and_web_relay(tmp_path: Path):
    """Перевіряє роботу web_site із зовнішнім Go-релеєм (online, sync devices, block, web_relay proxy)."""
    import http.cookiejar
    import http.server
    import threading
    import urllib.parse

    token = "ext-relay-test-tok-123456"
    state = {"blocked": [], "closed": [], "c2s": b"", "sid": "0123456789abcdef0123456789abcdef"}

    class MockRelayHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def _check_tok(self):
            if self.headers.get("X-Relay-Token") != token:
                self.send_response(403)
                self.end_headers()
                return False
            return True

        def do_GET(self):
            if not self._check_tok():
                return
            p = urllib.parse.urlsplit(self.path)
            qs = urllib.parse.parse_qs(p.query)
            if p.path == "/admin/devices":
                body = json.dumps({
                    "ok": True,
                    "devices": [{
                        "device_id": "555666777",
                        "hostname": "GO-PC",
                        "local_ip": "10.0.0.5",
                        "client_ip": "9.9.9.9",
                        "version": "3.0",
                        "online": True,
                    }],
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
            elif p.path == "/relay.php":
                act = qs.get("action", [""])[0]
                if act == "check_online":
                    rooms = qs.get("rooms", [""])[0].split(",")
                    body = json.dumps({"ok": True, "online": {r: (r == "555666777") for r in rooms if r}}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(body)
                elif act == "pull":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.end_headers()
                    self.wfile.write(b"S2C:" + state["c2s"])
                else:
                    self.send_response(400)
                    self.end_headers()
            else:
                self.send_response(404)
                self.end_headers()

        def do_POST(self):
            if not self._check_tok():
                return
            p = urllib.parse.urlsplit(self.path)
            qs = urllib.parse.parse_qs(p.query)
            ln = int(self.headers.get("Content-Length", "0") or "0")
            data = self.rfile.read(ln) if ln > 0 else b""
            if p.path == "/admin/block":
                obj = json.loads(data.decode("utf-8"))
                state["blocked"].append((obj["device_id"], obj["blocked"]))
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"ok":true}')
            elif p.path == "/relay.php":
                act = qs.get("action", [""])[0]
                if act == "client_connect":
                    assert qs.get("room", [""])[0] == "555666777"
                    assert qs.get("caller", [""])[0] == "web:viewer"
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps({"ok": True, "sid": state["sid"]}).encode("utf-8"))
                elif act == "push":
                    state["c2s"] = data
                    self.send_response(200)
                    self.end_headers()
                elif act == "close":
                    state["closed"].append(qs.get("sid", [""])[0])
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"ok":true}')
                else:
                    self.send_response(400)
                    self.end_headers()
            else:
                self.send_response(404)
                self.end_headers()

    mock = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MockRelayHandler)
    mock_port = mock.server_address[1]
    mock_thread = threading.Thread(target=mock.serve_forever, daemon=True)
    mock_thread.start()

    site = tmp_path / "site_ext"
    shutil.copytree(WEB_SITE_DIR, site)
    storage = site / "storage"
    storage.mkdir(exist_ok=True)
    db_file = storage / "landesk.sqlite"
    queue_dir = storage / "relay_queue"
    cfg_php = (
        "<?php\n"
        "if (!defined('LANDESK_APP')) exit;\n"
        "return [\n"
        "  'site_title' => 'desk.hostnet.space',\n"
        "  'db_driver' => 'sqlite',\n"
        f"  'sqlite_path' => {json.dumps(str(db_file))},\n"
        f"  'relay_secret' => {json.dumps(token)},\n"
        f"  'external_relay_url' => 'http://127.0.0.1:{mock_port}',\n"
        f"  'relay_storage' => {json.dumps(str(queue_dir))},\n"
        "  'room_ttl_sec' => 45,\n"
        "  'session_ttl_sec' => 120,\n"
        "];\n"
    )
    (storage / "config.php").write_text(cfg_php, encoding="utf-8")
    (storage / "installed.lock").write_text("ok", encoding="utf-8")
    db_php = str(site / "lib" / "db.php").replace("\\", "/")

    # 1. Тест sync_external_devices, check_rooms_online_map та set_device_blocked
    php_check = (
        f"define('LANDESK_APP', true); require '{db_php}'; "
        "$cfg = ld_config(); $pdo = ld_pdo($cfg); ld_init_schema($pdo, 'sqlite'); "
        "ld_sync_external_devices($pdo, $cfg); "
        "$on = ld_check_rooms_online_map($cfg, ['555666777', '111000222']); "
        "if (!$on['555666777'] || $on['111000222']) exit(2); "
        "$row = $pdo->query(\"SELECT hostname FROM devices WHERE id_9='555666777'\")->fetch(); "
        "if (!$row || $row['hostname'] !== 'GO-PC') exit(3); "
        "ld_set_device_blocked($pdo, $cfg['relay_storage'], '555666777', true, $cfg); "
        "$pdo->prepare('INSERT INTO users (username, email, password_hash, is_verified, is_blocked, created_at) VALUES (?,?,?,1,0,?)')"
        "->execute(['viewer', 'v@example.com', password_hash('Pass1234', PASSWORD_DEFAULT), ld_now()]); "
        "echo 'PHP_EXT_OK';"
    )
    r = subprocess.run(["php", "-r", php_check], capture_output=True, text=True)
    assert r.returncode == 0 and "PHP_EXT_OK" in r.stdout, f"{r.returncode} {r.stdout} {r.stderr}"
    assert state["blocked"] == [("555666777", True)]

    # 2. Розблокуємо й перевіряємо web_relay.php proxy (connect -> push -> pull -> close)
    subprocess.run(
        ["php", "-r", f"define('LANDESK_APP', true); require '{db_php}'; $c=ld_config(); ld_set_device_blocked(ld_pdo($c), $c['relay_storage'], '555666777', false, $c);"],
        check=True,
    )
    php_port = _free_port()
    proc = subprocess.Popen(
        ["php", "-S", f"127.0.0.1:{php_port}", "-t", str(site)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        base = f"http://127.0.0.1:{php_port}"
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            try:
                with urllib.request.urlopen(f"{base}/account.php", timeout=2.0) as resp:
                    if resp.status == 200:
                        break
            except Exception:
                time.sleep(0.1)

        cj = http.cookiejar.CookieJar()
        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
        login_data = urllib.parse.urlencode({"act": "login", "login": "viewer", "password": "Pass1234"}).encode("utf-8")
        html_acc = opener.open(urllib.request.Request(f"{base}/account.php", data=login_data, method="POST"), timeout=5.0).read().decode("utf-8")
        import re as _re
        m = _re.search(r'name="csrf"\s+value="([^"]+)"', html_acc)
        assert m, "CSRF token not found in account.php"
        csrf = m.group(1)

        # connect
        req_c = urllib.request.Request(
            f"{base}/web_relay.php?action=connect",
            data=json.dumps({"room": "555666777"}).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-CSRF-Token": csrf},
            method="POST",
        )
        sid = json.loads(opener.open(req_c, timeout=5.0).read().decode("utf-8"))["sid"]
        assert sid == state["sid"]

        # push
        req_p = urllib.request.Request(
            f"{base}/web_relay.php?action=push&sid={sid}",
            data=b"HELLO-GO",
            headers={"Content-Type": "application/octet-stream", "X-CSRF-Token": csrf},
            method="POST",
        )
        assert opener.open(req_p, timeout=5.0).status == 200

        # pull
        got = opener.open(f"{base}/web_relay.php?action=pull&sid={sid}&wait=0.5", timeout=5.0).read()
        assert got == b"S2C:HELLO-GO"

        # close
        req_cl = urllib.request.Request(
            f"{base}/web_relay.php?action=close&sid={sid}",
            headers={"X-CSRF-Token": csrf},
            method="POST",
        )
        assert opener.open(req_cl, timeout=5.0).status == 200
        assert state["closed"] == [state["sid"]]

        # Legacy PHP relay.php must reject old clients with 410 Gone when external_relay_url is configured
        try:
            urllib.request.urlopen(f"{base}/relay.php?action=ping", timeout=5.0)
            raise AssertionError("Expected 410 Gone from legacy relay.php")
        except urllib.error.HTTPError as exc:
            assert exc.code == 410
            err_body = json.loads(exc.read().decode("utf-8"))
            assert err_body["ok"] is False and "desk.hostnet.space" in err_body["error"]
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except Exception:
            proc.kill()
        mock.shutdown()
        mock.server_close()


def test_hardware_device_id_deterministic_across_os_reinstall(tmp_path: Path):
    """9-значний ID прив'язаний до заліза (HDD/NVMe/SMBIOS) і не змінюється після повної переустановки ОС."""
    from landesk.hardware_id import (
        derive_hardware_device_id,
        get_hardware_fingerprint,
        is_valid_hw_serial,
    )

    for bad in ("", "   ", "00000000", "FFFFFFFF", "Default string", "To be filled by O.E.M.", "123456789"):
        assert is_valid_hw_serial(bad) is False
    assert is_valid_hw_serial("D8E107990C7C00019334") is True

    fp = get_hardware_fingerprint()
    assert fp.startswith(("DISK:", "UUID:", "BOARD:", "MID:")), f"Unexpected fp: {fp!r}"

    id1 = derive_hardware_device_id()
    id2 = derive_hardware_device_id()
    assert len(id1) == 9 and id1.isdigit() and 100_000_000 <= int(id1) <= 999_999_999
    assert id1 == id2

    other_id = derive_hardware_device_id("DISK:OTHER-SERIAL-XYZ999")
    assert len(other_id) == 9 and other_id.isdigit()
    assert other_id != id1

    # Симулюємо дві абсолютно чисті установки (ніби ОС повністю перевстановили)
    cfg1 = AppConfig.load(tmp_path / "fresh1" / "config.json", use_hardware_id=True)
    cfg2 = AppConfig.load(tmp_path / "fresh2" / "config.json", use_hardware_id=True)
    assert cfg1.relay_room_id == id1
    assert cfg2.relay_room_id == id1
    assert cfg1.id_source == "hardware"

    # Апгрейд старого конфігу з випадковим ID -> оновлюється на апаратний ID
    legacy_path = tmp_path / "legacy" / "config.json"
    legacy_path.parent.mkdir(parents=True, exist_ok=True)
    legacy_path.write_text(json.dumps({"relay_room_id": "111222333"}), encoding="utf-8")
    upgraded = AppConfig.load(legacy_path, use_hardware_id=True)
    assert upgraded.relay_room_id == id1
    assert upgraded.id_source == "hardware"

    # Явно задане користувачем custom ID зберігається
    custom_path = tmp_path / "custom" / "config.json"
    custom = AppConfig(relay_room_id="987654321", id_source="custom")
    custom.save(custom_path)
    reloaded = AppConfig.load(custom_path, use_hardware_id=True)
    assert reloaded.relay_room_id == "987654321"
    assert reloaded.id_source == "custom"


def test_wts_sessions_and_multi_user_service_broker_e2e(tmp_path: Path):
    """Перевіряє WTS-сесії, вибір користувача в ServiceSessionBroker (RDS) та SessionSelectDialog."""
    import threading
    from PIL import Image
    from landesk.capture import MonitorInfo
    from landesk.client import RemoteClient
    from landesk.ui.confirm_dialog import SessionSelectDialog
    from landesk.ui.main_window import MainWindow
    from landesk.win_service import ServiceSessionBroker, run_session_worker
    from landesk.wts_sessions import WTS_ACTIVE, WTS_DISCONNECTED, WindowsSessionInfo, enumerate_windows_sessions

    # 1. Реальний виклик WTSEnumerateSessionsW на Windows
    real_sessions = enumerate_windows_sessions()
    assert len(real_sessions) >= 1
    assert all(s.session_id != 0 for s in real_sessions)

    # 2. E2E: ServiceSessionBroker із 3 сесіями Windows Server / RDS
    fake_sessions = [
        WindowsSessionInfo(session_id=1, username="Administrator", domain="CORP", station_name="Console", state=WTS_ACTIVE, is_console=True),
        WindowsSessionInfo(session_id=2, username="buhgalter", domain="CORP", station_name="RDP-Tcp#2", state=WTS_ACTIVE, is_console=False),
        WindowsSessionInfo(session_id=3, username="manager", domain="CORP", station_name="RDP-Tcp#3", state=WTS_DISCONNECTED, is_console=False),
    ]

    class _FakeCapturer:
        def capture(self, _mon, scale=1.0, draw_cursor=True):
            return Image.new("RGB", (64, 64), (10, 120, 220))

        def close(self):
            pass

    svc_dir = tmp_path / "svc"
    worker_threads = []
    spawned_sids = []

    def _spawner(sid: int, ipc_port: int, ipc_token: str, cname: str, ip_lbl: str):
        spawned_sids.append(sid)
        t = threading.Thread(
            target=run_session_worker,
            kwargs={
                "ipc_port": ipc_port,
                "ipc_token": ipc_token,
                "session_id": sid,
                "data_dir": svc_dir,
                "client_name": cname,
                "ip_label": ip_lbl,
                "capture_factory": _FakeCapturer,
                "monitors_provider": lambda: [MonitorInfo(index=0, name="Monitor 1", left=0, top=0, width=64, height=64, is_primary=True)],
            },
            daemon=True,
        )
        t.start()
        worker_threads.append(t)
        return 12345

    broker = ServiceSessionBroker(
        data_dir=svc_dir,
        port_override=0,
        start_relay=False,
        sessions_provider=lambda: fake_sessions,
        worker_spawner=_spawner,
        use_hardware_id=False,
    )
    broker.config.rotate_on_disconnect = False
    port = broker.start()
    try:
        pin = broker.get_dynamic_pin()
        seen_sessions = []

        client = RemoteClient("127.0.0.1", port, pin, client_name="Admin-PC")

        def _pick(_host: str, sessions: list):
            seen_sessions.extend(sessions)
            return 2  # CORP\buhgalter

        client.on_select_session = _pick
        resp = client.connect(timeout=8.0)
        assert resp["ok"] is True
        assert resp["session_id"] == 2
        assert len(seen_sessions) == 3
        assert any(s["display_name"] == r"CORP\buhgalter" for s in seen_sessions)
        assert spawned_sids == [2]

        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and client.get_latest_frame()[0] == 0:
            time.sleep(0.05)
        assert client.get_latest_frame()[0] >= 1
        client.disconnect()

        # 3. Одна сесія -> підключається одразу без запиту вибору
        fake_sessions_single = [fake_sessions[0]]
        broker._sessions_provider = lambda: fake_sessions_single
        prompted = []
        client2 = RemoteClient("127.0.0.1", port, broker.get_dynamic_pin(), client_name="Admin-PC")
        client2.on_select_session = lambda _h, s: (prompted.append(s), 1)[1]
        resp2 = client2.connect(timeout=8.0)
        assert resp2["ok"] is True and resp2["session_id"] == 1
        assert prompted == []
        client2.disconnect()
    finally:
        broker.stop()
        for t in worker_threads:
            t.join(timeout=2.0)

    # 4. Smoke-тест діалогу SessionSelectDialog
    win = MainWindow(data_dir=tmp_path / "pick_ui", enable_tray=False, port_override=0)
    try:
        win.withdraw()
        decisions = []
        dlg = SessionSelectDialog(
            win,
            host_name="RDS-SRV-01",
            sessions=[s.to_dict() for s in fake_sessions],
            on_decision=lambda sid: decisions.append(sid),
        )
        win.update()
        dlg._select(2)
        dlg._decide(2)
        assert decisions == [2]
    finally:
        win.quit_app()


def test_installer_scopes_and_machine_secret_box(tmp_path: Path):
    """Перевіряє machine-scope DPAPI SecretBox та шляхи встановлення для домену/служби."""
    from landesk.config import get_service_data_dir
    from landesk.installer import get_all_users_install_dir, get_install_dir

    box = SecretBox(tmp_path / "machine.key", machine_scope=True)
    enc = box.encrypt_str("DomainSecret!42")
    assert enc and enc != "DomainSecret!42"
    box2 = SecretBox(tmp_path / "machine.key", machine_scope=True)
    assert box2.decrypt_str(enc) == "DomainSecret!42"

    assert "Programs" in str(get_install_dir())
    assert "Program Files" in str(get_all_users_install_dir())
    assert "ProgramData" in str(get_service_data_dir())


def test_lanrelay_fqdn_dns_vrf_router_and_crypto(tmp_path: Path):
    """Перевіряє E2E-шифрування X25519+AES-256-GCM, FQDN DNS проксі та VRF з bypass *.hostnet.space."""
    import socket as _sock
    import threading
    from landesk.fqdn_dns import (
        FqdnDnsProxy,
        VrfRouterTable,
        build_dns_a_response,
        build_dns_query,
        parse_dns_a_answers,
    )
    from landesk.lanrelay import PeerCrypto
    from landesk.wintun_drv import find_wintun_dll

    # 1. Signed wintun.dll is bundled
    dll_path = find_wintun_dll()
    assert dll_path is not None and dll_path.is_file()
    raw_dll = dll_path.read_bytes()
    assert len(raw_dll) > 300_000 and raw_dll[:2] == b"MZ"

    # 2. X25519 + HKDF-SHA256 + AES-256-GCM round-trip & persistence
    box = SecretBox(tmp_path / "lr.key")
    c1 = PeerCrypto.load_or_create(box, tmp_path / "c1.enc")
    c1_reloaded = PeerCrypto.load_or_create(box, tmp_path / "c1.enc")
    assert c1.public_key_b64() == c1_reloaded.public_key_b64()
    c2 = PeerCrypto()
    ct = c1.encrypt_for_peer(c2.public_key_b64(), b"LanRelay-IPv4-Packet-Payload")
    assert c2.decrypt_from_peer(c1.public_key_b64(), ct) == b"LanRelay-IPv4-Packet-Payload"

    # 3. VRF Router Table precedence: bypass -> exact domain -> wildcard -> subnet -> exit failover
    router = VrfRouterTable(self_device_id="999000111")
    router.update(
        vrf_routes=[
            {"kind": "domain", "target": "erp.company.ua", "primary_device_id": "100000001", "primary_ip": "100.64.10.1", "backup_ip": "100.64.10.2"},
            {"kind": "domain", "target": "*.internal.ua", "primary_device_id": "100000002", "primary_ip": "100.64.10.2"},
            {"kind": "subnet", "target": "192.168.10.0/24", "primary_device_id": "100000002", "primary_ip": "100.64.10.2"},
            {"kind": "exit", "target": "0.0.0.0/0", "primary_device_id": "100000001", "primary_ip": "100.64.10.1", "backup_ip": "100.64.10.2"},
        ],
        bypass_domains=["*.hostnet.space"],
        peers=[
            {"virtual_ip": "100.64.10.1", "online": False},  # primary offline -> triggers failover
            {"virtual_ip": "100.64.10.2", "online": True},
        ],
    )
    # Bypass ALWAYS wins even with exit node active
    assert router.resolve_domain_route("relay.hostnet.space")["action"] == "bypass"
    assert router.resolve_domain_route("desk.hostnet.space")["action"] == "bypass"
    # Primary offline -> automatic failover to backup_ip
    erp = router.resolve_domain_route("erp.company.ua")
    assert erp["action"] == "tunnel" and erp["next_hop"] == "100.64.10.2" and erp["failover"] is True
    # Wildcard match
    sub = router.resolve_domain_route("api.internal.ua")
    assert sub["action"] == "tunnel" and sub["next_hop"] == "100.64.10.2"
    # Subnet match
    sn = router.resolve_ip_route("192.168.10.45")
    assert sn["action"] == "tunnel" and sn["kind"] == "subnet" and sn["next_hop"] == "100.64.10.2"
    # Exit fallback
    ex = router.resolve_domain_route("example.org")
    assert ex["action"] == "tunnel" and ex["kind"] == "exit" and ex["next_hop"] == "100.64.10.2"

    # Self-loop guard: exit node never gets its own 0.0.0.0/0 route
    gw_router = VrfRouterTable(self_device_id="100000001")
    gw_router.update(
        [{"kind": "exit", "target": "0.0.0.0/0", "primary_device_id": "100000001", "primary_ip": "100.64.10.1"}],
        peers=[{"virtual_ip": "100.64.10.1", "online": True}],
    )
    assert gw_router.resolve_domain_route("example.org")["action"] == "direct"

    # 4. Live UDP FQDN DNS proxy triggers /32 route discovery ONLY for tunneled domains
    upstream_sock = _sock.socket(_sock.AF_INET, _sock.SOCK_DGRAM)
    upstream_sock.bind(("127.0.0.1", 0))
    upstream_port = upstream_sock.getsockname()[1]
    stop_up = threading.Event()

    def _fake_upstream() -> None:
        upstream_sock.settimeout(0.2)
        while not stop_up.is_set():
            try:
                q, addr = upstream_sock.recvfrom(2048)
            except _sock.timeout:
                continue
            except OSError:
                break
            ans = build_dns_a_response(q, ["203.0.113.77"])
            upstream_sock.sendto(ans, addr)

    up_thread = threading.Thread(target=_fake_upstream, daemon=True)
    up_thread.start()
    discovered = []
    proxy = FqdnDnsProxy(
        router=router,
        listen_host="127.0.0.1",
        listen_port=0,
        upstream=("127.0.0.1", upstream_port),
        on_route_discovered=lambda ip, nh, dom: discovered.append((ip, nh, dom)),
    )
    proxy.start()
    try:
        cli = _sock.socket(_sock.AF_INET, _sock.SOCK_DGRAM)
        cli.settimeout(2.0)
        # Bypassed domain -> NO dynamic route injected
        cli.sendto(build_dns_query(1, "relay.hostnet.space"), ("127.0.0.1", proxy.bound_port))
        resp_bp, _ = cli.recvfrom(2048)
        assert parse_dns_a_answers(resp_bp)[1] == ["203.0.113.77"]
        assert discovered == []

        # Tunneled domain -> dynamic /32 route injected pointing to backup failover IP
        cli.sendto(build_dns_query(2, "erp.company.ua"), ("127.0.0.1", proxy.bound_port))
        resp_ok, _ = cli.recvfrom(2048)
        assert parse_dns_a_answers(resp_ok)[1] == ["203.0.113.77"]
        assert ("203.0.113.77", "100.64.10.2", "erp.company.ua") in discovered
        cli.close()
    finally:
        proxy.stop()
        stop_up.set()
        upstream_sock.close()
        up_thread.join(timeout=1.5)


def test_lanrelay_web_cabinet_groups_and_vrf_e2e(tmp_path: Path):
    """Перевіряє вкладку LanRelay в account.php (CRUD груп, Join-код, учасники, VRF маршрути)."""
    import http.server
    import re
    import threading
    import urllib.parse

    root = Path(__file__).resolve().parent.parent
    site = tmp_path / "site"
    shutil.copytree(root / "web_site", site)
    storage = site / "storage"
    storage.mkdir(exist_ok=True)
    db_file = storage / "landesk.sqlite"
    queue_dir = storage / "relay_queue"
    queue_dir.mkdir(exist_ok=True)
    token = "tok_lanrelay_web_test"
    db_php = str((site / "lib" / "db.php")).replace("\\", "/")

    # Mock Go LanRelay backend
    groups_state = {}

    class _MockGoLanRelay(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def _send(self, code: int, obj: dict):
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _read_json(self) -> dict:
            ln = int(self.headers.get("Content-Length") or "0")
            if ln <= 0:
                return {}
            return json.loads(self.rfile.read(ln).decode("utf-8"))

        def do_GET(self):
            if self.headers.get("X-Relay-Token") != token:
                return self._send(403, {"ok": False, "error": "Forbidden"})
            parsed = urllib.parse.urlsplit(self.path)
            if parsed.path == "/lanrelay/groups":
                qs = urllib.parse.parse_qs(parsed.query)
                owner = (qs.get("owner") or [""])[0]
                out = [g for g in groups_state.values() if not owner or g["owner"] == owner]
                return self._send(200, {"ok": True, "groups": out})
            return self._send(200, {"ok": True, "online": {}})

        def do_POST(self):
            if self.headers.get("X-Relay-Token") != token:
                return self._send(403, {"ok": False, "error": "Forbidden"})
            parsed = urllib.parse.urlsplit(self.path)
            data = self._read_json()
            if parsed.path == "/lanrelay/groups":
                gid = "grp1"
                g = {
                    "id": gid,
                    "name": data["name"],
                    "owner": data["owner"],
                    "mode": data.get("mode", "mesh"),
                    "join_code": "LD-ABCD-1234",
                    "members_info": [
                        {"device_id": "111222333", "hostname": "GW-PC", "virtual_ip": "100.64.20.1", "role": "admin", "online": True, "is_gateway": True},
                        {"device_id": "444555666", "hostname": "OFFICE-2", "virtual_ip": "100.64.20.2", "role": "member", "online": False, "is_gateway": False},
                    ],
                    "routes": [],
                }
                groups_state[gid] = g
                return self._send(200, {"ok": True, "group": g})
            if parsed.path.endswith("/regenerate-code"):
                gid = parsed.path.split("/")[3]
                groups_state[gid]["join_code"] = "LD-WXYZ-9876"
                return self._send(200, {"ok": True, "group": groups_state[gid]})
            if parsed.path.endswith("/member-role"):
                gid = parsed.path.split("/")[3]
                for mv in groups_state[gid]["members_info"]:
                    if mv["device_id"] == data["device_id"]:
                        mv["role"] = data["role"]
                return self._send(200, {"ok": True, "group": groups_state[gid]})
            if parsed.path == "/lanrelay/leave":
                gid = data["group_id"]
                groups_state[gid]["members_info"] = [
                    m for m in groups_state[gid]["members_info"] if m["device_id"] != data["device_id"]
                ]
                return self._send(200, {"ok": True})
            return self._send(404, {"ok": False})

        def do_PUT(self):
            if self.headers.get("X-Relay-Token") != token:
                return self._send(403, {"ok": False, "error": "Forbidden"})
            parsed = urllib.parse.urlsplit(self.path)
            data = self._read_json()
            if parsed.path.endswith("/routes"):
                gid = parsed.path.split("/")[3]
                groups_state[gid]["routes"] = data["routes"]
                return self._send(200, {"ok": True, "group": groups_state[gid]})
            gid = parsed.path.split("/")[3]
            groups_state[gid]["name"] = data["name"]
            groups_state[gid]["mode"] = data["mode"]
            return self._send(200, {"ok": True, "group": groups_state[gid]})

        def do_DELETE(self):
            parsed = urllib.parse.urlsplit(self.path)
            gid = parsed.path.split("/")[3]
            groups_state.pop(gid, None)
            return self._send(200, {"ok": True})

    mock_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockGoLanRelay)
    mock_port = mock_srv.server_address[1]
    mock_thread = threading.Thread(target=mock_srv.serve_forever, daemon=True)
    mock_thread.start()

    adm_hash = subprocess.check_output(
        ["php", "-r", "echo password_hash('AdminPass!1', PASSWORD_DEFAULT);"], text=True
    ).strip()
    cfg_php = (
        "<?php\nreturn [\n"
        "  'db_driver' => 'sqlite',\n"
        f"  'sqlite_path' => {json.dumps(str(db_file))},\n"
        "  'site_title' => 'desk.hostnet.space',\n"
        "  'admin_user' => 'admin',\n"
        f"  'admin_pass_hash' => '{adm_hash}',\n"
        f"  'relay_secret' => {json.dumps(token)},\n"
        f"  'relay_storage' => {json.dumps(str(queue_dir))},\n"
        f"  'external_relay_url' => 'http://127.0.0.1:{mock_port}',\n"
        "  'room_ttl_sec' => 45,\n"
        "  'session_ttl_sec' => 120,\n"
        "];\n"
    )
    (storage / "config.php").write_text(cfg_php, encoding="utf-8")
    (storage / "installed.lock").write_text("ok", encoding="utf-8")
    subprocess.run(
        ["php", "-r", f"define('LANDESK_APP', true); require '{db_php}'; ld_init_schema(ld_pdo(), 'sqlite');"],
        check=True,
    )

    php_port = _free_port()
    proc = subprocess.Popen(
        ["php", "-S", f"127.0.0.1:{php_port}", "-t", str(site)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    base_url = f"http://127.0.0.1:{php_port}"
    acc_url = f"{base_url}/account.php"
    api = CloudApiClient(f"{base_url}/api.php", token)

    def _web_post(opener, fields: dict) -> str:
        req = urllib.request.Request(
            acc_url,
            data=urllib.parse.urlencode(fields).encode("utf-8"),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        with opener.open(req, timeout=5.0) as resp:
            return resp.read().decode("utf-8")

    try:
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            try:
                api.get_captcha()
                break
            except Exception:
                time.sleep(0.1)

        q, cap_tok = api.get_captcha()
        api.register("netadmin", "net@example.com", "NetPass123", cap_tok, _solve_math(q))
        conn = sqlite3.connect(str(db_file))
        try:
            vcode = conn.execute("SELECT verify_code FROM users WHERE username = 'netadmin'").fetchone()[0]
        finally:
            conn.close()
        api.verify("netadmin", vcode)

        op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor())
        html = _web_post(op, {"act": "login", "login": "netadmin", "password": "NetPass123"})
        assert "admin.php" not in html
        assert "tab=lanrelay" in html
        csrf = re.search(r'name="csrf"\s+value="([^"]+)"', html).group(1)

        # Create group
        html = _web_post(op, {"csrf": csrf, "act": "lr_create_group", "name": "Kyiv-LAN", "mode": "mesh"})
        assert "Kyiv-LAN" in html
        assert "LD-ABCD-1234" in html
        assert "100.64.20.1" in html
        assert "*.hostnet.space" in html
        assert "GW-PC" in html
        # No backend jargon leaked
        for forbidden in ("hestiacp", "x-relay-token", "relay.php", "admin.php"):
            assert forbidden not in html.lower()

        # Regenerate join code
        html = _web_post(op, {"csrf": csrf, "act": "lr_regen_code", "group_id": "grp1"})
        assert "LD-WXYZ-9876" in html

        # Add VRF domain route
        html = _web_post(
            op,
            {
                "csrf": csrf,
                "act": "lr_save_routes",
                "group_id": "grp1",
                "route_op": "add",
                "routes_json": "[]",
                "new_kind": "domain",
                "new_target": "erp.company.ua",
                "new_primary": "111222333",
                "new_backup": "444555666",
            },
        )
        assert "erp.company.ua" in html
        assert len(groups_state["grp1"]["routes"]) == 1

        # Delete group
        html = _web_post(op, {"csrf": csrf, "act": "lr_delete_group", "group_id": "grp1"})
        assert "grp1" not in groups_state
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            proc.kill()
        mock_srv.shutdown()
        mock_srv.server_close()
        mock_thread.join(timeout=1.5)


def test_lanrelay_dialog_headless_smoke(tmp_path: Path):
    """Smoke-тест діалогу LanRelayDialog, IP на головному вікні, трею та кнопки 🌐 в Admin і Client-Only режимах."""
    from landesk.lanrelay import LanRelaySnapshot
    from landesk.ui.lanrelay_dialog import LanRelayDialog
    from landesk.ui.main_window import MainWindow
    from landesk.ui.tray_popup import TrayHoverPopup

    for client_only in (False, True):
        win = MainWindow(
            data_dir=tmp_path / f"lr_ui_{int(client_only)}",
            enable_tray=False,
            port_override=0,
            client_only=client_only,
        )
        try:
            win.withdraw()
            assert win.lanrelay_btn is not None
            assert hasattr(win, "lanrelay_ip_label")
            fake_snap = LanRelaySnapshot(
                virtual_ip="100.64.55.77",
                tunnel_state="stopped",
                groups=[{"id": "g1", "name": "Office", "mode": "mesh"}],
                peers=[{"device_id": "111222333", "hostname": "PC-1", "virtual_ip": "100.64.55.88", "online": True, "is_gateway": True, "group_ids": ["g1"]}],
                vrf_routes=[{"kind": "domain", "target": "erp.company.ua", "primary_ip": "100.64.55.88"}],
                bypass_domains=["*.hostnet.space"],
            )
            win.lanrelay_agent.refresh_now = lambda: fake_snap
            win.lanrelay_agent.snapshot = lambda: fake_snap
            win._on_lanrelay_updated(fake_snap)
            assert win.lanrelay_ip_label.cget("text") == "100.64.55.77"

            popup = TrayHoverPopup(win)
            popup.refresh()
            assert popup.lanrelay_ip_val_lbl.cget("text") == "100.64.55.77"
            popup.destroy()

            dlg = LanRelayDialog(win)
            dlg.render_snapshot(fake_snap)
            win.update()
            assert "100.64.55.77" in dlg.ip_lbl.cget("text")
            dlg.destroy()
        finally:
            win.quit_app()


def test_admin_panel_lanrelay_ip_networks_and_vrf_e2e(tmp_path: Path):
    """Перевіряє адмін-панель admin.php: LanRelay IP колонка, пул IP, релей-статус, мережі, VRF і налаштування Relay URL."""
    import http.server
    import re
    import threading
    import urllib.parse

    root = Path(__file__).resolve().parent.parent
    site = tmp_path / "site"
    shutil.copytree(root / "web_site", site)
    storage = site / "storage"
    storage.mkdir(exist_ok=True)
    db_file = storage / "landesk.sqlite"
    queue_dir = storage / "relay_queue"
    queue_dir.mkdir(exist_ok=True)
    token = "tok_admin_lr_test"
    db_php = str((site / "lib" / "db.php")).replace("\\", "/")

    devices_state = {
        "111222333": {
            "device_id": "111222333",
            "virtual_ip": "100.64.10.5",
            "hostname": "SRV-CORE",
            "local_ip": "192.168.1.5",
            "client_ip": "1.2.3.4",
            "version": "3.0",
            "udp_endpoint": "1.2.3.4:55123",
            "is_gateway": True,
            "blocked": False,
            "online": True,
        }
    }
    groups_state = {}

    class _MockRelay(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def _send(self, code: int, obj: dict):
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _read_json(self) -> dict:
            ln = int(self.headers.get("Content-Length") or "0")
            return json.loads(self.rfile.read(ln).decode("utf-8")) if ln > 0 else {}

        def do_GET(self):
            if self.headers.get("X-Relay-Token") != token:
                return self._send(403, {"ok": False, "error": "Forbidden"})
            parsed = urllib.parse.urlsplit(self.path)
            if parsed.path == "/admin/devices":
                return self._send(200, {"ok": True, "devices": list(devices_state.values())})
            if parsed.path == "/admin/stats":
                return self._send(
                    200,
                    {
                        "ok": True,
                        "version": "3.0",
                        "online_devices": 1,
                        "active_sessions": 2,
                        "groups": len(groups_state),
                        "blocked": 0,
                        "system": {
                            "cpu_cores": 2,
                            "cpu_percent": 18.5,
                            "load_1m": 0.25,
                            "load_5m": 0.12,
                            "load_15m": 0.08,
                            "mem_total_mb": 2048,
                            "mem_used_mb": 340,
                            "mem_avail_mb": 1708,
                            "mem_percent": 16.6,
                            "swap_total_mb": 2048,
                            "swap_used_mb": 0,
                            "disk_total_gb": 35.0,
                            "disk_used_gb": 6.2,
                            "disk_percent": 17.7,
                            "go_heap_mb": 1.4,
                            "goroutines": 12,
                            "uptime_sec": 90061,
                        },
                        "traffic": {
                            "http_bytes_in": 1048576,
                            "http_bytes_out": 2097152,
                            "udp_bytes_in": 512000,
                            "udp_bytes_out": 640000,
                            "udp_packets_in": 450,
                            "udp_packets_out": 420,
                            "udp_dropped_acl": 3,
                            "relay_rx_bps": 20480.0,
                            "relay_tx_bps": 40960.0,
                            "nic_rx_bps": 51200.0,
                            "nic_tx_bps": 102400.0,
                            "nic_rx_bytes": 104857600,
                            "nic_tx_bytes": 52428800,
                        },
                        "top_devices": [
                            {"device_id": "111222333", "hostname": "SRV-CORE", "virtual_ip": "100.64.10.5", "rx_bytes": 1048576, "tx_bytes": 524288, "packets": 120}
                        ],
                    },
                )
            if parsed.path == "/lanrelay/groups":
                return self._send(200, {"ok": True, "groups": list(groups_state.values())})
            if parsed.path == "/relay.php":
                return self._send(200, {"ok": True, "online": {"111222333": True}})
            return self._send(404, {"ok": False})

        def do_POST(self):
            if self.headers.get("X-Relay-Token") != token:
                return self._send(403, {"ok": False, "error": "Forbidden"})
            parsed = urllib.parse.urlsplit(self.path)
            data = self._read_json()
            if parsed.path.startswith("/lanrelay/device/") and parsed.path.endswith("/ip"):
                dev_id = parsed.path.split("/")[3]
                vip = data.get("virtual_ip", "auto")
                new_ip = "100.64.99.77" if vip == "auto" else vip
                devices_state[dev_id]["virtual_ip"] = new_ip
                return self._send(200, {"ok": True, "device": devices_state[dev_id]})
            if parsed.path == "/lanrelay/groups":
                gid = "admingrp1"
                g = {
                    "id": gid,
                    "name": data["name"],
                    "owner": data["owner"],
                    "mode": data.get("mode", "mesh"),
                    "join_code": "LD-ADM1-2233",
                    "members_info": [],
                    "routes": [],
                }
                groups_state[gid] = g
                return self._send(200, {"ok": True, "group": g})
            if parsed.path == "/lanrelay/join":
                dev_id = data["device_id"]
                g = next(iter(groups_state.values()))
                d = devices_state[dev_id]
                g["members_info"].append(
                    {
                        "device_id": dev_id,
                        "hostname": d["hostname"],
                        "virtual_ip": d["virtual_ip"],
                        "role": data.get("role", "member"),
                        "online": True,
                        "is_gateway": d["is_gateway"],
                    }
                )
                return self._send(200, {"ok": True, "group": g, "device": d})
            if parsed.path == "/lanrelay/leave":
                gid = data["group_id"]
                dev_id = data["device_id"]
                if gid in groups_state:
                    groups_state[gid]["members_info"] = [
                        m for m in groups_state[gid]["members_info"] if m["device_id"] != dev_id
                    ]
                return self._send(200, {"ok": True})
            if parsed.path == "/admin/block":
                dev_id = data["device_id"]
                if dev_id in devices_state:
                    devices_state[dev_id]["blocked"] = bool(data.get("blocked"))
                return self._send(200, {"ok": True})
            if parsed.path == "/admin/delete":
                del_cnt = 0
                for dev_id in data.get("device_ids") or []:
                    if devices_state.pop(dev_id, None) is not None:
                        del_cnt += 1
                    for g in groups_state.values():
                        g["members_info"] = [m for m in g["members_info"] if m["device_id"] != dev_id]
                return self._send(200, {"ok": True, "deleted": del_cnt})
            return self._send(404, {"ok": False})

        def do_PUT(self):
            parsed = urllib.parse.urlsplit(self.path)
            data = self._read_json()
            if parsed.path.endswith("/routes"):
                gid = parsed.path.split("/")[3]
                groups_state[gid]["routes"] = data["routes"]
                return self._send(200, {"ok": True, "group": groups_state[gid]})
            return self._send(404, {"ok": False})

    mock_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockRelay)
    mock_port = mock_srv.server_address[1]
    mock_thread = threading.Thread(target=mock_srv.serve_forever, daemon=True)
    mock_thread.start()

    adm_hash = subprocess.check_output(
        ["php", "-r", "echo password_hash('AdminPass!1', PASSWORD_DEFAULT);"], text=True
    ).strip()
    cfg_php = (
        "<?php\nreturn [\n"
        "  'db_driver' => 'sqlite',\n"
        f"  'sqlite_path' => {json.dumps(str(db_file))},\n"
        "  'site_title' => 'desk.hostnet.space',\n"
        "  'admin_user' => 'admin',\n"
        f"  'admin_pass_hash' => '{adm_hash}',\n"
        f"  'relay_secret' => {json.dumps(token)},\n"
        f"  'relay_storage' => {json.dumps(str(queue_dir))},\n"
        f"  'external_relay_url' => 'http://127.0.0.1:{mock_port}',\n"
        "  'room_ttl_sec' => 45,\n"
        "  'session_ttl_sec' => 120,\n"
        "];\n"
    )
    (storage / "config.php").write_text(cfg_php, encoding="utf-8")
    (storage / "installed.lock").write_text("ok", encoding="utf-8")
    subprocess.run(
        ["php", "-r", f"define('LANDESK_APP', true); require '{db_php}'; ld_init_schema(ld_pdo(), 'sqlite');"],
        check=True,
    )

    php_port = _free_port()
    proc = subprocess.Popen(
        ["php", "-S", f"127.0.0.1:{php_port}", "-t", str(site)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    adm_url = f"http://127.0.0.1:{php_port}/admin.php"

    def _get(opener, url: str) -> str:
        with opener.open(url, timeout=5.0) as resp:
            return resp.read().decode("utf-8")

    def _post(opener, fields: dict) -> str:
        req = urllib.request.Request(
            adm_url,
            data=urllib.parse.urlencode(fields).encode("utf-8"),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        with opener.open(req, timeout=5.0) as resp:
            return resp.read().decode("utf-8")

    try:
        deadline = time.monotonic() + 5.0
        op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor())
        while time.monotonic() < deadline:
            try:
                _get(op, adm_url)
                break
            except Exception:
                time.sleep(0.1)

        # Login to admin.php and verify LanRelay IP column on devices tab
        html = _post(op, {"login": "1", "username": "admin", "password": "AdminPass!1"})
        assert "tab=lanrelay" in html
        assert "LanRelay IP" in html
        assert "100.64.10.5" in html
        csrf = re.search(r'name="csrf"\s+value="([^"]+)"', html).group(1)

        # Open Monitor tab & verify server status, telemetry + traffic dashboard
        mon_html = _get(op, f"{adm_url}?tab=monitor")
        assert "5981" in mon_html
        assert "18.5%" in mon_html
        assert "340 / 2048 MB" in mon_html
        assert "1d 1h 1m" in mon_html
        assert "ACL drop: 3" in mon_html
        assert "Топ трафіку пристроїв" in mon_html

        # Open LanRelay tab & verify IP pool
        lr_html = _get(op, f"{adm_url}?tab=lanrelay")
        assert "SRV-CORE" in lr_html
        assert "100.64.10.5" in lr_html

        # Manual IP reassignment
        lr_html = _post(op, {"csrf": csrf, "act": "admin_lr_set_ip", "device_id": "111222333", "virtual_ip": "100.64.88.99"})
        assert "100.64.88.99" in lr_html
        assert devices_state["111222333"]["virtual_ip"] == "100.64.88.99"

        # Auto IP reassignment
        lr_html = _post(op, {"csrf": csrf, "act": "admin_lr_set_ip", "device_id": "111222333", "virtual_ip": "auto"})
        assert "100.64.99.77" in lr_html

        # Create network, add device by ID, add VRF route
        lr_html = _post(op, {"csrf": csrf, "act": "admin_lr_create_group", "name": "Corp-Mesh", "owner": "admin", "mode": "mesh"})
        assert "Corp-Mesh" in lr_html and "LD-ADM1-2233" in lr_html
        lr_html = _post(op, {"csrf": csrf, "act": "admin_lr_join_device", "device_id": "111222333", "join_code": "LD-ADM1-2233", "role": "admin"})
        assert "SRV-CORE" in lr_html
        lr_html = _post(
            op,
            {
                "csrf": csrf,
                "act": "admin_lr_save_routes",
                "group_id": "admingrp1",
                "route_op": "add",
                "routes_json": "[]",
                "new_kind": "subnet",
                "new_target": "192.168.50.0/24",
                "new_primary": "111222333",
                "new_backup": "",
            },
        )
        assert "192.168.50.0/24" in lr_html

        # Inline Relay connection test & URL save from tab=lanrelay
        test_html = _post(op, {"csrf": csrf, "act": "test_relay_conn", "return_tab": "lanrelay"})
        assert "Зв&#039;язок з Relay ОК" in test_html or "Зв'язок з Relay ОК" in test_html

        # Bulk device actions: block, unblock, regen_ip, kick, delete (syncs to Go /admin/delete)
        devices_state["222333444"] = {
            "device_id": "222333444",
            "virtual_ip": "100.64.10.9",
            "hostname": "PC-BULK",
            "local_ip": "192.168.1.9",
            "client_ip": "1.2.3.9",
            "version": "3.0",
            "udp_endpoint": "",
            "is_gateway": False,
            "blocked": False,
            "online": False,
        }
        blk_html = _post(op, {"csrf": csrf, "act": "bulk_devices", "bulk_op": "block", "ids[]": "222333444"})
        assert "Заблоковано пристроїв: 1" in blk_html
        assert devices_state["222333444"]["blocked"] is True
        unblk_html = _post(op, {"csrf": csrf, "act": "bulk_devices", "bulk_op": "unblock", "ids[]": "222333444"})
        assert "Розблоковано пристроїв: 1" in unblk_html
        assert devices_state["222333444"]["blocked"] is False

        regen_html = _post(op, {"csrf": csrf, "act": "bulk_lr_devices", "bulk_op": "regen_ip", "ids[]": "222333444"})
        assert "100.64.99.77" in regen_html or "Призначено нові випадкові IP" in regen_html
        assert devices_state["222333444"]["virtual_ip"] == "100.64.99.77"

        kick_html = _post(op, {"csrf": csrf, "act": "bulk_lr_kick", "group_id": "admingrp1", "ids[]": "111222333"})
        assert "Прибрано учасників з мережі: 1" in kick_html
        assert len(groups_state["admingrp1"]["members_info"]) == 0

        del_html = _post(op, {"csrf": csrf, "act": "bulk_devices", "bulk_op": "delete", "ids[]": "222333444"})
        assert "Видалено пристроїв" in del_html
        assert "222333444" not in devices_state

        # Bulk user actions: verify, block, delete
        conn = sqlite3.connect(str(db_file))
        try:
            conn.execute(
                "INSERT INTO users (username, email, password_hash, is_verified, is_blocked, created_at) VALUES ('bulk_u', 'b@example.com', 'x', 0, 0, '2026-01-01 00:00:00')"
            )
            conn.commit()
            buid = conn.execute("SELECT id FROM users WHERE username = 'bulk_u'").fetchone()[0]
        finally:
            conn.close()
        _post(op, {"csrf": csrf, "act": "bulk_users", "bulk_op": "verify", "ids[]": str(buid)})
        _post(op, {"csrf": csrf, "act": "bulk_users", "bulk_op": "block", "ids[]": str(buid)})
        conn = sqlite3.connect(str(db_file))
        try:
            v, b = conn.execute("SELECT is_verified, is_blocked FROM users WHERE id = ?", (buid,)).fetchone()
            assert v == 1 and b == 1
        finally:
            conn.close()
        _post(op, {"csrf": csrf, "act": "bulk_users", "bulk_op": "delete", "ids[]": str(buid)})
        conn = sqlite3.connect(str(db_file))
        try:
            assert conn.execute("SELECT COUNT(*) FROM users WHERE id = ?", (buid,)).fetchone()[0] == 0
        finally:
            conn.close()

        # Update external_relay_url via settings tab
        set_html = _post(op, {"csrf": csrf, "act": "save_relay_settings", "external_relay_url": f"http://127.0.0.1:{mock_port}/relay.php"})
        assert "Relay / LanRelay" in set_html
        saved_cfg = (storage / "config.php").read_text(encoding="utf-8")
        assert f"http://127.0.0.1:{mock_port}" in saved_cfg
        assert "/relay.php" not in saved_cfg
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            proc.kill()
        mock_srv.shutdown()
        mock_srv.server_close()
        mock_thread.join(timeout=1.5)


def test_lanrelay_firewall_presets_rules_and_stateful_replies():
    """Перевіряє stateful фаєрвол LanRelay: пресети, порти/CIDR, ICMP та зворотній трафік."""
    import socket as _sock
    import struct as _struct
    from landesk.lanrelay_fw import FirewallRule, LanRelayFirewall

    def _make_tcp_pkt(src: str, dst: str, sport: int, dport: int, flags: int = 0x02) -> bytes:
        ip_hdr = _struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40, 0, 0, 64, 6, 0, _sock.inet_aton(src), _sock.inet_aton(dst))
        tcp_hdr = _struct.pack("!HHIIBBHHH", sport, dport, 1, 0, 0x50, flags, 8192, 0, 0)
        return ip_hdr + tcp_hdr

    def _make_icmp_pkt(src: str, dst: str) -> bytes:
        return _struct.pack("!BBHHHBBH4s4s", 0x45, 0, 28, 0, 0, 64, 1, 0, _sock.inet_aton(src), _sock.inet_aton(dst)) + b"\x08\x00\x00\x00\x00\x01\x00\x01"

    fw = LanRelayFirewall()
    # Open preset allows incoming TCP and ICMP
    assert fw.check_packet(_make_tcp_pkt("100.64.1.2", "100.64.1.1", 50000, 3389), "in") is True
    assert fw.check_packet(_make_icmp_pkt("100.64.1.2", "100.64.1.1"), "in") is True

    # Strict preset denies unsolicited incoming TCP, allows ICMP
    fw.apply_preset("strict")
    assert fw.check_packet(_make_tcp_pkt("100.64.1.2", "100.64.1.1", 50001, 3389), "in") is False
    assert fw.check_packet(_make_icmp_pkt("100.64.1.2", "100.64.1.1"), "in") is True

    # Stateful reply: outbound SYN from us -> incoming SYN+ACK (0x12) allowed even in strict mode!
    assert fw.check_packet(_make_tcp_pkt("100.64.1.1", "100.64.9.9", 54321, 443, flags=0x02), "out") is True
    assert fw.check_packet(_make_tcp_pkt("100.64.9.9", "100.64.1.1", 443, 54321, flags=0x12), "in") is True

    # Custom allow rule with port range & CIDR peer
    fw.add_rule(FirewallRule(action="allow", direction="in", protocol="tcp", ports="3389,8000-8010", peer="100.64.2.0/24", comment="Admin RDP"))
    assert fw.check_packet(_make_tcp_pkt("100.64.2.55", "100.64.1.1", 51000, 3389), "in") is True
    assert fw.check_packet(_make_tcp_pkt("100.64.2.55", "100.64.1.1", 51000, 8005), "in") is True
    assert fw.check_packet(_make_tcp_pkt("100.64.3.55", "100.64.1.1", 51000, 3389), "in") is False

    # Stealth preset blocks ICMP as well
    fw.apply_preset("stealth")
    assert fw.check_packet(_make_icmp_pkt("100.64.1.2", "100.64.1.1"), "in") is False

    # Serialization round-trip
    fw2 = LanRelayFirewall.from_dict(fw.to_dict())
    assert fw2.default_in == "deny" and fw2.allow_icmp is False and len(fw2.rules) == 1
    st = fw.stats()
    assert st["blocked_in"] >= 3 and len(st["recent_blocked"]) >= 3


def test_lanrelay_standalone_window_and_service_paths(tmp_path: Path):
    """Smoke-тест окремої програми LanRelayWindow (Мережі + Фаєрвол) та універсальних шляхів."""
    from landesk.lanrelay import LanRelaySnapshot
    from landesk.lanrelay_service import (
        get_lanrelay_all_users_dir,
        get_lanrelay_install_dir,
        get_lanrelay_service_data_dir,
    )
    from landesk.ui.lanrelay_app import LanRelayInstallDialog, LanRelayWindow
    from landesk.i18n import t

    assert "LanRelay" in str(get_lanrelay_install_dir())
    assert "Program Files" in str(get_lanrelay_all_users_dir())
    assert "ProgramData" in str(get_lanrelay_service_data_dir())

    win = LanRelayWindow(data_dir=tmp_path / "lr_standalone", enable_tray=False)
    try:
        win.withdraw()
        snap = LanRelaySnapshot(
            virtual_ip="100.64.77.88",
            tunnel_state="stopped",
            groups=[{"id": "g1", "name": "Office", "mode": "mesh"}],
            peers=[{"device_id": "111222333", "hostname": "GW", "virtual_ip": "100.64.77.1", "online": True, "group_ids": ["g1"]}],
            vrf_routes=[{"kind": "domain", "target": "erp.local", "primary_ip": "100.64.77.1"}],
            bypass_domains=["*.hostnet.space"],
        )
        win._render_snapshot(snap)
        assert win.ip_lbl.cget("text") == "100.64.77.88"
        win._on_tab_change(t("lr_tab_firewall"))
        win.update()
        win._on_tab_change(t("lr_tab_networks"))
        idlg = LanRelayInstallDialog(win)
        win.update()
        idlg.destroy()
    finally:
        win.quit_app()


def test_lanrelay_gateway_transit_header_and_strict_fw(tmp_path: Path):
    """Перевіряє коректний outer LDR1 src=my_vip для транзитних відповідей і пропуск транзитних пакетів на шлюзі."""
    import socket as _sock
    import threading as _th
    from landesk.config import SecretBox
    from landesk.lanrelay import LanRelayAgent, PeerCrypto, UDP_MAGIC, UDP_TYPE_RELAY, _is_lanrelay_ip
    from landesk.lanrelay_fw import LanRelayFirewall

    assert _is_lanrelay_ip("100.64.0.1") is True
    assert _is_lanrelay_ip("100.127.255.254") is True
    assert _is_lanrelay_ip("100.63.255.255") is False
    assert _is_lanrelay_ip("100.128.0.1") is False
    assert _is_lanrelay_ip("1.1.1.1") is False

    box = SecretBox(tmp_path / "gw.key")
    fw = LanRelayFirewall(enabled=True, default_in="deny", allow_icmp=False)  # stealth mode!
    gw = LanRelayAgent(
        device_id="679587108",
        relay_url="https://relay.hostnet.space",
        token="dummy",
        secret_box=box,
        is_gateway=True,
        firewall=fw,
    )
    peer = PeerCrypto()
    gw_vip = "100.121.175.133"
    peer_vip = "100.71.74.204"
    gw._snap.virtual_ip = gw_vip
    gw._peer_pub_by_ip = {peer_vip: peer.public_key_b64()}

    # 1. Outbound transit reply (src=1.1.1.1 -> dst=100.71.74.204): outer LDR1 header MUST use gw_vip
    sent = []

    class _FakeSock:
        def sendto(self, data, addr):
            sent.append((data, addr))
            gw._tunnel_stop.set()

    class _FakeAdapterTx:
        def __init__(self, pkt):
            self.is_active = True
            self._pkt = pkt
            self._done = False

        def read_packet(self, timeout_ms=200):
            if self._done:
                return None
            self._done = True
            return self._pkt

    def _make_tcp_pkt(src: str, dst: str, sport: int, dport: int, flags: int = 0x12) -> bytes:
        import struct as _st

        hdr = bytearray(20)
        hdr[0] = 0x45
        hdr[9] = 6
        hdr[12:16] = _sock.inet_aton(src)
        hdr[16:20] = _sock.inet_aton(dst)
        tcp = bytearray(20)
        tcp[0:4] = _st.pack("!HH", sport, dport)
        tcp[13] = flags
        return bytes(hdr + tcp)

    reply_pkt = _make_tcp_pkt("1.1.1.1", peer_vip, 443, 55123)
    gw._udp_sock = _FakeSock()
    gw._udp_addr = ("127.0.0.1", 5981)
    gw._adapter = _FakeAdapterTx(reply_pkt)
    gw._tunnel_stop.clear()
    gw._tun_to_udp_loop()

    assert len(sent) == 1
    raw_frame = sent[0][0]
    assert raw_frame.startswith(UDP_MAGIC) and raw_frame[4] == UDP_TYPE_RELAY
    outer_src = _sock.inet_ntoa(raw_frame[5:9])
    outer_dst = _sock.inet_ntoa(raw_frame[9:13])
    assert outer_src == gw_vip, f"outer_src must be gateway VIP {gw_vip}, got {outer_src}"
    assert outer_dst == peer_vip
    decrypted = peer.decrypt_from_peer(gw.crypto.public_key_b64(), raw_frame[13:])
    assert decrypted == reply_pkt

    # 2. Inbound transit request (src=100.71.74.204 -> dst=1.1.1.1): MUST bypass gateway local stealth FW and route to UserspaceGatewayNat
    routed_to_nat = []

    class _FakeNat:
        def handle_packet(self, src_ip, pkt):
            routed_to_nat.append((src_ip, pkt))
            gw._tunnel_stop.set()

    class _FakeAdapterRx:
        def __init__(self):
            self.is_active = True

        def write_packet(self, _pkt):
            raise AssertionError("Transit packet must go to UserspaceGatewayNat, not Wintun")

    req_pkt = _make_tcp_pkt(peer_vip, "1.1.1.1", 55123, 443)
    enc_req = peer.encrypt_for_peer(gw.crypto.public_key_b64(), req_pkt)
    in_frame = UDP_MAGIC + bytes([UDP_TYPE_RELAY]) + _sock.inet_aton(peer_vip) + _sock.inet_aton(gw_vip) + enc_req

    class _FakeSockRx:
        def __init__(self, frame):
            self._frame = frame
            self._done = False

        def recvfrom(self, _n):
            if self._done:
                raise OSError("done")
            self._done = True
            return self._frame, ("127.0.0.1", 5981)

    gw._gateway_nat = _FakeNat()
    gw._udp_sock = _FakeSockRx(in_frame)
    gw._adapter = _FakeAdapterRx()
    gw._tunnel_stop.clear()
    gw._udp_to_tun_loop()

    assert routed_to_nat == [(peer_vip, req_pkt)]


def test_userspace_gateway_nat_udp_and_tcp(tmp_path: Path):
    """Перевіряє роботу UserspaceGatewayNat (UDP echo + повний TCP HTTP handshake/data) та міграцію ключа у службу."""
    import queue as _q
    import socket as _sock
    import struct as _st
    import threading as _th
    from landesk.config import AppConfig, SecretBox
    from landesk.lanrelay import PeerCrypto
    from landesk.lanrelay_nat import (
        TCP_ACK,
        TCP_FIN,
        TCP_PSH,
        TCP_SYN,
        UserspaceGatewayNat,
        _checksum16,
        build_ipv4_tcp_packet,
        build_ipv4_udp_packet,
    )
    from landesk.lanrelay_service import sync_user_config_to_service_dir

    # 1. Local UDP echo server
    udp_srv = _sock.socket(_sock.AF_INET, _sock.SOCK_DGRAM)
    udp_srv.bind(("127.0.0.1", 0))
    udp_port = udp_srv.getsockname()[1]
    udp_stop = _th.Event()

    def _udp_echo():
        udp_srv.settimeout(0.2)
        while not udp_stop.is_set():
            try:
                data, addr = udp_srv.recvfrom(4096)
                udp_srv.sendto(b"ECHO:" + data, addr)
            except _sock.timeout:
                continue
            except OSError:
                break

    # 2. Local TCP HTTP server
    tcp_srv = _sock.socket(_sock.AF_INET, _sock.SOCK_STREAM)
    tcp_srv.bind(("127.0.0.1", 0))
    tcp_srv.listen(4)
    tcp_port = tcp_srv.getsockname()[1]
    tcp_stop = _th.Event()

    def _tcp_http():
        tcp_srv.settimeout(0.2)
        while not tcp_stop.is_set():
            try:
                conn, _ = tcp_srv.accept()
            except _sock.timeout:
                continue
            except OSError:
                break
            try:
                _ = conn.recv(1024)
                conn.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: 5\r\n\r\nHELLO")
            finally:
                conn.close()

    t_u = _th.Thread(target=_udp_echo, daemon=True)
    t_t = _th.Thread(target=_tcp_http, daemon=True)
    t_u.start()
    t_t.start()

    rx_q: "_q.Queue[tuple]" = _q.Queue()
    nat = UserspaceGatewayNat(lambda peer_vip, pkt: rx_q.put((peer_vip, pkt)), allow_loopback_for_test=True)
    nat.start()
    try:
        peer_vip = "100.71.74.204"
        # UDP test
        q_pkt = build_ipv4_udp_packet(peer_vip, 40001, "127.0.0.1", udp_port, b"dns-ping")
        nat.handle_packet(peer_vip, q_pkt)
        rp_vip, rp_pkt = rx_q.get(timeout=3.0)
        assert rp_vip == peer_vip
        assert _checksum16(rp_pkt[:20]) == 0
        assert rp_pkt[9] == 17
        assert rp_pkt[28:] == b"ECHO:dns-ping"

        # TCP test: SYN -> SYN+ACK (MSS 1340) -> ACK + PSH GET -> HTTP 200 HELLO -> FIN
        isn = 1000
        nat.handle_packet(peer_vip, build_ipv4_tcp_packet(peer_vip, 50001, "127.0.0.1", tcp_port, isn, 0, TCP_SYN))
        _, synack = rx_q.get(timeout=3.0)
        assert _checksum16(synack[:20]) == 0
        assert synack[9] == 6
        s_sport, s_dport, s_seq, s_ack, s_off, s_flags, _ = _st.unpack("!HHIIBBH", synack[20:36])
        assert s_sport == tcp_port and s_dport == 50001
        assert (s_flags & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK)
        assert s_ack == isn + 1
        assert ((s_off >> 4) * 4) == 24  # 20B header + 4B MSS option

        req = b"GET / HTTP/1.0\r\n\r\n"
        nat.handle_packet(peer_vip, build_ipv4_tcp_packet(peer_vip, 50001, "127.0.0.1", tcp_port, isn + 1, s_seq + 1, TCP_ACK))
        nat.handle_packet(peer_vip, build_ipv4_tcp_packet(peer_vip, 50001, "127.0.0.1", tcp_port, isn + 1, s_seq + 1, TCP_PSH | TCP_ACK, payload=req))

        collected = bytearray()
        remote_seq = s_seq + 1
        deadline = 3.0
        while deadline > 0 and b"HELLO" not in collected:
            _, tp = rx_q.get(timeout=3.0)
            hdr_len = ((tp[32] >> 4) & 0x0F) * 4
            p_seq = _st.unpack("!I", tp[24:28])[0]
            p_flags = tp[33]
            body = tp[20 + hdr_len :]
            if body:
                collected.extend(body)
                remote_seq = p_seq + len(body)
                nat.handle_packet(peer_vip, build_ipv4_tcp_packet(peer_vip, 50001, "127.0.0.1", tcp_port, isn + 1 + len(req), remote_seq, TCP_ACK))
            if p_flags & TCP_FIN:
                break
        assert b"HTTP/1.0 200 OK" in collected and b"HELLO" in collected
        nat.handle_packet(peer_vip, build_ipv4_tcp_packet(peer_vip, 50001, "127.0.0.1", tcp_port, isn + 1 + len(req), remote_seq, TCP_FIN | TCP_ACK))
    finally:
        nat.stop()
        udp_stop.set()
        tcp_stop.set()
        udp_srv.close()
        tcp_srv.close()

    # 3. Verify 1-time config + X25519 key migration to service dir
    src_dir = tmp_path / "user_data"
    svc_dir = tmp_path / "svc_data"
    src_dir.mkdir()
    src_box = SecretBox(src_dir / "secret.key")
    cfg = AppConfig(relay_room_id="679587108", lanrelay_is_gateway=True, lanrelay_fw_default_in="deny")
    cfg.save(src_dir / "config.json")
    orig_crypto = PeerCrypto.load_or_create(src_box, key_file=src_dir / "lanrelay_key.enc")

    sync_user_config_to_service_dir(source_data_dir=src_dir, service_data_dir=svc_dir)
    svc_cfg = AppConfig.load(svc_dir / "config.json")
    svc_box = SecretBox(svc_dir / "secret.key", machine_scope=True)
    svc_crypto = PeerCrypto.load_or_create(svc_box, key_file=svc_dir / "lanrelay_key.enc")
    assert svc_cfg.relay_room_id == "679587108"
    assert svc_cfg.lanrelay_is_gateway is True
    assert svc_cfg.lanrelay_fw_default_in == "deny"
    assert svc_crypto.public_key_b64() == orig_crypto.public_key_b64()


def test_startup_prompt_decision_and_config(tmp_path, monkeypatch):
    import sys

    from landesk.ui.startup_dialog import should_show_startup_prompt

    cfg_path = tmp_path / "config.json"
    cfg = AppConfig(relay_room_id="123456789", skip_startup_prompt=False)
    cfg.save(cfg_path)
    loaded = AppConfig.load(cfg_path)
    assert loaded.skip_startup_prompt is False

    loaded.skip_startup_prompt = True
    loaded.save(cfg_path)
    reloaded = AppConfig.load(cfg_path)
    assert reloaded.skip_startup_prompt is True

    # In dev/test mode (not frozen), prompt is suppressed unless forced
    monkeypatch.setattr(sys, "frozen", False, raising=False)
    assert should_show_startup_prompt(
        AppConfig(skip_startup_prompt=False),
        is_installed_dir=False,
        start_minimized=False,
        no_prompt_flag=False,
    ) is False
    assert should_show_startup_prompt(
        AppConfig(skip_startup_prompt=True),
        is_installed_dir=True,
        start_minimized=True,
        no_prompt_flag=True,
        force_prompt_flag=True,
    ) is True

    # Simulate frozen Windows portable launch
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    if sys.platform == "win32":
        assert should_show_startup_prompt(
            AppConfig(skip_startup_prompt=False),
            is_installed_dir=False,
            start_minimized=False,
            no_prompt_flag=False,
        ) is True
        assert should_show_startup_prompt(
            AppConfig(skip_startup_prompt=False),
            is_installed_dir=True,
            start_minimized=False,
            no_prompt_flag=False,
        ) is False
        assert should_show_startup_prompt(
            AppConfig(skip_startup_prompt=False),
            is_installed_dir=False,
            start_minimized=True,
            no_prompt_flag=False,
        ) is False
        assert should_show_startup_prompt(
            AppConfig(skip_startup_prompt=False),
            is_installed_dir=False,
            start_minimized=False,
            no_prompt_flag=True,
        ) is False
        assert should_show_startup_prompt(
            AppConfig(skip_startup_prompt=True),
            is_installed_dir=False,
            start_minimized=False,
            no_prompt_flag=False,
        ) is False


def test_startup_installer_dialog_smoke(tmp_path):
    from landesk.ui.startup_dialog import StartupInstallerDialog

    for kind in ("landesk", "landesk_client", "lanrelay"):
        d_dir = tmp_path / kind
        d_dir.mkdir(parents=True, exist_ok=True)
        cfg_path = d_dir / "config.json"
        cfg = AppConfig(relay_room_id="123456789", language="uk", skip_startup_prompt=False)
        cfg.save(cfg_path)

        dlg = StartupInstallerDialog(app_kind=kind, config=cfg, config_path=cfg_path, data_dir=d_dir)
        try:
            dlg.withdraw()
            assert dlg.result == "exit"
            if kind == "lanrelay":
                assert dlg.chk_vpn is None
                assert dlg.chk_rdp_svc is None
            else:
                assert dlg.chk_vpn is not None
                assert dlg.chk_rdp_svc is not None

            # Language toggle switches live and persists
            dlg._toggle_language()
            assert dlg.config.language == "en"
            assert "Start or Install" in dlg.title()

            # Check skip preference & invoke Quick Start
            dlg.skip_var.set(True)
            dlg._on_quick_start()
            assert dlg.result == "quick"
        finally:
            try:
                dlg.destroy()
            except Exception:
                pass

        saved = AppConfig.load(cfg_path)
        assert saved.skip_startup_prompt is True
        assert saved.language == "en"


def test_safe_replace_exe_handles_locked_target(tmp_path, monkeypatch):
    import shutil
    from landesk import installer

    src = tmp_path / "new.exe"
    dst = tmp_path / "LanDesk.exe"
    src.write_bytes(b"NEW_BINARY")
    dst.write_bytes(b"OLD_BINARY")

    orig_copy2 = shutil.copy2
    calls = {"n": 0}

    def flaky_copy2(s, d, *args, **kwargs):
        calls["n"] += 1
        # Simulate target locked until it is renamed out of the way
        if Path(d) == dst and dst.exists():
            raise PermissionError(13, "File is locked by another process")
        return orig_copy2(s, d, *args, **kwargs)

    monkeypatch.setattr(installer.shutil, "copy2", flaky_copy2)
    monkeypatch.setattr(installer, "_terminate_processes_using_exe", lambda _p: None)
    monkeypatch.setattr(installer.time, "sleep", lambda _s: None)

    installer.safe_replace_exe(src, dst, stop_services=())
    assert dst.read_bytes() == b"NEW_BINARY"
    backups = list(tmp_path.glob("LanDesk.exe.old.*"))
    assert len(backups) == 1
    assert backups[0].read_bytes() == b"OLD_BINARY"


def test_lanrelay_runtime_prefs_and_service_delegation(tmp_path, monkeypatch):
    import json
    from landesk import lanrelay_service
    from landesk.lanrelay import LanRelayAgent

    prefs_path = tmp_path / "runtime_prefs.json"
    assert AppConfig().lanrelay_auto_connect is True
    assert lanrelay_service.write_lanrelay_runtime_prefs(
        is_gateway=True,
        tunnel_enabled=False,
        auto_connect=False,
        prefs_path=prefs_path,
    ) is True
    assert lanrelay_service.write_lanrelay_runtime_prefs(
        firewall={"enabled": True, "default_in": "deny", "allow_icmp": False, "rules": [{"port": 3389}]},
        prefs_path=prefs_path,
    ) is True
    data = json.loads(prefs_path.read_text(encoding="utf-8"))
    assert data["is_gateway"] is True
    assert data["tunnel_enabled"] is False
    assert data["auto_connect"] is False
    assert data["firewall"]["default_in"] == "deny"
    assert data["firewall"]["allow_icmp"] is False
    assert data["firewall"]["rules"] == [{"port": 3389}]

    # Verify delegated GUI agent NEVER calls register_device_key or opens UDP socket
    monkeypatch.setattr(lanrelay_service, "is_lanrelay_service_active", lambda **kw: True)
    monkeypatch.setattr(
        lanrelay_service,
        "read_lanrelay_service_status",
        lambda: {
            "running": True,
            "virtual_ip": "100.121.175.133",
            "tunnel_state": "active",
            "nat_status": "Userspace NAT (TCP/UDP/ICMP)",
            "groups": [{"id": "g1", "name": "HostNet"}],
            "peers": [],
            "vrf_routes": [],
        },
    )

    box = SecretBox(tmp_path / "secret.key")
    agent = LanRelayAgent(
        device_id="679587108",
        relay_url="https://127.0.0.1:1/relay.php",
        token="tok",
        secret_box=box,
        key_file=tmp_path / "k.enc",
        is_service_owner=False,
        delegate_to_service=True,
    )

    def _forbid(*a, **kw):
        raise AssertionError("Delegated GUI agent must NOT call register_device_key")

    monkeypatch.setattr(agent.api, "register_device_key", _forbid)
    agent._ensure_udp_stun()
    assert agent._udp_sock is None
    snap = agent.refresh_now()
    assert snap.virtual_ip == "100.121.175.133"
    assert snap.tunnel_state == "active"
    assert snap.nat_status == "Userspace NAT (TCP/UDP/ICMP)"
    assert snap.groups == [{"id": "g1", "name": "HostNet"}]


def test_lanrelay_windows_exit_route_reconciliation(tmp_path, monkeypatch):
    from landesk import lanrelay as lr_mod
    from landesk.lanrelay import LanRelayAgent

    applied = []
    removed = []
    dns_calls = []
    metric_calls = []

    monkeypatch.setattr(lr_mod, "apply_route", lambda cidr, gw, metric=20, if_index=None: (applied.append((cidr, gw, metric, if_index)) or True))
    monkeypatch.setattr(lr_mod, "remove_route", lambda cidr, gw=None, if_index=None: (removed.append((cidr, gw, if_index)) or True))
    monkeypatch.setattr(lr_mod, "set_adapter_dns", lambda name, dns, secondary_dns=None: (dns_calls.append((name, dns, secondary_dns)) or True))
    monkeypatch.setattr(lr_mod, "set_adapter_metric", lambda if_idx, metric: (metric_calls.append((if_idx, metric)) or True))
    monkeypatch.setattr(
        lr_mod.socket,
        "gethostbyname",
        lambda host: "91.238.105.181" if "relay" in host else "91.238.104.183",
    )

    class _DummyAdapter:
        name = "LanDesk LanRelay"

    box = SecretBox(tmp_path / "secret.key")

    # 1. Client PC (414866528): exit route points to gateway 679587108 (100.121.175.133)
    client = LanRelayAgent(
        device_id="414866528",
        relay_url="https://127.0.0.1:1/relay.php",
        token="tok",
        secret_box=box,
        key_file=tmp_path / "client_k.enc",
        is_service_owner=True,
    )
    client._tun_if = 25
    client._phys_gw = "10.61.43.250"
    client._phys_if = 7
    client._udp_addr = ("91.238.105.181", 5981)
    client._adapter = _DummyAdapter()
    client._snap.virtual_ip = "100.115.41.211"
    exit_routes = [{"id": "r1", "kind": "exit", "target": "0.0.0.0/0", "primary_device_id": "679587108", "primary_ip": "100.121.175.133"}]
    client._snap.vrf_routes = exit_routes
    client.router.update(exit_routes, peers=[{"virtual_ip": "100.121.175.133", "online": True}])

    client._reconcile_subnet_routes()
    # Anti-loop /32 bypass routes MUST come BEFORE 0.0.0.0/1 and 128.0.0.0/1
    assert applied == [
        ("91.238.105.181/32", "10.61.43.250", 5, 7),
        ("91.238.104.183/32", "10.61.43.250", 5, 7),
        ("0.0.0.0/1", "0.0.0.0", 15, 25),
        ("128.0.0.0/1", "0.0.0.0", 15, 25),
    ]
    assert dns_calls == [("LanDesk LanRelay", "1.1.1.1", "8.8.8.8")]
    assert metric_calls == [(25, 5)]

    # Clearing exit route removes split-default BEFORE /32 bypass routes and restores metric/DNS
    client._snap.vrf_routes = []
    client.router.update([], peers=[])
    client._reconcile_subnet_routes()
    assert removed == [
        ("128.0.0.0/1", "0.0.0.0", 25),
        ("0.0.0.0/1", "0.0.0.0", 25),
        ("91.238.104.183/32", "10.61.43.250", 7),
        ("91.238.105.181/32", "10.61.43.250", 7),
    ]
    assert metric_calls[-1] == (25, None)
    assert dns_calls[-1] == ("LanDesk LanRelay", None, None)

    # 2. Gateway PC (679587108): self-loop guard MUST prevent adding any exit routes
    applied.clear()
    gw = LanRelayAgent(
        device_id="679587108",
        relay_url="https://127.0.0.1:1/relay.php",
        token="tok",
        secret_box=box,
        key_file=tmp_path / "gw_k.enc",
        is_service_owner=True,
    )
    gw._tun_if = 25
    gw._phys_gw = "10.61.43.250"
    gw._phys_if = 7
    gw._udp_addr = ("91.238.105.181", 5981)
    gw._snap.virtual_ip = "100.121.175.133"
    gw._snap.vrf_routes = exit_routes
    gw.router.update(exit_routes, peers=[{"virtual_ip": "100.121.175.133", "online": True}])
    gw._reconcile_subnet_routes()
    assert applied == []


def test_nat_quic_reject_udp_fragmentation_and_fast_retransmit():
    import struct
    import time
    from landesk.lanrelay_nat import (
        TCP_ACK,
        UserspaceGatewayNat,
        _TcpFlow,
        _UnackedSeg,
        build_ipv4_udp_packet,
        build_ipv4_udp_packets,
    )

    emitted = []
    nat = UserspaceGatewayNat(send_to_peer=lambda vip, pkt: emitted.append((vip, pkt)))

    # 1. UDP 443 (QUIC) must immediately return ICMP Type 3 Code 3 (Port Unreachable)
    quic_pkt = build_ipv4_udp_packet("100.71.74.204", 55000, "142.250.109.101", 443, b"\xc0" * 1200)
    nat.handle_packet("100.71.74.204", quic_pkt)
    assert len(emitted) == 1
    reply = emitted[0][1]
    assert reply[9] == 1  # ICMP
    ihl = (reply[0] & 0x0F) * 4
    icmp_type, icmp_code = struct.unpack("!BB", reply[ihl : ihl + 2])
    assert (icmp_type, icmp_code) == (3, 3)

    # 2. Oversized UDP payload (> 1360 B) splits into valid 8-byte-aligned IPv4 fragments
    big_payload = bytes(range(256)) * 8  # 2048 bytes
    frags = build_ipv4_udp_packets("1.1.1.1", 53, "100.71.74.204", 51234, big_payload, ip_id=42, max_mtu=1360)
    assert len(frags) == 2
    for idx, f in enumerate(frags):
        assert len(f) <= 1360
        flags_frag = struct.unpack("!H", f[6:8])[0]
        mf = bool(flags_frag & 0x2000)
        offset_bytes = (flags_frag & 0x1FFF) * 8
        if idx == 0:
            assert mf is True
            assert offset_bytes == 0
        else:
            assert mf is False
            assert offset_bytes > 0
            assert offset_bytes % 8 == 0

    # 3. TCP Fast Retransmit (3 dup ACKs) and RTO retransmit ONLY unacked[0]
    emitted.clear()
    tf = _TcpFlow(nat, ("100.71.74.204", 50000, "1.1.1.1", 80), "100.71.74.204", 50000, "1.1.1.1", 80, peer_isn=100, peer_window=65535)
    tf.state = "established"
    seg0 = _UnackedSeg(seq_start=1000, seq_end=2000, pkt_bytes=b"SEG0", payload_len=1000, sent_at=time.monotonic() - 10.0)
    seg1 = _UnackedSeg(seq_start=2000, seq_end=3000, pkt_bytes=b"SEG1", payload_len=1000, sent_at=time.monotonic() - 10.0)
    tf.unacked = [seg0, seg1]
    tf.last_ack = 1000
    tf.dup_ack_cnt = 0
    tf.cwnd = 8.0

    # 3 duplicate ACKs -> resend ONLY SEG0 and halve cwnd
    tf.handle_packet(seq=101, ack=1000, flags=TCP_ACK, window=65535, payload=b"")
    tf.handle_packet(seq=101, ack=1000, flags=TCP_ACK, window=65535, payload=b"")
    tf.handle_packet(seq=101, ack=1000, flags=TCP_ACK, window=65535, payload=b"")
    assert [p for _, p in emitted] == [b"SEG0"]
    assert tf.cwnd == 4.0

    # RTO check_retransmit -> resend ONLY SEG0, reset cwnd to 2.0
    emitted.clear()
    seg0.sent_at = time.monotonic() - 10.0
    seg1.sent_at = time.monotonic() - 10.0
    assert tf.check_retransmit(time.monotonic()) is True
    assert [p for _, p in emitted] == [b"SEG0"]
    assert tf.cwnd == 2.0


def test_lanrelay_routes_panel_and_exit_modes(tmp_path):
    import json
    import customtkinter as ctk
    from landesk import lanrelay_service
    from landesk.fqdn_dns import VrfRouterTable
    from landesk.lanrelay import LanRelaySnapshot
    from landesk.ui.routes_panel import RoutesPanel

    # 1. Defaults: every PC can act as gateway by default, exit mode is auto
    defaults = AppConfig()
    assert defaults.lanrelay_is_gateway is True
    assert defaults.lanrelay_exit_mode == "auto"
    assert defaults.lanrelay_local_routes == []

    # 2. VrfRouterTable exit_mode: auto / off / forced peer IP
    router = VrfRouterTable(self_device_id="414866528")
    routes = [{"kind": "exit", "target": "0.0.0.0/0", "primary_device_id": "679587108", "primary_ip": "100.121.175.133"}]
    peers = [
        {"hostname": "PC-API-02", "virtual_ip": "100.121.175.133", "online": True},
        {"hostname": "Office-GW", "virtual_ip": "100.90.1.5", "online": True},
    ]
    router.update(routes, peers=peers)
    assert router.resolve_ip_route("1.1.1.1")["next_hop"] == "100.121.175.133"
    router.set_exit_mode("off")
    assert router.resolve_ip_route("1.1.1.1")["action"] == "direct"
    router.set_exit_mode("100.90.1.5")
    dec = router.resolve_ip_route("1.1.1.1")
    assert dec["action"] == "tunnel" and dec["next_hop"] == "100.90.1.5"
    router.set_exit_mode("auto")
    assert router.resolve_ip_route("1.1.1.1")["next_hop"] == "100.121.175.133"

    # 3. Runtime prefs round-trip for exit_mode & local_routes
    prefs_path = tmp_path / "runtime_prefs.json"
    lr = [{"kind": "subnet", "target": "192.168.10.0/24", "primary_ip": "100.90.1.5", "local": True}]
    assert lanrelay_service.write_lanrelay_runtime_prefs(exit_mode="100.90.1.5", local_routes=lr, prefs_path=prefs_path) is True
    data = json.loads(prefs_path.read_text(encoding="utf-8"))
    assert data["exit_mode"] == "100.90.1.5"
    assert data["local_routes"] == lr

    # 4. RoutesPanel UI smoke: add local subnet route, switch exit mode, delete local route
    root = ctk.CTk()
    root.withdraw()
    changes = []
    try:
        panel = RoutesPanel(root, exit_mode="auto", local_routes=[], on_changed=lambda em, lrs: changes.append((em, lrs)))
        snap = LanRelaySnapshot(virtual_ip="100.115.41.211", peers=peers, vrf_routes=routes)
        panel.refresh(snap)
        panel.target_entry.insert(0, "192.168.10.1/24")
        panel._add_route()
        assert len(changes) == 1
        assert changes[-1][1] == [{"kind": "subnet", "target": "192.168.10.0/24", "primary_ip": "100.121.175.133", "local": True}]
        panel._on_exit_selected("Office-GW (100.90.1.5)")
        assert changes[-1][0] == "100.90.1.5"
        panel._delete_local_route("subnet", "192.168.10.0/24")
        assert changes[-1][1] == []
    finally:
        root.destroy()


def test_lanrelay_android_style_dashboard_metrics_and_exit():
    """Перевіряє Android-style LanRelayDashboard: TX/RX лічильники, живий Exit Node, 4 вкладки."""
    import customtkinter as ctk
    from landesk.i18n import set_language, t
    from landesk.lanrelay import LanRelaySnapshot
    from landesk.lanrelay_fw import LanRelayFirewall
    from landesk.ui.lanrelay_dashboard import LanRelayDashboard, _format_bytes

    set_language("uk")
    assert _format_bytes(0) == "0 B"
    assert _format_bytes(512) == "512 B"
    assert _format_bytes(1536) == "1.5 KB"
    assert _format_bytes(2 * 1024 * 1024) == "2.0 MB"
    assert _format_bytes(int(1.25 * 1024 * 1024 * 1024)) == "1.25 GB"

    root = ctk.CTk()
    root.withdraw()
    route_changes = []
    try:
        dash = LanRelayDashboard(
            root,
            device_id="414866528",
            firewall=LanRelayFirewall(),
            is_gateway=True,
            auto_connect=True,
            exit_mode="auto",
            local_routes=[],
            on_routes_changed=lambda em, lrs: route_changes.append((em, lrs)),
        )
        dash.pack(fill="both", expand=True)

        snap = LanRelaySnapshot(
            virtual_ip="100.115.41.211",
            tunnel_state="active",
            groups=[{"id": "g1", "name": "Office", "mode": "mesh"}],
            peers=[
                {"device_id": "679587108", "hostname": "PC-API-02", "virtual_ip": "100.121.175.133", "online": True, "is_gateway": True},
                {"device_id": "111222333", "hostname": "Laptop-1", "virtual_ip": "100.90.1.5", "online": False, "is_gateway": False},
            ],
            vrf_routes=[
                {"kind": "exit", "target": "0.0.0.0/0", "primary_ip": "100.121.175.133"},
                {"kind": "subnet", "target": "192.168.10.0/24", "primary_ip": "100.121.175.133"},
            ],
            bypass_domains=["*.hostnet.space"],
            tx_bytes=2048,
            rx_bytes=3 * 1024 * 1024,
            active_exit_hop="100.121.175.133",
        )
        dash.render_snapshot(snap)
        root.update()

        assert "2.0 KB" in dash.tx_lbl.cget("text")
        assert "3.0 MB" in dash.rx_lbl.cget("text")
        assert "PC-API-02 (100.121.175.133)" in dash.exit_active_lbl.cget("text")
        assert "2" in dash.routes_summary_lbl.cget("text")

        # Switching Exit Node from Tab 1 updates callback and indicator
        dash._on_quick_exit_selected(t("lr_exit_off"))
        assert route_changes[-1][0] == "off"
        assert dash.exit_active_lbl.cget("text") == t("lr_exit_direct_off")

        # Switch across all 4 tabs + legacy tab key
        for key in ("lr_tab_peers", "lr_tab_routes", "lr_tab_firewall", "lr_tab_networks"):
            dash.set_tab(t(key))
            root.update()
        assert dash._current_tab_key == t("lr_tab_network")
        assert dash.network_tab._parent_frame.winfo_manager() == "pack"
        assert dash.peers_tab._parent_frame.winfo_manager() == ""
        assert dash.routes_panel.winfo_manager() == ""
        assert dash.firewall_panel.winfo_manager() == ""
    finally:
        root.destroy()


def test_windows_domain_routing_and_locale_safe_wintun(tmp_path: Path, monkeypatch):
    """Перевіряє доменні /32 маршрути, bypass, нормалізацію підмереж, PPPoE 0.0.0.0 та OEM-безпечний _run_net_cmd."""
    import sys
    from types import SimpleNamespace
    from landesk import lanrelay as lr_mod
    from landesk import wintun_drv
    from landesk.config import SecretBox
    from landesk.fqdn_dns import VrfRouterTable
    from landesk.lanrelay_nat import UserspaceGatewayNat

    # 1. Locale-safe _run_net_cmd (simulated non-UTF8 CP866 bytes)
    rc, out = wintun_drv._run_net_cmd([sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'\\x8e\\xaa\\xa5\\xa9\\n')"])
    assert rc == 0 and isinstance(out, str) and len(out) > 0

    # 2. Native IfIndex lookup API returns int or None without raising
    idx_none = wintun_drv.get_adapter_interface_index("LanRelay-NonExistent-XYZ-999")
    assert idx_none is None

    # 3. VrfRouterTable domain priority over subnet/exit + pruning when rule removed
    router = VrfRouterTable(self_device_id="414866528")
    peers = [
        {"hostname": "PC-GW", "virtual_ip": "100.121.175.133", "online": True},
        {"hostname": "PC-ERP", "virtual_ip": "100.90.2.2", "online": True},
    ]
    routes = [
        {"kind": "domain", "target": "erp.corp.local", "primary_ip": "100.90.2.2"},
        {"kind": "domain", "target": "*.corp.local", "primary_ip": "100.121.175.133"},
        {"kind": "subnet", "target": "198.51.100.0/24", "primary_ip": "100.121.175.133"},
        {"kind": "exit", "target": "0.0.0.0/0", "primary_ip": "100.121.175.133"},
    ]
    router.update(routes, peers=peers)
    assert router.has_domain_routes() is True
    assert router.static_domain_targets() == [("erp.corp.local", "100.90.2.2")]
    assert router.register_domain_ips(["198.51.100.42", "100.64.5.5"], "100.90.2.2") is True
    assert router.register_domain_ips(["198.51.100.42"], "100.90.2.2") is False
    assert router.domain_host_routes() == [("198.51.100.42", "100.90.2.2")]
    dec = router.resolve_ip_route("198.51.100.42")
    assert dec["kind"] == "domain" and dec["next_hop"] == "100.90.2.2"

    # Removing domain rules clears stale /32 routes
    router.update([], peers=peers)
    assert router.has_domain_routes() is False
    assert router.domain_host_routes() == []

    # 4. _reconcile_subnet_routes: normalized subnet + dynamic domain /32 + PPPoE 0.0.0.0 exit + pruning
    applied = []
    removed = []
    dns_calls = []
    metric_calls = []

    monkeypatch.setattr(lr_mod, "apply_route", lambda cidr, gw, metric=20, if_index=None: (applied.append((cidr, gw, metric, if_index)), True)[1])
    monkeypatch.setattr(lr_mod, "remove_route", lambda cidr, gw=None, if_index=None: (removed.append((cidr, gw, if_index)), True)[1])
    monkeypatch.setattr(lr_mod, "set_adapter_dns", lambda name, dns, secondary_dns=None: (dns_calls.append((name, dns, secondary_dns)), True)[1])
    monkeypatch.setattr(lr_mod, "set_adapter_metric", lambda if_idx, metric: (metric_calls.append((if_idx, metric)), True)[1])

    class _FakeDnsProxy:
        def __init__(self, **kw):
            self.started = False
            self.stopped = False
        def start(self):
            self.started = True
        def stop(self):
            self.stopped = True

    monkeypatch.setattr(lr_mod, "FqdnDnsProxy", _FakeDnsProxy)
    monkeypatch.setattr(lr_mod.socket, "gethostbyname", lambda host: "91.238.105.181" if "relay" in host else "91.238.104.183")

    box = SecretBox(tmp_path / "dr.key")
    agent = lr_mod.LanRelayAgent(
        device_id="414866528",
        relay_url="https://relay.hostnet.space",
        token="dummy",
        secret_box=box,
        is_gateway=True,
    )
    agent._adapter = SimpleNamespace(name="LanDesk LanRelay", is_active=True)
    agent._tun_if = 25
    agent._phys_gw = "0.0.0.0"  # PPPoE on-link default gateway!
    agent._phys_if = 7
    agent._udp_addr = ("91.238.105.181", 5981)
    agent._snap.virtual_ip = "100.115.41.211"
    agent._snap.tunnel_state = "active"
    monkeypatch.setattr(agent, "_resolve_static_domains_async", lambda: None)

    vrf = [
        {"kind": "subnet", "target": "192.168.10.55/24", "primary_ip": "100.121.175.133"},
        {"kind": "domain", "target": "internal.corp", "primary_ip": "100.90.2.2"},
        {"kind": "exit", "target": "0.0.0.0/0", "primary_ip": "100.121.175.133"},
    ]
    agent.router.update(vrf, peers=peers)
    agent.router.register_domain_ips(["203.0.113.10"], "100.90.2.2")
    agent._snap.vrf_routes = list(vrf)

    agent._reconcile_subnet_routes()
    assert agent._dns_proxy is not None and agent._dns_proxy.started is True
    assert ("192.168.10.0/24", "0.0.0.0", 5, 25) in applied
    assert ("203.0.113.10/32", "0.0.0.0", 5, 25) in applied
    assert ("91.238.105.181/32", "0.0.0.0", 5, 7) in applied
    assert ("0.0.0.0/1", "0.0.0.0", 15, 25) in applied
    assert ("128.0.0.0/1", "0.0.0.0", 15, 25) in applied
    snap = agent.snapshot()
    assert any("SUBNET 192.168.10.0/24" in s for s in snap.applied_routes)
    assert any("DOMAIN 203.0.113.10/32" in s for s in snap.applied_routes)
    assert any("EXIT 0.0.0.0/0" in s for s in snap.applied_routes)

    # Clear all routes -> DNS proxy stops and /32 + subnet + exit routes are pruned
    agent.router.update([], peers=peers)
    agent._snap.vrf_routes = []
    agent._reconcile_subnet_routes()
    assert agent._dns_proxy is None
    assert ("192.168.10.0/24", "0.0.0.0", 25) in removed
    assert ("203.0.113.10/32", "0.0.0.0", 25) in removed
    assert ("0.0.0.0/1", "0.0.0.0", 25) in removed
    assert agent.snapshot().applied_routes == []

    # 5. Multi-NIC UserspaceGatewayNat._pick_outbound_if never picks Wintun tun_if
    from landesk import lanrelay_nat as nat_mod
    nat = UserspaceGatewayNat(send_to_peer=lambda _ip, _pkt: None, phys_if_index=7, tun_if_index=25)
    try:
        monkeypatch.setattr(nat_mod, "get_physical_interface_index", lambda _dst: 12)
        assert nat._pick_outbound_if("192.168.50.10") == 12
        monkeypatch.setattr(nat_mod, "get_physical_interface_index", lambda _dst: 25)
        assert nat._pick_outbound_if("192.168.50.10") == 7
    finally:
        nat.stop()


def test_admin_php_live_monitor_endpoint(tmp_path: Path):
    """Перевіряє admin.php?ajax=live_monitor та рендер онлайн-моніторингу на вкладці tab=lanrelay."""
    import json
    import re
    import shutil
    import sqlite3
    import subprocess
    import threading
    import time
    import urllib.parse
    import urllib.request
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    if not shutil.which("php"):
        pytest.skip("php not installed")

    token = "test-live-admin-tok"
    live_payload = {
        "ok": True,
        "server": {"service": "HostNet LanDesk Go Relay", "version": "3.0", "listen_http": "127.0.0.1:8080", "listen_udp": ":5981", "uptime_sec": 321},
        "counts": {"online_devices": 2, "active_sessions": 1, "active_udp_peers": 2, "total_devices": 3, "groups": 1, "blocked": 0, "active_routes": 1},
        "system": {"cpu_cores": 2, "cpu_percent": 12.5, "load_1m": 0.1, "load_5m": 0.2, "load_15m": 0.15, "mem_total_mb": 2048, "mem_used_mb": 300, "mem_percent": 14.6, "swap_total_mb": 0, "swap_used_mb": 0, "disk_total_gb": 35.0, "disk_used_gb": 5.0, "disk_percent": 14.3, "go_heap_mb": 4.2, "goroutines": 9, "uptime_sec": 321},
        "traffic": {"udp_rx_bps": 1024, "udp_tx_bps": 2048, "udp_bytes_in": 10000, "udp_bytes_out": 20000, "udp_pps_in": 10, "udp_pps_out": 15, "udp_dropped_acl": 0, "http_rx_bps": 512, "http_tx_bps": 512, "http_bytes_in": 5000, "http_bytes_out": 5000, "nic_rx_bps": 3000, "nic_tx_bps": 4000, "nic_rx_bytes": 90000, "nic_tx_bytes": 120000},
        "ports": [
            {"proto": "UDP", "port": ":5981", "role": "LanRelay VPN"},
            {"proto": "HTTPS/HTTP", "port": "127.0.0.1:8080", "role": "Remote Desktop Relay"},
        ],
        "sessions": [{"sid": "abcdef0123456789abcdef0123456789", "room_id": "679587108", "room_host": "PC-API-02", "caller_id": "414866528", "caller_host": "API-roman", "client_ip": "95.47.115.29", "age_sec": 30, "idle_sec": 2, "bytes_c2s": 1024, "bytes_s2c": 4096, "queue_c2s": 0, "queue_s2c": 0}],
        "udp_flows": [{"src_ip": "100.115.41.211", "src_host": "API-roman", "dst_ip": "100.121.175.133", "dst_host": "PC-API-02", "bytes": 4096, "packets": 12, "idle_sec": 1}],
        "routes": [{"group_id": "g1", "group_name": "HostNet", "route_id": "r1", "kind": "exit", "target": "0.0.0.0/0", "primary_id": "679587108", "primary_host": "PC-API-02", "primary_ip": "100.121.175.133", "primary_online": True, "active_hop": "100.121.175.133", "status": "primary", "enabled": True}],
        "top_devices": [],
    }
    closed_sids = []

    class _MockRelayHandler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            return
        def do_GET(self):
            if self.path == "/admin/live":
                body = json.dumps(live_payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/admin/stats":
                body = json.dumps({"ok": True, "version": "3.0", "online_devices": 2, "active_sessions": 1, "groups": 1, "blocked": 0}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/admin/devices":
                body = json.dumps({"ok": True, "devices": []}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
            elif self.path.startswith("/lanrelay/groups"):
                body = json.dumps({"ok": True, "groups": []}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(404)
                self.end_headers()
        def do_POST(self):
            if self.path == "/admin/session/close":
                ln = int(self.headers.get("Content-Length") or "0")
                req_d = json.loads(self.rfile.read(ln).decode("utf-8"))
                closed_sids.append(req_d.get("sid"))
                body = json.dumps({"ok": True, "sid": req_d.get("sid")}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(404)
                self.end_headers()

    mock_srv = ThreadingHTTPServer(("127.0.0.1", 0), _MockRelayHandler)
    mock_port = mock_srv.server_address[1]
    mock_th = threading.Thread(target=mock_srv.serve_forever, daemon=True)
    mock_th.start()

    site = tmp_path / "site"
    shutil.copytree(Path(__file__).resolve().parent.parent / "web_site", site)
    storage = site / "storage"
    storage.mkdir(parents=True, exist_ok=True)
    db_file = storage / "landesk.sqlite"
    queue_dir = storage / "relay_queue"
    queue_dir.mkdir(parents=True, exist_ok=True)
    db_php = str(site / "lib" / "db.php").replace("\\", "/")
    adm_hash = subprocess.check_output(["php", "-r", "echo password_hash('AdminPass123', PASSWORD_DEFAULT);"], text=True).strip()
    cfg_php = (
        "<?php return [\n"
        "  'db_driver' => 'sqlite',\n"
        f"  'sqlite_path' => {json.dumps(str(db_file))},\n"
        "  'site_title' => 'desk.hostnet.space',\n"
        "  'admin_user' => 'admin',\n"
        f"  'admin_pass_hash' => '{adm_hash}',\n"
        f"  'relay_secret' => {json.dumps(token)},\n"
        f"  'relay_admin_secret' => {json.dumps(token)},\n"
        f"  'relay_storage' => {json.dumps(str(queue_dir))},\n"
        f"  'external_relay_url' => 'http://127.0.0.1:{mock_port}',\n"
        "];\n"
    )
    (storage / "config.php").write_text(cfg_php, encoding="utf-8")
    (storage / "installed.lock").write_text("ok", encoding="utf-8")
    subprocess.run(["php", "-r", f"define('LANDESK_APP', true); require '{db_php}'; ld_init_schema(ld_pdo(), 'sqlite');"], check=True)

    php_port = _free_port()
    proc = subprocess.Popen(["php", "-S", f"127.0.0.1:{php_port}", "-t", str(site)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    adm_url = f"http://127.0.0.1:{php_port}/admin.php"
    try:
        op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor())
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            try:
                op.open(adm_url, timeout=2.0).read()
                break
            except Exception:
                time.sleep(0.1)

        login_req = urllib.request.Request(
            adm_url,
            data=urllib.parse.urlencode({"login": "1", "username": "admin", "password": "AdminPass123"}).encode("utf-8"),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        op.open(login_req, timeout=5.0).read()

        html = op.open(f"{adm_url}?tab=monitor", timeout=5.0).read().decode("utf-8")
        assert "lrLiveCard" in html
        assert "liveSessionsBody" in html
        assert "liveFlowsBody" in html
        assert "liveRoutesBody" in html
        assert "UDP :5981" in html
        assert token not in html

        live_raw = op.open(f"{adm_url}?ajax=live_monitor", timeout=5.0).read().decode("utf-8")
        live_json = json.loads(live_raw)
        assert live_json["ok"] is True
        assert "latency_ms" in live_json
        assert len(live_json["ports"]) == 2
        assert live_json["sessions"][0]["room_host"] == "PC-API-02"
        assert live_json["udp_flows"][0]["dst_ip"] == "100.121.175.133"
        assert live_json["routes"][0]["status"] == "primary"

        csrf = re.search(r'name="csrf"\s+value="([^"]+)"', html).group(1)
        close_req = urllib.request.Request(
            adm_url,
            data=urllib.parse.urlencode({"csrf": csrf, "act": "admin_close_session", "sid": "abcdef0123456789abcdef0123456789"}).encode("utf-8"),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        op.open(close_req, timeout=5.0).read()
        assert closed_sids == ["abcdef0123456789abcdef0123456789"]
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            proc.kill()
        mock_srv.shutdown()
        mock_srv.server_close()
        mock_th.join(timeout=1.5)


def test_group_distance_priority_and_failover():
    """Перевіряє пріоритет маршрутів за group_distance (1..255, менше = вище) та failover між групами."""
    from landesk.fqdn_dns import VrfRouterTable

    router = VrfRouterTable(self_device_id="111222333")
    peers_online = [
        {"device_id": "200000001", "virtual_ip": "100.64.0.10", "online": True},
        {"device_id": "200000002", "virtual_ip": "100.64.0.20", "online": True},
    ]
    routes = [
        {"kind": "subnet", "target": "10.50.0.0/16", "primary_device_id": "200000002", "primary_ip": "100.64.0.20", "group_distance": 50},
        {"kind": "subnet", "target": "10.50.0.0/16", "primary_device_id": "200000001", "primary_ip": "100.64.0.10", "group_distance": 5},
        {"kind": "domain", "target": "app.corp.ua", "primary_device_id": "200000002", "primary_ip": "100.64.0.20", "group_distance": 40},
        {"kind": "domain", "target": "app.corp.ua", "primary_device_id": "200000001", "primary_ip": "100.64.0.10", "group_distance": 8},
        {"kind": "exit", "target": "0.0.0.0/0", "primary_device_id": "200000002", "primary_ip": "100.64.0.20", "group_distance": 100},
        {"kind": "exit", "target": "0.0.0.0/0", "primary_device_id": "200000001", "primary_ip": "100.64.0.10", "group_distance": 10},
    ]
    router.update(routes, peers=peers_online)
    assert router.resolve_ip_route("10.50.1.5")["next_hop"] == "100.64.0.10"
    assert router.resolve_domain_route("app.corp.ua")["next_hop"] == "100.64.0.10"
    assert router.resolve_ip_route("8.8.8.8")["next_hop"] == "100.64.0.10"

    # Коли шлюз групи з меншою дистанцією офлайн — перемикання на наступну групу
    peers_failover = [
        {"device_id": "200000001", "virtual_ip": "100.64.0.10", "online": False},
        {"device_id": "200000002", "virtual_ip": "100.64.0.20", "online": True},
    ]
    router.update(routes, peers=peers_failover)
    assert router.resolve_ip_route("10.50.1.5")["next_hop"] == "100.64.0.20"
    assert router.resolve_domain_route("app.corp.ua")["next_hop"] == "100.64.0.20"
    assert router.resolve_ip_route("8.8.8.8")["next_hop"] == "100.64.0.20"


@pytest.mark.skipif(shutil.which("php") is None, reason="PHP CLI не установлен")
def test_admin_split_tabs_search_and_vpn_clients_ui(tmp_path: Path):
    """Перевіряє поділ admin.php на monitor/lanrelay, пошук у таблицях, distance та L2TP/PPTP VPN-клієнтів."""
    import http.cookiejar
    import http.server
    import re
    import threading
    import urllib.parse

    adm_tok = "adm-split-secret-tok"
    groups = [
        {
            "id": "grp1",
            "name": "Kyiv Office",
            "owner": "roman",
            "mode": "mesh",
            "distance": 15,
            "join_code": "LD-AAAA-BBBB",
            "members_info": [{"device_id": "679587108", "hostname": "PC-KYIV", "virtual_ip": "100.64.1.10", "role": "admin", "online": True}],
            "routes": [],
        }
    ]
    vpn_clients = [
        {
            "id": "vc1",
            "group_id": "grp1",
            "device_id": "vpn-vc1",
            "name": "MikroTik-HQ",
            "protocol": "both",
            "username": "hq_gw",
            "password": "StrongPassword99",
            "virtual_ip": "100.64.2.50",
            "enabled": True,
            "online": True,
        }
    ]
    events = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def _send_json(self, obj, code=200):
            body = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            p = urllib.parse.urlsplit(self.path)
            if p.path == "/admin/devices":
                self._send_json({"ok": True, "devices": [{"device_id": "679587108", "hostname": "PC-KYIV", "virtual_ip": "100.64.1.10", "online": True}]})
            elif p.path == "/admin/stats":
                self._send_json({"ok": True, "version": "3.1", "online_devices": 1, "active_sessions": 0, "groups": 1, "blocked": 0, "vpn_clients_count": len(vpn_clients), "vpn_bridge_active": True})
            elif p.path == "/lanrelay/vpn-info":
                self._send_json({"ok": True, "server_host": "relay.hostnet.space", "l2tp_psk": "SuperSecretPSK123456", "vpn_bridge_active": True, "vpn_clients_count": len(vpn_clients)})
            elif p.path == "/lanrelay/groups":
                self._send_json({"ok": True, "groups": groups})
            elif p.path == "/lanrelay/groups/grp1/vpn-clients":
                self._send_json({"ok": True, "vpn_clients": vpn_clients})
            else:
                self._send_json({"ok": False, "error": "not found"}, 404)

        def do_POST(self):
            ln = int(self.headers.get("Content-Length", "0") or "0")
            body = json.loads((self.rfile.read(ln) or b"{}").decode("utf-8"))
            events.append((self.path, body))
            if self.path.startswith("/lanrelay/groups/grp1/vpn-clients"):
                vc = {"id": "vc2", "group_id": "grp1", "device_id": "vpn-vc2", "name": body["name"], "protocol": body["protocol"], "username": body["username"], "password": body.get("password") or "AutoPass12", "virtual_ip": "100.64.2.51", "enabled": True, "online": False}
                vpn_clients.append(vc)
                self._send_json({"ok": True, "vpn_client": vc})
            elif self.path.startswith("/lanrelay/vpn-clients/"):
                self._send_json({"ok": True})
            else:
                self._send_json({"ok": True})

        def do_PUT(self):
            ln = int(self.headers.get("Content-Length", "0") or "0")
            body = json.loads((self.rfile.read(ln) or b"{}").decode("utf-8"))
            events.append((self.path, body))
            self._send_json({"ok": True, "group": groups[0]})

        def do_DELETE(self):
            events.append((self.path, {}))
            self._send_json({"ok": True})

    mock_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    mock_port = mock_srv.server_address[1]
    mock_th = threading.Thread(target=mock_srv.serve_forever, daemon=True)
    mock_th.start()

    site = tmp_path / "site_split"
    shutil.copytree(WEB_SITE_DIR, site)
    storage = site / "storage"
    storage.mkdir(exist_ok=True)
    db_file = storage / "landesk.sqlite"
    adm_hash = subprocess.check_output(["php", "-r", "echo password_hash('AdminPass123', PASSWORD_DEFAULT);"], text=True).strip()
    (storage / "config.php").write_text(
        "<?php\n"
        "if (!defined('LANDESK_APP')) exit;\n"
        "return [\n"
        "  'site_title' => 'desk.hostnet.space',\n"
        "  'db_driver' => 'sqlite',\n"
        f"  'sqlite_path' => {json.dumps(str(db_file))},\n"
        "  'admin_user' => 'admin',\n"
        f"  'admin_pass_hash' => '{adm_hash}',\n"
        "  'relay_secret' => 'client-tok-only',\n"
        f"  'relay_admin_secret' => {json.dumps(adm_tok)},\n"
        f"  'external_relay_url' => 'http://127.0.0.1:{mock_port}',\n"
        f"  'relay_storage' => {json.dumps(str(storage / 'relay_queue'))},\n"
        "];\n",
        encoding="utf-8",
    )
    (storage / "installed.lock").write_text("ok", encoding="utf-8")
    db_php = str(site / "lib" / "db.php").replace("\\", "/")
    subprocess.run(
        ["php", "-r", f"define('LANDESK_APP', true); require '{db_php}'; $p=ld_pdo(); ld_init_schema($p, 'sqlite'); $p->prepare('INSERT INTO users (username, email, password_hash, is_verified, is_blocked, created_at) VALUES (?,?,?,1,0,?)')->execute(['roman','r@example.com',password_hash('Pass1234', PASSWORD_DEFAULT),ld_now()]);"],
        check=True,
    )

    php_port = _free_port()
    proc = subprocess.Popen(["php", "-S", f"127.0.0.1:{php_port}", "-t", str(site)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    adm_url = f"http://127.0.0.1:{php_port}/admin.php"
    acc_url = f"http://127.0.0.1:{php_port}/account.php"
    try:
        op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            try:
                op.open(adm_url, timeout=2.0).read()
                break
            except Exception:
                time.sleep(0.1)

        # Admin login
        op.open(urllib.request.Request(adm_url, data=urllib.parse.urlencode({"login": "1", "username": "admin", "password": "AdminPass123"}).encode("utf-8"), method="POST"), timeout=5.0).read()

        # Monitor tab has live dashboard + search inputs, NO IP pool
        mon_html = op.open(f"{adm_url}?tab=monitor", timeout=5.0).read().decode("utf-8")
        assert 'id="lrLiveCard"' in mon_html
        for sid in ("liveSessionsSearch", "liveFlowsSearch", "liveRoutesSearch", "liveTopDevsSearch", "ldApplyLiveFilters"):
            assert sid in mon_html
        assert 'id="lrPoolTable"' not in mon_html
        assert adm_tok not in mon_html

        # LanRelay tab has IP pool (exactly once), network search, distance, VPN client table, NO live card
        lr_html = op.open(f"{adm_url}?tab=lanrelay", timeout=5.0).read().decode("utf-8")
        assert lr_html.count('id="lrPoolTable"') == 1
        assert "lrPoolSearch" in lr_html
        assert "lrGroupsSearch" in lr_html
        assert "D:15" in lr_html
        assert "MikroTik-HQ" in lr_html
        assert "100.64.2.50" in lr_html
        assert 'id="lrLiveCard"' not in lr_html

        # Users & Admins tabs have live search inputs
        assert "usersSearch" in op.open(f"{adm_url}?tab=users", timeout=5.0).read().decode("utf-8")
        assert "adminsSearch" in op.open(f"{adm_url}?tab=admins", timeout=5.0).read().decode("utf-8")

        # User account.php shows distance & VPN clients and can add a new VPN client
        op.open(urllib.request.Request(acc_url, data=urllib.parse.urlencode({"act": "login", "login": "roman", "password": "Pass1234"}).encode("utf-8"), method="POST"), timeout=5.0).read()
        acc_html = op.open(f"{acc_url}?tab=lanrelay", timeout=5.0).read().decode("utf-8")
        assert "D:15" in acc_html
        assert "MikroTik-HQ" in acc_html
        assert "relay.hostnet.space" in acc_html
        csrf_u = re.search(r'name="csrf"\s+value="([^"]+)"', acc_html).group(1)
        op.open(
            urllib.request.Request(
                acc_url,
                data=urllib.parse.urlencode({
                    "csrf": csrf_u,
                    "act": "lr_vpn_add",
                    "group_id": "grp1",
                    "vpn_name": "Phone-L2TP",
                    "vpn_protocol": "l2tp",
                    "vpn_username": "phone_u1",
                    "vpn_password": "PhonePass123",
                }).encode("utf-8"),
                method="POST",
            ),
            timeout=5.0,
        ).read()
        assert any("/lanrelay/groups/grp1/vpn-clients" in p and b.get("username") == "phone_u1" for p, b in events)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            proc.kill()
        mock_srv.shutdown()
        mock_srv.server_close()
        mock_th.join(timeout=1.5)


def test_updater_version_compare_and_sha256_verification(tmp_path: Path):
    """Перевіряє порівняння версій, завантаження через HTTP, перевірку SHA-256 та відхилення пошкоджених файлів."""
    import hashlib
    import http.server
    import threading
    from landesk.updater import check_for_update, download_update, is_newer_version, parse_version

    assert parse_version("v2.2.0") == (2, 2, 0)
    assert is_newer_version("2.2.0", "2.1.0") is True
    assert is_newer_version("2.10.0", "2.2.0") is True
    assert is_newer_version("2.2.0", "2.2.0") is False
    assert is_newer_version("2.1.9", "2.2.0") is False

    good_blob = b"LANDESK-BINARY-PAYLOAD-OK"
    good_sha = hashlib.sha256(good_blob).hexdigest()
    versions_doc = {
        "latest_version": "2.5.0",
        "apps": {
            "landesk": {
                "version": "2.5.0",
                "file": "LanDesk.exe",
                "sha256": good_sha,
                "size": len(good_blob),
                "changelog_uk": "Тестові зміни UA",
                "changelog_en": "Test changes EN",
            }
        },
    }
    serve_bad = {"flag": False}

    class _H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_a):
            pass

        def do_GET(self):
            if self.path.endswith("versions.json"):
                raw = json.dumps(versions_doc).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(raw)
            else:
                data = b"CORRUPTED-DATA" if serve_bad["flag"] else good_blob
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _H)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        vurl = f"http://127.0.0.1:{port}/versions.json"
        assert check_for_update("landesk", "2.5.0", versions_url=vurl) is None
        info = check_for_update("landesk", "2.2.0", versions_url=vurl)
        assert info is not None and info.version == "2.5.0"
        assert info.changelog("uk") == "Тестові зміни UA"
        assert info.changelog("en") == "Test changes EN"

        dl = download_update(info, dest_dir=tmp_path / "ok")
        assert dl.read_bytes() == good_blob

        serve_bad["flag"] = True
        with pytest.raises(ValueError, match="SHA-256 mismatch"):
            download_update(info, dest_dir=tmp_path / "bad")
        assert not (tmp_path / "bad" / "LanDesk.exe.new").exists()
    finally:
        srv.shutdown()
        srv.server_close()
        th.join(timeout=1.5)


def test_uninstall_stops_both_services_and_cleans_lanrelay_artifacts(monkeypatch, tmp_path: Path):
    """Перевіряє, що деінсталятор зупиняє і видаляє LanDeskService та LanRelayService, чистить статус і адаптер."""
    from landesk import installer, lanrelay_service

    calls = []
    monkeypatch.setattr(installer.sys, "platform", "win32")
    monkeypatch.setattr(lanrelay_service.sys, "platform", "win32")
    monkeypatch.setattr(installer, "is_user_admin", lambda: True)
    monkeypatch.setattr(lanrelay_service, "is_user_admin", lambda: True)
    monkeypatch.setattr(installer, "stop_and_delete_service", lambda name, wait_sec=8.0: calls.append(("svc", name)) or True)
    monkeypatch.setattr(lanrelay_service, "stop_and_delete_service", lambda name, wait_sec=8.0: calls.append(("lr_svc", name)) or True)
    monkeypatch.setattr(installer, "cleanup_lanrelay_artifacts", lambda: calls.append(("cleanup", "")))
    monkeypatch.setattr(lanrelay_service, "cleanup_lanrelay_artifacts", lambda: calls.append(("lr_cleanup", "")))
    monkeypatch.setattr(installer, "_terminate_processes_using_exe", lambda p: calls.append(("kill", str(p))))
    monkeypatch.setattr(lanrelay_service, "_terminate_processes_using_exe", lambda p: calls.append(("lr_kill", str(p))))
    monkeypatch.setattr(installer, "_schedule_remove_dir", lambda d: calls.append(("rmdir", str(d))))
    monkeypatch.setattr(lanrelay_service, "_schedule_remove_dir", lambda d: calls.append(("lr_rmdir", str(d))))
    monkeypatch.setattr(installer, "get_install_dir", lambda: tmp_path / "u_ld")
    monkeypatch.setattr(installer, "get_all_users_install_dir", lambda: tmp_path / "a_ld")
    monkeypatch.setattr(lanrelay_service, "get_lanrelay_install_dir", lambda: tmp_path / "u_lr")
    monkeypatch.setattr(lanrelay_service, "get_lanrelay_all_users_dir", lambda: tmp_path / "a_lr")
    monkeypatch.setattr(lanrelay_service, "set_autostart", lambda *a, **kw: None)
    monkeypatch.setattr(lanrelay_service, "is_lanrelay_service_installed", lambda: True)
    monkeypatch.setattr(installer, "is_service_installed", lambda _n: True)

    installer.uninstall_application()
    assert ("svc", "LanDeskService") in calls
    assert ("svc", "LanRelayService") in calls
    assert ("cleanup", "") in calls
    assert ("rmdir", str(tmp_path / "a_ld")) in calls

    calls.clear()
    lanrelay_service.uninstall_lanrelay_application()
    assert ("lr_svc", "LanRelayService") in calls
    assert ("lr_cleanup", "") in calls
    assert ("lr_rmdir", str(tmp_path / "u_lr")) in calls
    assert ("lr_rmdir", str(tmp_path / "a_lr")) in calls


@pytest.mark.skipif(shutil.which("php") is None, reason="PHP CLI не установлен")
def test_index_php_displays_versions_from_versions_json(tmp_path: Path):
    """Перевіряє, що головна сторінка index.php підтягує версії з downloads/versions.json."""
    site = tmp_path / "site_ver"
    shutil.copytree(WEB_SITE_DIR, site)
    dl = site / "downloads"
    dl.mkdir(exist_ok=True)
    for fn in ("LanDesk.exe", "LanDeskClient.exe", "LanRelay.exe", "LanDesk.apk", "LanRelay.apk"):
        (dl / fn).write_bytes(b"X" * 1024)
    (dl / "versions.json").write_text(
        json.dumps({
            "latest_version": "2.9.1",
            "apps": {
                "landesk": {"version": "2.9.1", "file": "LanDesk.exe"},
                "landesk_client": {"version": "2.9.0", "file": "LanDeskClient.exe"},
                "lanrelay": {"version": "2.8.5", "file": "LanRelay.exe"},
                "landesk_apk": {"version": "2.4.0", "file": "LanDesk.apk"},
                "lanrelay_apk": {"version": "2.8.5", "file": "LanRelay.apk"},
            },
        }),
        encoding="utf-8",
    )
    out = subprocess.check_output(["php", str(site / "index.php")], text=True, encoding="utf-8", errors="replace")
    for want in ("v2.9.1", "v2.9.0", "v2.8.5", "v2.4.0"):
        assert want in out, f"Missing {want} in index.php output"


def test_stop_lanrelay_service_tunnel_waits_for_stopped(monkeypatch):
    """Перевіряє, що stop_lanrelay_service_tunnel() пише tunnel_enabled=False і чекає переходу у stopped."""
    from landesk import lanrelay_service

    prefs_calls = []
    states = iter([{"tunnel_state": "active"}, {"tunnel_state": "starting"}, {"tunnel_state": "stopped"}])
    monkeypatch.setattr(lanrelay_service, "is_lanrelay_service_active", lambda: True)
    monkeypatch.setattr(lanrelay_service, "write_lanrelay_runtime_prefs", lambda **kw: prefs_calls.append(kw) or True)
    monkeypatch.setattr(lanrelay_service, "read_lanrelay_service_status", lambda: next(states, {"tunnel_state": "stopped"}))

    assert lanrelay_service.stop_lanrelay_service_tunnel(wait_sec=1.5) is True
    assert prefs_calls == [{"tunnel_enabled": False}]

    prefs_calls.clear()
    monkeypatch.setattr(lanrelay_service, "is_lanrelay_service_active", lambda: False)
    assert lanrelay_service.stop_lanrelay_service_tunnel(wait_sec=0.5) is False
    assert prefs_calls == []


def test_quit_app_stops_service_tunnel_and_lanrelay_close_quits(monkeypatch, tmp_path: Path):
    """Перевіряє, що закриття LanRelay (X) і quit_app() у LanDesk/LanRelay зупиняють тунель служби."""
    from types import SimpleNamespace
    from landesk import installer, lanrelay_service
    from landesk.ui import lanrelay_app, main_window

    svc_stops = []
    monkeypatch.setattr(lanrelay_app, "stop_lanrelay_service_tunnel", lambda wait_sec=2.5: svc_stops.append(("lanrelay", wait_sec)) or True)
    monkeypatch.setattr(lanrelay_service, "stop_lanrelay_service_tunnel", lambda wait_sec=2.5: svc_stops.append(("main", wait_sec)) or True)

    # LanRelayWindow._on_close має викликати quit_app, а не ховати у трей
    closed = []
    dummy_lr = SimpleNamespace(
        _quitting=False,
        _enable_tray=True,
        _tray_icon=None,
        agent=SimpleNamespace(stop=lambda: closed.append("lr_agent")),
        destroy=lambda: closed.append("lr_destroy"),
    )
    dummy_lr.quit_app = lambda: lanrelay_app.LanRelayWindow.quit_app(dummy_lr)
    lanrelay_app.LanRelayWindow._on_close(dummy_lr)
    assert "lr_agent" in closed and "lr_destroy" in closed
    assert ("lanrelay", 2.5) in svc_stops

    # LanDesk MainWindow.quit_app має викликати stop_lanrelay_service_tunnel
    mw_closed = []
    dummy_mw = SimpleNamespace(
        _quitting=False,
        relay_agent=SimpleNamespace(_on_status=None, stop=lambda: mw_closed.append("relay")),
        _hide_tray_popup=lambda: None,
        _tray_popup=None,
        _active_viewers=[],
        lanrelay_agent=SimpleNamespace(stop=lambda: mw_closed.append("lr_agent")),
        server=SimpleNamespace(stop=lambda: mw_closed.append("server")),
        contacts=SimpleNamespace(close=lambda: mw_closed.append("contacts")),
        _tray_icon=None,
        destroy=lambda: mw_closed.append("mw_destroy"),
    )
    main_window.MainWindow.quit_app(dummy_mw)
    assert "lr_agent" in mw_closed and "mw_destroy" in mw_closed
    assert ("main", 2.5) in svc_stops

    # cleanup_lanrelay_artifacts має вимикати обидва імена адаптера ("LanDesk LanRelay" і "LanRelay")
    netsh_cmds = []
    monkeypatch.setenv("PROGRAMDATA", str(tmp_path))
    monkeypatch.setattr(installer.sys, "platform", "win32")
    monkeypatch.setattr(installer.subprocess, "run", lambda cmd, **kw: netsh_cmds.append(list(cmd)))
    installer.cleanup_lanrelay_artifacts()
    ifaces = [c[4] for c in netsh_cmds if len(c) >= 6 and c[:4] == ["netsh", "interface", "set", "interface"]]
    assert "LanDesk LanRelay" in ifaces
    assert "LanRelay" in ifaces


def test_account_php_has_wireguard_ui_and_mikrotik_export():
    """Перевіряє, що account.php містить WireGuard протокол, завантаження .conf і команди MikroTik."""
    src = (WEB_SITE_DIR / "account.php").read_text(encoding="utf-8")
    assert "in_array($vProto, ['wireguard', 'l2tp', 'pptp', 'both'], true)" in src
    assert 'value="wireguard"' in src
    assert "ldDownloadConf" in src
    assert "/interface wireguard add name=wg-lanrelay" in src
    assert "vpn_info" not in src or "wg_public_key" in src
    assert "wg_public_key" in src
    assert "wg_private_key" in src
    assert "lr_uplink_add" in src
    assert "vpn-uplinks" in src
    assert "ldUplinkProtoChanged" in src











