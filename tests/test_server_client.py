"""Интеграционные тесты HostServer <-> RemoteClient на localhost."""

from __future__ import annotations

import threading
import time
from pathlib import Path

import pytest
from PIL import Image, ImageDraw

from landesk.capture import MonitorInfo
from landesk.client import AuthError, RemoteClient
from landesk.config import AppConfig, SecretBox
from landesk.contacts import ContactManager
from landesk.server import HostServer


class _FakeCapturer:
    def __init__(self) -> None:
        self.counter = 0

    def capture(self, monitor: MonitorInfo, scale: float = 1.0, draw_cursor: bool = True) -> Image.Image:
        self.counter += 1
        img = Image.new("RGB", (320, 240), (30, 40, 60))
        draw = ImageDraw.Draw(img)
        x = (self.counter * 20) % 240
        draw.rectangle([x, 40, x + 50, 90], fill=(239, 68, 59))
        return img

    def close(self) -> None:
        pass


class _FakeInput:
    def __init__(self) -> None:
        self.mouse_events = []
        self.key_events = []

    def handle_mouse(self, event: dict, monitor: MonitorInfo) -> None:
        self.mouse_events.append((event, monitor.index))

    def handle_key(self, event: dict) -> None:
        self.key_events.append(event)


def _make_server(tmp_path: Path):
    box = SecretBox(tmp_path / "secret.key")
    cfg = AppConfig(port=0, password_mode="dynamic", default_fps=20)
    clip = {"text": "Начальный буфер"}
    fake_input = _FakeInput()
    downloads = tmp_path / "downloads"

    server = HostServer(
        cfg,
        box,
        capture_factory=_FakeCapturer,
        input_controller=fake_input,
        monitors_provider=lambda: [MonitorInfo(0, "Монитор 1 (320x240)", 0, 0, 320, 240, True)],
        clipboard_getter=lambda: clip["text"],
        clipboard_setter=lambda t: clip.__setitem__("text", t) or True,
        downloads_dir=downloads,
    )
    port = server.start(0)
    return server, port, box, cfg, clip, fake_input, downloads


def test_dynamic_pin_and_regeneration(tmp_path: Path):
    server, port, _box, cfg, *_ = _make_server(tmp_path)
    cfg.rotate_on_disconnect = False
    try:
        old_pin = server.get_dynamic_pin()
        assert len(old_pin) == 4 and old_pin.isdigit()

        c1 = RemoteClient("127.0.0.1", port, old_pin)
        resp = c1.connect(timeout=3.0)
        assert resp["ok"] is True
        c1.disconnect()

        new_pin = server.regenerate_dynamic_pin()
        assert new_pin != old_pin

        with pytest.raises(AuthError):
            RemoteClient("127.0.0.1", port, old_pin).connect(timeout=3.0)

        c2 = RemoteClient("127.0.0.1", port, new_pin)
        assert c2.connect(timeout=3.0)["ok"] is True
        c2.disconnect()
    finally:
        server.stop()


def test_custom_password_mode(tmp_path: Path):
    server, port, box, cfg, *_ = _make_server(tmp_path)
    try:
        dyn_pin = server.get_dynamic_pin()
        cfg.password_mode = "custom"
        cfg.allow_both_passwords = False
        cfg.set_custom_password("МойПароль42", box)

        with pytest.raises(AuthError):
            RemoteClient("127.0.0.1", port, dyn_pin).connect(timeout=3.0)

        client = RemoteClient("127.0.0.1", port, "МойПароль42")
        assert client.connect(timeout=3.0)["ok"] is True
        client.disconnect()
    finally:
        server.stop()


def test_both_passwords_mode_and_default_pin_rotation(tmp_path: Path):
    server, port, box, cfg, *_ = _make_server(tmp_path)
    try:
        assert cfg.allow_both_passwords is True
        assert cfg.rotate_on_disconnect is True

        cfg.password_mode = "dynamic"
        cfg.set_custom_password("AdminSecret77", box)

        pin1 = server.get_dynamic_pin()
        # Подключение по постоянному паролю работает одновременно с динамическим PIN
        c_custom = RemoteClient("127.0.0.1", port, "AdminSecret77")
        assert c_custom.connect(timeout=3.0)["ok"] is True
        c_custom.disconnect()

        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and server.get_dynamic_pin() == pin1:
            time.sleep(0.05)
        pin2 = server.get_dynamic_pin()
        assert pin2 != pin1 and len(pin2) == 4 and pin2.isdigit()

        # Подключение по текущему динамическому PIN тоже работает
        c_dyn = RemoteClient("127.0.0.1", port, pin2)
        assert c_dyn.connect(timeout=3.0)["ok"] is True
        c_dyn.disconnect()

        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and server.get_dynamic_pin() == pin2:
            time.sleep(0.05)
        pin3 = server.get_dynamic_pin()
        assert pin3 != pin2 and len(pin3) == 4 and pin3.isdigit()

        # Постоянный пароль остаётся рабочим после смены PIN
        c_custom2 = RemoteClient("127.0.0.1", port, "AdminSecret77")
        assert c_custom2.connect(timeout=3.0)["ok"] is True
        c_custom2.disconnect()
    finally:
        server.stop()


def test_confirmation_pending_and_accept_or_decline(tmp_path: Path):
    server, port, _box, cfg, *_ = _make_server(tmp_path)
    cfg.require_confirmation = True
    cfg.rotate_on_disconnect = False
    decision = [True]

    def _confirm(_ip: str, _name: str) -> bool:
        time.sleep(0.25)
        return decision[0]

    server.on_confirm_connection = _confirm
    try:
        pin = server.get_dynamic_pin()

        # 1. Accept path (even with short initial timeout=1.0, pending extends it)
        waited = []
        c_ok = RemoteClient("127.0.0.1", port, pin)
        c_ok.on_waiting_confirmation = lambda host_name, sec: waited.append((host_name, sec))
        resp = c_ok.connect(timeout=1.0)
        assert resp["ok"] is True
        assert len(waited) == 1 and waited[0][1] == 45
        c_ok.disconnect()

        # 2. Decline path
        decision[0] = False
        waited2 = []
        c_no = RemoteClient("127.0.0.1", port, pin)
        c_no.on_waiting_confirmation = lambda host_name, sec: waited2.append((host_name, sec))
        with pytest.raises(AuthError):
            c_no.connect(timeout=1.0)
        assert len(waited2) == 1 and waited2[0][1] == 45
    finally:
        server.stop()


def test_rate_limit_and_silent_online_probes(tmp_path: Path):
    server, port, *_ = _make_server(tmp_path)
    try:
        # 10 тихих TCP-проверок (как из книги контактов) НЕ должны блокировать IP
        for _ in range(10):
            assert ContactManager.check_online("127.0.0.1", port, timeout=1.0) is True

        pin = server.get_dynamic_pin()
        ok_client = RemoteClient("127.0.0.1", port, pin)
        assert ok_client.connect(timeout=3.0)["ok"] is True
        ok_client.disconnect()

        # 5 неверных паролей -> блокировка
        wrong_pw = "0000" if pin != "0000" else "9999"
        for _ in range(5):
            with pytest.raises(AuthError):
                RemoteClient("127.0.0.1", port, wrong_pw).connect(timeout=3.0)

        # Даже правильный пароль временно отклоняется
        with pytest.raises(AuthError, match="заблокирован|Слишком много"):
            RemoteClient("127.0.0.1", port, pin).connect(timeout=3.0)
    finally:
        server.stop()


def test_streaming_input_clipboard_and_file_transfer(tmp_path: Path):
    server, port, _box, _cfg, clip, fake_input, downloads = _make_server(tmp_path)
    received_files = []
    file_done = threading.Event()
    server.on_file_received = lambda p: (received_files.append(p), file_done.set())

    try:
        client = RemoteClient("127.0.0.1", port, server.get_dynamic_pin())
        got_clip = []
        clip_done = threading.Event()
        client.on_clipboard_received = lambda t: (got_clip.append(t), clip_done.set())

        client.connect(timeout=3.0)

        # Ждём минимум 2 кадра (FRAME_FULL + FRAME_TILES)
        ver = -1
        frames = 0
        deadline = time.monotonic() + 3.0
        while frames < 2 and time.monotonic() < deadline:
            new_ver, img = client.get_latest_frame(ver)
            if img is not None:
                assert img.size == (320, 240)
                assert img.mode == "RGB"
                ver = new_ver
                frames += 1
            else:
                time.sleep(0.03)
        assert frames >= 2

        # Ввод мыши и клавиатуры
        client.send_mouse("down", 0.5, 0.5, button="left")
        client.send_key("unicode", text="Привіт")
        time.sleep(0.15)
        assert len(fake_input.mouse_events) >= 1
        assert fake_input.mouse_events[0][0]["action"] == "down"
        assert len(fake_input.key_events) >= 1
        assert fake_input.key_events[0]["text"] == "Привіт"

        # Буфер обмена (получить и отправить)
        client.request_clipboard()
        assert clip_done.wait(timeout=2.0)
        assert got_clip[0] == "Начальный буфер"

        client.send_clipboard("Новый текст из клиента")
        time.sleep(0.15)
        assert clip["text"] == "Новый текст из клиента"

        # Передача файла (побитовое совпадение)
        src_file = tmp_path / "sample_report.bin"
        payload = bytes(range(256)) * 600  # ~150 КБ (несколько чанков)
        src_file.write_bytes(payload)

        ack_done = threading.Event()
        client.on_file_ack = lambda info: ack_done.set()
        client.send_file(src_file)
        assert file_done.wait(timeout=3.0)
        assert ack_done.wait(timeout=3.0)
        assert len(received_files) == 1
        assert received_files[0].parent == downloads
        assert received_files[0].read_bytes() == payload

        client.disconnect()
    finally:
        server.stop()
