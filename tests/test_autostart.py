"""Тесты модуля автозапуска Windows."""

from __future__ import annotations

import sys

import pytest

from landesk.autostart import build_autostart_command, is_autostart_enabled, set_autostart


def test_build_autostart_command_modes():
    cmd_mini = build_autostart_command("mini")
    cmd_tray = build_autostart_command("tray")
    cmd_normal = build_autostart_command("normal")

    assert "--mini" in cmd_mini
    assert "--minimized" in cmd_tray
    assert "--mini" not in cmd_normal and "--minimized" not in cmd_normal


@pytest.mark.skipif(sys.platform != "win32", reason="Тест реестра только для Windows")
def test_windows_autostart_registry_roundtrip():
    test_name = "LanDesk_Pytest_Temp"
    try:
        set_autostart(False, value_name=test_name)
        assert is_autostart_enabled(value_name=test_name) is False

        set_autostart(True, mode="mini", value_name=test_name)
        assert is_autostart_enabled(value_name=test_name) is True

        set_autostart(False, value_name=test_name)
        assert is_autostart_enabled(value_name=test_name) is False
    finally:
        try:
            set_autostart(False, value_name=test_name)
        except Exception:
            pass
