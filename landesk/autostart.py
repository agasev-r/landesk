"""Управление автозапуском LanDesk вместе с Windows (HKCU Run)."""

from __future__ import annotations

import sys
from pathlib import Path

from . import APP_NAME

_RUN_KEY_PATH = r"Software\Microsoft\Windows\CurrentVersion\Run"

AUTOSTART_MODES = {
    "mini": "--mini",
    "tray": "--minimized",
    "normal": "",
}


def build_autostart_command(mode: str = "mini") -> str:
    """Формирует командную строку запуска LanDesk для реестра Windows."""
    flag = AUTOSTART_MODES.get(mode, "--mini")
    parts = []

    if getattr(sys, "frozen", False):
        exe = str(Path(sys.executable).resolve())
        parts.append(f'"{exe}"')
    else:
        py_exe = Path(sys.executable).resolve()
        pythonw = py_exe.with_name("pythonw.exe")
        interpreter = pythonw if pythonw.exists() else py_exe
        main_script = Path(__file__).resolve().parent.parent / "main.py"
        parts.append(f'"{interpreter}"')
        parts.append(f'"{main_script}"')

    if flag:
        parts.append(flag)
    return " ".join(parts)


def is_autostart_enabled(value_name: str = APP_NAME) -> bool:
    """Проверяет, добавлен ли LanDesk в автозапуск текущего пользователя."""
    if sys.platform != "win32":
        return False
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _RUN_KEY_PATH, 0, winreg.KEY_READ) as key:
            val, _ = winreg.QueryValueEx(key, value_name)
            return bool(str(val).strip())
    except FileNotFoundError:
        return False
    except OSError:
        return False


def set_autostart(enabled: bool, mode: str = "mini", value_name: str = APP_NAME) -> None:
    """Включает или выключает автозапуск LanDesk в HKCU\\...\\Run."""
    if sys.platform != "win32":
        return
    import winreg

    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _RUN_KEY_PATH, 0, winreg.KEY_SET_VALUE) as key:
        if enabled:
            cmd = build_autostart_command(mode)
            winreg.SetValueEx(key, value_name, 0, winreg.REG_SZ, cmd)
        else:
            try:
                winreg.DeleteValue(key, value_name)
            except FileNotFoundError:
                pass
