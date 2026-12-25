"""Встроенный установщик / деинсталлятор LanDesk для Windows (портативный + полный режим)."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Optional

from . import APP_NAME, __version__
from .assets_util import get_asset_path
from .autostart import AUTOSTART_MODES
from .config import get_data_dir, write_registry_device_id, AppConfig

_UNINSTALL_KEY = rf"Software\Microsoft\Windows\CurrentVersion\Uninstall\{APP_NAME}"
_RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"


def get_install_dir() -> Path:
    local_appdata = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    return Path(local_appdata) / "Programs" / APP_NAME


def get_installed_exe_path() -> Path:
    return get_install_dir() / f"{APP_NAME}.exe"


def is_installed() -> bool:
    return get_installed_exe_path().exists()


def is_running_from_install_dir() -> bool:
    if not getattr(sys, "frozen", False):
        return False
    try:
        cur = Path(sys.executable).resolve().parent
        return cur == get_install_dir().resolve()
    except OSError:
        return False


def _desktop_dir() -> Path:
    return Path(os.environ.get("USERPROFILE") or str(Path.home())) / "Desktop"


def _start_menu_dir() -> Path:
    appdata = os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
    return Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs"


def create_shortcut(
    lnk_path: Path,
    target_path: Path,
    arguments: str = "",
    icon_path: Optional[Path] = None,
    description: str = APP_NAME,
) -> None:
    """Создаёт Windows-ярлык (.lnk) через WScript.Shell (поддерживает кириллицу в путях)."""
    if sys.platform != "win32":
        return
    lnk_path.parent.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["LD_LNK"] = str(lnk_path)
    env["LD_TGT"] = str(target_path)
    env["LD_ARG"] = arguments
    env["LD_DIR"] = str(target_path.parent)
    env["LD_ICO"] = str(icon_path) if icon_path and icon_path.exists() else str(target_path)
    env["LD_DSC"] = description

    ps = (
        "$ws = New-Object -ComObject WScript.Shell; "
        "$sc = $ws.CreateShortcut($env:LD_LNK); "
        "$sc.TargetPath = $env:LD_TGT; "
        "$sc.Arguments = $env:LD_ARG; "
        "$sc.WorkingDirectory = $env:LD_DIR; "
        "$sc.IconLocation = $env:LD_ICO; "
        "$sc.Description = $env:LD_DSC; "
        "$sc.Save()"
    )
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
        env=env,
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=creationflags,
    )


def migrate_portable_data(src_dir: Path, dst_dir: Path) -> int:
    """Копирует config.json, secret.key и landesk.db в папку установки, сохраняя ID и контакты."""
    copied = 0
    try:
        if src_dir.resolve() == dst_dir.resolve():
            return 0
    except OSError:
        return 0
    if (dst_dir / "config.json").exists():
        return 0
    if not src_dir.exists():
        return 0
    dst_dir.mkdir(parents=True, exist_ok=True)
    for fname in ("secret.key", "config.json", "landesk.db"):
        src_file = src_dir / fname
        dst_file = dst_dir / fname
        if src_file.is_file() and not dst_file.exists():
            try:
                shutil.copy2(src_file, dst_file)
                copied += 1
            except OSError:
                pass
    try:
        if (dst_dir / "config.json").exists():
            cfg = AppConfig.load(dst_dir / "config.json")
            if cfg.relay_room_id:
                write_registry_device_id(cfg.relay_room_id)
    except Exception:
        pass
    return copied


def install_application(
    *,
    create_desktop: bool = True,
    create_start_menu: bool = True,
    enable_autostart: bool = True,
    autostart_mode: str = "mini",
) -> Path:
    """Устанавливает LanDesk в %LOCALAPPDATA%\\Programs\\LanDesk с ярликами и реестром."""
    if sys.platform != "win32":
        raise OSError("Установка поддерживается только на Windows.")

    install_dir = get_install_dir()
    install_dir.mkdir(parents=True, exist_ok=True)
    target_exe = get_installed_exe_path()

    # Копируем текущий exe (или dist\LanDesk.exe в режиме разработки)
    if getattr(sys, "frozen", False):
        src_exe = Path(sys.executable).resolve()
        if src_exe != target_exe.resolve():
            shutil.copy2(src_exe, target_exe)
        run_target = target_exe
        run_args = ""
    else:
        dev_exe = Path(__file__).resolve().parent.parent / "dist" / f"{APP_NAME}.exe"
        if dev_exe.exists():
            shutil.copy2(dev_exe, target_exe)
            run_target = target_exe
            run_args = ""
        else:
            py_exe = Path(sys.executable).resolve()
            pyw = py_exe.with_name("pythonw.exe")
            run_target = pyw if pyw.exists() else py_exe
            run_args = f'"{Path(__file__).resolve().parent.parent / "main.py"}"'

    # Сохраняем существующий 9-значный ID, настройки и локальную БД при установке
    try:
        migrate_portable_data(get_data_dir(), install_dir / "data")
    except Exception:
        pass

    # Копируем иконку
    ico_src = get_asset_path("landesk.ico")
    ico_dest = install_dir / "landesk.ico"
    if ico_src.exists():
        try:
            shutil.copy2(ico_src, ico_dest)
        except OSError:
            pass
    icon_for_lnk = ico_dest if ico_dest.exists() else None

    if create_desktop:
        create_shortcut(
            _desktop_dir() / f"{APP_NAME}.lnk",
            run_target,
            arguments=run_args,
            icon_path=icon_for_lnk,
            description=f"{APP_NAME} — Remote Desktop",
        )

    if create_start_menu:
        create_shortcut(
            _start_menu_dir() / f"{APP_NAME}.lnk",
            run_target,
            arguments=run_args,
            icon_path=icon_for_lnk,
            description=f"{APP_NAME} — Remote Desktop",
        )

    import winreg

    flag = AUTOSTART_MODES.get(autostart_mode, "--mini")
    if enable_autostart:
        cmd_parts = [f'"{run_target}"']
        if run_args:
            cmd_parts.append(run_args)
        if flag:
            cmd_parts.append(flag)
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _RUN_KEY, 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, APP_NAME, 0, winreg.REG_SZ, " ".join(cmd_parts))

    # Регистрация в «Приложения и возможности» (текущий пользователь)
    uninstall_cmd = f'"{run_target}" {run_args} --uninstall'.strip() if run_args else f'"{run_target}" --uninstall'
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, _UNINSTALL_KEY) as key:
        winreg.SetValueEx(key, "DisplayName", 0, winreg.REG_SZ, APP_NAME)
        winreg.SetValueEx(key, "DisplayVersion", 0, winreg.REG_SZ, __version__)
        winreg.SetValueEx(key, "Publisher", 0, winreg.REG_SZ, "HostNet (desk.hostnet.space)")
        winreg.SetValueEx(key, "InstallLocation", 0, winreg.REG_SZ, str(install_dir))
        winreg.SetValueEx(key, "DisplayIcon", 0, winreg.REG_SZ, str(icon_for_lnk or run_target))
        winreg.SetValueEx(key, "UninstallString", 0, winreg.REG_SZ, uninstall_cmd)
        winreg.SetValueEx(key, "NoModify", 0, winreg.REG_DWORD, 1)
        winreg.SetValueEx(key, "NoRepair", 0, winreg.REG_DWORD, 1)

    return install_dir


def uninstall_application() -> None:
    """Удаляет ярлыки, автозапуск, запись в реестре и папку установки."""
    if sys.platform != "win32":
        return

    import winreg

    for key_path, val_name in ((_RUN_KEY, APP_NAME),):
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_SET_VALUE) as key:
                winreg.DeleteValue(key, val_name)
        except OSError:
            pass

    try:
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, _UNINSTALL_KEY)
    except OSError:
        pass

    for lnk in (_desktop_dir() / f"{APP_NAME}.lnk", _start_menu_dir() / f"{APP_NAME}.lnk"):
        try:
            lnk.unlink(missing_ok=True)
        except OSError:
            pass

    install_dir = get_install_dir()
    if install_dir.exists():
        if is_running_from_install_dir():
            # Отложенное удаление папки после завершения процесса
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            subprocess.Popen(
                ["cmd", "/c", f'ping 127.0.0.1 -n 3 >nul & rmdir /s /q "{install_dir}"'],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=creationflags,
            )
        else:
            shutil.rmtree(install_dir, ignore_errors=True)
