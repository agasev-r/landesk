"""Встроенный установщик / деинсталлятор LanDesk для Windows:
- user: %LOCALAPPDATA%\\Programs\\LanDesk (без прав администратора)
- all_users: C:\\Program Files\\LanDesk (доменные ПК, доступно обычным пользователям)
- service: C:\\Program Files\\LanDesk + служба Windows LanDeskService (Windows Server / RDS)
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Optional

from . import APP_NAME, __version__
from .assets_util import get_asset_path
from .autostart import AUTOSTART_MODES
from .config import AppConfig, get_data_dir, get_service_data_dir, write_registry_device_id
from .wts_sessions import SERVICE_NAME, is_service_installed, is_service_running, is_user_admin

_UNINSTALL_KEY = rf"Software\Microsoft\Windows\CurrentVersion\Uninstall\{APP_NAME}"
_RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
_SERVICE_DISPLAY_NAME = "LanDesk Remote Desktop Service"
_SERVICE_DESCRIPTION = "LanDesk unattended remote desktop service with multi-user session selection."


def get_install_dir() -> Path:
    local_appdata = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    return Path(local_appdata) / "Programs" / APP_NAME


def get_all_users_install_dir() -> Path:
    if sys.platform == "win32":
        pf = os.environ.get("ProgramFiles") or r"C:\Program Files"
        return Path(pf) / APP_NAME
    return Path("/opt") / APP_NAME.lower()


def get_installed_exe_path(scope: str = "user") -> Path:
    base = get_all_users_install_dir() if scope in ("all_users", "service") else get_install_dir()
    return base / f"{APP_NAME}.exe"


def is_installed() -> bool:
    return get_installed_exe_path("user").exists() or get_installed_exe_path("all_users").exists()


def is_running_from_install_dir() -> bool:
    if not getattr(sys, "frozen", False):
        return False
    try:
        cur = Path(sys.executable).resolve().parent
        candidates = [get_install_dir().resolve(), get_all_users_install_dir().resolve()]
        return cur in candidates
    except OSError:
        return False


def _desktop_dir(all_users: bool = False) -> Path:
    if all_users:
        pub = os.environ.get("PUBLIC") or r"C:\Users\Public"
        return Path(pub) / "Desktop"
    return Path(os.environ.get("USERPROFILE") or str(Path.home())) / "Desktop"


def _start_menu_dir(all_users: bool = False) -> Path:
    if all_users:
        pd = os.environ.get("PROGRAMDATA") or r"C:\ProgramData"
        return Path(pd) / "Microsoft" / "Windows" / "Start Menu" / "Programs"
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


def _grant_service_status_read_acl(service_dir: Path) -> None:
    """Разрешает обычным пользователям читать статус службы в C:\\ProgramData\\LanDesk."""
    if sys.platform != "win32":
        return
    try:
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        subprocess.run(
            ["icacls", str(service_dir), "/grant", "*S-1-5-32-545:(OI)(CI)R", "/T", "/Q"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=creationflags,
        )
    except Exception:
        pass


def install_windows_service(exe_path: Path, *, service_name: str = SERVICE_NAME) -> None:
    """Регистрирует, настраивает автоперезапуск и запускает службу Windows LanDeskService."""
    if sys.platform != "win32":
        raise OSError("Windows Service поддерживается только на Windows.")

    svc_dir = get_service_data_dir()
    svc_dir.mkdir(parents=True, exist_ok=True)
    try:
        src_cfg = get_data_dir() / "config.json"
        dst_cfg = svc_dir / "config.json"
        if src_cfg.is_file() and not dst_cfg.exists():
            shutil.copy2(src_cfg, dst_cfg)
    except OSError:
        pass
    _grant_service_status_read_acl(svc_dir)

    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    bin_path = f'"{exe_path}" --service'

    if is_service_installed(service_name):
        subprocess.run(["sc.exe", "stop", service_name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=creationflags)
        subprocess.run(
            ["sc.exe", "config", service_name, f"binPath= {bin_path}", "start= auto", f"DisplayName= {_SERVICE_DISPLAY_NAME}"],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=creationflags,
        )
    else:
        subprocess.run(
            ["sc.exe", "create", service_name, f"binPath= {bin_path}", "start= auto", f"DisplayName= {_SERVICE_DISPLAY_NAME}"],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=creationflags,
        )

    subprocess.run(
        ["sc.exe", "description", service_name, _SERVICE_DESCRIPTION],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=creationflags,
    )
    subprocess.run(
        ["sc.exe", "failure", service_name, "reset= 86400", "actions= restart/5000/restart/10000/restart/30000"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=creationflags,
    )
    subprocess.run(
        ["sc.exe", "start", service_name],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=creationflags,
    )


def _query_service_bin_path(service_name: str) -> Optional[Path]:
    if sys.platform != "win32":
        return None
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        res = subprocess.run(
            ["sc.exe", "qc", service_name],
            capture_output=True,
            text=True,
            encoding="oem",
            errors="replace",
            creationflags=creationflags,
        )
        for line in (res.stdout or "").splitlines():
            if "BINARY_PATH_NAME" in line and ":" in line:
                raw = line.split(":", 1)[1].strip()
                if raw.startswith('"'):
                    exe_str = raw.split('"', 2)[1]
                else:
                    exe_str = raw.split()[0]
                if exe_str:
                    return Path(exe_str)
    except Exception:
        pass
    return None


def stop_and_delete_service(service_name: str, wait_sec: float = 8.0) -> bool:
    """Останавливает службу Windows, дожидается завершения, убивает зависший процесс и удаляет службу."""
    if sys.platform != "win32" or not is_service_installed(service_name):
        return False
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    old_bin = _query_service_bin_path(service_name)
    try:
        subprocess.run(["sc.exe", "stop", service_name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=creationflags)
    except Exception:
        pass
    deadline = time.monotonic() + max(1.0, float(wait_sec))
    while time.monotonic() < deadline:
        if not is_service_running(service_name):
            break
        time.sleep(0.4)
    if old_bin is not None:
        try:
            _terminate_processes_using_exe(old_bin)
        except Exception:
            pass
    try:
        res = subprocess.run(["sc.exe", "delete", service_name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=creationflags)
        return res.returncode == 0
    except Exception:
        return False


def cleanup_lanrelay_artifacts() -> None:
    """Удаляет временные файлы статуса служб и пробует отключить адаптер LanRelay (best-effort)."""
    if sys.platform == "win32":
        programdata = Path(os.environ.get("PROGRAMDATA") or r"C:\ProgramData")
        for rel in (
            ("LanRelay", "service_status.json"),
            ("LanRelay", "runtime_prefs.json"),
            ("LanDesk", "service_status.json"),
        ):
            p = programdata / rel[0] / rel[1]
            try:
                p.unlink(missing_ok=True)
            except OSError:
                pass
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        for iface_name in ("LanDesk LanRelay", "LanRelay"):
            try:
                subprocess.run(
                    ["netsh", "interface", "set", "interface", iface_name, "admin=disabled"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    creationflags=creationflags,
                    timeout=6,
                )
            except Exception:
                pass


def launch_elevated_uninstall(script_name: str = "main.py") -> bool:
    """Перезапускает текущий EXE с запросом UAC для полного удаления служб и Program Files."""
    if sys.platform != "win32":
        return False
    exe = str(Path(sys.executable).resolve())
    if getattr(sys, "frozen", False):
        params = "--uninstall"
    else:
        script = str(Path(__file__).resolve().parent.parent / script_name)
        params = subprocess.list2cmdline([script, "--uninstall"])
    ok, rc = run_elevated_and_wait(exe, params)
    return bool(ok and rc == 0)


def uninstall_windows_service(service_name: str = SERVICE_NAME) -> None:
    stop_and_delete_service(service_name)


def run_elevated_and_wait(exe: str, params: str, timeout_ms: int = 120000) -> tuple[bool, int]:
    """Запускает процесс с запросом UAC (runas) и ждёт его завершения."""
    if sys.platform != "win32":
        return False, -1
    import ctypes
    from ctypes import wintypes

    SEE_MASK_NOCLOSEPROCESS = 0x00000040

    class SHELLEXECUTEINFOW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD),
            ("fMask", wintypes.ULONG),
            ("hwnd", wintypes.HWND),
            ("lpVerb", wintypes.LPCWSTR),
            ("lpFile", wintypes.LPCWSTR),
            ("lpParameters", wintypes.LPCWSTR),
            ("lpDirectory", wintypes.LPCWSTR),
            ("nShow", ctypes.c_int),
            ("hInstApp", wintypes.HINSTANCE),
            ("lpIDList", ctypes.c_void_p),
            ("lpClass", wintypes.LPCWSTR),
            ("hkeyClass", wintypes.HKEY),
            ("dwHotKey", wintypes.DWORD),
            ("hIcon", wintypes.HANDLE),
            ("hProcess", wintypes.HANDLE),
        ]

    sei = SHELLEXECUTEINFOW()
    sei.cbSize = ctypes.sizeof(SHELLEXECUTEINFOW)
    sei.fMask = SEE_MASK_NOCLOSEPROCESS
    sei.lpVerb = "runas"
    sei.lpFile = exe
    sei.lpParameters = params
    sei.nShow = 1  # SW_SHOWNORMAL

    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    shell32.ShellExecuteExW.argtypes = [ctypes.POINTER(SHELLEXECUTEINFOW)]
    shell32.ShellExecuteExW.restype = wintypes.BOOL

    if not shell32.ShellExecuteExW(ctypes.byref(sei)):
        return False, int(ctypes.get_last_error())

    h_proc = sei.hProcess
    if not h_proc:
        return True, 0
    try:
        kernel32.WaitForSingleObject(h_proc, wintypes.DWORD(timeout_ms))
        exit_code = wintypes.DWORD(0)
        kernel32.GetExitCodeProcess(h_proc, ctypes.byref(exit_code))
        return True, int(exit_code.value)
    finally:
        kernel32.CloseHandle(h_proc)


def launch_elevated_install(
    scope: str,
    *,
    create_desktop: bool = True,
    create_start_menu: bool = True,
    enable_autostart: bool = True,
    autostart_mode: str = "tray",
    install_vpn: bool = False,
    source_data_dir: Optional[Path] = None,
    wait: bool = False,
    script_name: str = "main.py",
) -> bool:
    """Перезапускает текущий EXE с запросом UAC для установки в Program Files / как службу / с VPN."""
    if sys.platform != "win32":
        return False
    import ctypes
    from ctypes import wintypes

    args = ["--install-service" if scope == "service" else "--install-all-users"]
    if install_vpn:
        args.append("--with-vpn")
    src_dir = Path(source_data_dir) if source_data_dir is not None else get_data_dir()
    args.extend(["--source-data", str(src_dir)])
    if not create_desktop:
        args.append("--no-desktop")
    if not create_start_menu:
        args.append("--no-startmenu")
    if not enable_autostart:
        args.append("--no-autostart")
    if autostart_mode:
        args.extend(["--autostart-mode", autostart_mode])

    if getattr(sys, "frozen", False):
        exe = str(Path(sys.executable).resolve())
        params = subprocess.list2cmdline(args)
    else:
        exe = str(Path(sys.executable).resolve())
        script = str(Path(__file__).resolve().parent.parent / script_name)
        params = subprocess.list2cmdline([script, *args])

    if wait:
        ok, rc = run_elevated_and_wait(exe, params)
        return bool(ok and rc == 0)

    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    shell32.ShellExecuteW.argtypes = [
        wintypes.HWND,
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        ctypes.c_int,
    ]
    shell32.ShellExecuteW.restype = ctypes.c_void_p
    res = shell32.ShellExecuteW(None, "runas", exe, params, None, 1)
    return bool(res and int(res) > 32)


def _terminate_processes_using_exe(target_exe: Path) -> None:
    """Завершает сторонние процессы, запущенные из target_exe (не трогая текущий PID)."""
    if sys.platform != "win32":
        return
    import ctypes
    from ctypes import wintypes

    try:
        want = str(target_exe.resolve()).lower()
    except OSError:
        want = str(target_exe).lower()
    my_pid = os.getpid()

    TH32CS_SNAPPROCESS = 0x00000002
    PROCESS_TERMINATE = 0x0001
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.c_size_t),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", wintypes.LONG),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", wintypes.WCHAR * 260),
        ]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
    kernel32.Process32FirstW.restype = wintypes.BOOL
    kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
    kernel32.Process32NextW.restype = wintypes.BOOL
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
    kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
    kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    kernel32.TerminateProcess.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if not snap or snap == INVALID_HANDLE_VALUE:
        return
    try:
        pe = PROCESSENTRY32W()
        pe.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        ok = kernel32.Process32FirstW(snap, ctypes.byref(pe))
        while ok:
            pid = int(pe.th32ProcessID)
            if pid and pid != my_pid:
                h = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE, False, pid)
                if h:
                    try:
                        buf_len = wintypes.DWORD(1024)
                        buf = ctypes.create_unicode_buffer(1024)
                        if kernel32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(buf_len)):
                            proc_path = buf.value.lower()
                            if proc_path == want:
                                kernel32.TerminateProcess(h, 0)
                    finally:
                        kernel32.CloseHandle(h)
            ok = kernel32.Process32NextW(snap, ctypes.byref(pe))
    finally:
        kernel32.CloseHandle(snap)


def safe_replace_exe(src_exe: Path, target_exe: Path, *, stop_services: tuple[str, ...] = ()) -> None:
    """Надёжно заменяет target_exe даже если файл занят запущенным GUI или службой Windows."""
    try:
        if src_exe.resolve() == target_exe.resolve():
            return
    except OSError:
        pass

    target_exe.parent.mkdir(parents=True, exist_ok=True)
    # Чистим старые .old файлы (лучшее усилие)
    for stale in target_exe.parent.glob(f"{target_exe.name}.old*"):
        try:
            stale.unlink(missing_ok=True)
        except OSError:
            pass

    if sys.platform == "win32" and target_exe.exists():
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        for svc in stop_services:
            if not svc:
                continue
            try:
                if is_service_installed(svc) and is_user_admin():
                    subprocess.run(
                        ["sc.exe", "stop", svc],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        creationflags=creationflags,
                    )
                    for _ in range(7):
                        if not is_service_running(svc):
                            break
                        time.sleep(0.5)
            except Exception:
                pass
        _terminate_processes_using_exe(target_exe)
        time.sleep(0.4)

    last_err: Optional[Exception] = None
    for _ in range(6):
        try:
            shutil.copy2(src_exe, target_exe)
            return
        except (PermissionError, OSError) as exc:
            last_err = exc
            time.sleep(0.35)

    # Fallback: NTFS позволяет переименовать запущенный .exe и положить новый рядом
    if target_exe.exists():
        backup = target_exe.with_name(f"{target_exe.name}.old.{int(time.time())}")
        try:
            target_exe.rename(backup)
            shutil.copy2(src_exe, target_exe)
            if sys.platform == "win32":
                try:
                    import ctypes
                    from ctypes import wintypes

                    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
                    kernel32.MoveFileExW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
                    kernel32.MoveFileExW.restype = wintypes.BOOL
                    kernel32.MoveFileExW(str(backup), None, 0x4)  # MOVEFILE_DELAY_UNTIL_REBOOT
                except Exception:
                    pass
            return
        except Exception as exc:
            last_err = exc
    if last_err is not None:
        raise last_err


def install_application(
    *,
    create_desktop: bool = True,
    create_start_menu: bool = True,
    enable_autostart: bool = True,
    autostart_mode: str = "tray",
    scope: str = "user",
    install_service: bool = False,
    install_vpn: bool = False,
    source_data_dir: Optional[Path] = None,
) -> Path:
    """Устанавливает LanDesk в выбранном режиме: user / all_users (AD Domain) / service (Windows Server RDS) + опционально VPN."""
    if sys.platform != "win32":
        raise OSError("Установка поддерживается только на Windows.")

    if install_service:
        scope = "service"
    if scope not in ("user", "all_users", "service"):
        scope = "user"
    if install_vpn and scope == "user":
        raise PermissionError("Для установки сетевых протоколов LanRelay VPN требуются права администратора.")
    all_users = scope in ("all_users", "service")
    if all_users and not is_user_admin():
        raise PermissionError("Для установки для всех пользователей или как службу требуются права администратора.")

    install_dir = get_all_users_install_dir() if all_users else get_install_dir()
    install_dir.mkdir(parents=True, exist_ok=True)
    target_exe = get_installed_exe_path(scope)

    if getattr(sys, "frozen", False):
        src_exe = Path(sys.executable).resolve()
        safe_replace_exe(src_exe, target_exe, stop_services=(SERVICE_NAME, "LanRelayService"))
        run_target = target_exe
        run_args = ""
    else:
        dev_exe = Path(__file__).resolve().parent.parent / "dist" / f"{APP_NAME}.exe"
        if dev_exe.exists():
            safe_replace_exe(dev_exe, target_exe, stop_services=(SERVICE_NAME, "LanRelayService"))
            run_target = target_exe
            run_args = ""
        else:
            py_exe = Path(sys.executable).resolve()
            pyw = py_exe.with_name("pythonw.exe")
            run_target = pyw if pyw.exists() else py_exe
            run_args = f'"{Path(__file__).resolve().parent.parent / "main.py"}"'

    # В режиме user сохраняем данные в папке установки; для all_users данные изолируются в %LOCALAPPDATA%\LanDesk каждого пользователя
    if not all_users:
        try:
            migrate_portable_data(get_data_dir(), install_dir / "data")
        except Exception:
            pass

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
            _desktop_dir(all_users=all_users) / f"{APP_NAME}.lnk",
            run_target,
            arguments=run_args,
            icon_path=icon_for_lnk,
            description=f"{APP_NAME} — Remote Desktop",
        )

    if create_start_menu:
        create_shortcut(
            _start_menu_dir(all_users=all_users) / f"{APP_NAME}.lnk",
            run_target,
            arguments=run_args,
            icon_path=icon_for_lnk,
            description=f"{APP_NAME} — Remote Desktop",
        )

    import winreg

    reg_root = winreg.HKEY_LOCAL_MACHINE if all_users else winreg.HKEY_CURRENT_USER
    if scope != "service" and enable_autostart:
        flag = AUTOSTART_MODES.get(autostart_mode, "--minimized")
        cmd_parts = [f'"{run_target}"']
        if run_args:
            cmd_parts.append(run_args)
        if flag:
            cmd_parts.append(flag)
        with winreg.OpenKey(reg_root, _RUN_KEY, 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, APP_NAME, 0, winreg.REG_SZ, " ".join(cmd_parts))

    uninstall_cmd = f'"{run_target}" {run_args} --uninstall'.strip() if run_args else f'"{run_target}" --uninstall'
    with winreg.CreateKey(reg_root, _UNINSTALL_KEY) as key:
        winreg.SetValueEx(key, "DisplayName", 0, winreg.REG_SZ, APP_NAME)
        winreg.SetValueEx(key, "DisplayVersion", 0, winreg.REG_SZ, __version__)
        winreg.SetValueEx(key, "Publisher", 0, winreg.REG_SZ, "HostNet (desk.hostnet.space)")
        winreg.SetValueEx(key, "InstallLocation", 0, winreg.REG_SZ, str(install_dir))
        winreg.SetValueEx(key, "DisplayIcon", 0, winreg.REG_SZ, str(icon_for_lnk or run_target))
        winreg.SetValueEx(key, "UninstallString", 0, winreg.REG_SZ, uninstall_cmd)
        winreg.SetValueEx(key, "NoModify", 0, winreg.REG_DWORD, 1)
        winreg.SetValueEx(key, "NoRepair", 0, winreg.REG_DWORD, 1)

    if scope == "service":
        if source_data_dir is not None:
            try:
                svc_dir = get_service_data_dir()
                svc_dir.mkdir(parents=True, exist_ok=True)
                migrate_portable_data(Path(source_data_dir), svc_dir)
            except Exception:
                pass
        install_windows_service(run_target)

    if install_vpn and is_user_admin():
        from .lanrelay_service import install_lanrelay_service

        install_lanrelay_service(
            run_target,
            service_arg="--lanrelay-service",
            source_data_dir=Path(source_data_dir) if source_data_dir is not None else get_data_dir(),
        )

    return install_dir


def _schedule_remove_dir(install_dir: Path) -> None:
    if not install_dir.exists():
        return
    is_current = False
    try:
        is_current = getattr(sys, "frozen", False) and Path(sys.executable).resolve().parent == install_dir.resolve()
    except OSError:
        pass
    if is_current:
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        subprocess.Popen(
            ["cmd", "/c", f'ping 127.0.0.1 -n 3 >nul & rmdir /s /q "{install_dir}"'],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=creationflags,
        )
    else:
        shutil.rmtree(install_dir, ignore_errors=True)


def uninstall_application() -> None:
    """Удаляет ярлыки, автозапуск, обе службы (LanDeskService + LanRelayService), адаптер, реестр и папки установки."""
    if sys.platform != "win32":
        return

    import winreg

    pf_dir = Path(os.environ.get("ProgramFiles") or r"C:\Program Files")
    lr_landesk_exe = pf_dir / "LanRelay" / f"{APP_NAME}.exe"

    needs_elevated = (
        is_service_installed(SERVICE_NAME)
        or is_service_installed("LanRelayService")
        or get_all_users_install_dir().exists()
        or lr_landesk_exe.exists()
    )
    if not is_user_admin() and needs_elevated:
        launch_elevated_uninstall("main.py")

    roots = [winreg.HKEY_CURRENT_USER]
    if is_user_admin():
        roots.append(winreg.HKEY_LOCAL_MACHINE)
        stop_and_delete_service(SERVICE_NAME)
        stop_and_delete_service("LanRelayService")
        cleanup_lanrelay_artifacts()
        for exe_name in (f"{APP_NAME}.exe", f"{APP_NAME}Client.exe"):
            _terminate_processes_using_exe(get_all_users_install_dir() / exe_name)
        if lr_landesk_exe.exists():
            _terminate_processes_using_exe(lr_landesk_exe)
            try:
                lr_landesk_exe.unlink(missing_ok=True)
            except OSError:
                pass
            lr_dir = lr_landesk_exe.parent
            if lr_dir.exists() and not (lr_dir / "LanRelay.exe").exists():
                try:
                    if not any(lr_dir.iterdir()):
                        lr_dir.rmdir()
                except OSError:
                    pass
    else:
        for exe_name in (f"{APP_NAME}.exe", f"{APP_NAME}Client.exe"):
            _terminate_processes_using_exe(get_install_dir() / exe_name)

    for root in roots:
        try:
            with winreg.OpenKey(root, _RUN_KEY, 0, winreg.KEY_SET_VALUE) as key:
                winreg.DeleteValue(key, APP_NAME)
        except OSError:
            pass
        try:
            winreg.DeleteKey(root, _UNINSTALL_KEY)
        except OSError:
            pass

    for all_users in ((False, True) if is_user_admin() else (False,)):
        for lnk in (
            _desktop_dir(all_users=all_users) / f"{APP_NAME}.lnk",
            _start_menu_dir(all_users=all_users) / f"{APP_NAME}.lnk",
        ):
            try:
                lnk.unlink(missing_ok=True)
            except OSError:
                pass

    dirs_to_remove = [get_install_dir()]
    if is_user_admin():
        dirs_to_remove.append(get_all_users_install_dir())

    for install_dir in dirs_to_remove:
        _schedule_remove_dir(install_dir)
