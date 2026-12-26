"""Універсальний інсталятор і служба Windows (LanRelayService) для окремої програми LanRelay.exe."""

from __future__ import annotations

import ctypes
import json
import os
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Dict, List, Optional

from . import DEFAULT_RELAY_URL
from .autostart import is_autostart_enabled, set_autostart
from .config import LANRELAY_REG_KEY, AppConfig, SecretBox, get_lanrelay_data_dir, write_registry_device_id
from .installer import (
    _grant_service_status_read_acl,
    _schedule_remove_dir,
    _terminate_processes_using_exe,
    cleanup_lanrelay_artifacts,
    create_shortcut,
    launch_elevated_uninstall,
    safe_replace_exe,
    stop_and_delete_service,
)
from .lanrelay import LanRelayAgent
from .lanrelay_fw import LanRelayFirewall
from .wts_sessions import is_service_installed, is_service_running, is_user_admin

LANRELAY_APP_NAME = "LanRelay"
LANRELAY_SERVICE_NAME = "LanRelayService"
_LANRELAY_DISPLAY_NAME = "LanRelay Virtual Network Service"
_LANRELAY_DESCRIPTION = "LanRelay zero-trust virtual LAN (100.64.0.0/10) with VRF routing and stateful firewall."
_UNINSTALL_KEY = rf"Software\Microsoft\Windows\CurrentVersion\Uninstall\{LANRELAY_APP_NAME}"
_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0


def get_lanrelay_install_dir() -> Path:
    local_appdata = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    return Path(local_appdata) / "Programs" / LANRELAY_APP_NAME


def get_lanrelay_all_users_dir() -> Path:
    if sys.platform == "win32":
        pf = os.environ.get("ProgramFiles") or r"C:\Program Files"
        return Path(pf) / LANRELAY_APP_NAME
    return Path("/opt") / LANRELAY_APP_NAME.lower()


def get_lanrelay_service_data_dir() -> Path:
    if sys.platform == "win32":
        programdata = os.environ.get("PROGRAMDATA") or r"C:\ProgramData"
        return Path(programdata) / LANRELAY_APP_NAME
    return Path("/var/lib") / LANRELAY_APP_NAME.lower()


def get_lanrelay_installed_exe_path(scope: str = "user") -> Path:
    base = get_lanrelay_all_users_dir() if scope in ("all_users", "service") else get_lanrelay_install_dir()
    return base / f"{LANRELAY_APP_NAME}.exe"


def is_lanrelay_running_from_install_dir() -> bool:
    if not getattr(sys, "frozen", False):
        return False
    try:
        cur = Path(sys.executable).resolve().parent
        return cur in (get_lanrelay_install_dir().resolve(), get_lanrelay_all_users_dir().resolve())
    except OSError:
        return False


def get_lanrelay_runtime_prefs_path() -> Path:
    return get_lanrelay_service_data_dir() / "runtime_prefs.json"


def ensure_runtime_prefs_acl() -> None:
    """Создаёт runtime_prefs.json (только is_gateway и firewall) и разрешает обычным пользователям менять его без UAC."""
    prefs_path = get_lanrelay_runtime_prefs_path()
    prefs_path.parent.mkdir(parents=True, exist_ok=True)
    if not prefs_path.exists():
        cfg_path = get_lanrelay_service_data_dir() / "config.json"
        initial: Dict = {"is_gateway": True, "auto_connect": True, "tunnel_enabled": True, "exit_mode": "auto", "local_routes": []}
        if cfg_path.is_file():
            try:
                cfg = AppConfig.load(cfg_path, use_hardware_id=True, registry_key=LANRELAY_REG_KEY, hw_namespace="LanRelay")
                initial = {
                    "is_gateway": bool(cfg.lanrelay_is_gateway),
                    "auto_connect": bool(cfg.lanrelay_auto_connect),
                    "tunnel_enabled": bool(cfg.lanrelay_auto_connect),
                    "exit_mode": str(cfg.lanrelay_exit_mode or "auto"),
                    "local_routes": list(cfg.lanrelay_local_routes),
                    "firewall": {
                        "enabled": bool(cfg.lanrelay_fw_enabled),
                        "default_in": str(cfg.lanrelay_fw_default_in),
                        "allow_icmp": bool(cfg.lanrelay_fw_allow_icmp),
                        "rules": list(cfg.lanrelay_fw_rules),
                    },
                    "updated_at": time.time(),
                }
            except Exception:
                pass
        try:
            prefs_path.write_text(json.dumps(initial, ensure_ascii=False, indent=2), encoding="utf-8")
        except OSError:
            return
    if sys.platform == "win32" and is_user_admin():
        try:
            subprocess.run(
                ["icacls", str(prefs_path), "/grant", "*S-1-5-32-545:(M)", "/Q"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=_CREATE_NO_WINDOW,
            )
        except Exception:
            pass


def write_lanrelay_runtime_prefs(
    *,
    is_gateway: Optional[bool] = None,
    tunnel_enabled: Optional[bool] = None,
    auto_connect: Optional[bool] = None,
    exit_mode: Optional[str] = None,
    local_routes: Optional[List[Dict]] = None,
    firewall: Optional[Dict] = None,
    prefs_path: Optional[Path] = None,
) -> bool:
    """Атомарно обновляет runtime_prefs.json для передачи изменений Exit Node / VPN / Маршрутов / Firewall в LanRelayService без UAC."""
    target = Path(prefs_path) if prefs_path is not None else get_lanrelay_runtime_prefs_path()
    try:
        data: Dict = {}
        if target.is_file():
            try:
                loaded = json.loads(target.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    data = loaded
            except Exception:
                data = {}
        if is_gateway is not None:
            data["is_gateway"] = bool(is_gateway)
        if tunnel_enabled is not None:
            data["tunnel_enabled"] = bool(tunnel_enabled)
        if auto_connect is not None:
            data["auto_connect"] = bool(auto_connect)
        if exit_mode is not None:
            data["exit_mode"] = str(exit_mode or "auto").strip() or "auto"
        if local_routes is not None and isinstance(local_routes, list):
            data["local_routes"] = [dict(r) for r in local_routes if isinstance(r, dict)]
        if firewall is not None and isinstance(firewall, dict):
            data["firewall"] = {
                "enabled": bool(firewall.get("enabled", True)),
                "default_in": str(firewall.get("default_in", "allow")),
                "allow_icmp": bool(firewall.get("allow_icmp", True)),
                "rules": list(firewall.get("rules") or []),
            }
        data["updated_at"] = time.time()
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(target)
        return True
    except OSError:
        return False


def stop_lanrelay_service_tunnel(wait_sec: float = 2.5) -> bool:
    """Сигнализирует службе LanRelayService остановить туннель и ждёт перехода в stopped."""
    if not is_lanrelay_service_active():
        return False
    write_lanrelay_runtime_prefs(tunnel_enabled=False)
    deadline = time.monotonic() + max(0.2, float(wait_sec))
    while time.monotonic() < deadline:
        if not is_lanrelay_service_active():
            return True
        st = read_lanrelay_service_status() or {}
        if str(st.get("tunnel_state") or "").lower() == "stopped":
            return True
        time.sleep(0.15)
    return False


def is_lanrelay_service_active(*, max_age_sec: float = 30.0) -> bool:
    """True, если служба LanRelayService работает (по SCM или по свежему heartbeat service_status.json)."""
    if is_lanrelay_service_running():
        return True
    st = read_lanrelay_service_status()
    if not st or not st.get("running"):
        return False
    try:
        ts = float(st.get("updated_at") or 0.0)
        return ts > 0.0 and (time.time() - ts) <= max_age_sec
    except (TypeError, ValueError):
        return False


def is_lanrelay_service_installed() -> bool:
    return is_service_installed(LANRELAY_SERVICE_NAME)


def is_lanrelay_service_running() -> bool:
    return is_service_running(LANRELAY_SERVICE_NAME)


def read_lanrelay_service_status() -> Optional[Dict]:
    path = get_lanrelay_service_data_dir() / "service_status.json"
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def _write_lanrelay_service_status(payload: Dict) -> None:
    svc_dir = get_lanrelay_service_data_dir()
    svc_dir.mkdir(parents=True, exist_ok=True)
    target = svc_dir / "service_status.json"
    tmp = target.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(target)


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


def ensure_vpn_network_protocols() -> None:
    """Настраивает правила брандмауэра Windows для протокола LDR1 (UDP 5981) и транзита 100.64.0.0/10."""
    if sys.platform != "win32" or not is_user_admin():
        return
    rules = (
        ("LanRelay UDP 5981", ["netsh", "advfirewall", "firewall", "add", "rule", "name=LanRelay UDP 5981", "dir=in", "action=allow", "protocol=UDP", "localport=5981", "profile=any"]),
        ("LanRelay Gateway Transit", ["netsh", "advfirewall", "firewall", "add", "rule", "name=LanRelay Gateway Transit", "dir=in", "action=allow", "remoteip=100.64.0.0/10", "profile=any", "protocol=any"]),
    )
    for name, add_cmd in rules:
        try:
            subprocess.run(
                ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=_CREATE_NO_WINDOW,
            )
            subprocess.run(
                add_cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=_CREATE_NO_WINDOW,
            )
        except Exception:
            pass


def elevate_lanrelay_install(
    *,
    scope: str,
    create_desktop: bool = True,
    create_start_menu: bool = True,
    enable_autostart: bool = True,
    autostart_mode: str = "tray",
    source_data_dir: Optional[Path] = None,
    wait: bool = False,
) -> bool:
    if sys.platform != "win32":
        return False
    args = ["--install-service" if scope == "service" else "--install-all-users"]
    src_dir = Path(source_data_dir) if source_data_dir is not None else get_lanrelay_data_dir()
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
        script = str(Path(__file__).resolve().parent.parent / "lanrelay_main.py")
        params = subprocess.list2cmdline([script, *args])
    if wait:
        from .installer import run_elevated_and_wait

        ok, rc = run_elevated_and_wait(exe, params)
        return bool(ok and rc == 0)
    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, None, 1)
    return int(rc) > 32


def sync_user_config_to_service_dir(
    source_data_dir: Optional[Path] = None,
    service_data_dir: Optional[Path] = None,
) -> None:
    """Копирует настройки LanRelay и X25519-ключ пользователя в каталог службы (1 раз, чтобы сохранить IP и группы)."""
    src_dir = Path(source_data_dir) if source_data_dir is not None else get_lanrelay_data_dir()
    svc_dir = Path(service_data_dir) if service_data_dir is not None else get_lanrelay_service_data_dir()
    svc_dir.mkdir(parents=True, exist_ok=True)
    if src_dir.resolve() == svc_dir.resolve():
        return

    src_cfg_path = src_dir / "config.json"
    svc_cfg_path = svc_dir / "config.json"
    svc_box = SecretBox(svc_dir / "secret.key", machine_scope=True)
    svc_cfg = AppConfig.load(svc_cfg_path, use_hardware_id=True, registry_key=LANRELAY_REG_KEY, hw_namespace="LanRelay")

    if src_cfg_path.is_file():
        try:
            src_cfg = AppConfig.load(src_cfg_path, use_hardware_id=True, registry_key=LANRELAY_REG_KEY, hw_namespace="LanRelay")
            if src_cfg.relay_room_id:
                svc_cfg.relay_room_id = src_cfg.relay_room_id
            if src_cfg.relay_url:
                svc_cfg.relay_url = src_cfg.relay_url
            svc_cfg.lanrelay_udp_host = src_cfg.lanrelay_udp_host
            svc_cfg.lanrelay_udp_port = src_cfg.lanrelay_udp_port
            svc_cfg.lanrelay_is_gateway = bool(src_cfg.lanrelay_is_gateway)
            svc_cfg.lanrelay_auto_connect = bool(src_cfg.lanrelay_auto_connect)
            svc_cfg.lanrelay_exit_mode = str(src_cfg.lanrelay_exit_mode or "auto")
            svc_cfg.lanrelay_local_routes = list(src_cfg.lanrelay_local_routes)
            svc_cfg.lanrelay_fw_enabled = bool(src_cfg.lanrelay_fw_enabled)
            svc_cfg.lanrelay_fw_default_in = src_cfg.lanrelay_fw_default_in
            svc_cfg.lanrelay_fw_allow_icmp = bool(src_cfg.lanrelay_fw_allow_icmp)
            svc_cfg.lanrelay_fw_rules = list(src_cfg.lanrelay_fw_rules)
            svc_cfg.lanrelay_enabled = True
            svc_cfg.language = src_cfg.language
            src_key_file = src_dir / "secret.key"
            if src_key_file.is_file():
                src_box = SecretBox(src_key_file)
                tok = src_cfg.get_relay_token(src_box)
                if tok:
                    svc_cfg.set_relay_token(tok, svc_box)
        except Exception:
            pass
    svc_cfg.save(svc_cfg_path)
    if svc_cfg.relay_room_id:
        write_registry_device_id(svc_cfg.relay_room_id, key_path=LANRELAY_REG_KEY)

    # Перешифровываем X25519-ключ пользователя под машинный ключ службы
    src_lr_key = src_dir / "lanrelay_key.enc"
    svc_lr_key = svc_dir / "lanrelay_key.enc"
    src_secret_key = src_dir / "secret.key"
    if src_lr_key.is_file() and src_secret_key.is_file():
        try:
            src_box = SecretBox(src_secret_key)
            raw_priv = src_box.decrypt_bytes(src_lr_key.read_bytes())
            if len(raw_priv) == 32:
                svc_lr_key.write_bytes(svc_box.encrypt_bytes(raw_priv))
        except Exception:
            pass


def elevate_install_vpn_service(
    *,
    source_data_dir: Optional[Path] = None,
    is_landesk_exe: bool = False,
) -> bool:
    """Один раз запрашивает UAC для установки постоянной службы LanRelayService (дальше VPN работает без запросов)."""
    if sys.platform != "win32":
        return False
    src_dir = Path(source_data_dir) if source_data_dir is not None else get_lanrelay_data_dir()
    args = ["--install-vpn-service", "--source-data", f'"{src_dir}"']
    if getattr(sys, "frozen", False):
        exe = sys.executable
        params = " ".join(args)
    else:
        exe = sys.executable
        script_name = "main.py" if is_landesk_exe else "lanrelay_main.py"
        script = str(Path(__file__).resolve().parent.parent / script_name)
        params = f'"{script}" ' + " ".join(args)
    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, None, 1)
    return int(rc) > 32


def _get_service_binary_path(service_name: str) -> Optional[Path]:
    """Читает путь к исполняемому файлу службы Windows из sc.exe qc."""
    if sys.platform != "win32":
        return None
    try:
        proc = subprocess.run(
            ["sc.exe", "qc", service_name],
            capture_output=True,
            text=True,
            errors="replace",
            creationflags=_CREATE_NO_WINDOW,
        )
        for line in (proc.stdout or "").splitlines():
            if "BINARY_PATH_NAME" not in line:
                continue
            _, _, val = line.partition(":")
            raw = val.strip()
            if not raw:
                continue
            if raw.startswith('"'):
                end_q = raw.find('"', 1)
                exe_str = raw[1:end_q] if end_q > 1 else raw.strip('"')
            else:
                exe_str = raw.split()[0]
            if exe_str:
                return Path(exe_str)
    except Exception:
        pass
    return None


def install_lanrelay_service(
    exe_path: Path,
    *,
    service_arg: str = "--service",
    source_data_dir: Optional[Path] = None,
) -> None:
    if sys.platform != "win32":
        raise OSError("Windows Service supported on Windows only")
    svc_dir = get_lanrelay_service_data_dir()
    svc_dir.mkdir(parents=True, exist_ok=True)
    _grant_service_status_read_acl(svc_dir)
    if source_data_dir is not None:
        sync_user_config_to_service_dir(source_data_dir, svc_dir)
    ensure_runtime_prefs_acl()
    ensure_vpn_network_protocols()
    bin_path = f'"{exe_path}" {service_arg}'
    if is_lanrelay_service_installed():
        old_bin = _get_service_binary_path(LANRELAY_SERVICE_NAME)
        subprocess.run(["sc", "stop", LANRELAY_SERVICE_NAME], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=_CREATE_NO_WINDOW)
        for _ in range(5):
            if not is_lanrelay_service_running():
                break
            time.sleep(0.5)
        # Принудительно завершаем старый/зависший в START_PENDING процесс службы (включая старый путь!)
        if old_bin is not None:
            _terminate_processes_using_exe(old_bin)
        _terminate_processes_using_exe(exe_path)
        time.sleep(0.5)
        subprocess.run(["sc", "config", LANRELAY_SERVICE_NAME, "binPath=", bin_path, "start=", "auto"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=_CREATE_NO_WINDOW)
    else:
        subprocess.run(
            ["sc", "create", LANRELAY_SERVICE_NAME, "binPath=", bin_path, "start=", "auto", "DisplayName=", _LANRELAY_DISPLAY_NAME],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=_CREATE_NO_WINDOW,
        )
    subprocess.run(["sc", "description", LANRELAY_SERVICE_NAME, _LANRELAY_DESCRIPTION], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=_CREATE_NO_WINDOW)
    subprocess.run(["sc", "failure", LANRELAY_SERVICE_NAME, "reset=", "86400", "actions=", "restart/5000/restart/10000/restart/30000"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=_CREATE_NO_WINDOW)
    subprocess.run(["sc", "start", LANRELAY_SERVICE_NAME], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=_CREATE_NO_WINDOW)


def install_vpn_service_from_current_exe(
    *,
    source_data_dir: Optional[Path] = None,
    is_landesk_exe: bool = False,
) -> Path:
    """Копирует текущий exe в Program Files\\LanRelay (при необходимости), переносит конфиг и запускает службу."""
    target_dir = get_lanrelay_all_users_dir()
    target_dir.mkdir(parents=True, exist_ok=True)
    exe_name = "LanDesk.exe" if is_landesk_exe else f"{LANRELAY_APP_NAME}.exe"
    target_exe = target_dir / exe_name
    if getattr(sys, "frozen", False):
        src_exe = Path(sys.executable).resolve()
        safe_replace_exe(src_exe, target_exe, stop_services=(LANRELAY_SERVICE_NAME,))
    else:
        target_exe = Path(sys.executable).resolve()
    try:
        _grant_service_status_read_acl(target_dir)
    except Exception:
        pass
    svc_arg = "--lanrelay-service" if is_landesk_exe else "--service"
    install_lanrelay_service(target_exe, service_arg=svc_arg, source_data_dir=source_data_dir)
    return target_exe


def install_lanrelay_application(
    *,
    create_desktop: bool = True,
    create_start_menu: bool = True,
    enable_autostart: bool = True,
    autostart_mode: str = "tray",
    scope: str = "user",
    source_data_dir: Optional[Path] = None,
) -> Path:
    all_users = scope in ("all_users", "service")
    if all_users and sys.platform == "win32" and not is_user_admin():
        raise PermissionError("Administrator rights are required for all-users / service install")

    target_dir = get_lanrelay_all_users_dir() if all_users else get_lanrelay_install_dir()
    target_dir.mkdir(parents=True, exist_ok=True)
    target_exe = target_dir / f"{LANRELAY_APP_NAME}.exe"

    if getattr(sys, "frozen", False):
        src_exe = Path(sys.executable).resolve()
        safe_replace_exe(src_exe, target_exe, stop_services=(LANRELAY_SERVICE_NAME,))
    else:
        target_exe.write_bytes(b"") if not target_exe.exists() else None

    if all_users:
        try:
            _grant_service_status_read_acl(target_dir)
        except Exception:
            pass

    if sys.platform == "win32":
        if create_desktop:
            create_shortcut(_desktop_dir(all_users) / f"{LANRELAY_APP_NAME}.lnk", target_exe, description=LANRELAY_APP_NAME)
        if create_start_menu:
            create_shortcut(_start_menu_dir(all_users) / f"{LANRELAY_APP_NAME}.lnk", target_exe, description=LANRELAY_APP_NAME)
        try:
            import winreg

            hive = winreg.HKEY_LOCAL_MACHINE if all_users else winreg.HKEY_CURRENT_USER
            with winreg.CreateKey(hive, _UNINSTALL_KEY) as k:
                winreg.SetValueEx(k, "DisplayName", 0, winreg.REG_SZ, LANRELAY_APP_NAME)
                winreg.SetValueEx(k, "InstallLocation", 0, winreg.REG_SZ, str(target_dir))
                winreg.SetValueEx(k, "UninstallString", 0, winreg.REG_SZ, f'"{target_exe}" --uninstall')
                winreg.SetValueEx(k, "Publisher", 0, winreg.REG_SZ, "HostNet (lan.hostnet.space)")
        except OSError:
            pass

    if scope == "service":
        install_lanrelay_service(target_exe, source_data_dir=source_data_dir)
    elif enable_autostart:
        set_autostart(True, mode=autostart_mode, exe_path=target_exe)

    return target_exe


def uninstall_lanrelay_application() -> None:
    if sys.platform != "win32":
        return
    needs_elevated = is_lanrelay_service_installed() or get_lanrelay_all_users_dir().exists()
    if not is_user_admin() and needs_elevated:
        launch_elevated_uninstall("lanrelay_main.py")
    if is_user_admin():
        stop_and_delete_service(LANRELAY_SERVICE_NAME)
        cleanup_lanrelay_artifacts()
        _terminate_processes_using_exe(get_lanrelay_all_users_dir() / f"{LANRELAY_APP_NAME}.exe")
    else:
        _terminate_processes_using_exe(get_lanrelay_install_dir() / f"{LANRELAY_APP_NAME}.exe")

    for all_users in ((False, True) if is_user_admin() else (False,)):
        for lnk in (
            _desktop_dir(all_users) / f"{LANRELAY_APP_NAME}.lnk",
            _start_menu_dir(all_users) / f"{LANRELAY_APP_NAME}.lnk",
        ):
            try:
                lnk.unlink(missing_ok=True)
            except OSError:
                pass
        try:
            import winreg

            hive = winreg.HKEY_LOCAL_MACHINE if all_users else winreg.HKEY_CURRENT_USER
            winreg.DeleteKey(hive, _UNINSTALL_KEY)
        except OSError:
            pass
        try:
            import winreg

            hive = winreg.HKEY_LOCAL_MACHINE if all_users else winreg.HKEY_CURRENT_USER
            with winreg.OpenKey(hive, r"Software\Microsoft\Windows\CurrentVersion\Run", 0, winreg.KEY_SET_VALUE) as rk:
                winreg.DeleteValue(rk, LANRELAY_APP_NAME)
        except OSError:
            pass
    try:
        set_autostart(False)
    except Exception:
        pass

    dirs_to_remove = [get_lanrelay_install_dir()]
    if is_user_admin():
        dirs_to_remove.append(get_lanrelay_all_users_dir())
    for d in dirs_to_remove:
        _schedule_remove_dir(d)


def run_lanrelay_service() -> int:
    """Точка входу фонової служби Windows LanRelayService (24/7 тунель для серверів)."""
    stop_ev = threading.Event()
    svc_dir = get_lanrelay_service_data_dir()
    svc_dir.mkdir(parents=True, exist_ok=True)
    cfg_path = svc_dir / "config.json"
    box = SecretBox(svc_dir / "secret.key", machine_scope=True)
    cfg = AppConfig.load(cfg_path, use_hardware_id=True, registry_key=LANRELAY_REG_KEY, hw_namespace="LanRelay")
    cfg.save(cfg_path)
    write_registry_device_id(cfg.relay_room_id, key_path=LANRELAY_REG_KEY)

    fw = LanRelayFirewall.from_dict(
        {
            "enabled": cfg.lanrelay_fw_enabled,
            "default_in": cfg.lanrelay_fw_default_in,
            "allow_icmp": cfg.lanrelay_fw_allow_icmp,
            "rules": cfg.lanrelay_fw_rules,
        }
    )

    last_status_pub = [0.0]

    def _on_update(snap) -> None:
        last_status_pub[0] = time.monotonic()
        _write_lanrelay_service_status(
            {
                "running": True,
                "device_id": cfg.relay_room_id,
                "virtual_ip": snap.virtual_ip,
                "tunnel_state": snap.tunnel_state,
                "auto_connect": bool(cfg.lanrelay_auto_connect),
                "last_error": snap.last_error,
                "groups": snap.groups,
                "peers": snap.peers,
                "vrf_routes": snap.vrf_routes,
                "bypass_domains": snap.bypass_domains,
                "applied_routes": list(getattr(snap, "applied_routes", []) or []),
                "nat_status": snap.nat_status,
                "fw_stats": snap.fw_stats,
                "tx_bytes": int(snap.tx_bytes),
                "rx_bytes": int(snap.rx_bytes),
                "active_exit_hop": str(snap.active_exit_hop or ""),
                "updated_at": time.time(),
            }
        )

    def _maybe_publish_metrics() -> None:
        snap = agent.snapshot()
        if snap.tunnel_state == "active" and (time.monotonic() - last_status_pub[0]) >= 3.0:
            _on_update(snap)

    agent = LanRelayAgent(
        device_id=cfg.relay_room_id,
        relay_url=cfg.relay_url or DEFAULT_RELAY_URL,
        token=cfg.get_relay_token(box),
        secret_box=box,
        udp_host=cfg.lanrelay_udp_host,
        udp_port=cfg.lanrelay_udp_port,
        is_gateway=cfg.lanrelay_is_gateway,
        firewall=fw,
        exit_mode=cfg.lanrelay_exit_mode,
        local_routes=cfg.lanrelay_local_routes,
        key_file=svc_dir / "lanrelay_key.enc",
        on_update=_on_update,
        is_service_owner=True,
    )

    prefs_path = get_lanrelay_runtime_prefs_path()
    last_mtimes: Dict[str, float] = {"prefs": 0.0, "cfg": 0.0}
    desired_tunnel: List[Optional[bool]] = [None]

    def _reload_live_prefs() -> None:
        changed_cfg = False
        try:
            if prefs_path.is_file():
                mt = prefs_path.stat().st_mtime
                if mt != last_mtimes["prefs"]:
                    last_mtimes["prefs"] = mt
                    prefs = json.loads(prefs_path.read_text(encoding="utf-8"))
                    if isinstance(prefs, dict):
                        if "is_gateway" in prefs:
                            gw_val = bool(prefs["is_gateway"])
                            if gw_val != agent.is_gateway:
                                cfg.lanrelay_is_gateway = gw_val
                                agent.set_gateway(gw_val)
                                changed_cfg = True
                        if "auto_connect" in prefs:
                            ac_val = bool(prefs["auto_connect"])
                            if ac_val != bool(cfg.lanrelay_auto_connect):
                                cfg.lanrelay_auto_connect = ac_val
                                changed_cfg = True
                        new_em = prefs.get("exit_mode") if "exit_mode" in prefs else None
                        new_lr = prefs.get("local_routes") if "local_routes" in prefs and isinstance(prefs.get("local_routes"), list) else None
                        if new_em is not None or new_lr is not None:
                            if new_em is not None and str(new_em) != str(cfg.lanrelay_exit_mode):
                                cfg.lanrelay_exit_mode = str(new_em)
                                changed_cfg = True
                            if new_lr is not None and list(new_lr) != list(cfg.lanrelay_local_routes):
                                cfg.lanrelay_local_routes = [dict(r) for r in new_lr if isinstance(r, dict)]
                                changed_cfg = True
                            agent.set_routing_prefs(exit_mode=new_em, local_routes=new_lr)
                        if "tunnel_enabled" in prefs:
                            want_on = bool(prefs["tunnel_enabled"])
                            desired_tunnel[0] = want_on
                            cur_state = agent.snapshot().tunnel_state
                            if want_on and cur_state not in ("active", "starting"):
                                threading.Thread(target=agent.start_tunnel, daemon=True).start()
                        fw_dict = prefs.get("firewall")
                        if isinstance(fw_dict, dict):
                            new_fw = LanRelayFirewall.from_dict(fw_dict)
                            agent.firewall = new_fw
                            cfg.lanrelay_fw_enabled = bool(fw_dict.get("enabled", True))
                            cfg.lanrelay_fw_default_in = str(fw_dict.get("default_in", "allow"))
                            cfg.lanrelay_fw_allow_icmp = bool(fw_dict.get("allow_icmp", True))
                            cfg.lanrelay_fw_rules = list(fw_dict.get("rules") or [])
                            changed_cfg = True
            if desired_tunnel[0] is False:
                cur_state = agent.snapshot().tunnel_state
                if cur_state in ("active", "starting"):
                    agent.stop_tunnel()
        except Exception:
            pass

        try:
            if cfg_path.is_file() and not changed_cfg:
                mt_c = cfg_path.stat().st_mtime
                if last_mtimes["cfg"] == 0.0:
                    last_mtimes["cfg"] = mt_c
                elif mt_c != last_mtimes["cfg"]:
                    last_mtimes["cfg"] = mt_c
                    fresh = AppConfig.load(cfg_path, use_hardware_id=True, registry_key=LANRELAY_REG_KEY, hw_namespace="LanRelay")
                    if bool(fresh.lanrelay_is_gateway) != agent.is_gateway:
                        cfg.lanrelay_is_gateway = bool(fresh.lanrelay_is_gateway)
                        agent.set_gateway(cfg.lanrelay_is_gateway)
                    agent.firewall = LanRelayFirewall.from_dict(
                        {
                            "enabled": fresh.lanrelay_fw_enabled,
                            "default_in": fresh.lanrelay_fw_default_in,
                            "allow_icmp": fresh.lanrelay_fw_allow_icmp,
                            "rules": fresh.lanrelay_fw_rules,
                        }
                    )
        except Exception:
            pass

        if changed_cfg:
            try:
                cfg.save(cfg_path)
                last_mtimes["cfg"] = cfg_path.stat().st_mtime
            except Exception:
                pass

    def _start_agent_and_tunnel() -> None:
        agent.start()
        _reload_live_prefs()
        start_tunnel_now = bool(cfg.lanrelay_auto_connect)
        if prefs_path.is_file():
            try:
                p_data = json.loads(prefs_path.read_text(encoding="utf-8"))
                if isinstance(p_data, dict) and "tunnel_enabled" in p_data:
                    start_tunnel_now = bool(p_data["tunnel_enabled"])
            except Exception:
                pass
        if start_tunnel_now and agent.snapshot().tunnel_state not in ("active", "starting"):
            threading.Thread(target=agent.start_tunnel, daemon=True).start()

    # Нативна реєстрація SCM (Windows Service Control Manager) з коректними 64-бітними wintypes
    if sys.platform == "win32":
        from ctypes import wintypes

        SERVICE_WIN32_OWN_PROCESS = 0x10
        SERVICE_START_PENDING = 0x2
        SERVICE_RUNNING = 0x4
        SERVICE_STOP_PENDING = 0x3
        SERVICE_STOPPED = 0x1
        SERVICE_ACCEPT_STOP = 0x1
        SERVICE_ACCEPT_SHUTDOWN = 0x4
        SERVICE_CONTROL_STOP = 0x1
        SERVICE_CONTROL_SHUTDOWN = 0x5

        class SERVICE_STATUS(ctypes.Structure):
            _fields_ = [
                ("dwServiceType", wintypes.DWORD),
                ("dwCurrentState", wintypes.DWORD),
                ("dwControlsAccepted", wintypes.DWORD),
                ("dwWin32ExitCode", wintypes.DWORD),
                ("dwServiceSpecificExitCode", wintypes.DWORD),
                ("dwCheckPoint", wintypes.DWORD),
                ("dwWaitHint", wintypes.DWORD),
            ]

        SERVICE_MAIN_PROC = ctypes.WINFUNCTYPE(None, wintypes.DWORD, ctypes.POINTER(wintypes.LPWSTR))
        HANDLER_EX_PROC = ctypes.WINFUNCTYPE(wintypes.DWORD, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p)

        class SERVICE_TABLE_ENTRYW(ctypes.Structure):
            _fields_ = [("lpServiceName", wintypes.LPWSTR), ("lpServiceProc", SERVICE_MAIN_PROC)]

        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        advapi32.StartServiceCtrlDispatcherW.argtypes = [ctypes.POINTER(SERVICE_TABLE_ENTRYW)]
        advapi32.StartServiceCtrlDispatcherW.restype = wintypes.BOOL
        advapi32.RegisterServiceCtrlHandlerExW.argtypes = [wintypes.LPCWSTR, HANDLER_EX_PROC, ctypes.c_void_p]
        advapi32.RegisterServiceCtrlHandlerExW.restype = wintypes.HANDLE
        advapi32.SetServiceStatus.argtypes = [wintypes.HANDLE, ctypes.POINTER(SERVICE_STATUS)]
        advapi32.SetServiceStatus.restype = wintypes.BOOL

        status_handle = [wintypes.HANDLE()]

        def _set_state(state: int, accepted: int = 0, exit_code: int = 0) -> None:
            if not status_handle[0]:
                return
            st = SERVICE_STATUS(
                SERVICE_WIN32_OWN_PROCESS,
                state,
                accepted,
                exit_code,
                0,
                0,
                5000,
            )
            advapi32.SetServiceStatus(status_handle[0], ctypes.byref(st))

        @HANDLER_EX_PROC
        def _ctrl_handler(ctrl, _event_type, _event_data, _ctx):
            if ctrl in (SERVICE_CONTROL_STOP, SERVICE_CONTROL_SHUTDOWN):
                _set_state(SERVICE_STOP_PENDING)
                stop_ev.set()
            return 0

        @SERVICE_MAIN_PROC
        def _svc_main(_argc, _argv):
            h = advapi32.RegisterServiceCtrlHandlerExW(LANRELAY_SERVICE_NAME, _ctrl_handler, None)
            status_handle[0] = h
            _set_state(SERVICE_START_PENDING)
            try:
                _start_agent_and_tunnel()
                _set_state(SERVICE_RUNNING, accepted=SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN)
                while not stop_ev.is_set():
                    stop_ev.wait(0.35)
                    if not stop_ev.is_set():
                        _reload_live_prefs()
                        _maybe_publish_metrics()
            except Exception:
                _set_state(SERVICE_STOPPED, exit_code=1)
                return
            finally:
                agent.stop()
                _write_lanrelay_service_status({"running": False, "updated_at": time.time()})
            _set_state(SERVICE_STOPPED)

        table = (SERVICE_TABLE_ENTRYW * 2)()
        table[0].lpServiceName = LANRELAY_SERVICE_NAME
        table[0].lpServiceProc = _svc_main
        table[1].lpServiceName = None
        table[1].lpServiceProc = ctypes.cast(0, SERVICE_MAIN_PROC)
        ok = advapi32.StartServiceCtrlDispatcherW(table)
        if ok:
            return 0

    _start_agent_and_tunnel()
    try:
        while not stop_ev.is_set():
            stop_ev.wait(0.35)
            if not stop_ev.is_set():
                _reload_live_prefs()
                _maybe_publish_metrics()
    except KeyboardInterrupt:
        pass
    finally:
        agent.stop()
    return 0
