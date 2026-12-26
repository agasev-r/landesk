"""Точка входу окремої універсальної програми LanRelay.exe (ПК / Домен AD / Служба Windows)."""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

from landesk.capture import enable_dpi_awareness
from landesk.config import LANRELAY_REG_KEY, AppConfig, get_lanrelay_data_dir
from landesk.lanrelay_service import (
    install_lanrelay_application,
    install_vpn_service_from_current_exe,
    is_lanrelay_running_from_install_dir,
    run_lanrelay_service,
    uninstall_lanrelay_application,
)
from landesk.single_instance import SingleInstanceGuard


def _spawn_installed_exe(exe_path: Path) -> None:
    if not exe_path or not exe_path.exists():
        return
    flags = 0
    if sys.platform == "win32":
        flags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    try:
        subprocess.Popen(
            [str(exe_path), "--no-startup-prompt"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
            creationflags=flags,
            close_fds=True,
        )
    except Exception:
        pass


def main() -> int:
    parser = argparse.ArgumentParser(description="LanRelay — Virtual Private Network (100.64.0.0/10)")
    parser.add_argument("--minimized", action="store_true")
    parser.add_argument("--mini", action="store_true")
    parser.add_argument("--service", action="store_true", help="Run as Windows Service (LanRelayService)")
    parser.add_argument("--install-vpn-service", action="store_true", help="Install LanRelayService once (UAC)")
    parser.add_argument("--source-data", type=str, default="")
    parser.add_argument("--install-all-users", action="store_true")
    parser.add_argument("--install-service", action="store_true")
    parser.add_argument("--no-startup-prompt", action="store_true", help="Skip portable startup chooser dialog")
    parser.add_argument("--startup-prompt", action="store_true", help="Force showing startup chooser dialog")
    parser.add_argument("--uninstall", action="store_true")
    parser.add_argument("--no-desktop", action="store_true")
    parser.add_argument("--no-startmenu", action="store_true")
    parser.add_argument("--no-autostart", action="store_true")
    parser.add_argument("--autostart-mode", type=str, default="tray")
    parser.add_argument("--apply-update", type=str, default="", help="Replace target EXE with current binary")
    parser.add_argument("--restart-gui", action="store_true", help="Restart target GUI after --apply-update")
    args = parser.parse_args()

    if args.apply_update:
        from landesk.updater import apply_update_in_place

        src = Path(sys.executable).resolve() if getattr(sys, "frozen", False) else Path(__file__).resolve()
        apply_update_in_place(src, Path(args.apply_update), app_key="lanrelay", restart_gui=args.restart_gui)
        return 0

    if args.service:
        return run_lanrelay_service()

    if args.install_vpn_service:
        from pathlib import Path

        src = Path(args.source_data) if args.source_data else None
        install_vpn_service_from_current_exe(source_data_dir=src, is_landesk_exe=False)
        return 0

    if args.install_service or args.install_all_users:
        src = Path(args.source_data) if args.source_data else None
        install_lanrelay_application(
            create_desktop=not args.no_desktop,
            create_start_menu=not args.no_startmenu,
            enable_autostart=not args.no_autostart,
            autostart_mode=args.autostart_mode,
            scope="service" if args.install_service else "all_users",
            source_data_dir=src,
        )
        return 0

    if args.uninstall:
        uninstall_lanrelay_application()
        return 0

    guard = SingleInstanceGuard(
        mutex_name="Local\\LanRelay_SingleInstance_Mutex_v1",
        wake_event_name="Local\\LanRelay_WakeWindow_Event_v1",
    )
    if not guard.acquire():
        return 0

    enable_dpi_awareness()

    from landesk.ui.startup_dialog import run_startup_chooser, should_show_startup_prompt

    lr_data_dir = get_lanrelay_data_dir()
    cfg = AppConfig.load(
        lr_data_dir / "config.json",
        use_registry_id=True,
        use_hardware_id=True,
        registry_key=LANRELAY_REG_KEY,
        hw_namespace="LanRelay",
    )
    if should_show_startup_prompt(
        cfg,
        is_installed_dir=is_lanrelay_running_from_install_dir(),
        start_minimized=(args.minimized or args.mini),
        no_prompt_flag=args.no_startup_prompt,
        force_prompt_flag=args.startup_prompt,
    ):
        choice, installed_exe = run_startup_chooser("lanrelay", data_dir=lr_data_dir)
        if choice == "exit":
            guard.release()
            return 0
        if choice == "installed":
            guard.release()
            if installed_exe is not None:
                _spawn_installed_exe(installed_exe)
            return 0

    from landesk.ui.lanrelay_app import LanRelayWindow

    app = LanRelayWindow(start_minimized=(args.minimized or args.mini))
    guard.start_wake_listener(app.wake_from_external)
    try:
        app.mainloop()
    finally:
        guard.release()
    return 0


if __name__ == "__main__":
    sys.exit(main())
