"""Точка входа приложения LanDesk (GUI, служба Windows RDS, session worker, тихая установка)."""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

from landesk.capture import enable_dpi_awareness
from landesk.config import AppConfig, get_data_dir
from landesk.installer import install_application, is_running_from_install_dir, uninstall_application
from landesk.single_instance import SingleInstanceGuard
from landesk.win_service import run_session_worker, run_windows_service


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
    parser = argparse.ArgumentParser(description="LanDesk — Remote Desktop (desk.hostnet.space)")
    parser.add_argument("--minimized", action="store_true", help="Start minimized to system tray")
    parser.add_argument("--mini", action="store_true", help="Start in compact mode")
    parser.add_argument("--uninstall", action="store_true", help="Uninstall LanDesk from this PC")
    parser.add_argument("--client-only", action="store_true", help="Run in client-only mode (no admin panel)")
    parser.add_argument("--service", action="store_true", help="Run as Windows Service (LanDeskService)")
    parser.add_argument("--lanrelay-service", action="store_true", help="Run as Windows Service (LanRelayService)")
    parser.add_argument("--install-vpn-service", action="store_true", help="Install LanRelayService once (UAC)")
    parser.add_argument("--source-data", type=str, default="")
    parser.add_argument("--session-worker", action="store_true", help="Run isolated session desktop worker")
    parser.add_argument("--ipc-port", type=int, default=0)
    parser.add_argument("--ipc-token", type=str, default="")
    parser.add_argument("--session-id", type=int, default=1)
    parser.add_argument("--client-name", type=str, default="")
    parser.add_argument("--ip-label", type=str, default="service")
    parser.add_argument("--data-dir", type=str, default="")
    parser.add_argument("--install-all-users", action="store_true", help="Install to Program Files for all domain users")
    parser.add_argument("--install-service", action="store_true", help="Install as Windows Service (RDS/Server)")
    parser.add_argument("--with-vpn", action="store_true", help="Also install LanRelay VPN protocols & service")
    parser.add_argument("--no-startup-prompt", action="store_true", help="Skip portable startup chooser dialog")
    parser.add_argument("--startup-prompt", action="store_true", help="Force showing startup chooser dialog")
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
        apply_update_in_place(src, Path(args.apply_update), app_key="landesk", restart_gui=args.restart_gui)
        return 0

    if args.service:
        return run_windows_service()

    if args.lanrelay_service:
        from landesk.lanrelay_service import run_lanrelay_service

        return run_lanrelay_service()

    if args.install_vpn_service:
        from landesk.lanrelay_service import install_vpn_service_from_current_exe

        src = Path(args.source_data) if args.source_data else None
        install_vpn_service_from_current_exe(source_data_dir=src, is_landesk_exe=True)
        return 0

    if args.session_worker:
        enable_dpi_awareness()
        return run_session_worker(
            ipc_port=args.ipc_port,
            ipc_token=args.ipc_token,
            session_id=args.session_id,
            data_dir=Path(args.data_dir) if args.data_dir else None,
            client_name=args.client_name,
            ip_label=args.ip_label,
        )

    if args.install_service or args.install_all_users:
        src = Path(args.source_data) if args.source_data else None
        install_application(
            create_desktop=not args.no_desktop,
            create_start_menu=not args.no_startmenu,
            enable_autostart=not args.no_autostart,
            autostart_mode=args.autostart_mode,
            scope="service" if args.install_service else "all_users",
            install_service=args.install_service,
            install_vpn=args.with_vpn,
            source_data_dir=src,
        )
        return 0

    if args.uninstall:
        uninstall_application()
        return 0

    guard = SingleInstanceGuard()
    if not guard.acquire():
        return 0

    enable_dpi_awareness()

    from landesk.ui.startup_dialog import run_startup_chooser, should_show_startup_prompt

    cfg = AppConfig.load(get_data_dir() / "config.json", use_registry_id=True, use_hardware_id=True)
    if should_show_startup_prompt(
        cfg,
        is_installed_dir=is_running_from_install_dir(),
        start_minimized=(args.minimized or args.mini),
        no_prompt_flag=args.no_startup_prompt,
        force_prompt_flag=args.startup_prompt,
    ):
        app_kind = "landesk_client" if args.client_only else "landesk"
        choice, installed_exe = run_startup_chooser(app_kind)
        if choice == "exit":
            guard.release()
            return 0
        if choice == "installed":
            guard.release()
            if installed_exe is not None:
                _spawn_installed_exe(installed_exe)
            return 0

    from landesk.ui.main_window import MainWindow

    app = MainWindow(start_minimized=args.minimized, start_mini=args.mini, client_only=args.client_only)
    guard.start_wake_listener(app.wake_from_external)
    try:
        app.mainloop()
    finally:
        guard.release()
    return 0


if __name__ == "__main__":
    sys.exit(main())
