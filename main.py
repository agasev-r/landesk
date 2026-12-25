"""Точка входа приложения LanDesk (GUI, служба Windows RDS, session worker, тихая установка)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from landesk.capture import enable_dpi_awareness
from landesk.installer import install_application, uninstall_application
from landesk.single_instance import SingleInstanceGuard
from landesk.win_service import run_session_worker, run_windows_service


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
    parser.add_argument("--no-desktop", action="store_true")
    parser.add_argument("--no-startmenu", action="store_true")
    parser.add_argument("--no-autostart", action="store_true")
    parser.add_argument("--autostart-mode", type=str, default="tray")
    args = parser.parse_args()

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
        install_application(
            create_desktop=not args.no_desktop,
            create_start_menu=not args.no_startmenu,
            enable_autostart=not args.no_autostart,
            autostart_mode=args.autostart_mode,
            scope="service" if args.install_service else "all_users",
            install_service=args.install_service,
        )
        return 0

    if args.uninstall:
        uninstall_application()
        return 0

    guard = SingleInstanceGuard()
    if not guard.acquire():
        return 0

    from landesk.ui.main_window import MainWindow

    enable_dpi_awareness()
    app = MainWindow(start_minimized=args.minimized, start_mini=args.mini, client_only=args.client_only)
    guard.start_wake_listener(app.wake_from_external)
    try:
        app.mainloop()
    finally:
        guard.release()
    return 0


if __name__ == "__main__":
    sys.exit(main())
