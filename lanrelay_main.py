"""Точка входу окремої універсальної програми LanRelay.exe (ПК / Домен AD / Служба Windows)."""

from __future__ import annotations

import argparse
import sys

from landesk.capture import enable_dpi_awareness
from landesk.lanrelay_service import (
    install_lanrelay_application,
    install_vpn_service_from_current_exe,
    run_lanrelay_service,
    uninstall_lanrelay_application,
)
from landesk.single_instance import SingleInstanceGuard


def main() -> int:
    parser = argparse.ArgumentParser(description="LanRelay — Virtual Private Network (100.64.0.0/10)")
    parser.add_argument("--minimized", action="store_true")
    parser.add_argument("--mini", action="store_true")
    parser.add_argument("--service", action="store_true", help="Run as Windows Service (LanRelayService)")
    parser.add_argument("--install-vpn-service", action="store_true", help="Install LanRelayService once (UAC)")
    parser.add_argument("--source-data", type=str, default="")
    parser.add_argument("--install-all-users", action="store_true")
    parser.add_argument("--install-service", action="store_true")
    parser.add_argument("--uninstall", action="store_true")
    parser.add_argument("--no-desktop", action="store_true")
    parser.add_argument("--no-startmenu", action="store_true")
    parser.add_argument("--no-autostart", action="store_true")
    parser.add_argument("--autostart-mode", type=str, default="tray")
    args = parser.parse_args()

    if args.service:
        return run_lanrelay_service()

    if args.install_vpn_service:
        from pathlib import Path

        src = Path(args.source_data) if args.source_data else None
        install_vpn_service_from_current_exe(source_data_dir=src, is_landesk_exe=False)
        return 0

    if args.install_service or args.install_all_users:
        install_lanrelay_application(
            create_desktop=not args.no_desktop,
            create_start_menu=not args.no_startmenu,
            enable_autostart=not args.no_autostart,
            autostart_mode=args.autostart_mode,
            scope="service" if args.install_service else "all_users",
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

    from landesk.ui.lanrelay_app import LanRelayWindow

    enable_dpi_awareness()
    app = LanRelayWindow(start_minimized=(args.minimized or args.mini))
    guard.start_wake_listener(app.wake_from_external)
    try:
        app.mainloop()
    finally:
        guard.release()
    return 0


if __name__ == "__main__":
    sys.exit(main())
