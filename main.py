"""Точка входа приложения LanDesk."""

from __future__ import annotations

import argparse
import sys

from landesk.capture import enable_dpi_awareness
from landesk.installer import uninstall_application
from landesk.single_instance import SingleInstanceGuard
from landesk.ui.main_window import MainWindow


def main() -> int:
    parser = argparse.ArgumentParser(description="LanDesk — Remote Desktop (desk.hostnet.space)")
    parser.add_argument("--minimized", action="store_true", help="Start minimized to system tray")
    parser.add_argument("--mini", action="store_true", help="Start in compact mini-window (ID, IP & password)")
    parser.add_argument("--uninstall", action="store_true", help="Uninstall LanDesk from this PC")
    parser.add_argument("--client-only", action="store_true", help="Run in client-only mode (no admin panel)")
    args = parser.parse_args()

    if args.uninstall:
        uninstall_application()
        return 0

    guard = SingleInstanceGuard()
    if not guard.acquire():
        return 0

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
