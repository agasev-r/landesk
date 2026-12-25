"""Диалог управления виртуальной сетью LanRelay (Android-style дашборд: 4 вкладки, Exit Node, TX/RX)."""

from __future__ import annotations

import sys
import threading
import time
from tkinter import messagebox
from typing import TYPE_CHECKING, Dict, List

import customtkinter as ctk

from ..assets_util import apply_window_icon
from ..config import get_data_dir
from ..i18n import t
from ..lanrelay import LanRelayError, LanRelaySnapshot
from ..lanrelay_service import (
    elevate_install_vpn_service,
    is_lanrelay_service_active,
    read_lanrelay_service_status,
    write_lanrelay_runtime_prefs,
)
from ..wts_sessions import is_user_admin
from . import theme
from .lanrelay_dashboard import LanRelayDashboard

if TYPE_CHECKING:
    from .main_window import MainWindow


class LanRelayDialog(ctk.CTkToplevel):
    """Окно управления LanRelay внутри LanDesk / LanDesk Client."""

    def __init__(self, master: "MainWindow") -> None:
        super().__init__(master)
        self._app = master
        self._agent = master.lanrelay_agent

        self.title(t("lr_title"))
        sw = self.winfo_screenwidth()
        sh = self.winfo_screenheight()
        w = min(600, max(480, sw - 60))
        h = min(680, max(520, sh - 80))
        self.geometry(f"{w}x{h}")
        self.minsize(480, 520)
        self.configure(fg_color=theme.BG_APP)
        self.transient(master)
        apply_window_icon(self, icon_name="lanrelay")

        self._closed = False
        self.protocol("WM_DELETE_WINDOW", self._on_close)

        self._build_ui()
        self.render_snapshot(self._agent.snapshot())
        self.after(50, self._refresh_async)
        self.after(2000, self._poll_live_status)

    def _on_close(self) -> None:
        self._closed = True
        self.destroy()

    def destroy(self) -> None:
        self._closed = True
        super().destroy()

    def _post_ui(self, fn) -> None:
        if self._closed:
            return
        self._app._enqueue_ui(lambda: fn() if not self._closed else None)

    def _build_ui(self) -> None:
        wrap = ctk.CTkFrame(self, fg_color="transparent")
        wrap.pack(fill="both", expand=True, padx=14, pady=12)

        hdr = ctk.CTkFrame(wrap, fg_color="transparent")
        hdr.pack(fill="x", pady=(0, 8))
        ctk.CTkLabel(hdr, text=t("lr_title"), font=theme.font_title(16), text_color=theme.TEXT_PRIMARY).pack(anchor="w")
        ctk.CTkLabel(
            hdr,
            text=t("lr_subtitle"),
            font=theme.font_body(10),
            text_color=theme.TEXT_SECONDARY,
            wraplength=540,
            justify="left",
        ).pack(anchor="w")

        self.dashboard = LanRelayDashboard(
            wrap,
            device_id=self._app.config.relay_room_id,
            firewall=self._agent.firewall,
            is_gateway=bool(self._app.config.lanrelay_is_gateway),
            auto_connect=bool(self._app.config.lanrelay_auto_connect),
            exit_mode=self._app.config.lanrelay_exit_mode,
            local_routes=self._app.config.lanrelay_local_routes,
            on_toggle_tunnel=self._toggle_tunnel,
            on_refresh=self._refresh_async,
            on_gateway_toggle=self._on_gateway_toggle,
            on_auto_connect_toggle=self._on_auto_connect_toggle,
            on_routes_changed=self._on_routes_changed,
            on_fw_changed=self._on_fw_changed,
            on_join_group=self._join_group,
            on_leave_group=self._leave_group,
            on_copy=lambda val: self._app._flash_status(f"{t('copied')} {val}"),
        )
        self.dashboard.pack(fill="both", expand=True)

        # Сумісність зі старими посиланнями та тестами
        self.ip_lbl = self.dashboard.ip_lbl
        self.state_lbl = self.dashboard.state_lbl
        self.tunnel_btn = self.dashboard.tunnel_btn
        self.routes_panel = self.dashboard.routes_panel
        self.firewall_panel = self.dashboard.firewall_panel
        self.tab_seg = self.dashboard.tab_seg

    def _on_tab_change(self, val: str) -> None:
        self.dashboard.set_tab(val)

    def _on_routes_changed(self, exit_mode: str, local_routes: List[Dict]) -> None:
        self._app.config.lanrelay_exit_mode = exit_mode
        self._app.config.lanrelay_local_routes = list(local_routes)
        self._app.config.save()
        write_lanrelay_runtime_prefs(exit_mode=exit_mode, local_routes=local_routes)
        self._agent.set_routing_prefs(exit_mode=exit_mode, local_routes=local_routes)

    def _on_fw_changed(self, fw) -> None:
        data = fw.to_dict()
        self._app.config.lanrelay_fw_enabled = bool(data["enabled"])
        self._app.config.lanrelay_fw_default_in = str(data["default_in"])
        self._app.config.lanrelay_fw_allow_icmp = bool(data["allow_icmp"])
        self._app.config.lanrelay_fw_rules = list(data["rules"])
        self._app.config.save()
        write_lanrelay_runtime_prefs(firewall=data)

    def _on_gateway_toggle(self, val: bool) -> None:
        self._app.config.lanrelay_is_gateway = bool(val)
        self._app.config.save()
        write_lanrelay_runtime_prefs(is_gateway=bool(val))
        self._agent.set_gateway(bool(val))

    def _on_auto_connect_toggle(self, val: bool) -> None:
        self._app.config.lanrelay_auto_connect = bool(val)
        self._app.config.save()
        write_lanrelay_runtime_prefs(auto_connect=bool(val))

    def _poll_live_status(self) -> None:
        if self._closed or not self.winfo_exists():
            return
        if is_lanrelay_service_active():
            self._refresh_async()
        else:
            self.render_snapshot(self._agent.snapshot())
        self.after(2000, self._poll_live_status)

    def _refresh_async(self) -> None:
        def worker() -> None:
            snap = self._agent.refresh_now()
            self._post_ui(lambda s=snap: self._safe_render(s))

        threading.Thread(target=worker, daemon=True).start()

    def _safe_render(self, snap: LanRelaySnapshot) -> None:
        if not self._closed and self.winfo_exists():
            self.render_snapshot(snap)

    def _prompt_install_vpn_service(self) -> None:
        self._app.config.save()
        if not messagebox.askyesno(t("warning"), t("lr_uac_install_ask"), parent=self):
            return
        src_dir = getattr(self._app, "_data_dir", None) or get_data_dir()
        if not elevate_install_vpn_service(source_data_dir=src_dir, is_landesk_exe=True):
            return
        self.dashboard.set_busy_status(t("lr_uac_installing"), disable_tunnel_btn=True)

        def _wait_svc() -> None:
            ok_svc = False
            for _ in range(24):
                time.sleep(0.5)
                if is_lanrelay_service_active():
                    ok_svc = True
                    break

            def _ui() -> None:
                if not self.winfo_exists():
                    return
                if ok_svc:
                    self.render_snapshot(self._agent.refresh_now())
                    messagebox.showinfo(t("ok"), t("lr_uac_service_ready"), parent=self)
                else:
                    self.tunnel_btn.configure(state="normal")
                    self.render_snapshot(self._agent.snapshot())

            self._post_ui(_ui)

        threading.Thread(target=_wait_svc, daemon=True).start()

    def _toggle_tunnel(self) -> None:
        if is_lanrelay_service_active():
            svc = read_lanrelay_service_status() or {}
            cur_state = str(svc.get("tunnel_state") or self._agent.snapshot().tunnel_state or "")
            want_on = cur_state not in ("active", "starting")
            write_lanrelay_runtime_prefs(tunnel_enabled=want_on)
            self._app.config.lanrelay_enabled = want_on
            self._app.config.save()
            self.dashboard.set_busy_status(t("lr_vpn_connecting") if want_on else t("lr_vpn_disconnecting"))
            self.after(1200, self._refresh_async)
            return

        snap = self._agent.snapshot()
        if snap.tunnel_state == "active":
            self._agent.stop_tunnel()
            self._app.config.lanrelay_enabled = False
            self._app.config.save()
            self.render_snapshot(self._agent.snapshot())
            return

        if sys.platform == "win32" and not is_user_admin():
            self._prompt_install_vpn_service()
            return

        self.dashboard.set_busy_status(t("lr_vpn_connecting"), disable_tunnel_btn=True)

        def worker() -> None:
            ok, err = self._agent.start_tunnel()
            if ok:
                self._app.config.lanrelay_enabled = True
                self._app.config.save()
            s = self._agent.snapshot()

            def ui() -> None:
                if not self.winfo_exists():
                    return
                self.tunnel_btn.configure(state="normal")
                self.render_snapshot(s)
                if not ok and err:
                    low = err.lower()
                    if "administrator" in low or "access" in low:
                        self._prompt_install_vpn_service()

            self._post_ui(ui)

        threading.Thread(target=worker, daemon=True).start()

    def _join_group(self, code: str) -> None:
        def worker() -> None:
            try:
                res = self._agent.join_group(code)
                gname = str((res.get("group") or {}).get("name") or code)

                def ok_ui() -> None:
                    if not self.winfo_exists():
                        return
                    self.dashboard.clear_join_entry()
                    messagebox.showinfo(t("ok"), t("lr_join_ok", name=gname), parent=self)
                    self.render_snapshot(self._agent.snapshot())

                self._post_ui(ok_ui)
            except LanRelayError as exc:
                msg = str(exc)
                self._post_ui(
                    lambda m=msg: messagebox.showerror(t("error"), t("lr_join_err", err=m), parent=self)
                    if self.winfo_exists()
                    else None
                )

        threading.Thread(target=worker, daemon=True).start()

    def _leave_group(self, gid: str, name: str) -> None:
        if not messagebox.askyesno(t("warning"), t("lr_leave_confirm", name=name), parent=self):
            return

        def worker() -> None:
            try:
                self._agent.leave_group(gid)
            except Exception:
                pass
            snap = self._agent.snapshot()
            self._post_ui(lambda s=snap: self._safe_render(s))

        threading.Thread(target=worker, daemon=True).start()

    def render_snapshot(self, snap: LanRelaySnapshot) -> None:
        self.dashboard.render_snapshot(snap)
