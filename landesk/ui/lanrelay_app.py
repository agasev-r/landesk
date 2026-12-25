"""Окрема універсальна програма LanRelay (лише віртуальні мережі 100.64.0.0/10, VRF і фаєрвол)."""

from __future__ import annotations

import queue
import sys
import threading
import time
from pathlib import Path
from tkinter import messagebox
from typing import Callable, Dict, List, Optional

import customtkinter as ctk

from .. import DEFAULT_RELAY_URL, __version__
from ..assets_util import apply_window_icon, load_tray_icon
from ..autostart import is_autostart_enabled, set_autostart
from ..config import AppConfig, SecretBox, get_data_dir
from ..i18n import get_language, set_language, t
from ..input_ctrl import set_clipboard_text
from ..lanrelay import LanRelayAgent, LanRelayError, LanRelaySnapshot
from ..lanrelay_fw import LanRelayFirewall
from ..lanrelay_service import (
    LANRELAY_APP_NAME,
    elevate_install_vpn_service,
    elevate_lanrelay_install,
    get_lanrelay_all_users_dir,
    get_lanrelay_install_dir,
    install_lanrelay_application,
    is_lanrelay_running_from_install_dir,
    is_lanrelay_service_active,
    read_lanrelay_service_status,
    uninstall_lanrelay_application,
    write_lanrelay_runtime_prefs,
)
from ..network import format_device_id
from ..wts_sessions import is_user_admin
from . import theme
from .about_dialog import AboutDialog
from .firewall_panel import FirewallPanel
from .routes_panel import RoutesPanel

try:
    import pystray
except ImportError:
    pystray = None


class LanRelayInstallDialog(ctk.CTkToplevel):
    """Універсальний майстер встановлення LanRelay (Користувач / Домен AD / Служба Windows)."""

    def __init__(self, master, on_changed: Optional[Callable[[], None]] = None) -> None:
        super().__init__(master)
        self._on_changed = on_changed
        self.title(t("lr_install_title"))
        self.geometry("460x390")
        self.minsize(420, 350)
        self.configure(fg_color=theme.BG_APP)
        self.transient(master)
        apply_window_icon(self, icon_name="lanrelay")

        wrap = ctk.CTkFrame(self, fg_color="transparent")
        wrap.pack(fill="both", expand=True, padx=16, pady=14)

        ctk.CTkLabel(wrap, text=t("lr_install_heading"), font=theme.font_title(16), text_color=theme.TEXT_PRIMARY).pack(anchor="w")
        ctk.CTkLabel(wrap, text=t("lr_install_desc"), font=theme.font_body(10), text_color=theme.TEXT_SECONDARY, wraplength=420, justify="left").pack(anchor="w", pady=(3, 10))

        self.scope_var = ctk.StringVar(value="user")
        card = ctk.CTkFrame(wrap, fg_color=theme.BG_CARD, corner_radius=10, border_width=1, border_color=theme.BORDER_SUBTLE)
        card.pack(fill="x", pady=(0, 10))
        ctk.CTkLabel(card, text=t("install_scope_lbl"), font=theme.font_body(10, bold=True), text_color=theme.TEXT_SECONDARY).pack(anchor="w", padx=12, pady=(8, 4))
        for val, key in (
            ("user", "lr_install_scope_user"),
            ("all_users", "lr_install_scope_all"),
            ("service", "lr_install_scope_service"),
        ):
            ctk.CTkRadioButton(
                card,
                text=t(key),
                variable=self.scope_var,
                value=val,
                font=theme.font_body(11),
                text_color=theme.TEXT_PRIMARY,
                command=self._update_path_lbl,
            ).pack(anchor="w", padx=12, pady=3)
        self.path_lbl = ctk.CTkLabel(card, text="", font=theme.font_mono(9), text_color=theme.TEXT_MUTED)
        self.path_lbl.pack(anchor="w", padx=12, pady=(4, 8))
        self._update_path_lbl()

        self.desktop_var = ctk.BooleanVar(value=True)
        self.startmenu_var = ctk.BooleanVar(value=True)
        self.autostart_var = ctk.BooleanVar(value=True)
        ctk.CTkCheckBox(wrap, text=t("install_desktop"), variable=self.desktop_var, checkbox_width=16, checkbox_height=16, font=theme.font_body(11)).pack(anchor="w", pady=2)
        ctk.CTkCheckBox(wrap, text=t("install_startmenu"), variable=self.startmenu_var, checkbox_width=16, checkbox_height=16, font=theme.font_body(11)).pack(anchor="w", pady=2)
        ctk.CTkCheckBox(wrap, text=t("install_autostart"), variable=self.autostart_var, checkbox_width=16, checkbox_height=16, font=theme.font_body(11)).pack(anchor="w", pady=(2, 12))

        btns = ctk.CTkFrame(wrap, fg_color="transparent")
        btns.pack(fill="x", side="bottom")
        ctk.CTkButton(btns, text=t("install_btn").replace("LanDesk", "LanRelay"), height=34, fg_color=theme.ACCENT, hover_color=theme.ACCENT_HOVER, text_color="white", corner_radius=8, font=theme.font_body(12, bold=True), command=self._do_install).pack(side="left", fill="x", expand=True, padx=(0, 6))
        ctk.CTkButton(btns, text=t("uninstall_btn"), width=96, height=34, **theme.secondary_btn_style(), font=theme.font_body(11), command=self._do_uninstall).pack(side="right")

    def _update_path_lbl(self) -> None:
        scope = self.scope_var.get()
        p = get_lanrelay_all_users_dir() if scope in ("all_users", "service") else get_lanrelay_install_dir()
        self.path_lbl.configure(text=t("install_target", path=str(p)))

    def _do_install(self) -> None:
        scope = self.scope_var.get()
        if scope in ("all_users", "service") and not is_user_admin():
            if elevate_lanrelay_install(
                scope=scope,
                create_desktop=bool(self.desktop_var.get()),
                create_start_menu=bool(self.startmenu_var.get()),
                enable_autostart=bool(self.autostart_var.get()),
                autostart_mode="tray",
            ):
                messagebox.showinfo(t("ok"), t("install_uac_started"), parent=self)
                self.destroy()
            return
        try:
            exe = install_lanrelay_application(
                create_desktop=bool(self.desktop_var.get()),
                create_start_menu=bool(self.startmenu_var.get()),
                enable_autostart=bool(self.autostart_var.get()),
                autostart_mode="tray",
                scope=scope,
            )
            messagebox.showinfo(t("ok"), t("lr_install_ok", path=str(exe.parent)), parent=self)
            if self._on_changed:
                self._on_changed()
            self.destroy()
        except Exception as exc:
            messagebox.showerror(t("error"), t("install_err", err=str(exc)), parent=self)

    def _do_uninstall(self) -> None:
        if not messagebox.askyesno(t("warning"), t("lr_uninstall_ask"), parent=self):
            return
        uninstall_lanrelay_application()
        messagebox.showinfo(t("ok"), t("lr_uninstall_ok"), parent=self)
        if self._on_changed:
            self._on_changed()
        self.destroy()


class LanRelayWindow(ctk.CTk):
    """Окреме головне вікно LanRelay.exe (без віддаленого робочого столу)."""

    def __init__(
        self,
        *,
        data_dir: Optional[Path] = None,
        enable_tray: bool = True,
        start_minimized: bool = False,
    ) -> None:
        super().__init__()
        ctk.set_appearance_mode("light")
        self._data_dir = Path(data_dir) if data_dir is not None else get_data_dir()
        self._data_dir.mkdir(parents=True, exist_ok=True)
        self.secret_box = SecretBox(self._data_dir / "secret.key")
        self._config_path = self._data_dir / "config.json"
        self.config = AppConfig.load(self._config_path, use_registry_id=True, use_hardware_id=True)
        self.config.save(self._config_path, sync_registry_id=True)
        set_language(self.config.language)

        self._ui_queue: "queue.Queue[Callable[[], None]]" = queue.Queue()
        self._quitting = False
        self._pending_wake = threading.Event()
        self._enable_tray = enable_tray and (pystray is not None)
        self._tray_icon = None
        self._lanrelay_ip = ""

        fw = LanRelayFirewall.from_dict(
            {
                "enabled": self.config.lanrelay_fw_enabled,
                "default_in": self.config.lanrelay_fw_default_in,
                "allow_icmp": self.config.lanrelay_fw_allow_icmp,
                "rules": self.config.lanrelay_fw_rules,
            }
        )
        self.agent = LanRelayAgent(
            device_id=self.config.relay_room_id,
            relay_url=self.config.relay_url or DEFAULT_RELAY_URL,
            token=self.config.get_relay_token(self.secret_box),
            secret_box=self.secret_box,
            udp_host=self.config.lanrelay_udp_host,
            udp_port=self.config.lanrelay_udp_port,
            is_gateway=self.config.lanrelay_is_gateway,
            firewall=fw,
            exit_mode=self.config.lanrelay_exit_mode,
            local_routes=self.config.lanrelay_local_routes,
            delegate_to_service=True,
            on_update=lambda s: self._enqueue_ui(lambda sn=s: self._render_snapshot(sn)),
        )

        self.title(t("lr_app_title", version=__version__))
        self.geometry("560x640")
        self.minsize(430, 500)
        self.configure(fg_color=theme.BG_APP)
        apply_window_icon(self, icon_name="lanrelay")

        self._build_ui()
        self._render_snapshot(self.agent.snapshot())
        self.protocol("WM_DELETE_WINDOW", self._on_close)

        if self._enable_tray:
            self._setup_tray()
        if start_minimized and self._enable_tray:
            self.withdraw()

        self.after(200, self._start_backend)
        self.after(100, self._poll_queue)

    def _enqueue_ui(self, fn: Callable[[], None]) -> None:
        if not self._quitting:
            self._ui_queue.put(fn)

    def wake_from_external(self) -> None:
        if not self._quitting:
            self._pending_wake.set()

    def _poll_queue(self) -> None:
        if self._quitting:
            return
        while not self._quitting:
            try:
                fn = self._ui_queue.get_nowait()
            except queue.Empty:
                break
            try:
                fn()
            except Exception:
                pass
        if self._pending_wake.is_set():
            self._pending_wake.clear()
            self._restore()
        if self.winfo_exists():
            self.after(100, self._poll_queue)

    def _start_backend(self) -> None:
        if is_lanrelay_service_active():
            svc = read_lanrelay_service_status() or {}
            if svc.get("virtual_ip"):
                self._lanrelay_ip = str(svc["virtual_ip"])
                self.ip_lbl.configure(text=self._lanrelay_ip)
            self.agent.start()
            return
        self.agent.start()
        if self.config.lanrelay_auto_connect and sys.platform == "win32" and is_user_admin():
            threading.Thread(target=self.agent.start_tunnel, daemon=True).start()

    def _build_ui(self) -> None:
        # Верхня панель
        bar = ctk.CTkFrame(self, fg_color=theme.BG_TOPBAR, height=48, corner_radius=0)
        bar.pack(fill="x", side="top")
        bar.pack_propagate(False)
        ctk.CTkFrame(self, fg_color=theme.BORDER_SUBTLE, height=1, corner_radius=0).pack(fill="x", side="top")

        brand = ctk.CTkFrame(bar, fg_color="transparent")
        brand.pack(side="left", padx=12)
        self._logo = ctk.CTkImage(light_image=load_tray_icon(56, icon_name="lanrelay"), size=(26, 26))
        ctk.CTkLabel(brand, text="", image=self._logo).pack(side="left", padx=(0, 7))
        ctk.CTkLabel(brand, text=LANRELAY_APP_NAME, font=theme.font_title(16), text_color=theme.TEXT_PRIMARY).pack(side="left")

        right = ctk.CTkFrame(bar, fg_color="transparent")
        right.pack(side="right", padx=10)
        ctk.CTkButton(right, text="UA" if get_language() == "uk" else "EN", width=34, height=28, **theme.secondary_btn_style(), font=theme.font_body(10, bold=True), command=self._toggle_lang).pack(side="left", padx=(0, 4))
        if not is_lanrelay_running_from_install_dir():
            ctk.CTkButton(right, text=t("btn_install"), width=90, height=28, fg_color=theme.RELAY_BG, hover_color=theme.BTN_SECONDARY_HOVER, text_color=theme.RELAY_TEXT, corner_radius=7, font=theme.font_body(10, bold=True), command=lambda: LanRelayInstallDialog(self, on_changed=self._refresh_autostart_btn)).pack(side="left", padx=(0, 4))
        ctk.CTkButton(right, text="ℹ", width=30, height=28, **theme.secondary_btn_style(), font=theme.font_body(12), command=lambda: AboutDialog(self)).pack(side="left", padx=(0, 4))
        if self._enable_tray:
            ctk.CTkButton(right, text=t("btn_tray_short"), width=48, height=28, **theme.secondary_btn_style(), font=theme.font_body(10, bold=True), command=self.withdraw).pack(side="left")

        wrap = ctk.CTkFrame(self, fg_color="transparent")
        wrap.pack(fill="both", expand=True, padx=14, pady=10)

        # Компактна картка ID + LanRelay IP + Тунель
        top_card = ctk.CTkFrame(wrap, fg_color=theme.BG_CARD, corner_radius=10, border_width=1, border_color=theme.BORDER_SUBTLE)
        top_card.pack(fill="x", pady=(0, 8))

        id_row = ctk.CTkFrame(top_card, fg_color=theme.BG_CARD_ALT, corner_radius=7, border_width=1, border_color=theme.BORDER_SUBTLE)
        id_row.pack(fill="x", padx=10, pady=(9, 4))
        ctk.CTkLabel(id_row, text="ID", font=theme.font_body(9, bold=True), text_color=theme.TEXT_SECONDARY, width=30, anchor="w").pack(side="left", padx=(10, 0))
        self.id_lbl = ctk.CTkLabel(id_row, text=format_device_id(self.config.relay_room_id), font=theme.font_mono(16), text_color=theme.ACCENT)
        self.id_lbl.pack(side="left", pady=4)
        ctk.CTkButton(id_row, text=t("copy"), width=52, height=22, **theme.secondary_btn_style(), font=theme.font_body(9, bold=True), command=lambda: set_clipboard_text(format_device_id(self.config.relay_room_id))).pack(side="right", padx=6)

        ip_row = ctk.CTkFrame(top_card, fg_color=theme.RELAY_BG, corner_radius=7, border_width=1, border_color=theme.ID_CARD_BORDER)
        ip_row.pack(fill="x", padx=10, pady=(0, 6))
        ctk.CTkLabel(ip_row, text="VPN", font=theme.font_body(9, bold=True), text_color=theme.RELAY_TEXT, width=30, anchor="w").pack(side="left", padx=(10, 0))
        self.ip_lbl = ctk.CTkLabel(ip_row, text=t("lr_ip_pending"), font=theme.font_mono(16), text_color=theme.RELAY_TEXT)
        self.ip_lbl.pack(side="left", pady=4)
        ctk.CTkButton(ip_row, text=t("copy"), width=52, height=22, fg_color=theme.BG_CARD, hover_color=theme.BTN_SECONDARY_HOVER, text_color=theme.TEXT_PRIMARY, border_width=1, border_color=theme.ID_CARD_BORDER, corner_radius=6, font=theme.font_body(9, bold=True), command=self._copy_ip).pack(side="right", padx=6)

        ctrl_row = ctk.CTkFrame(top_card, fg_color="transparent")
        ctrl_row.pack(fill="x", padx=10, pady=(0, 4))
        self.state_lbl = ctk.CTkLabel(ctrl_row, text=t("lr_tunnel_off"), font=theme.font_body(11, bold=True), text_color=theme.TEXT_SECONDARY)
        self.state_lbl.pack(side="left")
        self.tunnel_btn = ctk.CTkButton(ctrl_row, text=t("lr_tunnel_start"), width=136, height=26, fg_color=theme.ACCENT, hover_color=theme.ACCENT_HOVER, text_color="white", corner_radius=7, font=theme.font_body(10, bold=True), command=self._toggle_tunnel)
        self.tunnel_btn.pack(side="right")

        opt_row = ctk.CTkFrame(top_card, fg_color="transparent")
        opt_row.pack(fill="x", padx=10, pady=(0, 3))
        self.gw_var = ctk.BooleanVar(value=bool(self.config.lanrelay_is_gateway))
        ctk.CTkCheckBox(opt_row, text=t("lr_gateway_chk"), variable=self.gw_var, checkbox_width=14, checkbox_height=14, font=theme.font_body(10), command=self._on_gw_toggle).pack(side="left")
        self.autostart_btn = ctk.CTkButton(opt_row, text="", width=116, height=22, corner_radius=6, font=theme.font_body(9, bold=True), command=self._toggle_autostart)
        self.autostart_btn.pack(side="right")
        self._refresh_autostart_btn()

        opt_row2 = ctk.CTkFrame(top_card, fg_color="transparent")
        opt_row2.pack(fill="x", padx=10, pady=(0, 8))
        self.auto_conn_var = ctk.BooleanVar(value=bool(self.config.lanrelay_auto_connect))
        ctk.CTkCheckBox(opt_row2, text=t("lr_auto_connect_chk"), variable=self.auto_conn_var, checkbox_width=14, checkbox_height=14, font=theme.font_body(10), text_color=theme.TEXT_SECONDARY, command=self._on_auto_connect_toggle).pack(side="left")

        # Вкладки: Мережі / Маршрути / Фаєрвол
        self.tab_seg = ctk.CTkSegmentedButton(
            wrap,
            values=[t("lr_tab_networks"), t("lr_tab_routes"), t("lr_tab_firewall")],
            height=28,
            font=theme.font_body(11, bold=True),
            **theme.segmented_style(),
            command=self._on_tab_change,
        )
        self.tab_seg.set(t("lr_tab_networks"))
        self.tab_seg.pack(fill="x", pady=(0, 8))

        self.networks_tab = ctk.CTkFrame(wrap, fg_color="transparent")
        self.networks_tab.pack(fill="both", expand=True)

        join_card = ctk.CTkFrame(self.networks_tab, fg_color=theme.BG_CARD, corner_radius=10, border_width=1, border_color=theme.BORDER_SUBTLE)
        join_card.pack(fill="x", pady=(0, 8))
        jrow = ctk.CTkFrame(join_card, fg_color="transparent")
        jrow.pack(fill="x", padx=10, pady=8)
        self.join_entry = ctk.CTkEntry(jrow, placeholder_text=t("lr_join_ph"), height=28, font=theme.font_mono(12), **theme.entry_style())
        self.join_entry.pack(side="left", fill="x", expand=True, padx=(0, 6))
        self.join_entry.bind("<Return>", lambda _e: self._join_group())
        ctk.CTkButton(jrow, text=t("lr_join_btn"), width=102, height=28, fg_color=theme.ACCENT, hover_color=theme.ACCENT_HOVER, text_color="white", corner_radius=7, font=theme.font_body(10, bold=True), command=self._join_group).pack(side="right")

        self.scroll = ctk.CTkScrollableFrame(self.networks_tab, fg_color="transparent")
        self.scroll.pack(fill="both", expand=True)
        self.groups_box = ctk.CTkFrame(self.scroll, fg_color="transparent")
        self.groups_box.pack(fill="x", pady=(0, 8))
        self.vrf_box = ctk.CTkFrame(self.scroll, fg_color="transparent")
        self.vrf_box.pack(fill="x", pady=(0, 4))

        self.routes_panel = RoutesPanel(
            wrap,
            exit_mode=self.config.lanrelay_exit_mode,
            local_routes=self.config.lanrelay_local_routes,
            on_changed=self._on_routes_changed,
        )
        self.firewall_panel = FirewallPanel(wrap, self.agent.firewall, on_changed=self._on_fw_changed)
        self.bypass_lbl = ctk.CTkLabel(wrap, text="", font=theme.font_body(9), text_color=theme.SUCCESS)
        self.bypass_lbl.pack(anchor="w", pady=(4, 0))

    def _on_tab_change(self, val: str) -> None:
        self.networks_tab.pack_forget()
        self.routes_panel.pack_forget()
        self.firewall_panel.pack_forget()
        if val == t("lr_tab_firewall"):
            self.firewall_panel.refresh()
            self.firewall_panel.pack(fill="both", expand=True, before=self.bypass_lbl)
        elif val == t("lr_tab_routes"):
            self.routes_panel.refresh(self.agent.snapshot())
            self.routes_panel.pack(fill="both", expand=True, before=self.bypass_lbl)
        else:
            self.networks_tab.pack(fill="both", expand=True, before=self.bypass_lbl)

    def _on_routes_changed(self, exit_mode: str, local_routes: List[Dict]) -> None:
        self.config.lanrelay_exit_mode = exit_mode
        self.config.lanrelay_local_routes = list(local_routes)
        self.config.save(self._config_path)
        write_lanrelay_runtime_prefs(exit_mode=exit_mode, local_routes=local_routes)
        self.agent.set_routing_prefs(exit_mode=exit_mode, local_routes=local_routes)

    def _on_fw_changed(self, fw: LanRelayFirewall) -> None:
        data = fw.to_dict()
        self.config.lanrelay_fw_enabled = bool(data["enabled"])
        self.config.lanrelay_fw_default_in = str(data["default_in"])
        self.config.lanrelay_fw_allow_icmp = bool(data["allow_icmp"])
        self.config.lanrelay_fw_rules = list(data["rules"])
        self.config.save(self._config_path)
        write_lanrelay_runtime_prefs(firewall=data)

    def _toggle_lang(self) -> None:
        new_lang = "en" if get_language() == "uk" else "uk"
        set_language(new_lang)
        self.config.language = new_lang
        self.config.save(self._config_path)
        self.title(t("lr_app_title", version=__version__))

    def _copy_ip(self) -> None:
        if self._lanrelay_ip:
            set_clipboard_text(self._lanrelay_ip)

    def _on_gw_toggle(self) -> None:
        val = bool(self.gw_var.get())
        self.config.lanrelay_is_gateway = val
        self.config.save(self._config_path)
        write_lanrelay_runtime_prefs(is_gateway=val)
        self.agent.set_gateway(val)

    def _on_auto_connect_toggle(self) -> None:
        val = bool(self.auto_conn_var.get())
        self.config.lanrelay_auto_connect = val
        self.config.save(self._config_path)
        write_lanrelay_runtime_prefs(auto_connect=val)

    def _refresh_autostart_btn(self) -> None:
        on = is_autostart_enabled()
        self.autostart_btn.configure(
            text=t("autostart_on") if on else t("autostart_off"),
            fg_color=theme.SUCCESS_BG if on else theme.BTN_SECONDARY,
            hover_color=theme.BTN_SECONDARY_HOVER,
            text_color=theme.SUCCESS if on else theme.TEXT_SECONDARY,
        )

    def _toggle_autostart(self) -> None:
        try:
            set_autostart(not is_autostart_enabled(), mode="tray")
        except Exception:
            pass
        self._refresh_autostart_btn()

    def _prompt_install_vpn_service(self) -> None:
        self.config.save(self._config_path)
        if not messagebox.askyesno(t("warning"), t("lr_uac_install_ask"), parent=self):
            return
        if not elevate_install_vpn_service(source_data_dir=self._data_dir, is_landesk_exe=False):
            return
        self.tunnel_btn.configure(state="disabled")
        self.state_lbl.configure(text=t("lr_uac_installing"), text_color=theme.WARNING)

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
                    svc = read_lanrelay_service_status() or {}
                    if svc.get("virtual_ip"):
                        self._lanrelay_ip = str(svc["virtual_ip"])
                        self.ip_lbl.configure(text=self._lanrelay_ip)
                    self.state_lbl.configure(text=t("lr_service_active"), text_color=theme.SUCCESS)
                    messagebox.showinfo(t("ok"), t("lr_uac_service_ready"), parent=self)
                else:
                    self.tunnel_btn.configure(state="normal")
                    self._render_snapshot(self.agent.snapshot())

            self._enqueue_ui(_ui)

        threading.Thread(target=_wait_svc, daemon=True).start()

    def _toggle_tunnel(self) -> None:
        if is_lanrelay_service_active():
            svc = read_lanrelay_service_status() or {}
            cur_state = str(svc.get("tunnel_state") or self.agent.snapshot().tunnel_state or "")
            want_on = cur_state not in ("active", "starting")
            write_lanrelay_runtime_prefs(tunnel_enabled=want_on)
            self.config.lanrelay_enabled = want_on
            self.config.save(self._config_path)
            self.state_lbl.configure(
                text=t("lr_vpn_connecting") if want_on else t("lr_vpn_disconnecting"),
                text_color=theme.WARNING,
            )
            self.after(1200, lambda: threading.Thread(target=self.agent.refresh_now, daemon=True).start())
            return

        if self.agent.snapshot().tunnel_state == "active":
            self.agent.stop_tunnel()
            self._render_snapshot(self.agent.snapshot())
            return

        if sys.platform == "win32" and not is_user_admin():
            self._prompt_install_vpn_service()
            return

        self.tunnel_btn.configure(state="disabled")

        def worker() -> None:
            ok, err = self.agent.start_tunnel()
            snap = self.agent.snapshot()

            def ui() -> None:
                self.tunnel_btn.configure(state="normal")
                self._render_snapshot(snap)
                if not ok and err and ("admin" in err.lower() or "access" in err.lower()):
                    self._prompt_install_vpn_service()

            self._enqueue_ui(ui)

        threading.Thread(target=worker, daemon=True).start()

    def _join_group(self) -> None:
        code = self.join_entry.get().strip().upper()
        if not code:
            return

        def worker() -> None:
            try:
                res = self.agent.join_group(code)
                gname = str((res.get("group") or {}).get("name") or code)
                self._enqueue_ui(lambda: (self.join_entry.delete(0, "end"), messagebox.showinfo(t("ok"), t("lr_join_ok", name=gname), parent=self), self._render_snapshot(self.agent.snapshot())))
            except LanRelayError as exc:
                msg = str(exc)
                self._enqueue_ui(lambda m=msg: messagebox.showerror(t("error"), t("lr_join_err", err=m), parent=self))

        threading.Thread(target=worker, daemon=True).start()

    def _render_snapshot(self, snap: LanRelaySnapshot) -> None:
        if not self.winfo_exists():
            return
        if snap.virtual_ip:
            self._lanrelay_ip = snap.virtual_ip
        self.ip_lbl.configure(text=self._lanrelay_ip or t("lr_ip_pending"))
        if is_lanrelay_service_active():
            svc = read_lanrelay_service_status() or {}
            cur_state = str(svc.get("tunnel_state") or snap.tunnel_state or "")
            nat_txt = str(svc.get("nat_status") or snap.nat_status or "")
            if cur_state == "active":
                label = t("lr_service_active")
                if nat_txt:
                    label = f"{label} • {nat_txt}"
                self.state_lbl.configure(text=label, text_color=theme.SUCCESS)
                self.tunnel_btn.configure(text=t("lr_tunnel_stop"), state="normal", fg_color=theme.DANGER, hover_color=theme.DANGER_HOVER, text_color="white")
            elif cur_state == "starting":
                self.state_lbl.configure(text=t("lr_vpn_connecting"), text_color=theme.WARNING)
                self.tunnel_btn.configure(text=t("lr_tunnel_stop"), state="normal", fg_color=theme.DANGER, hover_color=theme.DANGER_HOVER, text_color="white")
            else:
                self.state_lbl.configure(text=t("lr_tunnel_off"), text_color=theme.TEXT_SECONDARY)
                self.tunnel_btn.configure(text=t("lr_tunnel_start"), state="normal", fg_color=theme.ACCENT, hover_color=theme.ACCENT_HOVER, text_color="white")
        elif snap.tunnel_state == "active":
            self.state_lbl.configure(text=t("lr_tunnel_on"), text_color=theme.SUCCESS)
            self.tunnel_btn.configure(text=t("lr_tunnel_stop"), state="normal", fg_color=theme.DANGER, hover_color=theme.DANGER_HOVER, text_color="white")
        else:
            self.state_lbl.configure(text=t("lr_tunnel_off"), text_color=theme.TEXT_SECONDARY)
            self.tunnel_btn.configure(text=t("lr_tunnel_start"), state="normal", fg_color=theme.ACCENT, hover_color=theme.ACCENT_HOVER, text_color="white")

        self.bypass_lbl.configure(text=f"🛡 {t('lr_bypass_badge', domains=', '.join(snap.bypass_domains or ['*.hostnet.space']))}")
        for child in self.groups_box.winfo_children():
            child.destroy()
        for child in self.vrf_box.winfo_children():
            child.destroy()

        if not snap.groups:
            ctk.CTkLabel(self.groups_box, text=t("lr_no_groups"), font=theme.font_body(10), text_color=theme.TEXT_MUTED, wraplength=480, justify="left").pack(anchor="w", padx=4, pady=4)
        else:
            peers_by_gid: Dict[str, List[Dict]] = {}
            for p in snap.peers:
                for gid in p.get("group_ids") or []:
                    peers_by_gid.setdefault(str(gid), []).append(p)
            for g in snap.groups:
                gid = str(g.get("id") or "")
                card = ctk.CTkFrame(self.groups_box, fg_color=theme.BG_CARD, corner_radius=9, border_width=1, border_color=theme.BORDER_SUBTLE)
                card.pack(fill="x", pady=(0, 6))
                ctk.CTkLabel(card, text=f"{g.get('name')} ({g.get('mode')})", font=theme.font_body(11, bold=True), text_color=theme.TEXT_PRIMARY).pack(anchor="w", padx=10, pady=(6, 3))
                for p in peers_by_gid.get(gid, []):
                    prow = ctk.CTkFrame(card, fg_color=theme.BG_CARD_ALT, corner_radius=6)
                    prow.pack(fill="x", padx=10, pady=(0, 4))
                    online = bool(p.get("online"))
                    c = theme.SUCCESS if online else theme.TEXT_MUTED
                    ctk.CTkLabel(prow, text="●", text_color=c, font=theme.font_body(11, bold=True)).pack(side="left", padx=(8, 4), pady=3)
                    ctk.CTkLabel(prow, text=str(p.get("hostname") or p.get("device_id") or ""), font=theme.font_body(10, bold=True)).pack(side="left")
                    vip = str(p.get("virtual_ip") or "")
                    ctk.CTkButton(prow, text="📋", width=24, height=20, **theme.secondary_btn_style(), font=theme.font_body(9), command=lambda v=vip: set_clipboard_text(v)).pack(side="right", padx=5)
                    ctk.CTkLabel(prow, text=vip, font=theme.font_mono(10), text_color=theme.RELAY_TEXT).pack(side="right", padx=4)

        for rt in snap.vrf_routes:
            rc = ctk.CTkFrame(self.vrf_box, fg_color=theme.BG_CARD, corner_radius=7, border_width=1, border_color=theme.BORDER_SUBTLE)
            rc.pack(fill="x", pady=(0, 3))
            ctk.CTkLabel(rc, text=f"{rt.get('kind')}: {rt.get('target')} → {rt.get('primary_ip') or rt.get('primary_device_id')}", font=theme.font_mono(10)).pack(anchor="w", padx=10, pady=4)
        if hasattr(self, "routes_panel") and self.routes_panel.winfo_ismapped():
            self.routes_panel.refresh(snap)

    def _setup_tray(self) -> None:
        if pystray is None:
            return
        menu = pystray.Menu(
            pystray.MenuItem(t("tray_open"), lambda *_: self._enqueue_ui(self._restore), default=True),
            pystray.MenuItem(t("tray_exit"), lambda *_: self._enqueue_ui(self.quit_app)),
        )
        self._tray_icon = pystray.Icon(LANRELAY_APP_NAME, load_tray_icon(64, icon_name="lanrelay"), LANRELAY_APP_NAME, menu)
        threading.Thread(target=self._tray_icon.run, daemon=True).start()

    def _restore(self) -> None:
        self.deiconify()
        self.lift()
        self.focus_force()

    def _on_close(self) -> None:
        if self._enable_tray and not self._quitting:
            self.withdraw()
            return
        self.quit_app()

    def quit_app(self) -> None:
        if self._quitting:
            return
        self._quitting = True
        try:
            self.agent.stop()
        except Exception:
            pass
        if self._tray_icon is not None:
            try:
                self._tray_icon.stop()
            except Exception:
                pass
            self._tray_icon = None
        self.destroy()
