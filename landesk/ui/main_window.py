"""Главное окно LanDesk (UA / EN, светлый дизайн, 9-значный ID, автозапуск, установщик)."""

from __future__ import annotations

import ctypes
import queue
import socket
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from ctypes import wintypes
from pathlib import Path
from tkinter import filedialog, messagebox
from typing import Callable, Dict, List, Optional

import customtkinter as ctk

from .. import APP_NAME, DEFAULT_API_URL, DEFAULT_RELAY_URL, __version__
from ..assets_util import apply_window_icon, load_tray_icon
from ..autostart import is_autostart_enabled, set_autostart
from ..client import AuthError, RemoteClient
from ..cloud_contacts import CloudApiClient, CloudApiError, CloudContactManager
from ..config import AppConfig, SecretBox, generate_device_id, get_data_dir
from ..hardware_id import derive_hardware_device_id
from ..contacts import Contact, ContactManager, HistoryEntry
from ..i18n import get_language, set_language, t
from ..input_ctrl import set_clipboard_text
from ..installer import is_running_from_install_dir
from ..network import (
    format_device_id,
    get_all_local_ips,
    get_primary_local_ip,
    parse_host_port,
    parse_relay_address,
)
from ..relay import RelayHostAgent, RelayStatus, check_relay_online, ping_relay
from ..server import HostServer
from . import theme
from .about_dialog import AboutDialog
from .account_dialog import AccountDialog
from .clipboard_fix import install_universal_shortcuts
from .confirm_dialog import ConnectingDialog, IncomingRequestDialog, SessionSelectDialog
from ..win_service import read_service_status
from ..wts_sessions import is_service_running
from .contact_dialog import ContactDialog
from .groups_dialog import GroupsDialog
from .install_dialog import InstallDialog
from .lanrelay_dialog import LanRelayDialog
from .tray_popup import TrayHoverPopup
from .password_dialog import PasswordDialog
from .viewer_window import ViewerWindow
from ..lanrelay import LanRelayAgent
from ..lanrelay_fw import LanRelayFirewall

try:
    import pystray
except ImportError:
    pystray = None


def _safe_parse_relay(text: str) -> Optional[str]:
    try:
        return parse_relay_address(text)
    except ValueError:
        return None


def _autostart_mode_map() -> Dict[str, str]:
    return {
        "tray": t("mode_tray"),
        "normal": t("mode_normal"),
    }


def _quality_map() -> Dict[str, str]:
    return {
        "fast": t("q_fast"),
        "balanced": t("q_balanced"),
        "high": t("q_high"),
    }


class SettingsDialog(ctk.CTkToplevel):
    """Окно настроек LanDesk (UA / EN, без технических терминов бэкенда)."""

    def __init__(self, master: "MainWindow") -> None:
        super().__init__(master)
        self._app = master
        cfg = master.config

        self.title(t("settings_title"))
        sw = self.winfo_screenwidth()
        sh = self.winfo_screenheight()
        w = min(480, max(360, sw - 40))
        h = min(560, max(380, sh - 80))
        x = max(0, (sw - w) // 2)
        y = max(0, (sh - h) // 2)
        self.geometry(f"{w}x{h}+{x}+{y}")
        self.minsize(360, 380)
        self.configure(fg_color=theme.BG_APP)
        apply_window_icon(self)
        self.transient(master)
        self.grab_set()

        card = ctk.CTkFrame(self, fg_color=theme.BG_CARD, corner_radius=12, border_width=1, border_color=theme.BORDER_SUBTLE)
        card.pack(fill="both", expand=True, padx=14, pady=14)

        ctk.CTkLabel(card, text=t("settings_heading"), font=theme.font_title(18), text_color=theme.TEXT_PRIMARY).pack(anchor="w", padx=18, pady=(14, 8))

        form = ctk.CTkScrollableFrame(card, fg_color="transparent")
        form.pack(fill="both", expand=True, padx=12, pady=(0, 8))

        # Язык
        row_l = ctk.CTkFrame(form, fg_color="transparent")
        row_l.pack(fill="x", padx=6, pady=5)
        ctk.CTkLabel(row_l, text=t("set_language"), font=theme.font_body(13), text_color=theme.TEXT_PRIMARY).pack(side="left")
        self.lang_menu = ctk.CTkOptionMenu(row_l, values=["Українська", "English"], width=130, height=32, **theme.option_menu_style())
        self.lang_menu.set("Українська" if cfg.language == "uk" else "English")
        self.lang_menu.pack(side="right")

        # Порт
        row_p = ctk.CTkFrame(form, fg_color="transparent")
        row_p.pack(fill="x", padx=6, pady=5)
        ctk.CTkLabel(row_p, text=t("set_port"), font=theme.font_body(13), text_color=theme.TEXT_PRIMARY).pack(side="left")
        self.port_entry = ctk.CTkEntry(row_p, width=92, height=32, **theme.entry_style())
        self.port_entry.insert(0, str(cfg.port))
        self.port_entry.pack(side="right")

        # Качество
        q_rev = _quality_map()
        row_q = ctk.CTkFrame(form, fg_color="transparent")
        row_q.pack(fill="x", padx=6, pady=5)
        ctk.CTkLabel(row_q, text=t("set_quality"), font=theme.font_body(13), text_color=theme.TEXT_PRIMARY).pack(side="left")
        self.quality_menu = ctk.CTkOptionMenu(row_q, values=list(q_rev.values()), width=130, height=32, **theme.option_menu_style())
        self.quality_menu.set(q_rev.get(cfg.default_quality, q_rev["balanced"]))
        self.quality_menu.pack(side="right")

        # FPS
        row_f = ctk.CTkFrame(form, fg_color="transparent")
        row_f.pack(fill="x", padx=6, pady=5)
        ctk.CTkLabel(row_f, text=t("set_fps"), font=theme.font_body(13), text_color=theme.TEXT_PRIMARY).pack(side="left")
        self.fps_menu = ctk.CTkOptionMenu(row_f, values=["10", "15", "20", "25", "30"], width=92, height=32, **theme.option_menu_style())
        self.fps_menu.set(str(cfg.default_fps))
        self.fps_menu.pack(side="right")

        # Тема
        row_t = ctk.CTkFrame(form, fg_color="transparent")
        row_t.pack(fill="x", padx=6, pady=5)
        ctk.CTkLabel(row_t, text=t("set_theme"), font=theme.font_body(13), text_color=theme.TEXT_PRIMARY).pack(side="left")
        self.theme_menu = ctk.CTkOptionMenu(row_t, values=[t("theme_light"), t("theme_dark")], width=130, height=32, **theme.option_menu_style())
        self.theme_menu.set(t("theme_light") if cfg.appearance == "light" else t("theme_dark"))
        self.theme_menu.pack(side="right")

        # Онлайн-подключение (URL і ключ вшиті автоматично)
        ctk.CTkFrame(form, fg_color=theme.BORDER_SUBTLE, height=1).pack(fill="x", padx=6, pady=12)
        ctk.CTkLabel(form, text=t("set_conn_section"), font=theme.font_body(11, bold=True), text_color=theme.RELAY_TEXT).pack(anchor="w", padx=6, pady=(0, 6))

        room_row = ctk.CTkFrame(form, fg_color="transparent")
        room_row.pack(fill="x", padx=6, pady=(2, 2))
        ctk.CTkLabel(room_row, text=t("set_my_id"), font=theme.font_body(12), text_color=theme.TEXT_SECONDARY).pack(side="left")
        ctk.CTkButton(room_row, text=t("btn_hw_id"), width=82, height=30, **theme.secondary_btn_style(), font=theme.font_body(11), command=self._reset_hw_id).pack(side="right", padx=(6, 0))
        self.relay_room_entry = ctk.CTkEntry(room_row, width=130, height=32, **theme.entry_style())
        self.relay_room_entry.insert(0, cfg.relay_room_id)
        self.relay_room_entry.pack(side="right")

        ctk.CTkLabel(form, text=t("set_my_id_hw_hint"), font=theme.font_body(10), text_color=theme.TEXT_MUTED, wraplength=410, justify="left").pack(anchor="w", padx=6, pady=(0, 6))

        ping_row = ctk.CTkFrame(form, fg_color="transparent")
        ping_row.pack(fill="x", padx=6, pady=(2, 6))
        self.relay_ping_btn = ctk.CTkButton(ping_row, text=t("set_test_conn"), width=175, height=30, **theme.secondary_btn_style(), font=theme.font_body(11, bold=True), command=self._test_relay_ping)
        self.relay_ping_btn.pack(side="left")
        self.relay_ping_lbl = ctk.CTkLabel(ping_row, text="", font=theme.font_body(11), text_color=theme.TEXT_MUTED)
        self.relay_ping_lbl.pack(side="left", padx=(10, 0))

        # Автозапуск Windows
        ctk.CTkFrame(form, fg_color=theme.BORDER_SUBTLE, height=1).pack(fill="x", padx=6, pady=12)
        ctk.CTkLabel(form, text=t("set_autostart_section"), font=theme.font_body(11, bold=True), text_color=theme.TEXT_SECONDARY).pack(anchor="w", padx=6, pady=(0, 6))

        self.autostart_var = ctk.BooleanVar(value=is_autostart_enabled())
        ctk.CTkCheckBox(form, text=t("set_autostart_chk"), variable=self.autostart_var, font=theme.font_body(12), text_color=theme.TEXT_PRIMARY, command=self._on_autostart_toggle).pack(anchor="w", padx=6, pady=(0, 6))

        mode_map = _autostart_mode_map()
        row_am = ctk.CTkFrame(form, fg_color="transparent")
        row_am.pack(fill="x", padx=6, pady=4)
        ctk.CTkLabel(row_am, text=t("set_autostart_mode"), font=theme.font_body(12), text_color=theme.TEXT_SECONDARY).pack(side="left")
        self.autostart_mode_menu = ctk.CTkOptionMenu(row_am, values=list(mode_map.values()), width=215, height=30, font=theme.font_body(11), **theme.option_menu_style())
        self.autostart_mode_menu.set(mode_map.get(cfg.autostart_mode, mode_map["tray"]))
        self.autostart_mode_menu.pack(side="right")
        self._on_autostart_toggle()

        # LanRelay VPN
        ctk.CTkFrame(form, fg_color=theme.BORDER_SUBTLE, height=1).pack(fill="x", padx=6, pady=12)
        ctk.CTkLabel(form, text=t("lr_vpn_section"), font=theme.font_body(11, bold=True), text_color=theme.RELAY_TEXT).pack(anchor="w", padx=6, pady=(0, 6))

        vpn_row = ctk.CTkFrame(form, fg_color="transparent")
        vpn_row.pack(fill="x", padx=6, pady=(2, 6))
        self.vpn_state_lbl = ctk.CTkLabel(vpn_row, text="", font=theme.font_body(12, bold=True), text_color=theme.TEXT_SECONDARY)
        self.vpn_state_lbl.pack(side="left")
        self.vpn_toggle_btn = ctk.CTkButton(
            vpn_row,
            text="",
            width=150,
            height=30,
            corner_radius=7,
            font=theme.font_body(11, bold=True),
            command=self._toggle_vpn_from_settings,
        )
        self.vpn_toggle_btn.pack(side="right")
        self._refresh_vpn_row()

        self.vpn_auto_var = ctk.BooleanVar(value=bool(cfg.lanrelay_auto_connect))
        ctk.CTkCheckBox(form, text=t("lr_auto_connect_chk"), variable=self.vpn_auto_var, font=theme.font_body(12), text_color=theme.TEXT_PRIMARY).pack(anchor="w", padx=6, pady=(2, 4))

        # Поведение
        ctk.CTkFrame(form, fg_color=theme.BORDER_SUBTLE, height=1).pack(fill="x", padx=6, pady=12)
        self.allow_input_var = ctk.BooleanVar(value=cfg.allow_input)
        ctk.CTkCheckBox(form, text=t("set_allow_input"), variable=self.allow_input_var, font=theme.font_body(12), text_color=theme.TEXT_PRIMARY).pack(anchor="w", padx=6, pady=4)

        self.tray_var = ctk.BooleanVar(value=cfg.minimize_to_tray)
        ctk.CTkCheckBox(form, text=t("set_minimize_tray"), variable=self.tray_var, font=theme.font_body(12), text_color=theme.TEXT_PRIMARY).pack(anchor="w", padx=6, pady=4)

        if not getattr(master, "_client_only", False):
            ctk.CTkLabel(form, text=t("set_db_path", path=self._app.contacts.db_path), font=theme.font_body(10), text_color=theme.TEXT_MUTED, wraplength=410, justify="left").pack(anchor="w", padx=6, pady=(10, 4))

        btn_row = ctk.CTkFrame(card, fg_color="transparent")
        btn_row.pack(fill="x", padx=18, pady=(4, 14))
        ctk.CTkButton(btn_row, text=t("cancel"), width=100, height=34, **theme.secondary_btn_style(), command=self.destroy).pack(side="right")
        ctk.CTkButton(btn_row, text=t("save"), width=124, height=34, fg_color=theme.ACCENT, hover_color=theme.ACCENT_HOVER, text_color="white", corner_radius=8, command=self._save).pack(side="right", padx=(0, 8))

        self.bind("<Escape>", lambda _e: self.destroy())
        self.wait_window(self)

    def _reset_hw_id(self) -> None:
        self.relay_room_entry.delete(0, "end")
        self.relay_room_entry.insert(0, derive_hardware_device_id() or generate_device_id())

    def _test_relay_ping(self) -> None:
        url = (self._app.config.relay_url or DEFAULT_RELAY_URL).strip()
        tok = self._app.config.get_relay_token(self._app.secret_box)
        self.relay_ping_btn.configure(state="disabled", text=t("set_testing"))
        self.relay_ping_lbl.configure(text="", text_color=theme.TEXT_MUTED)

        def _worker() -> None:
            ok, msg = ping_relay(url, tok, timeout=5.0)
            self.after(
                0,
                lambda: self.winfo_exists()
                and (
                    self.relay_ping_btn.configure(state="normal", text=t("set_test_conn")),
                    self.relay_ping_lbl.configure(text=f"✓ {msg}" if ok else f"✕ {msg}", text_color=theme.SUCCESS if ok else theme.DANGER),
                ),
            )

        threading.Thread(target=_worker, daemon=True).start()

    def _on_autostart_toggle(self) -> None:
        self.autostart_mode_menu.configure(state="normal" if self.autostart_var.get() else "disabled")

    def _refresh_vpn_row(self) -> None:
        from ..lanrelay_service import is_lanrelay_service_active, read_lanrelay_service_status

        if is_lanrelay_service_active():
            st = str((read_lanrelay_service_status() or {}).get("tunnel_state") or "")
        else:
            st = str(self._app.lanrelay_agent.snapshot().tunnel_state or "")
        if st == "active":
            self.vpn_state_lbl.configure(text=t("lr_tunnel_on"), text_color=theme.SUCCESS)
            self.vpn_toggle_btn.configure(text=t("lr_tunnel_stop"), fg_color=theme.DANGER, hover_color=theme.DANGER_HOVER, text_color="white")
        elif st == "starting":
            self.vpn_state_lbl.configure(text=t("lr_vpn_connecting"), text_color=theme.WARNING)
            self.vpn_toggle_btn.configure(text=t("lr_tunnel_stop"), fg_color=theme.DANGER, hover_color=theme.DANGER_HOVER, text_color="white")
        else:
            self.vpn_state_lbl.configure(text=t("lr_tunnel_off"), text_color=theme.TEXT_SECONDARY)
            self.vpn_toggle_btn.configure(text=t("lr_tunnel_start"), fg_color=theme.ACCENT, hover_color=theme.ACCENT_HOVER, text_color="white")

    def _toggle_vpn_from_settings(self) -> None:
        from ..lanrelay_service import is_lanrelay_service_active, read_lanrelay_service_status, write_lanrelay_runtime_prefs

        if is_lanrelay_service_active():
            st = str((read_lanrelay_service_status() or {}).get("tunnel_state") or "")
            want_on = st not in ("active", "starting")
            write_lanrelay_runtime_prefs(tunnel_enabled=want_on)
            self._app.config.lanrelay_enabled = want_on
            self._app.config.save(self._app._data_dir / "config.json")
            self.vpn_state_lbl.configure(
                text=t("lr_vpn_connecting") if want_on else t("lr_vpn_disconnecting"),
                text_color=theme.WARNING,
            )
            self.after(1300, lambda: self.winfo_exists() and self._refresh_vpn_row())
            return
        LanRelayDialog(self._app)
        if self.winfo_exists():
            self._refresh_vpn_row()

    def _save(self) -> None:
        raw_port = self.port_entry.get().strip()
        if not raw_port.isdigit() or not (1 <= int(raw_port) <= 65535):
            messagebox.showwarning("LanDesk", t("set_port_invalid"), parent=self)
            return
        raw_room = "".join(ch for ch in self.relay_room_entry.get() if ch.isdigit())
        if len(raw_room) != 9:
            messagebox.showwarning("LanDesk", t("set_id_invalid"), parent=self)
            return

        new_lang = "uk" if self.lang_menu.get() == "Українська" else "en"
        q_inv = {v: k for k, v in _quality_map().items()}
        m_inv = {v: k for k, v in _autostart_mode_map().items()}
        new_theme = "light" if self.theme_menu.get() == t("theme_light") else "dark"
        new_autostart = bool(self.autostart_var.get())
        new_autostart_mode = m_inv.get(self.autostart_mode_menu.get(), "tray")

        cfg = self._app.config
        old_port = cfg.port
        old_lang = cfg.language
        old_room_id = cfg.relay_room_id
        cfg.language = new_lang
        cfg.port = int(raw_port)
        cfg.default_quality = q_inv.get(self.quality_menu.get(), "balanced")
        cfg.default_fps = int(self.fps_menu.get())
        cfg.allow_input = bool(self.allow_input_var.get())
        cfg.minimize_to_tray = bool(self.tray_var.get())
        cfg.appearance = new_theme
        cfg.theme_version = 2
        cfg.autostart = new_autostart
        cfg.autostart_mode = new_autostart_mode
        cfg.lanrelay_auto_connect = bool(self.vpn_auto_var.get())
        cfg.relay_room_id = raw_room
        hw_id = derive_hardware_device_id()
        cfg.id_source = "hardware" if (hw_id and raw_room == hw_id) else "custom"
        cfg.relay_auto_connect = True
        cfg.save(self._app._data_dir / "config.json", sync_registry_id=(self._app._data_dir == get_data_dir()))
        try:
            from ..lanrelay_service import write_lanrelay_runtime_prefs

            write_lanrelay_runtime_prefs(auto_connect=cfg.lanrelay_auto_connect)
        except Exception:
            pass

        try:
            set_autostart(new_autostart, new_autostart_mode)
        except OSError as exc:
            messagebox.showwarning("LanDesk", t("autostart_err", err=exc), parent=self)

        ctk.set_appearance_mode(new_theme)
        self.destroy()

        if new_lang != old_lang:
            self._app.switch_language(new_lang)
        else:
            self._app._refresh_autostart_btn()
            self._app._refresh_relay_card()
            if self._app._tray_popup is not None and self._app._tray_popup.winfo_exists():
                self._app._tray_popup.refresh()

        if raw_room != old_room_id:
            self._app._start_relay_agent()

        if cfg.port != old_port:
            self._app.restart_server(cfg.port)


class MainWindow(ctk.CTk):
    """Главное светлое адаптивное окно LanDesk (UA / EN)."""

    def __init__(
        self,
        *,
        data_dir: Optional[Path] = None,
        start_minimized: bool = False,
        start_mini: bool = False,
        enable_tray: bool = True,
        port_override: Optional[int] = None,
        client_only: bool = False,
    ) -> None:
        super().__init__()

        self._client_only = bool(client_only)
        self._data_dir = Path(data_dir) if data_dir is not None else get_data_dir()
        self.secret_box = SecretBox(self._data_dir / "secret.key")
        self.config = AppConfig.load(self._data_dir / "config.json", use_registry_id=(data_dir is None))
        if port_override is not None:
            self.config.port = int(port_override)

        set_language(self.config.language)
        ctk.set_appearance_mode(self.config.appearance)
        ctk.set_default_color_theme("blue")
        apply_window_icon(self)
        install_universal_shortcuts(self)

        self._ui_queue: "queue.Queue[Callable[[], None]]" = queue.Queue()
        self.contacts = ContactManager(self._data_dir / "landesk.db", self.secret_box)
        self.cloud_contacts: Optional[CloudContactManager] = None
        self.server = HostServer(self.config, self.secret_box)
        self.server.on_confirm_connection = self._confirm_incoming_threadsafe
        self.server.on_client_connected = lambda _info: self._enqueue_ui(self._on_sessions_changed)
        self.server.on_client_disconnected = lambda _info: self._enqueue_ui(self._on_sessions_changed)
        self.server.on_password_changed = lambda pin: self._enqueue_ui(lambda p=pin: self._update_pin_display(p))
        self.server.on_file_received = lambda path: self._enqueue_ui(lambda p=path: self._on_file_received(p))

        self.relay_agent = RelayHostAgent(
            on_incoming_session=self.server.handle_external_transport,
            on_status_changed=lambda st: self._enqueue_ui(lambda s=st: self._on_relay_status_changed(s)),
            on_blocked=self._on_relay_blocked,
        )

        self._lanrelay_ip: str = ""
        lr_fw = LanRelayFirewall.from_dict(
            {
                "enabled": self.config.lanrelay_fw_enabled,
                "default_in": self.config.lanrelay_fw_default_in,
                "allow_icmp": self.config.lanrelay_fw_allow_icmp,
                "rules": self.config.lanrelay_fw_rules,
            }
        )
        self.lanrelay_agent = LanRelayAgent(
            device_id=self.config.relay_room_id,
            relay_url=self.config.relay_url or DEFAULT_RELAY_URL,
            token=self.config.get_relay_token(self.secret_box),
            secret_box=self.secret_box,
            udp_host=self.config.lanrelay_udp_host,
            udp_port=self.config.lanrelay_udp_port,
            is_gateway=self.config.lanrelay_is_gateway,
            firewall=lr_fw,
            exit_mode=self.config.lanrelay_exit_mode,
            local_routes=self.config.lanrelay_local_routes,
            delegate_to_service=True,
            on_update=lambda snap: self._enqueue_ui(lambda s=snap: self._on_lanrelay_updated(s)),
        )

        self._online_status: Dict[str, Optional[bool]] = {}
        self._active_viewers: List[ViewerWindow] = []
        self._tray_popup: Optional[TrayHoverPopup] = None
        self._tray_popup_visible: bool = False
        self._tray_hover_hooked: bool = False
        self._last_tray_hover_ts: float = 0.0
        self._last_tray_hover_xy: tuple[int, int] = (0, 0)
        self._last_tray_enqueue_ts: float = 0.0
        self._tray_hover_watch_id: Optional[str] = None
        self._tray_icon = None
        self._quitting = False
        self._pending_wake = threading.Event()
        self._show_custom_pw = False
        self._enable_tray = enable_tray and (pystray is not None)

        if self._client_only:
            self._ui_mode = "user"
        else:
            self._ui_mode = self.config.ui_mode if self.config.ui_mode in ("user", "admin") else "user"
        self._layout_mode: str = ""
        self._compact_tab: str = t("tab_my_pc")
        self._right_tab: str = "contacts"  # "contacts" | "history"
        self._qc_stacked: Optional[bool] = None
        self._topbar_compact: Optional[bool] = None
        self._resize_after_id: Optional[str] = None
        self._saved_search: str = ""
        self._saved_qc_ip: str = ""
        self._saved_qc_vo: bool = False

        self._local_ips = get_all_local_ips()
        self._selected_ip = get_primary_local_ip()
        if self._selected_ip not in self._local_ips:
            self._local_ips.insert(0, self._selected_ip)

        self.title(self._window_title())
        init_w = self._apply_mode_geometry(self._ui_mode, preserve_center=False)
        self.configure(fg_color=theme.BG_APP)

        self._build_all_ui(init_w)
        self._start_server()

        if self._enable_tray:
            self._setup_tray()

        self.bind("<Configure>", self._on_configure)
        self.protocol("WM_DELETE_WINDOW", self._on_window_close)

        if self.config.last_window_mode == "mini":
            self.config.last_window_mode = "normal"
        if (start_minimized or start_mini) and self._enable_tray:
            self.withdraw()

        if (self.config.relay_url or DEFAULT_RELAY_URL) and self.config.relay_room_id:
            self.after(250, self._start_relay_agent)
            self.after(350, self._start_lanrelay_backend)

        if not self._client_only:
            self.after(650, self.refresh_all_statuses)
        self.after(150, self._poll_wake)
        if not self._client_only and self.config.get_cloud_token(self.secret_box):
            self.after(450, self._restore_cloud_session_async)
        self.after(5000, self._check_update_async)

    def _start_lanrelay_backend(self) -> None:
        self.lanrelay_agent.start()
        try:
            from ..lanrelay_service import is_lanrelay_service_active, write_lanrelay_runtime_prefs

            if self.config.lanrelay_auto_connect and is_lanrelay_service_active():
                write_lanrelay_runtime_prefs(tunnel_enabled=True)
        except Exception:
            pass

    def _check_update_async(self) -> None:
        if getattr(self, "_quitting", False) or not self.winfo_exists():
            return
        app_key = "landesk_client" if self._client_only else "landesk"

        def _worker() -> None:
            try:
                from ..updater import check_for_update

                info = check_for_update(app_key, __version__)
                if info is not None and not getattr(self, "_quitting", False):
                    def _prompt() -> None:
                        if self.winfo_exists() and not getattr(self, "_quitting", False):
                            from .update_dialog import UpdateDialog

                            UpdateDialog(self, info, icon_name="landesk")

                    self.after(0, _prompt)
            except Exception:
                pass

        threading.Thread(target=_worker, daemon=True, name="LanDesk-AutoUpdateCheck").start()

    def _window_title(self) -> str:
        return t("client_app_title", version=__version__) if self._client_only else t("app_title", version=__version__)

    def _apply_mode_geometry(self, mode: str, *, preserve_center: bool = False) -> int:
        sw = self.winfo_screenwidth()
        sh = self.winfo_screenheight()
        if mode == "user":
            w = min(416, max(360, sw - 40))
            if self._client_only:
                h = min(588, max(460, sh - 60))
                self.minsize(min(360, max(320, sw - 40)), min(460, max(360, sh - 80)))
            else:
                h = min(548, max(440, sh - 60))
                self.minsize(min(360, max(320, sw - 40)), min(440, max(360, sh - 80)))
        else:
            w = max(760, min(1020, int(sw * 0.84)))
            h = max(520, min(650, int(sh * 0.86)))
            self.minsize(min(680, max(360, sw - 40)), min(480, max(340, sh - 60)))

        if preserve_center:
            try:
                cx = self.winfo_x() + self.winfo_width() // 2
                cy = self.winfo_y() + self.winfo_height() // 2
                x = max(0, min(sw - w, cx - w // 2))
                y = max(0, min(sh - h, cy - h // 2))
            except Exception:
                x = max(0, (sw - w) // 2)
                y = max(0, (sh - h) // 2)
        else:
            x = max(0, (sw - w) // 2)
            y = max(0, (sh - h) // 2)
        self.geometry(f"{w}x{h}+{x}+{y}")
        return w

    def _capture_transient_inputs(self) -> None:
        if hasattr(self, "search_entry") and self.search_entry.winfo_exists():
            self._saved_search = self.search_entry.get()
        if hasattr(self, "qc_ip_entry") and self.qc_ip_entry.winfo_exists():
            self._saved_qc_ip = self.qc_ip_entry.get()
        if hasattr(self, "qc_view_only_var"):
            self._saved_qc_vo = bool(self.qc_view_only_var.get())

    def _rebuild_window_ui(self, target_w: int) -> None:
        for child in list(self.winfo_children()):
            if child is self._tray_popup:
                continue
            if isinstance(child, ctk.CTkToplevel):
                continue
            child.destroy()

        self._build_all_ui(target_w)
        if self._ui_mode == "admin":
            if self._saved_search and hasattr(self, "search_entry") and self.search_entry.winfo_exists():
                self.search_entry.insert(0, self._saved_search)
                self._refresh_contacts_ui()
            if self._saved_qc_ip and hasattr(self, "qc_ip_entry") and self.qc_ip_entry.winfo_exists():
                self.qc_ip_entry.insert(0, self._saved_qc_ip)
            if hasattr(self, "qc_view_only_var"):
                self.qc_view_only_var.set(self._saved_qc_vo)

    def set_ui_mode(self, mode: str, *, persist: bool = True) -> None:
        """Перемикає інтерфейс між компактним режимом користувача та повною панеллю адміна."""
        if mode not in ("user", "admin"):
            return
        if self._client_only and mode != "user":
            return
        if mode == self._ui_mode and persist:
            return
        self._capture_transient_inputs()
        self._ui_mode = mode
        if persist:
            self.config.ui_mode = mode
            self.config.save(self._data_dir / "config.json")
        if self._resize_after_id is not None:
            try:
                self.after_cancel(self._resize_after_id)
            except Exception:
                pass
            self._resize_after_id = None
        target_w = self._apply_mode_geometry(mode, preserve_center=True)
        self._rebuild_window_ui(target_w)
        if mode == "admin":
            self.refresh_all_statuses()
        if self._enable_tray:
            self._rebuild_tray_menu()

    def _build_all_ui(self, width: int) -> None:
        self._layout_mode = ""
        self._qc_stacked = None
        self._topbar_compact = None
        self._compact_tab = t("tab_my_pc")
        self.title(self._window_title())

        self._build_topbar()
        if self._ui_mode == "user":
            self._build_user_body()
        else:
            self._build_body()
            self._apply_responsive_layout(width)
        self._apply_password_mode_ui()
        self._refresh_contacts_ui()
        self._refresh_autostart_btn()
        self._refresh_account_btn()
        self._refresh_relay_card()
        self._update_server_status_text()

    def switch_language(self, lang: str) -> None:
        """Мгновенно переключает язык интерфейса (uk / en) без перезапуска."""
        if lang not in ("uk", "en"):
            return
        set_language(lang)
        self.config.language = lang
        self.config.save(self._data_dir / "config.json")

        self._capture_transient_inputs()
        cur_w = max(360, self.winfo_width() or (404 if self._ui_mode == "user" else 960))

        if self._tray_popup is not None and self._tray_popup.winfo_exists():
            self._tray_popup.refresh()

        self._rebuild_window_ui(cur_w)

        if self._enable_tray:
            self._rebuild_tray_menu()

    def _toggle_language(self) -> None:
        self.switch_language("en" if get_language() == "uk" else "uk")

    # ------------------------------------------------------------------
    # Построение интерфейса
    # ------------------------------------------------------------------

    def _build_topbar(self) -> None:
        bar = ctk.CTkFrame(self, fg_color=theme.BG_TOPBAR, height=48, corner_radius=0)
        bar.pack(fill="x", side="top")
        bar.pack_propagate(False)
        ctk.CTkFrame(self, fg_color=theme.BORDER_SUBTLE, height=1, corner_radius=0).pack(fill="x", side="top")

        brand = ctk.CTkFrame(bar, fg_color="transparent")
        brand.pack(side="left", padx=12)

        self._topbar_logo = ctk.CTkImage(light_image=load_tray_icon(56), size=(28, 28))
        ctk.CTkLabel(brand, text="", image=self._topbar_logo).pack(side="left", padx=(0, 7))
        ctk.CTkLabel(brand, text=APP_NAME, font=theme.font_title(16), text_color=theme.TEXT_PRIMARY).pack(side="left")

        self.lan_badge: Optional[ctk.CTkLabel] = None
        if self._ui_mode == "admin":
            self.lan_badge = ctk.CTkLabel(
                brand,
                text="desk.hostnet.space",
                font=theme.font_body(9, bold=True),
                text_color=theme.BADGE_TEXT,
                fg_color=theme.BADGE_BG,
                corner_radius=5,
                padx=6,
                pady=1,
            )
            self.lan_badge.pack(side="left", padx=(7, 0))

        self.server_status_label = ctk.CTkLabel(
            brand,
            text=t("server_starting"),
            font=theme.font_body(10, bold=True),
            text_color=theme.WARNING,
            fg_color=theme.WARNING_BG,
            corner_radius=999,
            padx=8,
            pady=2,
        )
        if self._ui_mode == "user":
            self.server_status_label.pack(side="left", padx=(8, 0))

        right = ctk.CTkFrame(bar, fg_color="transparent")
        right.pack(side="right", padx=10)

        self.install_btn: Optional[ctk.CTkButton] = None
        self.account_btn: Optional[ctk.CTkButton] = None
        self.lanrelay_btn: Optional[ctk.CTkButton] = None
        self.about_btn: Optional[ctk.CTkButton] = None
        self.mini_btn: Optional[ctk.CTkButton] = None
        self.mode_btn: Optional[ctk.CTkButton] = None
        self.settings_btn: Optional[ctk.CTkButton] = None
        self.tray_btn: Optional[ctk.CTkButton] = None

        if self._ui_mode == "user":
            self.lanrelay_btn = ctk.CTkButton(
                right,
                text="🌐",
                width=30,
                height=28,
                **theme.secondary_btn_style(),
                font=theme.font_body(12),
                command=lambda: LanRelayDialog(self),
            )
            self.lanrelay_btn.pack(side="left", padx=(0, 4))

            if self._client_only:
                self.settings_btn = ctk.CTkButton(
                    right,
                    text="⚙",
                    width=32,
                    height=28,
                    **theme.secondary_btn_style(),
                    font=theme.font_body(13),
                    command=lambda: SettingsDialog(self),
                )
                self.settings_btn.pack(side="left", padx=(0, 4))

                self.about_btn = ctk.CTkButton(
                    right,
                    text="ℹ",
                    width=30,
                    height=28,
                    **theme.secondary_btn_style(),
                    font=theme.font_body(12),
                    command=lambda: AboutDialog(self),
                )
                self.about_btn.pack(side="left", padx=(0, 4))
            else:
                self.mode_btn = ctk.CTkButton(
                    right,
                    text=t("btn_mode_admin"),
                    width=82,
                    height=28,
                    fg_color=theme.ADMIN_PILL_BG,
                    hover_color=theme.BTN_SECONDARY_HOVER,
                    text_color=theme.ADMIN_PILL_TEXT,
                    border_width=1,
                    border_color=theme.ID_CARD_BORDER,
                    corner_radius=7,
                    font=theme.font_body(11, bold=True),
                    command=lambda: self.set_ui_mode("admin"),
                )
                self.mode_btn.pack(side="left", padx=(0, 5))

            self.lang_btn = ctk.CTkButton(
                right,
                text="UA" if get_language() == "uk" else "EN",
                width=34,
                height=28,
                **theme.secondary_btn_style(),
                font=theme.font_body(10, bold=True),
                command=self._toggle_language,
            )
            self.lang_btn.pack(side="left", padx=(0, 5 if self._enable_tray else 0))

            if self._enable_tray:
                self.tray_btn = ctk.CTkButton(right, text=t("btn_tray_short"), width=48, height=28, **theme.secondary_btn_style(), font=theme.font_body(10, bold=True), command=self.withdraw)
                self.tray_btn.pack(side="left")
            return

        # Режим адміна — повний набір інструментів
        self.server_status_label.pack(side="left", padx=(8, 0))

        self.mode_btn = ctk.CTkButton(
            right,
            text=t("btn_mode_user"),
            width=102,
            height=28,
            fg_color=theme.ADMIN_PILL_BG,
            hover_color=theme.BTN_SECONDARY_HOVER,
            text_color=theme.ADMIN_PILL_TEXT,
            border_width=1,
            border_color=theme.ID_CARD_BORDER,
            corner_radius=7,
            font=theme.font_body(11, bold=True),
            command=lambda: self.set_ui_mode("user"),
        )
        self.mode_btn.pack(side="left", padx=(0, 4))

        self.lang_btn = ctk.CTkButton(
            right,
            text="UA" if get_language() == "uk" else "EN",
            width=34,
            height=28,
            **theme.secondary_btn_style(),
            font=theme.font_body(10, bold=True),
            command=self._toggle_language,
        )
        self.lang_btn.pack(side="left", padx=(0, 4))

        if not is_running_from_install_dir():
            self.install_btn = ctk.CTkButton(
                right,
                text=t("btn_install"),
                width=92,
                height=28,
                fg_color=theme.RELAY_BG,
                hover_color=theme.BTN_SECONDARY_HOVER,
                text_color=theme.RELAY_TEXT,
                corner_radius=7,
                font=theme.font_body(11, bold=True),
                command=lambda: InstallDialog(self, autostart_mode=self._effective_autostart_mode(), on_changed=self._refresh_autostart_btn),
            )
            self.install_btn.pack(side="left", padx=(0, 4))

        self.account_btn = ctk.CTkButton(
            right,
            text=t("btn_account"),
            width=82,
            height=28,
            **theme.secondary_btn_style(),
            font=theme.font_body(11, bold=True),
            command=self._open_account_dialog,
        )
        self.account_btn.pack(side="left", padx=(0, 4))

        self.lanrelay_btn = ctk.CTkButton(
            right,
            text="🌐",
            width=30,
            height=28,
            **theme.secondary_btn_style(),
            font=theme.font_body(12),
            command=lambda: LanRelayDialog(self),
        )
        self.lanrelay_btn.pack(side="left", padx=(0, 4))

        self.about_btn = ctk.CTkButton(right, text="ℹ", width=30, height=28, **theme.secondary_btn_style(), font=theme.font_body(12), command=lambda: AboutDialog(self))
        self.about_btn.pack(side="left", padx=(0, 4))

        self.settings_btn = ctk.CTkButton(right, text=t("btn_settings"), width=102, height=28, **theme.secondary_btn_style(), font=theme.font_body(11), command=lambda: SettingsDialog(self))
        self.settings_btn.pack(side="left", padx=(0, 4))

        if self._enable_tray:
            self.tray_btn = ctk.CTkButton(right, text=t("btn_tray"), width=56, height=28, **theme.secondary_btn_style(), font=theme.font_body(11), command=self.withdraw)
            self.tray_btn.pack(side="left")

    def _build_user_body(self) -> None:
        """Спрощений та чистий режим користувача (як у Supremo: ID, IP, пароль і мінімум кнопок)."""
        wrap = ctk.CTkFrame(self, fg_color="transparent")
        wrap.pack(fill="both", expand=True, padx=12, pady=10)

        card = ctk.CTkFrame(wrap, fg_color=theme.BG_CARD, corner_radius=12, border_width=1, border_color=theme.BORDER_SUBTLE)
        card.pack(fill="x", pady=(0, 8))

        ctk.CTkLabel(card, text=t("user_mode_sub"), font=theme.font_body(10), text_color=theme.TEXT_SECONDARY).pack(anchor="w", padx=14, pady=(9, 4))

        # 9-значний ID + статус в одну компактну шапку
        id_hdr = ctk.CTkFrame(card, fg_color="transparent")
        id_hdr.pack(fill="x", padx=14, pady=(0, 2))
        ctk.CTkLabel(id_hdr, text=t("your_id"), font=theme.font_body(9, bold=True), text_color=theme.RELAY_TEXT).pack(side="left")
        self.relay_status_lbl = ctk.CTkLabel(id_hdr, text=t("online_status_connecting"), font=theme.font_body(9, bold=True), text_color=theme.WARNING, anchor="e")
        self.relay_status_lbl.pack(side="right")

        id_row = ctk.CTkFrame(card, fg_color=theme.ID_CARD_BG, corner_radius=9, border_width=1, border_color=theme.ID_CARD_BORDER)
        id_row.pack(fill="x", padx=14, pady=(0, 7))
        self.relay_id_label = ctk.CTkLabel(id_row, text=format_device_id(self.config.relay_room_id), font=theme.font_mono(22), text_color=theme.ACCENT)
        self.relay_id_label.pack(side="left", padx=12, pady=6)
        ctk.CTkButton(id_row, text=f"📋 {t('copy')}", width=70, height=26, fg_color=theme.BG_CARD, hover_color=theme.BTN_SECONDARY_HOVER, text_color=theme.TEXT_PRIMARY, border_width=1, border_color=theme.ID_CARD_BORDER, corner_radius=7, font=theme.font_body(10, bold=True), command=self._copy_relay_id).pack(side="right", padx=8)

        # Локальний IP та присвоєний LanRelay IP (2 компактні колонки)
        ctk.CTkFrame(card, fg_color=theme.BORDER_SUBTLE, height=1).pack(fill="x", padx=14, pady=(0, 6))
        ips_grid = ctk.CTkFrame(card, fg_color="transparent")
        ips_grid.pack(fill="x", padx=14, pady=(0, 7))
        ips_grid.grid_columnconfigure(0, weight=1, uniform="ipcols")
        ips_grid.grid_columnconfigure(1, weight=1, uniform="ipcols")

        # Колонка 1: LAN IP
        lan_col = ctk.CTkFrame(ips_grid, fg_color="transparent")
        lan_col.grid(row=0, column=0, sticky="nsew", padx=(0, 4))
        lan_hdr = ctk.CTkFrame(lan_col, fg_color="transparent")
        lan_hdr.pack(fill="x", pady=(0, 2))
        ctk.CTkLabel(lan_hdr, text=t("local_ip_lan"), font=theme.font_body(9, bold=True), text_color=theme.TEXT_SECONDARY).pack(side="left")
        if len(self._local_ips) > 1:
            self.ip_menu = ctk.CTkOptionMenu(lan_hdr, values=self._local_ips, width=92, height=17, font=theme.font_body(9), **theme.option_menu_style(), command=self._on_select_ip)
            self.ip_menu.set(self._selected_ip)
            self.ip_menu.pack(side="right")
        else:
            self.port_hint_label = ctk.CTkLabel(lan_hdr, text=f":{self.config.port}", font=theme.font_body(9), text_color=theme.TEXT_MUTED)
            self.port_hint_label.pack(side="right")
        ip_row = ctk.CTkFrame(lan_col, fg_color=theme.BG_CARD_ALT, corner_radius=7, border_width=1, border_color=theme.BORDER_SUBTLE)
        ip_row.pack(fill="x")
        self.ip_label = ctk.CTkLabel(ip_row, text=self._selected_ip, font=theme.font_mono(12), text_color=theme.TEXT_PRIMARY)
        self.ip_label.pack(side="left", padx=(7, 3), pady=5)
        ctk.CTkButton(ip_row, text="📋", width=26, height=22, **theme.secondary_btn_style(), font=theme.font_body(10), command=self._copy_ip).pack(side="right", padx=4)

        # Колонка 2: LanRelay IP (100.64.x.y)
        lr_col = ctk.CTkFrame(ips_grid, fg_color="transparent")
        lr_col.grid(row=0, column=1, sticky="nsew", padx=(4, 0))
        lr_hdr = ctk.CTkFrame(lr_col, fg_color="transparent")
        lr_hdr.pack(fill="x", pady=(0, 2))
        ctk.CTkLabel(lr_hdr, text=t("lanrelay_ip_lbl"), font=theme.font_body(9, bold=True), text_color=theme.RELAY_TEXT).pack(side="left")
        lr_row = ctk.CTkFrame(lr_col, fg_color=theme.RELAY_BG, corner_radius=7, border_width=1, border_color=theme.ID_CARD_BORDER)
        lr_row.pack(fill="x")
        self.lanrelay_ip_label = ctk.CTkLabel(lr_row, text=self._lanrelay_ip or t("lanrelay_ip_pending"), font=theme.font_mono(11), text_color=theme.RELAY_TEXT)
        self.lanrelay_ip_label.pack(side="left", padx=(7, 3), pady=5)
        ctk.CTkButton(lr_row, text="📋", width=26, height=22, fg_color=theme.BG_CARD, hover_color=theme.BTN_SECONDARY_HOVER, text_color=theme.TEXT_PRIMARY, border_width=1, border_color=theme.ID_CARD_BORDER, corner_radius=6, font=theme.font_body(10), command=self._copy_lanrelay_ip).pack(side="right", padx=4)

        # Пароль доступу
        ctk.CTkFrame(card, fg_color=theme.BORDER_SUBTLE, height=1).pack(fill="x", padx=14, pady=(0, 6))
        ctk.CTkLabel(card, text=t("access_password"), font=theme.font_body(9, bold=True), text_color=theme.TEXT_SECONDARY).pack(anchor="w", padx=14, pady=(0, 3))

        self.pw_mode_seg = ctk.CTkSegmentedButton(card, values=[t("pw_dynamic"), t("pw_custom")], height=25, font=theme.font_body(10, bold=True), **theme.segmented_style(), command=self._on_password_mode_change)
        self.pw_mode_seg.set(t("pw_dynamic") if self.config.password_mode == "dynamic" else t("pw_custom"))
        self.pw_mode_seg.pack(fill="x", padx=14, pady=(0, 5))

        self.dynamic_frame = ctk.CTkFrame(card, fg_color="transparent")
        pin_box = ctk.CTkFrame(self.dynamic_frame, fg_color=theme.BG_CARD_ALT, corner_radius=7, border_width=1, border_color=theme.BORDER_SUBTLE)
        pin_box.pack(fill="x", pady=(0, 3))
        self.pin_label = ctk.CTkLabel(pin_box, text=self._format_pin(self.server.get_dynamic_pin()), font=theme.font_mono(20), text_color=theme.TEXT_PRIMARY)
        self.pin_label.pack(side="left", padx=10, pady=4)
        pin_btns = ctk.CTkFrame(pin_box, fg_color="transparent")
        pin_btns.pack(side="right", padx=6)
        ctk.CTkButton(pin_btns, text="📋", width=28, height=24, **theme.secondary_btn_style(), font=theme.font_body(10), command=self._copy_pin).pack(side="left", padx=(0, 4))
        ctk.CTkButton(pin_btns, text=t("btn_new_pin"), width=64, height=24, fg_color=theme.ACCENT, hover_color=theme.ACCENT_HOVER, text_color="white", corner_radius=6, font=theme.font_body(10, bold=True), command=self._regenerate_pin).pack(side="left")

        self.custom_frame = ctk.CTkFrame(card, fg_color="transparent")
        cpw_row = ctk.CTkFrame(self.custom_frame, fg_color="transparent")
        cpw_row.pack(fill="x", pady=(0, 3))
        self.custom_pw_entry = ctk.CTkEntry(cpw_row, placeholder_text=t("custom_pw_ph"), show="•", height=28, font=theme.font_body(11), **theme.entry_style())
        saved_custom = self.config.get_custom_password(self.secret_box)
        if saved_custom:
            self.custom_pw_entry.insert(0, saved_custom)
        self.custom_pw_entry.pack(side="left", fill="x", expand=True)
        ctk.CTkButton(cpw_row, text="👁", width=28, height=28, **theme.secondary_btn_style(), command=self._toggle_custom_pw).pack(side="left", padx=(4, 4))
        ctk.CTkButton(cpw_row, text=t("save_short"), width=52, height=28, fg_color=theme.ACCENT, hover_color=theme.ACCENT_HOVER, text_color="white", corner_radius=6, font=theme.font_body(10, bold=True), command=self._save_custom_password).pack(side="left")

        self.custom_pw_hint = ctk.CTkLabel(self.custom_frame, text=t("custom_pw_hint"), font=theme.font_body(9), text_color=theme.TEXT_MUTED)
        self.custom_pw_hint.pack(anchor="w", pady=(0, 1))

        self.rotate_var = ctk.BooleanVar(value=self.config.rotate_on_disconnect)
        self._rotate_checkbox = ctk.CTkCheckBox(card, text=t("rotate_pin"), variable=self.rotate_var, checkbox_width=14, checkbox_height=14, font=theme.font_body(10), text_color=theme.TEXT_SECONDARY, command=self._on_security_toggle)
        self._rotate_checkbox.pack(anchor="w", padx=14, pady=(2, 1))

        self.both_pw_var = ctk.BooleanVar(value=self.config.allow_both_passwords)
        self._both_pw_checkbox = ctk.CTkCheckBox(card, text=t("allow_both_pw"), variable=self.both_pw_var, checkbox_width=14, checkbox_height=14, font=theme.font_body(10), text_color=theme.TEXT_PRIMARY, command=self._on_security_toggle)
        self._both_pw_checkbox.pack(anchor="w", padx=14, pady=1)

        self.confirm_var = ctk.BooleanVar(value=self.config.require_confirmation)
        self._confirm_checkbox = ctk.CTkCheckBox(card, text=t("confirm_incoming"), variable=self.confirm_var, checkbox_width=14, checkbox_height=14, font=theme.font_body(10), text_color=theme.TEXT_PRIMARY, command=self._on_security_toggle)
        self._confirm_checkbox.pack(anchor="w", padx=14, pady=(1, 8))

        # Банер активних сеансів (з'являється автоматично лише коли хтось підключений)
        self.sessions_card = ctk.CTkFrame(wrap, fg_color=theme.BG_CARD, corner_radius=10, border_width=1, border_color=theme.SUCCESS)
        self.sessions_list = ctk.CTkFrame(self.sessions_card, fg_color="transparent")
        self.sessions_list.pack(fill="x", padx=8, pady=6)
        self._refresh_sessions()

        # Нижня компактна панель
        self.footer_settings_btn: Optional[ctk.CTkButton] = None
        footer = ctk.CTkFrame(wrap, fg_color="transparent")
        footer.pack(fill="x", side="bottom", pady=(2, 0))
        for i in range(2):
            footer.grid_columnconfigure(i, weight=1, uniform="ufoot")

        self.autostart_btn = ctk.CTkButton(footer, text=t("autostart_off"), height=32, corner_radius=8, font=theme.font_body(10, bold=True), command=self._toggle_autostart_quick)
        self.autostart_btn.grid(row=0, column=0, sticky="ew", padx=(0, 4))

        if self._client_only:
            self.footer_settings_btn = ctk.CTkButton(
                footer,
                text=t("btn_settings"),
                height=32,
                **theme.secondary_btn_style(),
                font=theme.font_body(10, bold=True),
                command=lambda: SettingsDialog(self),
            )
            self.footer_settings_btn.grid(row=0, column=1, sticky="ew", padx=(4, 0))

            if not is_running_from_install_dir():
                ctk.CTkButton(
                    footer,
                    text=t("btn_install"),
                    height=30,
                    fg_color=theme.RELAY_BG,
                    hover_color=theme.BTN_SECONDARY_HOVER,
                    text_color=theme.RELAY_TEXT,
                    border_width=1,
                    border_color=theme.ID_CARD_BORDER,
                    corner_radius=8,
                    font=theme.font_body(10, bold=True),
                    command=lambda: InstallDialog(self, autostart_mode=self._effective_autostart_mode(), on_changed=self._refresh_autostart_btn),
                ).grid(row=1, column=0, columnspan=2, sticky="ew", pady=(6, 0))
        elif not is_running_from_install_dir():
            ctk.CTkButton(
                footer,
                text=t("btn_install"),
                height=32,
                fg_color=theme.RELAY_BG,
                hover_color=theme.BTN_SECONDARY_HOVER,
                text_color=theme.RELAY_TEXT,
                border_width=1,
                border_color=theme.ID_CARD_BORDER,
                corner_radius=8,
                font=theme.font_body(10, bold=True),
                command=lambda: InstallDialog(self, autostart_mode=self._effective_autostart_mode(), on_changed=self._refresh_autostart_btn),
            ).grid(row=0, column=1, sticky="ew", padx=(4, 0))
        else:
            ctk.CTkButton(
                footer,
                text=t("btn_about"),
                height=32,
                **theme.secondary_btn_style(),
                font=theme.font_body(10, bold=True),
                command=lambda: AboutDialog(self),
            ).grid(row=0, column=1, sticky="ew", padx=(4, 0))

    def _build_body(self) -> None:
        self.body = ctk.CTkFrame(self, fg_color="transparent")
        self.body.pack(fill="both", expand=True, padx=10, pady=8)

        self.compact_tabs = ctk.CTkSegmentedButton(
            self.body,
            values=[t("tab_my_pc"), t("tab_contacts")],
            height=30,
            font=theme.font_body(11, bold=True),
            **theme.segmented_style(),
            command=self._on_compact_tab_change,
        )
        self.compact_tabs.set(self._compact_tab)

        self._build_left_panel(self.body)
        self._build_right_panel(self.body)

    def _build_left_panel(self, parent: ctk.CTkFrame) -> None:
        self.left_panel = ctk.CTkScrollableFrame(parent, fg_color="transparent")

        id_card = ctk.CTkFrame(self.left_panel, fg_color=theme.BG_CARD, corner_radius=10, border_width=1, border_color=theme.BORDER_SUBTLE)
        id_card.pack(fill="x", pady=(0, 4))

        # Компактна шапка: назва + онлайн-статус праворуч в один рядок
        top_hdr = ctk.CTkFrame(id_card, fg_color="transparent")
        top_hdr.pack(fill="x", padx=9, pady=(5, 2))
        ctk.CTkLabel(top_hdr, text=t("this_desk"), font=theme.font_body(9, bold=True), text_color=theme.TEXT_SECONDARY).pack(side="left")
        self.relay_status_lbl = ctk.CTkLabel(top_hdr, text=f"● {t('tray_st_connecting')}", font=theme.font_body(9, bold=True), text_color=theme.WARNING, anchor="e")
        self.relay_status_lbl.pack(side="right")

        # 9-значний ID (компактний рядок)
        id_row = ctk.CTkFrame(id_card, fg_color=theme.RELAY_BG, corner_radius=7, border_width=1, border_color=theme.ID_CARD_BORDER)
        id_row.pack(fill="x", padx=9, pady=(0, 3))
        ctk.CTkLabel(id_row, text="ID", font=theme.font_body(9, bold=True), text_color=theme.RELAY_TEXT, width=28, anchor="w").pack(side="left", padx=(8, 0))
        self.relay_id_label = ctk.CTkLabel(id_row, text=format_device_id(self.config.relay_room_id), font=theme.font_mono(16), text_color=theme.ACCENT)
        self.relay_id_label.pack(side="left", padx=(2, 4), pady=3)
        ctk.CTkButton(id_row, text=t("copy"), width=46, height=22, fg_color=theme.BG_CARD, hover_color=theme.BTN_SECONDARY_HOVER, text_color=theme.TEXT_PRIMARY, border_width=1, border_color=theme.BORDER_SUBTLE, corner_radius=6, font=theme.font_body(9, bold=True), command=self._copy_relay_id).pack(side="right", padx=5)

        # Компактний рядок LAN IP
        ip_row = ctk.CTkFrame(id_card, fg_color=theme.BG_CARD_ALT, corner_radius=7, border_width=1, border_color=theme.BORDER_SUBTLE)
        ip_row.pack(fill="x", padx=9, pady=(0, 3))
        ctk.CTkLabel(ip_row, text="LAN", font=theme.font_body(9, bold=True), text_color=theme.TEXT_SECONDARY, width=28, anchor="w").pack(side="left", padx=(8, 0))
        self.ip_label = ctk.CTkLabel(ip_row, text=self._selected_ip, font=theme.font_mono(13), text_color=theme.TEXT_PRIMARY)
        self.ip_label.pack(side="left", padx=(2, 4), pady=3)
        ctk.CTkButton(ip_row, text="📋", width=26, height=22, **theme.secondary_btn_style(), font=theme.font_body(9), command=self._copy_ip).pack(side="right", padx=5)
        if len(self._local_ips) > 1:
            self.ip_menu = ctk.CTkOptionMenu(ip_row, values=self._local_ips, width=92, height=20, font=theme.font_body(9), **theme.option_menu_style(), command=self._on_select_ip)
            self.ip_menu.set(self._selected_ip)
            self.ip_menu.pack(side="right", padx=(0, 3))
        else:
            self.port_hint_label = ctk.CTkLabel(ip_row, text=f":{self.config.port}", font=theme.font_body(9), text_color=theme.TEXT_MUTED)
            self.port_hint_label.pack(side="right", padx=(0, 4))

        # Компактний рядок LanRelay IP (VPN 100.64.x.y)
        lr_row = ctk.CTkFrame(id_card, fg_color=theme.RELAY_BG, corner_radius=7, border_width=1, border_color=theme.ID_CARD_BORDER)
        lr_row.pack(fill="x", padx=9, pady=(0, 4))
        ctk.CTkLabel(lr_row, text="VPN", font=theme.font_body(9, bold=True), text_color=theme.RELAY_TEXT, width=28, anchor="w").pack(side="left", padx=(8, 0))
        self.lanrelay_ip_label = ctk.CTkLabel(lr_row, text=self._lanrelay_ip or t("lanrelay_ip_pending"), font=theme.font_mono(13), text_color=theme.RELAY_TEXT)
        self.lanrelay_ip_label.pack(side="left", padx=(2, 4), pady=3)
        ctk.CTkButton(lr_row, text="🌐", width=26, height=22, fg_color=theme.BG_CARD, hover_color=theme.BTN_SECONDARY_HOVER, text_color=theme.TEXT_PRIMARY, border_width=1, border_color=theme.ID_CARD_BORDER, corner_radius=6, font=theme.font_body(9), command=lambda: LanRelayDialog(self)).pack(side="right", padx=(0, 5))
        ctk.CTkButton(lr_row, text="📋", width=26, height=22, fg_color=theme.BG_CARD, hover_color=theme.BTN_SECONDARY_HOVER, text_color=theme.TEXT_PRIMARY, border_width=1, border_color=theme.ID_CARD_BORDER, corner_radius=6, font=theme.font_body(9), command=self._copy_lanrelay_ip).pack(side="right", padx=(0, 3))

        # Кнопка автозапуска прямо на главном экране
        self.autostart_btn = ctk.CTkButton(
            id_card,
            text=t("autostart_off"),
            height=24,
            corner_radius=6,
            font=theme.font_body(10, bold=True),
            command=self._toggle_autostart_quick,
        )
        self.autostart_btn.pack(fill="x", padx=9, pady=(0, 5))

        # Карточка пароля (компактна)
        pw_card = ctk.CTkFrame(self.left_panel, fg_color=theme.BG_CARD, corner_radius=10, border_width=1, border_color=theme.BORDER_SUBTLE)
        pw_card.pack(fill="x", pady=(0, 4))

        ctk.CTkLabel(pw_card, text=t("access_password"), font=theme.font_body(9, bold=True), text_color=theme.TEXT_SECONDARY).pack(anchor="w", padx=9, pady=(5, 2))

        self.pw_mode_seg = ctk.CTkSegmentedButton(pw_card, values=[t("pw_dynamic"), t("pw_custom")], height=24, font=theme.font_body(10, bold=True), **theme.segmented_style(), command=self._on_password_mode_change)
        self.pw_mode_seg.set(t("pw_dynamic") if self.config.password_mode == "dynamic" else t("pw_custom"))
        self.pw_mode_seg.pack(fill="x", padx=9, pady=(0, 4))

        self.dynamic_frame = ctk.CTkFrame(pw_card, fg_color="transparent")
        pin_box = ctk.CTkFrame(self.dynamic_frame, fg_color=theme.BG_CARD_ALT, corner_radius=7, border_width=1, border_color=theme.BORDER_SUBTLE)
        pin_box.pack(fill="x", pady=(0, 2))
        self.pin_label = ctk.CTkLabel(pin_box, text=self._format_pin(self.server.get_dynamic_pin()), font=theme.font_mono(17), text_color=theme.TEXT_PRIMARY)
        self.pin_label.pack(side="left", padx=10, pady=2)

        pin_btns = ctk.CTkFrame(pin_box, fg_color="transparent")
        pin_btns.pack(side="right", padx=5)
        ctk.CTkButton(pin_btns, text="📋", width=28, height=22, **theme.secondary_btn_style(), font=theme.font_body(9), command=self._copy_pin).pack(side="left", padx=(0, 3))
        ctk.CTkButton(pin_btns, text=t("btn_new_pin"), width=58, height=22, fg_color=theme.ACCENT, hover_color=theme.ACCENT_HOVER, text_color="white", corner_radius=6, font=theme.font_body(9, bold=True), command=self._regenerate_pin).pack(side="left")

        self.custom_frame = ctk.CTkFrame(pw_card, fg_color="transparent")
        cpw_row = ctk.CTkFrame(self.custom_frame, fg_color="transparent")
        cpw_row.pack(fill="x", pady=(0, 2))
        self.custom_pw_entry = ctk.CTkEntry(cpw_row, placeholder_text=t("custom_pw_ph"), show="•", height=26, font=theme.font_body(11), **theme.entry_style())
        saved_custom = self.config.get_custom_password(self.secret_box)
        if saved_custom:
            self.custom_pw_entry.insert(0, saved_custom)
        self.custom_pw_entry.pack(side="left", fill="x", expand=True)
        ctk.CTkButton(cpw_row, text="👁", width=26, height=26, **theme.secondary_btn_style(), command=self._toggle_custom_pw).pack(side="left", padx=(4, 3))
        ctk.CTkButton(cpw_row, text=t("save_short"), width=50, height=26, fg_color=theme.ACCENT, hover_color=theme.ACCENT_HOVER, text_color="white", corner_radius=6, font=theme.font_body(10, bold=True), command=self._save_custom_password).pack(side="left")

        self.custom_pw_hint = ctk.CTkLabel(self.custom_frame, text=t("custom_pw_hint"), font=theme.font_body(9), text_color=theme.TEXT_MUTED)
        self.custom_pw_hint.pack(anchor="w", pady=(0, 1))

        self.rotate_var = ctk.BooleanVar(value=self.config.rotate_on_disconnect)
        self._rotate_checkbox = ctk.CTkCheckBox(pw_card, text=t("rotate_pin"), variable=self.rotate_var, checkbox_width=14, checkbox_height=14, font=theme.font_body(10), text_color=theme.TEXT_PRIMARY, command=self._on_security_toggle)
        self._rotate_checkbox.pack(anchor="w", padx=9, pady=(1, 1))

        self.both_pw_var = ctk.BooleanVar(value=self.config.allow_both_passwords)
        self._both_pw_checkbox = ctk.CTkCheckBox(pw_card, text=t("allow_both_pw"), variable=self.both_pw_var, checkbox_width=14, checkbox_height=14, font=theme.font_body(10), text_color=theme.TEXT_PRIMARY, command=self._on_security_toggle)
        self._both_pw_checkbox.pack(anchor="w", padx=9, pady=1)

        self.confirm_var = ctk.BooleanVar(value=self.config.require_confirmation)
        self._confirm_checkbox = ctk.CTkCheckBox(pw_card, text=t("confirm_incoming"), variable=self.confirm_var, checkbox_width=14, checkbox_height=14, font=theme.font_body(10), text_color=theme.TEXT_PRIMARY, command=self._on_security_toggle)
        self._confirm_checkbox.pack(anchor="w", padx=9, pady=(1, 5))

        # Активные входящие сеансы
        self.sessions_card = ctk.CTkFrame(self.left_panel, fg_color=theme.BG_CARD, corner_radius=10, border_width=1, border_color=theme.BORDER_SUBTLE)
        self.sessions_card.pack(fill="x", pady=(0, 2))
        ctk.CTkLabel(self.sessions_card, text=t("active_sessions"), font=theme.font_body(10, bold=True), text_color=theme.TEXT_SECONDARY).pack(anchor="w", padx=10, pady=(5, 2))
        self.sessions_list = ctk.CTkFrame(self.sessions_card, fg_color="transparent")
        self.sessions_list.pack(fill="x", padx=8, pady=(0, 5))
        self._refresh_sessions()

    def _build_right_panel(self, parent: ctk.CTkFrame) -> None:
        self.right_panel = ctk.CTkFrame(parent, fg_color="transparent")
        self.right_panel.grid_rowconfigure(1, weight=1)
        self.right_panel.grid_columnconfigure(0, weight=1)

        qc_card = ctk.CTkFrame(self.right_panel, fg_color=theme.BG_CARD, corner_radius=10, border_width=1, border_color=theme.BORDER_SUBTLE)
        qc_card.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        ctk.CTkLabel(qc_card, text=t("connect_remote"), font=theme.font_body(10, bold=True), text_color=theme.TEXT_SECONDARY).pack(anchor="w", padx=12, pady=(8, 4))

        self.qc_row = ctk.CTkFrame(qc_card, fg_color="transparent")
        self.qc_row.pack(fill="x", padx=12, pady=(0, 6))
        self.qc_ip_entry = ctk.CTkEntry(self.qc_row, placeholder_text=t("qc_addr_ph"), height=32, font=theme.font_body(12), **theme.entry_style())
        self.qc_ip_entry.bind("<Return>", lambda _e: self._quick_connect())
        self.qc_pw_entry = ctk.CTkEntry(self.qc_row, placeholder_text=t("qc_pw_ph"), show="•", height=32, font=theme.font_body(12), **theme.entry_style())
        self.qc_pw_entry.bind("<Return>", lambda _e: self._quick_connect())
        self.qc_connect_btn = ctk.CTkButton(self.qc_row, text=t("btn_connect"), height=32, fg_color=theme.ACCENT, hover_color=theme.ACCENT_HOVER, text_color="white", corner_radius=7, font=theme.font_body(12, bold=True), command=self._quick_connect)

        self.qc_view_only_var = ctk.BooleanVar(value=False)
        ctk.CTkCheckBox(
            qc_card,
            text=t("qc_view_only"),
            variable=self.qc_view_only_var,
            checkbox_width=16,
            checkbox_height=16,
            font=theme.font_body(11),
            text_color=theme.TEXT_SECONDARY,
        ).pack(anchor="w", padx=12, pady=(0, 8))

        ab_card = ctk.CTkFrame(self.right_panel, fg_color=theme.BG_CARD, corner_radius=10, border_width=1, border_color=theme.BORDER_SUBTLE)
        ab_card.grid(row=1, column=0, sticky="nsew")
        ab_card.grid_rowconfigure(2, weight=1)
        ab_card.grid_columnconfigure(0, weight=1)

        hdr = ctk.CTkFrame(ab_card, fg_color="transparent")
        hdr.grid(row=0, column=0, sticky="ew", padx=12, pady=(8, 5))

        title_box = ctk.CTkFrame(hdr, fg_color="transparent")
        title_box.pack(side="left")
        self.right_tab_seg = ctk.CTkSegmentedButton(
            title_box,
            values=[t("tab_book"), t("tab_history")],
            height=26,
            font=theme.font_body(10, bold=True),
            **theme.segmented_style(),
            command=self._on_right_tab_change,
        )
        self.right_tab_seg.set(t("tab_history") if self._right_tab == "history" else t("tab_book"))
        self.right_tab_seg.pack(side="left")
        self.contacts_count_label = ctk.CTkLabel(title_box, text="(0)", font=theme.font_body(10, bold=True), text_color=theme.TEXT_MUTED)
        self.contacts_count_label.pack(side="left", padx=(6, 0))

        self.contacts_btn_box = ctk.CTkFrame(hdr, fg_color="transparent")
        ctk.CTkButton(self.contacts_btn_box, text=t("btn_add"), width=82, height=26, fg_color=theme.ACCENT, hover_color=theme.ACCENT_HOVER, text_color="white", corner_radius=7, font=theme.font_body(11, bold=True), command=self._add_contact).pack(side="right")
        ctk.CTkButton(self.contacts_btn_box, text=t("btn_groups"), width=62, height=26, **theme.secondary_btn_style(), font=theme.font_body(10), command=self._open_groups_editor).pack(side="right", padx=(0, 4))
        ctk.CTkButton(self.contacts_btn_box, text=t("btn_export"), width=58, height=26, **theme.secondary_btn_style(), font=theme.font_body(10), command=self._export_contacts).pack(side="right", padx=(0, 4))
        ctk.CTkButton(self.contacts_btn_box, text=t("btn_import"), width=56, height=26, **theme.secondary_btn_style(), font=theme.font_body(10), command=self._import_contacts).pack(side="right", padx=(0, 4))
        ctk.CTkButton(self.contacts_btn_box, text="↻", width=28, height=26, **theme.secondary_btn_style(), font=theme.font_body(12), command=self.refresh_all_statuses).pack(side="right", padx=(0, 4))

        self.history_btn_box = ctk.CTkFrame(hdr, fg_color="transparent")
        ctk.CTkButton(self.history_btn_box, text=t("btn_clear_history"), width=82, height=26, **theme.secondary_btn_style(), font=theme.font_body(10), command=self._clear_history).pack(side="right")
        ctk.CTkButton(self.history_btn_box, text="↻", width=28, height=26, **theme.secondary_btn_style(), font=theme.font_body(12), command=self.refresh_all_statuses).pack(side="right", padx=(0, 4))

        if self._right_tab == "history":
            self.history_btn_box.pack(side="right")
        else:
            self.contacts_btn_box.pack(side="right")

        filter_row = ctk.CTkFrame(ab_card, fg_color="transparent")
        filter_row.grid(row=1, column=0, sticky="ew", padx=12, pady=(0, 5))
        self.search_entry = ctk.CTkEntry(filter_row, placeholder_text=t("search_ph"), height=30, font=theme.font_body(11), **theme.entry_style())
        self.search_entry.pack(side="left", fill="x", expand=True, padx=(0, 6))
        self.search_entry.bind("<KeyRelease>", lambda _e: self._refresh_contacts_ui())

        self.group_filter = ctk.CTkOptionMenu(filter_row, values=self._group_filter_values(), width=122, height=30, font=theme.font_body(11), **theme.option_menu_style(), command=lambda _v: self._refresh_contacts_ui())
        self.group_filter.set(t("group_all"))
        if self._right_tab != "history":
            self.group_filter.pack(side="right")

        self.contacts_scroll = ctk.CTkScrollableFrame(ab_card, fg_color="transparent")
        self.contacts_scroll.grid(row=2, column=0, sticky="nsew", padx=8, pady=(0, 8))

    # ------------------------------------------------------------------
    # Автозапуск (кнопка на главном экране)
    # ------------------------------------------------------------------

    def _refresh_autostart_btn(self) -> None:
        if not hasattr(self, "autostart_btn") or not self.autostart_btn.winfo_exists():
            return
        enabled = is_autostart_enabled()
        if enabled:
            self.autostart_btn.configure(
                text=t("autostart_on"),
                fg_color=theme.SUCCESS_BG,
                hover_color=theme.BTN_SECONDARY_HOVER,
                text_color=theme.SUCCESS,
                border_width=1,
                border_color=theme.SUCCESS,
            )
        else:
            self.autostart_btn.configure(
                text=t("autostart_off"),
                fg_color=theme.BTN_SECONDARY,
                hover_color=theme.BTN_SECONDARY_HOVER,
                text_color=theme.TEXT_SECONDARY,
                border_width=1,
                border_color=theme.BORDER_SUBTLE,
            )

    def _effective_autostart_mode(self) -> str:
        mode = self.config.autostart_mode
        return "tray" if mode == "mini" or mode not in ("tray", "normal") else mode

    def _toggle_autostart_quick(self) -> None:
        new_state = not is_autostart_enabled()
        try:
            eff_mode = self._effective_autostart_mode()
            set_autostart(new_state, mode=eff_mode)
            self.config.autostart = new_state
            self.config.autostart_mode = eff_mode
            self.config.save(self._data_dir / "config.json")
        except OSError as exc:
            messagebox.showwarning("LanDesk", t("autostart_err", err=exc), parent=self)
        self._refresh_autostart_btn()

    # ------------------------------------------------------------------
    # Адаптивный макет
    # ------------------------------------------------------------------

    def _on_configure(self, event) -> None:
        if event.widget is not self or self._ui_mode != "admin":
            return
        if self._resize_after_id is not None:
            try:
                self.after_cancel(self._resize_after_id)
            except Exception:
                pass
        w = int(event.width)
        self._resize_after_id = self.after(80, lambda: self._apply_responsive_layout(w))

    def _on_compact_tab_change(self, value: str) -> None:
        self._compact_tab = value
        self._apply_compact_panel_visibility()

    def _apply_compact_panel_visibility(self) -> None:
        if self._ui_mode != "admin" or self._layout_mode != "compact":
            return
        if self._compact_tab == t("tab_my_pc"):
            self.right_panel.grid_remove()
            self.left_panel.grid(row=1, column=0, sticky="nsew")
        else:
            self.left_panel.grid_remove()
            self.right_panel.grid(row=1, column=0, sticky="nsew")

    def _apply_responsive_layout(self, width: int) -> None:
        self._resize_after_id = None
        if self._ui_mode != "admin" or not hasattr(self, "body") or not self.body.winfo_exists():
            return
        if width < 760:
            new_mode = "compact"
        else:
            new_mode = "standard"

        topbar_compact = width < 860
        if topbar_compact != self._topbar_compact:
            self._topbar_compact = topbar_compact
            if topbar_compact:
                if self.lan_badge:
                    self.lan_badge.pack_forget()
                if self.install_btn:
                    self.install_btn.configure(text="⬇", width=30)
                if self.account_btn:
                    self.account_btn.configure(text="☁" if self.cloud_contacts is not None else "👤", width=30)
                if self.settings_btn:
                    self.settings_btn.configure(text="⚙", width=30)
                if self.tray_btn:
                    self.tray_btn.configure(text=t("btn_tray_short"), width=46)
            else:
                if self.lan_badge:
                    self.lan_badge.pack(side="left", padx=(7, 0))
                if self.install_btn:
                    self.install_btn.configure(text=t("btn_install"), width=92)
                if self.account_btn:
                    self.account_btn.configure(width=82)
                    self._refresh_account_btn()
                if self.settings_btn:
                    self.settings_btn.configure(text=t("btn_settings"), width=102)
                if self.tray_btn:
                    self.tray_btn.configure(text=t("btn_tray"), width=56)
            self._update_server_status_text()

        qc_stacked = width < 640
        if qc_stacked != self._qc_stacked:
            self._qc_stacked = qc_stacked
            self.qc_ip_entry.grid_forget()
            self.qc_pw_entry.grid_forget()
            self.qc_connect_btn.grid_forget()
            if qc_stacked:
                self.qc_row.grid_columnconfigure(0, weight=1)
                self.qc_row.grid_columnconfigure(1, weight=0)
                self.qc_row.grid_columnconfigure(2, weight=0)
                self.qc_ip_entry.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 5))
                self.qc_pw_entry.grid(row=1, column=0, sticky="ew", padx=(0, 5))
                self.qc_connect_btn.grid(row=1, column=1, sticky="ew")
                self.qc_connect_btn.configure(width=108)
            else:
                self.qc_row.grid_columnconfigure(0, weight=2)
                self.qc_row.grid_columnconfigure(1, weight=1)
                self.qc_row.grid_columnconfigure(2, weight=0)
                self.qc_ip_entry.grid(row=0, column=0, sticky="ew", padx=(0, 6))
                self.qc_pw_entry.grid(row=0, column=1, sticky="ew", padx=(0, 6))
                self.qc_connect_btn.grid(row=0, column=2, sticky="ew")
                self.qc_connect_btn.configure(width=112)

        if new_mode != self._layout_mode:
            self._layout_mode = new_mode
            self.compact_tabs.grid_remove()
            self.left_panel.grid_remove()
            self.right_panel.grid_remove()
            if new_mode == "compact":
                self.body.grid_columnconfigure(0, weight=1, minsize=0)
                self.body.grid_columnconfigure(1, weight=0, minsize=0)
                self.body.grid_rowconfigure(0, weight=0)
                self.body.grid_rowconfigure(1, weight=1)
                self.compact_tabs.grid(row=0, column=0, sticky="ew", pady=(0, 6))
                self._apply_compact_panel_visibility()
            else:
                self.body.grid_columnconfigure(0, weight=0, minsize=316)
                self.body.grid_columnconfigure(1, weight=1)
                self.body.grid_rowconfigure(0, weight=1)
                self.body.grid_rowconfigure(1, weight=0)
                self.left_panel.grid(row=0, column=0, sticky="nsew", padx=(0, 10))
                self.right_panel.grid(row=0, column=1, sticky="nsew")

    # ------------------------------------------------------------------
    # Відновлення вікна та черга UI
    # ------------------------------------------------------------------

    def restore_last_mode(self) -> None:
        self._restore_window()

    def _enqueue_ui(self, fn: Callable[[], None]) -> None:
        """Потокобезпечно додає задачу до черги головного потоку Tk."""
        if not self._quitting:
            self._ui_queue.put(fn)

    def wake_from_external(self) -> None:
        """Потокобезпечний сигнал від повторного запуску exe."""
        if not self._quitting:
            self._pending_wake.set()

    def _poll_wake(self) -> None:
        if self._quitting:
            return
        # Дренуємо всі потокобезпечні UI-задачі від фонових потоків (сервер, relay, трей)
        while not self._quitting:
            try:
                fn = self._ui_queue.get_nowait()
            except queue.Empty:
                break
            try:
                if not self._quitting and self.winfo_exists():
                    fn()
            except Exception:
                pass
        if self._quitting:
            return
        if self._pending_wake.is_set():
            self._pending_wake.clear()
            try:
                self._restore_window()
                self.attributes("-topmost", True)
                self.lift()
                self.focus_force()
                self.after(150, lambda: self.winfo_exists() and self.attributes("-topmost", False))
            except Exception:
                pass
        self.after(50, self._poll_wake)

    def _notify_mini(self) -> None:
        if self._tray_popup is not None and self._tray_popup.winfo_exists():
            self._tray_popup.refresh()
        self._update_tray_tooltip()

    # ------------------------------------------------------------------
    # Онлайн-сервер (9-значный ID)
    # ------------------------------------------------------------------

    def _on_lanrelay_updated(self, snap) -> None:
        vip = str(getattr(snap, "virtual_ip", "") or "").strip()
        if vip and vip != self._lanrelay_ip:
            self._lanrelay_ip = vip
            if hasattr(self, "lanrelay_ip_label") and self.lanrelay_ip_label.winfo_exists():
                self.lanrelay_ip_label.configure(text=vip)
            if self._tray_popup is not None and self._tray_popup.winfo_exists():
                self._tray_popup.refresh()
            if self._enable_tray:
                self._rebuild_tray_menu()
                self._update_tray_tooltip()
        elif not vip and hasattr(self, "lanrelay_ip_label") and self.lanrelay_ip_label.winfo_exists() and not self._lanrelay_ip:
            self.lanrelay_ip_label.configure(text=t("lanrelay_ip_pending"))

    def _copy_lanrelay_ip(self) -> None:
        if self._lanrelay_ip:
            set_clipboard_text(self._lanrelay_ip)
            self._flash_status(f"{t('copied')} {self._lanrelay_ip}")

    def _tray_copy_lanrelay_ip(self, _icon=None, _item=None) -> None:
        if self._lanrelay_ip:
            self._enqueue_ui(lambda: set_clipboard_text(self._lanrelay_ip))

    def _refresh_relay_card(self) -> None:
        if hasattr(self, "relay_id_label") and self.relay_id_label.winfo_exists():
            self.relay_id_label.configure(text=format_device_id(self.config.relay_room_id))
        if hasattr(self, "relay_status_lbl") and self.relay_status_lbl.winfo_exists():
            if self.relay_agent.is_online:
                lbl = f"● {t('tray_st_online')}"
                self.relay_status_lbl.configure(text=lbl, text_color=theme.SUCCESS)
            elif not self.relay_agent.is_active:
                self.relay_status_lbl.configure(text=f"● {t('tray_st_connecting')}", text_color=theme.WARNING)
        self._update_server_status_text()
        self._notify_mini()

    def _is_using_windows_service(self) -> bool:
        return (self._data_dir == get_data_dir()) and is_service_running()

    def _start_relay_agent(self) -> None:
        if self._is_using_windows_service():
            return
        url = (self.config.relay_url or DEFAULT_RELAY_URL).strip()
        tok = self.config.get_relay_token(self.secret_box)
        room = self.config.relay_room_id.strip()
        if not url or not tok or not room:
            return
        local_ip = self._selected_ip
        hostname = socket.gethostname()
        threading.Thread(
            target=lambda: self.relay_agent.start(url, tok, room, hostname=hostname, local_ip=local_ip, app_version=__version__),
            daemon=True,
        ).start()

    def _copy_relay_id(self) -> None:
        formatted = format_device_id(self.config.relay_room_id)
        set_clipboard_text(formatted)
        if hasattr(self, "relay_id_label") and self.relay_id_label.winfo_exists():
            self._flash_button_text(self.relay_id_label, formatted, t("copied"))

    def _on_relay_status_changed(self, st: RelayStatus) -> None:
        if not self.winfo_exists():
            return
        if hasattr(self, "relay_status_lbl") and self.relay_status_lbl.winfo_exists():
            if st.state == "connecting":
                self.relay_status_lbl.configure(text=f"● {t('tray_st_connecting')}", text_color=theme.WARNING)
            elif st.state == "online":
                self.relay_status_lbl.configure(text=f"● {t('tray_st_online')}", text_color=theme.SUCCESS)
            elif st.state == "error":
                short_err = (st.message or "error")[:28]
                self.relay_status_lbl.configure(text=f"✕ {short_err}", text_color=theme.DANGER)
            else:
                self.relay_status_lbl.configure(text=f"● {t('tray_st_connecting')}", text_color=theme.TEXT_MUTED)
        self._update_server_status_text()
        self._notify_mini()

    # ------------------------------------------------------------------
    # Локальный сервер и пароль
    # ------------------------------------------------------------------

    @staticmethod
    def _format_pin(pin: str) -> str:
        return " ".join(pin) if len(pin) == 4 else pin

    def _update_server_status_text(self) -> None:
        if not hasattr(self, "server_status_label") or not self.server_status_label.winfo_exists():
            return
        if self._is_using_windows_service():
            svc = read_service_status() or {}
            if self._ui_mode == "user":
                if svc.get("online"):
                    self.server_status_label.configure(text=t("server_service_active"), text_color=theme.SUCCESS, fg_color=theme.SUCCESS_BG)
                else:
                    self.server_status_label.configure(text=t("server_service_active"), text_color=theme.WARNING, fg_color=theme.WARNING_BG)
            else:
                self.server_status_label.configure(text=t("server_service_active"), text_color=theme.SUCCESS, fg_color=theme.SUCCESS_BG)
            if hasattr(self, "relay_status_lbl") and self.relay_status_lbl.winfo_exists():
                lbl = f"● {t('tray_st_online')}"
                self.relay_status_lbl.configure(text=lbl if svc.get("online") else t("server_service_active"), text_color=theme.SUCCESS if svc.get("online") else theme.WARNING)
            return
        if self._ui_mode == "user":
            rst = self.relay_agent.status
            if rst.state == "online":
                self.server_status_label.configure(text=f"● {t('tray_st_online')}", text_color=theme.SUCCESS, fg_color=theme.SUCCESS_BG)
            elif self.server.is_running:
                self.server_status_label.configure(text=f"● {t('tray_st_connecting')}", text_color=theme.WARNING, fg_color=theme.WARNING_BG)
            else:
                self.server_status_label.configure(text=f"● {t('tray_st_offline')}", text_color=theme.DANGER, fg_color=theme.BADGE_BG)
            return
        if self.server.is_running:
            txt = t("server_active_short", port=self.server.port) if self._topbar_compact else t("server_active", port=self.server.port)
            self.server_status_label.configure(text=txt, text_color=theme.SUCCESS, fg_color=theme.SUCCESS_BG)
        else:
            txt = t("server_error_short", port=self.config.port) if self._topbar_compact else t("server_error", port=self.config.port)
            self.server_status_label.configure(text=txt, text_color=theme.DANGER, fg_color=theme.BADGE_BG)

    def _start_server(self) -> None:
        if self._is_using_windows_service():
            svc = read_service_status() or {}
            pin = str(svc.get("pin") or "")
            if pin and len(pin) == 4 and hasattr(self, "pin_label") and self.pin_label.winfo_exists():
                self.pin_label.configure(text=self._format_pin(pin))
            self._update_server_status_text()
            self._notify_mini()
            return
        try:
            port = self.server.start(self.config.port)
            self._update_server_status_text()
            if hasattr(self, "port_hint_label"):
                self.port_hint_label.configure(text=t("local_port", port=port))
            self._notify_mini()
        except OSError as exc:
            self._update_server_status_text()
            messagebox.showerror("LanDesk", t("port_start_err", port=self.config.port, err=exc), parent=self)

    def restart_server(self, new_port: int) -> None:
        try:
            port = self.server.restart(new_port)
            self._update_server_status_text()
            if hasattr(self, "port_hint_label"):
                self.port_hint_label.configure(text=t("local_port", port=port))
            self._notify_mini()
        except OSError as exc:
            self._update_server_status_text()
            messagebox.showerror("LanDesk", t("port_restart_err", port=new_port, err=exc), parent=self)

    def _on_select_ip(self, ip: str) -> None:
        self._selected_ip = ip
        self.ip_label.configure(text=ip)
        self._notify_mini()

    def _copy_ip(self) -> None:
        set_clipboard_text(self._selected_ip)
        self._flash_button_text(self.ip_label, self._selected_ip, t("copied"))

    def _copy_pin(self) -> None:
        pin = self.server.get_dynamic_pin()
        set_clipboard_text(pin)
        self._flash_button_text(self.pin_label, self._format_pin(pin), "✓")

    @staticmethod
    def _flash_button_text(label: ctk.CTkLabel, orig: str, temp: str) -> None:
        label.configure(text=temp)
        label.after(900, lambda: label.winfo_exists() and label.configure(text=orig))

    def _regenerate_pin(self) -> None:
        self._update_pin_display(self.server.regenerate_dynamic_pin())

    def _update_pin_display(self, pin: str) -> None:
        if hasattr(self, "pin_label") and self.pin_label.winfo_exists():
            self.pin_label.configure(text=self._format_pin(pin))
        self._notify_mini()

    def _on_password_mode_change(self, value: str) -> None:
        self.config.password_mode = "dynamic" if value == t("pw_dynamic") else "custom"
        self.config.save(self._data_dir / "config.json")
        self._apply_password_mode_ui()
        self._notify_mini()

    def _apply_password_mode_ui(self) -> None:
        pad_x = 16 if self._ui_mode == "user" else 10
        if self.config.password_mode == "dynamic":
            self.custom_frame.pack_forget()
            self.dynamic_frame.pack(fill="x", padx=pad_x, pady=(0, 2), before=self._rotate_checkbox)
        else:
            self.dynamic_frame.pack_forget()
            self.custom_frame.pack(fill="x", padx=pad_x, pady=(0, 2), before=self._rotate_checkbox)

    def _toggle_custom_pw(self) -> None:
        self._show_custom_pw = not self._show_custom_pw
        self.custom_pw_entry.configure(show="" if self._show_custom_pw else "•")

    def _save_custom_password(self) -> None:
        pw = self.custom_pw_entry.get()
        if not pw:
            messagebox.showwarning("LanDesk", t("custom_pw_empty"), parent=self)
            return
        self.config.set_custom_password(pw, self.secret_box)
        self.config.save(self._data_dir / "config.json")
        self._notify_mini()
        self.custom_pw_hint.configure(text=t("custom_pw_saved"), text_color=theme.SUCCESS)
        self.after(2500, lambda: self.custom_pw_hint.winfo_exists() and self.custom_pw_hint.configure(text=t("custom_pw_hint"), text_color=theme.TEXT_MUTED))

    def _on_security_toggle(self) -> None:
        self.config.rotate_on_disconnect = bool(self.rotate_var.get())
        if hasattr(self, "both_pw_var"):
            self.config.allow_both_passwords = bool(self.both_pw_var.get())
        self.config.require_confirmation = bool(self.confirm_var.get())
        self.config.save(self._data_dir / "config.json")
        self._notify_mini()

    def _confirm_incoming_threadsafe(self, ip: str, client_name: str) -> bool:
        event = threading.Event()
        result = [False]

        def _done(allowed: bool) -> None:
            result[0] = bool(allowed)
            event.set()

        def _ask() -> None:
            try:
                if self._quitting or not self.winfo_exists():
                    event.set()
                    return
                IncomingRequestDialog(
                    self,
                    client_name=client_name,
                    addr=ip,
                    timeout_sec=45,
                    on_decision=_done,
                )
            except Exception:
                event.set()

        self._enqueue_ui(_ask)
        event.wait(timeout=47.0)
        return result[0]

    def _on_file_received(self, path: Path) -> None:
        if self._tray_icon:
            try:
                self._tray_icon.notify(t("file_received_msg", path=path.name), APP_NAME)
            except Exception:
                pass
        messagebox.showinfo(t("file_received_title"), t("file_received_msg", path=path), parent=self)

    def _on_sessions_changed(self) -> None:
        self._refresh_sessions()
        self._notify_mini()

    def _refresh_sessions(self) -> None:
        if not hasattr(self, "sessions_list") or not self.sessions_list.winfo_exists():
            return
        for child in self.sessions_list.winfo_children():
            child.destroy()
        sessions = self.server.get_sessions()
        if self._ui_mode == "user" and hasattr(self, "sessions_card") and self.sessions_card.winfo_exists():
            if not sessions:
                self.sessions_card.pack_forget()
                return
            self.sessions_card.pack(fill="x", pady=(0, 8))
        if not sessions:
            ctk.CTkLabel(self.sessions_list, text=t("no_active_sessions"), font=theme.font_body(12), text_color=theme.TEXT_MUTED).pack(anchor="w", padx=6, pady=6)
            return
        for s in sessions:
            row = ctk.CTkFrame(self.sessions_list, fg_color=theme.SUCCESS_BG, corner_radius=8)
            row.pack(fill="x", pady=2)
            ctk.CTkLabel(row, text=f"● {s.client_name} ({s.ip}) • {s.connected_at}", font=theme.font_body(11, bold=True), text_color=theme.SUCCESS).pack(side="left", padx=8, pady=6)
            ctk.CTkButton(row, text=t("btn_disconn_short"), width=56, height=24, fg_color=theme.DANGER, hover_color=theme.ACCENT_HOVER, text_color="white", corner_radius=6, font=theme.font_body(10, bold=True), command=lambda sid=s.session_id: self.server.disconnect_session(sid)).pack(side="right", padx=6, pady=4)

    # ------------------------------------------------------------------
    # Хмарний акаунт (реєстрація, вхід, синхронізація книги контактів)
    # ------------------------------------------------------------------

    def _active_book(self):
        return self.cloud_contacts if self.cloud_contacts is not None else self.contacts

    def _cloud_api(self) -> CloudApiClient:
        url = (self.config.api_url or DEFAULT_API_URL).strip()
        tok = self.config.get_relay_token(self.secret_box)
        return CloudApiClient(url, tok)

    def _refresh_account_btn(self) -> None:
        if self.account_btn is None or not self.account_btn.winfo_exists():
            return
        if self.cloud_contacts is not None:
            label = f"☁ {self.cloud_contacts.username}"
            if len(label) > 14:
                label = label[:13] + "…"
            self.account_btn.configure(
                text=label,
                fg_color=theme.RELAY_BG,
                hover_color=theme.BTN_SECONDARY_HOVER,
                text_color=theme.RELAY_TEXT,
                border_width=1,
                border_color=theme.RELAY_TEXT,
            )
        else:
            self.account_btn.configure(
                text=t("btn_account"),
                fg_color=theme.BTN_SECONDARY,
                hover_color=theme.BTN_SECONDARY_HOVER,
                text_color=theme.TEXT_PRIMARY,
                border_width=1,
                border_color=theme.BORDER_SUBTLE,
            )

    def _open_account_dialog(self) -> None:
        AccountDialog(
            self,
            self._cloud_api(),
            current_cloud=self.cloud_contacts,
            on_login=self._on_cloud_login,
            on_logout=self._on_cloud_logout,
            on_sync=self._on_cloud_sync,
            on_upload_local=self._on_cloud_upload_local,
        )

    def _on_cloud_login(self, token: str, username: str, email: str, data: dict) -> None:
        self.config.set_cloud_token(token, self.secret_box)
        self.config.cloud_username = username
        self.config.cloud_email = email
        self.config.save(self._data_dir / "config.json")
        mgr = CloudContactManager(self._cloud_api(), token, username=username, email=email)
        mgr._apply_book_payload(data)
        self.cloud_contacts = mgr
        self._refresh_account_btn()
        self._refresh_contacts_ui()
        self.refresh_all_statuses()

    def _on_cloud_logout(self) -> None:
        tok = self.config.get_cloud_token(self.secret_box)
        if tok:
            threading.Thread(target=lambda: self._cloud_api().logout(tok), daemon=True).start()
        self.config.set_cloud_token("", self.secret_box)
        self.config.cloud_username = ""
        self.config.cloud_email = ""
        self.config.save(self._data_dir / "config.json")
        self.cloud_contacts = None
        self._refresh_account_btn()
        self._refresh_contacts_ui()
        self.refresh_all_statuses()

    def _on_cloud_sync(self) -> None:
        if self.cloud_contacts is None:
            return
        self.cloud_contacts.sync()
        self._refresh_contacts_ui()
        self.refresh_all_statuses()

    def _on_cloud_upload_local(self) -> int:
        if self.cloud_contacts is None:
            return 0
        added = self.cloud_contacts.upload_local_contacts(self.contacts)
        self._refresh_contacts_ui()
        self.refresh_all_statuses()
        return added

    def _restore_cloud_session_async(self) -> None:
        tok = self.config.get_cloud_token(self.secret_box)
        if not tok:
            return
        uname = self.config.cloud_username
        uemail = self.config.cloud_email

        def _worker() -> None:
            mgr = CloudContactManager(self._cloud_api(), tok, username=uname, email=uemail)
            try:
                mgr.sync()
                def _ok() -> None:
                    if self._quitting or not self.winfo_exists():
                        return
                    self.cloud_contacts = mgr
                    self._refresh_account_btn()
                    self._refresh_contacts_ui()
                    self.refresh_all_statuses()
                self._enqueue_ui(_ok)
            except CloudApiError as exc:
                if exc.status in (401, 403):
                    def _revoked() -> None:
                        if self._quitting or not self.winfo_exists():
                            return
                        self._on_cloud_logout()
                        messagebox.showwarning("LanDesk", t("acc_revoked"), parent=self)
                    self._enqueue_ui(_revoked)

        threading.Thread(target=_worker, daemon=True).start()

    def _on_relay_blocked(self) -> None:
        for s in self.server.get_sessions():
            if s.ip.startswith("relay:"):
                self.server.disconnect_session(s.session_id)

    # ------------------------------------------------------------------
    # Книга контактов и группы
    # ------------------------------------------------------------------

    def _group_filter_values(self) -> List[str]:
        raw = [g.name for g in self._active_book().list_group_infos()]
        return [t("group_all"), *raw]

    def _own_group_values(self) -> List[str]:
        raw = [g.name for g in self._active_book().list_group_infos() if g.id > 0]
        return raw or [t("group_default")]

    def _open_groups_editor(self) -> None:
        GroupsDialog(self, self._active_book(), on_changed=self._on_groups_changed)

    def _on_groups_changed(self) -> None:
        self._refresh_contacts_ui()

    def _refresh_group_filter(self) -> None:
        current = self.group_filter.get()
        groups = self._group_filter_values()
        self.group_filter.configure(values=groups)
        self.group_filter.set(current if current in groups else t("group_all"))

    def _on_right_tab_change(self, value: str) -> None:
        self._right_tab = "history" if value == t("tab_history") else "contacts"
        self._apply_right_tab_chrome()
        self._refresh_contacts_ui()

    def _apply_right_tab_chrome(self) -> None:
        if self._right_tab == "history":
            self.contacts_btn_box.pack_forget()
            self.history_btn_box.pack(side="right")
            self.group_filter.pack_forget()
        else:
            self.history_btn_box.pack_forget()
            self.contacts_btn_box.pack(side="right")
            self.group_filter.pack(side="right")

    def _refresh_contacts_ui(self) -> None:
        if self._ui_mode != "admin" or not hasattr(self, "contacts_scroll") or not self.contacts_scroll.winfo_exists():
            return
        if self._right_tab == "history":
            self._render_history_list()
        else:
            self._render_contacts_list()

    def _build_compact_table_header(self) -> None:
        hdr = ctk.CTkFrame(self.contacts_scroll, fg_color=theme.TABLE_HDR_BG, height=24, corner_radius=5)
        hdr.grid(row=0, column=0, sticky="ew", padx=1, pady=(0, 2))
        hdr.pack_propagate(False)
        ctk.CTkLabel(hdr, text="", width=18).pack(side="left", padx=(6, 0))
        ctk.CTkLabel(hdr, text=t("col_name"), font=theme.font_body(9, bold=True), text_color=theme.TEXT_MUTED, anchor="w").pack(side="left", fill="x", expand=True)
        ctk.CTkLabel(hdr, text=t("col_addr"), width=108, font=theme.font_body(9, bold=True), text_color=theme.TEXT_MUTED, anchor="w").pack(side="left", padx=(4, 4))
        if self._right_tab != "history":
            ctk.CTkLabel(hdr, text=t("col_group"), width=90, font=theme.font_body(9, bold=True), text_color=theme.TEXT_MUTED, anchor="w").pack(side="left", padx=(0, 4))
        ctk.CTkLabel(hdr, text=t("col_actions"), width=116 if self._right_tab != "history" else 138, font=theme.font_body(9, bold=True), text_color=theme.TEXT_MUTED, anchor="e").pack(side="right", padx=(0, 8))

    def _bind_row_hover(self, row: ctk.CTkFrame, widgets: tuple, base_color) -> None:
        def _enter(_e) -> None:
            if row.winfo_exists():
                row.configure(fg_color=theme.ROW_HOVER)

        def _leave(_e) -> None:
            if row.winfo_exists():
                row.configure(fg_color=base_color)

        for w in widgets:
            w.bind("<Enter>", _enter)
            w.bind("<Leave>", _leave)

    def _render_contacts_list(self) -> None:
        self._refresh_group_filter()
        for child in self.contacts_scroll.winfo_children():
            child.destroy()

        query = self.search_entry.get()
        group = self.group_filter.get()
        items = self._active_book().search(query=query, group=group)
        self.contacts_count_label.configure(text=f"({len(items)})")
        self.contacts_scroll.grid_columnconfigure(0, weight=1)
        self.contacts_scroll.grid_columnconfigure(1, weight=0, uniform="")

        if not items:
            ctk.CTkLabel(self.contacts_scroll, text=t("no_contacts"), font=theme.font_body(12), text_color=theme.TEXT_MUTED, wraplength=420).grid(row=0, column=0, pady=36, padx=16)
            return

        self._build_compact_table_header()
        for idx, c in enumerate(items):
            self._build_contact_row(c, idx).grid(row=idx + 1, column=0, sticky="ew", padx=1, pady=0)

    def _find_contact_for_history(self, entry: HistoryEntry) -> Optional[Contact]:
        book = self._active_book()
        found = book.find_by_host(entry.host, entry.port)
        if found is None:
            rid = _safe_parse_relay(entry.host)
            if rid:
                found = book.find_by_host(f"relay:{rid}", entry.port)
        return found

    def _render_history_list(self) -> None:
        for child in self.contacts_scroll.winfo_children():
            child.destroy()

        query = self.search_entry.get()
        items = self.contacts.list_history(limit=50, query=query)
        self.contacts_count_label.configure(text=f"({len(items)})")
        self.contacts_scroll.grid_columnconfigure(0, weight=1)
        self.contacts_scroll.grid_columnconfigure(1, weight=0, uniform="")

        if not items:
            ctk.CTkLabel(self.contacts_scroll, text=t("no_history"), font=theme.font_body(12), text_color=theme.TEXT_MUTED, wraplength=420).grid(row=0, column=0, pady=36, padx=16)
            return

        self._build_compact_table_header()
        for idx, entry in enumerate(items):
            self._build_history_row(entry, idx).grid(row=idx + 1, column=0, sticky="ew", padx=1, pady=0)

    def _build_history_row(self, entry: HistoryEntry, idx: int) -> ctk.CTkFrame:
        base_bg = theme.ROW_EVEN if idx % 2 == 0 else theme.ROW_ODD
        holder = ctk.CTkFrame(self.contacts_scroll, fg_color="transparent")
        row = ctk.CTkFrame(holder, fg_color=base_bg, height=34, corner_radius=4)
        row.pack(fill="x")
        row.pack_propagate(False)
        ctk.CTkFrame(holder, fg_color=theme.BORDER_SUBTLE, height=1, corner_radius=0).pack(fill="x")

        relay_id = _safe_parse_relay(entry.host)
        saved_contact = self._find_contact_for_history(entry)
        status_key = saved_contact.id if saved_contact is not None else f"hist:{entry.id}"
        status = self._online_status.get(status_key)
        dot_color = theme.SUCCESS if status is True else (theme.OFFLINE if status is False else theme.WARNING)
        dot = ctk.CTkLabel(row, text="●", font=theme.font_body(11), text_color=dot_color, width=18)
        dot.pack(side="left", padx=(6, 0))

        addr_str = format_device_id(relay_id) if relay_id else entry.display_address()
        disp_name = saved_contact.name if saved_contact is not None else (entry.name or addr_str)
        if len(disp_name) > 22:
            disp_name = disp_name[:21] + "…"
        if entry.password or (saved_contact and saved_contact.password):
            disp_name = f"{disp_name} 🔑"
        name_lbl = ctk.CTkLabel(row, text=disp_name, font=theme.font_body(12, bold=True), text_color=theme.TEXT_PRIMARY, anchor="w")
        name_lbl.pack(side="left", fill="x", expand=True)

        addr_lbl = ctk.CTkLabel(row, text=addr_str, width=108, font=theme.font_mono(11, bold=False), text_color=theme.TEXT_SECONDARY, anchor="w")
        addr_lbl.pack(side="left", padx=(4, 4))

        meta_txt = entry.connected_at or ""
        if entry.connect_count > 1:
            meta_txt = f"{meta_txt} ×{entry.connect_count}".strip()
        meta_lbl = ctk.CTkLabel(row, text=meta_txt, width=78, font=theme.font_body(9), text_color=theme.TEXT_MUTED, anchor="w")
        meta_lbl.pack(side="left", padx=(0, 2))

        actions = ctk.CTkFrame(row, fg_color="transparent")
        actions.pack(side="right", padx=(0, 6))
        ctk.CTkButton(actions, text="▶", width=28, height=24, fg_color=theme.ACCENT, hover_color=theme.ACCENT_HOVER, text_color="white", corner_radius=5, font=theme.font_body(10, bold=True), command=lambda hid=entry.id: self._connect_history_by_id(hid)).pack(side="left", padx=(0, 3))
        if saved_contact is None:
            ctk.CTkButton(actions, text=t("btn_save_contact"), width=66, height=24, fg_color=theme.RELAY_BG, hover_color=theme.BTN_SECONDARY_HOVER, text_color=theme.RELAY_TEXT, corner_radius=5, font=theme.font_body(9, bold=True), command=lambda hid=entry.id: self._save_history_to_contacts(hid)).pack(side="left", padx=(0, 3))
        else:
            ctk.CTkLabel(actions, text="✓", width=20, font=theme.font_body(11, bold=True), text_color=theme.SUCCESS).pack(side="left", padx=(0, 3))
        ctk.CTkButton(actions, text="🗑", width=26, height=24, fg_color="transparent", hover_color=theme.DANGER, text_color=theme.TEXT_SECONDARY, corner_radius=5, font=theme.font_body(10), command=lambda hid=entry.id: self._delete_history(hid)).pack(side="left")

        for w in (row, dot, name_lbl, addr_lbl, meta_lbl):
            w.bind("<Double-Button-1>", lambda _e, hid=entry.id: self._connect_history_by_id(hid))
        self._bind_row_hover(row, (row, dot, name_lbl, addr_lbl, meta_lbl, actions), base_bg)
        return holder

    def _connect_history_by_id(self, hid: int) -> None:
        entry = self.contacts.get_history(hid)
        if not entry:
            return
        saved = self._find_contact_for_history(entry)
        if saved is not None:
            self._connect_contact_by_id(saved.id)
            return
        try:
            relay_room = parse_relay_address(entry.host) or ""
        except ValueError as exc:
            messagebox.showwarning("LanDesk", str(exc), parent=self)
            return
        pw = entry.password
        if not pw:
            addr_lbl = format_device_id(relay_room) if relay_room else entry.display_address()
            dlg = PasswordDialog(self, host_label=addr_lbl, default_name=entry.name)
            if dlg.result is None:
                return
            pw = dlg.result.password
            if dlg.result.save_contact:
                saved = self._active_book().add(
                    Contact(
                        name=dlg.result.contact_name or entry.name or addr_lbl,
                        host=relay_room or entry.host,
                        port=entry.port,
                        password=pw,
                    )
                )
                self._refresh_contacts_ui()
        self._connect_async(entry.host, entry.port, pw, contact=saved, relay_room=relay_room)

    def _save_history_to_contacts(self, hid: int) -> None:
        entry = self.contacts.get_history(hid)
        if not entry:
            return
        relay_id = _safe_parse_relay(entry.host)
        default_name = entry.name or (format_device_id(relay_id) if relay_id else entry.host)
        prefill = Contact(
            name=default_name,
            host=relay_id or entry.host,
            port=entry.port,
            password=entry.password,
        )
        dlg = ContactDialog(self, prefill=prefill, groups=self._own_group_values())
        if dlg.result is not None:
            try:
                added = self._active_book().add(dlg.result)
            except Exception as exc:
                messagebox.showerror("LanDesk", str(exc), parent=self)
                return
            self._online_status[added.id] = self._online_status.get(f"hist:{entry.id}")
            self._refresh_contacts_ui()
            self._check_contact_status_async(added)

    def _delete_history(self, hid: int) -> None:
        self.contacts.delete_history(hid)
        self._online_status.pop(f"hist:{hid}", None)
        self._refresh_contacts_ui()

    def _clear_history(self) -> None:
        if not self.contacts.list_history(limit=1):
            return
        if messagebox.askyesno("LanDesk", t("confirm_clear_history"), parent=self):
            self.contacts.clear_history()
            for k in [k for k in self._online_status if k.startswith("hist:")]:
                self._online_status.pop(k, None)
            self._refresh_contacts_ui()

    def _build_contact_row(self, contact: Contact, idx: int) -> ctk.CTkFrame:
        base_bg = theme.ROW_EVEN if idx % 2 == 0 else theme.ROW_ODD
        is_shared = str(contact.id).startswith("shared:")
        holder = ctk.CTkFrame(self.contacts_scroll, fg_color="transparent")
        row = ctk.CTkFrame(holder, fg_color=base_bg, height=34, corner_radius=4)
        row.pack(fill="x")
        row.pack_propagate(False)
        ctk.CTkFrame(holder, fg_color=theme.BORDER_SUBTLE, height=1, corner_radius=0).pack(fill="x")

        relay_id = _safe_parse_relay(contact.host)
        status = self._online_status.get(contact.id)
        dot_color = theme.SUCCESS if status is True else (theme.OFFLINE if status is False else theme.WARNING)
        dot = ctk.CTkLabel(row, text="●", font=theme.font_body(11), text_color=dot_color, width=18)
        dot.pack(side="left", padx=(6, 0))

        name_txt = contact.name
        if len(name_txt) > 22:
            name_txt = name_txt[:21] + "…"
        if contact.password:
            name_txt = f"{name_txt} 🔑"
        name_lbl = ctk.CTkLabel(row, text=name_txt, font=theme.font_body(12, bold=True), text_color=theme.TEXT_PRIMARY, anchor="w")
        name_lbl.pack(side="left", fill="x", expand=True)

        addr_str = format_device_id(relay_id) if relay_id else contact.display_address()
        addr_lbl = ctk.CTkLabel(row, text=addr_str, width=108, font=theme.font_mono(11, bold=False), text_color=theme.TEXT_SECONDARY, anchor="w")
        addr_lbl.pack(side="left", padx=(4, 4))

        grp_txt = contact.group if len(contact.group) <= 13 else contact.group[:12] + "…"
        grp_lbl = ctk.CTkLabel(
            row,
            text=grp_txt,
            width=88,
            font=theme.font_body(9, bold=True),
            text_color=theme.SHARED_TEXT if is_shared else theme.GROUP_TEXT,
            fg_color=theme.SHARED_BG if is_shared else theme.GROUP_BG,
            corner_radius=5,
            padx=5,
            pady=1,
            anchor="center",
        )
        grp_lbl.pack(side="left", padx=(0, 4))

        actions = ctk.CTkFrame(row, fg_color="transparent", width=116)
        actions.pack(side="right", padx=(0, 6))
        ctk.CTkButton(actions, text="▶", width=28, height=24, fg_color=theme.ACCENT, hover_color=theme.ACCENT_HOVER, text_color="white", corner_radius=5, font=theme.font_body(10, bold=True), command=lambda cid=contact.id: self._connect_contact_by_id(cid)).pack(side="left", padx=(0, 2))
        ctk.CTkButton(actions, text="👁", width=26, height=24, **theme.secondary_btn_style(), font=theme.font_body(10), command=lambda cid=contact.id: self._connect_contact_by_id(cid, view_only_override=True)).pack(side="left", padx=(0, 2))
        if is_shared:
            ctk.CTkLabel(actions, text="🤝", width=52, font=theme.font_body(10), text_color=theme.SHARED_TEXT, anchor="center").pack(side="left")
        else:
            ctk.CTkButton(actions, text="✏", width=26, height=24, **theme.secondary_btn_style(), font=theme.font_body(10), command=lambda cid=contact.id: self._edit_contact(cid)).pack(side="left", padx=(0, 2))
            ctk.CTkButton(actions, text="🗑", width=26, height=24, fg_color="transparent", hover_color=theme.DANGER, text_color=theme.TEXT_SECONDARY, corner_radius=5, font=theme.font_body(10), command=lambda cid=contact.id: self._delete_contact(cid)).pack(side="left")

        for w in (row, dot, name_lbl, addr_lbl, grp_lbl):
            w.bind("<Double-Button-1>", lambda _e, cid=contact.id: self._connect_contact_by_id(cid))
        self._bind_row_hover(row, (row, dot, name_lbl, addr_lbl, actions), base_bg)
        return holder

    def _add_contact(self) -> None:
        dlg = ContactDialog(self, groups=self._own_group_values())
        if dlg.result is not None:
            try:
                added = self._active_book().add(dlg.result)
            except Exception as exc:
                messagebox.showerror("LanDesk", str(exc), parent=self)
                return
            self._online_status[added.id] = None
            self._refresh_contacts_ui()
            self._check_contact_status_async(added)

    def _edit_contact(self, cid: str) -> None:
        book = self._active_book()
        contact = book.get(cid)
        if not contact:
            return
        dlg = ContactDialog(self, contact=contact, groups=self._own_group_values())
        if dlg.result is not None:
            try:
                book.update(dlg.result)
            except Exception as exc:
                messagebox.showerror("LanDesk", str(exc), parent=self)
                return
            self._refresh_contacts_ui()
            self._check_contact_status_async(dlg.result)

    def _delete_contact(self, cid: str) -> None:
        book = self._active_book()
        contact = book.get(cid)
        if not contact:
            return
        if messagebox.askyesno("LanDesk", t("confirm_del_contact", name=contact.name, host=contact.host), parent=self):
            try:
                book.delete(cid)
            except Exception as exc:
                messagebox.showerror("LanDesk", str(exc), parent=self)
                return
            self._online_status.pop(cid, None)
            self._refresh_contacts_ui()

    def _export_contacts(self) -> None:
        path = filedialog.asksaveasfilename(parent=self, title=t("export_title"), defaultextension=".json", initialfile="landesk_contacts.json", filetypes=[("JSON", "*.json")])
        if not path:
            return
        include_pw = messagebox.askyesno(t("export_title"), t("export_pw_ask"), parent=self)
        try:
            self._active_book().export_json(path, include_passwords=include_pw)
            messagebox.showinfo("LanDesk", t("export_ok"), parent=self)
        except OSError as exc:
            messagebox.showerror("LanDesk", t("export_err", err=exc), parent=self)

    def _import_contacts(self) -> None:
        path = filedialog.askopenfilename(parent=self, title=t("import_title"), filetypes=[("JSON", "*.json")])
        if not path:
            return
        try:
            added = self._active_book().import_json(path)
            self._refresh_contacts_ui()
            self.refresh_all_statuses()
            messagebox.showinfo("LanDesk", t("import_ok", count=added), parent=self)
        except Exception as exc:
            messagebox.showerror("LanDesk", t("import_err", err=exc), parent=self)

    def _check_contact_status_async(self, contact: Contact) -> None:
        def _worker() -> None:
            relay_id = _safe_parse_relay(contact.host)
            if relay_id:
                tok = self.config.get_relay_token(self.secret_box)
                if self.config.relay_url and tok:
                    res = check_relay_online(self.config.relay_url, tok, [relay_id])
                    self._online_status[contact.id] = res.get(relay_id, False)
            else:
                self._online_status[contact.id] = ContactManager.check_online(contact.host, contact.port, timeout=0.6)
            if not self._quitting:
                self._enqueue_ui(self._refresh_contacts_ui)

        threading.Thread(target=_worker, daemon=True).start()

    def refresh_all_statuses(self) -> None:
        items = self._active_book().list_all()
        hist_items = self.contacts.list_history(limit=50)
        if not items and not hist_items:
            return
        tcp_targets: List[tuple[str, str, int]] = []
        relay_targets: List[tuple[str, str]] = []
        for c in items:
            rid = _safe_parse_relay(c.host)
            if rid:
                relay_targets.append((c.id, rid))
            else:
                tcp_targets.append((c.id, c.host, c.port))
        for h in hist_items:
            rid = _safe_parse_relay(h.host)
            if rid:
                relay_targets.append((f"hist:{h.id}", rid))
            else:
                tcp_targets.append((f"hist:{h.id}", h.host, h.port))

        def _worker() -> None:
            if tcp_targets:
                with ThreadPoolExecutor(max_workers=8) as pool:
                    futures = {key: pool.submit(ContactManager.check_online, host, port, 0.6) for key, host, port in tcp_targets}
                    for key, fut in futures.items():
                        try:
                            self._online_status[key] = bool(fut.result())
                        except Exception:
                            self._online_status[key] = False
            if relay_targets:
                tok = self.config.get_relay_token(self.secret_box)
                if (self.config.relay_url or DEFAULT_RELAY_URL) and tok:
                    ids = list({rid for _, rid in relay_targets})
                    status_map = check_relay_online(self.config.relay_url or DEFAULT_RELAY_URL, tok, ids, timeout=3.0)
                    for key, rid in relay_targets:
                        if rid in status_map:
                            self._online_status[key] = bool(status_map[rid])
            if not self._quitting:
                self._enqueue_ui(self._refresh_contacts_ui)

        threading.Thread(target=_worker, daemon=True).start()

    # ------------------------------------------------------------------
    # Подключение
    # ------------------------------------------------------------------

    def _quick_connect(self) -> None:
        raw_addr = self.qc_ip_entry.get().strip()
        if not raw_addr:
            messagebox.showwarning("LanDesk", t("enter_addr_warn"), parent=self)
            return
        try:
            relay_room = parse_relay_address(raw_addr)
        except ValueError as exc:
            messagebox.showwarning("LanDesk", str(exc), parent=self)
            return

        if relay_room:
            host, port = relay_room, self.config.port
        else:
            try:
                host, port = parse_host_port(raw_addr, default_port=self.config.port)
            except ValueError as exc:
                messagebox.showwarning("LanDesk", str(exc), parent=self)
                return

        pw = self.qc_pw_entry.get()
        book = self._active_book()
        existing = book.find_by_host(host, port)
        if not existing and relay_room:
            existing = book.find_by_host(f"relay:{relay_room}", port)
        if not pw and existing and existing.password:
            pw = existing.password

        if not pw:
            label = f"ID {format_device_id(relay_room)}" if relay_room else f"{host}:{port}"
            dlg = PasswordDialog(self, host_label=label, default_name=existing.name if existing else "")
            if dlg.result is None:
                return
            pw = dlg.result.password
            if dlg.result.save_contact:
                if existing:
                    existing.password = pw
                    if dlg.result.contact_name:
                        existing.name = dlg.result.contact_name
                    book.update(existing)
                else:
                    existing = book.add(Contact(name=dlg.result.contact_name or (format_device_id(relay_room) if relay_room else host), host=host, port=port, password=pw))
                self._refresh_contacts_ui()

        self._connect_async(host, port, pw, contact=existing, relay_room=relay_room or "")

    def _connect_contact_by_id(self, cid: str, *, view_only_override: Optional[bool] = None) -> None:
        book = self._active_book()
        contact = book.get(cid)
        if not contact:
            return
        try:
            relay_room = parse_relay_address(contact.host) or ""
        except ValueError as exc:
            messagebox.showwarning("LanDesk", str(exc), parent=self)
            return

        pw = contact.password
        if not pw:
            addr_lbl = format_device_id(relay_room) if relay_room else contact.display_address()
            dlg = PasswordDialog(self, host_label=f"{contact.name} ({addr_lbl})", default_name=contact.name)
            if dlg.result is None:
                return
            pw = dlg.result.password
            if dlg.result.save_contact:
                try:
                    if str(contact.id).startswith("shared:"):
                        book.add(
                            Contact(
                                name=dlg.result.contact_name or contact.name,
                                host=relay_room or contact.host,
                                port=contact.port,
                                password=pw,
                            )
                        )
                    else:
                        contact.password = pw
                        book.update(contact)
                    self._refresh_contacts_ui()
                except Exception as exc:
                    messagebox.showwarning("LanDesk", str(exc), parent=self)
        self._connect_async(contact.host, contact.port, pw, contact=contact, relay_room=relay_room, view_only_override=view_only_override)

    def _connect_async(
        self,
        host: str,
        port: int,
        password: str,
        contact: Optional[Contact] = None,
        relay_room: str = "",
        view_only_override: Optional[bool] = None,
    ) -> None:
        display_target = format_device_id(relay_room) if relay_room else f"{host}:{port}"
        title = f"{contact.name} ({display_target})" if contact else display_target
        relay_url = self.config.relay_url if relay_room else ""
        relay_token = self.config.get_relay_token(self.secret_box) if relay_room else ""
        if view_only_override is not None:
            view_only = bool(view_only_override)
        else:
            view_only = bool(self.qc_view_only_var.get()) if hasattr(self, "qc_view_only_var") else False
        caller_id = self.config.relay_room_id if relay_room else ""
        cancelled = [False]
        client_ref: List[Optional[RemoteClient]] = [None]

        def _cancel_conn() -> None:
            cancelled[0] = True
            c = client_ref[0]
            if c is not None:
                c.abort_connect()

        conn_dlg = ConnectingDialog(self, target=title, on_cancel=_cancel_conn)

        def _worker() -> None:
            client = RemoteClient(
                host,
                port,
                password,
                relay_url=relay_url,
                relay_token=relay_token,
                relay_room=relay_room,
                caller_id=caller_id,
            )
            client_ref[0] = client
            client.on_waiting_confirmation = lambda host_name, sec: self._enqueue_ui(
                lambda hn=host_name, s=sec: (
                    conn_dlg.winfo_exists() and conn_dlg.set_waiting_confirmation(hn, s)
                )
            )

            def _select_session_cb(host_name: str, sessions: List[dict]) -> Optional[int]:
                done = threading.Event()
                picked: List[Optional[int]] = [None]

                def _open() -> None:
                    if cancelled[0] or not self.winfo_exists():
                        done.set()
                        return
                    try:
                        if conn_dlg.winfo_exists():
                            conn_dlg.withdraw()
                    except Exception:
                        pass

                    def _on_dec(sid: Optional[int]) -> None:
                        picked[0] = sid
                        if sid is not None and not cancelled[0]:
                            try:
                                if conn_dlg.winfo_exists():
                                    conn_dlg.deiconify()
                                    conn_dlg.lift()
                            except Exception:
                                pass
                        done.set()

                    SessionSelectDialog(self, host_name=host_name, sessions=sessions, on_decision=_on_dec)

                self._enqueue_ui(_open)
                done.wait(timeout=125.0)
                return picked[0]

            client.on_select_session = _select_session_cb
            if cancelled[0]:
                self._enqueue_ui(conn_dlg.finish)
                return
            try:
                client.connect(timeout=8.0 if relay_room else 6.0)
            except AuthError as exc:
                msg = str(exc)
                self._enqueue_ui(
                    lambda m=msg: (
                        conn_dlg.finish(),
                        (not cancelled[0]) and messagebox.showerror(t("auth_error_title"), m, parent=self),
                    )
                )
                return
            except Exception as exc:
                msg = str(exc)
                self._enqueue_ui(
                    lambda m=msg: (
                        conn_dlg.finish(),
                        (not cancelled[0]) and messagebox.showerror(t("conn_error_title"), m, parent=self),
                    )
                )
                return

            if cancelled[0]:
                client.disconnect()
                self._enqueue_ui(conn_dlg.finish)
                return

            if contact is not None:
                self._active_book().mark_connected(contact.id)
                self._online_status[contact.id] = True
            record_host = relay_room or host
            record_name = contact.name if contact is not None else (format_device_id(relay_room) if relay_room else host)
            try:
                entry = self.contacts.record_history(record_host, port, name=record_name, password=password)
                self._online_status[f"hist:{entry.id}"] = True
            except Exception:
                pass
            self._enqueue_ui(lambda: (conn_dlg.finish(), self._open_viewer(client, title, view_only=view_only)))

        threading.Thread(target=_worker, daemon=True).start()

    def _open_viewer(self, client: RemoteClient, title: str, *, view_only: bool = False) -> None:
        self._refresh_contacts_ui()

        def _on_viewer_close() -> None:
            if viewer in self._active_viewers:
                self._active_viewers.remove(viewer)

        viewer = ViewerWindow(self, client, title=title, on_close=_on_viewer_close, view_only=view_only)
        self._active_viewers.append(viewer)

    # ------------------------------------------------------------------
    # Трей и выход
    # ------------------------------------------------------------------

    def _format_tray_tooltip(self) -> str:
        rst = self.relay_agent.status
        st_lbl = (
            t("tray_st_online")
            if rst.state == "online"
            else (t("tray_st_connecting") if rst.state == "connecting" else t("tray_st_offline"))
        )
        pw = self.server.get_active_password() or t("mini_pw_unset")
        if self.config.password_mode == "dynamic":
            mode_lbl = t("mini_pin")
            pw_disp = self._format_pin(pw) if len(pw) == 4 else pw
        else:
            mode_lbl = t("mini_pw")
            pw_disp = pw
        text = (
            f"{APP_NAME} v{__version__} • {st_lbl}\n"
            f"──────────────────\n"
            f"ID:  {format_device_id(self.config.relay_room_id)}\n"
            f"IP:  {self._selected_ip}\n"
            f"{mode_lbl}: {pw_disp}"
        )
        # Win32 NOTIFYICONDATAW.szTip ограничивается 128 символами (с нуль-терминатором)
        return text[:125]

    def _update_tray_tooltip(self) -> None:
        if self._tray_popup is not None and self._tray_popup.winfo_exists():
            self._tray_popup.refresh()
        if self._tray_icon is not None:
            try:
                # Коли активна кастомна округла картка на Windows — очищаємо стандартну прямокутну підказку
                self._tray_icon.title = "" if self._tray_hover_hooked else self._format_tray_tooltip()
                self._tray_icon.menu = self._make_tray_menu()
                self._tray_icon.update_menu()
            except Exception:
                pass

    def _install_tray_hover_hook(self, icon) -> None:
        if sys.platform != "win32" or not hasattr(icon, "_message_handlers"):
            return
        try:
            from pystray._util import win32 as _ps_win32

            wm_notify = getattr(_ps_win32, "WM_NOTIFY", None)
            orig_notify = icon._message_handlers.get(wm_notify) if wm_notify is not None else None
            if not callable(orig_notify):
                return

            user32 = ctypes.windll.user32
            wm_mousemove = 0x0200
            click_msgs = (0x0201, 0x0202, 0x0203, 0x0204, 0x0205, 0x007B)

            def _wrapped_notify(wparam, lparam):
                try:
                    if lparam == wm_mousemove:
                        pt = wintypes.POINT()
                        if user32.GetCursorPos(ctypes.byref(pt)):
                            now = time.monotonic()
                            self._last_tray_hover_xy = (int(pt.x), int(pt.y))
                            self._last_tray_hover_ts = now
                            if (not self._tray_popup_visible) and (now - self._last_tray_enqueue_ts >= 0.06):
                                self._last_tray_enqueue_ts = now
                                self._enqueue_ui(
                                    lambda x=int(pt.x), y=int(pt.y): self._show_tray_popup(x, y)
                                )
                    elif lparam in click_msgs:
                        self._enqueue_ui(self._hide_tray_popup)
                except Exception:
                    pass
                return orig_notify(wparam, lparam)

            icon._message_handlers[wm_notify] = _wrapped_notify
            self._tray_hover_hooked = True
        except Exception:
            pass

    def _show_tray_popup(self, cursor_x: int, cursor_y: int) -> None:
        if self._quitting or not self.winfo_exists():
            return
        if self._tray_popup is None or not self._tray_popup.winfo_exists():
            self._tray_popup = TrayHoverPopup(self)
        self._tray_popup.show_at(cursor_x, cursor_y)
        self._tray_popup_visible = True
        if self._tray_hover_watch_id is None:
            self._tray_hover_watch_id = self.after(100, self._watch_tray_hover)

    def _watch_tray_hover(self) -> None:
        self._tray_hover_watch_id = None
        if self._quitting or not self._tray_popup_visible:
            return
        try:
            if sys.platform == "win32":
                pt = wintypes.POINT()
                if ctypes.windll.user32.GetCursorPos(ctypes.byref(pt)):
                    hx, hy = self._last_tray_hover_xy
                    if (
                        abs(int(pt.x) - hx) > 24 or abs(int(pt.y) - hy) > 24
                    ) and (time.monotonic() - self._last_tray_hover_ts > 0.12):
                        self._hide_tray_popup()
                        return
        except Exception:
            self._hide_tray_popup()
            return
        self._tray_hover_watch_id = self.after(100, self._watch_tray_hover)

    def _hide_tray_popup(self) -> None:
        if self._tray_hover_watch_id is not None:
            try:
                self.after_cancel(self._tray_hover_watch_id)
            except Exception:
                pass
            self._tray_hover_watch_id = None
        self._tray_popup_visible = False
        if self._tray_popup is not None and self._tray_popup.winfo_exists():
            self._tray_popup.hide()

    def _on_tray_ready(self, icon) -> None:
        self._install_tray_hover_hook(icon)
        try:
            icon.visible = True
        except Exception:
            pass
        self._enqueue_ui(self._update_tray_tooltip)

    def _tray_copy_id(self, _icon=None, _item=None) -> None:
        self._enqueue_ui(lambda: set_clipboard_text(format_device_id(self.config.relay_room_id)))

    def _tray_copy_ip(self, _icon=None, _item=None) -> None:
        self._enqueue_ui(lambda: set_clipboard_text(self._selected_ip))

    def _tray_copy_pw(self, _icon=None, _item=None) -> None:
        def _do() -> None:
            pw = self.server.get_active_password()
            if pw:
                set_clipboard_text(pw)

        self._enqueue_ui(_do)

    def _tray_open_default(self, _icon=None, _item=None) -> None:
        self._enqueue_ui(self.restore_last_mode)

    def _tray_open_user(self, _icon=None, _item=None) -> None:
        self._enqueue_ui(lambda: (self._restore_window(), self.set_ui_mode("user")))

    def _tray_open_admin(self, _icon=None, _item=None) -> None:
        self._enqueue_ui(lambda: (self._restore_window(), self.set_ui_mode("admin")))

    def _tray_open_settings(self, _icon=None, _item=None) -> None:
        self._enqueue_ui(lambda: (self._restore_window(), SettingsDialog(self)))

    def _tray_open_about(self, _icon=None, _item=None) -> None:
        self._enqueue_ui(lambda: AboutDialog(self))

    def _tray_quit(self, _icon=None, _item=None) -> None:
        self._enqueue_ui(self.quit_app)

    def _make_tray_menu(self):
        rid_fmt = format_device_id(self.config.relay_room_id)
        ip_str = self._selected_ip
        pw = self.server.get_active_password() or ""
        pw_disp = (self._format_pin(pw) if (self.config.password_mode == "dynamic" and len(pw) == 4) else pw) or t("mini_pw_unset")
        mode_lbl = t("mini_pin") if self.config.password_mode == "dynamic" else t("mini_pw")
        items = [
            pystray.MenuItem(t("tray_copy_id", id=rid_fmt), self._tray_copy_id),
            pystray.MenuItem(t("tray_copy_ip", ip=ip_str), self._tray_copy_ip),
        ]
        if self._lanrelay_ip:
            items.append(pystray.MenuItem(t("tray_copy_lanrelay_ip", ip=self._lanrelay_ip), self._tray_copy_lanrelay_ip))
        items.extend([
            pystray.MenuItem(t("tray_copy_pw", label=mode_lbl, pw=pw_disp), self._tray_copy_pw),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem(t("tray_open"), self._tray_open_default, default=True),
        ])
        if self._client_only:
            items.append(pystray.MenuItem(t("tray_settings"), self._tray_open_settings))
        else:
            items.append(pystray.MenuItem(t("tray_mode_user"), self._tray_open_user))
            items.append(pystray.MenuItem(t("tray_mode_admin"), self._tray_open_admin))
        items.extend([
            pystray.MenuItem(t("tray_about"), self._tray_open_about),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem(t("tray_exit"), self._tray_quit),
        ])
        return pystray.Menu(*items)

    def _setup_tray(self) -> None:
        if pystray is None:
            return
        self._tray_icon = pystray.Icon(
            APP_NAME,
            load_tray_icon(64),
            "" if sys.platform == "win32" else self._format_tray_tooltip(),
            self._make_tray_menu(),
        )
        threading.Thread(
            target=lambda: self._tray_icon.run(setup=self._on_tray_ready),
            name="LanDesk-Tray",
            daemon=True,
        ).start()

    def _rebuild_tray_menu(self) -> None:
        if self._tray_icon is not None:
            try:
                self._tray_icon.menu = self._make_tray_menu()
                self._tray_icon.update_menu()
            except Exception:
                pass
            self._update_tray_tooltip()

    def _restore_window(self) -> None:
        self.deiconify()
        self.lift()
        self.focus_force()

    def _notify_credentials(self) -> None:
        pw = self.server.get_active_password() or t("mini_pw_unset")
        mode_lbl = t("mini_pin") if self.config.password_mode == "dynamic" else t("mini_pw")
        text = f"ID: {format_device_id(self.config.relay_room_id)}\nIP: {self._selected_ip}:{self.server.port}\n{mode_lbl}: {pw}"
        if self._tray_icon:
            try:
                self._tray_icon.notify(text, APP_NAME)
                return
            except Exception:
                pass
        messagebox.showinfo(t("creds_title"), text, parent=self)

    def _on_window_close(self) -> None:
        if self._enable_tray and self.config.minimize_to_tray and not self._quitting:
            self.withdraw()
            return
        self.quit_app()

    def quit_app(self) -> None:
        if self._quitting:
            return
        self._quitting = True
        self.relay_agent._on_status = None
        self._hide_tray_popup()
        if self._tray_popup is not None:
            try:
                self._tray_popup.destroy()
            except Exception:
                pass
            self._tray_popup = None
        for v in list(self._active_viewers):
            try:
                v.close()
            except Exception:
                pass
        try:
            self.relay_agent.stop()
        except Exception:
            pass
        try:
            self.lanrelay_agent.stop()
        except Exception:
            pass
        try:
            from ..lanrelay_service import stop_lanrelay_service_tunnel

            stop_lanrelay_service_tunnel(wait_sec=2.5)
        except Exception:
            pass
        try:
            self.server.stop()
        except Exception:
            pass
        try:
            self.contacts.close()
        except Exception:
            pass
        if self._tray_icon is not None:
            try:
                self._tray_icon.stop()
            except Exception:
                pass
            self._tray_icon = None
        self.destroy()
