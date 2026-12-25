"""Компактное светлое мини-окно (виджет): 9-значный ID, локальный IP и пароль (UA / EN)."""

from __future__ import annotations

from typing import TYPE_CHECKING

import customtkinter as ctk

from ..i18n import t
from ..input_ctrl import set_clipboard_text
from ..network import format_device_id
from . import theme

if TYPE_CHECKING:
    from .main_window import MainWindow


class MiniWidget(ctk.CTkToplevel):
    """Компактный режим LanDesk: всегда показывает ID, IP и пароль/PIN."""

    WIDTH = 286
    HEIGHT = 166

    def __init__(self, master: "MainWindow") -> None:
        super().__init__(master)
        self._app = master
        self._show_custom_pw = False
        self._drag_dx = 0
        self._drag_dy = 0

        self.title(t("mini_title"))
        self.overrideredirect(True)
        self.configure(fg_color=theme.BG_APP)
        self.resizable(False, False)

        sw = self.winfo_screenwidth()
        sh = self.winfo_screenheight()
        saved_x = master.config.mini_pos_x
        saved_y = master.config.mini_pos_y
        if isinstance(saved_x, int) and isinstance(saved_y, int):
            x = max(0, min(sw - self.WIDTH, saved_x))
            y = max(0, min(sh - self.HEIGHT, saved_y))
        else:
            x = max(12, sw - self.WIDTH - 16)
            y = max(12, sh - self.HEIGHT - 56)
        self.geometry(f"{self.WIDTH}x{self.HEIGHT}+{x}+{y}")

        self._always_on_top = bool(master.config.mini_always_on_top)
        try:
            self.attributes("-topmost", self._always_on_top)
        except Exception:
            pass

        self._build_ui()
        self.refresh()

    def _build_ui(self) -> None:
        outer = ctk.CTkFrame(self, fg_color=theme.BG_CARD, corner_radius=10, border_width=1.5, border_color=theme.BORDER_INPUT)
        outer.pack(fill="both", expand=True)

        # Чёткая красная акцентная полоса сверху
        ctk.CTkFrame(outer, fg_color=theme.ACCENT, height=3, corner_radius=2).pack(fill="x", padx=2, pady=(2, 0))

        header = ctk.CTkFrame(outer, fg_color=theme.BG_CARD_ALT, height=28, corner_radius=6)
        header.pack(fill="x", padx=2, pady=(0, 0))
        header.pack_propagate(False)

        self.status_dot = ctk.CTkLabel(header, text="●", font=theme.font_body(10), text_color=theme.SUCCESS, width=12)
        self.status_dot.pack(side="left", padx=(8, 3))

        self.title_lbl = ctk.CTkLabel(header, text="LanDesk", font=theme.font_body(11, bold=True), text_color=theme.TEXT_PRIMARY)
        self.title_lbl.pack(side="left")

        self.sessions_badge = ctk.CTkLabel(header, text="", font=theme.font_body(9, bold=True), text_color=theme.SUCCESS)
        self.sessions_badge.pack(side="left", padx=(6, 0))

        ctk.CTkButton(header, text="✕", width=22, height=18, fg_color="transparent", hover_color=theme.BADGE_BG, text_color=theme.TEXT_SECONDARY, font=theme.font_body(10), command=self._on_close_mini).pack(side="right", padx=(1, 4))
        ctk.CTkButton(header, text="🗖", width=22, height=18, fg_color="transparent", hover_color=theme.BTN_SECONDARY_HOVER, text_color=theme.TEXT_PRIMARY, font=theme.font_body(10), command=self._app.exit_mini_mode).pack(side="right", padx=1)

        self.pin_btn = ctk.CTkButton(
            header,
            text="📌",
            width=22,
            height=18,
            fg_color=theme.ACCENT if self._always_on_top else "transparent",
            hover_color=theme.ACCENT_HOVER if self._always_on_top else theme.BTN_SECONDARY_HOVER,
            text_color="white" if self._always_on_top else theme.TEXT_SECONDARY,
            font=theme.font_body(9),
            command=self._toggle_topmost,
        )
        self.pin_btn.pack(side="right", padx=1)

        ctk.CTkFrame(outer, fg_color=theme.BORDER_SUBTLE, height=1).pack(fill="x", padx=2)

        # 1. ID (выделенная карточка)
        id_row = ctk.CTkFrame(outer, fg_color=theme.ID_CARD_BG, corner_radius=8, border_width=1, border_color=theme.ID_CARD_BORDER)
        id_row.pack(fill="x", padx=9, pady=(8, 4))
        self.id_kind_lbl = ctk.CTkLabel(id_row, text="● ID", width=42, font=theme.font_body(10, bold=True), text_color=theme.OFFLINE, anchor="w")
        self.id_kind_lbl.pack(side="left", padx=(8, 2), pady=6)
        self.id_value_lbl = ctk.CTkLabel(id_row, text=format_device_id(self._app.config.relay_room_id), font=theme.font_mono(16), text_color=theme.ACCENT)
        self.id_value_lbl.pack(side="left", fill="x", expand=True, anchor="w")
        self.id_copy_btn = ctk.CTkButton(id_row, text="📋", width=26, height=24, fg_color=theme.BG_CARD, hover_color=theme.BTN_SECONDARY_HOVER, text_color=theme.TEXT_PRIMARY, border_width=1, border_color=theme.ID_CARD_BORDER, corner_radius=6, font=theme.font_body(10), command=self._copy_id)
        self.id_copy_btn.pack(side="right", padx=5)

        # 2. IP
        ip_row = ctk.CTkFrame(outer, fg_color=theme.BG_CARD_ALT, corner_radius=8, border_width=1, border_color=theme.BORDER_SUBTLE)
        ip_row.pack(fill="x", padx=9, pady=(0, 4))
        ctk.CTkLabel(ip_row, text="IP", width=42, font=theme.font_body(10, bold=True), text_color=theme.TEXT_SECONDARY, anchor="w").pack(side="left", padx=(8, 2), pady=5)
        self.ip_value_lbl = ctk.CTkLabel(ip_row, text=self._app._selected_ip, font=theme.font_mono(14), text_color=theme.TEXT_PRIMARY)
        self.ip_value_lbl.pack(side="left", fill="x", expand=True, anchor="w")
        self.ip_copy_btn = ctk.CTkButton(ip_row, text="📋", width=26, height=24, **theme.secondary_btn_style(), font=theme.font_body(10), command=self._copy_ip)
        self.ip_copy_btn.pack(side="right", padx=5)

        # 3. Пароль / PIN
        pw_row = ctk.CTkFrame(outer, fg_color=theme.BG_CARD_ALT, corner_radius=8, border_width=1, border_color=theme.BORDER_SUBTLE)
        pw_row.pack(fill="x", padx=9, pady=(0, 8))
        self.pw_kind_lbl = ctk.CTkLabel(pw_row, text=t("mini_pin"), width=42, font=theme.font_body(10, bold=True), text_color=theme.TEXT_SECONDARY, anchor="w")
        self.pw_kind_lbl.pack(side="left", padx=(8, 2), pady=5)
        self.pw_value_lbl = ctk.CTkLabel(pw_row, text="0 0 0 0", font=theme.font_mono(16), text_color=theme.TEXT_PRIMARY)
        self.pw_value_lbl.pack(side="left", fill="x", expand=True, anchor="w")
        self.pw_copy_btn = ctk.CTkButton(pw_row, text="📋", width=26, height=24, **theme.secondary_btn_style(), font=theme.font_body(10), command=self._copy_pw)
        self.pw_copy_btn.pack(side="right", padx=(2, 5))
        self.pw_action_btn = ctk.CTkButton(pw_row, text="↻", width=26, height=24, fg_color=theme.ACCENT, hover_color=theme.ACCENT_HOVER, text_color="white", corner_radius=6, font=theme.font_body(11, bold=True), command=self._on_pw_action)
        self.pw_action_btn.pack(side="right", padx=1)

        for w in (header, self.status_dot, self.title_lbl, self.sessions_badge, outer):
            w.bind("<ButtonPress-1>", self._start_drag)
            w.bind("<B1-Motion>", self._do_drag)
            w.bind("<ButtonRelease-1>", self._end_drag)
        for w in (header, self.title_lbl):
            w.bind("<Double-Button-1>", lambda _e: self._app.exit_mini_mode())

    def _start_drag(self, event) -> None:
        self._drag_dx = event.x_root - self.winfo_x()
        self._drag_dy = event.y_root - self.winfo_y()

    def _do_drag(self, event) -> None:
        self.geometry(f"+{event.x_root - self._drag_dx}+{event.y_root - self._drag_dy}")

    def _end_drag(self, _event) -> None:
        try:
            self._app.config.mini_pos_x = int(self.winfo_x())
            self._app.config.mini_pos_y = int(self.winfo_y())
            self._app.config.save(self._app._data_dir / "config.json")
        except Exception:
            pass

    def _toggle_topmost(self) -> None:
        self._always_on_top = not self._always_on_top
        try:
            self.attributes("-topmost", self._always_on_top)
        except Exception:
            pass
        self.pin_btn.configure(
            fg_color=theme.ACCENT if self._always_on_top else "transparent",
            hover_color=theme.ACCENT_HOVER if self._always_on_top else theme.BTN_SECONDARY_HOVER,
            text_color="white" if self._always_on_top else theme.TEXT_SECONDARY,
        )
        self._app.config.mini_always_on_top = self._always_on_top
        self._app.config.save(self._app._data_dir / "config.json")

    def _on_close_mini(self) -> None:
        if self._app._enable_tray:
            self.withdraw()
        else:
            self._app.exit_mini_mode()

    def _copy_id(self) -> None:
        set_clipboard_text(format_device_id(self._app.config.relay_room_id))
        self.id_copy_btn.configure(text="✓")
        self.after(900, lambda: self.winfo_exists() and self.id_copy_btn.configure(text="📋"))

    def _copy_ip(self) -> None:
        set_clipboard_text(self._app._selected_ip)
        self.ip_copy_btn.configure(text="✓")
        self.after(900, lambda: self.winfo_exists() and self.ip_copy_btn.configure(text="📋"))

    def _copy_pw(self) -> None:
        pw = self._app.server.get_active_password()
        if pw:
            set_clipboard_text(pw)
        self.pw_copy_btn.configure(text="✓")
        self.after(900, lambda: self.winfo_exists() and self.pw_copy_btn.configure(text="📋"))

    def _on_pw_action(self) -> None:
        if self._app.config.password_mode == "dynamic":
            self._app._regenerate_pin()
        else:
            self._show_custom_pw = not self._show_custom_pw
        self.refresh()

    def refresh(self) -> None:
        if not self.winfo_exists():
            return
        rst = self._app.relay_agent.status
        id_color = theme.SUCCESS if rst.state == "online" else (
            theme.WARNING if rst.state == "connecting" else (
                theme.DANGER if rst.state == "error" else theme.OFFLINE
            )
        )
        self.id_kind_lbl.configure(text="● ID", text_color=id_color)
        self.id_value_lbl.configure(text=format_device_id(self._app.config.relay_room_id))
        self.ip_value_lbl.configure(text=self._app._selected_ip)
        self.status_dot.configure(text_color=theme.SUCCESS if self._app.server.is_running else theme.DANGER)

        sessions = self._app.server.get_sessions()
        self.sessions_badge.configure(text=t("mini_connected", count=len(sessions)) if sessions else "")

        if self._app.config.password_mode == "dynamic":
            pin = self._app.server.get_dynamic_pin()
            self.pw_kind_lbl.configure(text=t("mini_pin"))
            self.pw_value_lbl.configure(text=" ".join(pin) if len(pin) == 4 else pin)
            self.pw_action_btn.configure(text="↻", fg_color=theme.ACCENT, hover_color=theme.ACCENT_HOVER, text_color="white")
        else:
            pw = self._app.server.get_active_password()
            self.pw_kind_lbl.configure(text=t("mini_pw"))
            if not pw:
                display = t("mini_pw_unset")
            elif self._show_custom_pw:
                display = pw if len(pw) <= 12 else pw[:11] + "…"
            else:
                display = "•" * min(len(pw), 10)
            self.pw_value_lbl.configure(text=display)
            self.pw_action_btn.configure(text="👁", fg_color=theme.BTN_SECONDARY, hover_color=theme.BTN_SECONDARY_HOVER, text_color=theme.TEXT_PRIMARY)
