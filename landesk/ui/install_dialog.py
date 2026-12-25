"""Модальный диалог установки / удаления LanDesk (пользователь, домен AD, служба Windows RDS)."""

from __future__ import annotations

from tkinter import messagebox
from typing import Callable, Optional

import customtkinter as ctk

from ..assets_util import apply_window_icon
from ..config import get_data_dir
from ..i18n import t
from ..installer import (
    get_all_users_install_dir,
    get_install_dir,
    install_application,
    is_installed,
    launch_elevated_install,
    uninstall_application,
)
from ..wts_sessions import is_user_admin
from . import theme


class InstallDialog(ctk.CTkToplevel):
    """Окно выбора режима установки LanDesk: текущий пользователь / домен AD / служба Windows."""

    def __init__(
        self,
        master: ctk.CTk,
        autostart_mode: str = "tray",
        on_changed: Optional[Callable[[], None]] = None,
    ) -> None:
        super().__init__(master)
        self._autostart_mode = autostart_mode
        self._on_changed = on_changed

        self.title(t("install_title"))
        sw = self.winfo_screenwidth()
        sh = self.winfo_screenheight()
        w = min(490, max(360, sw - 40))
        h = min(545, max(420, sh - 80))
        x = max(0, (sw - w) // 2)
        y = max(0, (sh - h) // 2)
        self.geometry(f"{w}x{h}+{x}+{y}")
        self.resizable(False, False)
        self.configure(fg_color=theme.BG_APP)
        apply_window_icon(self)
        self.transient(master)
        self.grab_set()

        card = ctk.CTkFrame(
            self,
            fg_color=theme.BG_CARD,
            corner_radius=12,
            border_width=1,
            border_color=theme.BORDER_SUBTLE,
        )
        card.pack(fill="both", expand=True, padx=14, pady=14)

        ctk.CTkLabel(
            card,
            text=t("install_heading"),
            font=theme.font_title(18),
            text_color=theme.TEXT_PRIMARY,
        ).pack(anchor="w", padx=20, pady=(16, 4))

        ctk.CTkLabel(
            card,
            text=t("install_desc"),
            font=theme.font_body(11),
            text_color=theme.TEXT_SECONDARY,
            wraplength=420,
            justify="left",
        ).pack(anchor="w", padx=20, pady=(0, 8))

        ctk.CTkLabel(
            card,
            text=t("install_scope_lbl"),
            font=theme.font_body(11, bold=True),
            text_color=theme.TEXT_PRIMARY,
        ).pack(anchor="w", padx=20, pady=(2, 4))

        self.scope_var = ctk.StringVar(value="user")
        scope_box = ctk.CTkFrame(card, fg_color=theme.BG_CARD_ALT, corner_radius=9, border_width=1, border_color=theme.BORDER_SUBTLE)
        scope_box.pack(fill="x", padx=20, pady=(0, 8))

        for val, label_key in (
            ("user", "install_scope_user"),
            ("all_users", "install_scope_all"),
            ("service", "install_scope_service"),
        ):
            ctk.CTkRadioButton(
                scope_box,
                text=t(label_key),
                variable=self.scope_var,
                value=val,
                font=theme.font_body(11),
                text_color=theme.TEXT_PRIMARY,
                radiobutton_width=16,
                radiobutton_height=16,
                command=self._update_target_label,
            ).pack(anchor="w", padx=12, pady=5)

        already = is_installed()
        self.target_lbl = ctk.CTkLabel(
            card,
            text="",
            font=theme.font_body(10),
            text_color=theme.SUCCESS if already else theme.TEXT_MUTED,
            wraplength=420,
            justify="left",
        )
        self.target_lbl.pack(anchor="w", padx=20, pady=(0, 8))
        self._update_target_label()

        self.desktop_var = ctk.BooleanVar(value=True)
        ctk.CTkCheckBox(
            card,
            text=t("install_desktop"),
            variable=self.desktop_var,
            font=theme.font_body(12),
            text_color=theme.TEXT_PRIMARY,
        ).pack(anchor="w", padx=20, pady=4)

        self.startmenu_var = ctk.BooleanVar(value=True)
        ctk.CTkCheckBox(
            card,
            text=t("install_startmenu"),
            variable=self.startmenu_var,
            font=theme.font_body(12),
            text_color=theme.TEXT_PRIMARY,
        ).pack(anchor="w", padx=20, pady=4)

        self.autostart_var = ctk.BooleanVar(value=True)
        ctk.CTkCheckBox(
            card,
            text=t("install_autostart"),
            variable=self.autostart_var,
            font=theme.font_body(12),
            text_color=theme.TEXT_PRIMARY,
        ).pack(anchor="w", padx=20, pady=4)

        self.vpn_var = ctk.BooleanVar(value=True)
        ctk.CTkCheckBox(
            card,
            text=t("startup_chk_vpn"),
            variable=self.vpn_var,
            font=theme.font_body(11, bold=True),
            text_color=theme.TEXT_PRIMARY,
        ).pack(anchor="w", padx=20, pady=4)

        btn_row = ctk.CTkFrame(card, fg_color="transparent")
        btn_row.pack(fill="x", side="bottom", padx=20, pady=(12, 16))

        if already:
            ctk.CTkButton(
                btn_row,
                text=t("uninstall_btn"),
                width=96,
                height=36,
                fg_color=theme.BADGE_BG,
                hover_color=theme.BTN_SECONDARY_HOVER,
                text_color=theme.DANGER,
                corner_radius=8,
                command=self._do_uninstall,
            ).pack(side="left")

        ctk.CTkButton(
            btn_row,
            text=t("cancel"),
            width=96,
            height=36,
            **theme.secondary_btn_style(),
            command=self.destroy,
        ).pack(side="right")

        ctk.CTkButton(
            btn_row,
            text=t("install_reinstall_btn") if already else t("install_btn"),
            width=164,
            height=36,
            fg_color=theme.ACCENT,
            hover_color=theme.ACCENT_HOVER,
            text_color="white",
            corner_radius=8,
            font=theme.font_body(12, bold=True),
            command=self._do_install,
        ).pack(side="right", padx=(0, 8))

        self.bind("<Escape>", lambda _e: self.destroy())
        self.wait_window(self)

    def _update_target_label(self) -> None:
        scope = self.scope_var.get()
        path = get_all_users_install_dir() if scope in ("all_users", "service") else get_install_dir()
        already = is_installed()
        txt = t("install_already", path=path) if (already and scope == "user") else t("install_target", path=path)
        self.target_lbl.configure(text=txt)

    def _do_install(self) -> None:
        scope = self.scope_var.get()
        create_desktop = bool(self.desktop_var.get())
        create_startmenu = bool(self.startmenu_var.get())
        enable_autostart = bool(self.autostart_var.get())
        install_vpn = bool(self.vpn_var.get())
        if install_vpn and scope == "user":
            scope = "all_users"
        src_data = get_data_dir()

        if scope in ("all_users", "service") and not is_user_admin():
            try:
                launched = launch_elevated_install(
                    scope,
                    create_desktop=create_desktop,
                    create_start_menu=create_startmenu,
                    enable_autostart=enable_autostart,
                    autostart_mode=self._autostart_mode,
                    install_vpn=install_vpn,
                    source_data_dir=src_data,
                )
                if launched:
                    messagebox.showinfo(t("install_title"), t("install_uac_started"), parent=self)
                    self.destroy()
                    return
            except Exception as exc:
                messagebox.showerror(t("install_title"), t("install_err", err=exc), parent=self)
                return

        try:
            dest = install_application(
                create_desktop=create_desktop,
                create_start_menu=create_startmenu,
                enable_autostart=enable_autostart,
                autostart_mode=self._autostart_mode,
                scope=scope,
                install_service=(scope == "service"),
                install_vpn=install_vpn,
                source_data_dir=src_data,
            )
        except Exception as exc:
            messagebox.showerror(t("install_title"), t("install_err", err=exc), parent=self)
            return
        if self._on_changed:
            try:
                self._on_changed()
            except Exception:
                pass
        messagebox.showinfo(t("install_title"), t("install_ok", path=dest), parent=self)
        self.destroy()

    def _do_uninstall(self) -> None:
        if not messagebox.askyesno(t("install_title"), t("uninstall_ask"), parent=self):
            return
        try:
            agent = getattr(self.master, "lanrelay_agent", None)
            if agent is not None:
                agent.stop()
        except Exception:
            pass
        try:
            from ..lanrelay_service import stop_lanrelay_service_tunnel

            stop_lanrelay_service_tunnel(wait_sec=2.0)
        except Exception:
            pass
        uninstall_application()
        if self._on_changed:
            try:
                self._on_changed()
            except Exception:
                pass
        messagebox.showinfo(t("install_title"), t("uninstall_ok"), parent=self)
        self.destroy()
