"""Модальный диалог установки / удаления LanDesk на компьютер."""

from __future__ import annotations

from tkinter import messagebox
from typing import Callable, Optional

import customtkinter as ctk

from ..assets_util import apply_window_icon
from ..i18n import t
from ..installer import (
    get_install_dir,
    install_application,
    is_installed,
    uninstall_application,
)
from . import theme


class InstallDialog(ctk.CTkToplevel):
    """Окно выбора между быстрым запуском и полноценной установкой LanDesk."""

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
        w = min(470, max(350, sw - 40))
        h = min(410, max(340, sh - 80))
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
        ).pack(anchor="w", padx=20, pady=(18, 6))

        ctk.CTkLabel(
            card,
            text=t("install_desc"),
            font=theme.font_body(12),
            text_color=theme.TEXT_SECONDARY,
            wraplength=400,
            justify="left",
        ).pack(anchor="w", padx=20, pady=(0, 10))

        already = is_installed()
        status_text = (
            t("install_already", path=get_install_dir())
            if already
            else t("install_target", path=get_install_dir())
        )
        ctk.CTkLabel(
            card,
            text=status_text,
            font=theme.font_body(11),
            text_color=theme.SUCCESS if already else theme.TEXT_MUTED,
            wraplength=400,
            justify="left",
        ).pack(anchor="w", padx=20, pady=(0, 12))

        self.desktop_var = ctk.BooleanVar(value=True)
        ctk.CTkCheckBox(
            card,
            text=t("install_desktop"),
            variable=self.desktop_var,
            font=theme.font_body(12),
            text_color=theme.TEXT_PRIMARY,
        ).pack(anchor="w", padx=20, pady=5)

        self.startmenu_var = ctk.BooleanVar(value=True)
        ctk.CTkCheckBox(
            card,
            text=t("install_startmenu"),
            variable=self.startmenu_var,
            font=theme.font_body(12),
            text_color=theme.TEXT_PRIMARY,
        ).pack(anchor="w", padx=20, pady=5)

        self.autostart_var = ctk.BooleanVar(value=True)
        ctk.CTkCheckBox(
            card,
            text=t("install_autostart"),
            variable=self.autostart_var,
            font=theme.font_body(12),
            text_color=theme.TEXT_PRIMARY,
        ).pack(anchor="w", padx=20, pady=5)

        btn_row = ctk.CTkFrame(card, fg_color="transparent")
        btn_row.pack(fill="x", padx=20, pady=(18, 16))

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

    def _do_install(self) -> None:
        try:
            dest = install_application(
                create_desktop=bool(self.desktop_var.get()),
                create_start_menu=bool(self.startmenu_var.get()),
                enable_autostart=bool(self.autostart_var.get()),
                autostart_mode=self._autostart_mode,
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
        uninstall_application()
        if self._on_changed:
            try:
                self._on_changed()
            except Exception:
                pass
        messagebox.showinfo(t("install_title"), t("uninstall_ok"), parent=self)
        self.destroy()
