"""Модальное окно «О программе» (UA / EN) с фирменной иконкой и контактами."""

from __future__ import annotations

import webbrowser
from typing import Optional

import customtkinter as ctk

from .. import (
    APP_NAME,
    CONTACT_EMAIL,
    CONTACT_PHONE,
    CONTACT_TELEGRAM,
    CONTACT_TELEGRAM_LABEL,
    LANRELAY_SITE_URL,
    SITE_URL,
    __version__,
)
from ..assets_util import apply_window_icon, load_tray_icon
from ..i18n import t
from ..input_ctrl import set_clipboard_text
from . import theme


class AboutDialog(ctk.CTkToplevel):
    """Окно информации о LanDesk / LanRelay и контактов разработчика."""

    def __init__(self, master: ctk.CTk, *, app_key: Optional[str] = None, icon_name: str = "landesk") -> None:
        super().__init__(master)
        self._app_key = app_key or ("landesk_client" if getattr(master, "_client_only", False) else "landesk")
        self._is_lanrelay = (self._app_key == "lanrelay" or icon_name == "lanrelay")
        if self._is_lanrelay:
            self._app_key = "lanrelay"
            icon_name = "lanrelay"
        self._icon_name = icon_name
        display_name = "LanRelay" if self._is_lanrelay else APP_NAME
        site_url = LANRELAY_SITE_URL if self._is_lanrelay else SITE_URL
        site_label = "lan.hostnet.space" if self._is_lanrelay else "desk.hostnet.space"
        self.title(t("about_title").replace("LanDesk", display_name))
        sw = self.winfo_screenwidth()
        sh = self.winfo_screenheight()
        w = min(440, max(340, sw - 40))
        h = min(460, max(360, sh - 80))
        x = max(0, (sw - w) // 2)
        y = max(0, (sh - h) // 2)
        self.geometry(f"{w}x{h}+{x}+{y}")
        self.resizable(False, False)
        self.configure(fg_color=theme.BG_APP)
        apply_window_icon(self, icon_name=icon_name)
        self.transient(master)
        self.grab_set()

        card = ctk.CTkFrame(
            self,
            fg_color=theme.BG_CARD,
            corner_radius=14,
            border_width=1,
            border_color=theme.BORDER_SUBTLE,
        )
        card.pack(fill="both", expand=True, padx=14, pady=14)

        hdr = ctk.CTkFrame(card, fg_color="transparent")
        hdr.pack(fill="x", padx=20, pady=(20, 10))
        self._logo_ctk = ctk.CTkImage(light_image=load_tray_icon(96, icon_name=icon_name), size=(48, 48))
        ctk.CTkLabel(hdr, text="", image=self._logo_ctk).pack(side="left", padx=(0, 14))

        title_col = ctk.CTkFrame(hdr, fg_color="transparent")
        title_col.pack(side="left", fill="x", expand=True)
        ctk.CTkLabel(title_col, text=f"{display_name} v{__version__}", font=theme.font_title(20), text_color=theme.TEXT_PRIMARY).pack(anchor="w")
        ctk.CTkLabel(title_col, text=t("lr_about_sub" if self._is_lanrelay else "about_sub"), font=theme.font_body(11), text_color=theme.TEXT_SECONDARY).pack(anchor="w")

        ctk.CTkLabel(
            card,
            text=t("lr_about_desc" if self._is_lanrelay else "about_desc"),
            font=theme.font_body(12),
            text_color=theme.TEXT_SECONDARY,
            wraplength=370,
            justify="left",
        ).pack(anchor="w", padx=20, pady=(0, 14))

        ctk.CTkFrame(card, fg_color=theme.BORDER_SUBTLE, height=1).pack(fill="x", padx=20, pady=(0, 12))

        ctk.CTkLabel(card, text=t("about_contacts"), font=theme.font_body(10, bold=True), text_color=theme.TEXT_MUTED).pack(anchor="w", padx=20, pady=(0, 8))

        self._add_contact_row(card, t("about_site"), site_label, site_url, copy_value=site_url)
        self._add_contact_row(card, t("about_tg"), CONTACT_TELEGRAM_LABEL, CONTACT_TELEGRAM, copy_value=CONTACT_TELEGRAM_LABEL)
        self._add_contact_row(card, t("about_phone"), CONTACT_PHONE, None, copy_value=CONTACT_PHONE)
        self._add_contact_row(card, t("about_email"), CONTACT_EMAIL, f"mailto:{CONTACT_EMAIL}", copy_value=CONTACT_EMAIL)

        footer = ctk.CTkFrame(card, fg_color="transparent")
        footer.pack(fill="x", padx=20, pady=(12, 16))
        self.upd_btn = ctk.CTkButton(
            footer,
            text=t("about_check_updates"),
            width=164,
            height=34,
            **theme.secondary_btn_style(),
            font=theme.font_body(11, bold=True),
            command=self._check_updates,
        )
        self.upd_btn.pack(side="left")
        ctk.CTkButton(
            footer,
            text=t("close"),
            width=110,
            height=34,
            fg_color=theme.ACCENT,
            hover_color=theme.ACCENT_HOVER,
            text_color="white",
            corner_radius=8,
            command=self.destroy,
        ).pack(side="right")

        self.bind("<Escape>", lambda _e: self.destroy())
        self.wait_window(self)

    def _check_updates(self) -> None:
        import threading
        from tkinter import messagebox

        from ..updater import check_for_update
        from .update_dialog import UpdateDialog

        self.upd_btn.configure(state="disabled")

        def _worker() -> None:
            info = check_for_update(self._app_key, __version__)

            def _done() -> None:
                if not self.winfo_exists():
                    return
                self.upd_btn.configure(state="normal")
                if info is not None:
                    UpdateDialog(self.master, info, icon_name=self._icon_name)
                else:
                    messagebox.showinfo(t("upd_title"), t("upd_up_to_date", version=__version__), parent=self)

            self.after(0, _done)

        threading.Thread(target=_worker, daemon=True, name="LanDesk-CheckUpdate").start()

    def _add_contact_row(self, parent: ctk.CTkFrame, label: str, value: str, url: str | None, copy_value: str) -> None:
        row = ctk.CTkFrame(parent, fg_color=theme.BG_CARD_ALT, corner_radius=9, border_width=1, border_color=theme.BORDER_SUBTLE)
        row.pack(fill="x", padx=20, pady=4)
        ctk.CTkLabel(row, text=label, width=76, font=theme.font_body(11, bold=True), text_color=theme.TEXT_MUTED, anchor="w").pack(side="left", padx=(12, 6), pady=8)

        val_lbl = ctk.CTkLabel(row, text=value, font=theme.font_body(13, bold=True), text_color=theme.RELAY_TEXT if url else theme.TEXT_PRIMARY, cursor="hand2" if url else "arrow")
        val_lbl.pack(side="left", fill="x", expand=True, anchor="w")
        if url:
            val_lbl.bind("<Button-1>", lambda _e, u=url: webbrowser.open(u))

        copy_btn = ctk.CTkButton(row, text=t("copy"), width=62, height=26, **theme.secondary_btn_style(), font=theme.font_body(11))
        copy_btn.configure(command=lambda b=copy_btn, v=copy_value: self._copy(b, v))
        copy_btn.pack(side="right", padx=8)

    def _copy(self, btn: ctk.CTkButton, value: str) -> None:
        set_clipboard_text(value)
        btn.configure(text="✓")
        self.after(900, lambda: self.winfo_exists() and btn.configure(text=t("copy")))
