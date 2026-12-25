"""Диалог ввода пароля для подключения (UA / EN)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

import customtkinter as ctk

from ..assets_util import apply_window_icon
from ..i18n import t
from . import theme


@dataclass
class PasswordPromptResult:
    password: str
    save_contact: bool
    contact_name: str


class PasswordDialog(ctk.CTkToplevel):
    """Запрашивает динамический 4-значный PIN или свой пароль удалённого ПК."""

    def __init__(self, master: ctk.CTk, host_label: str, default_name: str = "") -> None:
        super().__init__(master)
        self.result: Optional[PasswordPromptResult] = None
        self._show_pw = False

        self.title(t("pw_dlg_title"))
        self.geometry("395x290")
        self.resizable(False, False)
        self.configure(fg_color=theme.BG_APP)
        apply_window_icon(self)
        self.transient(master)
        self.grab_set()

        card = ctk.CTkFrame(self, fg_color=theme.BG_CARD, corner_radius=12, border_width=1, border_color=theme.BORDER_SUBTLE)
        card.pack(fill="both", expand=True, padx=16, pady=16)

        ctk.CTkLabel(card, text=t("pw_dlg_heading"), font=theme.font_title(17), text_color=theme.TEXT_PRIMARY).pack(anchor="w", padx=20, pady=(16, 2))
        ctk.CTkLabel(card, text=host_label, font=theme.font_mono(14), text_color=theme.ACCENT).pack(anchor="w", padx=20, pady=(0, 12))

        pw_row = ctk.CTkFrame(card, fg_color="transparent")
        pw_row.pack(fill="x", padx=20, pady=(0, 10))
        self.pw_entry = ctk.CTkEntry(pw_row, placeholder_text=t("pw_dlg_ph"), show="•", height=38, font=theme.font_body(14), **theme.entry_style())
        self.pw_entry.pack(side="left", fill="x", expand=True)
        ctk.CTkButton(pw_row, text="👁", width=40, height=38, **theme.secondary_btn_style(), command=self._toggle_pw).pack(side="left", padx=(6, 0))

        self.save_var = ctk.BooleanVar(value=False)
        ctk.CTkCheckBox(card, text=t("pw_dlg_save"), variable=self.save_var, font=theme.font_body(12), text_color=theme.TEXT_PRIMARY, command=self._on_toggle_save).pack(anchor="w", padx=20, pady=(0, 6))

        self.name_entry = ctk.CTkEntry(card, placeholder_text=t("pw_dlg_name_ph"), height=34, **theme.entry_style())
        if default_name:
            self.name_entry.insert(0, default_name)
        self.name_entry.configure(state="disabled")
        self.name_entry.pack(fill="x", padx=20, pady=(0, 12))

        btn_row = ctk.CTkFrame(card, fg_color="transparent")
        btn_row.pack(fill="x", padx=20, pady=(0, 14))
        ctk.CTkButton(btn_row, text=t("cancel"), width=100, height=34, **theme.secondary_btn_style(), command=self.destroy).pack(side="right")
        ctk.CTkButton(btn_row, text=t("btn_connect"), width=130, height=34, fg_color=theme.ACCENT, hover_color=theme.ACCENT_HOVER, text_color="white", corner_radius=8, command=self._on_ok).pack(side="right", padx=(0, 8))

        self.bind("<Escape>", lambda _e: self.destroy())
        self.bind("<Return>", lambda _e: self._on_ok())
        self.after(50, self.pw_entry.focus_set)
        self.wait_window(self)

    def _toggle_pw(self) -> None:
        self._show_pw = not self._show_pw
        self.pw_entry.configure(show="" if self._show_pw else "•")

    def _on_toggle_save(self) -> None:
        self.name_entry.configure(state="normal" if self.save_var.get() else "disabled")

    def _on_ok(self) -> None:
        pw = self.pw_entry.get()
        if not pw:
            return
        self.result = PasswordPromptResult(password=pw, save_contact=bool(self.save_var.get()), contact_name=self.name_entry.get().strip())
        self.destroy()
