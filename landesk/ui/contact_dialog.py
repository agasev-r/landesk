"""Модальный диалог добавления и редактирования контакта (UA / EN)."""

from __future__ import annotations

from tkinter import messagebox
from typing import List, Optional

import customtkinter as ctk

from .. import DEFAULT_PORT
from ..assets_util import apply_window_icon
from ..contacts import Contact
from ..i18n import t
from . import theme


class ContactDialog(ctk.CTkToplevel):
    """Окно добавления/редактирования записи в книге контактов."""

    def __init__(
        self,
        master: ctk.CTk,
        contact: Optional[Contact] = None,
        groups: Optional[List[str]] = None,
        prefill: Optional[Contact] = None,
    ) -> None:
        super().__init__(master)
        self.result: Optional[Contact] = None
        self._original = contact
        self._show_pw = False
        seed = contact if contact is not None else prefill

        self.title(t("contact_edit") if contact else t("contact_new"))
        sw = self.winfo_screenwidth()
        sh = self.winfo_screenheight()
        w = min(440, max(340, sw - 40))
        h = min(530, max(360, sh - 80))
        x = max(0, (sw - w) // 2)
        y = max(0, (sh - h) // 2)
        self.geometry(f"{w}x{h}+{x}+{y}")
        self.minsize(340, 340)
        self.configure(fg_color=theme.BG_APP)
        apply_window_icon(self)
        self.transient(master)
        self.grab_set()

        card = ctk.CTkFrame(self, fg_color=theme.BG_CARD, corner_radius=12, border_width=1, border_color=theme.BORDER_SUBTLE)
        card.pack(fill="both", expand=True, padx=14, pady=14)

        ctk.CTkLabel(card, text=t("contact_edit_h") if contact else t("contact_new_h"), font=theme.font_title(17), text_color=theme.TEXT_PRIMARY).pack(anchor="w", padx=18, pady=(14, 8))

        form = ctk.CTkScrollableFrame(card, fg_color="transparent")
        form.pack(fill="both", expand=True, padx=12, pady=(0, 6))

        ctk.CTkLabel(form, text=t("contact_name"), font=theme.font_body(12), text_color=theme.TEXT_SECONDARY).pack(anchor="w", pady=(0, 3))
        self.name_entry = ctk.CTkEntry(form, placeholder_text=t("contact_name_ph"), height=36, **theme.entry_style())
        self.name_entry.pack(fill="x", pady=(0, 10))

        row_addr = ctk.CTkFrame(form, fg_color="transparent")
        row_addr.pack(fill="x", pady=(0, 10))
        row_addr.grid_columnconfigure(0, weight=3)
        row_addr.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(row_addr, text=t("contact_addr"), font=theme.font_body(12), text_color=theme.TEXT_SECONDARY).grid(row=0, column=0, sticky="w", pady=(0, 3))
        ctk.CTkLabel(row_addr, text=t("contact_port"), font=theme.font_body(12), text_color=theme.TEXT_SECONDARY).grid(row=0, column=1, sticky="w", padx=(10, 0), pady=(0, 3))

        self.host_entry = ctk.CTkEntry(row_addr, placeholder_text=t("contact_addr_ph"), height=36, **theme.entry_style())
        self.host_entry.grid(row=1, column=0, sticky="ew")
        self.port_entry = ctk.CTkEntry(row_addr, placeholder_text=str(DEFAULT_PORT), height=36, **theme.entry_style())
        self.port_entry.grid(row=1, column=1, sticky="ew", padx=(10, 0))

        ctk.CTkLabel(form, text=t("contact_pw"), font=theme.font_body(12), text_color=theme.TEXT_SECONDARY).pack(anchor="w", pady=(0, 3))
        row_pw = ctk.CTkFrame(form, fg_color="transparent")
        row_pw.pack(fill="x", pady=(0, 10))
        self.pw_entry = ctk.CTkEntry(row_pw, placeholder_text=t("contact_pw_ph"), show="•", height=36, **theme.entry_style())
        self.pw_entry.pack(side="left", fill="x", expand=True)
        ctk.CTkButton(row_pw, text="👁", width=40, height=36, **theme.secondary_btn_style(), command=self._toggle_pw).pack(side="left", padx=(6, 0))

        ctk.CTkLabel(form, text=t("contact_group"), font=theme.font_body(12), text_color=theme.TEXT_SECONDARY).pack(anchor="w", pady=(0, 3))
        group_choices = [g for g in (groups or []) if g and g not in ("Все", "Усі", "All")]
        if not group_choices:
            group_choices = [t("group_default")]
        self.group_combo = ctk.CTkComboBox(form, values=group_choices, height=36)
        self.group_combo.pack(fill="x", pady=(0, 10))

        ctk.CTkLabel(form, text=t("contact_notes"), font=theme.font_body(12), text_color=theme.TEXT_SECONDARY).pack(anchor="w", pady=(0, 3))
        self.notes_box = ctk.CTkTextbox(form, height=70)
        self.notes_box.pack(fill="x", pady=(0, 10))

        if seed:
            self.name_entry.insert(0, seed.name)
            self.host_entry.insert(0, seed.host)
            self.port_entry.insert(0, str(seed.port))
            if seed.password:
                self.pw_entry.insert(0, seed.password)
            self.group_combo.set(seed.group or group_choices[0])
            if seed.notes:
                self.notes_box.insert("1.0", seed.notes)
        else:
            self.port_entry.insert(0, str(DEFAULT_PORT))
            self.group_combo.set(group_choices[0])

        btn_row = ctk.CTkFrame(card, fg_color="transparent")
        btn_row.pack(fill="x", padx=18, pady=(4, 14))
        ctk.CTkButton(btn_row, text=t("cancel"), width=106, height=36, **theme.secondary_btn_style(), command=self.destroy).pack(side="right")
        ctk.CTkButton(btn_row, text=t("save"), width=126, height=36, fg_color=theme.ACCENT, hover_color=theme.ACCENT_HOVER, text_color="white", corner_radius=8, command=self._on_save).pack(side="right", padx=(0, 10))

        self.bind("<Escape>", lambda _e: self.destroy())
        self.bind("<Return>", lambda _e: self._on_save())
        self.after(50, self.name_entry.focus_set)
        self.wait_window(self)

    def _toggle_pw(self) -> None:
        self._show_pw = not self._show_pw
        self.pw_entry.configure(show="" if self._show_pw else "•")

    def _on_save(self) -> None:
        host = self.host_entry.get().strip()
        if not host:
            messagebox.showwarning("LanDesk", t("contact_addr_req"), parent=self)
            return
        port_raw = self.port_entry.get().strip() or str(DEFAULT_PORT)
        if not port_raw.isdigit() or not (1 <= int(port_raw) <= 65535):
            messagebox.showwarning("LanDesk", t("set_port_invalid"), parent=self)
            return
        port = int(port_raw)
        name = self.name_entry.get().strip() or host
        pw = self.pw_entry.get()
        group = self.group_combo.get().strip() or t("group_default")
        notes = self.notes_box.get("1.0", "end").strip()

        if self._original is not None:
            self.result = Contact(id=self._original.id, name=name, host=host, port=port, password=pw, group=group, notes=notes, last_connected=self._original.last_connected)
        else:
            self.result = Contact(name=name, host=host, port=port, password=pw, group=group, notes=notes)
        self.destroy()
