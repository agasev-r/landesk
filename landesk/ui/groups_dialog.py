"""Диалог управления группами контактов (UA / EN)."""

from __future__ import annotations

from tkinter import messagebox
from typing import Callable, Optional

import customtkinter as ctk

from ..assets_util import apply_window_icon
from ..contacts import ContactManager, GroupInfo
from ..i18n import t
from . import theme


class GroupsDialog(ctk.CTkToplevel):
    """Модальный редактор групп локальной БД контактов."""

    def __init__(self, master: ctk.CTk, contacts: ContactManager, on_changed: Optional[Callable[[], None]] = None) -> None:
        super().__init__(master)
        self._contacts = contacts
        self._on_changed = on_changed

        self.title(t("groups_title"))
        sw = self.winfo_screenwidth()
        sh = self.winfo_screenheight()
        w = min(460, max(340, sw - 40))
        h = min(520, max(360, sh - 80))
        x = max(0, (sw - w) // 2)
        y = max(0, (sh - h) // 2)
        self.geometry(f"{w}x{h}+{x}+{y}")
        self.minsize(340, 320)
        self.configure(fg_color=theme.BG_APP)
        apply_window_icon(self)
        self.transient(master)
        self.grab_set()

        card = ctk.CTkFrame(self, fg_color=theme.BG_CARD, corner_radius=12, border_width=1, border_color=theme.BORDER_SUBTLE)
        card.pack(fill="both", expand=True, padx=14, pady=14)

        ctk.CTkLabel(card, text=t("groups_title"), font=theme.font_title(17), text_color=theme.TEXT_PRIMARY).pack(anchor="w", padx=18, pady=(16, 2))
        ctk.CTkLabel(card, text=t("groups_hint"), font=theme.font_body(11), text_color=theme.TEXT_MUTED, justify="left").pack(anchor="w", padx=18, pady=(0, 12))

        add_row = ctk.CTkFrame(card, fg_color="transparent")
        add_row.pack(fill="x", padx=18, pady=(0, 10))
        self.new_entry = ctk.CTkEntry(add_row, placeholder_text=t("groups_new_ph"), height=36, **theme.entry_style())
        self.new_entry.pack(side="left", fill="x", expand=True, padx=(0, 8))
        self.new_entry.bind("<Return>", lambda _e: self._create_group())
        ctk.CTkButton(add_row, text=t("groups_create"), width=102, height=36, fg_color=theme.ACCENT, hover_color=theme.ACCENT_HOVER, text_color="white", corner_radius=8, font=theme.font_body(12, bold=True), command=self._create_group).pack(side="right")

        self.list_frame = ctk.CTkScrollableFrame(card, fg_color="transparent")
        self.list_frame.pack(fill="both", expand=True, padx=12, pady=(0, 10))

        footer = ctk.CTkFrame(card, fg_color="transparent")
        footer.pack(fill="x", padx=18, pady=(0, 14))
        ctk.CTkButton(footer, text=t("done"), width=110, height=34, **theme.secondary_btn_style(), command=self.destroy).pack(side="right")

        self._render_groups()
        self.bind("<Escape>", lambda _e: self.destroy())
        self.after(50, self.new_entry.focus_set)
        self.wait_window(self)

    def _notify_changed(self) -> None:
        if self._on_changed:
            try:
                self._on_changed()
            except Exception:
                pass

    def _render_groups(self) -> None:
        for child in self.list_frame.winfo_children():
            child.destroy()
        groups = self._contacts.list_group_infos()
        own_count = sum(1 for g in groups if g.id > 0)
        for g in groups:
            is_own = g.id > 0
            self._build_row(g, can_delete=(is_own and own_count > 1), can_rename=is_own)

    def _build_row(self, group: GroupInfo, can_delete: bool, can_rename: bool = True) -> None:
        row = ctk.CTkFrame(self.list_frame, fg_color=theme.BG_CARD_ALT, corner_radius=8, border_width=1, border_color=theme.BORDER_SUBTLE)
        row.pack(fill="x", pady=4, padx=2)

        info = ctk.CTkFrame(row, fg_color="transparent")
        info.pack(side="left", fill="x", expand=True, padx=12, pady=8)
        ctk.CTkLabel(info, text=group.name, font=theme.font_body(13, bold=True), text_color=theme.TEXT_PRIMARY).pack(side="left")
        ctk.CTkLabel(info, text=t("groups_count", count=group.contact_count), font=theme.font_body(10, bold=True), text_color=theme.GROUP_TEXT if can_rename else theme.SHARED_TEXT, fg_color=theme.GROUP_BG if can_rename else theme.SHARED_BG, corner_radius=6, padx=6, pady=1).pack(side="left", padx=(8, 0))

        actions = ctk.CTkFrame(row, fg_color="transparent")
        actions.pack(side="right", padx=8, pady=6)
        ctk.CTkButton(actions, text=t("rename_short"), width=88, height=28, **theme.secondary_btn_style(), font=theme.font_body(11), state="normal" if can_rename else "disabled", command=lambda g=group: self._rename_group(g)).pack(side="left", padx=(0, 5))
        ctk.CTkButton(actions, text="🗑", width=30, height=28, fg_color=theme.BTN_SECONDARY, hover_color=theme.DANGER, text_color=theme.TEXT_PRIMARY, border_width=1, border_color=theme.BORDER_SUBTLE, corner_radius=8, state="normal" if can_delete else "disabled", command=lambda g=group: self._delete_group(g)).pack(side="left")

    def _create_group(self) -> None:
        name = self.new_entry.get().strip()
        if not name:
            return
        try:
            self._contacts.create_group(name)
        except Exception as exc:
            messagebox.showwarning(t("groups_title"), str(exc), parent=self)
            return
        self.new_entry.delete(0, "end")
        self._render_groups()
        self._notify_changed()

    def _rename_group(self, group: GroupInfo) -> None:
        dlg = ctk.CTkInputDialog(text=t("groups_rename_prompt", name=group.name), title=t("groups_rename_title"))
        new_name = dlg.get_input()
        if new_name is None:
            return
        new_name = new_name.strip()
        if not new_name or new_name == group.name:
            return
        try:
            self._contacts.rename_group(group.id, new_name)
        except Exception as exc:
            messagebox.showwarning(t("groups_title"), str(exc), parent=self)
            return
        self._render_groups()
        self._notify_changed()

    def _delete_group(self, group: GroupInfo) -> None:
        msg = t("groups_del_msg", name=group.name)
        if group.contact_count > 0:
            msg += t("groups_del_move", count=group.contact_count)
        if not messagebox.askyesno(t("groups_del_title"), msg, parent=self):
            return
        try:
            self._contacts.delete_group(group.id)
        except Exception as exc:
            messagebox.showwarning(t("groups_title"), str(exc), parent=self)
            return
        self._render_groups()
        self._notify_changed()
