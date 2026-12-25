"""Модальное окно уведомления и установки обновления LanDesk / LanRelay."""

from __future__ import annotations

import threading
import webbrowser
from pathlib import Path
from tkinter import messagebox
from typing import Optional

import customtkinter as ctk

from .. import __version__
from ..assets_util import apply_window_icon
from ..i18n import get_language, t
from ..updater import UpdateInfo, apply_downloaded_update, download_update
from . import theme


class UpdateDialog(ctk.CTkToplevel):
    """Показывает доступную новую версию, список изменений и скачивает/устанавливает обновление."""

    def __init__(self, master: ctk.CTk, info: UpdateInfo, *, icon_name: str = "landesk") -> None:
        super().__init__(master)
        self._master = master
        self._info = info
        self._downloading = False

        self.title(t("upd_title"))
        self.geometry("460x320")
        self.minsize(400, 270)
        self.resizable(False, False)
        self.configure(fg_color=theme.BG_APP)
        apply_window_icon(self, icon_name=icon_name)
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
            text=t("upd_heading", version=info.version),
            font=theme.font_title(17),
            text_color=theme.TEXT_PRIMARY,
        ).pack(anchor="w", padx=18, pady=(16, 4))

        ctk.CTkLabel(
            card,
            text=t("upd_sub", current=__version__, latest=info.version),
            font=theme.font_body(11),
            text_color=theme.TEXT_SECONDARY,
        ).pack(anchor="w", padx=18, pady=(0, 8))

        log_txt = info.changelog(get_language()) or t("upd_default_notes")
        box = ctk.CTkTextbox(
            card,
            height=105,
            font=theme.font_body(11),
            fg_color=theme.BG_CARD_ALT,
            text_color=theme.TEXT_PRIMARY,
            border_width=1,
            border_color=theme.BORDER_SUBTLE,
            corner_radius=8,
        )
        box.pack(fill="x", padx=18, pady=(0, 10))
        box.insert("1.0", log_txt)
        box.configure(state="disabled")

        self.progress = ctk.CTkProgressBar(card, height=8, progress_color=theme.ACCENT)
        self.progress.set(0.0)
        self.progress.pack(fill="x", padx=18, pady=(0, 4))

        self.status_lbl = ctk.CTkLabel(card, text="", font=theme.font_body(10), text_color=theme.TEXT_MUTED)
        self.status_lbl.pack(anchor="w", padx=18, pady=(0, 8))

        btns = ctk.CTkFrame(card, fg_color="transparent")
        btns.pack(fill="x", side="bottom", padx=18, pady=(4, 14))

        self.update_btn = ctk.CTkButton(
            btns,
            text=t("upd_btn_update"),
            height=34,
            fg_color=theme.ACCENT,
            hover_color=theme.ACCENT_HOVER,
            text_color="white",
            corner_radius=8,
            font=theme.font_body(12, bold=True),
            command=self._start_download,
        )
        self.update_btn.pack(side="left", fill="x", expand=True, padx=(0, 6))

        ctk.CTkButton(
            btns,
            text=t("upd_btn_site"),
            width=84,
            height=34,
            **theme.secondary_btn_style(),
            font=theme.font_body(11),
            command=lambda: webbrowser.open(info.url),
        ).pack(side="left", padx=(0, 6))

        self.later_btn = ctk.CTkButton(
            btns,
            text=t("upd_btn_later"),
            width=84,
            height=34,
            **theme.secondary_btn_style(),
            font=theme.font_body(11),
            command=self.destroy,
        )
        self.later_btn.pack(side="right")

        self.bind("<Escape>", lambda _e: (not self._downloading) and self.destroy())

    def _start_download(self) -> None:
        if self._downloading:
            return
        self._downloading = True
        self.update_btn.configure(state="disabled")
        self.later_btn.configure(state="disabled")
        self.status_lbl.configure(text=t("upd_downloading", pct=0), text_color=theme.TEXT_SECONDARY)

        def _worker() -> None:
            try:
                dl_path = download_update(
                    self._info,
                    progress_cb=lambda got, tot: self._on_progress(got, tot),
                )
            except Exception as exc:
                self._on_error(str(exc))
                return
            self._on_downloaded(dl_path)

        threading.Thread(target=_worker, daemon=True, name="LanDesk-UpdateDL").start()

    def _on_progress(self, got: int, total: int) -> None:
        if not self.winfo_exists():
            return
        if total > 0:
            frac = min(1.0, max(0.0, got / total))
            pct = int(frac * 100)
            self.after(0, lambda: self.winfo_exists() and (self.progress.set(frac), self.status_lbl.configure(text=t("upd_downloading", pct=pct))))

    def _on_error(self, err: str) -> None:
        def _show() -> None:
            if not self.winfo_exists():
                return
            self._downloading = False
            self.update_btn.configure(state="normal")
            self.later_btn.configure(state="normal")
            self.status_lbl.configure(text=t("upd_err", err=err), text_color=theme.DANGER)
            messagebox.showerror(t("upd_title"), t("upd_err", err=err), parent=self)

        self.after(0, _show)

    def _on_downloaded(self, path: Path) -> None:
        def _apply() -> None:
            if not self.winfo_exists():
                return
            self.progress.set(1.0)
            self.status_lbl.configure(text=t("upd_applying"), text_color=theme.SUCCESS)
            try:
                ok = apply_downloaded_update(path, app_key=self._info.app_key, new_version=self._info.version)
            except Exception as exc:
                self._on_error(str(exc))
                return
            if not ok:
                messagebox.showinfo(t("upd_title"), t("upd_saved_manual", path=str(path)), parent=self)
                self.destroy()
                return
            try:
                self._master.destroy()
            except Exception:
                pass
            import os

            os._exit(0)

        self.after(0, _apply)
