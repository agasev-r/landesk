"""Вікно акаунту LanDesk v2.0 (вхід, реєстрація з мат. капчею, підтвердження Email та хмарна книга)."""

from __future__ import annotations

import threading
from tkinter import messagebox
from typing import Callable, Optional

import customtkinter as ctk

from ..assets_util import apply_window_icon
from ..cloud_contacts import CloudApiClient, CloudApiError, CloudContactManager
from ..i18n import t
from . import theme
from .clipboard_fix import install_universal_shortcuts


class AccountDialog(ctk.CTkToplevel):
    """Модальний діалог керування хмарним акаунтом для синхронізації контактів."""

    def __init__(
        self,
        master,
        api: CloudApiClient,
        *,
        current_cloud: Optional[CloudContactManager] = None,
        on_login: Optional[Callable[[str, str, str, dict], None]] = None,
        on_logout: Optional[Callable[[], None]] = None,
        on_sync: Optional[Callable[[], None]] = None,
        on_upload_local: Optional[Callable[[], int]] = None,
    ) -> None:
        super().__init__(master)
        self.api = api
        self.current_cloud = current_cloud
        self._on_login = on_login
        self._on_logout = on_logout
        self._on_sync = on_sync
        self._on_upload_local = on_upload_local
        self._captcha_token = ""

        self.title(t("acc_title"))
        sw = self.winfo_screenwidth()
        sh = self.winfo_screenheight()
        w = min(440, max(340, sw - 40))
        h = min(520, max(360, sh - 80))
        x = max(0, (sw - w) // 2)
        y = max(0, (sh - h) // 2)
        self.geometry(f"{w}x{h}+{x}+{y}")
        self.resizable(False, False)
        self.configure(fg_color=theme.BG_APP)
        apply_window_icon(self)
        install_universal_shortcuts(self)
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

        if current_cloud is not None:
            self._build_logged_in(card, current_cloud)
        else:
            self._build_auth_tabs(card)

        self.bind("<Escape>", lambda _e: self.destroy())
        self.wait_window(self)

    def _build_logged_in(self, card: ctk.CTkFrame, cloud: CloudContactManager) -> None:
        ctk.CTkLabel(card, text=t("acc_cloud_heading"), font=theme.font_title(17), text_color=theme.TEXT_PRIMARY).pack(anchor="w", padx=18, pady=(16, 4))
        ctk.CTkLabel(card, text=f"👤 {cloud.username}", font=theme.font_body(14, bold=True), text_color=theme.RELAY_TEXT).pack(anchor="w", padx=18, pady=(6, 2))
        ctk.CTkLabel(card, text=cloud.email, font=theme.font_body(12), text_color=theme.TEXT_SECONDARY).pack(anchor="w", padx=18, pady=(0, 12))

        info_box = ctk.CTkFrame(card, fg_color=theme.RELAY_BG, corner_radius=8)
        info_box.pack(fill="x", padx=18, pady=(0, 14))
        ctk.CTkLabel(
            info_box,
            text=t("acc_cloud_count", count=len(cloud.list_all())),
            font=theme.font_body(12, bold=True),
            text_color=theme.RELAY_TEXT,
        ).pack(anchor="w", padx=12, pady=10)

        ctk.CTkButton(
            card,
            text=t("acc_sync_now"),
            height=34,
            fg_color=theme.ACCENT,
            hover_color=theme.ACCENT_HOVER,
            text_color="white",
            corner_radius=8,
            font=theme.font_body(12, bold=True),
            command=self._do_sync,
        ).pack(fill="x", padx=18, pady=(0, 8))

        ctk.CTkButton(
            card,
            text=t("acc_upload_local"),
            height=34,
            **theme.secondary_btn_style(),
            font=theme.font_body(12, bold=True),
            command=self._do_upload_local,
        ).pack(fill="x", padx=18, pady=(0, 14))

        ctk.CTkButton(
            card,
            text=t("acc_logout"),
            height=32,
            fg_color="#FEF2F2",
            hover_color="#FEE2E2",
            text_color="#B91C1C",
            border_width=1,
            border_color="#FECACA",
            corner_radius=8,
            font=theme.font_body(12, bold=True),
            command=self._do_logout,
        ).pack(fill="x", padx=18, pady=(0, 12))

    def _build_auth_tabs(self, card: ctk.CTkFrame) -> None:
        ctk.CTkLabel(card, text=t("acc_title"), font=theme.font_title(17), text_color=theme.TEXT_PRIMARY).pack(anchor="w", padx=18, pady=(14, 2))
        ctk.CTkLabel(card, text=t("acc_hint"), font=theme.font_body(11), text_color=theme.TEXT_SECONDARY, wraplength=370, justify="left").pack(anchor="w", padx=18, pady=(0, 10))

        self.mode_seg = ctk.CTkSegmentedButton(
            card,
            values=[t("acc_tab_login"), t("acc_tab_reg"), t("acc_tab_verify")],
            height=30,
            font=theme.font_body(11, bold=True),
            **theme.segmented_style(),
            command=self._switch_tab,
        )
        self.mode_seg.set(t("acc_tab_login"))
        self.mode_seg.pack(fill="x", padx=18, pady=(0, 10))

        self.status_lbl = ctk.CTkLabel(card, text="", font=theme.font_body(11), text_color=theme.DANGER, wraplength=370, justify="left")
        self.status_lbl.pack(fill="x", padx=18, pady=(0, 4))

        self.container = ctk.CTkFrame(card, fg_color="transparent")
        self.container.pack(fill="both", expand=True, padx=18, pady=(0, 12))

        # --- Login ---
        self.login_frame = ctk.CTkFrame(self.container, fg_color="transparent")
        ctk.CTkLabel(self.login_frame, text=t("acc_login_lbl"), font=theme.font_body(11), text_color=theme.TEXT_SECONDARY).pack(anchor="w")
        self.l_user = ctk.CTkEntry(self.login_frame, height=34, **theme.entry_style())
        self.l_user.pack(fill="x", pady=(2, 8))
        ctk.CTkLabel(self.login_frame, text=t("acc_pass_lbl"), font=theme.font_body(11), text_color=theme.TEXT_SECONDARY).pack(anchor="w")
        self.l_pass = ctk.CTkEntry(self.login_frame, show="•", height=34, **theme.entry_style())
        self.l_pass.pack(fill="x", pady=(2, 12))
        self.l_btn = ctk.CTkButton(
            self.login_frame,
            text=t("acc_btn_login"),
            height=36,
            fg_color=theme.ACCENT,
            hover_color=theme.ACCENT_HOVER,
            text_color="white",
            corner_radius=8,
            font=theme.font_body(12, bold=True),
            command=self._do_login,
        )
        self.l_btn.pack(fill="x")

        # --- Register ---
        self.reg_frame = ctk.CTkFrame(self.container, fg_color="transparent")
        ctk.CTkLabel(self.reg_frame, text=t("acc_user_lbl"), font=theme.font_body(11), text_color=theme.TEXT_SECONDARY).pack(anchor="w")
        self.r_user = ctk.CTkEntry(self.reg_frame, height=32, **theme.entry_style())
        self.r_user.pack(fill="x", pady=(1, 6))
        ctk.CTkLabel(self.reg_frame, text="Email", font=theme.font_body(11), text_color=theme.TEXT_SECONDARY).pack(anchor="w")
        self.r_email = ctk.CTkEntry(self.reg_frame, height=32, **theme.entry_style())
        self.r_email.pack(fill="x", pady=(1, 6))
        ctk.CTkLabel(self.reg_frame, text=t("acc_pass_lbl"), font=theme.font_body(11), text_color=theme.TEXT_SECONDARY).pack(anchor="w")
        self.r_pass = ctk.CTkEntry(self.reg_frame, show="•", height=32, **theme.entry_style())
        self.r_pass.pack(fill="x", pady=(1, 8))

        cap_row = ctk.CTkFrame(self.reg_frame, fg_color="transparent")
        cap_row.pack(fill="x", pady=(0, 8))
        self.cap_lbl = ctk.CTkLabel(cap_row, text="...", width=108, height=32, fg_color="#EFF6FF", text_color="#1E3A8A", corner_radius=7, font=theme.font_mono(14))
        self.cap_lbl.pack(side="left")
        self.cap_entry = ctk.CTkEntry(cap_row, width=78, height=32, placeholder_text="?", **theme.entry_style())
        self.cap_entry.pack(side="left", padx=(6, 6))
        ctk.CTkButton(cap_row, text="↻", width=32, height=32, **theme.secondary_btn_style(), command=self._load_captcha).pack(side="left")

        self.r_btn = ctk.CTkButton(
            self.reg_frame,
            text=t("acc_btn_reg"),
            height=34,
            fg_color=theme.ACCENT,
            hover_color=theme.ACCENT_HOVER,
            text_color="white",
            corner_radius=8,
            font=theme.font_body(12, bold=True),
            command=self._do_register,
        )
        self.r_btn.pack(fill="x")

        # --- Verify ---
        self.verify_frame = ctk.CTkFrame(self.container, fg_color="transparent")
        ctk.CTkLabel(self.verify_frame, text=t("acc_login_lbl"), font=theme.font_body(11), text_color=theme.TEXT_SECONDARY).pack(anchor="w")
        self.v_login = ctk.CTkEntry(self.verify_frame, height=34, **theme.entry_style())
        self.v_login.pack(fill="x", pady=(2, 8))
        ctk.CTkLabel(self.verify_frame, text=t("acc_code_lbl"), font=theme.font_body(11), text_color=theme.TEXT_SECONDARY).pack(anchor="w")
        self.v_code = ctk.CTkEntry(self.verify_frame, height=34, placeholder_text="123456", **theme.entry_style())
        self.v_code.pack(fill="x", pady=(2, 12))
        self.v_btn = ctk.CTkButton(
            self.verify_frame,
            text=t("acc_btn_verify"),
            height=36,
            fg_color=theme.ACCENT,
            hover_color=theme.ACCENT_HOVER,
            text_color="white",
            corner_radius=8,
            font=theme.font_body(12, bold=True),
            command=self._do_verify,
        )
        self.v_btn.pack(fill="x")

        self._switch_tab(t("acc_tab_login"))

    def _switch_tab(self, value: str) -> None:
        self.status_lbl.configure(text="")
        for f in (self.login_frame, self.reg_frame, self.verify_frame):
            f.pack_forget()
        if value == t("acc_tab_reg"):
            self.reg_frame.pack(fill="both", expand=True)
            if not self._captcha_token:
                self._load_captcha()
        elif value == t("acc_tab_verify"):
            self.verify_frame.pack(fill="both", expand=True)
        else:
            self.login_frame.pack(fill="both", expand=True)

    def _load_captcha(self) -> None:
        self.cap_lbl.configure(text="...")

        def _worker() -> None:
            try:
                q, tok = self.api.get_captcha()
                self.after(0, lambda: self.winfo_exists() and (setattr(self, "_captcha_token", tok), self.cap_lbl.configure(text=q)))
            except Exception as exc:
                self.after(0, lambda e=str(exc): self.winfo_exists() and self.status_lbl.configure(text=e, text_color=theme.DANGER))

        threading.Thread(target=_worker, daemon=True).start()

    def _do_login(self) -> None:
        login = self.l_user.get().strip()
        pw = self.l_pass.get()
        if not login or not pw:
            self.status_lbl.configure(text=t("acc_fill_all"), text_color=theme.DANGER)
            return
        self.l_btn.configure(state="disabled")
        self.status_lbl.configure(text="...", text_color=theme.TEXT_MUTED)

        def _worker() -> None:
            try:
                data = self.api.login(login, pw)
                user = data.get("user") or {}
                tok = str(data.get("token") or "")
                uname = str(user.get("username") or login)
                uemail = str(user.get("email") or "")

                def _done() -> None:
                    if self._on_login:
                        self._on_login(tok, uname, uemail, data)
                    self.destroy()

                self.after(0, _done)
            except CloudApiError as exc:
                def _err() -> None:
                    if not self.winfo_exists():
                        return
                    self.l_btn.configure(state="normal")
                    self.status_lbl.configure(text=str(exc), text_color=theme.DANGER)
                    if exc.payload.get("need_verify"):
                        self.v_login.delete(0, "end")
                        self.v_login.insert(0, login)
                        self.mode_seg.set(t("acc_tab_verify"))
                        self._switch_tab(t("acc_tab_verify"))

                self.after(0, _err)

        threading.Thread(target=_worker, daemon=True).start()

    def _do_register(self) -> None:
        u = self.r_user.get().strip()
        em = self.r_email.get().strip()
        pw = self.r_pass.get()
        ans = self.cap_entry.get().strip()
        if not u or not em or not pw or not ans:
            self.status_lbl.configure(text=t("acc_fill_all"), text_color=theme.DANGER)
            return
        self.r_btn.configure(state="disabled")

        def _worker() -> None:
            try:
                data = self.api.register(u, em, pw, self._captcha_token, ans)
                msg = str(data.get("message") or t("acc_reg_ok"))

                def _ok() -> None:
                    if not self.winfo_exists():
                        return
                    self.r_btn.configure(state="normal")
                    self.v_login.delete(0, "end")
                    self.v_login.insert(0, u)
                    self.mode_seg.set(t("acc_tab_verify"))
                    self._switch_tab(t("acc_tab_verify"))
                    self.status_lbl.configure(text=msg, text_color=theme.SUCCESS)

                self.after(0, _ok)
            except CloudApiError as exc:
                def _err() -> None:
                    if not self.winfo_exists():
                        return
                    self.r_btn.configure(state="normal")
                    self.status_lbl.configure(text=str(exc), text_color=theme.DANGER)
                    self.cap_entry.delete(0, "end")
                    self._load_captcha()

                self.after(0, _err)

        threading.Thread(target=_worker, daemon=True).start()

    def _do_verify(self) -> None:
        login = self.v_login.get().strip()
        code = self.v_code.get().strip()
        if not login or not code:
            self.status_lbl.configure(text=t("acc_fill_all"), text_color=theme.DANGER)
            return
        self.v_btn.configure(state="disabled")

        def _worker() -> None:
            try:
                data = self.api.verify(login, code)
                msg = str(data.get("message") or "OK")

                def _ok() -> None:
                    if not self.winfo_exists():
                        return
                    self.v_btn.configure(state="normal")
                    self.l_user.delete(0, "end")
                    self.l_user.insert(0, login)
                    self.mode_seg.set(t("acc_tab_login"))
                    self._switch_tab(t("acc_tab_login"))
                    self.status_lbl.configure(text=msg, text_color=theme.SUCCESS)

                self.after(0, _ok)
            except CloudApiError as exc:
                self.after(
                    0,
                    lambda e=str(exc): self.winfo_exists()
                    and (self.v_btn.configure(state="normal"), self.status_lbl.configure(text=e, text_color=theme.DANGER)),
                )

        threading.Thread(target=_worker, daemon=True).start()

    def _do_sync(self) -> None:
        if self._on_sync:
            try:
                self._on_sync()
                messagebox.showinfo("LanDesk", t("acc_sync_ok"), parent=self)
            except Exception as exc:
                messagebox.showerror("LanDesk", str(exc), parent=self)

    def _do_upload_local(self) -> None:
        if self._on_upload_local:
            try:
                added = self._on_upload_local()
                messagebox.showinfo("LanDesk", t("acc_upload_ok", count=added), parent=self)
            except Exception as exc:
                messagebox.showerror("LanDesk", str(exc), parent=self)

    def _do_logout(self) -> None:
        if self._on_logout:
            self._on_logout()
        self.destroy()
